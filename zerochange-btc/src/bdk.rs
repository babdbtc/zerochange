//! BDK (`bdk_wallet`) P2WPKH descriptor wallet implementing [`BitcoinWallet`].
//!
//! Pairs cleanly with any [`ChainSource`] (such as [`CoreRpcBackend`] or [`SimChain`]) via
//! [`crate::SplitBackend`], enabling full Taker PoDLE anti-snooping proofs (real secp256k1
//! secret-key derivation) without requiring Bitcoin Core wallet RPC key export.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpriv};
use bdk_wallet::bitcoin::secp256k1::{PublicKey as SecpPublicKey, SecretKey};
use bdk_wallet::bitcoin::sighash::SighashCache;
use bdk_wallet::bitcoin::{
    Address, Block, BlockHash, CompressedPublicKey, Network, OutPoint, Psbt, ScriptBuf, Txid,
};
use bdk_wallet::chain::{BlockId, ChainPosition, ConfirmationBlockTime, Merge, TxUpdate};
use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::file_store::Store as FileStore;
use bdk_wallet::keys::DescriptorSecretKey;
use bdk_wallet::miniscript::descriptor::Wildcard;
use bdk_wallet::miniscript::Descriptor;
use bdk_wallet::{ChangeSet, KeychainKind, Update, Wallet};
use rand::RngCore as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::esplora::EsploraTxStatus;
use crate::util::{restrict_file_permissions_0600, shared_secp_all, sign_p2wpkh_psbt_input};
use crate::{
    BitcoinWallet, BoxFuture, BtcError, ChainSource as _, CoreRpcBackend, EsploraBackend, SimChain,
    WalletUtxo,
};

const BDK_STORE_MAGIC: &[u8] = b"zerochange-bdk-v1";

/// Upper bound on address indices scanned per keychain during Esplora sync (prevents DoS).
const MAX_ESPLORA_SCAN_INDEX: u32 = 10_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WildcardKind {
    None,
    Unhardened,
}

/// Validated P2WPKH signing key material extracted from a descriptor at open time.
#[derive(Clone)]
enum WpkhKeyMaterial {
    Single(SecretKey),
    XPrv {
        xkey: Xpriv,
        base_path: bdk_wallet::bitcoin::bip32::DerivationPath,
        wildcard: WildcardKind,
    },
}

impl WpkhKeyMaterial {
    fn from_descriptor(
        desc_str: &str,
        network: Network,
    ) -> Result<
        (
            Self,
            bdk_wallet::descriptor::ExtendedDescriptor,
            bdk_wallet::keys::KeyMap,
        ),
        BtcError,
    > {
        let secp = shared_secp_all();
        let (extended, keymap) = desc_str
            .into_wallet_descriptor(secp, network)
            .map_err(|_| BtcError::Other("invalid BDK descriptor".into()))?;

        let wpkh = match &extended {
            Descriptor::Wpkh(w) => w,
            _ => {
                return Err(BtcError::Other(
                    "ZeroChange BdkWallet only supports P2WPKH `wpkh(...)` descriptors".into(),
                ));
            }
        };

        let dpk = wpkh.as_inner();
        let dsk = keymap.get(dpk).ok_or_else(|| {
            BtcError::Signing(
                "BDK descriptor must include private key material (xprv/tprv/WIF) for signing and PoDLE"
                    .into(),
            )
        })?;

        let material = match dsk {
            DescriptorSecretKey::Single(single) => WpkhKeyMaterial::Single(single.key.inner),
            DescriptorSecretKey::XPrv(x) => {
                let wildcard = match x.wildcard {
                    Wildcard::None => WildcardKind::None,
                    Wildcard::Unhardened => WildcardKind::Unhardened,
                    Wildcard::Hardened => {
                        return Err(BtcError::Other(
                            "hardened wildcard descriptors (`/*'`) are not supported; use unhardened `/*`".into(),
                        ));
                    }
                };
                WpkhKeyMaterial::XPrv {
                    xkey: x.xkey,
                    base_path: x.derivation_path.clone(),
                    wildcard,
                }
            }
            DescriptorSecretKey::MultiXPrv(_) => {
                return Err(BtcError::Other(
                    "multipath descriptors are not supported directly; pass separate external and internal `wpkh(...)` descriptors"
                        .into(),
                ));
            }
        };

        Ok((material, extended, keymap))
    }

    fn derive_keypair(
        &self,
        index: u32,
        expected_spk: Option<&ScriptBuf>,
    ) -> Result<(SecretKey, CompressedPublicKey), BtcError> {
        let secp = shared_secp_all();
        let sk = match self {
            Self::Single(sk) => *sk,
            Self::XPrv {
                xkey,
                base_path,
                wildcard,
            } => {
                let mut derived = xkey
                    .derive_priv(secp, base_path)
                    .map_err(|e| BtcError::Signing(format!("BIP32 derivation failed: {e}")))?;
                match wildcard {
                    WildcardKind::None => {}
                    WildcardKind::Unhardened => {
                        let child = ChildNumber::from_normal_idx(index).map_err(|e| {
                            BtcError::Signing(format!("invalid child index {index}: {e}"))
                        })?;
                        derived = derived.derive_priv(secp, &[child]).map_err(|e| {
                            BtcError::Signing(format!("BIP32 child derivation failed: {e}"))
                        })?;
                    }
                }
                derived.private_key
            }
        };

        let pk = CompressedPublicKey(SecpPublicKey::from_secret_key(secp, &sk));
        if let Some(spk) = expected_spk {
            let computed = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
            if &computed != spk {
                return Err(BtcError::Signing(format!(
                    "derived key at index {index} does not match expected P2WPKH scriptPubKey"
                )));
            }
        }
        Ok((sk, pk))
    }
}

struct BdkWalletInner {
    wallet: Wallet,
    store: Option<FileStore<ChangeSet>>,
}

impl BdkWalletInner {
    fn persist(&mut self) -> Result<(), BtcError> {
        if let Some(staged) = self.wallet.take_staged() {
            if let Some(store) = self.store.as_mut() {
                store
                    .append(&staged)
                    .map_err(|e| BtcError::Other(format!("failed to persist BDK wallet: {e}")))?;
            }
        }
        Ok(())
    }
}

/// Thread-safe BDK P2WPKH descriptor wallet implementing [`BitcoinWallet`].
#[derive(Clone)]
pub struct BdkWallet {
    network: Network,
    external_key: Arc<WpkhKeyMaterial>,
    internal_key: Arc<WpkhKeyMaterial>,
    inner: Arc<Mutex<BdkWalletInner>>,
}

impl fmt::Debug for BdkWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tip = self
            .inner
            .lock()
            .map(|i| i.wallet.local_chain().tip().height())
            .unwrap_or(0);
        f.debug_struct("BdkWallet")
            .field("network", &self.network)
            .field("local_tip_height", &tip)
            .finish()
    }
}

impl BdkWallet {
    /// Generates a fresh random BIP-84 `(external_descriptor, internal_descriptor)` pair
    /// (`wpkh(<xprv>/84'/<coin>'/0'/0/*)` and `wpkh(<xprv>/84'/<coin>'/0'/1/*)`).
    pub fn generate_descriptors(network: Network) -> Result<(String, String), BtcError> {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let xprv_res = Xpriv::new_master(network, &seed)
            .map_err(|e| BtcError::Other(format!("failed to derive master xprv: {e}")));
        seed.zeroize();
        let xprv = xprv_res?;
        let coin_type = match network {
            Network::Bitcoin => 0,
            _ => 1,
        };
        let ext = format!("wpkh({xprv}/84'/{coin_type}'/0'/0/*)");
        let int = format!("wpkh({xprv}/84'/{coin_type}'/0'/1/*)");
        Ok((ext, int))
    }

    /// Creates or reloads a [`BdkWallet`] from P2WPKH `wpkh(...)` external and internal
    /// descriptors, optionally persisted to `db_path` via `bdk_file_store`.
    pub fn open(
        network: Network,
        external_descriptor: &str,
        internal_descriptor: &str,
        db_path: Option<&Path>,
    ) -> Result<Self, BtcError> {
        let (external_key, _, _) = WpkhKeyMaterial::from_descriptor(external_descriptor, network)?;
        let (internal_key, _, _) = WpkhKeyMaterial::from_descriptor(internal_descriptor, network)?;

        let (wallet, store) = match db_path {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            BtcError::Other(format!(
                                "failed to create BDK wallet directory '{}': {e}",
                                parent.display()
                            ))
                        })?;
                    }
                }
                let (mut file_store, changeset) =
                    FileStore::<ChangeSet>::load_or_create(BDK_STORE_MAGIC, path).map_err(|e| {
                        BtcError::Other(format!(
                            "failed to open BDK wallet store '{}': {e}",
                            path.display()
                        ))
                    })?;
                restrict_file_permissions_0600(path)?;

                let mut wallet = match changeset {
                    Some(cs) if !cs.is_empty() => Wallet::load()
                        .descriptor(
                            KeychainKind::External,
                            Some(external_descriptor.to_string()),
                        )
                        .descriptor(
                            KeychainKind::Internal,
                            Some(internal_descriptor.to_string()),
                        )
                        .extract_keys()
                        .check_network(network)
                        .load_wallet_no_persist(cs)
                        .map_err(|e| BtcError::Other(format!("failed to load BDK wallet: {e}")))?
                        .ok_or_else(|| {
                            BtcError::Other("BDK wallet store contained no wallet state".into())
                        })?,
                    _ => Wallet::create(
                        external_descriptor.to_string(),
                        internal_descriptor.to_string(),
                    )
                    .network(network)
                    .create_wallet_no_persist()
                    .map_err(|e| BtcError::Other(format!("failed to create BDK wallet: {e}")))?,
                };

                if let Some(staged) = wallet.take_staged() {
                    file_store.append(&staged).map_err(|e| {
                        BtcError::Other(format!("failed to persist initial BDK state: {e}"))
                    })?;
                }
                (wallet, Some(file_store))
            }
            None => {
                let mut wallet = Wallet::create(
                    external_descriptor.to_string(),
                    internal_descriptor.to_string(),
                )
                .network(network)
                .create_wallet_no_persist()
                .map_err(|e| BtcError::Other(format!("failed to create BDK wallet: {e}")))?;
                let _ = wallet.take_staged();
                (wallet, None)
            }
        };

        Ok(Self {
            network,
            external_key: Arc::new(external_key),
            internal_key: Arc::new(internal_key),
            inner: Arc::new(Mutex::new(BdkWalletInner { wallet, store })),
        })
    }

    fn lock_inner(&self) -> Result<MutexGuard<'_, BdkWalletInner>, BtcError> {
        self.inner
            .lock()
            .map_err(|_| BtcError::Other("BdkWallet lock poisoned".into()))
    }

    /// Configured Bitcoin [`Network`].
    pub fn network(&self) -> Network {
        self.network
    }

    /// Height of the highest block currently applied to this wallet's local chain.
    pub fn local_tip_height(&self) -> u32 {
        self.inner
            .lock()
            .map(|i| i.wallet.local_chain().tip().height())
            .unwrap_or(0)
    }

    /// Reveals and persists the next unused external P2WPKH address synchronously.
    pub fn new_address(&self) -> Result<Address, BtcError> {
        let mut inner = self.lock_inner()?;
        let info = inner.wallet.reveal_next_address(KeychainKind::External);
        inner.persist()?;
        Ok(info.address)
    }

    /// Applies a confirmed Bitcoin `block` at `height` to this wallet and persists any changes.
    pub fn apply_block(&self, height: u32, block: &Block) -> Result<(), BtcError> {
        let mut inner = self.lock_inner()?;
        inner.wallet.apply_block(block, height).map_err(|e| {
            BtcError::Other(format!("failed to apply block at height {height}: {e}"))
        })?;
        inner.persist()
    }

    /// Syncs all new blocks from a [`SimChain`] into this BDK wallet, returning the new tip height.
    pub fn sync_from_sim(&self, sim: &SimChain) -> Result<u32, BtcError> {
        let current = self.local_tip_height();
        let blocks = sim.blocks_from(current.saturating_add(1));
        for (height, block) in blocks {
            self.apply_block(height, &block)?;
        }
        Ok(self.local_tip_height())
    }

    /// Syncs blocks from Bitcoin Core JSON-RPC (`getblockhash` + `getblock`) into this BDK wallet,
    /// starting at `max(local_tip + 1, start_height.unwrap_or(1))` through the node's current tip.
    pub async fn sync_from_rpc(
        &self,
        rpc: &CoreRpcBackend,
        start_height: Option<u32>,
    ) -> Result<u32, BtcError> {
        let tip = rpc.get_block_count().await?;
        let current = self.local_tip_height();
        let from = match start_height {
            Some(birthday) if current == 0 => birthday.max(1),
            _ => current.saturating_add(1),
        };
        if from > tip {
            return Ok(current);
        }

        // If jumping ahead to a birthday height > 1 on a fresh wallet, connect the block
        // immediately before `from` as a checkpoint so `apply_block` chains cleanly.
        if current == 0 && from > 1 {
            let anchor_h = from - 1;
            let anchor_hash = rpc.get_block_hash(anchor_h).await?;
            let anchor_block = rpc.get_block(&anchor_hash).await?;
            let this = self.clone();
            tokio::task::spawn_blocking(move || -> Result<(), BtcError> {
                let mut inner = this.lock_inner()?;
                let genesis_hash = inner.wallet.local_chain().genesis_hash();
                inner
                    .wallet
                    .apply_block_connected_to(
                        &anchor_block,
                        anchor_h,
                        bdk_wallet::chain::BlockId {
                            height: 0,
                            hash: genesis_hash,
                        },
                    )
                    .map_err(|e| {
                        BtcError::Other(format!(
                            "failed to anchor BDK wallet at height {anchor_h}: {e}"
                        ))
                    })?;
                inner.persist()
            })
            .await
            .map_err(|e| BtcError::Other(format!("BDK anchor task failed: {e}")))??;
        }

        for h in from..=tip {
            let hash = rpc.get_block_hash(h).await?;
            let block = rpc.get_block(&hash).await?;
            let this = self.clone();
            tokio::task::spawn_blocking(move || this.apply_block(h, &block))
                .await
                .map_err(|e| BtcError::Other(format!("BDK apply_block task failed: {e}")))??;
        }
        Ok(self.local_tip_height())
    }

    /// Syncs this BDK wallet against an [`EsploraBackend`] by scanning both external and
    /// internal keychains up to `stop_gap` consecutive unused addresses past the last active
    /// and already-revealed indices, returning the wallet's new local tip height.
    pub async fn sync_from_esplora(
        &self,
        esplora: &EsploraBackend,
        stop_gap: usize,
    ) -> Result<u32, BtcError> {
        let stop_gap = stop_gap.max(1);
        let tip = esplora.tip().await?;

        let (local_tip, revealed_ext, revealed_int) = {
            let inner = self.lock_inner()?;
            (
                inner.wallet.local_chain().tip(),
                inner.wallet.derivation_index(KeychainKind::External),
                inner.wallet.derivation_index(KeychainKind::Internal),
            )
        };

        // Detect any reorg on existing checkpoints above genesis before building the update.
        let mut reorg_blocks: Vec<BlockId> = Vec::new();
        let mut cursor = Some(local_tip);
        while let Some(cp) = cursor {
            let h = cp.height();
            if h == 0 {
                break;
            }
            if h <= tip.height {
                let remote_hash = if h == tip.height {
                    tip.hash
                } else {
                    esplora.get_block_hash(h).await?
                };
                if remote_hash == cp.hash() {
                    break;
                }
                reorg_blocks.push(BlockId {
                    height: h,
                    hash: remote_hash,
                });
            }
            cursor = cp.prev();
        }

        let mut last_active_indices: BTreeMap<KeychainKind, u32> = BTreeMap::new();
        let mut discovered: BTreeMap<Txid, EsploraTxStatus> = BTreeMap::new();

        for (keychain, revealed) in [
            (KeychainKind::External, revealed_ext),
            (KeychainKind::Internal, revealed_int),
        ] {
            let mut index: u32 = 0;
            let mut consecutive_empty: usize = 0;
            loop {
                let addr = {
                    let inner = self.lock_inner()?;
                    inner.wallet.peek_address(keychain, index).address
                };
                let txs = esplora.get_address_txs(&addr).await?;
                if txs.is_empty() {
                    consecutive_empty += 1;
                } else {
                    consecutive_empty = 0;
                    last_active_indices.insert(keychain, index);
                    for tx in txs {
                        discovered
                            .entry(tx.txid)
                            .and_modify(|existing| {
                                if !existing.confirmed && tx.status.confirmed {
                                    *existing = tx.status.clone();
                                }
                            })
                            .or_insert(tx.status);
                    }
                }

                let past_revealed = revealed.is_none_or(|r| index >= r);
                if consecutive_empty >= stop_gap && past_revealed {
                    break;
                }
                if index >= MAX_ESPLORA_SCAN_INDEX {
                    return Err(BtcError::Other(format!(
                        "Esplora address scan exceeded cap ({MAX_ESPLORA_SCAN_INDEX}) on {keychain} keychain"
                    )));
                }
                index = index.checked_add(1).ok_or_else(|| {
                    BtcError::Other(format!("derivation index overflow on {keychain} keychain"))
                })?;
            }
        }

        let known_txids: HashSet<Txid> = {
            let inner = self.lock_inner()?;
            let graph = inner.wallet.tx_graph();
            discovered
                .keys()
                .copied()
                .filter(|txid| graph.get_tx(*txid).is_some())
                .collect()
        };

        let now_unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut tx_update = TxUpdate::<ConfirmationBlockTime>::default();
        let mut confirmed_blocks: BTreeMap<u32, BlockHash> = BTreeMap::new();

        for (txid, status) in &discovered {
            if !known_txids.contains(txid) {
                let Some(tx) = esplora.get_tx_hex(txid).await? else {
                    continue;
                };
                tx_update.txs.push(Arc::new(tx));
            }

            if status.confirmed {
                let (Some(height), Some(hash)) = (status.block_height, status.block_hash) else {
                    return Err(BtcError::Other(format!(
                        "Esplora reported confirmed tx {txid} without block_height/block_hash"
                    )));
                };
                let confirmation_time = status.block_time.unwrap_or(now_unix_secs);
                tx_update.anchors.insert((
                    ConfirmationBlockTime {
                        block_id: BlockId { height, hash },
                        confirmation_time,
                    },
                    *txid,
                ));
                if let Some(prev_hash) = confirmed_blocks.insert(height, hash) {
                    if prev_hash != hash {
                        return Err(BtcError::Other(format!(
                            "Esplora returned conflicting block hashes at height {height} during sync"
                        )));
                    }
                }
            } else {
                tx_update.seen_ats.insert((*txid, now_unix_secs));
            }
        }

        let this = self.clone();
        tokio::task::spawn_blocking(move || -> Result<u32, BtcError> {
            let mut inner = this.lock_inner()?;
            let mut cp = inner.wallet.local_chain().tip();
            let genesis_hash = inner.wallet.local_chain().genesis_hash();

            reorg_blocks.sort_by_key(|b| b.height);
            for block_id in reorg_blocks {
                if block_id.height == 0 {
                    if block_id.hash != genesis_hash {
                        return Err(BtcError::Other(format!(
                            "Esplora genesis hash {} does not match wallet genesis {}",
                            block_id.hash, genesis_hash
                        )));
                    }
                    continue;
                }
                cp = cp.insert(block_id);
            }

            for (height, hash) in confirmed_blocks {
                if height == 0 {
                    if hash != genesis_hash {
                        return Err(BtcError::Other(format!(
                            "Esplora genesis hash {hash} does not match wallet genesis {genesis_hash}"
                        )));
                    }
                    continue;
                }
                if height == tip.height && hash != tip.hash {
                    return Err(BtcError::Other(
                        "chain reorganized during Esplora sync; retry".into(),
                    ));
                }
                cp = cp.insert(BlockId { height, hash });
            }

            if tip.height == 0 {
                if tip.hash != genesis_hash {
                    return Err(BtcError::Other(format!(
                        "Esplora genesis hash {} does not match wallet genesis {}",
                        tip.hash, genesis_hash
                    )));
                }
            } else {
                cp = cp.insert(BlockId {
                    height: tip.height,
                    hash: tip.hash,
                });
            }

            let update = Update {
                last_active_indices,
                tx_update,
                chain: Some(cp),
            };
            inner.wallet.apply_update(update).map_err(|e| {
                BtcError::Other(format!("failed to apply Esplora wallet update: {e}"))
            })?;
            inner.persist()?;
            Ok(inner.wallet.local_chain().tip().height())
        })
        .await
        .map_err(|e| BtcError::Other(format!("BDK Esplora apply_update task failed: {e}")))?
    }

    fn key_for_keychain(&self, keychain: KeychainKind) -> &WpkhKeyMaterial {
        match keychain {
            KeychainKind::External => &self.external_key,
            KeychainKind::Internal => &self.internal_key,
        }
    }

    fn list_unspent_sync(&self, min_conf: u32) -> Result<Vec<WalletUtxo>, BtcError> {
        let inner = self.lock_inner()?;
        let tip_height = inner.wallet.local_chain().tip().height();
        let mut out = Vec::new();

        for utxo in inner.wallet.list_unspent() {
            let confirmations = match utxo.chain_position {
                ChainPosition::Confirmed { anchor, .. } => tip_height
                    .saturating_sub(anchor.block_id.height)
                    .saturating_add(1),
                ChainPosition::Unconfirmed { .. } => 0,
            };
            if confirmations < min_conf {
                continue;
            }
            let pubkey = self
                .key_for_keychain(utxo.keychain)
                .derive_keypair(utxo.derivation_index, Some(&utxo.txout.script_pubkey))
                .ok()
                .map(|(_, pk)| pk);

            out.push(WalletUtxo {
                outpoint: utxo.outpoint,
                amount_sat: utxo.txout.value.to_sat(),
                script_pubkey: utxo.txout.script_pubkey,
                confirmations,
                pubkey,
            });
        }

        Ok(out)
    }

    fn secret_key_for_outpoint_sync(
        &self,
        outpoint: OutPoint,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, BtcError> {
        let found = {
            let inner = self.lock_inner()?;
            inner.wallet.get_utxo(outpoint)
        };
        let Some(utxo) = found else {
            return Ok(None);
        };
        let (sk, _) = self
            .key_for_keychain(utxo.keychain)
            .derive_keypair(utxo.derivation_index, Some(&utxo.txout.script_pubkey))?;
        Ok(Some(Zeroizing::new(sk.secret_bytes())))
    }

    fn sign_psbt_inputs_sync(
        &self,
        psbt: &Psbt,
        inputs_to_sign: &[OutPoint],
    ) -> Result<Psbt, BtcError> {
        let allowed: HashSet<OutPoint> = inputs_to_sign.iter().copied().collect();
        let mut signed = psbt.clone();
        if signed.inputs.len() != signed.unsigned_tx.input.len() {
            return Err(BtcError::Psbt("PSBT input metadata length mismatch".into()));
        }

        // Resolve wallet ownership for every input under the lock, refusing any unapproved
        // wallet-owned input before signing anything.
        let mut to_sign: Vec<(usize, KeychainKind, u32, bdk_wallet::bitcoin::TxOut)> = Vec::new();
        {
            let inner = self.lock_inner()?;
            for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
                let op = txin.previous_output;
                let owned = if let Some(utxo) = inner.wallet.get_utxo(op) {
                    Some((utxo.keychain, utxo.derivation_index, utxo.txout))
                } else {
                    let prevout = signed.inputs[idx].witness_utxo.clone().or_else(|| {
                        signed.inputs[idx]
                            .non_witness_utxo
                            .as_ref()
                            .filter(|tx| tx.compute_txid() == op.txid)
                            .and_then(|tx| tx.output.get(op.vout as usize).cloned())
                    });
                    prevout.and_then(|txout| {
                        inner
                            .wallet
                            .derivation_of_spk(txout.script_pubkey.clone())
                            .map(|(kc, index)| (kc, index, txout))
                    })
                };

                let Some((keychain, derivation_index, prevout)) = owned else {
                    continue;
                };

                if !allowed.contains(&op) {
                    return Err(BtcError::Signing(format!(
                        "refusing to sign unapproved wallet input {op}"
                    )));
                }
                to_sign.push((idx, keychain, derivation_index, prevout));
            }
        }

        let mut sighash_cache = SighashCache::new(&psbt.unsigned_tx);

        for (idx, keychain, derivation_index, prevout) in to_sign {
            let (sk, compressed_pk) = self
                .key_for_keychain(keychain)
                .derive_keypair(derivation_index, Some(&prevout.script_pubkey))?;
            sign_p2wpkh_psbt_input(
                &mut signed,
                &mut sighash_cache,
                idx,
                prevout,
                &sk,
                compressed_pk,
            )?;
        }

        Ok(signed)
    }
}

impl BitcoinWallet for BdkWallet {
    fn list_unspent(&self, min_conf: u32) -> BoxFuture<'_, Result<Vec<WalletUtxo>, BtcError>> {
        let this = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || this.list_unspent_sync(min_conf))
                .await
                .map_err(|e| BtcError::Other(format!("BDK list_unspent task failed: {e}")))?
        })
    }

    fn fresh_address(&self) -> BoxFuture<'_, Result<Address, BtcError>> {
        let this = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || this.new_address())
                .await
                .map_err(|e| BtcError::Other(format!("BDK fresh_address task failed: {e}")))?
        })
    }

    fn sign_psbt_inputs(
        &self,
        psbt: &Psbt,
        inputs_to_sign: &[OutPoint],
    ) -> BoxFuture<'_, Result<Psbt, BtcError>> {
        let this = self.clone();
        let psbt = psbt.clone();
        let allowed = inputs_to_sign.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || this.sign_psbt_inputs_sync(&psbt, &allowed))
                .await
                .map_err(|e| BtcError::Other(format!("BDK sign_psbt_inputs task failed: {e}")))?
        })
    }

    fn secret_key_for_outpoint(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<[u8; 32]>>, BtcError>> {
        let this = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || this.secret_key_for_outpoint_sync(outpoint))
                .await
                .map_err(|e| BtcError::Other(format!("BDK secret_key task failed: {e}")))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{finalize_p2wpkh_psbt, ChainSource, SplitBackend};
    use bdk_wallet::bitcoin::psbt::PsbtSighashType;
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;
    use bdk_wallet::bitcoin::sighash::EcdsaSighashType;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, Sequence, Transaction, TxIn, TxOut, Witness};
    use licash::spend::ChainProfile;

    #[tokio::test]
    async fn bdk_wallet_persists_syncs_exports_podle_key_and_enforces_input_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bdk.store");

        let (ext, int) = BdkWallet::generate_descriptors(Network::Regtest).unwrap();
        let bdk = BdkWallet::open(Network::Regtest, &ext, &int, Some(&db_path)).unwrap();

        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let addr1 = bdk.fresh_address().await.unwrap();
        let addr2 = bdk.fresh_address().await.unwrap();
        assert_ne!(addr1, addr2);

        let op1 = sim.fund_address(&addr1, 100_000).unwrap();
        let op2 = sim.fund_address(&addr2, 200_000).unwrap();
        bdk.sync_from_sim(&sim).unwrap();

        let unspent = bdk.list_unspent(1).await.unwrap();
        assert_eq!(unspent.len(), 2);

        // Secret key export for PoDLE matches the UTXO scriptPubKey.
        let sk_bytes = bdk
            .secret_key_for_outpoint(op1)
            .await
            .unwrap()
            .expect("BDK wallet exports secret key for owned UTXO");
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&*sk_bytes).unwrap();
        let pk = CompressedPublicKey(SecpPublicKey::from_secret_key(&secp, &sk));
        assert_eq!(
            ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()),
            addr1.script_pubkey()
        );

        // Reload from disk and verify UTXOs + addresses persist.
        drop(bdk);
        let reloaded = BdkWallet::open(Network::Regtest, &ext, &int, Some(&db_path)).unwrap();
        assert_eq!(reloaded.list_unspent(1).await.unwrap().len(), 2);

        // Attempt to sign a PSBT containing both op1 and op2 while only approving op1 -> MUST fail.
        let recipient = reloaded.fresh_address().await.unwrap();
        let unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: op1,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                },
                TxIn {
                    previous_output: op2,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(298_500),
                script_pubkey: recipient.script_pubkey(),
            }],
        };
        let psbt = Psbt::from_unsigned_tx(unsigned).unwrap();

        let err = reloaded.sign_psbt_inputs(&psbt, &[op1]).await.unwrap_err();
        assert!(
            matches!(err, BtcError::Signing(_)),
            "unexpected error: {err}"
        );

        // Approving both inputs succeeds and broadcasts cleanly on SimChain via SplitBackend!
        let split = SplitBackend::new(sim.clone(), reloaded);
        let signed = split.sign_psbt_inputs(&psbt, &[op1, op2]).await.unwrap();
        let final_tx = finalize_p2wpkh_psbt(&signed).unwrap();
        split.broadcast(&final_tx).await.unwrap();
        sim.mine(1);
        split.wallet().sync_from_sim(&sim).unwrap();

        let after = split.list_unspent(1).await.unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].amount_sat, 298_500);
    }

    #[test]
    fn bdk_wallet_rejects_non_wpkh_and_watch_only_descriptors() {
        let dir = tempfile::tempdir().unwrap();
        let (ext, int) = BdkWallet::generate_descriptors(Network::Regtest).unwrap();

        // Non-wpkh (pkh) rejected.
        let pkh = ext.replacen("wpkh(", "pkh(", 1);
        assert!(BdkWallet::open(Network::Regtest, &pkh, &int, None).is_err());

        // Watch-only descriptor without private key rejected.
        let watch_only = "wpkh(tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwbptoa6o7Uck6h2a3a5B2W9cK6B5X3L7tR6B4qS2R7a2H5mE3gN5uJ7F8bY3Z2wH8gV9A1/84'/1'/0'/0/*)";
        assert!(BdkWallet::open(
            Network::Regtest,
            watch_only,
            &int,
            Some(&dir.path().join("w"))
        )
        .is_err());
    }

    #[tokio::test]
    async fn bdk_wallet_refuses_non_sighash_all_inputs() {
        let (ext, int) = BdkWallet::generate_descriptors(Network::Regtest).unwrap();
        let bdk = BdkWallet::open(Network::Regtest, &ext, &int, None).unwrap();

        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let addr = bdk.fresh_address().await.unwrap();
        let recipient = bdk.fresh_address().await.unwrap();
        let op = sim.fund_address(&addr, 100_000).unwrap();
        bdk.sync_from_sim(&sim).unwrap();

        let unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: recipient.script_pubkey(),
            }],
        };

        for bad_ty in [
            EcdsaSighashType::NonePlusAnyoneCanPay,
            EcdsaSighashType::Single,
            EcdsaSighashType::SinglePlusAnyoneCanPay,
            EcdsaSighashType::AllPlusAnyoneCanPay,
        ] {
            let mut psbt = Psbt::from_unsigned_tx(unsigned.clone()).unwrap();
            psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(bad_ty));
            let err = bdk.sign_psbt_inputs(&psbt, &[op]).await.unwrap_err();
            assert!(
                matches!(err, BtcError::Signing(_)),
                "expected Signing error for {bad_ty:?}, got: {err}"
            );
        }

        // Explicit SIGHASH_ALL is still accepted.
        let mut ok_psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        ok_psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(EcdsaSighashType::All));
        let signed = bdk.sign_psbt_inputs(&ok_psbt, &[op]).await.unwrap();
        assert_eq!(signed.inputs[0].partial_sigs.len(), 1);
    }

    #[tokio::test]
    async fn bdk_wallet_sync_from_esplora_and_split_backend_e2e() {
        use bitcoin::consensus;
        use serde_json::json;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("esplora_bdk.store");

        let (ext, int) = BdkWallet::generate_descriptors(Network::Regtest).unwrap();

        // Use a helper wallet on SimChain to build realistic funded & spend transactions
        // paying external index 0 and then spending to internal change index 0.
        let builder_wallet = BdkWallet::open(Network::Regtest, &ext, &int, None).unwrap();
        let ext0 = builder_wallet.fresh_address().await.unwrap();
        let int0 = {
            let inner = builder_wallet.inner.lock().unwrap();
            inner.wallet.peek_address(KeychainKind::Internal, 0).address
        };

        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let third_party = sim.new_wallet("third_party").new_address();

        // Block 1: fund ext0 with 100_000 sats.
        let fund_op = sim.fund_address(&ext0, 100_000).unwrap();
        builder_wallet.sync_from_sim(&sim).unwrap();

        // Build and sign a spend of fund_op -> 60_000 sats change to int0 + 38_500 to third_party.
        let spend_unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: fund_op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(60_000),
                    script_pubkey: int0.script_pubkey(),
                },
                TxOut {
                    value: Amount::from_sat(38_500),
                    script_pubkey: third_party.script_pubkey(),
                },
            ],
        };
        let spend_psbt = Psbt::from_unsigned_tx(spend_unsigned).unwrap();
        let spend_signed = builder_wallet
            .sign_psbt_inputs(&spend_psbt, &[fund_op])
            .await
            .unwrap();
        let spend_tx = finalize_p2wpkh_psbt(&spend_signed).unwrap();
        let spend_txid = sim.broadcast(&spend_tx).unwrap();
        // Block 2 confirms spend_tx; Block 3 gives it 2 confirmations.
        sim.mine(2);

        let blocks = sim.blocks_from(0);
        assert_eq!(blocks.len(), 4);
        let block1_hash = blocks[1].1.block_hash();
        let block2_hash = blocks[2].1.block_hash();
        let block3_hash = blocks[3].1.block_hash();

        let fund_tx = blocks[1]
            .1
            .txdata
            .iter()
            .find(|t| t.compute_txid() == fund_op.txid)
            .unwrap()
            .clone();
        let fund_tx_hex = consensus::encode::serialize_hex(&fund_tx);
        let spend_tx_hex = consensus::encode::serialize_hex(&spend_tx);

        let fund_tx_json = json!({
            "txid": fund_op.txid.to_string(),
            "status": {
                "confirmed": true,
                "block_height": 1,
                "block_hash": block1_hash.to_string(),
                "block_time": blocks[1].1.header.time as u64
            }
        });
        let spend_tx_json = json!({
            "txid": spend_txid.to_string(),
            "status": {
                "confirmed": true,
                "block_height": 2,
                "block_hash": block2_hash.to_string(),
                "block_time": blocks[2].1.header.time as u64
            }
        });

        let ext0_str = ext0.to_string();
        let int0_str = int0.to_string();
        let ext0_txs = serde_json::to_string(&vec![spend_tx_json.clone(), fund_tx_json]).unwrap();
        let int0_txs = serde_json::to_string(&vec![spend_tx_json]).unwrap();
        let broadcast_seen: Arc<Mutex<Vec<Txid>>> = Arc::new(Mutex::new(Vec::new()));
        let broadcast_seen_srv = broadcast_seen.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let blocks = blocks.clone();
                let ext0_str = ext0_str.clone();
                let int0_str = int0_str.clone();
                let ext0_txs = ext0_txs.clone();
                let int0_txs = int0_txs.clone();
                let fund_tx_hex = fund_tx_hex.clone();
                let spend_tx_hex = spend_tx_hex.clone();
                let broadcast_seen_srv = broadcast_seen_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 262_144];
                    let mut filled = 0usize;
                    let header_end;
                    loop {
                        let n = stream.read(&mut buf[filled..]).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        filled += n;
                        if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let headers_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let req_line = headers_str.lines().next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let content_len = headers_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    while filled < header_end + content_len {
                        let n = stream.read(&mut buf[filled..]).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        filled += n;
                    }
                    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len])
                        .to_string();

                    let (status, ct, resp_body) = match (method, path) {
                        ("GET", "/blocks/tip/hash") => (200, "text/plain", block3_hash.to_string()),
                        ("GET", p) if p == format!("/block/{block3_hash}") => (
                            200,
                            "application/json",
                            json!({ "id": block3_hash.to_string(), "height": 3 }).to_string(),
                        ),
                        ("GET", p) if p.starts_with("/block-height/") => {
                            let h: usize = p.trim_start_matches("/block-height/").parse().unwrap();
                            (200, "text/plain", blocks[h].1.block_hash().to_string())
                        }
                        ("GET", p) if p == format!("/address/{ext0_str}/txs") => {
                            (200, "application/json", ext0_txs)
                        }
                        ("GET", p) if p == format!("/address/{int0_str}/txs") => {
                            (200, "application/json", int0_txs)
                        }
                        ("GET", p) if p.starts_with("/address/") && p.ends_with("/txs") => {
                            (200, "application/json", "[]".to_string())
                        }
                        ("GET", p) if p == format!("/tx/{}/hex", fund_op.txid) => {
                            (200, "text/plain", fund_tx_hex)
                        }
                        ("GET", p) if p == format!("/tx/{spend_txid}/hex") => {
                            (200, "text/plain", spend_tx_hex)
                        }
                        ("POST", "/tx") => {
                            let raw = hex::decode(body.trim()).unwrap();
                            let tx: Transaction = consensus::deserialize(&raw).unwrap();
                            let txid = tx.compute_txid();
                            broadcast_seen_srv.lock().unwrap().push(txid);
                            (200, "text/plain", txid.to_string())
                        }
                        other => panic!("unexpected Esplora request: {other:?}"),
                    };

                    let status_text = if status == 200 { "OK" } else { "Not Found" };
                    let http = format!(
                        "HTTP/1.1 {status} {status_text}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                    let _ = stream.write_all(resp_body.as_bytes()).await;
                });
            }
        });

        let esplora = EsploraBackend::new(
            &format!("http://{addr}"),
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();

        // Open a brand-new persisted wallet with zero prior chain state and sync from Esplora.
        let fresh_bdk = BdkWallet::open(Network::Regtest, &ext, &int, Some(&db_path)).unwrap();
        assert_eq!(fresh_bdk.local_tip_height(), 0);

        let synced_height = fresh_bdk.sync_from_esplora(&esplora, 5).await.unwrap();
        assert_eq!(synced_height, 3);
        assert_eq!(fresh_bdk.local_tip_height(), 3);

        // Only the unspent internal change output (60_000 sats, 2 confs) should be listed.
        let utxos = fresh_bdk.list_unspent(1).await.unwrap();
        assert_eq!(utxos.len(), 1);
        let change_op = OutPoint::new(spend_txid, 0);
        assert_eq!(utxos[0].outpoint, change_op);
        assert_eq!(utxos[0].amount_sat, 60_000);
        assert_eq!(utxos[0].confirmations, 2);
        assert_eq!(utxos[0].script_pubkey, int0.script_pubkey());

        // PoDLE secret key export works for the discovered internal change UTXO.
        let sk_bytes = fresh_bdk
            .secret_key_for_outpoint(change_op)
            .await
            .unwrap()
            .expect("secret key available for discovered change UTXO");
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&*sk_bytes).unwrap();
        let pk = CompressedPublicKey(SecpPublicKey::from_secret_key(&secp, &sk));
        assert_eq!(
            ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()),
            int0.script_pubkey()
        );

        // Re-syncing an already-synced wallet is idempotent.
        assert_eq!(fresh_bdk.sync_from_esplora(&esplora, 5).await.unwrap(), 3);

        // Reload from disk and verify SplitBackend::new(esplora, bdk_wallet) signs & broadcasts E2E.
        drop(fresh_bdk);
        let reloaded = BdkWallet::open(Network::Regtest, &ext, &int, Some(&db_path)).unwrap();
        assert_eq!(reloaded.local_tip_height(), 3);

        let split = SplitBackend::new(esplora, reloaded);
        let next_dest = split.fresh_address().await.unwrap();
        let final_unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: change_op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(59_000),
                script_pubkey: next_dest.script_pubkey(),
            }],
        };
        let psbt = Psbt::from_unsigned_tx(final_unsigned).unwrap();
        let signed = split.sign_psbt_inputs(&psbt, &[change_op]).await.unwrap();
        let final_tx = finalize_p2wpkh_psbt(&signed).unwrap();
        let broadcasted_txid = split.broadcast(&final_tx).await.unwrap();
        assert_eq!(broadcasted_txid, final_tx.compute_txid());
        assert_eq!(
            broadcast_seen.lock().unwrap().as_slice(),
            &[broadcasted_txid]
        );
    }

    #[tokio::test]
    async fn bdk_wallet_rejects_hardened_wildcard_and_sets_0600_perms() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("perms.bdk.store");

        let (ext, int) = BdkWallet::generate_descriptors(Network::Regtest).unwrap();
        let ext_h = ext.replace("/*)", "/*')");
        let int_h = int.replace("/*)", "/*')");
        let err = BdkWallet::open(Network::Regtest, &ext_h, &int_h, None).unwrap_err();
        assert!(
            err.to_string().contains("hardened wildcard"),
            "expected hardened wildcard rejection, got: {err}"
        );

        let _bdk = BdkWallet::open(Network::Regtest, &ext, &int, Some(&db_path)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
