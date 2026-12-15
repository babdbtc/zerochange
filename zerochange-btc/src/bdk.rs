//! BDK (`bdk_wallet`) P2WPKH descriptor wallet implementing [`BitcoinWallet`].
//!
//! Pairs cleanly with any [`ChainSource`] (such as [`CoreRpcBackend`] or [`SimChain`]) via
//! [`crate::SplitBackend`], enabling full Taker PoDLE anti-snooping proofs (real secp256k1
//! secret-key derivation) without requiring Bitcoin Core wallet RPC key export.

use std::collections::HashSet;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpriv};
use bdk_wallet::bitcoin::psbt::PsbtSighashType;
use bdk_wallet::bitcoin::secp256k1::{Message, PublicKey as SecpPublicKey, Secp256k1, SecretKey};
use bdk_wallet::bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bdk_wallet::bitcoin::{
    Address, Block, CompressedPublicKey, Network, OutPoint, Psbt, PublicKey, ScriptBuf,
};
use bdk_wallet::chain::{ChainPosition, Merge};
use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::file_store::Store as FileStore;
use bdk_wallet::keys::DescriptorSecretKey;
use bdk_wallet::miniscript::Descriptor;
use bdk_wallet::{ChangeSet, KeychainKind, Wallet};
use bitcoin::hashes::Hash as _;
use rand::RngCore as _;

use crate::{BitcoinWallet, BoxFuture, BtcError, CoreRpcBackend, SimChain, WalletUtxo};

const BDK_STORE_MAGIC: &[u8] = b"zerochange-bdk-v1";

/// Validated P2WPKH signing key material extracted from a descriptor at open time.
#[derive(Clone)]
enum WpkhKeyMaterial {
    Single(SecretKey),
    XPrv {
        xkey: Xpriv,
        base_path: bdk_wallet::bitcoin::bip32::DerivationPath,
        is_wildcard: bool,
    },
}

impl WpkhKeyMaterial {
    fn from_descriptor(
        desc_str: &str,
        network: Network,
    ) -> Result<(Self, bdk_wallet::descriptor::ExtendedDescriptor, bdk_wallet::keys::KeyMap), BtcError>
    {
        let secp = Secp256k1::new();
        let (extended, keymap) = desc_str
            .into_wallet_descriptor(&secp, network)
            .map_err(|e| BtcError::Other(format!("invalid BDK descriptor: {e}")))?;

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
            DescriptorSecretKey::XPrv(x) => WpkhKeyMaterial::XPrv {
                xkey: x.xkey,
                base_path: x.derivation_path.clone(),
                is_wildcard: x.wildcard != bdk_wallet::miniscript::descriptor::Wildcard::None,
            },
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
        let secp = Secp256k1::new();
        let sk = match self {
            Self::Single(sk) => *sk,
            Self::XPrv {
                xkey,
                base_path,
                is_wildcard,
            } => {
                let mut derived = xkey
                    .derive_priv(&secp, base_path)
                    .map_err(|e| BtcError::Signing(format!("BIP32 derivation failed: {e}")))?;
                if *is_wildcard {
                    let child = ChildNumber::from_normal_idx(index).map_err(|e| {
                        BtcError::Signing(format!("invalid child index {index}: {e}"))
                    })?;
                    derived = derived
                        .derive_priv(&secp, &[child])
                        .map_err(|e| BtcError::Signing(format!("BIP32 child derivation failed: {e}")))?;
                }
                derived.private_key
            }
        };

        let pk = CompressedPublicKey(SecpPublicKey::from_secret_key(&secp, &sk));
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
        let xprv = Xpriv::new_master(network, &seed)
            .map_err(|e| BtcError::Other(format!("failed to derive master xprv: {e}")))?;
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

                let mut wallet = match changeset {
                    Some(cs) if !cs.is_empty() => Wallet::load()
                        .descriptor(KeychainKind::External, Some(external_descriptor.to_string()))
                        .descriptor(KeychainKind::Internal, Some(internal_descriptor.to_string()))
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

    /// Configured Bitcoin [`Network`].
    pub fn network(&self) -> Network {
        self.network
    }

    /// Height of the highest block currently applied to this wallet's local chain.
    pub fn local_tip_height(&self) -> u32 {
        self.inner
            .lock()
            .expect("BdkWallet lock poisoned")
            .wallet
            .local_chain()
            .tip()
            .height()
    }

    /// Reveals and persists the next unused external P2WPKH address synchronously.
    pub fn new_address(&self) -> Result<Address, BtcError> {
        let mut inner = self.inner.lock().expect("BdkWallet lock poisoned");
        let info = inner.wallet.reveal_next_address(KeychainKind::External);
        inner.persist()?;
        Ok(info.address)
    }

    /// Applies a confirmed Bitcoin `block` at `height` to this wallet and persists any changes.
    pub fn apply_block(&self, height: u32, block: &Block) -> Result<(), BtcError> {
        let mut inner = self.inner.lock().expect("BdkWallet lock poisoned");
        inner
            .wallet
            .apply_block(block, height)
            .map_err(|e| BtcError::Other(format!("failed to apply block at height {height}: {e}")))?;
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
            let mut inner = self.inner.lock().expect("BdkWallet lock poisoned");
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
                    BtcError::Other(format!("failed to anchor BDK wallet at height {anchor_h}: {e}"))
                })?;
            inner.persist()?;
        }

        for h in from..=tip {
            let hash = rpc.get_block_hash(h).await?;
            let block = rpc.get_block(&hash).await?;
            self.apply_block(h, &block)?;
        }
        Ok(self.local_tip_height())
    }

    fn key_for_keychain(&self, keychain: KeychainKind) -> &WpkhKeyMaterial {
        match keychain {
            KeychainKind::External => &self.external_key,
            KeychainKind::Internal => &self.internal_key,
        }
    }

    fn list_unspent_sync(&self, min_conf: u32) -> Result<Vec<WalletUtxo>, BtcError> {
        let inner = self.inner.lock().expect("BdkWallet lock poisoned");
        let tip_height = inner.wallet.local_chain().tip().height();
        let mut out = Vec::new();

        for utxo in inner.wallet.list_unspent() {
            let confirmations = match utxo.chain_position {
                ChainPosition::Confirmed { anchor, .. } => {
                    tip_height.saturating_sub(anchor.block_id.height) + 1
                }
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

    fn secret_key_for_outpoint_sync(&self, outpoint: OutPoint) -> Result<Option<[u8; 32]>, BtcError> {
        let found = {
            let inner = self.inner.lock().expect("BdkWallet lock poisoned");
            inner.wallet.get_utxo(outpoint)
        };
        let Some(utxo) = found else {
            return Ok(None);
        };
        let (sk, _) = self
            .key_for_keychain(utxo.keychain)
            .derive_keypair(utxo.derivation_index, Some(&utxo.txout.script_pubkey))?;
        Ok(Some(sk.secret_bytes()))
    }

    fn sign_psbt_inputs_sync(
        &self,
        psbt: &Psbt,
        inputs_to_sign: &[OutPoint],
    ) -> Result<Psbt, BtcError> {
        let allowed: HashSet<OutPoint> = inputs_to_sign.iter().copied().collect();
        let mut signed = psbt.clone();
        if signed.inputs.len() != signed.unsigned_tx.input.len() {
            return Err(BtcError::Psbt(
                "PSBT input metadata length mismatch".into(),
            ));
        }

        // Resolve wallet ownership for every input under the lock, refusing any unapproved
        // wallet-owned input before signing anything.
        let mut to_sign: Vec<(usize, KeychainKind, u32, bdk_wallet::bitcoin::TxOut)> = Vec::new();
        {
            let inner = self.inner.lock().expect("BdkWallet lock poisoned");
            for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
                let op = txin.previous_output;
                let owned = if let Some(utxo) = inner.wallet.get_utxo(op) {
                    Some((utxo.keychain, utxo.derivation_index, utxo.txout))
                } else {
                    let prevout = signed.inputs[idx].witness_utxo.clone().or_else(|| {
                        signed.inputs[idx]
                            .non_witness_utxo
                            .as_ref()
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

        let secp = Secp256k1::signing_only();
        let mut sighash_cache = SighashCache::new(&psbt.unsigned_tx);

        for (idx, keychain, derivation_index, prevout) in to_sign {
            if !prevout.script_pubkey.is_p2wpkh() {
                return Err(BtcError::Signing(format!(
                    "input {idx} owned script is not P2WPKH"
                )));
            }
            let (sk, compressed_pk) = self
                .key_for_keychain(keychain)
                .derive_keypair(derivation_index, Some(&prevout.script_pubkey))?;

            if let Some(ty) = signed.inputs[idx].sighash_type {
                if ty != PsbtSighashType::from(EcdsaSighashType::All) {
                    return Err(BtcError::Signing(format!(
                        "refusing to sign input {idx} with non-SIGHASH_ALL sighash type {ty}"
                    )));
                }
            }
            let sighash_type = EcdsaSighashType::All;

            let sighash = sighash_cache
                .p2wpkh_signature_hash(idx, &prevout.script_pubkey, prevout.value, sighash_type)
                .map_err(|e| BtcError::Signing(format!("input {idx} sighash error: {e}")))?;
            let msg = Message::from_digest(sighash.to_byte_array());
            let sig = secp.sign_ecdsa(&msg, &sk);
            let ecdsa_sig = bdk_wallet::bitcoin::ecdsa::Signature {
                signature: sig,
                sighash_type,
            };

            signed.inputs[idx]
                .partial_sigs
                .insert(PublicKey::from(compressed_pk), ecdsa_sig);
            if signed.inputs[idx].witness_utxo.is_none() {
                signed.inputs[idx].witness_utxo = Some(prevout);
            }
        }

        Ok(signed)
    }
}

impl BitcoinWallet for BdkWallet {
    fn list_unspent(&self, min_conf: u32) -> BoxFuture<'_, Result<Vec<WalletUtxo>, BtcError>> {
        Box::pin(async move { self.list_unspent_sync(min_conf) })
    }

    fn fresh_address(&self) -> BoxFuture<'_, Result<Address, BtcError>> {
        Box::pin(async move { self.new_address() })
    }

    fn sign_psbt_inputs(
        &self,
        psbt: &Psbt,
        inputs_to_sign: &[OutPoint],
    ) -> BoxFuture<'_, Result<Psbt, BtcError>> {
        let psbt = psbt.clone();
        let allowed = inputs_to_sign.to_vec();
        Box::pin(async move { self.sign_psbt_inputs_sync(&psbt, &allowed) })
    }

    fn secret_key_for_outpoint(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<[u8; 32]>, BtcError>> {
        Box::pin(async move { self.secret_key_for_outpoint_sync(outpoint) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{finalize_p2wpkh_psbt, ChainSource, SplitBackend};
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
        let sk = SecretKey::from_slice(&sk_bytes).unwrap();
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
        assert!(matches!(err, BtcError::Signing(_)), "unexpected error: {err}");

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
        assert!(
            BdkWallet::open(Network::Regtest, watch_only, &int, Some(&dir.path().join("w"))).is_err()
        );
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
}
