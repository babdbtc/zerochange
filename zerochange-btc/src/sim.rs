//! In-memory regtest chain simulator and secp256k1 P2WPKH wallet implementing
//! [`ChainSource`] and [`BitcoinWallet`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash as _;
use bitcoin::pow::CompactTarget;
use bitcoin::psbt::PsbtSighashType;
use bitcoin::secp256k1::{Message, PublicKey as SecpPublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{
    consensus, transaction, Address, Amount, Block, CompressedPublicKey, Network, OutPoint, Psbt,
    PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut, Txid, Witness,
};
use licash::chain::Checkpoint;
use licash::spend::ChainProfile;
use rand::RngCore as _;

use crate::{BitcoinWallet, BtcError, ChainSource, ChainTip, WalletUtxo};

const REGTEST_BITS: u32 = 0x207f_ffff;
const BLOCK_INTERVAL_SECS: u32 = 600;

fn network_for_profile(profile: ChainProfile) -> Network {
    match profile {
        ChainProfile::Core30Mainnet => Network::Bitcoin,
        ChainProfile::Core30DefaultRegtest => Network::Regtest,
        ChainProfile::Core30Signet | ChainProfile::Mutinynet => Network::Signet,
    }
}

#[derive(Clone, Debug)]
struct ConfirmedUtxo {
    txout: TxOut,
    height: u32,
}

struct SimChainState {
    profile: ChainProfile,
    network: Network,
    blocks: Vec<Block>,
    /// Unspent confirmed UTXOs indexed by outpoint.
    utxos: BTreeMap<OutPoint, ConfirmedUtxo>,
    /// All outpoints spent in confirmed blocks (to distinguish double-spends from unknown UTXOs).
    spent_outpoints: HashSet<OutPoint>,
    /// Unconfirmed transactions currently in the mempool, in broadcast order.
    mempool: Vec<Transaction>,
    /// Outpoints spent by transactions currently in the mempool.
    mempool_spent: HashSet<OutPoint>,
    /// Unconfirmed outputs created by transactions currently in the mempool.
    mempool_utxos: BTreeMap<OutPoint, TxOut>,
    /// Monotonic counter included in coinbase outputs to guarantee unique coinbase txids.
    mined_seq: u32,
    /// Simulated conservative confirmation feerate in sat/vB (always >= 1).
    feerate_sat_per_vb: u64,
}

/// Thread-safe in-memory regtest chain simulator producing real valid Bitcoin blocks.
#[derive(Clone)]
pub struct SimChain {
    state: Arc<Mutex<SimChainState>>,
}

impl std::fmt::Debug for SimChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().expect("SimChain lock poisoned");
        f.debug_struct("SimChain")
            .field("profile", &state.profile)
            .field("network", &state.network)
            .field("height", &(state.blocks.len().saturating_sub(1)))
            .field("utxos", &state.utxos.len())
            .field("mempool", &state.mempool.len())
            .finish()
    }
}

impl SimChain {
    /// Create a new simulated chain initialized at genesis (height 0) for `profile`.
    pub fn new(profile: ChainProfile) -> Self {
        let network = network_for_profile(profile);
        let genesis = bitcoin::constants::genesis_block(network);
        Self {
            state: Arc::new(Mutex::new(SimChainState {
                profile,
                network,
                blocks: vec![genesis],
                utxos: BTreeMap::new(),
                spent_outpoints: HashSet::new(),
                mempool: Vec::new(),
                mempool_spent: HashSet::new(),
                mempool_utxos: BTreeMap::new(),
                mined_seq: 0,
                feerate_sat_per_vb: 2,
            })),
        }
    }

    /// Configured Licash [`ChainProfile`].
    pub fn profile(&self) -> ChainProfile {
        self.state.lock().expect("SimChain lock poisoned").profile
    }

    /// Bitcoin [`Network`] matching this chain's profile.
    pub fn network(&self) -> Network {
        self.state.lock().expect("SimChain lock poisoned").network
    }

    /// Create a new P2WPKH wallet attached to this simulated chain.
    pub fn new_wallet(&self, name: &str) -> SimWallet {
        SimWallet {
            name: name.to_string(),
            chain: self.clone(),
            state: Arc::new(Mutex::new(SimWalletState {
                keys_by_script: HashMap::new(),
            })),
        }
    }

    /// Current chain tip (height and block hash).
    pub fn tip(&self) -> ChainTip {
        let state = self.state.lock().expect("SimChain lock poisoned");
        let height = (state.blocks.len() - 1) as u32;
        let hash = state
            .blocks
            .last()
            .expect("chain always has genesis")
            .block_hash();
        ChainTip { height, hash }
    }

    /// Number of transactions currently in the mempool.
    pub fn mempool_len(&self) -> usize {
        self.state
            .lock()
            .expect("SimChain lock poisoned")
            .mempool
            .len()
    }

    /// Set the simulated conservative confirmation feerate in sat/vB (clamped to at least 1).
    pub fn set_feerate_sat_per_vb(&self, sat_per_vb: u64) {
        self.state
            .lock()
            .expect("SimChain lock poisoned")
            .feerate_sat_per_vb = sat_per_vb.max(1);
    }

    /// Look up an unspent `TxOut` in the confirmed UTXO set or mempool.
    pub fn get_txout(&self, outpoint: OutPoint) -> Option<TxOut> {
        let state = self.state.lock().expect("SimChain lock poisoned");
        if state.mempool_spent.contains(&outpoint) {
            return None;
        }
        if let Some(u) = state.utxos.get(&outpoint) {
            return Some(u.txout.clone());
        }
        state.mempool_utxos.get(&outpoint).cloned()
    }

    /// Look up a confirmed unspent `TxOut` (ignoring unconfirmed mempool spends and unconfirmed outputs).
    pub fn get_confirmed_txout(&self, outpoint: OutPoint) -> Option<TxOut> {
        let state = self.state.lock().expect("SimChain lock poisoned");
        state.utxos.get(&outpoint).map(|u| u.txout.clone())
    }

    /// Fund `wallet` with `amount_sat` by paying to a fresh P2WPKH address in a coinbase
    /// transaction and mining 1 block so the UTXO is immediately confirmed (1 confirmation).
    pub fn fund(&self, wallet: &SimWallet, amount_sat: u64) -> Result<WalletUtxo, BtcError> {
        if amount_sat == 0 {
            return Err(BtcError::Other("funding amount must be > 0".into()));
        }
        let (addr, pubkey) = wallet.generate_keypair();
        let script_pubkey = addr.script_pubkey();

        let mut state = self.state.lock().expect("SimChain lock poisoned");
        let (_height, block) = mine_single_block(&mut state, Some((script_pubkey.clone(), amount_sat)));
        let coinbase_txid = block.txdata[0].compute_txid();
        let outpoint = OutPoint::new(coinbase_txid, 0);

        Ok(WalletUtxo {
            outpoint,
            amount_sat,
            script_pubkey,
            confirmations: 1,
            pubkey: Some(pubkey),
        })
    }

    /// Fund an arbitrary Bitcoin `address` with `amount_sat` via a coinbase transaction in a
    /// freshly mined block (useful for funding external wallets such as [`crate::BdkWallet`]).
    pub fn fund_address(&self, address: &Address, amount_sat: u64) -> Result<OutPoint, BtcError> {
        if amount_sat == 0 {
            return Err(BtcError::Other("funding amount must be > 0".into()));
        }
        let script_pubkey = address.script_pubkey();
        let mut state = self.state.lock().expect("SimChain lock poisoned");
        let (_height, block) = mine_single_block(&mut state, Some((script_pubkey, amount_sat)));
        let coinbase_txid = block.txdata[0].compute_txid();
        Ok(OutPoint::new(coinbase_txid, 0))
    }

    /// Mine `count` valid regtest blocks, confirming all valid mempool transactions and
    /// discarding any double-spend conflicts.
    pub fn mine(&self, count: u32) -> Vec<(u32, Block)> {
        let mut state = self.state.lock().expect("SimChain lock poisoned");
        let mut mined = Vec::with_capacity(count as usize);
        for _ in 0..count {
            mined.push(mine_single_block(&mut state, None));
        }
        mined
    }

    /// Return `(height, Block)` pairs for all blocks starting from `start_height` through the tip.
    pub fn blocks_from(&self, start_height: u32) -> Vec<(u32, Block)> {
        let state = self.state.lock().expect("SimChain lock poisoned");
        let start = start_height as usize;
        if start >= state.blocks.len() {
            return Vec::new();
        }
        state.blocks[start..]
            .iter()
            .enumerate()
            .map(|(offset, block)| ((start + offset) as u32, block.clone()))
            .collect()
    }

    /// Build a [`licash::chain::Checkpoint`] at `height`.
    pub fn checkpoint(&self, height: u32) -> Result<Checkpoint, BtcError> {
        let state = self.state.lock().expect("SimChain lock poisoned");
        let tip = (state.blocks.len() - 1) as u32;
        if height > tip {
            return Err(BtcError::InvalidBlockHeight { height, tip });
        }
        let h_idx = height as usize;
        let headers = &state.blocks[..=h_idx];
        let times: Vec<u32> = headers
            .iter()
            .rev()
            .take(11)
            .rev()
            .map(|b| b.header.time)
            .collect();
        let header_bytes: [u8; 80] = consensus::serialize(&headers[h_idx].header)
            .try_into()
            .map_err(|_| BtcError::Checkpoint("serialized header is not 80 bytes".into()))?;
        let period_start = state.profile.retarget_interval().map(|interval| {
            let first = (height - (height % interval)) as usize;
            state.blocks[first].header.time
        });

        Checkpoint::new(state.profile, height, header_bytes, times, period_start)
            .map_err(|e| BtcError::Checkpoint(format!("checkpoint at height {height}: {e}")))
    }

    /// Verify every P2WPKH witness signature, check for double-spends and value conservation,
    /// and insert `tx` into the mempool (supporting BIP-125-style RBF replacement when all
    /// conflicting unconfirmed transactions signal RBF and `tx` pays a strictly higher absolute fee).
    pub fn broadcast(&self, tx: &Transaction) -> Result<Txid, BtcError> {
        let mut state = self.state.lock().expect("SimChain lock poisoned");

        // Confirmed spends can never be replaced.
        for txin in &tx.input {
            if state.spent_outpoints.contains(&txin.previous_output) {
                return Err(BtcError::DoubleSpend(txin.previous_output));
            }
        }

        let first_mempool_conflict = tx
            .input
            .iter()
            .map(|i| i.previous_output)
            .find(|op| state.mempool_spent.contains(op));

        let txid = tx.compute_txid();

        if let Some(conflict_op) = first_mempool_conflict {
            let new_inputs: HashSet<OutPoint> =
                tx.input.iter().map(|i| i.previous_output).collect();

            // Compute replaceability in broadcast (topological) order per BIP-125:
            // a mempool tx is replaceable if any input signals RBF (< 0xfffffffe) or
            // it spends an unconfirmed output of a replaceable mempool ancestor.
            let mut replaceable_txids: HashSet<Txid> = HashSet::new();
            for m_tx in &state.mempool {
                let signals_rbf = m_tx.input.iter().any(|i| i.sequence.is_rbf());
                let inherits_rbf = m_tx
                    .input
                    .iter()
                    .any(|i| replaceable_txids.contains(&i.previous_output.txid));
                if signals_rbf || inherits_rbf {
                    replaceable_txids.insert(m_tx.compute_txid());
                }
            }

            // Collect direct conflicts and all their unconfirmed descendants in topological order.
            let mut evicted: HashSet<usize> = HashSet::new();
            let mut evicted_txids: HashSet<Txid> = HashSet::new();
            for (idx, m_tx) in state.mempool.iter().enumerate() {
                let direct_conflict = m_tx
                    .input
                    .iter()
                    .any(|i| new_inputs.contains(&i.previous_output));
                let descendant_of_evicted = m_tx
                    .input
                    .iter()
                    .any(|i| evicted_txids.contains(&i.previous_output.txid));
                if direct_conflict || descendant_of_evicted {
                    let m_txid = m_tx.compute_txid();
                    if !replaceable_txids.contains(&m_txid) {
                        return Err(BtcError::DoubleSpend(conflict_op));
                    }
                    evicted.insert(idx);
                    evicted_txids.insert(m_txid);
                }
            }

            // Sum absolute fees of all evicted mempool transactions.
            let mut evicted_fee_sat: u64 = 0;
            for (idx, m_tx) in state.mempool.iter().enumerate() {
                if evicted.contains(&idx) {
                    let fee = mempool_tx_fee(&state, m_tx)?;
                    evicted_fee_sat = evicted_fee_sat
                        .checked_add(fee)
                        .ok_or_else(|| BtcError::Verification("mempool fee overflow".into()))?;
                }
            }

            // Build candidate post-eviction mempool state without mutating `state` until validation passes.
            let mut remaining_mempool = Vec::with_capacity(state.mempool.len() - evicted.len() + 1);
            let mut post_mempool_spent: HashSet<OutPoint> = HashSet::new();
            let mut post_mempool_utxos: BTreeMap<OutPoint, TxOut> = BTreeMap::new();
            for (idx, m_tx) in state.mempool.iter().enumerate() {
                if evicted.contains(&idx) {
                    continue;
                }
                let m_txid = m_tx.compute_txid();
                for txin in &m_tx.input {
                    post_mempool_spent.insert(txin.previous_output);
                }
                for (vout, txout) in m_tx.output.iter().enumerate() {
                    if !txout.script_pubkey.is_op_return() {
                        post_mempool_utxos.insert(OutPoint::new(m_txid, vout as u32), txout.clone());
                    }
                }
                remaining_mempool.push(m_tx.clone());
            }

            let new_fee_sat = validate_tx_against(tx, |outpoint| {
                if state.spent_outpoints.contains(&outpoint)
                    || post_mempool_spent.contains(&outpoint)
                {
                    return Err(BtcError::DoubleSpend(outpoint));
                }
                if let Some(u) = state.utxos.get(&outpoint) {
                    return Ok(u.txout.clone());
                }
                if let Some(txout) = post_mempool_utxos.get(&outpoint) {
                    return Ok(txout.clone());
                }
                Err(BtcError::MissingUtxo(outpoint))
            })?;

            if new_fee_sat <= evicted_fee_sat {
                return Err(BtcError::DoubleSpend(conflict_op));
            }

            tracing::debug!(
                %txid,
                evicted = evicted.len(),
                new_fee_sat,
                evicted_fee_sat,
                "SimChain accepted RBF replacement tx into mempool"
            );
            for txin in &tx.input {
                post_mempool_spent.insert(txin.previous_output);
            }
            for (vout, txout) in tx.output.iter().enumerate() {
                if !txout.script_pubkey.is_op_return() {
                    post_mempool_utxos.insert(OutPoint::new(txid, vout as u32), txout.clone());
                }
            }
            remaining_mempool.push(tx.clone());

            state.mempool = remaining_mempool;
            state.mempool_spent = post_mempool_spent;
            state.mempool_utxos = post_mempool_utxos;
            return Ok(txid);
        }

        validate_tx_for_mempool(&state, tx)?;

        tracing::debug!(%txid, inputs = tx.input.len(), outputs = tx.output.len(), "SimChain accepted tx into mempool");
        for txin in &tx.input {
            state.mempool_spent.insert(txin.previous_output);
        }
        for (vout, txout) in tx.output.iter().enumerate() {
            if !txout.script_pubkey.is_op_return() {
                state
                    .mempool_utxos
                    .insert(OutPoint::new(txid, vout as u32), txout.clone());
            }
        }
        state.mempool.push(tx.clone());
        Ok(txid)
    }

    /// Snapshot of all spendable UTXOs (confirmed + unconfirmed) with their confirmation counts.
    fn wallet_utxos_matching(
        &self,
        keys_by_script: &HashMap<ScriptBuf, (SecretKey, CompressedPublicKey)>,
        min_conf: u32,
    ) -> Vec<WalletUtxo> {
        let state = self.state.lock().expect("SimChain lock poisoned");
        let tip_height = (state.blocks.len() - 1) as u32;
        let mut out = Vec::new();

        for (outpoint, utxo) in &state.utxos {
            if state.mempool_spent.contains(outpoint) {
                continue;
            }
            let Some((_, pubkey)) = keys_by_script.get(&utxo.txout.script_pubkey) else {
                continue;
            };
            let confirmations = tip_height.saturating_sub(utxo.height) + 1;
            if confirmations >= min_conf {
                out.push(WalletUtxo {
                    outpoint: *outpoint,
                    amount_sat: utxo.txout.value.to_sat(),
                    script_pubkey: utxo.txout.script_pubkey.clone(),
                    confirmations,
                    pubkey: Some(*pubkey),
                });
            }
        }

        if min_conf == 0 {
            for (outpoint, txout) in &state.mempool_utxos {
                if state.mempool_spent.contains(outpoint) {
                    continue;
                }
                let Some((_, pubkey)) = keys_by_script.get(&txout.script_pubkey) else {
                    continue;
                };
                out.push(WalletUtxo {
                    outpoint: *outpoint,
                    amount_sat: txout.value.to_sat(),
                    script_pubkey: txout.script_pubkey.clone(),
                    confirmations: 0,
                    pubkey: Some(*pubkey),
                });
            }
        }

        out
    }
}

fn mempool_tx_fee(state: &SimChainState, tx: &Transaction) -> Result<u64, BtcError> {
    let mut total_in: u64 = 0;
    for txin in &tx.input {
        let value = state
            .utxos
            .get(&txin.previous_output)
            .map(|u| u.txout.value.to_sat())
            .or_else(|| {
                state
                    .mempool_utxos
                    .get(&txin.previous_output)
                    .map(|o| o.value.to_sat())
            })
            .ok_or(BtcError::MissingUtxo(txin.previous_output))?;
        total_in = total_in
            .checked_add(value)
            .ok_or_else(|| BtcError::Verification("input value overflow".into()))?;
    }
    let mut total_out: u64 = 0;
    for txout in &tx.output {
        total_out = total_out
            .checked_add(txout.value.to_sat())
            .ok_or_else(|| BtcError::Verification("output value overflow".into()))?;
    }
    total_in
        .checked_sub(total_out)
        .ok_or_else(|| BtcError::Verification("mempool tx outputs exceed inputs".into()))
}

fn validate_tx_for_mempool(state: &SimChainState, tx: &Transaction) -> Result<u64, BtcError> {
    validate_tx_against(
        tx,
        |outpoint| {
            if state.spent_outpoints.contains(&outpoint) || state.mempool_spent.contains(&outpoint)
            {
                return Err(BtcError::DoubleSpend(outpoint));
            }
            if let Some(u) = state.utxos.get(&outpoint) {
                return Ok(u.txout.clone());
            }
            if let Some(txout) = state.mempool_utxos.get(&outpoint) {
                return Ok(txout.clone());
            }
            Err(BtcError::MissingUtxo(outpoint))
        },
    )
}

fn validate_tx_against<F>(tx: &Transaction, mut lookup_prevout: F) -> Result<u64, BtcError>
where
    F: FnMut(OutPoint) -> Result<TxOut, BtcError>,
{
    if tx.input.is_empty() {
        return Err(BtcError::Verification("transaction has no inputs".into()));
    }
    if tx.output.is_empty() {
        return Err(BtcError::Verification("transaction has no outputs".into()));
    }

    let mut seen_inputs = HashSet::with_capacity(tx.input.len());
    let mut prevouts = Vec::with_capacity(tx.input.len());
    let mut total_in: u64 = 0;

    for txin in &tx.input {
        if !seen_inputs.insert(txin.previous_output) {
            return Err(BtcError::DoubleSpend(txin.previous_output));
        }
        let prevout = lookup_prevout(txin.previous_output)?;
        total_in = total_in
            .checked_add(prevout.value.to_sat())
            .ok_or_else(|| BtcError::Verification("input value overflow".into()))?;
        prevouts.push(prevout);
    }

    let mut total_out: u64 = 0;
    for txout in &tx.output {
        total_out = total_out
            .checked_add(txout.value.to_sat())
            .ok_or_else(|| BtcError::Verification("output value overflow".into()))?;
    }
    if total_out > total_in {
        return Err(BtcError::Verification(format!(
            "outputs ({total_out} sat) exceed inputs ({total_in} sat)"
        )));
    }

    let secp = Secp256k1::verification_only();
    let mut sighash_cache = SighashCache::new(tx);

    for (idx, (txin, prevout)) in tx.input.iter().zip(prevouts.iter()).enumerate() {
        if !prevout.script_pubkey.is_p2wpkh() {
            return Err(BtcError::Verification(format!(
                "input {idx} spends unsupported script type (expected P2WPKH)"
            )));
        }
        if !txin.script_sig.is_empty() {
            return Err(BtcError::Verification(format!(
                "input {idx} P2WPKH input must have empty script_sig"
            )));
        }
        if txin.witness.len() != 2 {
            return Err(BtcError::Verification(format!(
                "input {idx} P2WPKH witness must have 2 items, got {}",
                txin.witness.len()
            )));
        }

        let sig_bytes = &txin.witness[0];
        let pk_bytes = &txin.witness[1];

        let secp_pk = SecpPublicKey::from_slice(pk_bytes).map_err(|e| {
            BtcError::Verification(format!("input {idx} invalid witness pubkey: {e}"))
        })?;
        let compressed_pk = CompressedPublicKey(secp_pk);
        let expected_spk = ScriptBuf::new_p2wpkh(&compressed_pk.wpubkey_hash());
        if expected_spk != prevout.script_pubkey {
            return Err(BtcError::Verification(format!(
                "input {idx} witness pubkey does not match UTXO script_pubkey"
            )));
        }

        let ecdsa_sig = bitcoin::ecdsa::Signature::from_slice(sig_bytes).map_err(|e| {
            BtcError::Verification(format!("input {idx} invalid ECDSA signature: {e}"))
        })?;
        let sighash = sighash_cache
            .p2wpkh_signature_hash(
                idx,
                &prevout.script_pubkey,
                prevout.value,
                ecdsa_sig.sighash_type,
            )
            .map_err(|e| BtcError::Verification(format!("input {idx} sighash error: {e}")))?;
        let msg = Message::from_digest(sighash.to_byte_array());

        secp.verify_ecdsa(&msg, &ecdsa_sig.signature, &secp_pk)
            .map_err(|e| {
                BtcError::Verification(format!(
                    "input {idx} ECDSA signature verification failed: {e}"
                ))
            })?;
    }

    Ok(total_in - total_out)
}

fn mine_single_block(
    state: &mut SimChainState,
    funding: Option<(ScriptBuf, u64)>,
) -> (u32, Block) {
    state.mined_seq += 1;
    let new_height = state.blocks.len() as u32;
    let previous = state
        .blocks
        .last()
        .expect("chain always has genesis")
        .header;

    // Build coinbase transaction.
    let mut cb_outputs = Vec::new();
    if let Some((script_pubkey, amount_sat)) = funding {
        cb_outputs.push(TxOut {
            value: Amount::from_sat(amount_sat),
            script_pubkey,
        });
        cb_outputs.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(state.mined_seq.to_be_bytes()),
        });
    } else {
        cb_outputs.push(TxOut {
            value: Amount::from_sat(50),
            script_pubkey: ScriptBuf::new_op_return(state.mined_seq.to_be_bytes()),
        });
    }

    let coinbase = Transaction {
        version: transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: cb_outputs,
    };

    // Drain mempool and include every transaction that remains valid against the current
    // confirmed UTXO set (rejecting double-spend conflicts).
    let pending = std::mem::take(&mut state.mempool);
    state.mempool_spent.clear();
    state.mempool_utxos.clear();

    let mut accepted_txs = Vec::with_capacity(pending.len());
    for tx in pending {
        let valid = validate_tx_against(&tx, |outpoint| {
            if state.spent_outpoints.contains(&outpoint) {
                return Err(BtcError::DoubleSpend(outpoint));
            }
            state
                .utxos
                .get(&outpoint)
                .map(|u| u.txout.clone())
                .ok_or(BtcError::MissingUtxo(outpoint))
        });

        if valid.is_ok() {
            let txid = tx.compute_txid();
            for txin in &tx.input {
                state.utxos.remove(&txin.previous_output);
                state.spent_outpoints.insert(txin.previous_output);
            }
            for (vout, txout) in tx.output.iter().enumerate() {
                if !txout.script_pubkey.is_op_return() {
                    state.utxos.insert(
                        OutPoint::new(txid, vout as u32),
                        ConfirmedUtxo {
                            txout: txout.clone(),
                            height: new_height,
                        },
                    );
                }
            }
            accepted_txs.push(tx);
        }
    }

    // Apply coinbase spendable outputs to the UTXO set.
    let cb_txid = coinbase.compute_txid();
    for (vout, txout) in coinbase.output.iter().enumerate() {
        if !txout.script_pubkey.is_op_return() {
            state.utxos.insert(
                OutPoint::new(cb_txid, vout as u32),
                ConfirmedUtxo {
                    txout: txout.clone(),
                    height: new_height,
                },
            );
        }
    }

    let mut block = Block {
        header: Header {
            version: Version::from_consensus(0x2000_0000),
            prev_blockhash: previous.block_hash(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: previous.time + BLOCK_INTERVAL_SECS,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce: 0,
        },
        txdata: std::iter::once(coinbase).chain(accepted_txs).collect(),
    };
    block.header.merkle_root = block
        .compute_merkle_root()
        .expect("block always has coinbase");
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce += 1;
    }

    state.blocks.push(block.clone());
    (new_height, block)
}

struct SimWalletState {
    keys_by_script: HashMap<ScriptBuf, (SecretKey, CompressedPublicKey)>,
}

/// In-memory secp256k1 P2WPKH wallet backed by a [`SimChain`].
#[derive(Clone)]
pub struct SimWallet {
    name: String,
    chain: SimChain,
    state: Arc<Mutex<SimWalletState>>,
}

impl std::fmt::Debug for SimWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key_count = self
            .state
            .lock()
            .expect("SimWallet lock poisoned")
            .keys_by_script
            .len();
        f.debug_struct("SimWallet")
            .field("name", &self.name)
            .field("keys", &key_count)
            .finish()
    }
}

impl SimWallet {
    /// Human-readable wallet label.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Underlying [`SimChain`] handle.
    pub fn chain(&self) -> &SimChain {
        &self.chain
    }

    /// Synchronously generate a fresh P2WPKH address owned by this wallet.
    pub fn new_address(&self) -> Address {
        self.generate_keypair().0
    }

    fn generate_keypair(&self) -> (Address, CompressedPublicKey) {
        let secp = Secp256k1::new();
        let sk = generate_secret_key();
        let secp_pk = SecpPublicKey::from_secret_key(&secp, &sk);
        let compressed_pk = CompressedPublicKey(secp_pk);
        let address = Address::p2wpkh(&compressed_pk, self.chain.network());
        let spk = address.script_pubkey();

        self.state
            .lock()
            .expect("SimWallet lock poisoned")
            .keys_by_script
            .insert(spk, (sk, compressed_pk));

        (address, compressed_pk)
    }

    /// Synchronously sign ONLY the P2WPKH inputs in `psbt` owned by this wallet whose
    /// outpoints appear in `inputs_to_sign`, inserting real BIP143 ECDSA signatures into
    /// `psbt.inputs[i].partial_sigs`.
    ///
    /// Refuses with [`BtcError::Signing`] if `psbt` contains any wallet-owned input outside
    /// `inputs_to_sign`.
    pub fn sign_psbt_inputs_sync(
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

        let keys_snapshot = self
            .state
            .lock()
            .expect("SimWallet lock poisoned")
            .keys_by_script
            .clone();

        let secp = Secp256k1::signing_only();
        let mut sighash_cache = SighashCache::new(&psbt.unsigned_tx);

        for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
            let prevout = if let Some(utxo) = &signed.inputs[idx].witness_utxo {
                Some(utxo.clone())
            } else if let Some(prev_tx) = &signed.inputs[idx].non_witness_utxo {
                prev_tx
                    .output
                    .get(txin.previous_output.vout as usize)
                    .cloned()
            } else {
                self.chain.get_txout(txin.previous_output)
            };

            let Some(prevout) = prevout else {
                continue;
            };

            let Some((sk, compressed_pk)) = keys_snapshot.get(&prevout.script_pubkey) else {
                continue;
            };

            if !allowed.contains(&txin.previous_output) {
                return Err(BtcError::Signing(format!(
                    "refusing to sign unapproved wallet input {}",
                    txin.previous_output
                )));
            }

            if !prevout.script_pubkey.is_p2wpkh() {
                return Err(BtcError::Signing(format!(
                    "input {idx} owned script is not P2WPKH"
                )));
            }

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
            let sig = secp.sign_ecdsa(&msg, sk);
            let ecdsa_sig = bitcoin::ecdsa::Signature {
                signature: sig,
                sighash_type,
            };

            signed.inputs[idx]
                .partial_sigs
                .insert(PublicKey::from(*compressed_pk), ecdsa_sig);
            if signed.inputs[idx].witness_utxo.is_none() {
                signed.inputs[idx].witness_utxo = Some(prevout);
            }
        }

        Ok(signed)
    }

    /// Synchronously look up the 32-byte secret key for `outpoint` if owned by this wallet.
    pub fn secret_key_for_outpoint_sync(&self, outpoint: OutPoint) -> Option<[u8; 32]> {
        let txout = self.chain.get_txout(outpoint)?;
        let state = self.state.lock().expect("SimWallet lock poisoned");
        state
            .keys_by_script
            .get(&txout.script_pubkey)
            .map(|(sk, _)| sk.secret_bytes())
    }
}

fn generate_secret_key() -> SecretKey {
    let mut rng = rand::thread_rng();
    let mut bytes = [0u8; 32];
    loop {
        rng.fill_bytes(&mut bytes);
        if let Ok(sk) = SecretKey::from_slice(&bytes) {
            return sk;
        }
    }
}

impl ChainSource for SimChain {
    fn network(&self) -> Network {
        SimChain::network(self)
    }

    fn tip(&self) -> Pin<Box<dyn Future<Output = Result<ChainTip, BtcError>> + Send + '_>> {
        Box::pin(async move { Ok(SimChain::tip(self)) })
    }

    fn get_txout(
        &self,
        outpoint: OutPoint,
    ) -> Pin<Box<dyn Future<Output = Result<Option<TxOut>, BtcError>> + Send + '_>> {
        Box::pin(async move { Ok(SimChain::get_txout(self, outpoint)) })
    }

    fn get_confirmed_txout(
        &self,
        outpoint: OutPoint,
    ) -> Pin<Box<dyn Future<Output = Result<Option<TxOut>, BtcError>> + Send + '_>> {
        Box::pin(async move { Ok(SimChain::get_confirmed_txout(self, outpoint)) })
    }

    fn broadcast(
        &self,
        tx: &Transaction,
    ) -> Pin<Box<dyn Future<Output = Result<Txid, BtcError>> + Send + '_>> {
        let tx = tx.clone();
        Box::pin(async move { SimChain::broadcast(self, &tx) })
    }

    fn checkpoint(
        &self,
        height: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Checkpoint, BtcError>> + Send + '_>> {
        Box::pin(async move { SimChain::checkpoint(self, height) })
    }

    fn estimate_feerate_sat_per_vb(
        &self,
        _conf_target: u32,
    ) -> Pin<Box<dyn Future<Output = Result<u64, BtcError>> + Send + '_>> {
        Box::pin(async move {
            Ok(self
                .state
                .lock()
                .expect("SimChain lock poisoned")
                .feerate_sat_per_vb)
        })
    }
}

impl ChainSource for SimWallet {
    fn network(&self) -> Network {
        self.chain.network()
    }

    fn tip(&self) -> Pin<Box<dyn Future<Output = Result<ChainTip, BtcError>> + Send + '_>> {
        Box::pin(async move { Ok(self.chain.tip()) })
    }

    fn get_txout(
        &self,
        outpoint: OutPoint,
    ) -> Pin<Box<dyn Future<Output = Result<Option<TxOut>, BtcError>> + Send + '_>> {
        Box::pin(async move { Ok(self.chain.get_txout(outpoint)) })
    }

    fn get_confirmed_txout(
        &self,
        outpoint: OutPoint,
    ) -> Pin<Box<dyn Future<Output = Result<Option<TxOut>, BtcError>> + Send + '_>> {
        Box::pin(async move { Ok(self.chain.get_confirmed_txout(outpoint)) })
    }

    fn broadcast(
        &self,
        tx: &Transaction,
    ) -> Pin<Box<dyn Future<Output = Result<Txid, BtcError>> + Send + '_>> {
        let tx = tx.clone();
        Box::pin(async move { self.chain.broadcast(&tx) })
    }

    fn checkpoint(
        &self,
        height: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Checkpoint, BtcError>> + Send + '_>> {
        Box::pin(async move { self.chain.checkpoint(height) })
    }

    fn estimate_feerate_sat_per_vb(
        &self,
        conf_target: u32,
    ) -> Pin<Box<dyn Future<Output = Result<u64, BtcError>> + Send + '_>> {
        self.chain.estimate_feerate_sat_per_vb(conf_target)
    }
}

impl BitcoinWallet for SimWallet {
    fn list_unspent(
        &self,
        min_conf: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WalletUtxo>, BtcError>> + Send + '_>> {
        Box::pin(async move {
            let keys = self
                .state
                .lock()
                .expect("SimWallet lock poisoned")
                .keys_by_script
                .clone();
            Ok(self.chain.wallet_utxos_matching(&keys, min_conf))
        })
    }

    fn fresh_address(&self) -> Pin<Box<dyn Future<Output = Result<Address, BtcError>> + Send + '_>> {
        Box::pin(async move { Ok(self.new_address()) })
    }

    fn sign_psbt_inputs(
        &self,
        psbt: &Psbt,
        inputs_to_sign: &[OutPoint],
    ) -> Pin<Box<dyn Future<Output = Result<Psbt, BtcError>> + Send + '_>> {
        let psbt = psbt.clone();
        let allowed = inputs_to_sign.to_vec();
        Box::pin(async move { self.sign_psbt_inputs_sync(&psbt, &allowed) })
    }

    fn secret_key_for_outpoint(
        &self,
        outpoint: OutPoint,
    ) -> Pin<Box<dyn Future<Output = Result<Option<[u8; 32]>, BtcError>> + Send + '_>> {
        Box::pin(async move { Ok(self.secret_key_for_outpoint_sync(outpoint)) })
    }
}

/// Finalize a P2WPKH PSBT whose inputs contain `partial_sigs` (or `final_script_witness`)
/// and extract the signed [`Transaction`].
pub fn finalize_p2wpkh_psbt(psbt: &Psbt) -> Result<Transaction, BtcError> {
    if psbt.inputs.len() != psbt.unsigned_tx.input.len() {
        return Err(BtcError::Psbt(
            "PSBT input metadata length mismatch".into(),
        ));
    }
    let mut tx = psbt.unsigned_tx.clone();
    for (idx, psbt_in) in psbt.inputs.iter().enumerate() {
        if let Some(witness) = &psbt_in.final_script_witness {
            tx.input[idx].witness = witness.clone();
        } else if let Some((pk, sig)) = psbt_in.partial_sigs.iter().next() {
            let sig_bytes = sig.serialize();
            let pk_bytes = pk.to_bytes();
            tx.input[idx].witness = Witness::from_slice(&[&sig_bytes[..], &pk_bytes[..]]);
        } else {
            return Err(BtcError::Psbt(format!(
                "input {idx} has neither final_script_witness nor partial_sigs"
            )));
        }
    }
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_unsigned_tx(inputs: &[OutPoint], outputs: &[(Address, u64)]) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .iter()
                .map(|op| TxIn {
                    previous_output: *op,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: outputs
                .iter()
                .map(|(addr, sat)| TxOut {
                    value: Amount::from_sat(*sat),
                    script_pubkey: addr.script_pubkey(),
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn sim_funding_mining_and_secret_key_lookup() {
        let chain = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let alice = chain.new_wallet("alice");
        let bob = chain.new_wallet("bob");

        let genesis_tip = alice.tip().await.unwrap();
        assert_eq!(genesis_tip.height, 0);
        assert_eq!(
            genesis_tip.hash,
            bitcoin::constants::genesis_block(Network::Regtest).block_hash()
        );

        let utxo = chain.fund(&alice, 100_000).unwrap();
        assert_eq!(utxo.amount_sat, 100_000);
        assert_eq!(utxo.confirmations, 1);
        assert!(utxo.script_pubkey.is_p2wpkh());
        let pk = utxo.pubkey.expect("SimChain::fund populates pubkey");

        // Secret key lookup works for owner and returns None for non-owner.
        let sk_bytes = alice
            .secret_key_for_outpoint(utxo.outpoint)
            .await
            .unwrap()
            .expect("alice owns the funded outpoint");
        assert_eq!(bob.secret_key_for_outpoint(utxo.outpoint).await.unwrap(), None);

        // Derived pubkey from secret key matches UTXO's pubkey and script_pubkey.
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&sk_bytes).unwrap();
        let derived_pk = CompressedPublicKey(SecpPublicKey::from_secret_key(&secp, &sk));
        assert_eq!(derived_pk, pk);
        assert_eq!(
            ScriptBuf::new_p2wpkh(&derived_pk.wpubkey_hash()),
            utxo.script_pubkey
        );

        // Mine 3 more blocks and check confirmations and blocks_from.
        let mined = chain.mine(3);
        assert_eq!(mined.len(), 3);
        assert_eq!(mined[0].0, 2);
        assert_eq!(mined[2].0, 4);
        assert_eq!(chain.tip().height, 4);
        assert_eq!(chain.blocks_from(0).len(), 5);
        assert_eq!(chain.blocks_from(2).len(), 3);
        assert!(chain.blocks_from(5).is_empty());

        let alice_unspent = alice.list_unspent(4).await.unwrap();
        assert_eq!(alice_unspent.len(), 1);
        assert_eq!(alice_unspent[0].confirmations, 4);
        assert!(alice.list_unspent(5).await.unwrap().is_empty());
        assert!(bob.list_unspent(0).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn two_wallet_multi_input_psbt_signing_and_broadcast() {
        let chain = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let alice = chain.new_wallet("alice");
        let bob = chain.new_wallet("bob");

        let alice_utxo = chain.fund(&alice, 100_000).unwrap();
        let bob_utxo = chain.fund(&bob, 200_000).unwrap();

        let alice_dest = alice.fresh_address().await.unwrap();
        let bob_dest = bob.fresh_address().await.unwrap();

        // CoinJoin-style 2-input, 2-output transaction (1,000 sat fee).
        let unsigned = build_unsigned_tx(
            &[alice_utxo.outpoint, bob_utxo.outpoint],
            &[(alice_dest.clone(), 149_000), (bob_dest.clone(), 150_000)],
        );
        let psbt = Psbt::from_unsigned_tx(unsigned).unwrap();

        // Alice signs only input 0.
        let psbt_alice = alice
            .sign_psbt_inputs(&psbt, &[alice_utxo.outpoint])
            .await
            .unwrap();
        assert_eq!(psbt_alice.inputs[0].partial_sigs.len(), 1);
        assert_eq!(psbt_alice.inputs[1].partial_sigs.len(), 0);

        // Bob signs input 1 on top of Alice's partial PSBT.
        let psbt_both = bob
            .sign_psbt_inputs(&psbt_alice, &[bob_utxo.outpoint])
            .await
            .unwrap();
        assert_eq!(psbt_both.inputs[0].partial_sigs.len(), 1);
        assert_eq!(psbt_both.inputs[1].partial_sigs.len(), 1);

        let final_tx = finalize_p2wpkh_psbt(&psbt_both).unwrap();
        let txid = alice.broadcast(&final_tx).await.unwrap();
        assert_eq!(txid, final_tx.compute_txid());
        assert_eq!(chain.mempool_len(), 1);

        // Spent UTXOs are no longer unspent; unconfirmed outputs visible at min_conf=0 only.
        assert!(alice.get_txout(alice_utxo.outpoint).await.unwrap().is_none());
        assert!(bob.get_txout(bob_utxo.outpoint).await.unwrap().is_none());
        assert!(alice.list_unspent(1).await.unwrap().is_empty());
        let alice_unconf = alice.list_unspent(0).await.unwrap();
        assert_eq!(alice_unconf.len(), 1);
        assert_eq!(alice_unconf[0].amount_sat, 149_000);
        assert_eq!(alice_unconf[0].confirmations, 0);

        // Mine 1 block to confirm the transaction.
        let mined = chain.mine(1);
        assert_eq!(mined.len(), 1);
        assert_eq!(mined[0].1.txdata.len(), 2); // coinbase + coinjoin tx
        assert_eq!(chain.mempool_len(), 0);

        let alice_conf = alice.list_unspent(1).await.unwrap();
        assert_eq!(alice_conf.len(), 1);
        assert_eq!(alice_conf[0].amount_sat, 149_000);
        assert_eq!(alice_conf[0].confirmations, 1);

        let bob_conf = bob.list_unspent(1).await.unwrap();
        assert_eq!(bob_conf.len(), 1);
        assert_eq!(bob_conf[0].amount_sat, 150_000);
        assert_eq!(bob_conf[0].confirmations, 1);
    }

    #[tokio::test]
    async fn broadcast_rejects_tampered_signature_and_double_spend() {
        let chain = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let alice = chain.new_wallet("alice");
        let bob = chain.new_wallet("bob");

        let utxo = chain.fund(&alice, 100_000).unwrap();
        let dest1 = bob.fresh_address().await.unwrap();
        let dest2 = bob.fresh_address().await.unwrap();

        let unsigned1 = build_unsigned_tx(&[utxo.outpoint], &[(dest1.clone(), 99_000)]);
        let signed1 = finalize_p2wpkh_psbt(
            &alice
                .sign_psbt_inputs(&Psbt::from_unsigned_tx(unsigned1).unwrap(), &[utxo.outpoint])
                .await
                .unwrap(),
        )
        .unwrap();

        // 1. Tampering with a signature byte must be rejected.
        let mut tampered_sig = signed1.clone();
        let mut sig_vec = tampered_sig.input[0].witness[0].to_vec();
        let last_sig_idx = sig_vec.len() - 2; // inside DER payload, before sighash byte
        sig_vec[last_sig_idx] ^= 0x01;
        let pk_vec = tampered_sig.input[0].witness[1].to_vec();
        tampered_sig.input[0].witness = Witness::from_slice(&[&sig_vec[..], &pk_vec[..]]);
        assert!(matches!(
            alice.broadcast(&tampered_sig).await,
            Err(BtcError::Verification(_))
        ));

        // 2. Tampering with output value after signing must be rejected.
        let mut tampered_val = signed1.clone();
        tampered_val.output[0].value = Amount::from_sat(98_500);
        assert!(matches!(
            alice.broadcast(&tampered_val).await,
            Err(BtcError::Verification(_))
        ));

        // 3. Outputs exceeding inputs must be rejected.
        let mut inflated = signed1.clone();
        inflated.output[0].value = Amount::from_sat(100_001);
        assert!(matches!(
            alice.broadcast(&inflated).await,
            Err(BtcError::Verification(_))
        ));

        // 4. Valid transaction succeeds.
        alice.broadcast(&signed1).await.unwrap();

        // 5. Conflicting mempool double-spend (equal fee, not a valid RBF bump) must be rejected.
        let unsigned2 = build_unsigned_tx(&[utxo.outpoint], &[(dest2.clone(), 99_000)]);
        let mut psbt2 = Psbt::from_unsigned_tx(unsigned2).unwrap();
        psbt2.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(utxo.amount_sat),
            script_pubkey: utxo.script_pubkey.clone(),
        });
        let signed2 = finalize_p2wpkh_psbt(
            &alice
                .sign_psbt_inputs(&psbt2, &[utxo.outpoint])
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            alice.broadcast(&signed2).await,
            Err(BtcError::DoubleSpend(op)) if op == utxo.outpoint
        ));

        // 6. After mining, spending the already-confirmed-spent UTXO must also be rejected as DoubleSpend.
        chain.mine(1);
        assert!(matches!(
            alice.broadcast(&signed2).await,
            Err(BtcError::DoubleSpend(op)) if op == utxo.outpoint
        ));

        // 7. Spending an unknown outpoint returns MissingUtxo.
        let fake_op = OutPoint::new(signed1.compute_txid(), 99);
        let missing_tx = build_unsigned_tx(&[fake_op], &[(dest2, 1_000)]);
        assert!(matches!(
            alice.broadcast(&missing_tx).await,
            Err(BtcError::MissingUtxo(op)) if op == fake_op
        ));
    }

    #[tokio::test]
    async fn sim_checkpoints_advance_cleanly_through_licash_validation() {
        let chain = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let wallet = chain.new_wallet("watcher");

        // Mine 15 blocks so we cross the 11-block median-time-past window.
        chain.mine(15);

        let mut cp = wallet.checkpoint(0).await.unwrap();
        assert_eq!(cp.height(), 0);

        for (height, block) in chain.blocks_from(1) {
            let header_bytes: [u8; 80] = consensus::serialize(&block.header).try_into().unwrap();
            cp.push(header_bytes)
                .unwrap_or_else(|e| panic!("licash rejected simulated block {height}: {e}"));
            assert_eq!(cp.height(), height);
            assert_eq!(cp.block_hash(), block.block_hash().as_byte_array());
        }

        // Direct checkpoints at intermediate and tip heights match incremental advancement.
        for h in [0u32, 1, 5, 11, 15] {
            let direct = chain.checkpoint(h).unwrap();
            assert_eq!(direct.height(), h);
        }
        let tip_cp = chain.checkpoint(15).unwrap();
        assert_eq!(tip_cp.commitment(), cp.commitment());

        // Requesting a height past the tip returns InvalidBlockHeight.
        assert!(matches!(
            chain.checkpoint(16),
            Err(BtcError::InvalidBlockHeight { height: 16, tip: 15 })
        ));
    }

    #[test]
    fn wallet_utxo_serde_roundtrip() {
        let chain = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let alice = chain.new_wallet("alice");
        let utxo = chain.fund(&alice, 50_000).unwrap();

        let json = serde_json::to_string(&utxo).unwrap();
        let decoded: WalletUtxo = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, utxo);

        let mut without_pk = utxo;
        without_pk.pubkey = None;
        let json2 = serde_json::to_string(&without_pk).unwrap();
        let decoded2: WalletUtxo = serde_json::from_str(&json2).unwrap();
        assert_eq!(decoded2, without_pk);
    }

    #[tokio::test]
    async fn sign_psbt_inputs_refuses_unapproved_wallet_input_and_split_backend_works() {
        let chain = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let alice = chain.new_wallet("alice");
        let bob = chain.new_wallet("bob");

        let allowed_utxo = chain.fund(&alice, 100_000).unwrap();
        let sneaked_utxo = chain.fund(&alice, 200_000).unwrap();
        let dest = bob.fresh_address().await.unwrap();

        let unsigned = build_unsigned_tx(
            &[allowed_utxo.outpoint, sneaked_utxo.outpoint],
            &[(dest, 299_000)],
        );
        let psbt = Psbt::from_unsigned_tx(unsigned).unwrap();

        // Only approving `allowed_utxo` must refuse because `sneaked_utxo` also belongs to Alice.
        let err = alice
            .sign_psbt_inputs(&psbt, &[allowed_utxo.outpoint])
            .await
            .unwrap_err();
        assert!(matches!(err, BtcError::Signing(_)), "unexpected error: {err}");

        // SplitBackend pairs SimChain (ChainSource) with SimWallet (BitcoinWallet).
        let split = crate::SplitBackend::new(chain.clone(), alice.clone());
        assert_eq!(split.tip().await.unwrap().height, chain.tip().height);
        let signed = split
            .sign_psbt_inputs(&psbt, &[allowed_utxo.outpoint, sneaked_utxo.outpoint])
            .await
            .unwrap();
        assert_eq!(signed.inputs[0].partial_sigs.len(), 1);
        assert_eq!(signed.inputs[1].partial_sigs.len(), 1);
    }

    #[tokio::test]
    async fn sim_chain_estimate_feerate_defaults_updates_and_delegates() {
        let chain = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let wallet = chain.new_wallet("fee-test");
        let split = crate::SplitBackend::new(chain.clone(), wallet.clone());

        assert_eq!(chain.estimate_feerate_sat_per_vb(6).await.unwrap(), 2);
        assert_eq!(wallet.estimate_feerate_sat_per_vb(6).await.unwrap(), 2);
        assert_eq!(split.estimate_feerate_sat_per_vb(6).await.unwrap(), 2);

        chain.set_feerate_sat_per_vb(15);
        assert_eq!(chain.estimate_feerate_sat_per_vb(1).await.unwrap(), 15);
        assert_eq!(wallet.estimate_feerate_sat_per_vb(1).await.unwrap(), 15);
        assert_eq!(split.estimate_feerate_sat_per_vb(1).await.unwrap(), 15);

        // Zero clamps to 1 sat/vB.
        chain.set_feerate_sat_per_vb(0);
        assert_eq!(chain.estimate_feerate_sat_per_vb(3).await.unwrap(), 1);
        assert_eq!(wallet.estimate_feerate_sat_per_vb(3).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn sim_wallet_refuses_non_sighash_all_inputs() {
        let chain = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let alice = chain.new_wallet("alice");
        let utxo = chain.fund(&alice, 100_000).unwrap();
        let dest = alice.fresh_address().await.unwrap();
        let unsigned = build_unsigned_tx(&[utxo.outpoint], &[(dest, 99_000)]);

        for bad_ty in [
            EcdsaSighashType::NonePlusAnyoneCanPay,
            EcdsaSighashType::Single,
            EcdsaSighashType::SinglePlusAnyoneCanPay,
            EcdsaSighashType::AllPlusAnyoneCanPay,
        ] {
            let mut psbt = Psbt::from_unsigned_tx(unsigned.clone()).unwrap();
            psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(bad_ty));
            let err = alice
                .sign_psbt_inputs(&psbt, &[utxo.outpoint])
                .await
                .unwrap_err();
            assert!(
                matches!(err, BtcError::Signing(_)),
                "expected Signing error for {bad_ty:?}, got: {err}"
            );
        }

        // Explicit SIGHASH_ALL is accepted.
        let mut ok_psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        ok_psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(EcdsaSighashType::All));
        let signed = alice
            .sign_psbt_inputs(&ok_psbt, &[utxo.outpoint])
            .await
            .unwrap();
        assert_eq!(signed.inputs[0].partial_sigs.len(), 1);
    }

    #[tokio::test]
    async fn sim_chain_get_confirmed_txout_and_rbf_replacement() {
        let chain = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let alice = chain.new_wallet("alice");
        let bob = chain.new_wallet("bob");
        let split = crate::SplitBackend::new(chain.clone(), alice.clone());

        let utxo = chain.fund(&alice, 100_000).unwrap();
        let dest1 = bob.fresh_address().await.unwrap();
        let dest2 = bob.fresh_address().await.unwrap();
        let dest3 = bob.fresh_address().await.unwrap();

        let sign_single = |tx: Transaction| {
            let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
            psbt.inputs[0].witness_utxo = Some(TxOut {
                value: Amount::from_sat(utxo.amount_sat),
                script_pubkey: utxo.script_pubkey.clone(),
            });
            let signed = alice
                .sign_psbt_inputs_sync(&psbt, &[utxo.outpoint])
                .unwrap();
            finalize_p2wpkh_psbt(&signed).unwrap()
        };

        // 1. Broadcast initial RBF-signaling tx (1,000 sat fee).
        let tx1 = sign_single(build_unsigned_tx(&[utxo.outpoint], &[(dest1.clone(), 99_000)]));
        let txid1 = chain.broadcast(&tx1).unwrap();
        assert_eq!(chain.mempool_len(), 1);

        // Mempool-aware get_txout sees it spent, while get_confirmed_txout still sees it unspent.
        assert!(chain.get_txout(utxo.outpoint).is_none());
        assert!(chain.get_confirmed_txout(utxo.outpoint).is_some());
        assert!(alice.get_confirmed_txout(utxo.outpoint).await.unwrap().is_some());
        assert!(split.get_confirmed_txout(utxo.outpoint).await.unwrap().is_some());
        // Unconfirmed output of tx1 is NOT returned by get_confirmed_txout.
        let tx1_out = OutPoint::new(txid1, 0);
        assert!(chain.get_txout(tx1_out).is_some());
        assert!(chain.get_confirmed_txout(tx1_out).is_none());

        // 2. Conflicting tx with equal fee (1,000 sat) or lower fee (500 sat) is rejected.
        let tx_equal = sign_single(build_unsigned_tx(&[utxo.outpoint], &[(dest2.clone(), 99_000)]));
        assert!(matches!(
            chain.broadcast(&tx_equal),
            Err(BtcError::DoubleSpend(op)) if op == utxo.outpoint
        ));
        let tx_lower = sign_single(build_unsigned_tx(&[utxo.outpoint], &[(dest2.clone(), 99_500)]));
        assert!(matches!(
            chain.broadcast(&tx_lower),
            Err(BtcError::DoubleSpend(op)) if op == utxo.outpoint
        ));
        assert_eq!(chain.mempool_len(), 1);
        assert!(chain.get_txout(tx1_out).is_some());

        // 3. Conflicting tx with strictly higher fee (2,500 sat > 1,000 sat) replaces tx1 via RBF.
        let tx_rbf = sign_single(build_unsigned_tx(&[utxo.outpoint], &[(dest3.clone(), 97_500)]));
        let txid_rbf = chain.broadcast(&tx_rbf).unwrap();
        assert_eq!(chain.mempool_len(), 1);
        assert!(chain.get_txout(tx1_out).is_none());
        let rbf_out = OutPoint::new(txid_rbf, 0);
        assert_eq!(
            chain.get_txout(rbf_out).unwrap().value,
            Amount::from_sat(97_500)
        );
        // Confirmed view still shows original input unspent until mined.
        assert!(chain.get_confirmed_txout(utxo.outpoint).is_some());

        // 4. Mining confirms the replacement tx and turns confirmed lookup of original input to None.
        chain.mine(1);
        assert!(chain.get_confirmed_txout(utxo.outpoint).is_none());
        assert!(alice.get_confirmed_txout(utxo.outpoint).await.unwrap().is_none());
        assert_eq!(
            chain.get_confirmed_txout(rbf_out).unwrap().value,
            Amount::from_sat(97_500)
        );

        // 5. Non-RBF transaction (Sequence::MAX) cannot be replaced even with a higher fee.
        let utxo2 = chain.fund(&alice, 100_000).unwrap();
        let mut non_rbf_unsigned = build_unsigned_tx(&[utxo2.outpoint], &[(dest1, 99_000)]);
        non_rbf_unsigned.input[0].sequence = Sequence::MAX;
        let non_rbf_psbt = Psbt::from_unsigned_tx(non_rbf_unsigned).unwrap();
        let non_rbf_tx = finalize_p2wpkh_psbt(
            &alice
                .sign_psbt_inputs_sync(&non_rbf_psbt, &[utxo2.outpoint])
                .unwrap(),
        )
        .unwrap();
        chain.broadcast(&non_rbf_tx).unwrap();

        let higher_fee_unsigned = build_unsigned_tx(&[utxo2.outpoint], &[(dest2, 95_000)]);
        let mut higher_psbt = Psbt::from_unsigned_tx(higher_fee_unsigned).unwrap();
        higher_psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(utxo2.amount_sat),
            script_pubkey: utxo2.script_pubkey.clone(),
        });
        let higher_tx = finalize_p2wpkh_psbt(
            &alice
                .sign_psbt_inputs_sync(&higher_psbt, &[utxo2.outpoint])
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            chain.broadcast(&higher_tx),
            Err(BtcError::DoubleSpend(op)) if op == utxo2.outpoint
        ));
    }
}
