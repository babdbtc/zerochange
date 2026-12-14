//! Transport-agnostic ZeroChange Maker protocol engine, headroom accounting,
//! and UTXO reservation state machine.

mod store;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::hashes::Hash as _;
use bitcoin::{Address, OutPoint, Psbt};
use licash::address::Address as LicashAddress;
use licash_wallet::{Msat, Transport, TxExpected, TxOwed, Wallet};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zerochange_btc::BitcoinBackend;
use zerochange_proto::{
    psbt_from_base64, psbt_to_base64, verify_maker_psbt, AbortRequest, AbortResponse, FillRequest,
    MakerFillResponse, MakerOffer, RoundMode, SignRequest, SignResponse, UtxoRef, DUST_LIMIT_SAT,
};

use crate::CoreError;

use self::store::MakerStore;

fn default_reservation_ttl_secs() -> u64 {
    120
}

/// Static configuration for a ZeroChange Maker node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MakerConfig {
    pub hub_url: String,
    pub maker_id: String,
    pub network: String,
    pub min_equal_sat: u64,
    pub max_equal_sat: u64,
    pub max_ecash_change_sat: u64,
    pub fee_base_sat: u64,
    pub fee_ppm: u64,
    pub min_depth: u32,
    pub max_expiry_blocks: u32,
    pub min_confirmations: u32,
    pub modes: Vec<RoundMode>,
    pub require_podle: bool,
    pub refuse_signing_for_test: bool,
    #[serde(default)]
    pub state_db_path: Option<PathBuf>,
    #[serde(default = "default_reservation_ttl_secs")]
    pub reservation_ttl_secs: u64,
}

impl MakerConfig {
    /// Computes the Maker's fee in satoshis for `equal_sat`:
    /// `fee_base_sat + ceil(equal_sat * fee_ppm / 1_000_000)`.
    pub fn fee_for(&self, equal_sat: u64) -> u64 {
        let proportional = u128::from(equal_sat)
            .saturating_mul(u128::from(self.fee_ppm))
            .div_ceil(1_000_000);
        let total = u128::from(self.fee_base_sat).saturating_add(proportional);
        u64::try_from(total).unwrap_or(u64::MAX)
    }
}

impl Default for MakerConfig {
    fn default() -> Self {
        Self {
            hub_url: String::new(),
            maker_id: "maker".to_string(),
            network: "regtest".to_string(),
            min_equal_sat: 100_000,
            max_equal_sat: 100_000_000,
            max_ecash_change_sat: 1_000_000,
            fee_base_sat: 500,
            fee_ppm: 500,
            min_depth: 1,
            max_expiry_blocks: 60,
            min_confirmations: 1,
            modes: vec![RoundMode::CoinJoin, RoundMode::PayJoin],
            require_podle: true,
            refuse_signing_for_test: false,
            state_db_path: None,
            reservation_ttl_secs: default_reservation_ttl_secs(),
        }
    }
}

/// Snapshot of Maker-tracked ecash commitments passed to [`HeadroomProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadroomContext<'a> {
    pub hub_url: &'a str,
    pub hub_balance_sat: u64,
    pub pending_owed_sat: u64,
    pub reserved_unsigned_sat: u64,
}

/// Computes remaining ecash-change headroom (in satoshis) available for new rounds.
///
/// The default implementation ([`StaticCapHeadroom`]) enforces a static configured ceiling.
/// Production deployments can inject a `licash-contracts`-backed provider from `zerochange-cli`
/// without adding Lichen/Groth16 dependencies to `zerochange-core`.
pub trait HeadroomProvider: Send + Sync {
    fn available_headroom_sat(&self, ctx: &HeadroomContext<'_>) -> u64;
}

/// Default [`HeadroomProvider`] subtracting settled/pending hub balance, unsettled owed
/// `tx-lock`s, and unsigned round reservations from a static `max_ecash_change_sat` cap.
#[derive(Debug, Clone, Copy)]
pub struct StaticCapHeadroom {
    max_ecash_change_sat: u64,
}

impl StaticCapHeadroom {
    pub fn new(max_ecash_change_sat: u64) -> Self {
        Self {
            max_ecash_change_sat,
        }
    }
}

impl HeadroomProvider for StaticCapHeadroom {
    fn available_headroom_sat(&self, ctx: &HeadroomContext<'_>) -> u64 {
        let used = ctx
            .hub_balance_sat
            .saturating_add(ctx.pending_owed_sat)
            .saturating_add(ctx.reserved_unsigned_sat);
        self.max_ecash_change_sat.saturating_sub(used)
    }
}

/// Lifecycle state of a reserved Maker round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RoundStatus {
    /// Reserved by Step 1 (`fill`), eligible for expiry pruning or authenticated `abort`.
    Reserved,
    /// Step 3 (`sign`) is actively executing `accept_tx_lock` / `sign_psbt_inputs`.
    /// Blocks duplicate `sign`, `abort`, and expiry pruning until resolved.
    Signing,
    /// `tx-lock` has been accepted and persisted; UTXOs stay locked until on-chain settlement.
    Signed { lock_id: String },
}

#[derive(Debug, Clone)]
pub(crate) struct ReservedRound {
    pub(crate) mode: RoundMode,
    pub(crate) equal_sat: u64,
    pub(crate) inputs: Vec<UtxoRef>,
    pub(crate) outpoints: Vec<OutPoint>,
    pub(crate) equal_address: Address,
    #[allow(dead_code)]
    pub(crate) licash_address: LicashAddress,
    pub(crate) excess_sat: u64,
    pub(crate) fee_sat: u64,
    pub(crate) abort_token: String,
    pub(crate) expires_at: u64,
    pub(crate) status: RoundStatus,
}

struct MakerState {
    store: MakerStore,
    reserved_rounds: HashMap<String, ReservedRound>,
    reserved_outpoints: HashSet<OutPoint>,
    used_podle_commitments: HashSet<[u8; 32]>,
    pending_owed: HashMap<String, u64>,
}

impl MakerState {
    fn headroom_context<'a>(&self, hub_url: &'a str, hub_balance_sat: u64) -> HeadroomContext<'a> {
        // Count both `Reserved` and in-flight `Signing` rounds as unsigned reservations;
        // `Signed` rounds are accounted for in `pending_owed` (or `hub_balance_sat` once settled).
        let reserved_unsigned_sat: u64 = self
            .reserved_rounds
            .values()
            .filter(|r| !matches!(r.status, RoundStatus::Signed { .. }))
            .fold(0u64, |acc, r| {
                acc.saturating_add(r.excess_sat.saturating_add(r.fee_sat))
            });
        let pending_owed_sat: u64 = self
            .pending_owed
            .values()
            .fold(0u64, |acc, &v| acc.saturating_add(v));
        HeadroomContext {
            hub_url,
            hub_balance_sat,
            pending_owed_sat,
            reserved_unsigned_sat,
        }
    }

    fn prune_expired_locked(&mut self, now: u64) {
        let expired_ids: Vec<String> = self
            .reserved_rounds
            .iter()
            .filter(|(_, r)| matches!(r.status, RoundStatus::Reserved) && now >= r.expires_at)
            .map(|(id, _)| id.clone())
            .collect();

        if expired_ids.is_empty() {
            return;
        }

        if let Err(err) = self.store.delete_rounds(&expired_ids) {
            tracing::warn!(%err, "failed to prune expired reservations from state DB");
        }

        for id in expired_ids {
            if let Some(round) = self.reserved_rounds.remove(&id) {
                for op in round.outpoints {
                    self.reserved_outpoints.remove(&op);
                }
                tracing::info!(round_id = %id, "Maker pruned expired unsigned reservation");
            }
        }
    }

    fn remove_finished_rounds_for_lock(&mut self, lock_id: &str) {
        let finished_rounds: Vec<String> = self
            .reserved_rounds
            .iter()
            .filter(|(_, r)| matches!(&r.status, RoundStatus::Signed { lock_id: id } if id == lock_id))
            .map(|(k, _)| k.clone())
            .collect();
        for round_id in finished_rounds {
            if let Err(err) = self.store.delete_round(&round_id) {
                tracing::warn!(%round_id, %err, "failed to delete settled round from state DB");
            }
            if let Some(round) = self.reserved_rounds.remove(&round_id) {
                for op in round.outpoints {
                    self.reserved_outpoints.remove(&op);
                }
            }
        }
    }
}

/// RAII rollback guard that reverts a round from `RoundStatus::Signing` back to
/// `RoundStatus::Reserved` if `process_sign` exits or is cancelled before `accept_tx_lock`
/// succeeds.
struct SigningGuard<'a> {
    state: &'a Mutex<MakerState>,
    round_id: String,
    armed: bool,
}

impl<'a> SigningGuard<'a> {
    fn new(state: &'a Mutex<MakerState>, round_id: String) -> Self {
        Self {
            state,
            round_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SigningGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            if let Some(entry) = state.reserved_rounds.get_mut(&self.round_id) {
                if matches!(entry.status, RoundStatus::Signing) {
                    entry.status = RoundStatus::Reserved;
                }
            }
        }
    }
}

/// Transport-agnostic ZeroChange Maker protocol engine.
///
/// Can be served over HTTP via [`crate::transport::http::maker_router`], over Nostr NIP-17 via
/// [`crate::transport::nostr::NostrMakerNode`], or both simultaneously.
pub struct MakerService<T: Transport + 'static, B: BitcoinBackend + 'static> {
    wallet: Arc<Wallet<T>>,
    btc: Arc<B>,
    config: MakerConfig,
    headroom: Arc<dyn HeadroomProvider>,
    state: Mutex<MakerState>,
}

impl<T: Transport + 'static, B: BitcoinBackend + 'static> MakerService<T, B> {
    /// Opens or initializes a [`MakerService`] using [`StaticCapHeadroom`] derived from
    /// `config.max_ecash_change_sat`.
    pub fn open(
        wallet: Arc<Wallet<T>>,
        btc: Arc<B>,
        config: MakerConfig,
    ) -> Result<Self, CoreError> {
        let headroom = Arc::new(StaticCapHeadroom::new(config.max_ecash_change_sat));
        Self::open_with_headroom(wallet, btc, config, headroom)
    }

    /// Opens or initializes a [`MakerService`] with a custom [`HeadroomProvider`]
    /// (for example backed by live `licash-contracts` recovery contracts).
    pub fn open_with_headroom(
        wallet: Arc<Wallet<T>>,
        btc: Arc<B>,
        config: MakerConfig,
        headroom: Arc<dyn HeadroomProvider>,
    ) -> Result<Self, CoreError> {
        let mut store = MakerStore::open(config.state_db_path.as_deref())?;

        let mut pending_owed = HashMap::new();
        let mut settled_lock_ids = HashSet::new();
        for owed in wallet.owed_tx_locks()? {
            if owed.settled.is_some() {
                settled_lock_ids.insert(owed.id);
            } else {
                pending_owed.insert(owed.id, owed.amount.sat_ceil());
            }
        }

        let loaded = store.load(btc.network(), &settled_lock_ids)?;
        let mut maker_state = MakerState {
            store,
            reserved_rounds: loaded.reserved_rounds,
            reserved_outpoints: loaded.reserved_outpoints,
            used_podle_commitments: loaded.used_podle_commitments,
            pending_owed,
        };
        maker_state.prune_expired_locked(now_unix_secs());

        Ok(Self {
            wallet,
            btc,
            config,
            headroom,
            state: Mutex::new(maker_state),
        })
    }

    /// Creates a new [`MakerService`], panicking if SQLite initialization fails.
    /// Prefer [`MakerService::open`] when opening a persistent `state_db_path`.
    pub fn new(wallet: Arc<Wallet<T>>, btc: Arc<B>, config: MakerConfig) -> Self {
        Self::open(wallet, btc, config).expect("failed to initialize MakerService state DB")
    }

    /// Returns a reference to this Maker's static configuration.
    pub fn config(&self) -> &MakerConfig {
        &self.config
    }

    /// Deletes any expired unsigned reservations (`RoundStatus::Reserved` and
    /// `now >= expires_at`) from both memory and SQLite, freeing their UTXOs and headroom.
    pub fn prune_expired(&self) {
        let mut state = self.state.lock().expect("MakerService state lock poisoned");
        state.prune_expired_locked(now_unix_secs());
    }

    fn hub_balance_sat(&self) -> u64 {
        let target = self.config.hub_url.trim_end_matches('/');
        match self.wallet.balance() {
            Ok(balances) => balances
                .into_iter()
                .filter(|b| b.hub.trim_end_matches('/') == target)
                .fold(0u64, |acc, b| {
                    acc.saturating_add(b.available.sat_ceil())
                        .saturating_add(b.pending.sat_ceil())
                }),
            Err(err) => {
                tracing::warn!(
                    maker_id = %self.config.maker_id,
                    %err,
                    "failed to query LiCash wallet balance for headroom calculation"
                );
                // Fail closed so the Maker stops advertising headroom if wallet balance is unreadable.
                u64::MAX
            }
        }
    }

    fn compute_headroom_locked(&self, state: &MakerState, hub_balance_sat: u64) -> u64 {
        let ctx = state.headroom_context(&self.config.hub_url, hub_balance_sat);
        self.headroom.available_headroom_sat(&ctx)
    }

    /// Returns remaining ecash-change headroom in satoshis from the configured [`HeadroomProvider`].
    pub fn available_headroom_sat(&self) -> u64 {
        let hub_balance_sat = self.hub_balance_sat();
        let mut state = self.state.lock().expect("MakerService state lock poisoned");
        state.prune_expired_locked(now_unix_secs());
        self.compute_headroom_locked(&state, hub_balance_sat)
    }

    /// Builds the current [`MakerOffer`] advertisement for this Maker.
    pub fn offer(&self) -> MakerOffer {
        MakerOffer {
            network: self.config.network.clone(),
            hub: self.config.hub_url.clone(),
            maker_id: self.config.maker_id.clone(),
            min_equal_sat: self.config.min_equal_sat,
            max_equal_sat: self.config.max_equal_sat,
            max_ecash_change_sat: self.available_headroom_sat(),
            fee_base_sat: self.config.fee_base_sat,
            fee_ppm: self.config.fee_ppm,
            min_depth: self.config.min_depth,
            max_expiry_blocks: self.config.max_expiry_blocks,
            min_confirmations: self.config.min_confirmations,
            modes: self.config.modes.clone(),
            require_podle: self.config.require_podle,
        }
    }

    /// Builds an [`axum::Router`] serving `/v1/offer`, `/v1/fill`, `/v1/sign`, and `/v1/abort`.
    pub fn router(self: Arc<Self>) -> axum::Router {
        crate::transport::http::maker_router(self)
    }

    /// Polls all unsettled owed LiCash `tx-lock`s, releasing finished round reservations,
    /// and returns every newly settled [`TxOwed`].
    pub async fn poll_settlements(&self) -> Result<Vec<TxOwed>, CoreError> {
        self.prune_expired();
        let owed_list = self.wallet.owed_tx_locks()?;
        let mut newly_settled = Vec::new();

        for owed in owed_list {
            if owed.settled.is_some() {
                let mut state = self.state.lock().expect("MakerService state lock poisoned");
                state.pending_owed.remove(&owed.id);
                state.remove_finished_rounds_for_lock(&owed.id);
                continue;
            }
            let updated = self.wallet.follow_owed_tx_lock(&owed.id).await?;
            if updated.settled.is_some() {
                let mut state = self.state.lock().expect("MakerService state lock poisoned");
                state.pending_owed.remove(&updated.id);
                state.remove_finished_rounds_for_lock(&updated.id);
                newly_settled.push(updated);
            }
        }

        Ok(newly_settled)
    }

    /// Handles a transport-agnostic Step 1 `fill` request, validating PoDLE, reserving
    /// a Maker UTXO, and persisting the reservation in SQLite.
    pub async fn handle_fill_request(
        &self,
        req: FillRequest,
    ) -> Result<MakerFillResponse, MakerReject> {
        self.prune_expired();

        if req.round_id.trim().is_empty() {
            return Err(MakerReject::bad_request("round_id must not be empty"));
        }
        if req.hub.trim_end_matches('/') != self.config.hub_url.trim_end_matches('/') {
            return Err(MakerReject::bad_request(format!(
                "hub mismatch: expected '{}', got '{}'",
                self.config.hub_url, req.hub
            )));
        }
        if !self.config.modes.contains(&req.mode) {
            return Err(MakerReject::bad_request(format!(
                "mode {:?} is not enabled on this maker",
                req.mode
            )));
        }
        if req.equal_sat < DUST_LIMIT_SAT
            || req.equal_sat < self.config.min_equal_sat
            || req.equal_sat > self.config.max_equal_sat
        {
            return Err(MakerReject::bad_request(format!(
                "equal_sat ({}) outside allowed range [{}..={}]",
                req.equal_sat, self.config.min_equal_sat, self.config.max_equal_sat
            )));
        }

        let podle_commitment = if self.config.require_podle {
            let Some(podle) = req.podle.as_ref() else {
                return Err(MakerReject::bad_request("PoDLE proof required"));
            };

            let commitment = podle
                .verify(&req.round_id)
                .map_err(|e| MakerReject::bad_request(format!("invalid PoDLE proof: {e}")))?;

            {
                let state = self.state.lock().expect("MakerService state lock poisoned");
                if state.used_podle_commitments.contains(&commitment) {
                    return Err(MakerReject::conflict("PoDLE commitment already used"));
                }
            }

            let podle_outpoint = podle
                .outpoint()
                .map_err(|e| MakerReject::bad_request(format!("invalid PoDLE outpoint: {e}")))?;
            let expected_spk = podle
                .p2wpkh_script_pubkey()
                .map_err(|e| MakerReject::bad_request(format!("invalid PoDLE pubkey: {e}")))?;

            let txout = self
                .btc
                .get_txout(podle_outpoint)
                .await
                .map_err(|e| MakerReject::internal(format!("failed to verify PoDLE UTXO: {e}")))?;
            let Some(txout) = txout else {
                return Err(MakerReject::bad_request(format!(
                    "PoDLE UTXO {podle_outpoint} does not exist or is already spent"
                )));
            };
            if txout.script_pubkey != expected_spk {
                return Err(MakerReject::bad_request(
                    "PoDLE UTXO scriptPubKey does not match proof public key",
                ));
            }
            Some(commitment)
        } else {
            None
        };

        let fee_sat = self.config.fee_for(req.equal_sat);
        let utxos = self
            .btc
            .list_unspent(self.config.min_confirmations)
            .await
            .map_err(|e| MakerReject::internal(format!("failed to list unspent UTXOs: {e}")))?;

        let hub_balance_sat = self.hub_balance_sat();

        // Fast pre-check before allocating a fresh Bitcoin address.
        {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            state.prune_expired_locked(now_unix_secs());
            if state.reserved_rounds.contains_key(&req.round_id) {
                return Err(MakerReject::conflict(format!(
                    "round '{}' is already reserved",
                    req.round_id
                )));
            }
            if let Some(commit) = podle_commitment {
                if state.used_podle_commitments.contains(&commit) {
                    return Err(MakerReject::conflict("PoDLE commitment already used"));
                }
            }
            let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
            if select_smallest_utxo(
                &utxos,
                &state.reserved_outpoints,
                req.equal_sat,
                fee_sat,
                headroom,
            )
            .is_none()
            {
                return Err(MakerReject::unprocessable(format!(
                    "no eligible UTXO for equal_sat={} within available headroom={} sat",
                    req.equal_sat, headroom
                )));
            }
        }

        let equal_address = self.btc.fresh_address().await.map_err(|e| {
            MakerReject::internal(format!("failed to allocate fresh address: {e}"))
        })?;
        let licash_address = self.wallet.address();
        let licash_address_hex = hex::encode(licash_address.to_bytes());
        let abort_token = Uuid::new_v4().to_string();
        let hub_balance_sat = self.hub_balance_sat();

        // Atomic reservation under mutex + SQLite transaction.
        let (utxo_ref, excess_sat) = {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            let now = now_unix_secs();
            state.prune_expired_locked(now);

            if state.reserved_rounds.contains_key(&req.round_id) {
                return Err(MakerReject::conflict(format!(
                    "round '{}' is already reserved",
                    req.round_id
                )));
            }
            if let Some(commit) = podle_commitment {
                if state.used_podle_commitments.contains(&commit) {
                    return Err(MakerReject::conflict("PoDLE commitment already used"));
                }
            }

            let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
            let Some(chosen) = select_smallest_utxo(
                &utxos,
                &state.reserved_outpoints,
                req.equal_sat,
                fee_sat,
                headroom,
            ) else {
                return Err(MakerReject::unprocessable(format!(
                    "no eligible UTXO for equal_sat={} within available headroom={} sat",
                    req.equal_sat, headroom
                )));
            };

            let excess_sat = chosen.amount_sat - req.equal_sat;
            let utxo_ref = UtxoRef {
                txid: chosen.outpoint.txid.to_string(),
                vout: chosen.outpoint.vout,
                amount_sat: chosen.amount_sat,
                script_pubkey_hex: hex::encode(chosen.script_pubkey.as_bytes()),
            };
            let inputs = vec![utxo_ref.clone()];
            let inputs_json = serde_json::to_string(&inputs).map_err(|e| {
                MakerReject::internal(format!("failed to serialize reserved inputs: {e}"))
            })?;
            let expires_at = now.saturating_add(self.config.reservation_ttl_secs);

            state
                .store
                .insert_reservation(
                    &req.round_id,
                    req.mode,
                    req.equal_sat,
                    &inputs_json,
                    &equal_address.to_string(),
                    &licash_address_hex,
                    excess_sat,
                    fee_sat,
                    &abort_token,
                    expires_at,
                    podle_commitment,
                    now,
                )
                .map_err(|e| {
                    MakerReject::internal(format!("failed to persist reserved round: {e}"))
                })?;

            state.reserved_outpoints.insert(chosen.outpoint);
            if let Some(commit) = podle_commitment {
                state.used_podle_commitments.insert(commit);
            }
            state.reserved_rounds.insert(
                req.round_id.clone(),
                ReservedRound {
                    mode: req.mode,
                    equal_sat: req.equal_sat,
                    inputs,
                    outpoints: vec![chosen.outpoint],
                    equal_address: equal_address.clone(),
                    licash_address,
                    excess_sat,
                    fee_sat,
                    abort_token: abort_token.clone(),
                    expires_at,
                    status: RoundStatus::Reserved,
                },
            );

            (utxo_ref, excess_sat)
        };

        tracing::info!(
            maker_id = %self.config.maker_id,
            round_id = %req.round_id,
            equal_sat = req.equal_sat,
            excess_sat,
            fee_sat,
            "Maker reserved UTXO for round"
        );

        Ok(MakerFillResponse {
            round_id: req.round_id,
            inputs: vec![utxo_ref],
            equal_address: equal_address.to_string(),
            licash_address_hex,
            excess_sat,
            fee_sat,
            abort_token,
        })
    }

    /// Handles a transport-agnostic Step 3 `sign` request, verifying the CoinJoin PSBT
    /// (including rejecting any unoffered Maker-owned inputs), accepting the certified
    /// LiCash `TxHandover`, and returning the Maker's partial signature.
    pub async fn handle_sign_request(
        &self,
        req: SignRequest,
    ) -> Result<SignResponse, MakerReject> {
        // Atomically transition `Reserved -> Signing` under the lock so concurrent `sign` or
        // `abort` requests for the same `round_id` cannot race `accept_tx_lock` / signing.
        let (round, other_reserved_outpoints) = {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            let now = now_unix_secs();
            state.prune_expired_locked(now);

            let Some(round) = state.reserved_rounds.get_mut(&req.round_id) else {
                return Err(MakerReject::not_found(format!(
                    "unknown round_id '{}'",
                    req.round_id
                )));
            };
            match &round.status {
                RoundStatus::Signing => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' is already being signed",
                        req.round_id
                    )));
                }
                RoundStatus::Signed { .. } => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' has already been signed",
                        req.round_id
                    )));
                }
                RoundStatus::Reserved => {
                    if now >= round.expires_at {
                        return Err(MakerReject::not_found(format!(
                            "round '{}' reservation has expired",
                            req.round_id
                        )));
                    }
                    round.status = RoundStatus::Signing;
                }
            }
            let cloned = round.clone();
            let offered: HashSet<OutPoint> = cloned.outpoints.iter().copied().collect();
            let other_reserved: HashSet<OutPoint> = state
                .reserved_outpoints
                .iter()
                .copied()
                .filter(|op| !offered.contains(op))
                .collect();
            (cloned, other_reserved)
        };

        // Reverts `Signing -> Reserved` if we fail or are cancelled before `accept_tx_lock`.
        let mut signing_guard = SigningGuard::new(&self.state, req.round_id.clone());

        let psbt = psbt_from_base64(&req.psbt_base64)
            .map_err(|e| MakerReject::bad_request(format!("invalid psbt_base64: {e}")))?;
        let handover_bytes = hex::decode(&req.tx_handover_hex)
            .map_err(|e| MakerReject::bad_request(format!("invalid tx_handover_hex: {e}")))?;

        let (txid, _stripped) = verify_maker_psbt(
            &psbt,
            round.mode,
            round.equal_sat,
            &round.inputs,
            &round.equal_address,
        )
        .map_err(|e| MakerReject::bad_request(format!("PSBT verification failed: {e}")))?;

        // Layer 1 defense: reject BEFORE accepting the tx-lock if the PSBT spends any
        // unoffered UTXO owned by this Maker (either another reserved round's input or any
        // unspent UTXO in the wallet, including 0-conf).
        let offered_set: HashSet<OutPoint> = round.outpoints.iter().copied().collect();
        let wallet_utxos = self
            .btc
            .list_unspent(0)
            .await
            .map_err(|e| MakerReject::internal(format!("failed to verify wallet inputs: {e}")))?;
        let wallet_outpoints: HashSet<OutPoint> =
            wallet_utxos.iter().map(|u| u.outpoint).collect();

        for txin in &psbt.unsigned_tx.input {
            let op = txin.previous_output;
            if offered_set.contains(&op) {
                continue;
            }
            if other_reserved_outpoints.contains(&op) || wallet_outpoints.contains(&op) {
                return Err(MakerReject::bad_request(format!(
                    "PSBT contains unoffered maker input {op}"
                )));
            }
        }

        let tip = self
            .btc
            .tip()
            .await
            .map_err(|e| MakerReject::internal(format!("failed to fetch chain tip: {e}")))?
            .height;
        let latest_expiry = tip.saturating_add(self.config.max_expiry_blocks);

        let payout_sat = round
            .excess_sat
            .checked_add(round.fee_sat)
            .ok_or_else(|| MakerReject::bad_request("maker payout arithmetic overflow"))?;
        let payout_msat = Msat::from_sat(payout_sat)
            .ok_or_else(|| MakerReject::bad_request("maker payout exceeds Msat range"))?;

        let expected = TxExpected {
            txid: txid.to_byte_array(),
            amount: payout_msat,
            min_depth: self.config.min_depth.max(req.min_depth),
            latest_expiry,
        };

        let owed = self
            .wallet
            .accept_tx_lock(&handover_bytes, &expected)
            .await
            .map_err(|e| MakerReject::bad_request(format!("tx-lock handover rejected: {e}")))?;

        // Once `accept_tx_lock` has recorded the owed lock in the LiCash wallet, we MUST NOT
        // roll the reservation back to `Reserved` (the UTXO must stay locked until settlement).
        signing_guard.disarm();

        // Persist `accepted_lock_id` to SQLite BEFORE signing the PSBT so the UTXO
        // stays locked across restarts and cannot be freed via `/v1/abort`.
        {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            let persist_res = state.store.mark_signed(&req.round_id, &owed.id);
            state.pending_owed.insert(owed.id.clone(), payout_sat);
            if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                entry.status = RoundStatus::Signed {
                    lock_id: owed.id.clone(),
                };
            }
            persist_res.map_err(|e| {
                MakerReject::internal(format!("failed to persist accepted_lock_id: {e}"))
            })?;
        }

        if self.config.refuse_signing_for_test {
            tracing::warn!(
                maker_id = %self.config.maker_id,
                round_id = %req.round_id,
                lock_id = %owed.id,
                "Maker refusing to sign PSBT (refuse_signing_for_test enabled)"
            );
            return Err(MakerReject::service_unavailable(
                "maker refusing to sign for test",
            ));
        }

        // Layer 2 defense: sign ONLY the explicitly offered Maker outpoints.
        let signed_psbt = self
            .btc
            .sign_psbt_inputs(&psbt, &round.outpoints)
            .await
            .map_err(|e| MakerReject::internal(format!("PSBT signing failed: {e}")))?;

        // Layer 3 defense: verify no signatures were added outside `offered_set`.
        verify_only_allowed_inputs_signed(&psbt, &signed_psbt, &offered_set).map_err(|msg| {
            MakerReject::internal(format!("PSBT post-sign safety check failed: {msg}"))
        })?;

        tracing::info!(
            maker_id = %self.config.maker_id,
            round_id = %req.round_id,
            %txid,
            lock_id = %owed.id,
            payout_sat,
            "Maker accepted tx-lock and signed PSBT"
        );

        Ok(SignResponse {
            round_id: req.round_id,
            partial_psbt_base64: psbt_to_base64(&signed_psbt),
        })
    }

    /// Handles a transport-agnostic `abort` request, releasing unsigned UTXO reservations
    /// when authenticated by the round's `abort_token`.
    pub fn handle_abort_request(&self, req: AbortRequest) -> Result<AbortResponse, MakerReject> {
        let mut state = self.state.lock().expect("MakerService state lock poisoned");
        let Some(round) = state.reserved_rounds.get(&req.round_id) else {
            return Ok(AbortResponse { released: false });
        };

        if !constant_time_eq(round.abort_token.as_bytes(), req.abort_token.as_bytes()) {
            return Err(MakerReject::forbidden("invalid abort_token"));
        }
        match &round.status {
            RoundStatus::Signing => {
                return Err(MakerReject::conflict(
                    "cannot abort round while signing is in progress",
                ));
            }
            RoundStatus::Signed { .. } => {
                return Err(MakerReject::conflict(
                    "cannot abort round after tx-lock acceptance / signing",
                ));
            }
            RoundStatus::Reserved => {}
        }

        state.store.delete_round(&req.round_id).map_err(|e| {
            MakerReject::internal(format!("failed to delete aborted round from state DB: {e}"))
        })?;

        if let Some(removed) = state.reserved_rounds.remove(&req.round_id) {
            for op in removed.outpoints {
                state.reserved_outpoints.remove(&op);
            }
            tracing::info!(
                maker_id = %self.config.maker_id,
                round_id = %req.round_id,
                reason = %req.reason,
                "Maker released reserved round UTXOs"
            );
        }

        Ok(AbortResponse { released: true })
    }
}

fn verify_only_allowed_inputs_signed(
    before: &Psbt,
    after: &Psbt,
    allowed: &HashSet<OutPoint>,
) -> Result<(), String> {
    if after.unsigned_tx != before.unsigned_tx || after.inputs.len() != before.inputs.len() {
        return Err("signed PSBT unsigned_tx or input count mismatch".into());
    }
    for (idx, txin) in before.unsigned_tx.input.iter().enumerate() {
        if allowed.contains(&txin.previous_output) {
            continue;
        }
        let b = &before.inputs[idx];
        let a = &after.inputs[idx];
        if a.partial_sigs != b.partial_sigs
            || a.final_script_witness != b.final_script_witness
            || a.final_script_sig != b.final_script_sig
        {
            return Err(format!(
                "wallet added signature to unoffered input {}",
                txin.previous_output
            ));
        }
    }
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn select_smallest_utxo<'a>(
    utxos: &'a [zerochange_btc::WalletUtxo],
    reserved: &HashSet<OutPoint>,
    equal_sat: u64,
    fee_sat: u64,
    headroom_sat: u64,
) -> Option<&'a zerochange_btc::WalletUtxo> {
    utxos
        .iter()
        .filter(|u| !reserved.contains(&u.outpoint))
        .filter(|u| u.script_pubkey.is_p2wpkh())
        .filter(|u| u.amount_sat >= equal_sat)
        .filter(|u| {
            let excess = u.amount_sat - equal_sat;
            match excess.checked_add(fee_sat) {
                Some(payout) => payout > 0 && payout <= headroom_sat,
                None => false,
            }
        })
        .min_by_key(|u| (u.amount_sat, u.outpoint))
}

/// Transport-agnostic rejection returned by [`MakerService`] RPC handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakerReject {
    pub status: u16,
    pub message: String,
}

impl MakerReject {
    pub(crate) fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            message: msg.into(),
        }
    }

    pub(crate) fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: 403,
            message: msg.into(),
        }
    }

    pub(crate) fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: 404,
            message: msg.into(),
        }
    }

    pub(crate) fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: 409,
            message: msg.into(),
        }
    }

    pub(crate) fn unprocessable(msg: impl Into<String>) -> Self {
        Self {
            status: 422,
            message: msg.into(),
        }
    }

    pub(crate) fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: 500,
            message: msg.into(),
        }
    }

    pub(crate) fn service_unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: 503,
            message: msg.into(),
        }
    }
}

impl std::fmt::Display for MakerReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "maker rejected request (status {}): {}",
            self.status, self.message
        )
    }
}

impl std::error::Error for MakerReject {}
