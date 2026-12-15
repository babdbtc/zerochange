//! Transport-agnostic ZeroChange Maker protocol engine, headroom accounting,
//! UTXO reservation state machine, and bidirectional Change-Sweep recovery.

mod store;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::{Address, OutPoint, Psbt, Transaction, Txid};
use licash::address::Address as LicashAddress;
use licash_wallet::{Lock, LockState, Msat, Transport, TxExpected, TxLockTerms, TxOwed, Wallet};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zerochange_btc::{BitcoinBackend, BtcError};
use zerochange_proto::{
    build_conflict_tx, estimate_p2wpkh_psbt_vbytes, estimate_p2wpkh_tx_vbytes,
    merge_and_finalize_p2wpkh_psbt, psbt_from_base64, psbt_to_base64,
    verify_maker_psbt_with_policy, verify_sweep_payjoin_psbt, AbortRequest, AbortResponse,
    FillRequest, MakerFillResponse, MakerOffer, RoundMode, SignRequest, SignResponse,
    SweepFinalizeRequest, SweepFinalizeResponse, SweepLockRequest, SweepLockResponse, UtxoRef,
    DUST_LIMIT_SAT,
};

use crate::CoreError;

use self::store::{MakerStore, NewOutgoingSweep};
pub use self::store::{OutgoingSweepRecord, OutgoingSweepState};

fn default_reservation_ttl_secs() -> u64 {
    120
}

fn default_sweep_sign_timeout_secs() -> u64 {
    60
}

fn default_min_sweep_expiry_blocks() -> u32 {
    6
}

/// Minimum blocks before `lock_expiry` at which the Maker stops waiting for an unconfirmed
/// Change-Sweep PayJoin transaction and broadcasts its pre-signed conflict transaction.
const SWEEP_EXPIRY_SAFETY_MARGIN_BLOCKS: u32 = 2;

/// Maximum additional depth blocks above `min_allowed_depth` accepted in `ChangeSweep`.
const MAX_SWEEP_EXTRA_DEPTH_BLOCKS: u32 = 24;

/// Maximum accepted Change-Sweep PayJoin miner feerate (sat/vB), matching Bitcoin Core's
/// default 0.10 BTC/kvB `maxfeerate` ceiling.
const MAX_SWEEP_MINER_FEERATE_SAT_PER_VB: u64 = 10_000;

/// Static configuration for a ZeroChange Maker node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MakerConfig {
    pub hub_url: String,
    pub maker_id: String,
    pub network: String,
    pub min_equal_sat: u64,
    pub max_equal_sat: u64,
    pub max_ecash_change_sat: u64,
    /// Optional cap on outgoing LiCash ecash spent in [`RoundMode::ChangeSweep`].
    /// When `None`, the Maker advertises up to its full available hub balance.
    #[serde(default)]
    pub max_ecash_spend_sat: Option<u64>,
    pub fee_base_sat: u64,
    pub fee_ppm: u64,
    pub min_depth: u32,
    pub max_expiry_blocks: u32,
    /// Minimum blocks above the hub's scanned tip height required for outgoing
    /// [`RoundMode::ChangeSweep`] `tx-lock` expiry (clamped to `>= 2` so the conflict-sighting
    /// window `(start, expiry)` is never empty).
    #[serde(default = "default_min_sweep_expiry_blocks")]
    pub min_sweep_expiry_blocks: u32,
    pub min_confirmations: u32,
    pub modes: Vec<RoundMode>,
    pub require_podle: bool,
    pub refuse_signing_for_test: bool,
    #[serde(default)]
    pub state_db_path: Option<PathBuf>,
    #[serde(default = "default_reservation_ttl_secs")]
    pub reservation_ttl_secs: u64,
    /// Seconds the Maker waits for a Taker's `SweepFinalizeRequest` after locking outgoing ecash
    /// before recovery broadcasts the Maker's pre-signed conflict transaction.
    #[serde(default = "default_sweep_sign_timeout_secs")]
    pub sweep_sign_timeout_secs: u64,
    /// Optional explicit fee in satoshis for the Maker's pre-signed Change-Sweep conflict tx.
    /// When `None`, dynamically estimated via `estimate_feerate_sat_per_vb(2) * vbytes(1, 1)`.
    #[serde(default)]
    pub conflict_fee_sat: Option<u64>,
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

    /// Computes the Maker's fee in satoshis for a bidirectional PayJoin `delta_sat`:
    /// `fee_base_sat + ceil(delta_sat * fee_ppm / 1_000_000)`.
    pub fn fee_for_delta(&self, delta_sat: u64) -> u64 {
        self.fee_for(delta_sat)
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
            max_ecash_spend_sat: None,
            fee_base_sat: 500,
            fee_ppm: 500,
            min_depth: 1,
            max_expiry_blocks: 60,
            min_sweep_expiry_blocks: default_min_sweep_expiry_blocks(),
            min_confirmations: 1,
            modes: vec![
                RoundMode::CoinJoin,
                RoundMode::PayJoin,
                RoundMode::ChangeSweep,
            ],
            require_podle: true,
            refuse_signing_for_test: false,
            state_db_path: None,
            reservation_ttl_secs: default_reservation_ttl_secs(),
            sweep_sign_timeout_secs: default_sweep_sign_timeout_secs(),
            conflict_fee_sat: None,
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

/// Action taken by [`MakerService::poll_outgoing_sweeps`] for a single persisted outgoing sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum OutgoingSweepAction {
    /// Outgoing LiCash `tx-lock` settled on the pay branch (PayJoin confirmed at depth).
    SettledPaid { lock_id: String, txid: String },
    /// Outgoing LiCash `tx-lock` settled on the refund branch (Maker conflict tx confirmed at depth).
    SettledRefunded { lock_id: String },
    /// Sweep had no certified lock on the hub and was safely abandoned.
    Abandoned { reason: String },
    /// Finalized PayJoin transaction was (re-)broadcast; awaiting confirmation depth.
    BroadcastPayJoin { lock_id: String, txid: String },
    /// Pre-signed Maker conflict transaction was (re-)broadcast; awaiting depth for ecash refund.
    BroadcastConflict {
        lock_id: String,
        conflict_txid: String,
    },
    /// Sweep is still pending Taker finalization or on-chain confirmation depth.
    AwaitingSettlement {
        lock_id: String,
        state: OutgoingSweepState,
    },
}

/// Summary of polling or recovering a single active outgoing Change-Sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutgoingSweepUpdate {
    pub round_id: String,
    pub payjoin_txid: Txid,
    pub conflict_txid: Txid,
    pub previous_state: OutgoingSweepState,
    pub current_state: OutgoingSweepState,
    pub action: OutgoingSweepAction,
}

/// Lifecycle state of a reserved Maker round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RoundStatus {
    /// Reserved by Step 1 (`fill`), eligible for expiry pruning or authenticated `abort`.
    Reserved,
    /// Step 3 (`sign`) or Change-Sweep Step 2 (`sweep/lock`) is actively executing.
    /// Blocks duplicate calls, `abort`, and expiry pruning until resolved.
    Signing,
    /// Incoming `tx-lock` has been accepted and persisted; UTXOs stay locked until on-chain settlement.
    Signed { lock_id: String },
    /// Change-Sweep Step 2 (`sweep/lock`) has persisted `Locking` to SQLite and is actively
    /// calling `Wallet::lock_tx`. Blocks abort, expiry pruning, and concurrent `poll_outgoing_sweeps`;
    /// rolls into `SweepLocking` (never `Reserved`) if cancelled.
    SweepLockingInFlight,
    /// Outgoing Change-Sweep persisted in `Locking` before crash or cancellation without a
    /// resolved `lock_id` yet; UTXOs stay locked until `poll_outgoing_sweeps` resolves the lock state.
    SweepLocking,
    /// Outgoing Change-Sweep `tx-lock` has been created and persisted; awaiting Taker's
    /// `SweepFinalizeRequest` or Maker conflict-tx recovery after `sign_deadline`.
    SweepLocked { lock_id: String },
    /// Change-Sweep Step 3 (`sweep/finalize`) is actively signing, finalizing, and broadcasting.
    SweepFinalizing { lock_id: String },
    /// Change-Sweep transaction (or conflict fallback) has been finalized/submitted; UTXOs stay
    /// locked until `poll_outgoing_sweeps` observes terminal settlement.
    SweepFinalized { lock_id: String },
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
    pub(crate) podle_outpoint: Option<OutPoint>,
    pub(crate) exact_output_count: Option<usize>,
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
        // Count both `Reserved` and in-flight `Signing` non-`ChangeSweep` rounds as unsigned
        // reservations; `ChangeSweep` spends ecash rather than consuming incoming contract
        // headroom, and `Signed` rounds are accounted for in `pending_owed` / `hub_balance_sat`.
        let reserved_unsigned_sat: u64 = self
            .reserved_rounds
            .values()
            .filter(|r| {
                r.mode != RoundMode::ChangeSweep && !matches!(r.status, RoundStatus::Signed { .. })
            })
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

    fn reserved_outgoing_ecash_sat(&self) -> u64 {
        // Count only pre-lock `ChangeSweep` reservations (`Reserved`, `Signing`,
        // `SweepLockingInFlight`, and unresolved `SweepLocking`); once `SweepLocked`,
        // `licash-wallet` has already deducted the lock from `wallet.balance().available`.
        self.reserved_rounds
            .values()
            .filter(|r| {
                r.mode == RoundMode::ChangeSweep
                    && matches!(
                        r.status,
                        RoundStatus::Reserved
                            | RoundStatus::Signing
                            | RoundStatus::SweepLockingInFlight
                            | RoundStatus::SweepLocking
                    )
            })
            .fold(0u64, |acc, r| {
                acc.saturating_add(r.excess_sat.saturating_sub(r.fee_sat))
            })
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

        let deleted_ids = match self.store.delete_rounds(&expired_ids) {
            Ok(ids) => ids,
            Err(err) => {
                tracing::warn!(%err, "failed to prune expired reservations from state DB");
                return;
            }
        };

        for id in deleted_ids {
            if !self
                .reserved_rounds
                .get(&id)
                .is_some_and(|r| matches!(r.status, RoundStatus::Reserved))
            {
                continue;
            }
            if let Some(round) = self.reserved_rounds.remove(&id) {
                for op in round.outpoints {
                    let still_referenced = self
                        .reserved_rounds
                        .values()
                        .any(|r| r.outpoints.contains(&op));
                    if !still_referenced {
                        self.reserved_outpoints.remove(&op);
                    }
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
            self.remove_round_by_id(&round_id, None);
        }
    }

    fn remove_round_by_id(&mut self, round_id: &str, extra_outpoint: Option<OutPoint>) {
        if let Err(err) = self.store.delete_round(round_id) {
            tracing::warn!(%round_id, %err, "failed to delete settled round from state DB");
        }
        if let Some(round) = self.reserved_rounds.remove(round_id) {
            for op in round.outpoints {
                self.reserved_outpoints.remove(&op);
            }
        }
        if let Some(op) = extra_outpoint {
            let still_referenced = self
                .reserved_rounds
                .values()
                .any(|r| r.outpoints.contains(&op));
            if !still_referenced {
                self.reserved_outpoints.remove(&op);
            }
        }
    }
}

/// RAII rollback guard that reverts a round from `RoundStatus::Signing` back to
/// `RoundStatus::Reserved` if `handle_sign_request` or `handle_sweep_lock_request` exits or
/// is cancelled before the `tx-lock` is accepted/created.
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

/// RAII guard that transitions a round from `RoundStatus::SweepLockingInFlight` to
/// `RoundStatus::SweepLocking` (NEVER back to `RoundStatus::Reserved`) if
/// `handle_sweep_lock_request` is cancelled or exits unexpectedly while `Wallet::lock_tx` is
/// in flight. This keeps the UTXO reserved and allows `poll_outgoing_sweeps` to recover it.
struct SweepLockingGuard<'a> {
    state: &'a Mutex<MakerState>,
    round_id: String,
    armed: bool,
}

impl<'a> SweepLockingGuard<'a> {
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

impl Drop for SweepLockingGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            if let Some(entry) = state.reserved_rounds.get_mut(&self.round_id) {
                if matches!(entry.status, RoundStatus::SweepLockingInFlight) {
                    entry.status = RoundStatus::SweepLocking;
                }
            }
        }
    }
}

/// RAII rollback guard that reverts a round from `RoundStatus::SweepFinalizing` back to
/// `RoundStatus::SweepLocked` if `handle_sweep_finalize_request` fails validation or is
/// cancelled before `final_tx_hex` is persisted.
struct SweepFinalizingGuard<'a> {
    state: &'a Mutex<MakerState>,
    round_id: String,
    lock_id: String,
    armed: bool,
}

impl<'a> SweepFinalizingGuard<'a> {
    fn new(state: &'a Mutex<MakerState>, round_id: String, lock_id: String) -> Self {
        Self {
            state,
            round_id,
            lock_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SweepFinalizingGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            if let Some(entry) = state.reserved_rounds.get_mut(&self.round_id) {
                if matches!(entry.status, RoundStatus::SweepFinalizing { .. }) {
                    entry.status = RoundStatus::SweepLocked {
                        lock_id: self.lock_id.clone(),
                    };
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

    /// Lists all active (non-terminal) outgoing Change-Sweep records ordered oldest-first.
    pub fn active_outgoing_sweeps(&self) -> Result<Vec<OutgoingSweepRecord>, CoreError> {
        self.state
            .lock()
            .expect("MakerService state lock poisoned")
            .store
            .active_sweeps()
    }

    /// Lists all persisted outgoing Change-Sweep records ordered newest-first.
    pub fn list_outgoing_sweeps(&self) -> Result<Vec<OutgoingSweepRecord>, CoreError> {
        self.state
            .lock()
            .expect("MakerService state lock poisoned")
            .store
            .list_sweeps()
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

    /// Returns spendable LiCash balance (floor satoshis) on the configured hub for outgoing
    /// [`RoundMode::ChangeSweep`] payouts. Fails closed to `0` if wallet balance cannot be read.
    pub fn hub_available_spend_sat(&self) -> u64 {
        let target = self.config.hub_url.trim_end_matches('/');
        match self.wallet.balance() {
            Ok(balances) => balances
                .into_iter()
                .filter(|b| b.hub.trim_end_matches('/') == target)
                .fold(0u64, |acc, b| acc.saturating_add(b.available.sat_floor())),
            Err(err) => {
                tracing::warn!(
                    maker_id = %self.config.maker_id,
                    %err,
                    "failed to query LiCash wallet balance for outgoing Change-Sweep spend capacity"
                );
                0
            }
        }
    }

    fn compute_headroom_locked(&self, state: &MakerState, hub_balance_sat: u64) -> u64 {
        let ctx = state.headroom_context(&self.config.hub_url, hub_balance_sat);
        self.headroom.available_headroom_sat(&ctx)
    }

    fn compute_ecash_spend_locked(&self, state: &MakerState, hub_available_sat: u64) -> u64 {
        let reserved_outgoing = state.reserved_outgoing_ecash_sat();
        let available = hub_available_sat.saturating_sub(reserved_outgoing);
        match self.config.max_ecash_spend_sat {
            Some(cap) => available.min(cap),
            None => available,
        }
    }

    /// Returns remaining ecash-change headroom in satoshis from the configured [`HeadroomProvider`].
    pub fn available_headroom_sat(&self) -> u64 {
        let mut state = self.state.lock().expect("MakerService state lock poisoned");
        state.prune_expired_locked(now_unix_secs());
        let hub_balance_sat = self.hub_balance_sat();
        self.compute_headroom_locked(&state, hub_balance_sat)
    }

    /// Returns remaining spendable ecash in satoshis available for new outgoing
    /// [`RoundMode::ChangeSweep`] rounds.
    pub fn available_ecash_spend_sat(&self) -> u64 {
        let mut state = self.state.lock().expect("MakerService state lock poisoned");
        state.prune_expired_locked(now_unix_secs());
        let hub_available_sat = self.hub_available_spend_sat();
        self.compute_ecash_spend_locked(&state, hub_available_sat)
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
            max_ecash_spend_sat: self.available_ecash_spend_sat(),
            fee_base_sat: self.config.fee_base_sat,
            fee_ppm: self.config.fee_ppm,
            min_depth: self.config.min_depth,
            max_expiry_blocks: self.config.max_expiry_blocks,
            min_confirmations: self.config.min_confirmations,
            modes: self.config.modes.clone(),
            require_podle: self.config.require_podle,
        }
    }

    /// Builds an [`axum::Router`] serving `/v1/offer`, `/v1/fill`, `/v1/sign`, `/v1/abort`,
    /// `/v1/sweep/lock`, and `/v1/sweep/finalize`.
    pub fn router(self: Arc<Self>) -> axum::Router {
        crate::transport::http::maker_router(self)
    }

    /// Polls all unsettled owed LiCash `tx-lock`s and advances/recovers any active outgoing
    /// Change-Sweep `tx-lock`s, releasing finished round reservations and returning every
    /// newly settled incoming [`TxOwed`].
    pub async fn poll_settlements(&self) -> Result<Vec<TxOwed>, CoreError> {
        self.prune_expired();
        let owed_list = match self.wallet.owed_tx_locks() {
            Ok(list) => list,
            Err(err) => {
                tracing::warn!(
                    maker_id = %self.config.maker_id,
                    %err,
                    "failed to list owed tx-locks during poll_settlements; still polling outgoing sweeps"
                );
                let _ = self.poll_outgoing_sweeps().await;
                return Err(err.into());
            }
        };
        let mut newly_settled = Vec::new();

        for owed in owed_list {
            if owed.settled.is_some() {
                let mut state = self.state.lock().expect("MakerService state lock poisoned");
                state.pending_owed.remove(&owed.id);
                state.remove_finished_rounds_for_lock(&owed.id);
                continue;
            }
            match self.wallet.follow_owed_tx_lock(&owed.id).await {
                Ok(updated) => {
                    if updated.settled.is_some() {
                        let mut state = self.state.lock().expect("MakerService state lock poisoned");
                        state.pending_owed.remove(&updated.id);
                        state.remove_finished_rounds_for_lock(&updated.id);
                        newly_settled.push(updated);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        maker_id = %self.config.maker_id,
                        lock_id = %owed.id,
                        %err,
                        "failed to follow owed tx-lock during poll_settlements; continuing"
                    );
                    continue;
                }
            }
        }

        // Always advance and recover any active outgoing Change-Sweep locks even if one or
        // more incoming owed locks failed to poll.
        if let Err(err) = self.poll_outgoing_sweeps().await {
            tracing::warn!(
                maker_id = %self.config.maker_id,
                %err,
                "failed to poll outgoing Change-Sweep locks during poll_settlements"
            );
        }

        Ok(newly_settled)
    }

    /// Polls and recovers all active outgoing Change-Sweep `tx-lock`s.
    ///
    /// For each active sweep:
    /// - Skips rounds with an in-flight RPC handler (`Signing`, `SweepLockingInFlight`,
    ///   `SweepFinalizing`) to avoid racing `Wallet::lock_tx` or finalization.
    /// - Resolves missing `lock_id` from `Wallet::locks()`, abandoning the sweep and freeing the
    ///   UTXO if no lock exists in the wallet.
    /// - Queries hub settlement via `Wallet::follow_lock`, marking `Paid`, `Refunded`, or
    ///   `Abandoned` terminally and releasing reserved UTXOs.
    /// - For `Finalized` / `Broadcast` sweeps whose conflict input is still unconfirmed near
    ///   `lock_expiry`, immediately RBF-broadcasts the pre-signed conflict tx before expiry.
    /// - For `Finalized` (or evicted `Broadcast`) sweeps whose conflict input is still unspent
    ///   well before `lock_expiry`, (re-)broadcasts the finalized PayJoin tx, falling back to
    ///   the pre-signed conflict tx on broadcast error.
    /// - For `Locking` / `Locked` sweeps past `sign_deadline` or approaching `lock_expiry`,
    ///   broadcasts the Maker's pre-signed conflict tx so the outgoing lock refunds.
    /// - For `ConflictBroadcast` sweeps whose conflict input is still unspent (or unconfirmed
    ///   near `lock_expiry`), re-broadcasts the pre-signed conflict tx.
    ///
    /// Errors on individual sweeps are recorded in SQLite and logged without blocking newer
    /// sweeps from polling or broadcasting conflict transactions on time.
    pub async fn poll_outgoing_sweeps(&self) -> Result<Vec<OutgoingSweepUpdate>, CoreError> {
        let active = self.active_outgoing_sweeps()?;
        let mut updates = Vec::with_capacity(active.len());
        for sweep in active {
            let round_id = sweep.round_id.clone();
            let in_flight = {
                let state = self.state.lock().expect("MakerService state lock poisoned");
                state.reserved_rounds.get(&round_id).is_some_and(|r| {
                    matches!(
                        r.status,
                        RoundStatus::Signing
                            | RoundStatus::SweepLockingInFlight
                            | RoundStatus::SweepFinalizing { .. }
                    )
                })
            };
            if in_flight {
                tracing::debug!(
                    maker_id = %self.config.maker_id,
                    %round_id,
                    "skipping outgoing Change-Sweep while RPC handler is in flight"
                );
                continue;
            }
            match self.poll_single_outgoing_sweep(sweep).await {
                Ok(update) => updates.push(update),
                Err(err) => {
                    let err_msg = err.to_string();
                    tracing::warn!(
                        maker_id = %self.config.maker_id,
                        %round_id,
                        %err,
                        "failed to poll outgoing Change-Sweep; recording error and continuing"
                    );
                    let state = self.state.lock().expect("MakerService state lock poisoned");
                    let _ = state.store.record_error(&round_id, &err_msg);
                }
            }
        }
        Ok(updates)
    }

    async fn poll_single_outgoing_sweep(
        &self,
        sweep: OutgoingSweepRecord,
    ) -> Result<OutgoingSweepUpdate, CoreError> {
        let previous_state = sweep.state;
        let round_id = sweep.round_id.clone();

        // 1. Resolve `lock_id` if we crashed during `Wallet::lock_tx`.
        let lock_id = match sweep.lock_id.clone() {
            Some(id) => id,
            None => match find_tx_lock_in_wallet(&self.wallet, sweep.payjoin_txid)? {
                Some(lock) => {
                    let mut state = self.state.lock().expect("MakerService state lock poisoned");
                    state
                        .store
                        .set_sweep_lock_info(&round_id, &lock.id, lock.expiry)?;
                    if let Some(entry) = state.reserved_rounds.get_mut(&round_id) {
                        if matches!(
                            entry.status,
                            RoundStatus::SweepLocking | RoundStatus::Reserved
                        ) {
                            entry.status = RoundStatus::SweepLocked {
                                lock_id: lock.id.clone(),
                            };
                        }
                    }
                    lock.id
                }
                None => {
                    let reason = "no outgoing sweep tx-lock recorded in wallet".to_string();
                    let mut state = self.state.lock().expect("MakerService state lock poisoned");
                    state.store.mark_abandoned(&round_id, &reason)?;
                    state.remove_round_by_id(&round_id, Some(sweep.conflict_input));
                    return Ok(OutgoingSweepUpdate {
                        round_id,
                        payjoin_txid: sweep.payjoin_txid,
                        conflict_txid: sweep.conflict_txid,
                        previous_state,
                        current_state: OutgoingSweepState::Abandoned,
                        action: OutgoingSweepAction::Abandoned { reason },
                    });
                }
            },
        };

        // 2. Ask the LiCash hub for the latest lock state / settlement decision.
        let followed = match self.wallet.follow_lock(&lock_id).await {
            Ok(lock) => lock,
            Err(err) => {
                let state = self.state.lock().expect("MakerService state lock poisoned");
                let _ = state.store.record_error(&round_id, &err.to_string());
                return Err(err.into());
            }
        };

        match followed.state {
            LockState::Paid(secret) => {
                let paid_txid = Txid::from_byte_array(secret).to_string();
                let mut state = self.state.lock().expect("MakerService state lock poisoned");
                state.store.mark_settled_paid(&round_id)?;
                state.remove_round_by_id(&round_id, Some(sweep.conflict_input));
                return Ok(OutgoingSweepUpdate {
                    round_id,
                    payjoin_txid: sweep.payjoin_txid,
                    conflict_txid: sweep.conflict_txid,
                    previous_state,
                    current_state: OutgoingSweepState::SettledPaid,
                    action: OutgoingSweepAction::SettledPaid {
                        lock_id,
                        txid: paid_txid,
                    },
                });
            }
            LockState::Refunded => {
                let mut state = self.state.lock().expect("MakerService state lock poisoned");
                state.store.mark_settled_refunded(&round_id)?;
                state.remove_round_by_id(&round_id, Some(sweep.conflict_input));
                return Ok(OutgoingSweepUpdate {
                    round_id,
                    payjoin_txid: sweep.payjoin_txid,
                    conflict_txid: sweep.conflict_txid,
                    previous_state,
                    current_state: OutgoingSweepState::SettledRefunded,
                    action: OutgoingSweepAction::SettledRefunded { lock_id },
                });
            }
            LockState::Abandoned(reason) => {
                let mut state = self.state.lock().expect("MakerService state lock poisoned");
                state.store.mark_abandoned(&round_id, &reason)?;
                state.remove_round_by_id(&round_id, Some(sweep.conflict_input));
                return Ok(OutgoingSweepUpdate {
                    round_id,
                    payjoin_txid: sweep.payjoin_txid,
                    conflict_txid: sweep.conflict_txid,
                    previous_state,
                    current_state: OutgoingSweepState::Abandoned,
                    action: OutgoingSweepAction::Abandoned { reason },
                });
            }
            LockState::Requested => {
                return Ok(OutgoingSweepUpdate {
                    round_id,
                    payjoin_txid: sweep.payjoin_txid,
                    conflict_txid: sweep.conflict_txid,
                    previous_state,
                    current_state: sweep.state,
                    action: OutgoingSweepAction::AwaitingSettlement {
                        lock_id,
                        state: sweep.state,
                    },
                });
            }
            LockState::Locked => {}
            other => {
                tracing::warn!(
                    maker_id = %self.config.maker_id,
                    %round_id,
                    %lock_id,
                    state = ?other,
                    "unrecognized LiCash LockState during outgoing sweep recovery"
                );
                return Ok(OutgoingSweepUpdate {
                    round_id,
                    payjoin_txid: sweep.payjoin_txid,
                    conflict_txid: sweep.conflict_txid,
                    previous_state,
                    current_state: sweep.state,
                    action: OutgoingSweepAction::AwaitingSettlement {
                        lock_id,
                        state: sweep.state,
                    },
                });
            }
        }

        // 3. The lock is live on the hub (`LockState::Locked`). Check chain height and whether
        //    the Maker's conflict input is unspent in mempool+chain (`input_unspent`) and/or
        //    still unconfirmed on-chain (`confirmed_unspent`).
        let tip_height = self.btc.tip().await?.height;
        let input_unspent = self.btc.get_txout(sweep.conflict_input).await?.is_some();
        let confirmed_unspent = self
            .btc
            .get_confirmed_txout(sweep.conflict_input)
            .await?
            .is_some();
        let near_expiry =
            tip_height >= sweep.lock_expiry.saturating_sub(SWEEP_EXPIRY_SAFETY_MARGIN_BLOCKS);

        match sweep.state {
            OutgoingSweepState::Finalized | OutgoingSweepState::Broadcast => {
                if confirmed_unspent && near_expiry {
                    tracing::warn!(
                        maker_id = %self.config.maker_id,
                        %round_id,
                        %lock_id,
                        tip_height,
                        lock_expiry = sweep.lock_expiry,
                        conflict_txid = %sweep.conflict_txid,
                        "sweep PayJoin still unconfirmed near lock_expiry; broadcasting pre-signed RBF conflict tx"
                    );
                    let conflict_tx =
                        decode_stored_tx(&sweep.conflict_tx_hex, "maker conflict")?;
                    match self.btc.broadcast(&conflict_tx).await {
                        Ok(_) => {}
                        Err(err) if is_tx_already_known_error(&err) => {}
                        Err(err) => return Err(err.into()),
                    }
                    let reason = format!(
                        "sweep payjoin still unconfirmed at height {tip_height} near lock_expiry ({}); broadcast pre-signed conflict tx",
                        sweep.lock_expiry
                    );
                    let mut state = self.state.lock().expect("MakerService state lock poisoned");
                    state
                        .store
                        .mark_conflict_broadcast(&round_id, Some(&reason))?;
                    if let Some(entry) = state.reserved_rounds.get_mut(&round_id) {
                        entry.status = RoundStatus::SweepFinalized {
                            lock_id: lock_id.clone(),
                        };
                    }
                    return Ok(OutgoingSweepUpdate {
                        round_id,
                        payjoin_txid: sweep.payjoin_txid,
                        conflict_txid: sweep.conflict_txid,
                        previous_state,
                        current_state: OutgoingSweepState::ConflictBroadcast,
                        action: OutgoingSweepAction::BroadcastConflict {
                            lock_id,
                            conflict_txid: sweep.conflict_txid.to_string(),
                        },
                    });
                }

                if input_unspent {
                    if let Some(final_hex) = sweep.final_tx_hex.as_deref() {
                        let final_tx = decode_stored_tx(final_hex, "finalized sweep payjoin")?;
                        match self.btc.broadcast(&final_tx).await {
                            Ok(_) => {
                                let state =
                                    self.state.lock().expect("MakerService state lock poisoned");
                                state.store.mark_broadcast(&round_id)?;
                                return Ok(OutgoingSweepUpdate {
                                    round_id,
                                    payjoin_txid: sweep.payjoin_txid,
                                    conflict_txid: sweep.conflict_txid,
                                    previous_state,
                                    current_state: OutgoingSweepState::Broadcast,
                                    action: OutgoingSweepAction::BroadcastPayJoin {
                                        lock_id,
                                        txid: sweep.payjoin_txid.to_string(),
                                    },
                                });
                            }
                            Err(err) if is_tx_already_known_error(&err) => {
                                let state =
                                    self.state.lock().expect("MakerService state lock poisoned");
                                state.store.mark_broadcast(&round_id)?;
                                return Ok(OutgoingSweepUpdate {
                                    round_id,
                                    payjoin_txid: sweep.payjoin_txid,
                                    conflict_txid: sweep.conflict_txid,
                                    previous_state,
                                    current_state: OutgoingSweepState::Broadcast,
                                    action: OutgoingSweepAction::AwaitingSettlement {
                                        lock_id,
                                        state: OutgoingSweepState::Broadcast,
                                    },
                                });
                            }
                            Err(err) => {
                                tracing::warn!(
                                    maker_id = %self.config.maker_id,
                                    %round_id,
                                    %lock_id,
                                    %err,
                                    "finalized sweep PayJoin broadcast failed during recovery; broadcasting pre-signed conflict tx"
                                );
                                let conflict_tx =
                                    decode_stored_tx(&sweep.conflict_tx_hex, "maker conflict")?;
                                match self.btc.broadcast(&conflict_tx).await {
                                    Ok(_) => {}
                                    Err(c_err) if is_tx_already_known_error(&c_err) => {}
                                    Err(c_err) => return Err(c_err.into()),
                                }
                                let reason = format!(
                                    "finalized sweep payjoin broadcast failed during recovery ({err}); broadcast pre-signed conflict tx"
                                );
                                let mut state =
                                    self.state.lock().expect("MakerService state lock poisoned");
                                state
                                    .store
                                    .mark_conflict_broadcast(&round_id, Some(&reason))?;
                                if let Some(entry) = state.reserved_rounds.get_mut(&round_id) {
                                    entry.status = RoundStatus::SweepFinalized {
                                        lock_id: lock_id.clone(),
                                    };
                                }
                                return Ok(OutgoingSweepUpdate {
                                    round_id,
                                    payjoin_txid: sweep.payjoin_txid,
                                    conflict_txid: sweep.conflict_txid,
                                    previous_state,
                                    current_state: OutgoingSweepState::ConflictBroadcast,
                                    action: OutgoingSweepAction::BroadcastConflict {
                                        lock_id,
                                        conflict_txid: sweep.conflict_txid.to_string(),
                                    },
                                });
                            }
                        }
                    }

                    // Defensive fallback if `final_tx_hex` was absent in a `Finalized`/`Broadcast` row.
                    let conflict_tx = decode_stored_tx(&sweep.conflict_tx_hex, "maker conflict")?;
                    match self.btc.broadcast(&conflict_tx).await {
                        Ok(_) => {}
                        Err(err) if is_tx_already_known_error(&err) => {}
                        Err(err) => return Err(err.into()),
                    }
                    let mut state = self.state.lock().expect("MakerService state lock poisoned");
                    state.store.mark_conflict_broadcast(
                        &round_id,
                        Some("finalized sweep tx missing during recovery; broadcast pre-signed conflict tx"),
                    )?;
                    if let Some(entry) = state.reserved_rounds.get_mut(&round_id) {
                        entry.status = RoundStatus::SweepFinalized {
                            lock_id: lock_id.clone(),
                        };
                    }
                    Ok(OutgoingSweepUpdate {
                        round_id,
                        payjoin_txid: sweep.payjoin_txid,
                        conflict_txid: sweep.conflict_txid,
                        previous_state,
                        current_state: OutgoingSweepState::ConflictBroadcast,
                        action: OutgoingSweepAction::BroadcastConflict {
                            lock_id,
                            conflict_txid: sweep.conflict_txid.to_string(),
                        },
                    })
                } else {
                    if sweep.state == OutgoingSweepState::Finalized {
                        let state = self.state.lock().expect("MakerService state lock poisoned");
                        state.store.mark_broadcast(&round_id)?;
                    }
                    Ok(OutgoingSweepUpdate {
                        round_id,
                        payjoin_txid: sweep.payjoin_txid,
                        conflict_txid: sweep.conflict_txid,
                        previous_state,
                        current_state: OutgoingSweepState::Broadcast,
                        action: OutgoingSweepAction::AwaitingSettlement {
                            lock_id,
                            state: OutgoingSweepState::Broadcast,
                        },
                    })
                }
            }
            OutgoingSweepState::Locking | OutgoingSweepState::Locked => {
                let now = now_unix_secs();
                if (input_unspent || confirmed_unspent)
                    && (now >= sweep.sign_deadline || near_expiry)
                {
                    let conflict_tx = decode_stored_tx(&sweep.conflict_tx_hex, "maker conflict")?;
                    match self.btc.broadcast(&conflict_tx).await {
                        Ok(_) => {}
                        Err(err) if is_tx_already_known_error(&err) => {}
                        Err(err) => return Err(err.into()),
                    }
                    let reason = if near_expiry {
                        format!(
                            "sweep lock_expiry ({}) approaching at height {tip_height}; broadcast pre-signed maker conflict tx",
                            sweep.lock_expiry
                        )
                    } else {
                        "sweep sign deadline expired; broadcast pre-signed maker conflict tx"
                            .to_string()
                    };
                    let mut state = self.state.lock().expect("MakerService state lock poisoned");
                    state
                        .store
                        .mark_conflict_broadcast(&round_id, Some(&reason))?;
                    if let Some(entry) = state.reserved_rounds.get_mut(&round_id) {
                        entry.status = RoundStatus::SweepFinalized {
                            lock_id: lock_id.clone(),
                        };
                    }
                    tracing::warn!(
                        maker_id = %self.config.maker_id,
                        %round_id,
                        %lock_id,
                        tip_height,
                        lock_expiry = sweep.lock_expiry,
                        conflict_txid = %sweep.conflict_txid,
                        "Change-Sweep sign_deadline or lock_expiry threshold reached without Taker finalization; broadcast Maker conflict tx"
                    );
                    Ok(OutgoingSweepUpdate {
                        round_id,
                        payjoin_txid: sweep.payjoin_txid,
                        conflict_txid: sweep.conflict_txid,
                        previous_state,
                        current_state: OutgoingSweepState::ConflictBroadcast,
                        action: OutgoingSweepAction::BroadcastConflict {
                            lock_id,
                            conflict_txid: sweep.conflict_txid.to_string(),
                        },
                    })
                } else {
                    Ok(OutgoingSweepUpdate {
                        round_id,
                        payjoin_txid: sweep.payjoin_txid,
                        conflict_txid: sweep.conflict_txid,
                        previous_state,
                        current_state: sweep.state,
                        action: OutgoingSweepAction::AwaitingSettlement {
                            lock_id,
                            state: sweep.state,
                        },
                    })
                }
            }
            OutgoingSweepState::ConflictBroadcast => {
                if input_unspent || (confirmed_unspent && near_expiry) {
                    let conflict_tx = decode_stored_tx(&sweep.conflict_tx_hex, "maker conflict")?;
                    match self.btc.broadcast(&conflict_tx).await {
                        Ok(_) => Ok(OutgoingSweepUpdate {
                            round_id,
                            payjoin_txid: sweep.payjoin_txid,
                            conflict_txid: sweep.conflict_txid,
                            previous_state,
                            current_state: OutgoingSweepState::ConflictBroadcast,
                            action: OutgoingSweepAction::BroadcastConflict {
                                lock_id,
                                conflict_txid: sweep.conflict_txid.to_string(),
                            },
                        }),
                        Err(err)
                            if is_tx_already_known_error(&err)
                                || (!input_unspent && matches!(err, BtcError::DoubleSpend(_))) =>
                        {
                            Ok(OutgoingSweepUpdate {
                                round_id,
                                payjoin_txid: sweep.payjoin_txid,
                                conflict_txid: sweep.conflict_txid,
                                previous_state,
                                current_state: OutgoingSweepState::ConflictBroadcast,
                                action: OutgoingSweepAction::AwaitingSettlement {
                                    lock_id,
                                    state: OutgoingSweepState::ConflictBroadcast,
                                },
                            })
                        }
                        Err(err) => Err(err.into()),
                    }
                } else {
                    Ok(OutgoingSweepUpdate {
                        round_id,
                        payjoin_txid: sweep.payjoin_txid,
                        conflict_txid: sweep.conflict_txid,
                        previous_state,
                        current_state: OutgoingSweepState::ConflictBroadcast,
                        action: OutgoingSweepAction::AwaitingSettlement {
                            lock_id,
                            state: OutgoingSweepState::ConflictBroadcast,
                        },
                    })
                }
            }
            OutgoingSweepState::SettledPaid
            | OutgoingSweepState::SettledRefunded
            | OutgoingSweepState::Abandoned => Ok(OutgoingSweepUpdate {
                round_id,
                payjoin_txid: sweep.payjoin_txid,
                conflict_txid: sweep.conflict_txid,
                previous_state,
                current_state: sweep.state,
                action: OutgoingSweepAction::AwaitingSettlement {
                    lock_id,
                    state: sweep.state,
                },
            }),
        }
    }

    /// Handles a transport-agnostic Step 1 `fill` request, validating PoDLE, reserving
    /// a Maker UTXO, and persisting the reservation in SQLite.
    ///
    /// Supports:
    /// - [`RoundMode::CoinJoin`] and legacy [`RoundMode::PayJoin`] (`target_delta_sat: None`)
    /// - Zero-change TopUp [`RoundMode::PayJoin`] (`target_delta_sat: Some(delta)`)
    /// - Reverse Change-Sweep [`RoundMode::ChangeSweep`]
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

        // Determine mode-specific fill strategy and validate request parameters up front.
        enum FillPlan {
            EqualDenom {
                equal_sat: u64,
                fee_sat: u64,
            },
            TopUp {
                delta_sat: u64,
                fee_sat: u64,
                payout_sat: u64,
            },
            ChangeSweep {
                delta_sat: u64,
                fee_sat: u64,
                payout_sat: u64,
                min_utxo_sat: u64,
            },
        }

        let plan = match (req.mode, req.target_delta_sat) {
            (RoundMode::ChangeSweep, opt_delta) => {
                let delta_sat = opt_delta.unwrap_or(req.equal_sat);
                if delta_sat == 0 {
                    return Err(MakerReject::bad_request(
                        "change_sweep target_delta_sat must be > 0",
                    ));
                }
                let fee_sat = self.config.fee_for_delta(delta_sat);
                if delta_sat <= fee_sat {
                    return Err(MakerReject::bad_request(format!(
                        "change_sweep delta_sat ({delta_sat}) must exceed maker fee ({fee_sat})"
                    )));
                }
                let payout_sat = delta_sat - fee_sat;
                let conflict_vbytes = estimate_p2wpkh_tx_vbytes(1, 1);
                let min_conflict_fee_with_buffer = match self.config.conflict_fee_sat {
                    Some(explicit) => {
                        if explicit < conflict_vbytes {
                            return Err(MakerReject::conflict(format!(
                                "configured conflict_fee_sat ({explicit} sat) is below minimum conflict fee ({conflict_vbytes} sat)"
                            )));
                        }
                        explicit
                    }
                    None => {
                        let conflict_feerate = self
                            .btc
                            .estimate_feerate_sat_per_vb(2)
                            .await
                            .unwrap_or(2)
                            .max(1);
                        let dynamic_conflict_fee = conflict_vbytes
                            .saturating_mul(conflict_feerate)
                            .max(conflict_vbytes);
                        // Include a 2-in/2-out PayJoin fee buffer so the selected UTXO can also
                        // afford RBF replacement of a stuck PayJoin tx near `lock_expiry`.
                        let rbf_payjoin_buffer =
                            estimate_p2wpkh_tx_vbytes(2, 2).saturating_mul(conflict_feerate);
                        dynamic_conflict_fee.saturating_add(rbf_payjoin_buffer)
                    }
                };
                let min_utxo_sat = DUST_LIMIT_SAT.saturating_add(min_conflict_fee_with_buffer);
                FillPlan::ChangeSweep {
                    delta_sat,
                    fee_sat,
                    payout_sat,
                    min_utxo_sat,
                }
            }
            (RoundMode::PayJoin, Some(delta_sat)) => {
                if delta_sat == 0 {
                    return Err(MakerReject::bad_request(
                        "pay_join target_delta_sat must be > 0",
                    ));
                }
                let fee_sat = self.config.fee_for_delta(delta_sat);
                let payout_sat = delta_sat
                    .checked_add(fee_sat)
                    .filter(|&p| p > 0)
                    .ok_or_else(|| {
                        MakerReject::bad_request("pay_join payout arithmetic overflow")
                    })?;
                FillPlan::TopUp {
                    delta_sat,
                    fee_sat,
                    payout_sat,
                }
            }
            (RoundMode::CoinJoin, Some(_)) => {
                return Err(MakerReject::bad_request(
                    "target_delta_sat is not supported in coin_join mode",
                ));
            }
            (RoundMode::CoinJoin | RoundMode::PayJoin, None) => {
                if req.equal_sat < DUST_LIMIT_SAT
                    || req.equal_sat < self.config.min_equal_sat
                    || req.equal_sat > self.config.max_equal_sat
                {
                    return Err(MakerReject::bad_request(format!(
                        "equal_sat ({}) outside allowed range [{}..={}]",
                        req.equal_sat, self.config.min_equal_sat, self.config.max_equal_sat
                    )));
                }
                let fee_sat = self.config.fee_for(req.equal_sat);
                FillPlan::EqualDenom {
                    equal_sat: req.equal_sat,
                    fee_sat,
                }
            }
        };

        let (podle_commitment, podle_outpoint) = if self.config.require_podle {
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
            (Some(commitment), Some(podle_outpoint))
        } else {
            (None, None)
        };

        let utxos = self
            .btc
            .list_unspent(self.config.min_confirmations)
            .await
            .map_err(|e| MakerReject::internal(format!("failed to list unspent UTXOs: {e}")))?;

        // Fast pre-check before allocating a fresh Bitcoin address.
        // Read wallet balance inside `self.state.lock()` (synchronous local SQLite read,
        // never across `.await`) to avoid TOCTOU races with concurrent `lock_tx` transitions.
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
            match plan {
                FillPlan::EqualDenom { equal_sat, fee_sat } => {
                    let hub_balance_sat = self.hub_balance_sat();
                    let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
                    if select_smallest_utxo(
                        &utxos,
                        &state.reserved_outpoints,
                        equal_sat,
                        fee_sat,
                        headroom,
                    )
                    .is_none()
                    {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible UTXO for equal_sat={equal_sat} within available headroom={headroom} sat"
                        )));
                    }
                }
                FillPlan::TopUp {
                    delta_sat,
                    payout_sat,
                    ..
                } => {
                    let hub_balance_sat = self.hub_balance_sat();
                    let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
                    if payout_sat > headroom {
                        return Err(MakerReject::unprocessable(format!(
                            "top_up payout={payout_sat} sat exceeds available headroom={headroom} sat"
                        )));
                    }
                    if select_smallest_topup_utxo(&utxos, &state.reserved_outpoints, delta_sat)
                        .is_none()
                    {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible P2WPKH UTXO >= delta_sat ({delta_sat}) + dust ({DUST_LIMIT_SAT})"
                        )));
                    }
                }
                FillPlan::ChangeSweep {
                    delta_sat,
                    payout_sat,
                    min_utxo_sat,
                    ..
                } => {
                    let hub_available_spend_sat = self.hub_available_spend_sat();
                    let spendable =
                        self.compute_ecash_spend_locked(&state, hub_available_spend_sat);
                    if payout_sat > spendable {
                        return Err(MakerReject::conflict(format!(
                            "insufficient spendable ecash for change_sweep payout={payout_sat} sat (available={spendable} sat)"
                        )));
                    }
                    if select_smallest_sweep_utxo(
                        &utxos,
                        &state.reserved_outpoints,
                        min_utxo_sat,
                        delta_sat,
                    )
                    .is_none()
                    {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible P2WPKH UTXO >= {min_utxo_sat} sat for change_sweep"
                        )));
                    }
                }
            }
        }

        let equal_address = self.btc.fresh_address().await.map_err(|e| {
            MakerReject::internal(format!("failed to allocate fresh address: {e}"))
        })?;
        let licash_address = self.wallet.address();
        let licash_address_hex = hex::encode(licash_address.to_bytes());
        let abort_token = Uuid::new_v4().to_string();

        // Atomic reservation under mutex + SQLite transaction.
        let (utxo_ref, maker_output_sat, excess_sat, fee_sat) = {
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

            let (chosen, maker_output_sat, excess_sat, fee_sat, exact_output_count) = match plan {
                FillPlan::EqualDenom { equal_sat, fee_sat } => {
                    let hub_balance_sat = self.hub_balance_sat();
                    let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
                    let Some(chosen) = select_smallest_utxo(
                        &utxos,
                        &state.reserved_outpoints,
                        equal_sat,
                        fee_sat,
                        headroom,
                    ) else {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible UTXO for equal_sat={equal_sat} within available headroom={headroom} sat"
                        )));
                    };
                    let excess_sat = chosen.amount_sat - equal_sat;
                    (chosen, equal_sat, excess_sat, fee_sat, None)
                }
                FillPlan::TopUp {
                    delta_sat,
                    fee_sat,
                    payout_sat,
                } => {
                    let hub_balance_sat = self.hub_balance_sat();
                    let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
                    if payout_sat > headroom {
                        return Err(MakerReject::unprocessable(format!(
                            "top_up payout={payout_sat} sat exceeds available headroom={headroom} sat"
                        )));
                    }
                    let Some(chosen) =
                        select_smallest_topup_utxo(&utxos, &state.reserved_outpoints, delta_sat)
                    else {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible P2WPKH UTXO >= delta_sat ({delta_sat}) + dust ({DUST_LIMIT_SAT})"
                        )));
                    };
                    let maker_output_sat = chosen.amount_sat - delta_sat;
                    (chosen, maker_output_sat, delta_sat, fee_sat, Some(2))
                }
                FillPlan::ChangeSweep {
                    delta_sat,
                    fee_sat,
                    payout_sat,
                    min_utxo_sat,
                } => {
                    let hub_available_spend_sat = self.hub_available_spend_sat();
                    let spendable =
                        self.compute_ecash_spend_locked(&state, hub_available_spend_sat);
                    if payout_sat > spendable {
                        return Err(MakerReject::conflict(format!(
                            "insufficient spendable ecash for change_sweep payout={payout_sat} sat (available={spendable} sat)"
                        )));
                    }
                    let Some(chosen) = select_smallest_sweep_utxo(
                        &utxos,
                        &state.reserved_outpoints,
                        min_utxo_sat,
                        delta_sat,
                    ) else {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible P2WPKH UTXO >= {min_utxo_sat} sat for change_sweep"
                        )));
                    };
                    let maker_output_sat = chosen.amount_sat.checked_add(delta_sat).ok_or_else(
                        || MakerReject::bad_request("change_sweep maker_output_sat overflow"),
                    )?;
                    (chosen, maker_output_sat, delta_sat, fee_sat, Some(2))
                }
            };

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
                    maker_output_sat,
                    &inputs_json,
                    &equal_address.to_string(),
                    &licash_address_hex,
                    excess_sat,
                    fee_sat,
                    &abort_token,
                    expires_at,
                    podle_commitment,
                    podle_outpoint,
                    exact_output_count,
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
                    equal_sat: maker_output_sat,
                    inputs,
                    outpoints: vec![chosen.outpoint],
                    equal_address: equal_address.clone(),
                    licash_address,
                    excess_sat,
                    fee_sat,
                    abort_token: abort_token.clone(),
                    expires_at,
                    podle_outpoint,
                    exact_output_count,
                    status: RoundStatus::Reserved,
                },
            );

            (utxo_ref, maker_output_sat, excess_sat, fee_sat)
        };

        tracing::info!(
            maker_id = %self.config.maker_id,
            round_id = %req.round_id,
            mode = ?req.mode,
            maker_output_sat,
            excess_sat,
            fee_sat,
            "Maker reserved UTXO for round"
        );

        Ok(MakerFillResponse {
            round_id: req.round_id,
            inputs: vec![utxo_ref],
            equal_address: equal_address.to_string(),
            maker_output_sat: Some(maker_output_sat),
            licash_address_hex,
            excess_sat,
            fee_sat,
            abort_token,
        })
    }

    /// Handles a transport-agnostic Step 3 `sign` request, verifying the CoinJoin or PayJoin PSBT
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
            if round.mode == RoundMode::ChangeSweep {
                return Err(MakerReject::bad_request(
                    "change_sweep rounds must use /v1/sweep/lock and /v1/sweep/finalize",
                ));
            }
            match &round.status {
                RoundStatus::Signing => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' is already being signed",
                        req.round_id
                    )));
                }
                RoundStatus::Signed { .. }
                | RoundStatus::SweepLockingInFlight
                | RoundStatus::SweepLocking
                | RoundStatus::SweepLocked { .. }
                | RoundStatus::SweepFinalizing { .. }
                | RoundStatus::SweepFinalized { .. } => {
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

        let min_equal_outputs = match round.mode {
            RoundMode::CoinJoin => 2,
            RoundMode::PayJoin | RoundMode::ChangeSweep => 1,
        };
        let (txid, _stripped) = verify_maker_psbt_with_policy(
            &psbt,
            round.mode,
            round.equal_sat,
            &round.inputs,
            &round.equal_address,
            min_equal_outputs,
            round.podle_outpoint,
            round.exact_output_count,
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

    /// Handles a Change-Sweep Step 2 `sweep/lock` request: verifies the unsigned 2-output
    /// PayJoin PSBT (including 3-layer unoffered-input check, on-chain UTXO existence, PoDLE
    /// binding, and minimum miner fee), pre-signs and persists the Maker's conflict tx,
    /// creates the outgoing LiCash `tx-lock` paying the Taker, and returns the `TxHandover`.
    pub async fn handle_sweep_lock_request(
        &self,
        req: SweepLockRequest,
    ) -> Result<SweepLockResponse, MakerReject> {
        let psbt = psbt_from_base64(&req.psbt_base64)
            .map_err(|e| MakerReject::bad_request(format!("invalid psbt_base64: {e}")))?;
        let taker_licash_addr = req
            .taker_licash_address()
            .map_err(|e| MakerReject::bad_request(format!("invalid taker_licash_address_hex: {e}")))?;

        // Atomically transition `Reserved -> Signing` under mutex.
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
            if round.mode != RoundMode::ChangeSweep {
                return Err(MakerReject::bad_request(format!(
                    "round '{}' is mode {:?}, expected change_sweep",
                    req.round_id, round.mode
                )));
            }
            match &round.status {
                RoundStatus::Signing | RoundStatus::SweepLockingInFlight => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' is already locking",
                        req.round_id
                    )));
                }
                RoundStatus::Signed { .. }
                | RoundStatus::SweepLocking
                | RoundStatus::SweepLocked { .. }
                | RoundStatus::SweepFinalizing { .. }
                | RoundStatus::SweepFinalized { .. } => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' has already been locked",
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

        // Reverts `Signing -> Reserved` if validation or pre-lock steps fail.
        let mut signing_guard = SigningGuard::new(&self.state, req.round_id.clone());

        let (payjoin_txid, stripped_bytes) = verify_sweep_payjoin_psbt(
            &psbt,
            &round.inputs,
            &round.equal_address,
            round.equal_sat,
            round.podle_outpoint,
        )
        .map_err(|e| MakerReject::bad_request(format!("sweep PSBT verification failed: {e}")))?;

        // Layer 1 defense: reject BEFORE locking ecash if the PSBT spends any unoffered Maker UTXO.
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

        // Verify every PSBT input exists and is unspent on-chain with exact witness_utxo match,
        // and verify positive miner fee >= 1 sat/vB.
        let mut sum_inputs_sat: u64 = 0;
        for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
            let op = txin.previous_output;
            let Some(ref psbt_utxo) = psbt.inputs[idx].witness_utxo else {
                return Err(MakerReject::bad_request(format!(
                    "missing witness_utxo for input {op}"
                )));
            };
            let onchain_utxo = self
                .btc
                .get_txout(op)
                .await
                .map_err(|e| MakerReject::internal(format!("failed to verify input {op}: {e}")))?;
            let Some(onchain_utxo) = onchain_utxo else {
                return Err(MakerReject::bad_request(format!(
                    "PSBT input {op} does not exist or is already spent"
                )));
            };
            if &onchain_utxo != psbt_utxo {
                return Err(MakerReject::bad_request(format!(
                    "PSBT witness_utxo for input {op} does not match on-chain UTXO"
                )));
            }
            sum_inputs_sat = sum_inputs_sat
                .checked_add(onchain_utxo.value.to_sat())
                .ok_or_else(|| MakerReject::bad_request("PSBT input sum arithmetic overflow"))?;
        }

        let mut sum_outputs_sat: u64 = 0;
        for txout in &psbt.unsigned_tx.output {
            sum_outputs_sat = sum_outputs_sat
                .checked_add(txout.value.to_sat())
                .ok_or_else(|| MakerReject::bad_request("PSBT output sum arithmetic overflow"))?;
        }

        if sum_inputs_sat <= sum_outputs_sat {
            return Err(MakerReject::bad_request(format!(
                "PSBT total inputs ({sum_inputs_sat} sat) must exceed total outputs ({sum_outputs_sat} sat)"
            )));
        }
        let miner_fee_sat = sum_inputs_sat - sum_outputs_sat;
        let psbt_vbytes = estimate_p2wpkh_psbt_vbytes(&psbt);
        let live_feerate = self
            .btc
            .estimate_feerate_sat_per_vb(6)
            .await
            .map_err(|e| {
                MakerReject::internal(format!("failed to estimate confirmation feerate: {e}"))
            })?
            .max(1);
        let min_fee_sat = psbt_vbytes.saturating_mul(live_feerate);
        if miner_fee_sat < min_fee_sat {
            return Err(MakerReject::bad_request(format!(
                "PSBT miner fee ({miner_fee_sat} sat) is below minimum ({min_fee_sat} sat at {live_feerate} sat/vB for {psbt_vbytes} vB)"
            )));
        }
        let max_sane_fee_sat = psbt_vbytes.saturating_mul(MAX_SWEEP_MINER_FEERATE_SAT_PER_VB);
        if miner_fee_sat > max_sane_fee_sat {
            return Err(MakerReject::bad_request(format!(
                "PSBT miner fee ({miner_fee_sat} sat) exceeds maximum sane fee ({max_sane_fee_sat} sat at {MAX_SWEEP_MINER_FEERATE_SAT_PER_VB} sat/vB)"
            )));
        }

        let payout_sat = round
            .excess_sat
            .checked_sub(round.fee_sat)
            .filter(|&p| p > 0)
            .ok_or_else(|| MakerReject::bad_request("invalid change_sweep payout"))?;
        let payout_msat = Msat::from_sat(payout_sat)
            .ok_or_else(|| MakerReject::bad_request("change_sweep payout exceeds Msat range"))?;

        // Validate lock terms against live hub info.
        let hub_info = self
            .wallet
            .hub_info(&self.config.hub_url)
            .await
            .map_err(|e| MakerReject::bad_gateway(format!("failed to fetch hub info: {e}")))?;
        let Some(locks) = hub_info.locks.as_ref() else {
            return Err(MakerReject::bad_gateway(format!(
                "hub '{}' does not advertise chain lock terms",
                self.config.hub_url
            )));
        };

        let min_allowed_depth = self.config.min_depth.max(locks.tx_depth());
        let max_allowed_depth = min_allowed_depth.saturating_add(MAX_SWEEP_EXTRA_DEPTH_BLOCKS);
        if req.min_depth < min_allowed_depth || req.min_depth > max_allowed_depth {
            return Err(MakerReject::bad_request(format!(
                "requested min_depth ({}) outside allowed range ({min_allowed_depth}..={max_allowed_depth})",
                req.min_depth
            )));
        }
        // Clamp minimum sweep expiry lead to >= 2 blocks so `(start, expiry)` is never empty
        // even if `min_sweep_expiry_blocks` is misconfigured.
        let min_allowed_expiry = locks
            .height
            .saturating_add(self.config.min_sweep_expiry_blocks.max(2));
        let hub_latest_expiry = locks.latest_expiry(req.min_depth).map_err(|e| {
            MakerReject::bad_gateway(format!("hub advertised invalid lock terms: {e}"))
        })?;
        let max_allowed_expiry = locks
            .height
            .saturating_add(self.config.max_expiry_blocks)
            .min(hub_latest_expiry);
        if min_allowed_expiry > max_allowed_expiry
            || req.expiry < min_allowed_expiry
            || req.expiry > max_allowed_expiry
        {
            return Err(MakerReject::bad_request(format!(
                "requested expiry ({}) outside allowed range ({min_allowed_expiry}..={max_allowed_expiry})",
                req.expiry
            )));
        }

        let conflict_input_ref = round
            .inputs
            .first()
            .ok_or_else(|| MakerReject::internal("reserved sweep round has no inputs"))?;
        let conflict_outpoint = round
            .outpoints
            .first()
            .copied()
            .ok_or_else(|| MakerReject::internal("reserved sweep round has no outpoints"))?;

        let min_conflict_fee = estimate_p2wpkh_tx_vbytes(1, 1);
        let rbf_floor_fee = miner_fee_sat.saturating_add(min_conflict_fee);
        let max_affordable_conflict_fee = conflict_input_ref
            .amount_sat
            .checked_sub(DUST_LIMIT_SAT)
            .ok_or_else(|| {
                MakerReject::conflict("reserved maker UTXO cannot cover dust for conflict tx")
            })?;
        let required_conflict_fee = match self.config.conflict_fee_sat {
            Some(explicit) => {
                if explicit < min_conflict_fee {
                    return Err(MakerReject::conflict(format!(
                        "configured conflict_fee_sat ({explicit} sat) is below minimum conflict fee ({min_conflict_fee} sat)"
                    )));
                }
                explicit
            }
            None => {
                let feerate = self
                    .btc
                    .estimate_feerate_sat_per_vb(2)
                    .await
                    .map_err(|e| {
                        MakerReject::internal(format!("failed to estimate conflict feerate: {e}"))
                    })?
                    .max(1);
                let dynamic_2block_fee = feerate.saturating_mul(min_conflict_fee);
                dynamic_2block_fee.max(rbf_floor_fee).max(min_conflict_fee)
            }
        };
        if max_affordable_conflict_fee < required_conflict_fee {
            return Err(MakerReject::conflict(format!(
                "reserved maker UTXO ({} sat) cannot cover required conflict fee ({required_conflict_fee} sat) + dust ({DUST_LIMIT_SAT} sat)",
                conflict_input_ref.amount_sat
            )));
        }
        let conflict_fee_sat = required_conflict_fee;

        // Pre-sign and finalize Maker's conflict tx BEFORE calling `wallet.lock_tx`.
        let conflict_refund_addr = self.btc.fresh_address().await.map_err(|e| {
            MakerReject::internal(format!("failed to allocate conflict refund address: {e}"))
        })?;
        let conflict_psbt =
            build_conflict_tx(conflict_input_ref, &conflict_refund_addr, conflict_fee_sat)
                .map_err(|e| {
                    MakerReject::internal(format!("failed to build maker conflict tx: {e}"))
                })?;
        let signed_conflict = self
            .btc
            .sign_psbt_inputs(&conflict_psbt, &[conflict_outpoint])
            .await
            .map_err(|e| {
                MakerReject::internal(format!("failed to sign maker conflict tx: {e}"))
            })?;
        let conflict_tx = merge_and_finalize_p2wpkh_psbt(&conflict_psbt, &[signed_conflict])
            .map_err(|e| {
                MakerReject::internal(format!("failed to finalize maker conflict tx: {e}"))
            })?;
        let conflict_txid = conflict_tx.compute_txid();
        let conflict_tx_hex = serialize_hex(&conflict_tx);

        // Persist `OutgoingSweepRecord` in `Locking` state BEFORE calling `wallet.lock_tx`,
        // and atomically switch from `SigningGuard` to `SweepLockingGuard` so cancellation
        // during `wallet.lock_tx().await` transitions to `SweepLocking` (NEVER `Reserved`).
        let sign_deadline = now_unix_secs().saturating_add(self.config.sweep_sign_timeout_secs);
        let psbt_b64 = psbt_to_base64(&psbt);
        let mut sweep_locking_guard = {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            state
                .store
                .insert_locking(&NewOutgoingSweep {
                    round_id: &req.round_id,
                    payjoin_txid,
                    conflict_txid,
                    conflict_input: conflict_outpoint,
                    conflict_tx_hex: &conflict_tx_hex,
                    psbt_base64: &psbt_b64,
                    payout_sat,
                    lock_expiry: req.expiry,
                    min_depth: req.min_depth,
                    sign_deadline,
                })
                .map_err(|e| {
                    MakerReject::internal(format!("failed to persist outgoing sweep state: {e}"))
                })?;
            signing_guard.disarm();
            if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                entry.status = RoundStatus::SweepLockingInFlight;
            }
            SweepLockingGuard::new(&self.state, req.round_id.clone())
        };

        let terms = TxLockTerms {
            start: None,
            expiry: Some(req.expiry),
            depth: Some(req.min_depth),
        };
        let (lock, handovers) = match self
            .wallet
            .lock_tx(
                &self.config.hub_url,
                &[(taker_licash_addr, payout_msat)],
                &stripped_bytes,
                terms,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                let err_msg = err.to_string();
                match find_tx_lock_in_wallet(&self.wallet, payjoin_txid) {
                    Ok(Some(existing)) => {
                        let mut state =
                            self.state.lock().expect("MakerService state lock poisoned");
                        let _ = state
                            .store
                            .set_sweep_lock_info(&req.round_id, &existing.id, existing.expiry);
                        let _ = state.store.record_error(&req.round_id, &err_msg);
                        if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                            entry.status = RoundStatus::SweepLocked {
                                lock_id: existing.id.clone(),
                            };
                        }
                        sweep_locking_guard.disarm();
                        tracing::error!(
                            maker_id = %self.config.maker_id,
                            round_id = %req.round_id,
                            lock_id = %existing.id,
                            %err,
                            "outgoing sweep lock_tx returned error after recording lock in wallet; poll_outgoing_sweeps will recover"
                        );
                    }
                    Ok(None) => {
                        let mut state =
                            self.state.lock().expect("MakerService state lock poisoned");
                        if state.store.mark_abandoned(&req.round_id, &err_msg).is_ok() {
                            if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                                entry.status = RoundStatus::Reserved;
                            }
                        } else if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                            entry.status = RoundStatus::SweepLocking;
                        }
                        sweep_locking_guard.disarm();
                    }
                    Err(wallet_err) => {
                        // Transient wallet lookup error: do NOT mark Abandoned; keep `Locking`
                        // in SQLite and `SweepLocking` in memory so `poll_outgoing_sweeps`
                        // safely resolves whether a lock was created on the next tick.
                        let combined = format!("{err_msg}; wallet lock lookup failed: {wallet_err}");
                        let mut state =
                            self.state.lock().expect("MakerService state lock poisoned");
                        let _ = state.store.record_error(&req.round_id, &combined);
                        if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                            entry.status = RoundStatus::SweepLocking;
                        }
                        sweep_locking_guard.disarm();
                        tracing::error!(
                            maker_id = %self.config.maker_id,
                            round_id = %req.round_id,
                            %err,
                            %wallet_err,
                            "outgoing sweep lock_tx failed and wallet lock lookup also failed; leaving SweepLocking for recovery"
                        );
                    }
                }
                return Err(MakerReject::bad_gateway(format!(
                    "failed to create outgoing licash tx-lock: {err}"
                )));
            }
        };

        // Once `lock_tx` has succeeded, record `lock_id`, transition to `SweepLocked`, and
        // disarm `sweep_locking_guard` so the UTXO stays reserved until terminal settlement.
        {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            let persist_res = state
                .store
                .mark_locked(&req.round_id, &lock.id, lock.expiry);
            if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                entry.status = RoundStatus::SweepLocked {
                    lock_id: lock.id.clone(),
                };
            }
            sweep_locking_guard.disarm();
            persist_res.map_err(|e| {
                MakerReject::internal(format!("failed to persist outgoing sweep lock_id: {e}"))
            })?;
        }

        if handovers.len() != 1 {
            let msg = format!(
                "hub returned {} handovers for single change_sweep payee",
                handovers.len()
            );
            let state = self.state.lock().expect("MakerService state lock poisoned");
            let _ = state.store.record_error(&req.round_id, &msg);
            return Err(MakerReject::bad_gateway(msg));
        }

        let tx_handover_hex = hex::encode(handovers[0].to_bytes());
        tracing::info!(
            maker_id = %self.config.maker_id,
            round_id = %req.round_id,
            %payjoin_txid,
            lock_id = %lock.id,
            payout_sat,
            expiry = lock.expiry,
            "Maker created outgoing Change-Sweep tx-lock"
        );

        Ok(SweepLockResponse {
            round_id: req.round_id,
            tx_handover_hex,
            min_depth: req.min_depth,
            expiry: lock.expiry,
        })
    }

    /// Handles a Change-Sweep Step 3 `sweep/finalize` request: verifies Taker's partial
    /// signatures, signs Maker's offered input(s) via allowlisted signing, merges & finalizes
    /// the PayJoin transaction, persists `final_tx_hex` before broadcast, and broadcasts it
    /// (immediately broadcasting Maker's pre-signed conflict tx on broadcast failure).
    pub async fn handle_sweep_finalize_request(
        &self,
        req: SweepFinalizeRequest,
    ) -> Result<SweepFinalizeResponse, MakerReject> {
        let taker_partial = psbt_from_base64(&req.partial_psbt_base64)
            .map_err(|e| MakerReject::bad_request(format!("invalid partial_psbt_base64: {e}")))?;

        let (round, sweep, lock_id) = {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            let Some(round) = state.reserved_rounds.get(&req.round_id) else {
                return Err(MakerReject::not_found(format!(
                    "unknown round_id '{}'",
                    req.round_id
                )));
            };
            if round.mode != RoundMode::ChangeSweep {
                return Err(MakerReject::bad_request(format!(
                    "round '{}' is mode {:?}, expected change_sweep",
                    req.round_id, round.mode
                )));
            }
            let lock_id = match &round.status {
                RoundStatus::SweepLocked { lock_id } => lock_id.clone(),
                RoundStatus::SweepFinalizing { .. } => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' is already being finalized",
                        req.round_id
                    )));
                }
                RoundStatus::SweepFinalized { .. } => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' has already been finalized",
                        req.round_id
                    )));
                }
                RoundStatus::Reserved
                | RoundStatus::Signing
                | RoundStatus::SweepLockingInFlight
                | RoundStatus::SweepLocking
                | RoundStatus::Signed { .. } => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' is not locked via /v1/sweep/lock",
                        req.round_id
                    )));
                }
            };

            let Some(sweep) = state.store.get_sweep(&req.round_id).map_err(|e| {
                MakerReject::internal(format!("failed to load outgoing sweep state: {e}"))
            })?
            else {
                return Err(MakerReject::internal(format!(
                    "missing outgoing sweep record for round '{}'",
                    req.round_id
                )));
            };
            if !matches!(
                sweep.state,
                OutgoingSweepState::Locked | OutgoingSweepState::Locking
            ) {
                return Err(MakerReject::conflict(format!(
                    "round '{}' is in non-finalizable sweep state '{}'",
                    req.round_id, sweep.state
                )));
            }
            let now = now_unix_secs();
            if now >= sweep.sign_deadline {
                return Err(MakerReject::conflict(format!(
                    "round '{}' sign_deadline ({}) has elapsed",
                    req.round_id, sweep.sign_deadline
                )));
            }

            let entry = state
                .reserved_rounds
                .get_mut(&req.round_id)
                .expect("round checked above");
            entry.status = RoundStatus::SweepFinalizing {
                lock_id: lock_id.clone(),
            };
            (entry.clone(), sweep, lock_id)
        };

        let mut finalize_guard =
            SweepFinalizingGuard::new(&self.state, req.round_id.clone(), lock_id.clone());

        let tip_height = self
            .btc
            .tip()
            .await
            .map_err(|e| MakerReject::internal(format!("failed to fetch chain tip: {e}")))?
            .height;
        if tip_height >= sweep.lock_expiry.saturating_sub(1) {
            return Err(MakerReject::conflict(format!(
                "round '{}' is too close to lock_expiry ({}) at chain height {tip_height}",
                req.round_id, sweep.lock_expiry
            )));
        }

        let base_psbt = psbt_from_base64(&sweep.psbt_base64).map_err(|e| {
            MakerReject::internal(format!("stored sweep base PSBT is invalid: {e}"))
        })?;

        if taker_partial.unsigned_tx != base_psbt.unsigned_tx
            || taker_partial.inputs.len() != base_psbt.inputs.len()
        {
            return Err(MakerReject::bad_request(
                "taker partial PSBT does not match locked unsigned transaction",
            ));
        }

        let maker_outpoints: HashSet<OutPoint> = round.outpoints.iter().copied().collect();
        for (idx, txin) in base_psbt.unsigned_tx.input.iter().enumerate() {
            let src_in = &taker_partial.inputs[idx];
            let base_in = &base_psbt.inputs[idx];
            if let Some(ref src_utxo) = src_in.witness_utxo {
                if base_in.witness_utxo.as_ref() != Some(src_utxo) {
                    return Err(MakerReject::bad_request(format!(
                        "conflicting witness_utxo on input {idx}"
                    )));
                }
            }
            if maker_outpoints.contains(&txin.previous_output) {
                if !src_in.partial_sigs.is_empty()
                    || src_in
                        .final_script_witness
                        .as_ref()
                        .is_some_and(|w| !w.is_empty())
                    || src_in
                        .final_script_sig
                        .as_ref()
                        .is_some_and(|s| !s.is_empty())
                {
                    return Err(MakerReject::bad_request(format!(
                        "taker partial PSBT modified maker input {}",
                        txin.previous_output
                    )));
                }
            } else {
                let has_sig = !src_in.partial_sigs.is_empty()
                    || src_in
                        .final_script_witness
                        .as_ref()
                        .is_some_and(|w| !w.is_empty());
                if !has_sig {
                    return Err(MakerReject::bad_request(format!(
                        "missing taker signature on input {}",
                        txin.previous_output
                    )));
                }
            }
        }

        if self.config.refuse_signing_for_test {
            tracing::warn!(
                maker_id = %self.config.maker_id,
                round_id = %req.round_id,
                lock_id = %lock_id,
                "Maker refusing to finalize sweep PSBT (refuse_signing_for_test enabled)"
            );
            return Err(MakerReject::service_unavailable(
                "maker refusing to sign for test",
            ));
        }

        // Layer 2 defense: sign ONLY the explicitly offered Maker outpoints.
        let maker_partial = self
            .btc
            .sign_psbt_inputs(&base_psbt, &round.outpoints)
            .await
            .map_err(|e| MakerReject::internal(format!("maker sweep PSBT signing failed: {e}")))?;

        // Layer 3 defense: verify no signatures were added outside `maker_outpoints`.
        verify_only_allowed_inputs_signed(&base_psbt, &maker_partial, &maker_outpoints).map_err(
            |msg| MakerReject::internal(format!("PSBT post-sign safety check failed: {msg}")),
        )?;

        let final_tx = merge_and_finalize_p2wpkh_psbt(&base_psbt, &[taker_partial, maker_partial])
            .map_err(|e| MakerReject::bad_request(format!("sweep PSBT finalization failed: {e}")))?;
        if final_tx.compute_txid() != sweep.payjoin_txid {
            return Err(MakerReject::internal(
                "finalized sweep PayJoin txid does not match locked txid",
            ));
        }

        // Persist `final_tx_hex` BEFORE broadcasting so crashes mid-broadcast remain recoverable.
        // Conditional SQL ensures we abort with 409 Conflict if another task already moved this
        // sweep to `ConflictBroadcast` or a terminal state.
        let final_tx_hex = serialize_hex(&final_tx);
        {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            let transitioned = state
                .store
                .mark_finalized(&req.round_id, &final_tx_hex)
                .map_err(|e| {
                    MakerReject::internal(format!("failed to persist finalized sweep tx: {e}"))
                })?;
            finalize_guard.disarm();
            if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                entry.status = RoundStatus::SweepFinalized {
                    lock_id: lock_id.clone(),
                };
            }
            if !transitioned {
                return Err(MakerReject::conflict(format!(
                    "round '{}' is no longer in a finalizable state",
                    req.round_id
                )));
            }
        }

        match self.btc.broadcast(&final_tx).await {
            Ok(txid) => {
                {
                    let state = self.state.lock().expect("MakerService state lock poisoned");
                    state.store.mark_broadcast(&req.round_id).map_err(|e| {
                        MakerReject::internal(format!("failed to mark sweep broadcast: {e}"))
                    })?;
                }
                tracing::info!(
                    maker_id = %self.config.maker_id,
                    round_id = %req.round_id,
                    %txid,
                    lock_id = %lock_id,
                    "Maker finalized and broadcast Change-Sweep PayJoin"
                );
                Ok(SweepFinalizeResponse {
                    round_id: req.round_id,
                    txid: txid.to_string(),
                    tx_hex: final_tx_hex,
                })
            }
            Err(err) if is_tx_already_known_error(&err) => {
                {
                    let state = self.state.lock().expect("MakerService state lock poisoned");
                    state.store.mark_broadcast(&req.round_id).map_err(|e| {
                        MakerReject::internal(format!("failed to mark sweep broadcast: {e}"))
                    })?;
                }
                tracing::info!(
                    maker_id = %self.config.maker_id,
                    round_id = %req.round_id,
                    txid = %sweep.payjoin_txid,
                    lock_id = %lock_id,
                    %err,
                    "Change-Sweep PayJoin already in mempool or chain; treating as broadcast"
                );
                Ok(SweepFinalizeResponse {
                    round_id: req.round_id,
                    txid: sweep.payjoin_txid.to_string(),
                    tx_hex: final_tx_hex,
                })
            }
            Err(err) => {
                let err_reason = format!("sweep payjoin broadcast failed: {err}");
                tracing::warn!(
                    maker_id = %self.config.maker_id,
                    round_id = %req.round_id,
                    lock_id = %lock_id,
                    %err,
                    "sweep PayJoin broadcast failed; broadcasting pre-signed maker conflict tx"
                );
                match decode_stored_tx(&sweep.conflict_tx_hex, "maker conflict") {
                    Ok(conflict_tx) => match self.btc.broadcast(&conflict_tx).await {
                        Ok(conflict_txid) => {
                            tracing::info!(
                                maker_id = %self.config.maker_id,
                                round_id = %req.round_id,
                                %conflict_txid,
                                "broadcast maker pre-signed conflict tx after sweep broadcast failure"
                            );
                            let state =
                                self.state.lock().expect("MakerService state lock poisoned");
                            let _ = state
                                .store
                                .mark_conflict_broadcast(&req.round_id, Some(&err_reason));
                        }
                        Err(conflict_err) => {
                            let combined = format!(
                                "{err_reason}; immediate conflict tx broadcast failed: {conflict_err}"
                            );
                            tracing::error!(
                                maker_id = %self.config.maker_id,
                                round_id = %req.round_id,
                                %conflict_err,
                                "failed to broadcast maker conflict tx immediately; poll_outgoing_sweeps will retry"
                            );
                            let state =
                                self.state.lock().expect("MakerService state lock poisoned");
                            let _ = state
                                .store
                                .mark_conflict_broadcast(&req.round_id, Some(&combined));
                        }
                    },
                    Err(decode_err) => {
                        let combined =
                            format!("{err_reason}; failed to decode conflict tx: {decode_err}");
                        let state = self.state.lock().expect("MakerService state lock poisoned");
                        let _ = state.store.record_error(&req.round_id, &combined);
                    }
                }
                Err(MakerReject::bad_gateway(err_reason))
            }
        }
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
                    "cannot abort round while signing or locking is in progress",
                ));
            }
            RoundStatus::Signed { .. } => {
                return Err(MakerReject::conflict(
                    "cannot abort round after tx-lock acceptance / signing",
                ));
            }
            RoundStatus::SweepLockingInFlight
            | RoundStatus::SweepLocking
            | RoundStatus::SweepLocked { .. }
            | RoundStatus::SweepFinalizing { .. }
            | RoundStatus::SweepFinalized { .. } => {
                return Err(MakerReject::conflict(
                    "cannot abort change_sweep round after outgoing tx-lock creation",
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

fn find_tx_lock_in_wallet<T: Transport>(
    wallet: &Wallet<T>,
    payjoin_txid: Txid,
) -> Result<Option<Lock>, CoreError> {
    let target = payjoin_txid.to_byte_array();
    let locks = wallet.locks()?;
    Ok(locks.into_iter().find(|l| l.tx && l.hash == target))
}

fn is_tx_already_known_error(err: &BtcError) -> bool {
    match err {
        BtcError::Rpc { code, message } => {
            if *code == -27 {
                return true;
            }
            let lower = message.to_ascii_lowercase();
            lower.contains("already in block chain")
                || lower.contains("already in utxo set")
                || lower.contains("txn-already-known")
                || lower.contains("txn-already-in-mempool")
        }
        other => {
            let lower = other.to_string().to_ascii_lowercase();
            lower.contains("already in block chain")
                || lower.contains("already in utxo set")
                || lower.contains("txn-already-known")
                || lower.contains("txn-already-in-mempool")
        }
    }
}

fn decode_stored_tx(tx_hex: &str, label: &str) -> Result<Transaction, CoreError> {
    deserialize_hex(tx_hex).map_err(|e| {
        CoreError::Validation(format!(
            "failed to deserialize stored {label} transaction hex: {e}"
        ))
    })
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

fn select_smallest_topup_utxo<'a>(
    utxos: &'a [zerochange_btc::WalletUtxo],
    reserved: &HashSet<OutPoint>,
    delta_sat: u64,
) -> Option<&'a zerochange_btc::WalletUtxo> {
    let min_amount = delta_sat.checked_add(DUST_LIMIT_SAT)?;
    utxos
        .iter()
        .filter(|u| !reserved.contains(&u.outpoint))
        .filter(|u| u.script_pubkey.is_p2wpkh())
        .filter(|u| u.amount_sat >= min_amount)
        .min_by_key(|u| (u.amount_sat, u.outpoint))
}

fn select_smallest_sweep_utxo<'a>(
    utxos: &'a [zerochange_btc::WalletUtxo],
    reserved: &HashSet<OutPoint>,
    min_utxo_sat: u64,
    delta_sat: u64,
) -> Option<&'a zerochange_btc::WalletUtxo> {
    utxos
        .iter()
        .filter(|u| !reserved.contains(&u.outpoint))
        .filter(|u| u.script_pubkey.is_p2wpkh())
        .filter(|u| u.amount_sat >= min_utxo_sat)
        .filter(|u| u.amount_sat.checked_add(delta_sat).is_some())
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

    pub(crate) fn bad_gateway(msg: impl Into<String>) -> Self {
        Self {
            status: 502,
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
