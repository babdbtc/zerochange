//! Transport-agnostic ZeroChange Maker protocol engine, headroom accounting,
//! UTXO reservation state machine, and bidirectional Change-Sweep recovery.

mod coinjoin;
mod state;
mod store;
mod sweep;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use bitcoin::Txid;
use licash_wallet::{Transport, TxOwed, Wallet};
use serde::{Deserialize, Serialize};
use zerochange_btc::BitcoinBackend;
use zerochange_proto::{MakerOffer, RoundMode};

use crate::CoreError;

use self::state::{now_unix_secs, MakerState};
pub(crate) use self::state::{ReservedRound, RoundStatus};
use self::store::MakerStore;
pub use self::store::{OutgoingSweepRecord, OutgoingSweepState};

/// Maximum accepted length of a remote `round_id` string (bytes).
pub(super) const MAX_ROUND_ID_BYTES: usize = 128;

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
pub(super) const SWEEP_EXPIRY_SAFETY_MARGIN_BLOCKS: u32 = 2;

/// Maximum additional depth blocks above `min_allowed_depth` accepted in `ChangeSweep`.
pub(super) const MAX_SWEEP_EXTRA_DEPTH_BLOCKS: u32 = 24;

/// Maximum accepted Change-Sweep PayJoin miner feerate (sat/vB), matching Bitcoin Core's
/// default 0.10 BTC/kvB `maxfeerate` ceiling.
pub(super) const MAX_SWEEP_MINER_FEERATE_SAT_PER_VB: u64 = 10_000;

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

/// Transport-agnostic ZeroChange Maker protocol engine.
///
/// Can be served over HTTP via [`crate::transport::http::maker_router`], over Nostr NIP-17 via
/// [`crate::transport::nostr::NostrMakerNode`], or both simultaneously.
pub struct MakerService<T: Transport + 'static, B: BitcoinBackend + 'static> {
    pub(super) wallet: Arc<Wallet<T>>,
    pub(super) btc: Arc<B>,
    pub(super) config: MakerConfig,
    pub(super) headroom: Arc<dyn HeadroomProvider>,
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
            polling_sweeps: HashSet::new(),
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

    fn lock_state(&self) -> Result<MutexGuard<'_, MakerState>, CoreError> {
        self.state
            .lock()
            .map_err(|_| CoreError::Other("MakerService state lock poisoned".into()))
    }

    fn lock_state_reject(&self) -> Result<MutexGuard<'_, MakerState>, MakerReject> {
        self.state
            .lock()
            .map_err(|_| MakerReject::internal("maker internal state lock unavailable"))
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
        if let Ok(mut state) = self.state.lock() {
            state.prune_expired_locked(now_unix_secs());
        }
    }

    /// Lists all active (non-terminal) outgoing Change-Sweep records ordered oldest-first.
    pub fn active_outgoing_sweeps(&self) -> Result<Vec<OutgoingSweepRecord>, CoreError> {
        self.lock_state()?.store.active_sweeps()
    }

    /// Lists all persisted outgoing Change-Sweep records ordered newest-first.
    pub fn list_outgoing_sweeps(&self) -> Result<Vec<OutgoingSweepRecord>, CoreError> {
        self.lock_state()?.store.list_sweeps()
    }

    fn hub_balances_snapshot(&self) -> (u64, u64) {
        let target = self.config.hub_url.trim_end_matches('/');
        match self.wallet.balance() {
            Ok(balances) => balances
                .into_iter()
                .filter(|b| b.hub.trim_end_matches('/') == target)
                .fold((0u64, 0u64), |(total, spend), b| {
                    (
                        total
                            .saturating_add(b.available.sat_ceil())
                            .saturating_add(b.pending.sat_ceil()),
                        spend.saturating_add(b.available.sat_floor()),
                    )
                }),
            Err(err) => {
                tracing::warn!(
                    maker_id = %self.config.maker_id,
                    %err,
                    "failed to query LiCash wallet balance for offer/headroom calculation"
                );
                // Fail closed: max total balance (0 incoming headroom) and 0 spendable balance.
                (u64::MAX, 0)
            }
        }
    }

    pub(super) fn hub_balance_sat(&self) -> u64 {
        self.hub_balances_snapshot().0
    }

    /// Returns spendable LiCash balance (floor satoshis) on the configured hub for outgoing
    /// [`RoundMode::ChangeSweep`] payouts. Fails closed to `0` if wallet balance cannot be read.
    pub fn hub_available_spend_sat(&self) -> u64 {
        self.hub_balances_snapshot().1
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
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        state.prune_expired_locked(now_unix_secs());
        let hub_balance_sat = self.hub_balance_sat();
        self.compute_headroom_locked(&state, hub_balance_sat)
    }

    /// Returns remaining spendable ecash in satoshis available for new outgoing
    /// [`RoundMode::ChangeSweep`] rounds.
    pub fn available_ecash_spend_sat(&self) -> u64 {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        state.prune_expired_locked(now_unix_secs());
        let hub_available_sat = self.hub_available_spend_sat();
        self.compute_ecash_spend_locked(&state, hub_available_sat)
    }

    /// Builds the current [`MakerOffer`] advertisement for this Maker (acquiring state and
    /// wallet balance once).
    pub fn offer(&self) -> MakerOffer {
        let (max_ecash_change_sat, max_ecash_spend_sat) = match self.state.lock() {
            Ok(mut state) => {
                state.prune_expired_locked(now_unix_secs());
                let (hub_total_sat, hub_spend_sat) = self.hub_balances_snapshot();
                (
                    self.compute_headroom_locked(&state, hub_total_sat),
                    self.compute_ecash_spend_locked(&state, hub_spend_sat),
                )
            }
            Err(_) => (0, 0),
        };
        MakerOffer {
            network: self.config.network.clone(),
            hub: self.config.hub_url.clone(),
            maker_id: self.config.maker_id.clone(),
            min_equal_sat: self.config.min_equal_sat,
            max_equal_sat: self.config.max_equal_sat,
            max_ecash_change_sat,
            max_ecash_spend_sat,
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
                let mut state = self.lock_state()?;
                state.pending_owed.remove(&owed.id);
                state.remove_finished_rounds_for_lock(&owed.id);
                continue;
            }
            match self.wallet.follow_owed_tx_lock(&owed.id).await {
                Ok(updated) => {
                    if updated.settled.is_some() {
                        let mut state = self.lock_state()?;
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
