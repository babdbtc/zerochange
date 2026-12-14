//! ZeroChange Maker HTTP service and UTXO / LiCash headroom coordinator.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bitcoin::hashes::Hash as _;
use bitcoin::{Address, OutPoint};
use licash::address::Address as LicashAddress;
use licash_wallet::{Msat, Transport, TxExpected, TxOwed, Wallet};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zerochange_btc::BitcoinBackend;
use zerochange_proto::{
    psbt_from_base64, psbt_to_base64, verify_maker_psbt, AbortRequest, AbortResponse, FillRequest,
    MakerFillResponse, MakerOffer, RoundMode, SignRequest, SignResponse, UtxoRef, DUST_LIMIT_SAT,
};

use crate::CoreError;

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

#[derive(Debug, Clone)]
struct ReservedRound {
    mode: RoundMode,
    equal_sat: u64,
    inputs: Vec<UtxoRef>,
    outpoints: Vec<OutPoint>,
    equal_address: Address,
    #[allow(dead_code)]
    licash_address: LicashAddress,
    excess_sat: u64,
    fee_sat: u64,
    abort_token: String,
    expires_at: u64,
    accepted_lock_id: Option<String>,
}

struct MakerState {
    db: Connection,
    reserved_rounds: HashMap<String, ReservedRound>,
    reserved_outpoints: HashSet<OutPoint>,
    used_podle_commitments: HashSet<[u8; 32]>,
    pending_owed: HashMap<String, u64>,
}

impl MakerState {
    fn available_headroom_sat(&self, max_ecash_change_sat: u64, hub_balance_sat: u64) -> u64 {
        let reserved_payouts: u64 = self
            .reserved_rounds
            .values()
            .filter(|r| r.accepted_lock_id.is_none())
            .fold(0u64, |acc, r| {
                acc.saturating_add(r.excess_sat.saturating_add(r.fee_sat))
            });
        let pending_owed_payouts: u64 = self
            .pending_owed
            .values()
            .fold(0u64, |acc, &v| acc.saturating_add(v));
        let used = hub_balance_sat
            .saturating_add(reserved_payouts)
            .saturating_add(pending_owed_payouts);
        max_ecash_change_sat.saturating_sub(used)
    }

    fn prune_expired_locked(&mut self, now: u64) {
        let expired_ids: Vec<String> = self
            .reserved_rounds
            .iter()
            .filter(|(_, r)| r.accepted_lock_id.is_none() && now >= r.expires_at)
            .map(|(id, _)| id.clone())
            .collect();

        if expired_ids.is_empty() {
            return;
        }

        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        if let Err(err) = self.db.execute(
            "DELETE FROM reserved_rounds WHERE accepted_lock_id IS NULL AND expires_at <= ?1",
            params![now_i64],
        ) {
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
            .filter(|(_, r)| r.accepted_lock_id.as_deref() == Some(lock_id))
            .map(|(k, _)| k.clone())
            .collect();
        for round_id in finished_rounds {
            if let Err(err) = self.db.execute(
                "DELETE FROM reserved_rounds WHERE round_id = ?1",
                params![&round_id],
            ) {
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

/// ZeroChange Maker service exposing HTTP endpoints for changeless CoinJoin / PayJoin rounds.
pub struct MakerService<T: Transport + 'static, B: BitcoinBackend + 'static> {
    wallet: Arc<Wallet<T>>,
    btc: Arc<B>,
    config: MakerConfig,
    state: Mutex<MakerState>,
}

impl<T: Transport + 'static, B: BitcoinBackend + 'static> MakerService<T, B> {
    /// Opens or initializes a [`MakerService`], loading persisted PoDLE commitments,
    /// active round reservations, and unsettled `owed_tx_locks` from SQLite.
    pub fn open(
        wallet: Arc<Wallet<T>>,
        btc: Arc<B>,
        config: MakerConfig,
    ) -> Result<Self, CoreError> {
        let db = match &config.state_db_path {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            CoreError::Other(format!(
                                "failed to create state DB directory '{}': {e}",
                                parent.display()
                            ))
                        })?;
                    }
                }
                Connection::open(path)?
            }
            None => Connection::open_in_memory()?,
        };

        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS used_podle (
                commitment BLOB PRIMARY KEY,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reserved_rounds (
                round_id TEXT PRIMARY KEY,
                mode TEXT NOT NULL,
                equal_sat INTEGER NOT NULL,
                inputs_json TEXT NOT NULL,
                equal_address TEXT NOT NULL,
                licash_address_hex TEXT NOT NULL,
                excess_sat INTEGER NOT NULL,
                fee_sat INTEGER NOT NULL,
                abort_token TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                accepted_lock_id TEXT
            );",
        )?;

        let mut used_podle_commitments = HashSet::new();
        {
            let mut stmt = db.prepare("SELECT commitment FROM used_podle")?;
            let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            for row in rows {
                let blob = row?;
                let commit: [u8; 32] = blob.as_slice().try_into().map_err(|_| {
                    CoreError::Validation(format!(
                        "invalid PoDLE commitment length in state DB: {}",
                        blob.len()
                    ))
                })?;
                used_podle_commitments.insert(commit);
            }
        }

        let mut pending_owed = HashMap::new();
        let mut settled_lock_ids = HashSet::new();
        for owed in wallet.owed_tx_locks()? {
            if owed.settled.is_some() {
                settled_lock_ids.insert(owed.id);
            } else {
                pending_owed.insert(owed.id, owed.amount.sat_ceil());
            }
        }

        let network = btc.network();
        let mut reserved_rounds = HashMap::new();
        let mut reserved_outpoints = HashSet::new();
        let mut stale_settled_round_ids = Vec::new();
        {
            let mut stmt = db.prepare(
                "SELECT round_id, mode, equal_sat, inputs_json, equal_address,
                        licash_address_hex, excess_sat, fee_sat, abort_token,
                        expires_at, accepted_lock_id
                 FROM reserved_rounds",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, Option<String>>(10)?,
                ))
            })?;
            for row in rows {
                let (
                    round_id,
                    mode_str,
                    equal_sat_i64,
                    inputs_json,
                    equal_address_str,
                    licash_address_hex,
                    excess_sat_i64,
                    fee_sat_i64,
                    abort_token,
                    expires_at_i64,
                    accepted_lock_id,
                ) = row?;

                if let Some(ref lock_id) = accepted_lock_id {
                    if settled_lock_ids.contains(lock_id) {
                        stale_settled_round_ids.push(round_id);
                        continue;
                    }
                }

                let mode = round_mode_from_str(&mode_str)?;
                let equal_sat = u64::try_from(equal_sat_i64).map_err(|_| {
                    CoreError::Validation(format!("negative equal_sat in state DB for '{round_id}'"))
                })?;
                let excess_sat = u64::try_from(excess_sat_i64).map_err(|_| {
                    CoreError::Validation(format!(
                        "negative excess_sat in state DB for '{round_id}'"
                    ))
                })?;
                let fee_sat = u64::try_from(fee_sat_i64).map_err(|_| {
                    CoreError::Validation(format!("negative fee_sat in state DB for '{round_id}'"))
                })?;
                let expires_at = u64::try_from(expires_at_i64).unwrap_or(0);

                let inputs: Vec<UtxoRef> = serde_json::from_str(&inputs_json)?;
                let outpoints: Vec<OutPoint> = inputs
                    .iter()
                    .map(UtxoRef::to_outpoint)
                    .collect::<Result<Vec<_>, _>>()?;
                let equal_address = Address::from_str(&equal_address_str)
                    .map_err(|e| CoreError::Address(format!("state DB equal_address: {e}")))?
                    .require_network(network)
                    .map_err(|e| {
                        CoreError::Address(format!("state DB equal_address network: {e}"))
                    })?;
                let licash_bytes = hex::decode(&licash_address_hex)?;
                let licash_address = LicashAddress::from_bytes(&licash_bytes).map_err(|e| {
                    CoreError::Validation(format!("state DB licash_address: {e}"))
                })?;

                for &op in &outpoints {
                    reserved_outpoints.insert(op);
                }
                reserved_rounds.insert(
                    round_id,
                    ReservedRound {
                        mode,
                        equal_sat,
                        inputs,
                        outpoints,
                        equal_address,
                        licash_address,
                        excess_sat,
                        fee_sat,
                        abort_token,
                        expires_at,
                        accepted_lock_id,
                    },
                );
            }
        }

        for round_id in stale_settled_round_ids {
            let _ = db.execute(
                "DELETE FROM reserved_rounds WHERE round_id = ?1",
                params![&round_id],
            );
        }

        let mut maker_state = MakerState {
            db,
            reserved_rounds,
            reserved_outpoints,
            used_podle_commitments,
            pending_owed,
        };
        maker_state.prune_expired_locked(now_unix_secs());

        Ok(Self {
            wallet,
            btc,
            config,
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

    /// Deletes any expired unsigned reservations (`accepted_lock_id.is_none()` and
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
                self.config.max_ecash_change_sat
            }
        }
    }

    /// Returns remaining ecash-change headroom in satoshis (`max_ecash_change_sat` minus
    /// settled/pending hub ecash balance, currently reserved round payouts, and unsettled
    /// owed `tx-lock` amounts).
    pub fn available_headroom_sat(&self) -> u64 {
        self.prune_expired();
        let hub_balance_sat = self.hub_balance_sat();
        let state = self.state.lock().expect("MakerService state lock poisoned");
        state.available_headroom_sat(self.config.max_ecash_change_sat, hub_balance_sat)
    }

    /// Builds the current [`MakerOffer`] advertisement for this Maker.
    pub fn offer(&self) -> MakerOffer {
        self.prune_expired();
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
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v1/offer", get(handle_offer::<T, B>))
            .route("/v1/fill", post(handle_fill::<T, B>))
            .route("/v1/sign", post(handle_sign::<T, B>))
            .route("/v1/abort", post(handle_abort::<T, B>))
            .with_state(self)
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
        self.process_fill(req).await.map_err(MakerReject::from)
    }

    /// Handles a transport-agnostic Step 3 `sign` request, verifying the CoinJoin PSBT,
    /// accepting the certified LiCash `TxHandover`, and returning the Maker's partial signature.
    pub async fn handle_sign_request(
        &self,
        req: SignRequest,
    ) -> Result<SignResponse, MakerReject> {
        self.process_sign(req).await.map_err(MakerReject::from)
    }

    /// Handles a transport-agnostic `abort` request, releasing unsigned UTXO reservations
    /// when authenticated by the round's `abort_token`.
    pub fn handle_abort_request(&self, req: AbortRequest) -> Result<AbortResponse, MakerReject> {
        self.process_abort(req).map_err(MakerReject::from)
    }

    async fn process_fill(&self, req: FillRequest) -> Result<MakerFillResponse, ApiError> {
        self.prune_expired();

        if req.round_id.trim().is_empty() {
            return Err(ApiError::bad_request("round_id must not be empty"));
        }
        if req.hub.trim_end_matches('/') != self.config.hub_url.trim_end_matches('/') {
            return Err(ApiError::bad_request(format!(
                "hub mismatch: expected '{}', got '{}'",
                self.config.hub_url, req.hub
            )));
        }
        if !self.config.modes.contains(&req.mode) {
            return Err(ApiError::bad_request(format!(
                "mode {:?} is not enabled on this maker",
                req.mode
            )));
        }
        if req.equal_sat < DUST_LIMIT_SAT
            || req.equal_sat < self.config.min_equal_sat
            || req.equal_sat > self.config.max_equal_sat
        {
            return Err(ApiError::bad_request(format!(
                "equal_sat ({}) outside allowed range [{}..={}]",
                req.equal_sat, self.config.min_equal_sat, self.config.max_equal_sat
            )));
        }

        let podle_commitment = if self.config.require_podle {
            let Some(podle) = req.podle.as_ref() else {
                return Err(ApiError::bad_request("PoDLE proof required"));
            };

            let commitment = podle
                .verify(&req.round_id)
                .map_err(|e| ApiError::bad_request(format!("invalid PoDLE proof: {e}")))?;

            {
                let state = self.state.lock().expect("MakerService state lock poisoned");
                if state.used_podle_commitments.contains(&commitment) {
                    return Err(ApiError::conflict("PoDLE commitment already used"));
                }
            }

            let podle_outpoint = podle
                .outpoint()
                .map_err(|e| ApiError::bad_request(format!("invalid PoDLE outpoint: {e}")))?;
            let expected_spk = podle
                .p2wpkh_script_pubkey()
                .map_err(|e| ApiError::bad_request(format!("invalid PoDLE pubkey: {e}")))?;

            let txout = self
                .btc
                .get_txout(podle_outpoint)
                .await
                .map_err(|e| ApiError::internal(format!("failed to verify PoDLE UTXO: {e}")))?;
            let Some(txout) = txout else {
                return Err(ApiError::bad_request(format!(
                    "PoDLE UTXO {podle_outpoint} does not exist or is already spent"
                )));
            };
            if txout.script_pubkey != expected_spk {
                return Err(ApiError::bad_request(
                    "PoDLE UTXO scriptPubKey does not match proof public key",
                ));
            }
            Some(commitment)
        } else {
            None
        };

        let fee_sat = self.offer().fee_for(req.equal_sat);
        let utxos = self
            .btc
            .list_unspent(self.config.min_confirmations)
            .await
            .map_err(|e| ApiError::internal(format!("failed to list unspent UTXOs: {e}")))?;

        let hub_balance_sat = self.hub_balance_sat();

        // Fast check before allocating a fresh Bitcoin address.
        {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            state.prune_expired_locked(now_unix_secs());
            if state.reserved_rounds.contains_key(&req.round_id) {
                return Err(ApiError::conflict(format!(
                    "round '{}' is already reserved",
                    req.round_id
                )));
            }
            if let Some(commit) = podle_commitment {
                if state.used_podle_commitments.contains(&commit) {
                    return Err(ApiError::conflict("PoDLE commitment already used"));
                }
            }
            let headroom =
                state.available_headroom_sat(self.config.max_ecash_change_sat, hub_balance_sat);
            if select_smallest_utxo(
                &utxos,
                &state.reserved_outpoints,
                req.equal_sat,
                fee_sat,
                headroom,
            )
            .is_none()
            {
                return Err(ApiError::unprocessable(format!(
                    "no eligible UTXO for equal_sat={} within available headroom={} sat",
                    req.equal_sat, headroom
                )));
            }
        }

        let equal_address = self
            .btc
            .fresh_address()
            .await
            .map_err(|e| ApiError::internal(format!("failed to allocate fresh address: {e}")))?;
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
                return Err(ApiError::conflict(format!(
                    "round '{}' is already reserved",
                    req.round_id
                )));
            }
            if let Some(commit) = podle_commitment {
                if state.used_podle_commitments.contains(&commit) {
                    return Err(ApiError::conflict("PoDLE commitment already used"));
                }
            }

            let headroom =
                state.available_headroom_sat(self.config.max_ecash_change_sat, hub_balance_sat);
            let Some(chosen) = select_smallest_utxo(
                &utxos,
                &state.reserved_outpoints,
                req.equal_sat,
                fee_sat,
                headroom,
            ) else {
                return Err(ApiError::unprocessable(format!(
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
                ApiError::internal(format!("failed to serialize reserved inputs: {e}"))
            })?;
            let expires_at = now.saturating_add(self.config.reservation_ttl_secs);

            let tx = state.db.transaction().map_err(|e| {
                ApiError::internal(format!("failed to start state DB transaction: {e}"))
            })?;
            if let Some(commit) = podle_commitment {
                tx.execute(
                    "INSERT INTO used_podle (commitment, created_at) VALUES (?1, ?2)",
                    params![commit.as_slice(), i64::try_from(now).unwrap_or(i64::MAX)],
                )
                .map_err(|e| {
                    ApiError::internal(format!("failed to persist PoDLE commitment: {e}"))
                })?;
            }
            tx.execute(
                "INSERT INTO reserved_rounds (
                    round_id, mode, equal_sat, inputs_json, equal_address,
                    licash_address_hex, excess_sat, fee_sat, abort_token,
                    expires_at, accepted_lock_id
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
                params![
                    &req.round_id,
                    round_mode_to_str(req.mode),
                    i64::try_from(req.equal_sat).unwrap_or(i64::MAX),
                    &inputs_json,
                    equal_address.to_string(),
                    &licash_address_hex,
                    i64::try_from(excess_sat).unwrap_or(i64::MAX),
                    i64::try_from(fee_sat).unwrap_or(i64::MAX),
                    &abort_token,
                    i64::try_from(expires_at).unwrap_or(i64::MAX),
                ],
            )
            .map_err(|e| {
                ApiError::internal(format!("failed to persist reserved round: {e}"))
            })?;
            tx.commit().map_err(|e| {
                ApiError::internal(format!("failed to commit state DB transaction: {e}"))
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
                    accepted_lock_id: None,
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

    async fn process_sign(&self, req: SignRequest) -> Result<SignResponse, ApiError> {
        self.prune_expired();

        let round = {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            let now = now_unix_secs();
            state.prune_expired_locked(now);

            let Some(round) = state.reserved_rounds.get(&req.round_id) else {
                return Err(ApiError::not_found(format!(
                    "unknown round_id '{}'",
                    req.round_id
                )));
            };
            if round.accepted_lock_id.is_some() {
                return Err(ApiError::conflict(format!(
                    "round '{}' has already been signed",
                    req.round_id
                )));
            }
            if now >= round.expires_at {
                return Err(ApiError::not_found(format!(
                    "round '{}' reservation has expired",
                    req.round_id
                )));
            }
            round.clone()
        };

        let psbt = psbt_from_base64(&req.psbt_base64)
            .map_err(|e| ApiError::bad_request(format!("invalid psbt_base64: {e}")))?;
        let handover_bytes = hex::decode(&req.tx_handover_hex)
            .map_err(|e| ApiError::bad_request(format!("invalid tx_handover_hex: {e}")))?;

        let (txid, _stripped) = verify_maker_psbt(
            &psbt,
            round.mode,
            round.equal_sat,
            &round.inputs,
            &round.equal_address,
        )
        .map_err(|e| ApiError::bad_request(format!("PSBT verification failed: {e}")))?;

        let tip = self
            .btc
            .tip()
            .await
            .map_err(|e| ApiError::internal(format!("failed to fetch chain tip: {e}")))?
            .height;
        let latest_expiry = tip.saturating_add(self.config.max_expiry_blocks);

        let payout_sat = round
            .excess_sat
            .checked_add(round.fee_sat)
            .ok_or_else(|| ApiError::bad_request("maker payout arithmetic overflow"))?;
        let payout_msat = Msat::from_sat(payout_sat)
            .ok_or_else(|| ApiError::bad_request("maker payout exceeds Msat range"))?;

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
            .map_err(|e| ApiError::bad_request(format!("tx-lock handover rejected: {e}")))?;

        // Persist accepted_lock_id to SQLite BEFORE signing the PSBT so the UTXO
        // stays locked across restarts and cannot be freed via /v1/abort.
        {
            let mut state = self.state.lock().expect("MakerService state lock poisoned");
            state
                .db
                .execute(
                    "UPDATE reserved_rounds SET accepted_lock_id = ?1 WHERE round_id = ?2",
                    params![&owed.id, &req.round_id],
                )
                .map_err(|e| {
                    ApiError::internal(format!("failed to persist accepted_lock_id: {e}"))
                })?;
            state.pending_owed.insert(owed.id.clone(), payout_sat);
            if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                entry.accepted_lock_id = Some(owed.id.clone());
            }
        }

        if self.config.refuse_signing_for_test {
            tracing::warn!(
                maker_id = %self.config.maker_id,
                round_id = %req.round_id,
                lock_id = %owed.id,
                "Maker refusing to sign PSBT (refuse_signing_for_test enabled)"
            );
            return Err(ApiError::service_unavailable(
                "maker refusing to sign for test",
            ));
        }

        let signed_psbt = self
            .btc
            .sign_psbt(&psbt)
            .await
            .map_err(|e| ApiError::internal(format!("PSBT signing failed: {e}")))?;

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

    fn process_abort(&self, req: AbortRequest) -> Result<AbortResponse, ApiError> {
        let mut state = self.state.lock().expect("MakerService state lock poisoned");
        let Some(round) = state.reserved_rounds.get(&req.round_id) else {
            return Ok(AbortResponse { released: false });
        };

        if !constant_time_eq(round.abort_token.as_bytes(), req.abort_token.as_bytes()) {
            return Err(ApiError::forbidden("invalid abort_token"));
        }
        if round.accepted_lock_id.is_some() {
            return Err(ApiError::conflict(
                "cannot abort round after tx-lock acceptance / signing",
            ));
        }

        state
            .db
            .execute(
                "DELETE FROM reserved_rounds WHERE round_id = ?1",
                params![&req.round_id],
            )
            .map_err(|e| {
                ApiError::internal(format!("failed to delete aborted round from state DB: {e}"))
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

fn round_mode_to_str(mode: RoundMode) -> &'static str {
    match mode {
        RoundMode::CoinJoin => "coin_join",
        RoundMode::PayJoin => "pay_join",
    }
}

fn round_mode_from_str(s: &str) -> Result<RoundMode, CoreError> {
    match s {
        "coin_join" => Ok(RoundMode::CoinJoin),
        "pay_join" => Ok(RoundMode::PayJoin),
        other => Err(CoreError::Validation(format!(
            "unknown round mode in state DB: '{other}'"
        ))),
    }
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

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl From<ApiError> for MakerReject {
    fn from(err: ApiError) -> Self {
        Self {
            status: err.status.as_u16(),
            message: err.message,
        }
    }
}

impl From<MakerReject> for ApiError {
    fn from(err: MakerReject) -> Self {
        let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self {
            status,
            message: err.message,
        }
    }
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }

    fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: msg.into(),
        }
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }

    fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: msg.into(),
        }
    }

    fn unprocessable(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: msg.into(),
        }
    }

    fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
        }
    }

    fn service_unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: msg.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(ErrorBody { error: self.message })).into_response()
    }
}

async fn handle_offer<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
) -> Json<MakerOffer> {
    Json(service.offer())
}

async fn handle_fill<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
    Json(req): Json<FillRequest>,
) -> Result<Json<MakerFillResponse>, ApiError> {
    service
        .handle_fill_request(req)
        .await
        .map(Json)
        .map_err(ApiError::from)
}

async fn handle_sign<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
    Json(req): Json<SignRequest>,
) -> Result<Json<SignResponse>, ApiError> {
    service
        .handle_sign_request(req)
        .await
        .map(Json)
        .map_err(ApiError::from)
}

async fn handle_abort<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
    Json(req): Json<AbortRequest>,
) -> Result<Json<AbortResponse>, ApiError> {
    service
        .handle_abort_request(req)
        .map(Json)
        .map_err(ApiError::from)
}
