//! SQLite persistence layer for [`super::MakerService`] reservations, PoDLE commitments,
//! and outgoing Change-Sweep crash-recovery state.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use bitcoin::{Address, Network, OutPoint, Txid};
use licash::address::Address as LicashAddress;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use zerochange_proto::{RoundMode, UtxoRef};

use crate::db_util::{
    now_unix_i64, open_sqlite_db, round_mode_from_str, round_mode_to_str, table_has_column,
};
use crate::CoreError;

use super::{ReservedRound, RoundStatus};

/// Upper bound on retained PoDLE replay commitments in SQLite & RAM (prevents unbounded growth).
const MAX_USED_PODLE: usize = 100_000;

/// Lifecycle state of a persisted Maker outgoing Change-Sweep `tx-lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutgoingSweepState {
    /// Pre-signed Maker conflict transaction persisted immediately before calling `Wallet::lock_tx`.
    Locking,
    /// Outgoing LiCash `tx-lock` created and `lock_id` recorded; awaiting Taker's `SweepFinalizeRequest`.
    Locked,
    /// PayJoin PSBT fully signed and finalized (`final_tx_hex` persisted) before broadcast.
    Finalized,
    /// PayJoin transaction broadcast to Bitcoin; awaiting confirmation depth and `LockState::Paid`.
    Broadcast,
    /// Pre-signed Maker conflict transaction broadcast to Bitcoin; awaiting depth and `LockState::Refunded`.
    ConflictBroadcast,
    /// Terminal: outgoing LiCash `tx-lock` settled on the pay branch (`LockState::Paid`).
    SettledPaid,
    /// Terminal: outgoing LiCash `tx-lock` settled on the refund branch (`LockState::Refunded`).
    SettledRefunded,
    /// Terminal: no active certified lock exists on the hub (`LockState::Abandoned` or failed pre-lock).
    Abandoned,
}

impl OutgoingSweepState {
    /// Returns `true` when the sweep has reached a terminal state requiring no further recovery.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::SettledPaid | Self::SettledRefunded | Self::Abandoned
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Locking => "locking",
            Self::Locked => "locked",
            Self::Finalized => "finalized",
            Self::Broadcast => "broadcast",
            Self::ConflictBroadcast => "conflict_broadcast",
            Self::SettledPaid => "settled_paid",
            Self::SettledRefunded => "settled_refunded",
            Self::Abandoned => "abandoned",
        }
    }

    fn parse(s: &str) -> Result<Self, CoreError> {
        match s {
            "locking" => Ok(Self::Locking),
            "locked" => Ok(Self::Locked),
            "finalized" => Ok(Self::Finalized),
            "broadcast" => Ok(Self::Broadcast),
            "conflict_broadcast" => Ok(Self::ConflictBroadcast),
            "settled_paid" => Ok(Self::SettledPaid),
            "settled_refunded" => Ok(Self::SettledRefunded),
            "abandoned" => Ok(Self::Abandoned),
            other => Err(CoreError::Validation(format!(
                "unknown outgoing sweep state in state DB: '{other}'"
            ))),
        }
    }
}

impl fmt::Display for OutgoingSweepState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A persisted Maker outgoing Change-Sweep record stored in SQLite for crash recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutgoingSweepRecord {
    pub round_id: String,
    pub payjoin_txid: Txid,
    pub conflict_txid: Txid,
    pub conflict_input: OutPoint,
    pub conflict_tx_hex: String,
    pub psbt_base64: String,
    pub final_tx_hex: Option<String>,
    pub payout_sat: u64,
    pub lock_id: Option<String>,
    pub lock_expiry: u32,
    pub min_depth: u32,
    pub sign_deadline: u64,
    pub state: OutgoingSweepState,
    pub last_error: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

pub(crate) struct NewOutgoingSweep<'a> {
    pub round_id: &'a str,
    pub payjoin_txid: Txid,
    pub conflict_txid: Txid,
    pub conflict_input: OutPoint,
    pub conflict_tx_hex: &'a str,
    pub psbt_base64: &'a str,
    pub payout_sat: u64,
    pub lock_expiry: u32,
    pub min_depth: u32,
    pub sign_deadline: u64,
}

/// Persisted snapshot loaded when opening a [`MakerStore`].
pub(crate) struct LoadedMakerState {
    pub reserved_rounds: HashMap<String, ReservedRound>,
    pub reserved_outpoints: HashSet<OutPoint>,
    pub used_podle_commitments: HashSet<[u8; 32]>,
}

/// SQLite-backed store for Maker anti-snooping PoDLE commitments, round reservations,
/// and outgoing Change-Sweep recovery records.
pub(crate) struct MakerStore {
    db: Connection,
}

impl MakerStore {
    /// Opens (or creates in memory when `path` is `None`) the Maker SQLite state database
    /// and ensures required tables exist.
    pub(crate) fn open(path: Option<&Path>) -> Result<Self, CoreError> {
        let db = open_sqlite_db(path, "maker state DB")?;

        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS used_podle (
                commitment BLOB PRIMARY KEY,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_used_podle_created_at
                ON used_podle (created_at);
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
                accepted_lock_id TEXT,
                podle_outpoint TEXT,
                exact_output_count INTEGER
            );
            CREATE TABLE IF NOT EXISTS outgoing_sweeps (
                round_id TEXT PRIMARY KEY,
                payjoin_txid TEXT NOT NULL,
                conflict_txid TEXT NOT NULL,
                conflict_input_txid TEXT NOT NULL,
                conflict_input_vout INTEGER NOT NULL,
                conflict_tx_hex TEXT NOT NULL,
                psbt_base64 TEXT NOT NULL,
                final_tx_hex TEXT,
                payout_sat INTEGER NOT NULL,
                lock_id TEXT,
                lock_expiry INTEGER NOT NULL,
                min_depth INTEGER NOT NULL,
                sign_deadline INTEGER NOT NULL,
                state TEXT NOT NULL,
                last_error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_outgoing_sweeps_state
                ON outgoing_sweeps (state);",
        )?;

        // Safe idempotent migrations for databases created before `podle_outpoint` /
        // `exact_output_count` were added.
        if !table_has_column(&db, "reserved_rounds", "podle_outpoint")? {
            db.execute(
                "ALTER TABLE reserved_rounds ADD COLUMN podle_outpoint TEXT",
                [],
            )?;
        }
        if !table_has_column(&db, "reserved_rounds", "exact_output_count")? {
            db.execute(
                "ALTER TABLE reserved_rounds ADD COLUMN exact_output_count INTEGER",
                [],
            )?;
        }

        Ok(Self { db })
    }

    /// Loads persisted PoDLE commitments and active round reservations, pruning any rounds
    /// whose `accepted_lock_id` is already in `settled_lock_ids` or whose outgoing sweep
    /// has already reached a terminal state.
    pub(crate) fn load(
        &mut self,
        network: Network,
        settled_lock_ids: &HashSet<String>,
    ) -> Result<LoadedMakerState, CoreError> {
        let mut used_podle_commitments = HashSet::new();
        {
            let mut stmt = self
                .db
                .prepare("SELECT commitment FROM used_podle ORDER BY created_at DESC LIMIT ?1")?;
            let rows = stmt.query_map(params![MAX_USED_PODLE as i64], |row| {
                row.get::<_, Vec<u8>>(0)
            })?;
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

        let all_sweeps = self.list_sweeps()?;
        let sweeps_by_round: HashMap<String, OutgoingSweepRecord> = all_sweeps
            .into_iter()
            .map(|s| (s.round_id.clone(), s))
            .collect();

        let mut reserved_rounds = HashMap::new();
        let mut reserved_outpoints = HashSet::new();
        let mut stale_settled_round_ids = Vec::new();
        {
            let mut stmt = self.db.prepare(
                "SELECT round_id, mode, equal_sat, inputs_json, equal_address,
                        licash_address_hex, excess_sat, fee_sat, abort_token,
                        expires_at, accepted_lock_id, podle_outpoint, exact_output_count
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
                    row.get::<_, Option<String>>(11)?,
                    row.get::<_, Option<i64>>(12)?,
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
                    podle_outpoint_str,
                    exact_output_count_i64,
                ) = row?;

                if let Some(ref lock_id) = accepted_lock_id {
                    if settled_lock_ids.contains(lock_id) {
                        stale_settled_round_ids.push(round_id);
                        continue;
                    }
                }

                let mode = round_mode_from_str(&mode_str)?;
                let status = if mode == RoundMode::ChangeSweep {
                    match sweeps_by_round.get(&round_id) {
                        Some(sweep) if sweep.state.is_terminal() => {
                            if sweep.state == OutgoingSweepState::Abandoned {
                                RoundStatus::Reserved
                            } else {
                                stale_settled_round_ids.push(round_id);
                                continue;
                            }
                        }
                        Some(sweep) => match (sweep.state, &sweep.lock_id) {
                            (
                                OutgoingSweepState::Finalized
                                | OutgoingSweepState::Broadcast
                                | OutgoingSweepState::ConflictBroadcast,
                                Some(lock_id),
                            ) => RoundStatus::SweepFinalized {
                                lock_id: lock_id.clone(),
                            },
                            (_, Some(lock_id)) => RoundStatus::SweepLocked {
                                lock_id: lock_id.clone(),
                            },
                            (_, None) => RoundStatus::SweepLocking,
                        },
                        None => RoundStatus::Reserved,
                    }
                } else {
                    match accepted_lock_id {
                        Some(lock_id) => RoundStatus::Signed { lock_id },
                        None => RoundStatus::Reserved,
                    }
                };

                let equal_sat = u64::try_from(equal_sat_i64).map_err(|_| {
                    CoreError::Validation(format!(
                        "negative equal_sat in state DB for '{round_id}'"
                    ))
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
                let licash_address = LicashAddress::from_bytes(&licash_bytes)
                    .map_err(|e| CoreError::Validation(format!("state DB licash_address: {e}")))?;
                let podle_outpoint = match podle_outpoint_str {
                    Some(s) => Some(OutPoint::from_str(&s).map_err(|e| {
                        CoreError::Validation(format!(
                            "invalid podle_outpoint in state DB for '{round_id}': {e}"
                        ))
                    })?),
                    None => None,
                };
                let exact_output_count = match exact_output_count_i64 {
                    Some(v) => Some(usize::try_from(v).map_err(|_| {
                        CoreError::Validation(format!(
                            "invalid exact_output_count in state DB for '{round_id}'"
                        ))
                    })?),
                    None => None,
                };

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
                        podle_outpoint,
                        exact_output_count,
                        status,
                    },
                );
            }
        }

        // Defense-in-depth: keep every active outgoing sweep's conflict UTXO reserved across restarts.
        for sweep in sweeps_by_round.values() {
            if !sweep.state.is_terminal() {
                reserved_outpoints.insert(sweep.conflict_input);
            }
        }

        for round_id in stale_settled_round_ids {
            let _ = self.delete_round(&round_id);
        }

        Ok(LoadedMakerState {
            reserved_rounds,
            reserved_outpoints,
            used_podle_commitments,
        })
    }

    /// Atomically persists an optional PoDLE commitment and a new unsigned round reservation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_reservation(
        &mut self,
        round_id: &str,
        mode: RoundMode,
        equal_sat: u64,
        inputs_json: &str,
        equal_address: &str,
        licash_address_hex: &str,
        excess_sat: u64,
        fee_sat: u64,
        abort_token: &str,
        expires_at: u64,
        podle_commitment: Option<[u8; 32]>,
        podle_outpoint: Option<OutPoint>,
        exact_output_count: Option<usize>,
        now: u64,
    ) -> Result<(), rusqlite::Error> {
        let to_i64 = |val: u64, col: usize| -> Result<i64, rusqlite::Error> {
            i64::try_from(val).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(col, i64::MAX))
        };
        let equal_sat_i64 = to_i64(equal_sat, 2)?;
        let excess_sat_i64 = to_i64(excess_sat, 6)?;
        let fee_sat_i64 = to_i64(fee_sat, 7)?;
        let expires_at_i64 = to_i64(expires_at, 9)?;
        let now_i64 = to_i64(now, 1)?;
        let exact_output_count_i64 = match exact_output_count {
            Some(n) => Some(
                i64::try_from(n)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(11, i64::MAX))?,
            ),
            None => None,
        };

        let tx = self.db.transaction()?;
        if let Some(commit) = podle_commitment {
            tx.execute(
                "INSERT INTO used_podle (commitment, created_at) VALUES (?1, ?2)",
                params![commit.as_slice(), now_i64],
            )?;
            // Keep table bounded by pruning oldest rows beyond `MAX_USED_PODLE`.
            tx.execute(
                "DELETE FROM used_podle
                 WHERE rowid NOT IN (
                     SELECT rowid FROM used_podle
                     ORDER BY created_at DESC, rowid DESC
                     LIMIT ?1
                 )",
                params![MAX_USED_PODLE as i64],
            )?;
        }
        let podle_op_str = podle_outpoint.map(|op| op.to_string());
        tx.execute(
            "INSERT INTO reserved_rounds (
                round_id, mode, equal_sat, inputs_json, equal_address,
                licash_address_hex, excess_sat, fee_sat, abort_token,
                expires_at, accepted_lock_id, podle_outpoint, exact_output_count
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12)",
            params![
                round_id,
                round_mode_to_str(mode),
                equal_sat_i64,
                inputs_json,
                equal_address,
                licash_address_hex,
                excess_sat_i64,
                fee_sat_i64,
                abort_token,
                expires_at_i64,
                podle_op_str,
                exact_output_count_i64,
            ],
        )?;
        tx.commit()
    }

    /// Persists the accepted LiCash `tx-lock` ID on a reserved round before signing.
    pub(crate) fn mark_signed(&self, round_id: &str, lock_id: &str) -> Result<(), rusqlite::Error> {
        self.db.execute(
            "UPDATE reserved_rounds SET accepted_lock_id = ?1 WHERE round_id = ?2",
            params![lock_id, round_id],
        )?;
        Ok(())
    }

    /// Deletes a round reservation by `round_id`.
    pub(crate) fn delete_round(&self, round_id: &str) -> Result<(), rusqlite::Error> {
        self.db.execute(
            "DELETE FROM reserved_rounds WHERE round_id = ?1",
            params![round_id],
        )?;
        Ok(())
    }

    /// Deletes expired unsigned reservations by exact `round_id` list (leaving any signed
    /// rounds or active `outgoing_sweeps` rounds untouched), returning the exact list of
    /// `round_id`s that were actually deleted.
    pub(crate) fn delete_rounds(
        &mut self,
        round_ids: &[String],
    ) -> Result<Vec<String>, rusqlite::Error> {
        if round_ids.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self.db.transaction()?;
        let mut deleted = Vec::new();
        for id in round_ids {
            let rows = tx.execute(
                "DELETE FROM reserved_rounds
                 WHERE round_id = ?1
                   AND accepted_lock_id IS NULL
                   AND round_id NOT IN (
                       SELECT round_id FROM outgoing_sweeps
                       WHERE state NOT IN ('settled_paid', 'settled_refunded', 'abandoned')
                   )",
                params![id],
            )?;
            if rows > 0 {
                deleted.push(id.clone());
            }
        }
        tx.commit()?;
        Ok(deleted)
    }

    /// Persists a new outgoing Change-Sweep in [`OutgoingSweepState::Locking`] with its
    /// pre-signed conflict transaction **before** calling `Wallet::lock_tx`.
    pub(crate) fn insert_locking(&mut self, sweep: &NewOutgoingSweep<'_>) -> Result<(), CoreError> {
        let now = now_unix_i64();
        let tx = self.db.transaction()?;
        // Allow clean retry only if an earlier pre-lock attempt was explicitly abandoned.
        tx.execute(
            "DELETE FROM outgoing_sweeps WHERE round_id = ?1 AND state = 'abandoned'",
            params![sweep.round_id],
        )?;
        tx.execute(
            "INSERT INTO outgoing_sweeps (
                round_id, payjoin_txid, conflict_txid, conflict_input_txid,
                conflict_input_vout, conflict_tx_hex, psbt_base64, final_tx_hex,
                payout_sat, lock_id, lock_expiry, min_depth, sign_deadline,
                state, last_error, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, NULL, ?9, ?10, ?11, ?12, NULL, ?13, ?13)",
            params![
                sweep.round_id,
                sweep.payjoin_txid.to_string(),
                sweep.conflict_txid.to_string(),
                sweep.conflict_input.txid.to_string(),
                i64::from(sweep.conflict_input.vout),
                sweep.conflict_tx_hex,
                sweep.psbt_base64,
                i64::try_from(sweep.payout_sat).unwrap_or(i64::MAX),
                i64::from(sweep.lock_expiry),
                i64::from(sweep.min_depth),
                i64::try_from(sweep.sign_deadline).unwrap_or(i64::MAX),
                OutgoingSweepState::Locking.as_str(),
                now,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Records the discovered `lock_id` and `lock_expiry` on an outgoing sweep without changing state.
    pub(crate) fn set_sweep_lock_info(
        &self,
        round_id: &str,
        lock_id: &str,
        lock_expiry: u32,
    ) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE outgoing_sweeps
             SET lock_id = ?1, lock_expiry = ?2, updated_at = ?3
             WHERE round_id = ?4",
            params![lock_id, i64::from(lock_expiry), now, round_id],
        )?;
        Ok(())
    }

    /// Marks the outgoing sweep [`OutgoingSweepState::Locked`] with its certified `lock_id` and `lock_expiry`.
    pub(crate) fn mark_locked(
        &self,
        round_id: &str,
        lock_id: &str,
        lock_expiry: u32,
    ) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE outgoing_sweeps
             SET lock_id = ?1, lock_expiry = ?2, state = ?3, updated_at = ?4
             WHERE round_id = ?5 AND state IN ('locking', 'locked')",
            params![
                lock_id,
                i64::from(lock_expiry),
                OutgoingSweepState::Locked.as_str(),
                now,
                round_id
            ],
        )?;
        Ok(())
    }

    /// Persists the finalized PayJoin transaction hex and marks the sweep
    /// [`OutgoingSweepState::Finalized`] iff its current state is still `locked` or `locking`.
    /// Returns `Ok(true)` when transitioned, or `Ok(false)` if another task already moved it
    /// to a conflicting or terminal state.
    pub(crate) fn mark_finalized(
        &self,
        round_id: &str,
        final_tx_hex: &str,
    ) -> Result<bool, rusqlite::Error> {
        let now = now_unix_i64();
        let changed = self.db.execute(
            "UPDATE outgoing_sweeps
             SET state = 'finalized', final_tx_hex = ?1, updated_at = ?2, last_error = NULL
             WHERE round_id = ?3 AND state IN ('locked', 'locking')",
            params![final_tx_hex, now, round_id],
        )?;
        Ok(changed == 1)
    }

    /// Marks the outgoing sweep [`OutgoingSweepState::Broadcast`] after PayJoin broadcast succeeds.
    pub(crate) fn mark_broadcast(&self, round_id: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE outgoing_sweeps
             SET state = ?1, last_error = NULL, updated_at = ?2
             WHERE round_id = ?3 AND state IN ('finalized', 'broadcast')",
            params![OutgoingSweepState::Broadcast.as_str(), now, round_id],
        )?;
        Ok(())
    }

    /// Marks the outgoing sweep [`OutgoingSweepState::ConflictBroadcast`] iff it has not yet
    /// reached a terminal state. Returns `Ok(true)` if updated.
    pub(crate) fn mark_conflict_broadcast(
        &self,
        round_id: &str,
        reason: Option<&str>,
    ) -> Result<bool, CoreError> {
        let now = now_unix_i64();
        let changed = self.db.execute(
            "UPDATE outgoing_sweeps
             SET state = ?1, last_error = COALESCE(?2, last_error), updated_at = ?3
             WHERE round_id = ?4
               AND state NOT IN ('settled_paid', 'settled_refunded', 'abandoned')",
            params![
                OutgoingSweepState::ConflictBroadcast.as_str(),
                reason,
                now,
                round_id
            ],
        )?;
        Ok(changed == 1)
    }

    /// Marks the outgoing sweep terminally [`OutgoingSweepState::SettledPaid`].
    pub(crate) fn mark_settled_paid(&self, round_id: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE outgoing_sweeps
             SET state = ?1, updated_at = ?2
             WHERE round_id = ?3",
            params![OutgoingSweepState::SettledPaid.as_str(), now, round_id],
        )?;
        Ok(())
    }

    /// Marks the outgoing sweep terminally [`OutgoingSweepState::SettledRefunded`].
    pub(crate) fn mark_settled_refunded(&self, round_id: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE outgoing_sweeps
             SET state = ?1, updated_at = ?2
             WHERE round_id = ?3",
            params![OutgoingSweepState::SettledRefunded.as_str(), now, round_id],
        )?;
        Ok(())
    }

    /// Marks the outgoing sweep terminally [`OutgoingSweepState::Abandoned`] with `reason`.
    pub(crate) fn mark_abandoned(&self, round_id: &str, reason: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE outgoing_sweeps
             SET state = ?1, last_error = ?2, updated_at = ?3
             WHERE round_id = ?4",
            params![
                OutgoingSweepState::Abandoned.as_str(),
                reason,
                now,
                round_id
            ],
        )?;
        Ok(())
    }

    /// Records the most recent non-fatal error message on an active outgoing sweep.
    pub(crate) fn record_error(&self, round_id: &str, err: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE outgoing_sweeps
             SET last_error = ?1, updated_at = ?2
             WHERE round_id = ?3",
            params![err, now, round_id],
        )?;
        Ok(())
    }

    /// Returns all non-terminal outgoing sweeps ordered oldest-first for deterministic recovery.
    pub(crate) fn active_sweeps(&self) -> Result<Vec<OutgoingSweepRecord>, CoreError> {
        let mut stmt = self.db.prepare(
            "SELECT round_id, payjoin_txid, conflict_txid, conflict_input_txid,
                    conflict_input_vout, conflict_tx_hex, psbt_base64, final_tx_hex,
                    payout_sat, lock_id, lock_expiry, min_depth, sign_deadline,
                    state, last_error, created_at, updated_at
             FROM outgoing_sweeps
             WHERE state NOT IN ('settled_paid', 'settled_refunded', 'abandoned')
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map([], read_sweep_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Returns all persisted outgoing sweeps ordered newest-first.
    pub(crate) fn list_sweeps(&self) -> Result<Vec<OutgoingSweepRecord>, CoreError> {
        let mut stmt = self.db.prepare(
            "SELECT round_id, payjoin_txid, conflict_txid, conflict_input_txid,
                    conflict_input_vout, conflict_tx_hex, psbt_base64, final_tx_hex,
                    payout_sat, lock_id, lock_expiry, min_depth, sign_deadline,
                    state, last_error, created_at, updated_at
             FROM outgoing_sweeps
             ORDER BY created_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], read_sweep_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Returns a single persisted outgoing sweep by `round_id`, if present.
    pub(crate) fn get_sweep(
        &self,
        round_id: &str,
    ) -> Result<Option<OutgoingSweepRecord>, CoreError> {
        let mut stmt = self.db.prepare(
            "SELECT round_id, payjoin_txid, conflict_txid, conflict_input_txid,
                    conflict_input_vout, conflict_tx_hex, psbt_base64, final_tx_hex,
                    payout_sat, lock_id, lock_expiry, min_depth, sign_deadline,
                    state, last_error, created_at, updated_at
             FROM outgoing_sweeps
             WHERE round_id = ?1",
        )?;
        match stmt
            .query_row(params![round_id], read_sweep_row)
            .optional()?
        {
            Some(parsed) => Ok(Some(parsed?)),
            None => Ok(None),
        }
    }
}

fn read_sweep_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<OutgoingSweepRecord, CoreError>> {
    let round_id: String = row.get(0)?;
    let payjoin_txid_str: String = row.get(1)?;
    let conflict_txid_str: String = row.get(2)?;
    let conflict_input_txid_str: String = row.get(3)?;
    let conflict_input_vout_i64: i64 = row.get(4)?;
    let conflict_tx_hex: String = row.get(5)?;
    let psbt_base64: String = row.get(6)?;
    let final_tx_hex: Option<String> = row.get(7)?;
    let payout_sat_i64: i64 = row.get(8)?;
    let lock_id: Option<String> = row.get(9)?;
    let lock_expiry_i64: i64 = row.get(10)?;
    let min_depth_i64: i64 = row.get(11)?;
    let sign_deadline_i64: i64 = row.get(12)?;
    let state_str: String = row.get(13)?;
    let last_error: Option<String> = row.get(14)?;
    let created_at_i64: i64 = row.get(15)?;
    let updated_at_i64: i64 = row.get(16)?;

    let parsed = (|| -> Result<OutgoingSweepRecord, CoreError> {
        let payjoin_txid = Txid::from_str(&payjoin_txid_str).map_err(|e| {
            CoreError::Validation(format!(
                "invalid payjoin_txid in outgoing_sweeps for '{round_id}': {e}"
            ))
        })?;
        let conflict_txid = Txid::from_str(&conflict_txid_str).map_err(|e| {
            CoreError::Validation(format!(
                "invalid conflict_txid in outgoing_sweeps for '{round_id}': {e}"
            ))
        })?;
        let conflict_input_txid = Txid::from_str(&conflict_input_txid_str).map_err(|e| {
            CoreError::Validation(format!(
                "invalid conflict_input_txid in outgoing_sweeps for '{round_id}': {e}"
            ))
        })?;
        let conflict_input_vout = u32::try_from(conflict_input_vout_i64).map_err(|_| {
            CoreError::Validation(format!(
                "invalid conflict_input_vout in outgoing_sweeps for '{round_id}'"
            ))
        })?;
        let payout_sat = u64::try_from(payout_sat_i64).map_err(|_| {
            CoreError::Validation(format!(
                "negative payout_sat in outgoing_sweeps for '{round_id}'"
            ))
        })?;
        let lock_expiry = u32::try_from(lock_expiry_i64).map_err(|_| {
            CoreError::Validation(format!(
                "invalid lock_expiry in outgoing_sweeps for '{round_id}'"
            ))
        })?;
        let min_depth = u32::try_from(min_depth_i64).map_err(|_| {
            CoreError::Validation(format!(
                "invalid min_depth in outgoing_sweeps for '{round_id}'"
            ))
        })?;
        let sign_deadline = u64::try_from(sign_deadline_i64).unwrap_or(0);
        let state = OutgoingSweepState::parse(&state_str)?;

        Ok(OutgoingSweepRecord {
            round_id,
            payjoin_txid,
            conflict_txid,
            conflict_input: OutPoint::new(conflict_input_txid, conflict_input_vout),
            conflict_tx_hex,
            psbt_base64,
            final_tx_hex,
            payout_sat,
            lock_id,
            lock_expiry,
            min_depth,
            sign_deadline,
            state,
            last_error,
            created_at: u64::try_from(created_at_i64).unwrap_or(0),
            updated_at: u64::try_from(updated_at_i64).unwrap_or(0),
        })
    })();

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash as _;
    use licash::address::OwnerKeys;

    #[test]
    fn outgoing_sweeps_roundtrip_and_reload_keeps_utxo_reserved() {
        let dir = std::env::temp_dir().join(format!(
            "zerochange-maker-store-test-{}",
            uuid::Uuid::new_v4()
        ));
        let db_path = dir.join("maker.sqlite");

        let owner = OwnerKeys::from_seed(&[9u8; 32]).expect("owner keys");
        let licash_hex = hex::encode(owner.address().to_bytes());
        let maker_op = OutPoint::new(Txid::from_byte_array([0x44; 32]), 0);
        let podle_op = OutPoint::new(Txid::from_byte_array([0x55; 32]), 2);
        let pj_txid = Txid::from_byte_array([0x11; 32]);
        let conflict_txid = Txid::from_byte_array([0x22; 32]);

        let utxo = UtxoRef {
            txid: maker_op.txid.to_string(),
            vout: maker_op.vout,
            amount_sat: 500_000,
            script_pubkey_hex: "0014751e76e8199196d454941c45d1b3a323f1433bd6".into(),
        };
        let inputs_json = serde_json::to_string(&vec![utxo]).unwrap();

        {
            let mut store = MakerStore::open(Some(&db_path)).expect("open store");
            store
                .insert_reservation(
                    "sweep-1",
                    RoundMode::ChangeSweep,
                    550_000,
                    &inputs_json,
                    "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                    &licash_hex,
                    50_000,
                    525,
                    "tok-1",
                    999_999,
                    None,
                    Some(podle_op),
                    Some(2),
                    100,
                )
                .expect("insert_reservation");

            store
                .insert_locking(&NewOutgoingSweep {
                    round_id: "sweep-1",
                    payjoin_txid: pj_txid,
                    conflict_txid,
                    conflict_input: maker_op,
                    conflict_tx_hex: "deadbeef",
                    psbt_base64: "cHNidP8=",
                    payout_sat: 49_475,
                    lock_expiry: 180,
                    min_depth: 1,
                    sign_deadline: 160,
                })
                .expect("insert_locking");

            store
                .mark_locked("sweep-1", "lock-sweep-1", 182)
                .expect("mark_locked");
        }

        // Reopen and verify reserved round is restored as `SweepLocked` and UTXO remains reserved.
        {
            let mut store = MakerStore::open(Some(&db_path)).expect("reopen store");
            let loaded = store
                .load(Network::Regtest, &HashSet::new())
                .expect("load store");
            assert!(loaded.reserved_outpoints.contains(&maker_op));
            let r = loaded
                .reserved_rounds
                .get("sweep-1")
                .expect("sweep-1 present");
            assert_eq!(r.mode, RoundMode::ChangeSweep);
            assert_eq!(r.podle_outpoint, Some(podle_op));
            assert_eq!(r.exact_output_count, Some(2));
            assert_eq!(
                r.status,
                RoundStatus::SweepLocked {
                    lock_id: "lock-sweep-1".to_string()
                }
            );

            let active = store.active_sweeps().expect("active_sweeps");
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].state, OutgoingSweepState::Locked);
            assert_eq!(active[0].lock_id.as_deref(), Some("lock-sweep-1"));

            assert!(store.mark_finalized("sweep-1", "cafebabe").unwrap());
            assert_eq!(
                store.get_sweep("sweep-1").unwrap().unwrap().state,
                OutgoingSweepState::Finalized
            );
            // Second conditional mark_finalized on an already-finalized sweep returns false.
            assert!(!store.mark_finalized("sweep-1", "deadbeef").unwrap());
            store.mark_broadcast("sweep-1").unwrap();
            assert_eq!(
                store.get_sweep("sweep-1").unwrap().unwrap().state,
                OutgoingSweepState::Broadcast
            );
            store.mark_settled_paid("sweep-1").unwrap();
            assert!(store.active_sweeps().unwrap().is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_database_without_podle_outpoint_migrates_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "zerochange-maker-legacy-migration-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("maker.sqlite");

        {
            let db = Connection::open(&db_path).unwrap();
            db.execute_batch(
                "CREATE TABLE used_podle (
                    commitment BLOB PRIMARY KEY,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE reserved_rounds (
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
            )
            .unwrap();
        }

        // Opening twice must succeed idempotently.
        let mut store = MakerStore::open(Some(&db_path)).expect("first open with migration");
        let loaded = store.load(Network::Regtest, &HashSet::new()).unwrap();
        assert!(loaded.reserved_rounds.is_empty());
        drop(store);

        let _store2 = MakerStore::open(Some(&db_path)).expect("second open idempotent");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_rounds_skips_active_sweeps_and_mark_finalized_rejects_conflict_broadcast() {
        let mut store = MakerStore::open(None).expect("in-memory store");
        let owner = OwnerKeys::from_seed(&[7u8; 32]).expect("owner keys");
        let licash_hex = hex::encode(owner.address().to_bytes());
        let op1 = OutPoint::new(Txid::from_byte_array([0x31; 32]), 0);
        let op2 = OutPoint::new(Txid::from_byte_array([0x32; 32]), 0);

        let inputs1 = serde_json::to_string(&vec![UtxoRef {
            txid: op1.txid.to_string(),
            vout: 0,
            amount_sat: 200_000,
            script_pubkey_hex: "0014751e76e8199196d454941c45d1b3a323f1433bd6".into(),
        }])
        .unwrap();
        let inputs2 = serde_json::to_string(&vec![UtxoRef {
            txid: op2.txid.to_string(),
            vout: 0,
            amount_sat: 200_000,
            script_pubkey_hex: "0014751e76e8199196d454941c45d1b3a323f1433bd6".into(),
        }])
        .unwrap();

        store
            .insert_reservation(
                "r-prunable",
                RoundMode::ChangeSweep,
                210_000,
                &inputs1,
                "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                &licash_hex,
                10_000,
                500,
                "tok-a",
                100,
                None,
                None,
                Some(2),
                50,
            )
            .unwrap();
        store
            .insert_reservation(
                "r-active-sweep",
                RoundMode::ChangeSweep,
                210_000,
                &inputs2,
                "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                &licash_hex,
                10_000,
                500,
                "tok-b",
                100,
                None,
                None,
                Some(2),
                50,
            )
            .unwrap();
        store
            .insert_locking(&NewOutgoingSweep {
                round_id: "r-active-sweep",
                payjoin_txid: Txid::from_byte_array([0x91; 32]),
                conflict_txid: Txid::from_byte_array([0x92; 32]),
                conflict_input: op2,
                conflict_tx_hex: "deadbeef",
                psbt_base64: "cHNidP8=",
                payout_sat: 9_500,
                lock_expiry: 180,
                min_depth: 1,
                sign_deadline: 160,
            })
            .unwrap();

        let deleted = store
            .delete_rounds(&["r-prunable".to_string(), "r-active-sweep".to_string()])
            .unwrap();
        assert_eq!(deleted, vec!["r-prunable".to_string()]);

        // Transitioning to conflict_broadcast prevents a racing mark_finalized from succeeding.
        store
            .mark_conflict_broadcast("r-active-sweep", Some("deadline"))
            .unwrap();
        assert!(!store.mark_finalized("r-active-sweep", "cafebabe").unwrap());
        let row = store.get_sweep("r-active-sweep").unwrap().unwrap();
        assert_eq!(row.state, OutgoingSweepState::ConflictBroadcast);
        assert_eq!(row.final_tx_hex, None);
    }
}
