//! SQLite persistence layer for [`super::TakerClient`] crash-recovery state.
//!
//! Persists pre-signed conflict transactions **before** creating a LiCash `tx-lock`,
//! records the `lock_id` immediately after locking, and persists the finalized CoinJoin
//! transaction before broadcasting so a restarted Taker can always complete or safely
//! conflict-refund an interrupted round before the lock expires.

use std::collections::HashSet;
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::{OutPoint, Txid};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use zerochange_proto::RoundMode;

use crate::CoreError;

/// Lifecycle state of a persisted ZeroChange Taker round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakerRoundState {
    /// Pre-signed conflict transaction persisted immediately before calling `Wallet::lock_tx`.
    Locking,
    /// LiCash `tx-lock` created and `lock_id` recorded; collecting Maker signatures / Taker signing.
    Locked,
    /// CoinJoin PSBT fully signed and finalized (`final_tx_hex` persisted) before broadcast.
    Finalized,
    /// CoinJoin transaction broadcast to Bitcoin; awaiting confirmation depth and `Settled::Pay`.
    Broadcast,
    /// Pre-signed conflict transaction broadcast to Bitcoin; awaiting depth and `Settled::Refund`.
    ConflictBroadcast,
    /// Terminal: LiCash `tx-lock` settled on the pay branch (`LockState::Paid`).
    SettledPaid,
    /// Terminal: LiCash `tx-lock` settled on the refund branch (`LockState::Refunded`).
    SettledRefunded,
    /// Terminal: No active certified lock exists on the hub (`LockState::Abandoned` or failed pre-lock).
    Abandoned,
}

impl TakerRoundState {
    /// Returns `true` when the round has reached a terminal state requiring no further recovery.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::SettledPaid | Self::SettledRefunded | Self::Abandoned
        )
    }

    /// Returns `true` when the round was interrupted mid-protocol before broadcasting either
    /// the CoinJoin transaction or the conflict refund transaction.
    pub fn is_interrupted(self) -> bool {
        matches!(self, Self::Locking | Self::Locked | Self::Finalized)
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
                "unknown taker round state in state DB: '{other}'"
            ))),
        }
    }
}

impl fmt::Display for TakerRoundState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of a persisted incoming Change-Sweep PayJoin record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncomingSweepState {
    /// Taker signed its inputs and is sending `SweepFinalizeRequest` to the Maker.
    Signing,
    /// Maker returned a verified finalized PayJoin transaction and it has been broadcast.
    Broadcast,
    /// Terminal: incoming LiCash `tx-lock` settled (paid or refunded) or no longer active.
    Settled,
}

impl IncomingSweepState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signing => "signing",
            Self::Broadcast => "broadcast",
            Self::Settled => "settled",
        }
    }

    fn parse(s: &str) -> Result<Self, CoreError> {
        match s {
            "signing" => Ok(Self::Signing),
            "broadcast" => Ok(Self::Broadcast),
            "settled" => Ok(Self::Settled),
            other => Err(CoreError::Validation(format!(
                "unknown incoming sweep state in state DB: '{other}'"
            ))),
        }
    }
}

impl fmt::Display for IncomingSweepState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A persisted incoming Change-Sweep record used to keep signed UTXOs reserved until settlement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedIncomingSweep {
    pub round_id: String,
    pub hub_url: String,
    pub txid: Txid,
    pub lock_id: String,
    pub spent_outpoints: Vec<OutPoint>,
    pub state: IncomingSweepState,
    pub created_at: u64,
    pub updated_at: u64,
}

pub(crate) struct NewIncomingSweep<'a> {
    pub round_id: &'a str,
    pub hub_url: &'a str,
    pub txid: Txid,
    pub lock_id: &'a str,
    pub spent_outpoints: &'a [OutPoint],
}

/// A persisted Taker round record stored in SQLite for crash recovery and status inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedTakerRound {
    pub round_id: String,
    pub hub_url: String,
    pub mode: RoundMode,
    pub equal_sat: u64,
    pub coinjoin_txid: Txid,
    pub conflict_txid: Txid,
    pub conflict_input: OutPoint,
    #[serde(default)]
    pub spent_outpoints: Vec<OutPoint>,
    pub conflict_tx_hex: String,
    pub final_tx_hex: Option<String>,
    pub lock_id: Option<String>,
    pub lock_expiry: u32,
    pub min_depth: u32,
    pub state: TakerRoundState,
    pub last_error: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

pub(crate) struct NewTakerRound<'a> {
    pub round_id: &'a str,
    pub hub_url: &'a str,
    pub mode: RoundMode,
    pub equal_sat: u64,
    pub coinjoin_txid: Txid,
    pub conflict_txid: Txid,
    pub conflict_input: OutPoint,
    pub spent_outpoints: &'a [OutPoint],
    pub conflict_tx_hex: &'a str,
    pub lock_expiry: u32,
    pub min_depth: u32,
}

/// SQLite-backed store for Taker in-flight `tx-lock`s and pre-signed conflict transactions.
pub struct TakerStore {
    db: Connection,
}

impl TakerStore {
    /// Opens (or creates in memory when `path` is `None`) the Taker SQLite recovery database
    /// and ensures required tables exist.
    pub fn open(path: Option<&Path>) -> Result<Self, CoreError> {
        let db = match path {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            CoreError::Other(format!(
                                "failed to create taker state DB directory '{}': {e}",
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
            "PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS taker_rounds (
                round_id TEXT PRIMARY KEY,
                hub_url TEXT NOT NULL,
                mode TEXT NOT NULL,
                equal_sat INTEGER NOT NULL,
                coinjoin_txid TEXT NOT NULL,
                conflict_txid TEXT NOT NULL,
                conflict_input_txid TEXT NOT NULL,
                conflict_input_vout INTEGER NOT NULL,
                conflict_tx_hex TEXT NOT NULL,
                final_tx_hex TEXT,
                lock_id TEXT,
                lock_expiry INTEGER NOT NULL,
                min_depth INTEGER NOT NULL,
                state TEXT NOT NULL,
                last_error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                spent_outpoints_json TEXT
            );
            CREATE TABLE IF NOT EXISTS incoming_sweeps (
                round_id TEXT PRIMARY KEY,
                hub_url TEXT NOT NULL,
                txid TEXT NOT NULL,
                lock_id TEXT NOT NULL,
                spent_outpoints_json TEXT NOT NULL,
                state TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );",
        )?;

        // Safe idempotent migration for databases created before `spent_outpoints_json` was added.
        let has_spent_outpoints_col = {
            let mut stmt = db.prepare("PRAGMA table_info(taker_rounds)")?;
            let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
            let mut found = false;
            for col in cols {
                if col? == "spent_outpoints_json" {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_spent_outpoints_col {
            db.execute(
                "ALTER TABLE taker_rounds ADD COLUMN spent_outpoints_json TEXT",
                [],
            )?;
        }

        Ok(Self { db })
    }

    /// Returns all persisted Taker rounds ordered newest-first.
    pub fn list_rounds(&self) -> Result<Vec<PersistedTakerRound>, CoreError> {
        let mut stmt = self.db.prepare(
            "SELECT round_id, hub_url, mode, equal_sat, coinjoin_txid, conflict_txid,
                    conflict_input_txid, conflict_input_vout, conflict_tx_hex, final_tx_hex,
                    lock_id, lock_expiry, min_depth, state, last_error, created_at, updated_at,
                    spent_outpoints_json
             FROM taker_rounds
             ORDER BY created_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], read_round_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Returns all non-terminal Taker rounds ordered oldest-first for deterministic recovery.
    pub fn active_rounds(&self) -> Result<Vec<PersistedTakerRound>, CoreError> {
        let mut stmt = self.db.prepare(
            "SELECT round_id, hub_url, mode, equal_sat, coinjoin_txid, conflict_txid,
                    conflict_input_txid, conflict_input_vout, conflict_tx_hex, final_tx_hex,
                    lock_id, lock_expiry, min_depth, state, last_error, created_at, updated_at,
                    spent_outpoints_json
             FROM taker_rounds
             WHERE state NOT IN ('settled_paid', 'settled_refunded', 'abandoned')
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map([], read_round_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Returns a single persisted Taker round by `round_id`, if present.
    pub fn get_round(&self, round_id: &str) -> Result<Option<PersistedTakerRound>, CoreError> {
        let mut stmt = self.db.prepare(
            "SELECT round_id, hub_url, mode, equal_sat, coinjoin_txid, conflict_txid,
                    conflict_input_txid, conflict_input_vout, conflict_tx_hex, final_tx_hex,
                    lock_id, lock_expiry, min_depth, state, last_error, created_at, updated_at,
                    spent_outpoints_json
             FROM taker_rounds
             WHERE round_id = ?1",
        )?;
        match stmt.query_row(params![round_id], read_round_row).optional()? {
            Some(parsed) => Ok(Some(parsed?)),
            None => Ok(None),
        }
    }

    /// Returns all non-terminal incoming Change-Sweep records ordered oldest-first.
    pub fn active_incoming_sweeps(&self) -> Result<Vec<PersistedIncomingSweep>, CoreError> {
        let mut stmt = self.db.prepare(
            "SELECT round_id, hub_url, txid, lock_id, spent_outpoints_json, state, created_at, updated_at
             FROM incoming_sweeps
             WHERE state != 'settled'
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map([], read_incoming_sweep_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Returns all persisted incoming Change-Sweep records ordered newest-first.
    pub fn list_incoming_sweeps(&self) -> Result<Vec<PersistedIncomingSweep>, CoreError> {
        let mut stmt = self.db.prepare(
            "SELECT round_id, hub_url, txid, lock_id, spent_outpoints_json, state, created_at, updated_at
             FROM incoming_sweeps
             ORDER BY created_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], read_incoming_sweep_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Persists an incoming Change-Sweep record in [`IncomingSweepState::Signing`] right before
    /// sending `SweepFinalizeRequest` so signed UTXOs cannot be double-spent across restarts.
    pub(crate) fn insert_incoming_sweep(&self, sweep: &NewIncomingSweep<'_>) -> Result<(), CoreError> {
        let now = now_unix_i64();
        let spent_json = serialize_outpoints(sweep.spent_outpoints)?;
        self.db.execute(
            "INSERT INTO incoming_sweeps (
                round_id, hub_url, txid, lock_id, spent_outpoints_json, state, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![
                sweep.round_id,
                sweep.hub_url,
                sweep.txid.to_string(),
                sweep.lock_id,
                spent_json,
                IncomingSweepState::Signing.as_str(),
                now,
            ],
        )?;
        Ok(())
    }

    /// Marks an incoming Change-Sweep record [`IncomingSweepState::Broadcast`] after verified
    /// finalization and local broadcast.
    pub(crate) fn mark_incoming_sweep_broadcast(&self, round_id: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE incoming_sweeps
             SET state = ?1, updated_at = ?2
             WHERE round_id = ?3 AND state != 'settled'",
            params![IncomingSweepState::Broadcast.as_str(), now, round_id],
        )?;
        Ok(())
    }

    /// Marks an incoming Change-Sweep record terminally [`IncomingSweepState::Settled`].
    pub(crate) fn mark_incoming_sweep_settled(&self, round_id: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE incoming_sweeps
             SET state = ?1, updated_at = ?2
             WHERE round_id = ?3",
            params![IncomingSweepState::Settled.as_str(), now, round_id],
        )?;
        Ok(())
    }

    /// Returns the set of all outpoints currently pinned to non-terminal rounds (including all
    /// multi-UTXO inputs and in-flight incoming Change-Sweep inputs).
    pub(crate) fn active_conflict_inputs(&self) -> Result<HashSet<OutPoint>, CoreError> {
        let mut outpoints = HashSet::new();
        for round in self.active_rounds()? {
            outpoints.insert(round.conflict_input);
            outpoints.extend(round.spent_outpoints);
        }
        for sweep in self.active_incoming_sweeps()? {
            outpoints.extend(sweep.spent_outpoints);
        }
        Ok(outpoints)
    }

    /// Persists a new round in [`TakerRoundState::Locking`] with its pre-signed conflict
    /// transaction **before** calling `Wallet::lock_tx`.
    pub(crate) fn insert_locking_round(&self, round: &NewTakerRound<'_>) -> Result<(), CoreError> {
        let now = now_unix_i64();
        let mut spent: Vec<OutPoint> = if round.spent_outpoints.is_empty() {
            vec![round.conflict_input]
        } else {
            round.spent_outpoints.to_vec()
        };
        if !spent.contains(&round.conflict_input) {
            spent.insert(0, round.conflict_input);
        }
        let spent_json = serialize_outpoints(&spent)?;
        self.db.execute(
            "INSERT INTO taker_rounds (
                round_id, hub_url, mode, equal_sat, coinjoin_txid, conflict_txid,
                conflict_input_txid, conflict_input_vout, conflict_tx_hex, final_tx_hex,
                lock_id, lock_expiry, min_depth, state, last_error, created_at, updated_at,
                spent_outpoints_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, ?10, ?11, ?12, NULL, ?13, ?13, ?14)",
            params![
                round.round_id,
                round.hub_url,
                round_mode_to_str(round.mode),
                i64::try_from(round.equal_sat).unwrap_or(i64::MAX),
                round.coinjoin_txid.to_string(),
                round.conflict_txid.to_string(),
                round.conflict_input.txid.to_string(),
                i64::from(round.conflict_input.vout),
                round.conflict_tx_hex,
                i64::from(round.lock_expiry),
                i64::from(round.min_depth),
                TakerRoundState::Locking.as_str(),
                now,
                spent_json,
            ],
        )?;
        Ok(())
    }

    /// Records the discovered `lock_id` and `lock_expiry` on an existing round without changing state.
    pub(crate) fn set_lock_info(
        &self,
        round_id: &str,
        lock_id: &str,
        lock_expiry: u32,
    ) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE taker_rounds
             SET lock_id = ?1, lock_expiry = ?2, updated_at = ?3
             WHERE round_id = ?4",
            params![lock_id, i64::from(lock_expiry), now, round_id],
        )?;
        Ok(())
    }

    /// Marks the round [`TakerRoundState::Locked`] with its certified `lock_id` and `lock_expiry`.
    pub(crate) fn mark_locked(
        &self,
        round_id: &str,
        lock_id: &str,
        lock_expiry: u32,
    ) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE taker_rounds
             SET lock_id = ?1, lock_expiry = ?2, state = ?3, updated_at = ?4
             WHERE round_id = ?5",
            params![
                lock_id,
                i64::from(lock_expiry),
                TakerRoundState::Locked.as_str(),
                now,
                round_id
            ],
        )?;
        Ok(())
    }

    /// Persists the finalized CoinJoin transaction hex and marks the round [`TakerRoundState::Finalized`].
    pub(crate) fn mark_finalized(
        &self,
        round_id: &str,
        final_tx_hex: &str,
    ) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE taker_rounds
             SET final_tx_hex = ?1, state = ?2, updated_at = ?3
             WHERE round_id = ?4",
            params![
                final_tx_hex,
                TakerRoundState::Finalized.as_str(),
                now,
                round_id
            ],
        )?;
        Ok(())
    }

    /// Marks the round [`TakerRoundState::Broadcast`] after CoinJoin broadcast succeeds.
    pub(crate) fn mark_broadcast(&self, round_id: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE taker_rounds
             SET state = ?1, last_error = NULL, updated_at = ?2
             WHERE round_id = ?3",
            params![TakerRoundState::Broadcast.as_str(), now, round_id],
        )?;
        Ok(())
    }

    /// Marks the round [`TakerRoundState::ConflictBroadcast`] with an optional diagnostic reason.
    pub(crate) fn mark_conflict_broadcast(
        &self,
        round_id: &str,
        reason: Option<&str>,
    ) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE taker_rounds
             SET state = ?1, last_error = COALESCE(?2, last_error), updated_at = ?3
             WHERE round_id = ?4",
            params![
                TakerRoundState::ConflictBroadcast.as_str(),
                reason,
                now,
                round_id
            ],
        )?;
        Ok(())
    }

    /// Marks the round terminally [`TakerRoundState::SettledPaid`].
    pub(crate) fn mark_settled_paid(&self, round_id: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE taker_rounds
             SET state = ?1, updated_at = ?2
             WHERE round_id = ?3",
            params![TakerRoundState::SettledPaid.as_str(), now, round_id],
        )?;
        Ok(())
    }

    /// Marks the round terminally [`TakerRoundState::SettledRefunded`].
    pub(crate) fn mark_settled_refunded(&self, round_id: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE taker_rounds
             SET state = ?1, updated_at = ?2
             WHERE round_id = ?3",
            params![TakerRoundState::SettledRefunded.as_str(), now, round_id],
        )?;
        Ok(())
    }

    /// Marks the round terminally [`TakerRoundState::Abandoned`] with `reason`.
    pub(crate) fn mark_abandoned(&self, round_id: &str, reason: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE taker_rounds
             SET state = ?1, last_error = ?2, updated_at = ?3
             WHERE round_id = ?4",
            params![TakerRoundState::Abandoned.as_str(), reason, now, round_id],
        )?;
        Ok(())
    }

    /// Records the most recent non-fatal error message on an active round.
    pub(crate) fn record_error(&self, round_id: &str, err: &str) -> Result<(), CoreError> {
        let now = now_unix_i64();
        self.db.execute(
            "UPDATE taker_rounds
             SET last_error = ?1, updated_at = ?2
             WHERE round_id = ?3",
            params![err, now, round_id],
        )?;
        Ok(())
    }
}

fn read_round_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<PersistedTakerRound, CoreError>> {
    let round_id: String = row.get(0)?;
    let hub_url: String = row.get(1)?;
    let mode_str: String = row.get(2)?;
    let equal_sat_i64: i64 = row.get(3)?;
    let coinjoin_txid_str: String = row.get(4)?;
    let conflict_txid_str: String = row.get(5)?;
    let conflict_input_txid_str: String = row.get(6)?;
    let conflict_input_vout_i64: i64 = row.get(7)?;
    let conflict_tx_hex: String = row.get(8)?;
    let final_tx_hex: Option<String> = row.get(9)?;
    let lock_id: Option<String> = row.get(10)?;
    let lock_expiry_i64: i64 = row.get(11)?;
    let min_depth_i64: i64 = row.get(12)?;
    let state_str: String = row.get(13)?;
    let last_error: Option<String> = row.get(14)?;
    let created_at_i64: i64 = row.get(15)?;
    let updated_at_i64: i64 = row.get(16)?;
    let spent_outpoints_json: Option<String> = row.get(17)?;

    let parsed = (|| -> Result<PersistedTakerRound, CoreError> {
        let mode = round_mode_from_str(&mode_str)?;
        let equal_sat = u64::try_from(equal_sat_i64).map_err(|_| {
            CoreError::Validation(format!("negative equal_sat in taker DB for '{round_id}'"))
        })?;
        let coinjoin_txid = Txid::from_str(&coinjoin_txid_str).map_err(|e| {
            CoreError::Validation(format!("invalid coinjoin_txid in taker DB for '{round_id}': {e}"))
        })?;
        let conflict_txid = Txid::from_str(&conflict_txid_str).map_err(|e| {
            CoreError::Validation(format!("invalid conflict_txid in taker DB for '{round_id}': {e}"))
        })?;
        let conflict_input_txid = Txid::from_str(&conflict_input_txid_str).map_err(|e| {
            CoreError::Validation(format!(
                "invalid conflict_input_txid in taker DB for '{round_id}': {e}"
            ))
        })?;
        let conflict_input_vout = u32::try_from(conflict_input_vout_i64).map_err(|_| {
            CoreError::Validation(format!(
                "invalid conflict_input_vout in taker DB for '{round_id}'"
            ))
        })?;
        let conflict_input = OutPoint::new(conflict_input_txid, conflict_input_vout);
        let spent_outpoints = match spent_outpoints_json.as_deref() {
            Some(raw) if !raw.trim().is_empty() => deserialize_outpoints(raw, &round_id)?,
            _ => vec![conflict_input],
        };
        let lock_expiry = u32::try_from(lock_expiry_i64).map_err(|_| {
            CoreError::Validation(format!("invalid lock_expiry in taker DB for '{round_id}'"))
        })?;
        let min_depth = u32::try_from(min_depth_i64).map_err(|_| {
            CoreError::Validation(format!("invalid min_depth in taker DB for '{round_id}'"))
        })?;
        let state = TakerRoundState::parse(&state_str)?;

        Ok(PersistedTakerRound {
            round_id,
            hub_url,
            mode,
            equal_sat,
            coinjoin_txid,
            conflict_txid,
            conflict_input,
            spent_outpoints,
            conflict_tx_hex,
            final_tx_hex,
            lock_id,
            lock_expiry,
            min_depth,
            state,
            last_error,
            created_at: u64::try_from(created_at_i64).unwrap_or(0),
            updated_at: u64::try_from(updated_at_i64).unwrap_or(0),
        })
    })();

    Ok(parsed)
}

fn read_incoming_sweep_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<PersistedIncomingSweep, CoreError>> {
    let round_id: String = row.get(0)?;
    let hub_url: String = row.get(1)?;
    let txid_str: String = row.get(2)?;
    let lock_id: String = row.get(3)?;
    let spent_outpoints_json: String = row.get(4)?;
    let state_str: String = row.get(5)?;
    let created_at_i64: i64 = row.get(6)?;
    let updated_at_i64: i64 = row.get(7)?;

    let parsed = (|| -> Result<PersistedIncomingSweep, CoreError> {
        let txid = Txid::from_str(&txid_str).map_err(|e| {
            CoreError::Validation(format!(
                "invalid incoming_sweep txid in taker DB for '{round_id}': {e}"
            ))
        })?;
        let spent_outpoints = deserialize_outpoints(&spent_outpoints_json, &round_id)?;
        let state = IncomingSweepState::parse(&state_str)?;
        Ok(PersistedIncomingSweep {
            round_id,
            hub_url,
            txid,
            lock_id,
            spent_outpoints,
            state,
            created_at: u64::try_from(created_at_i64).unwrap_or(0),
            updated_at: u64::try_from(updated_at_i64).unwrap_or(0),
        })
    })();

    Ok(parsed)
}

fn serialize_outpoints(outpoints: &[OutPoint]) -> Result<String, CoreError> {
    let strings: Vec<String> = outpoints.iter().map(ToString::to_string).collect();
    Ok(serde_json::to_string(&strings)?)
}

fn deserialize_outpoints(raw: &str, round_id: &str) -> Result<Vec<OutPoint>, CoreError> {
    let strings: Vec<String> = serde_json::from_str(raw)?;
    let mut out = Vec::with_capacity(strings.len());
    for s in strings {
        let op = OutPoint::from_str(&s).map_err(|e| {
            CoreError::Validation(format!(
                "invalid spent outpoint '{s}' in taker DB for '{round_id}': {e}"
            ))
        })?;
        out.push(op);
    }
    Ok(out)
}

fn round_mode_to_str(mode: RoundMode) -> &'static str {
    match mode {
        RoundMode::CoinJoin => "coin_join",
        RoundMode::PayJoin => "pay_join",
        RoundMode::ChangeSweep => "change_sweep",
    }
}

fn round_mode_from_str(s: &str) -> Result<RoundMode, CoreError> {
    match s {
        "coin_join" => Ok(RoundMode::CoinJoin),
        "pay_join" => Ok(RoundMode::PayJoin),
        "change_sweep" => Ok(RoundMode::ChangeSweep),
        other => Err(CoreError::Validation(format!(
            "unknown round mode in taker state DB: '{other}'"
        ))),
    }
}

fn now_unix_i64() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    i64::try_from(secs).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash as _;

    #[test]
    fn taker_store_roundtrip_state_transitions_and_reload() {
        let dir = std::env::temp_dir().join(format!(
            "zerochange-taker-store-test-{}",
            uuid::Uuid::new_v4()
        ));
        let db_path = dir.join("taker.sqlite");

        let cj_txid = Txid::from_byte_array([0x11; 32]);
        let conflict_txid = Txid::from_byte_array([0x22; 32]);
        let conflict_input = OutPoint::new(Txid::from_byte_array([0x33; 32]), 1);
        let second_input = OutPoint::new(Txid::from_byte_array([0x44; 32]), 0);
        let spent_outpoints = [conflict_input, second_input];

        {
            let store = TakerStore::open(Some(&db_path)).expect("open file store");
            store
                .insert_locking_round(&NewTakerRound {
                    round_id: "round-1",
                    hub_url: "https://hub.example",
                    mode: RoundMode::CoinJoin,
                    equal_sat: 500_000,
                    coinjoin_txid: cj_txid,
                    conflict_txid,
                    conflict_input,
                    spent_outpoints: &spent_outpoints,
                    conflict_tx_hex: "deadbeef",
                    lock_expiry: 140,
                    min_depth: 6,
                })
                .expect("insert_locking_round");

            let r = store.get_round("round-1").unwrap().unwrap();
            assert_eq!(r.state, TakerRoundState::Locking);
            assert!(r.state.is_interrupted());
            assert!(!r.state.is_terminal());
            assert_eq!(r.lock_id, None);
            assert_eq!(r.conflict_tx_hex, "deadbeef");
            assert_eq!(r.spent_outpoints, spent_outpoints);
            let active_inputs = store.active_conflict_inputs().unwrap();
            assert!(active_inputs.contains(&conflict_input));
            assert!(active_inputs.contains(&second_input));

            store.mark_locked("round-1", "lock-abc", 142).unwrap();
            let r = store.get_round("round-1").unwrap().unwrap();
            assert_eq!(r.state, TakerRoundState::Locked);
            assert_eq!(r.lock_id.as_deref(), Some("lock-abc"));
            assert_eq!(r.lock_expiry, 142);

            store.mark_finalized("round-1", "cafebabe").unwrap();
            let r = store.get_round("round-1").unwrap().unwrap();
            assert_eq!(r.state, TakerRoundState::Finalized);
            assert_eq!(r.final_tx_hex.as_deref(), Some("cafebabe"));
        }

        // Reopen from disk and verify full persistence + settlement transition.
        {
            let store = TakerStore::open(Some(&db_path)).expect("reopen file store");
            let active = store.active_rounds().unwrap();
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].round_id, "round-1");
            assert_eq!(active[0].state, TakerRoundState::Finalized);
            assert_eq!(active[0].final_tx_hex.as_deref(), Some("cafebabe"));
            assert_eq!(active[0].conflict_tx_hex, "deadbeef");
            assert_eq!(active[0].conflict_input, conflict_input);

            store.mark_broadcast("round-1").unwrap();
            assert!(!store.get_round("round-1").unwrap().unwrap().state.is_interrupted());
            assert_eq!(store.active_rounds().unwrap().len(), 1);

            store.mark_settled_paid("round-1").unwrap();
            assert!(store.active_rounds().unwrap().is_empty());
            assert!(store.active_conflict_inputs().unwrap().is_empty());
            assert_eq!(store.list_rounds().unwrap().len(), 1);
            assert_eq!(
                store.get_round("round-1").unwrap().unwrap().state,
                TakerRoundState::SettledPaid
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn taker_store_migrates_legacy_db_and_tracks_incoming_sweeps() {
        let dir = std::env::temp_dir().join(format!(
            "zerochange-taker-store-migrate-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("legacy.sqlite");

        let cj_txid = Txid::from_byte_array([0x11; 32]);
        let conflict_txid = Txid::from_byte_array([0x22; 32]);
        let legacy_input = OutPoint::new(Txid::from_byte_array([0x33; 32]), 2);

        // Create a legacy database without `spent_outpoints_json` or `incoming_sweeps`.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE taker_rounds (
                    round_id TEXT PRIMARY KEY,
                    hub_url TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    equal_sat INTEGER NOT NULL,
                    coinjoin_txid TEXT NOT NULL,
                    conflict_txid TEXT NOT NULL,
                    conflict_input_txid TEXT NOT NULL,
                    conflict_input_vout INTEGER NOT NULL,
                    conflict_tx_hex TEXT NOT NULL,
                    final_tx_hex TEXT,
                    lock_id TEXT,
                    lock_expiry INTEGER NOT NULL,
                    min_depth INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    last_error TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO taker_rounds (
                    round_id, hub_url, mode, equal_sat, coinjoin_txid, conflict_txid,
                    conflict_input_txid, conflict_input_vout, conflict_tx_hex, final_tx_hex,
                    lock_id, lock_expiry, min_depth, state, last_error, created_at, updated_at
                ) VALUES (?1, ?2, 'coin_join', 100000, ?3, ?4, ?5, ?6, 'deadbeef', NULL, NULL, 120, 1, 'locking', NULL, 1, 1)",
                params![
                    "legacy-round",
                    "https://hub.example",
                    cj_txid.to_string(),
                    conflict_txid.to_string(),
                    legacy_input.txid.to_string(),
                    i64::from(legacy_input.vout),
                ],
            )
            .unwrap();
        }

        // Opening via `TakerStore::open` migrates idempotently and falls back to `[conflict_input]`.
        let store = TakerStore::open(Some(&db_path)).expect("migrate legacy DB");
        let legacy = store.get_round("legacy-round").unwrap().unwrap();
        assert_eq!(legacy.spent_outpoints, vec![legacy_input]);
        assert!(store.active_conflict_inputs().unwrap().contains(&legacy_input));

        // Incoming sweep pins all its spent outpoints until settled.
        let sweep_op1 = OutPoint::new(Txid::from_byte_array([0x55; 32]), 0);
        let sweep_op2 = OutPoint::new(Txid::from_byte_array([0x66; 32]), 1);
        store
            .insert_incoming_sweep(&NewIncomingSweep {
                round_id: "sweep-1",
                hub_url: "https://hub.example",
                txid: Txid::from_byte_array([0x77; 32]),
                lock_id: "lock-sweep-1",
                spent_outpoints: &[sweep_op1, sweep_op2],
            })
            .unwrap();

        let active_sweeps = store.active_incoming_sweeps().unwrap();
        assert_eq!(active_sweeps.len(), 1);
        assert_eq!(active_sweeps[0].state, IncomingSweepState::Signing);
        let pinned = store.active_conflict_inputs().unwrap();
        assert!(pinned.contains(&legacy_input));
        assert!(pinned.contains(&sweep_op1));
        assert!(pinned.contains(&sweep_op2));

        store.mark_incoming_sweep_broadcast("sweep-1").unwrap();
        assert_eq!(
            store.active_incoming_sweeps().unwrap()[0].state,
            IncomingSweepState::Broadcast
        );
        assert!(store.active_conflict_inputs().unwrap().contains(&sweep_op1));

        store.mark_incoming_sweep_settled("sweep-1").unwrap();
        assert!(store.active_incoming_sweeps().unwrap().is_empty());
        let pinned_after = store.active_conflict_inputs().unwrap();
        assert!(pinned_after.contains(&legacy_input));
        assert!(!pinned_after.contains(&sweep_op1));
        assert!(!pinned_after.contains(&sweep_op2));

        // Reopening migrated DB again succeeds idempotently.
        drop(store);
        let reopened = TakerStore::open(Some(&db_path)).expect("reopen migrated DB");
        assert_eq!(reopened.list_incoming_sweeps().unwrap().len(), 1);
        assert_eq!(
            reopened.list_incoming_sweeps().unwrap()[0].state,
            IncomingSweepState::Settled
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
