//! SQLite persistence layer for [`super::MakerService`] reservations and PoDLE commitments.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;

use bitcoin::{Address, Network, OutPoint};
use licash::address::Address as LicashAddress;
use rusqlite::{params, Connection};
use zerochange_proto::{RoundMode, UtxoRef};

use crate::CoreError;

use super::{ReservedRound, RoundStatus};

/// Persisted snapshot loaded when opening a [`MakerStore`].
pub(crate) struct LoadedMakerState {
    pub reserved_rounds: HashMap<String, ReservedRound>,
    pub reserved_outpoints: HashSet<OutPoint>,
    pub used_podle_commitments: HashSet<[u8; 32]>,
}

/// SQLite-backed store for Maker anti-snooping PoDLE commitments and round reservations.
pub(crate) struct MakerStore {
    db: Connection,
}

impl MakerStore {
    /// Opens (or creates in memory when `path` is `None`) the Maker SQLite state database
    /// and ensures required tables exist.
    pub(crate) fn open(path: Option<&Path>) -> Result<Self, CoreError> {
        let db = match path {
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

        Ok(Self { db })
    }

    /// Loads persisted PoDLE commitments and active round reservations, pruning any rounds
    /// whose `accepted_lock_id` is already in `settled_lock_ids`.
    pub(crate) fn load(
        &mut self,
        network: Network,
        settled_lock_ids: &HashSet<String>,
    ) -> Result<LoadedMakerState, CoreError> {
        let mut used_podle_commitments = HashSet::new();
        {
            let mut stmt = self.db.prepare("SELECT commitment FROM used_podle")?;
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

        let mut reserved_rounds = HashMap::new();
        let mut reserved_outpoints = HashSet::new();
        let mut stale_settled_round_ids = Vec::new();
        {
            let mut stmt = self.db.prepare(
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
                let status = match accepted_lock_id {
                    Some(lock_id) => RoundStatus::Signed { lock_id },
                    None => RoundStatus::Reserved,
                };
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
                        status,
                    },
                );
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
        now: u64,
    ) -> Result<(), rusqlite::Error> {
        let tx = self.db.transaction()?;
        if let Some(commit) = podle_commitment {
            tx.execute(
                "INSERT INTO used_podle (commitment, created_at) VALUES (?1, ?2)",
                params![commit.as_slice(), i64::try_from(now).unwrap_or(i64::MAX)],
            )?;
        }
        tx.execute(
            "INSERT INTO reserved_rounds (
                round_id, mode, equal_sat, inputs_json, equal_address,
                licash_address_hex, excess_sat, fee_sat, abort_token,
                expires_at, accepted_lock_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
            params![
                round_id,
                round_mode_to_str(mode),
                i64::try_from(equal_sat).unwrap_or(i64::MAX),
                inputs_json,
                equal_address,
                licash_address_hex,
                i64::try_from(excess_sat).unwrap_or(i64::MAX),
                i64::try_from(fee_sat).unwrap_or(i64::MAX),
                abort_token,
                i64::try_from(expires_at).unwrap_or(i64::MAX),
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

    /// Deletes expired unsigned reservations by exact `round_id` list (leaving any in-flight
    /// `Signing` rounds untouched).
    pub(crate) fn delete_rounds(&mut self, round_ids: &[String]) -> Result<(), rusqlite::Error> {
        if round_ids.is_empty() {
            return Ok(());
        }
        let tx = self.db.transaction()?;
        for id in round_ids {
            tx.execute(
                "DELETE FROM reserved_rounds WHERE round_id = ?1 AND accepted_lock_id IS NULL",
                params![id],
            )?;
        }
        tx.commit()
    }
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
