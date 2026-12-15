//! Internal Maker round state, RAII rollback guards, and UTXO selection helpers.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::{Address, OutPoint, Psbt};
use licash::address::Address as LicashAddress;
use subtle::ConstantTimeEq as _;
use zerochange_proto::{RoundMode, UtxoRef, DUST_LIMIT_SAT};

use super::store::MakerStore;
use super::HeadroomContext;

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

#[derive(Clone)]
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

impl fmt::Debug for ReservedRound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReservedRound")
            .field("mode", &self.mode)
            .field("equal_sat", &self.equal_sat)
            .field("outpoints", &self.outpoints)
            .field("equal_address", &self.equal_address)
            .field("excess_sat", &self.excess_sat)
            .field("fee_sat", &self.fee_sat)
            .field("abort_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("podle_outpoint", &self.podle_outpoint)
            .field("exact_output_count", &self.exact_output_count)
            .field("status", &self.status)
            .finish()
    }
}

pub(super) struct MakerState {
    pub(super) store: MakerStore,
    pub(super) reserved_rounds: HashMap<String, ReservedRound>,
    pub(super) reserved_outpoints: HashSet<OutPoint>,
    pub(super) used_podle_commitments: HashSet<[u8; 32]>,
    pub(super) pending_owed: HashMap<String, u64>,
    /// Round IDs currently being polled/recovered by `poll_outgoing_sweeps`, preventing concurrent
    /// `handle_sweep_finalize_request` from racing with conflict-tx broadcast.
    pub(super) polling_sweeps: HashSet<String>,
}

impl MakerState {
    pub(super) fn headroom_context<'a>(
        &self,
        hub_url: &'a str,
        hub_balance_sat: u64,
    ) -> HeadroomContext<'a> {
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

    pub(super) fn reserved_outgoing_ecash_sat(&self) -> u64 {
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

    pub(super) fn prune_expired_locked(&mut self, now: u64) {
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

    pub(super) fn remove_finished_rounds_for_lock(&mut self, lock_id: &str) {
        let finished_rounds: Vec<String> = self
            .reserved_rounds
            .iter()
            .filter(
                |(_, r)| matches!(&r.status, RoundStatus::Signed { lock_id: id } if id == lock_id),
            )
            .map(|(k, _)| k.clone())
            .collect();
        for round_id in finished_rounds {
            self.remove_round_by_id(&round_id, None);
        }
    }

    pub(super) fn release_outpoint_if_unused(&mut self, op: OutPoint) {
        let still_referenced = self
            .reserved_rounds
            .values()
            .any(|r| r.outpoints.contains(&op));
        if !still_referenced {
            self.reserved_outpoints.remove(&op);
        }
    }

    pub(super) fn remove_round_by_id(&mut self, round_id: &str, extra_outpoint: Option<OutPoint>) {
        if let Err(err) = self.store.delete_round(round_id) {
            tracing::warn!(%round_id, %err, "failed to delete settled round from state DB");
        }
        if let Some(round) = self.reserved_rounds.remove(round_id) {
            for op in round.outpoints {
                self.release_outpoint_if_unused(op);
            }
        }
        if let Some(op) = extra_outpoint {
            self.release_outpoint_if_unused(op);
        }
    }
}

/// RAII rollback guard that reverts a round from `RoundStatus::Signing` back to
/// `RoundStatus::Reserved` if `handle_sign_request` or `handle_sweep_lock_request` exits or
/// is cancelled before the `tx-lock` is accepted/created.
pub(super) struct SigningGuard<'a> {
    pub(super) state: &'a Mutex<MakerState>,
    pub(super) round_id: String,
    armed: bool,
}

impl<'a> SigningGuard<'a> {
    pub(super) fn new(state: &'a Mutex<MakerState>, round_id: String) -> Self {
        Self {
            state,
            round_id,
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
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
pub(super) struct SweepLockingGuard<'a> {
    pub(super) state: &'a Mutex<MakerState>,
    pub(super) round_id: String,
    armed: bool,
}

impl<'a> SweepLockingGuard<'a> {
    pub(super) fn new(state: &'a Mutex<MakerState>, round_id: String) -> Self {
        Self {
            state,
            round_id,
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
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
pub(super) struct SweepFinalizingGuard<'a> {
    pub(super) state: &'a Mutex<MakerState>,
    pub(super) round_id: String,
    lock_id: String,
    armed: bool,
}

impl<'a> SweepFinalizingGuard<'a> {
    pub(super) fn new(state: &'a Mutex<MakerState>, round_id: String, lock_id: String) -> Self {
        Self {
            state,
            round_id,
            lock_id,
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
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

/// RAII guard that releases a sweep's `polling_sweeps` claim when `poll_single_outgoing_sweep`
/// returns or is cancelled.
pub(super) struct SweepPollingGuard<'a> {
    pub(super) state: &'a Mutex<MakerState>,
    pub(super) round_id: String,
}

impl Drop for SweepPollingGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.polling_sweeps.remove(&self.round_id);
        }
    }
}

pub(super) fn verify_only_allowed_inputs_signed(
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
            || a.tap_key_sig != b.tap_key_sig
            || a.tap_script_sigs != b.tap_script_sigs
        {
            return Err(format!(
                "wallet added signature to unoffered input {}",
                txin.previous_output
            ));
        }
    }
    Ok(())
}

pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

pub(super) fn select_smallest_utxo<'a>(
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

pub(super) fn select_smallest_topup_utxo<'a>(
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

pub(super) fn select_smallest_sweep_utxo<'a>(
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
