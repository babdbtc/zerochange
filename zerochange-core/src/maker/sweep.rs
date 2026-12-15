//! Maker outgoing Change-Sweep (`sweep/lock`, `sweep/finalize`) and settlement/conflict recovery.

use std::collections::HashSet;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::{OutPoint, Txid};
use licash_wallet::{LockState, Msat, Transport, TxLockTerms};
use zerochange_btc::{BitcoinBackend, BtcError};
use zerochange_proto::{
    build_conflict_tx, estimate_p2wpkh_psbt_vbytes, estimate_p2wpkh_tx_vbytes,
    merge_and_finalize_p2wpkh_psbt, psbt_from_base64, psbt_to_base64, verify_sweep_payjoin_psbt,
    RoundMode, SweepFinalizeRequest, SweepFinalizeResponse, SweepLockRequest, SweepLockResponse,
    DUST_LIMIT_SAT,
};

use crate::tx_util::{decode_stored_tx, find_tx_lock_in_wallet, is_tx_already_known_error};
use crate::CoreError;

use super::state::{
    now_unix_secs, verify_only_allowed_inputs_signed, RoundStatus, SigningGuard,
    SweepFinalizingGuard, SweepLockingGuard, SweepPollingGuard,
};
use super::store::{NewOutgoingSweep, OutgoingSweepRecord, OutgoingSweepState};
use super::{
    MakerReject, MakerService, OutgoingSweepAction, OutgoingSweepUpdate,
    MAX_SWEEP_EXTRA_DEPTH_BLOCKS, MAX_SWEEP_MINER_FEERATE_SAT_PER_VB,
    SWEEP_EXPIRY_SAFETY_MARGIN_BLOCKS,
};

impl<T: Transport + 'static, B: BitcoinBackend + 'static> MakerService<T, B> {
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
            let claimed = {
                let mut state = self.lock_state()?;
                let in_flight = state.polling_sweeps.contains(&round_id)
                    || state.reserved_rounds.get(&round_id).is_some_and(|r| {
                        matches!(
                            r.status,
                            RoundStatus::Signing
                                | RoundStatus::SweepLockingInFlight
                                | RoundStatus::SweepFinalizing { .. }
                        )
                    });
                if in_flight {
                    false
                } else {
                    state.polling_sweeps.insert(round_id.clone());
                    true
                }
            };
            if !claimed {
                tracing::debug!(
                    maker_id = %self.config.maker_id,
                    %round_id,
                    "skipping outgoing Change-Sweep while RPC handler or another poll is in flight"
                );
                continue;
            }
            let _poll_guard = SweepPollingGuard {
                state: &self.state,
                round_id: round_id.clone(),
            };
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
                    if let Ok(state) = self.lock_state() {
                        let _ = state.store.record_error(&round_id, &err_msg);
                    }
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
                    let mut state = self.lock_state()?;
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
                    let mut state = self.lock_state()?;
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
                let state = self.lock_state()?;
                let _ = state.store.record_error(&round_id, &err.to_string());
                return Err(err.into());
            }
        };

        match followed.state {
            LockState::Paid(secret) => {
                let paid_txid = Txid::from_byte_array(secret).to_string();
                let mut state = self.lock_state()?;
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
                let mut state = self.lock_state()?;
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
                let mut state = self.lock_state()?;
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
        let near_expiry = tip_height
            >= sweep
                .lock_expiry
                .saturating_sub(SWEEP_EXPIRY_SAFETY_MARGIN_BLOCKS);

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
                    let conflict_tx = decode_stored_tx(&sweep.conflict_tx_hex, "maker conflict")?;
                    match self.btc.broadcast(&conflict_tx).await {
                        Ok(_) => {}
                        Err(err) if is_tx_already_known_error(&err) => {}
                        Err(err) => return Err(err.into()),
                    }
                    let reason = format!(
                        "sweep payjoin still unconfirmed at height {tip_height} near lock_expiry ({}); broadcast pre-signed conflict tx",
                        sweep.lock_expiry
                    );
                    let mut state = self.lock_state()?;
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
                                let state = self.lock_state()?;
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
                                let state = self.lock_state()?;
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
                                let mut state = self.lock_state()?;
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
                    let mut state = self.lock_state()?;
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
                        let state = self.lock_state()?;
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
                    let mut state = self.lock_state()?;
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
        let taker_licash_addr = req.taker_licash_address().map_err(|e| {
            MakerReject::bad_request(format!("invalid taker_licash_address_hex: {e}"))
        })?;

        // Atomically transition `Reserved -> Signing` under mutex.
        let (round, other_reserved_outpoints) = {
            let mut state = self.lock_state_reject()?;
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
        let wallet_utxos =
            self.btc.list_unspent(0).await.map_err(|e| {
                MakerReject::internal(format!("failed to verify wallet inputs: {e}"))
            })?;
        let wallet_outpoints: HashSet<OutPoint> = wallet_utxos.iter().map(|u| u.outpoint).collect();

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
            let onchain_utxo =
                self.btc.get_txout(op).await.map_err(|e| {
                    MakerReject::internal(format!("failed to verify input {op}: {e}"))
                })?;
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
            .map_err(|e| MakerReject::internal(format!("failed to sign maker conflict tx: {e}")))?;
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
            let mut state = self.lock_state_reject()?;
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
                        let mut state = self.lock_state_reject()?;
                        let _ = state.store.set_sweep_lock_info(
                            &req.round_id,
                            &existing.id,
                            existing.expiry,
                        );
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
                        let mut state = self.lock_state_reject()?;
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
                        let combined =
                            format!("{err_msg}; wallet lock lookup failed: {wallet_err}");
                        let mut state = self.lock_state_reject()?;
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
            let mut state = self.lock_state_reject()?;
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
            let state = self.lock_state_reject()?;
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
            let mut state = self.lock_state_reject()?;
            if state.polling_sweeps.contains(&req.round_id) {
                return Err(MakerReject::conflict(format!(
                    "round '{}' sweep recovery poll is in progress; retry shortly",
                    req.round_id
                )));
            }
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
        if tip_height
            >= sweep
                .lock_expiry
                .saturating_sub(SWEEP_EXPIRY_SAFETY_MARGIN_BLOCKS)
        {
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
            .map_err(|e| {
                MakerReject::bad_request(format!("sweep PSBT finalization failed: {e}"))
            })?;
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
            let mut state = self.lock_state_reject()?;
            let transitioned = state
                .store
                .mark_finalized(&req.round_id, &final_tx_hex)
                .map_err(|e| {
                    tracing::error!(round_id = %req.round_id, %e, "failed to persist finalized sweep tx");
                    MakerReject::internal("failed to persist finalized sweep transaction")
                })?;
            finalize_guard.disarm();
            if !transitioned {
                return Err(MakerReject::conflict(format!(
                    "round '{}' is no longer in a finalizable state",
                    req.round_id
                )));
            }
            if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                entry.status = RoundStatus::SweepFinalized {
                    lock_id: lock_id.clone(),
                };
            }
        }

        match self.btc.broadcast(&final_tx).await {
            Ok(txid) => {
                {
                    let state = self.lock_state_reject()?;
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
                    let state = self.lock_state_reject()?;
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
                            let state = self.lock_state_reject()?;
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
                            let state = self.lock_state_reject()?;
                            let _ = state
                                .store
                                .mark_conflict_broadcast(&req.round_id, Some(&combined));
                        }
                    },
                    Err(decode_err) => {
                        let combined =
                            format!("{err_reason}; failed to decode conflict tx: {decode_err}");
                        let state = self.lock_state_reject()?;
                        let _ = state.store.record_error(&req.round_id, &combined);
                    }
                }
                Err(MakerReject::bad_gateway(err_reason))
            }
        }
    }
}
