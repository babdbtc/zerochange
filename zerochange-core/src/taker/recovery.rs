//! Keyless Taker crash-recovery and incoming owed `tx-lock` settlement polling.

use std::collections::{HashMap, HashSet};

use bitcoin::hashes::Hash as _;
use bitcoin::Txid;
use licash_wallet::{LockState, Transport, TxOwed};
use zerochange_btc::BitcoinBackend;

use crate::tx_util::{decode_stored_tx, find_tx_lock_in_wallet, is_tx_already_known_error};
use crate::CoreError;

use super::store::{PersistedTakerRound, TakerRoundState};
use super::{RecoveredRound, RecoveryAction, TakerClient, RECOVERY_EXPIRY_SAFETY_MARGIN_BLOCKS};

impl<T: Transport, B: BitcoinBackend> TakerClient<T, B> {
    /// Polls all unsettled owed LiCash `tx-lock`s (e.g., incoming ecash payouts from
    /// [`PayJoinDirection::ChangeSweep`] rounds) and returns every newly settled [`TxOwed`].
    ///
    /// Per-lock polling failures are isolated and logged so one unreachable hub does not prevent
    /// other owed locks from settling. Any persisted incoming Change-Sweep records whose lock has
    /// settled (or is no longer unsettled) are marked terminally settled to release their UTXOs.
    pub async fn poll_owed_locks(&self) -> Result<Vec<TxOwed>, CoreError> {
        let owed_list = self.wallet.owed_tx_locks()?;
        let mut newly_settled = Vec::new();
        let mut settled_ids = HashSet::new();
        let mut unsettled_ids = HashSet::new();

        for owed in owed_list {
            if owed.settled.is_some() {
                settled_ids.insert(owed.id);
                continue;
            }
            match self.wallet.follow_owed_tx_lock(&owed.id).await {
                Ok(updated) => {
                    if updated.settled.is_some() {
                        settled_ids.insert(updated.id.clone());
                        newly_settled.push(updated);
                    } else {
                        unsettled_ids.insert(updated.id);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        lock_id = %owed.id,
                        hub = %owed.hub,
                        %err,
                        "failed to poll owed tx-lock; continuing with remaining locks"
                    );
                    unsettled_ids.insert(owed.id);
                }
            }
        }

        let store = self.lock_store()?;
        for sweep in store.active_incoming_sweeps()? {
            if settled_ids.contains(&sweep.lock_id) || !unsettled_ids.contains(&sweep.lock_id) {
                store.mark_incoming_sweep_settled(&sweep.round_id)?;
            }
        }

        Ok(newly_settled)
    }

    /// Recovers all non-terminal persisted Taker rounds after a crash or restart.
    ///
    /// For each active round:
    /// - Resolves any missing `lock_id` from `Wallet::locks()` (covering crashes mid-`lock_tx`).
    /// - Queries hub settlement via `Wallet::follow_lock`, marking `Paid`, `Refunded`, or
    ///   `Abandoned` terminally.
    /// - For rounds interrupted in `Locking` / `Locked` (no finalized CoinJoin), broadcasts the
    ///   persisted pre-signed conflict transaction if its input is still unspent so the `tx-lock`
    ///   refunds before expiry.
    /// - For rounds interrupted in `Finalized` (or `Broadcast` if dropped from mempool), tries
    ///   broadcasting the persisted finalized CoinJoin first, falling back to the pre-signed
    ///   conflict transaction if the CoinJoin is rejected (e.g. a Maker double-spent its input).
    /// - For rounds in `ConflictBroadcast` whose conflict tx was dropped from mempool,
    ///   re-broadcasts the pre-signed conflict transaction.
    ///
    /// Recovery never requires Bitcoin wallet signing keys because both transactions are already
    /// finalized on disk.
    pub async fn recover_rounds(&self) -> Result<Vec<RecoveredRound>, CoreError> {
        let active = self.active_rounds()?;
        let mut reports = Vec::with_capacity(active.len());
        let mut first_err: Option<CoreError> = None;
        for round in active {
            let round_id = round.round_id.clone();
            match self.recover_single_round(round).await {
                Ok(report) => reports.push(report),
                Err(err) => {
                    tracing::warn!(
                        %round_id,
                        %err,
                        "failed to recover active taker round; recording error and continuing"
                    );
                    if let Ok(store) = self.lock_store() {
                        let _ = store.record_error(&round_id, &err.to_string());
                    }
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        let active_sweeps = self.active_incoming_sweeps()?;
        if !active_sweeps.is_empty() {
            let owed_by_id: HashMap<String, TxOwed> = self
                .wallet
                .owed_tx_locks()?
                .into_iter()
                .map(|o| (o.id.clone(), o))
                .collect();
            for sweep in active_sweeps {
                let settled = match owed_by_id.get(&sweep.lock_id) {
                    None => true,
                    Some(owed) if owed.settled.is_some() => true,
                    Some(owed) => match self.wallet.follow_owed_tx_lock(&owed.id).await {
                        Ok(updated) => updated.settled.is_some(),
                        Err(err) => {
                            tracing::warn!(
                                round_id = %sweep.round_id,
                                lock_id = %sweep.lock_id,
                                %err,
                                "failed to follow incoming sweep owed tx-lock during recovery"
                            );
                            false
                        }
                    },
                };
                if settled {
                    self.lock_store()?
                        .mark_incoming_sweep_settled(&sweep.round_id)?;
                }
            }
        }

        if let Some(err) = first_err {
            if reports.is_empty() {
                return Err(err);
            }
        }

        Ok(reports)
    }

    async fn recover_single_round(
        &self,
        round: PersistedTakerRound,
    ) -> Result<RecoveredRound, CoreError> {
        let previous_state = round.state;
        let round_id = round.round_id.clone();

        // 1. Resolve `lock_id` if we crashed during `Wallet::lock_tx`.
        let lock_id = match round.lock_id.clone() {
            Some(id) => id,
            None => match find_tx_lock_in_wallet(&self.wallet, round.coinjoin_txid)? {
                Some(lock) => {
                    self.lock_store()?
                        .set_lock_info(&round_id, &lock.id, lock.expiry)?;
                    lock.id
                }
                None => {
                    let reason = "no tx-lock recorded in wallet before crash".to_string();
                    self.lock_store()?.mark_abandoned(&round_id, &reason)?;
                    return Ok(RecoveredRound {
                        round_id,
                        hub_url: round.hub_url,
                        coinjoin_txid: round.coinjoin_txid,
                        conflict_txid: round.conflict_txid,
                        previous_state,
                        current_state: TakerRoundState::Abandoned,
                        action: RecoveryAction::Abandoned { reason },
                    });
                }
            },
        };

        // 2. Ask the LiCash hub for the latest lock state / settlement decision.
        let followed = match self.wallet.follow_lock(&lock_id).await {
            Ok(lock) => lock,
            Err(err) => {
                if let Ok(store) = self.lock_store() {
                    let _ = store.record_error(&round_id, &err.to_string());
                }
                return Err(err.into());
            }
        };

        match followed.state {
            LockState::Paid(secret) => {
                let paid_txid = Txid::from_byte_array(secret).to_string();
                self.lock_store()?.mark_settled_paid(&round_id)?;
                return Ok(RecoveredRound {
                    round_id,
                    hub_url: round.hub_url,
                    coinjoin_txid: round.coinjoin_txid,
                    conflict_txid: round.conflict_txid,
                    previous_state,
                    current_state: TakerRoundState::SettledPaid,
                    action: RecoveryAction::SettledPaid {
                        lock_id,
                        txid: paid_txid,
                    },
                });
            }
            LockState::Refunded => {
                self.lock_store()?.mark_settled_refunded(&round_id)?;
                return Ok(RecoveredRound {
                    round_id,
                    hub_url: round.hub_url,
                    coinjoin_txid: round.coinjoin_txid,
                    conflict_txid: round.conflict_txid,
                    previous_state,
                    current_state: TakerRoundState::SettledRefunded,
                    action: RecoveryAction::SettledRefunded { lock_id },
                });
            }
            LockState::Abandoned(reason) => {
                self.lock_store()?.mark_abandoned(&round_id, &reason)?;
                return Ok(RecoveredRound {
                    round_id,
                    hub_url: round.hub_url,
                    coinjoin_txid: round.coinjoin_txid,
                    conflict_txid: round.conflict_txid,
                    previous_state,
                    current_state: TakerRoundState::Abandoned,
                    action: RecoveryAction::Abandoned { reason },
                });
            }
            LockState::Requested => {
                return Ok(RecoveredRound {
                    round_id,
                    hub_url: round.hub_url,
                    coinjoin_txid: round.coinjoin_txid,
                    conflict_txid: round.conflict_txid,
                    previous_state,
                    current_state: round.state,
                    action: RecoveryAction::AwaitingSettlement {
                        lock_id,
                        state: round.state,
                    },
                });
            }
            LockState::Locked => {}
            other => {
                tracing::warn!(
                    %round_id,
                    %lock_id,
                    state = ?other,
                    "unrecognized LiCash LockState during recovery"
                );
                return Ok(RecoveredRound {
                    round_id,
                    hub_url: round.hub_url,
                    coinjoin_txid: round.coinjoin_txid,
                    conflict_txid: round.conflict_txid,
                    previous_state,
                    current_state: round.state,
                    action: RecoveryAction::AwaitingSettlement {
                        lock_id,
                        state: round.state,
                    },
                });
            }
        }

        // 3. The lock is live on the hub (`LockState::Locked`). Check chain tip and whether
        //    the conflict input is unspent in mempool+chain (`input_unspent`) and/or still
        //    unconfirmed on-chain (`confirmed_unspent`).
        let tip_height = self.btc.tip().await?.height;
        let input_unspent = self.btc.get_txout(round.conflict_input).await?.is_some();
        let confirmed_unspent = self
            .btc
            .get_confirmed_txout(round.conflict_input)
            .await?
            .is_some();
        let near_expiry = tip_height
            >= round
                .lock_expiry
                .saturating_sub(RECOVERY_EXPIRY_SAFETY_MARGIN_BLOCKS);

        match round.state {
            TakerRoundState::Locking | TakerRoundState::Locked => {
                if input_unspent || (confirmed_unspent && near_expiry) {
                    let conflict_tx = decode_stored_tx(&round.conflict_tx_hex, "conflict")?;
                    match self.btc.broadcast(&conflict_tx).await {
                        Ok(_) => {}
                        Err(err) if is_tx_already_known_error(&err) => {}
                        Err(err) => return Err(err.into()),
                    }
                    self.lock_store()?.mark_conflict_broadcast(
                        &round_id,
                        Some("recovered interrupted round via pre-signed conflict tx"),
                    )?;
                    Ok(RecoveredRound {
                        round_id,
                        hub_url: round.hub_url,
                        coinjoin_txid: round.coinjoin_txid,
                        conflict_txid: round.conflict_txid,
                        previous_state,
                        current_state: TakerRoundState::ConflictBroadcast,
                        action: RecoveryAction::BroadcastConflict {
                            lock_id,
                            conflict_txid: round.conflict_txid.to_string(),
                        },
                    })
                } else {
                    self.lock_store()?.mark_conflict_broadcast(
                        &round_id,
                        Some("conflict input already spent; awaiting settlement"),
                    )?;
                    Ok(RecoveredRound {
                        round_id,
                        hub_url: round.hub_url,
                        coinjoin_txid: round.coinjoin_txid,
                        conflict_txid: round.conflict_txid,
                        previous_state,
                        current_state: TakerRoundState::ConflictBroadcast,
                        action: RecoveryAction::AwaitingSettlement {
                            lock_id,
                            state: TakerRoundState::ConflictBroadcast,
                        },
                    })
                }
            }
            TakerRoundState::Finalized | TakerRoundState::Broadcast => {
                if confirmed_unspent && near_expiry {
                    tracing::warn!(
                        %round_id,
                        %lock_id,
                        tip_height,
                        lock_expiry = round.lock_expiry,
                        conflict_txid = %round.conflict_txid,
                        "CoinJoin/PayJoin still unconfirmed near lock_expiry; broadcasting pre-signed RBF conflict tx"
                    );
                    let conflict_tx = decode_stored_tx(&round.conflict_tx_hex, "conflict")?;
                    match self.btc.broadcast(&conflict_tx).await {
                        Ok(_) => {}
                        Err(err) if is_tx_already_known_error(&err) => {}
                        Err(err) => return Err(err.into()),
                    }
                    let reason = format!(
                        "coinjoin still unconfirmed at height {tip_height} near lock_expiry ({}); broadcast pre-signed conflict tx",
                        round.lock_expiry
                    );
                    self.lock_store()?
                        .mark_conflict_broadcast(&round_id, Some(&reason))?;
                    return Ok(RecoveredRound {
                        round_id,
                        hub_url: round.hub_url,
                        coinjoin_txid: round.coinjoin_txid,
                        conflict_txid: round.conflict_txid,
                        previous_state,
                        current_state: TakerRoundState::ConflictBroadcast,
                        action: RecoveryAction::BroadcastConflict {
                            lock_id,
                            conflict_txid: round.conflict_txid.to_string(),
                        },
                    });
                }

                if input_unspent {
                    if let Some(final_hex) = round.final_tx_hex.as_deref() {
                        let final_tx = decode_stored_tx(final_hex, "finalized coinjoin")?;
                        match self.btc.broadcast(&final_tx).await {
                            Ok(_) => {
                                self.lock_store()?.mark_broadcast(&round_id)?;
                                return Ok(RecoveredRound {
                                    round_id,
                                    hub_url: round.hub_url,
                                    coinjoin_txid: round.coinjoin_txid,
                                    conflict_txid: round.conflict_txid,
                                    previous_state,
                                    current_state: TakerRoundState::Broadcast,
                                    action: RecoveryAction::BroadcastCoinJoin {
                                        lock_id,
                                        txid: round.coinjoin_txid.to_string(),
                                    },
                                });
                            }
                            Err(err) if is_tx_already_known_error(&err) => {
                                self.lock_store()?.mark_broadcast(&round_id)?;
                                return Ok(RecoveredRound {
                                    round_id,
                                    hub_url: round.hub_url,
                                    coinjoin_txid: round.coinjoin_txid,
                                    conflict_txid: round.conflict_txid,
                                    previous_state,
                                    current_state: TakerRoundState::Broadcast,
                                    action: RecoveryAction::AwaitingSettlement {
                                        lock_id,
                                        state: TakerRoundState::Broadcast,
                                    },
                                });
                            }
                            Err(err) => {
                                tracing::warn!(
                                    %round_id,
                                    %lock_id,
                                    %err,
                                    "finalized CoinJoin broadcast failed during recovery; broadcasting pre-signed conflict tx"
                                );
                                let conflict_tx =
                                    decode_stored_tx(&round.conflict_tx_hex, "conflict")?;
                                match self.btc.broadcast(&conflict_tx).await {
                                    Ok(_) => {}
                                    Err(c_err) if is_tx_already_known_error(&c_err) => {}
                                    Err(c_err) => return Err(c_err.into()),
                                }
                                let reason = format!(
                                    "finalized coinjoin broadcast failed during recovery ({err}); broadcast pre-signed conflict tx"
                                );
                                self.lock_store()?
                                    .mark_conflict_broadcast(&round_id, Some(&reason))?;
                                return Ok(RecoveredRound {
                                    round_id,
                                    hub_url: round.hub_url,
                                    coinjoin_txid: round.coinjoin_txid,
                                    conflict_txid: round.conflict_txid,
                                    previous_state,
                                    current_state: TakerRoundState::ConflictBroadcast,
                                    action: RecoveryAction::BroadcastConflict {
                                        lock_id,
                                        conflict_txid: round.conflict_txid.to_string(),
                                    },
                                });
                            }
                        }
                    }

                    // Defensive fallback if `final_tx_hex` was absent in a `Finalized`/`Broadcast` row.
                    let conflict_tx = decode_stored_tx(&round.conflict_tx_hex, "conflict")?;
                    match self.btc.broadcast(&conflict_tx).await {
                        Ok(_) => {}
                        Err(err) if is_tx_already_known_error(&err) => {}
                        Err(err) => return Err(err.into()),
                    }
                    self.lock_store()?.mark_conflict_broadcast(
                        &round_id,
                        Some("finalized tx missing during recovery; broadcast pre-signed conflict tx"),
                    )?;
                    Ok(RecoveredRound {
                        round_id,
                        hub_url: round.hub_url,
                        coinjoin_txid: round.coinjoin_txid,
                        conflict_txid: round.conflict_txid,
                        previous_state,
                        current_state: TakerRoundState::ConflictBroadcast,
                        action: RecoveryAction::BroadcastConflict {
                            lock_id,
                            conflict_txid: round.conflict_txid.to_string(),
                        },
                    })
                } else {
                    if round.state == TakerRoundState::Finalized {
                        self.lock_store()?.mark_broadcast(&round_id)?;
                    }
                    Ok(RecoveredRound {
                        round_id,
                        hub_url: round.hub_url,
                        coinjoin_txid: round.coinjoin_txid,
                        conflict_txid: round.conflict_txid,
                        previous_state,
                        current_state: TakerRoundState::Broadcast,
                        action: RecoveryAction::AwaitingSettlement {
                            lock_id,
                            state: TakerRoundState::Broadcast,
                        },
                    })
                }
            }
            TakerRoundState::ConflictBroadcast => {
                if input_unspent || (confirmed_unspent && near_expiry) {
                    let conflict_tx = decode_stored_tx(&round.conflict_tx_hex, "conflict")?;
                    match self.btc.broadcast(&conflict_tx).await {
                        Ok(_) => {}
                        Err(err) if is_tx_already_known_error(&err) => {}
                        Err(err) => return Err(err.into()),
                    }
                    Ok(RecoveredRound {
                        round_id,
                        hub_url: round.hub_url,
                        coinjoin_txid: round.coinjoin_txid,
                        conflict_txid: round.conflict_txid,
                        previous_state,
                        current_state: TakerRoundState::ConflictBroadcast,
                        action: RecoveryAction::BroadcastConflict {
                            lock_id,
                            conflict_txid: round.conflict_txid.to_string(),
                        },
                    })
                } else {
                    Ok(RecoveredRound {
                        round_id,
                        hub_url: round.hub_url,
                        coinjoin_txid: round.coinjoin_txid,
                        conflict_txid: round.conflict_txid,
                        previous_state,
                        current_state: TakerRoundState::ConflictBroadcast,
                        action: RecoveryAction::AwaitingSettlement {
                            lock_id,
                            state: TakerRoundState::ConflictBroadcast,
                        },
                    })
                }
            }
            TakerRoundState::SettledPaid
            | TakerRoundState::SettledRefunded
            | TakerRoundState::Abandoned => Ok(RecoveredRound {
                round_id,
                hub_url: round.hub_url,
                coinjoin_txid: round.coinjoin_txid,
                conflict_txid: round.conflict_txid,
                previous_state,
                current_state: round.state,
                action: RecoveryAction::AwaitingSettlement {
                    lock_id,
                    state: round.state,
                },
            }),
        }
    }
}
