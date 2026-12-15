//! Transport-agnostic ZeroChange Taker CoinJoin / PayJoin orchestrator over LiCash `tx-lock`s,
//! with SQLite crash-recovery persistence for pre-signed conflict and finalized transactions.

mod store;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::{Address, OutPoint, Psbt, Script, ScriptBuf, Transaction, Txid};
use licash_wallet::{
    Lock, LockState, Msat, Transport, TxExpected, TxHandover, TxLockTerms, TxOwed, Wallet,
};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use uuid::Uuid;
use zerochange_btc::{BitcoinBackend, BtcError, WalletUtxo};
use zerochange_proto::{
    build_changeless_coinjoin, build_conflict_tx, build_zero_change_payjoin,
    estimate_p2wpkh_tx_vbytes, estimate_p2wpkh_tx_vbytes_for_outputs,
    merge_and_finalize_p2wpkh_psbt, psbt_from_base64, psbt_to_base64, verify_finalized_p2wpkh_tx,
    AbortRequest, FillRequest, MakerContribution, MakerFillResponse, MakerOffer, PayJoinDirection,
    PodleProof, RoundMode, SignRequest, SignResponse, SweepFinalizeRequest, SweepLockRequest,
    TakerContribution, UtxoRef, DUST_LIMIT_SAT, MAX_MAKERS_PER_ROUND,
};

use crate::transport::{MakerTransport, PeerOffer, RoundSession};
use crate::CoreError;

use store::{NewIncomingSweep, NewTakerRound};
pub use store::{
    IncomingSweepState, PersistedIncomingSweep, PersistedTakerRound, TakerRoundState, TakerStore,
};

/// Transport-agnostic configuration for executing a single ZeroChange round as Taker.
#[derive(Debug, Clone)]
pub struct RoundConfig {
    pub hub_url: String,
    pub mode: RoundMode,
    pub equal_sat: u64,
    /// Optional arbitrary recipient output amount in satoshis for [`RoundMode::PayJoin`].
    /// When `None`, defaults to `equal_sat`.
    pub payment_sat: Option<u64>,
    pub miner_fee_sat: u64,
    pub conflict_fee_sat: u64,
    pub min_makers: usize,
    pub lock_expiry_blocks: u32,
    pub min_depth: u32,
    pub min_confirmations: u32,
    pub recipient_address: Option<Address>,
    pub skip_broadcast_for_test: bool,
}

/// Terminal outcome of [`TakerClient::run_round`].
#[derive(Debug, Clone)]
pub enum CoinJoinOutcome {
    Broadcast {
        round_id: String,
        txid: Txid,
        tx: Transaction,
        lock_id: String,
        makers_paid: Vec<(String, u64)>,
        taker_change_sat: Option<u64>,
        effective_miner_fee_sat: u64,
    },
    WithheldForTest {
        round_id: String,
        txid: Txid,
        lock_id: String,
        expiry: u32,
        depth: u32,
    },
    AbortedWithConflict {
        round_id: String,
        lock_id: String,
        conflict_txid: Txid,
        reason: String,
    },
}

/// Action taken by [`TakerClient::recover_rounds`] for a single persisted round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RecoveryAction {
    /// LiCash `tx-lock` settled on the pay branch (CoinJoin confirmed at depth, or expired unpaid).
    SettledPaid { lock_id: String, txid: String },
    /// LiCash `tx-lock` settled on the refund branch (conflict transaction confirmed at depth).
    SettledRefunded { lock_id: String },
    /// Round had no certified lock on the hub and was safely abandoned.
    Abandoned { reason: String },
    /// Finalized CoinJoin transaction was (re-)broadcast; awaiting confirmation depth.
    BroadcastCoinJoin { lock_id: String, txid: String },
    /// Pre-signed conflict transaction was (re-)broadcast; awaiting depth for ecash refund.
    BroadcastConflict {
        lock_id: String,
        conflict_txid: String,
    },
    /// Transaction is already in mempool or confirmed; awaiting confirmation depth / hub settlement.
    AwaitingSettlement {
        lock_id: String,
        state: TakerRoundState,
    },
}

/// Summary of recovering a single active persisted round via [`TakerClient::recover_rounds`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredRound {
    pub round_id: String,
    pub hub_url: String,
    pub coinjoin_txid: Txid,
    pub conflict_txid: Txid,
    pub previous_state: TakerRoundState,
    pub current_state: TakerRoundState,
    pub action: RecoveryAction,
}

/// Preferred settlement direction for [`TakerClient::run_payjoin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayJoinDirectionPreference {
    /// Automatically prefer [`PayJoinDirection::ChangeSweep`] when a UTXO set and Maker can absorb
    /// excess change, otherwise fall back to [`PayJoinDirection::TopUp`].
    Auto,
    /// Require [`PayJoinDirection::ChangeSweep`] (Maker absorbs Taker's excess on-chain and pays Taker ecash).
    ChangeSweep,
    /// Require [`PayJoinDirection::TopUp`] (Maker covers Taker's on-chain deficit and receives ecash from Taker).
    TopUp,
}

/// Transport-agnostic configuration for executing a Bidirectional Zero-Change PayJoin as Taker.
#[derive(Debug, Clone)]
pub struct PayJoinConfig {
    pub hub_url: String,
    pub recipient_address: Address,
    pub payment_sat: u64,
    pub direction: PayJoinDirectionPreference,
    /// Optional explicit miner fee in satoshis; when `None`, dynamically estimated via
    /// `estimate_feerate_sat_per_vb(3) * estimate_p2wpkh_tx_vbytes(taker_inputs.len() + 1, 2)`.
    pub miner_fee_sat: Option<u64>,
    /// Optional explicit pre-signed conflict transaction fee in satoshis (used in `TopUp` mode);
    /// when `None`, dynamically estimated via
    /// `estimate_feerate_sat_per_vb(2) * estimate_p2wpkh_tx_vbytes(1, 1)`.
    pub conflict_fee_sat: Option<u64>,
    pub lock_expiry_blocks: u32,
    pub min_depth: u32,
    pub min_confirmations: u32,
}

/// Successful terminal outcome of [`TakerClient::run_payjoin`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayJoinOutcome {
    pub round_id: String,
    pub direction: PayJoinDirection,
    pub txid: Txid,
    pub tx_hex: String,
    pub lock_id: String,
    pub lock_expiry: u32,
    pub payment_sat: u64,
    pub delta_sat: u64,
    pub maker_fee_sat: u64,
    pub offchain_payout_sat: u64,
    pub miner_fee_sat: u64,
    pub maker_id: String,
    pub maker_output_sat: u64,
}

/// ZeroChange Taker orchestrator client with optional SQLite crash-recovery persistence.
pub struct TakerClient<T: Transport, B: BitcoinBackend> {
    wallet: Arc<Wallet<T>>,
    btc: Arc<B>,
    store: Mutex<TakerStore>,
    skip_sweep_finalize_for_test: AtomicBool,
}

impl<T: Transport, B: BitcoinBackend> TakerClient<T, B> {
    /// Creates a new [`TakerClient`] with an in-memory state store (primarily for tests).
    ///
    /// Use [`TakerClient::open`] with a file path for crash-safe persistence across restarts.
    pub fn new(wallet: Arc<Wallet<T>>, btc: Arc<B>) -> Self {
        Self::open(wallet, btc, None).expect("in-memory SQLite TakerStore should always open")
    }

    /// Opens a [`TakerClient`] backed by a SQLite recovery store at `state_db_path`
    /// (or an in-memory store when `None`).
    pub fn open(
        wallet: Arc<Wallet<T>>,
        btc: Arc<B>,
        state_db_path: Option<&Path>,
    ) -> Result<Self, CoreError> {
        let store = TakerStore::open(state_db_path)?;
        Ok(Self {
            wallet,
            btc,
            store: Mutex::new(store),
            skip_sweep_finalize_for_test: AtomicBool::new(false),
        })
    }

    /// Test hook: when enabled, [`TakerClient::run_payjoin`] in [`PayJoinDirection::ChangeSweep`]
    /// returns an error immediately after accepting the Maker's outgoing `tx-lock` without sending
    /// `SweepFinalizeRequest`, enabling E2E tests of Maker conflict-tx recovery.
    pub fn set_skip_sweep_finalize_for_test(&self, skip: bool) {
        self.skip_sweep_finalize_for_test
            .store(skip, Ordering::SeqCst);
    }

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

        let store = self.store.lock().expect("TakerStore lock poisoned");
        for sweep in store.active_incoming_sweeps()? {
            if settled_ids.contains(&sweep.lock_id) || !unsettled_ids.contains(&sweep.lock_id) {
                store.mark_incoming_sweep_settled(&sweep.round_id)?;
            }
        }

        Ok(newly_settled)
    }

    /// Lists all non-terminal persisted incoming Change-Sweep records, ordered oldest-first.
    pub fn active_incoming_sweeps(&self) -> Result<Vec<PersistedIncomingSweep>, CoreError> {
        self.store
            .lock()
            .expect("TakerStore lock poisoned")
            .active_incoming_sweeps()
    }

    /// Lists all persisted Taker rounds (active and terminal), ordered newest-first.
    pub fn list_rounds(&self) -> Result<Vec<PersistedTakerRound>, CoreError> {
        self.store
            .lock()
            .expect("TakerStore lock poisoned")
            .list_rounds()
    }

    /// Lists all non-terminal persisted Taker rounds, ordered oldest-first.
    pub fn active_rounds(&self) -> Result<Vec<PersistedTakerRound>, CoreError> {
        self.store
            .lock()
            .expect("TakerStore lock poisoned")
            .active_rounds()
    }

    /// Lists persisted Taker rounds interrupted mid-round (`Locking`, `Locked`, or `Finalized`)
    /// before either the CoinJoin or conflict transaction was broadcast.
    pub fn interrupted_rounds(&self) -> Result<Vec<PersistedTakerRound>, CoreError> {
        Ok(self
            .active_rounds()?
            .into_iter()
            .filter(|r| r.state.is_interrupted())
            .collect())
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
        for round in active {
            reports.push(self.recover_single_round(round).await?);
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
                    self.store
                        .lock()
                        .expect("TakerStore lock poisoned")
                        .mark_incoming_sweep_settled(&sweep.round_id)?;
                }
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
                    self.store
                        .lock()
                        .expect("TakerStore lock poisoned")
                        .set_lock_info(&round_id, &lock.id, lock.expiry)?;
                    lock.id
                }
                None => {
                    let reason = "no tx-lock recorded in wallet before crash".to_string();
                    self.store
                        .lock()
                        .expect("TakerStore lock poisoned")
                        .mark_abandoned(&round_id, &reason)?;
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
                let _ = self
                    .store
                    .lock()
                    .expect("TakerStore lock poisoned")
                    .record_error(&round_id, &err.to_string());
                return Err(err.into());
            }
        };

        match followed.state {
            LockState::Paid(secret) => {
                let paid_txid = Txid::from_byte_array(secret).to_string();
                self.store
                    .lock()
                    .expect("TakerStore lock poisoned")
                    .mark_settled_paid(&round_id)?;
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
                self.store
                    .lock()
                    .expect("TakerStore lock poisoned")
                    .mark_settled_refunded(&round_id)?;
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
                self.store
                    .lock()
                    .expect("TakerStore lock poisoned")
                    .mark_abandoned(&round_id, &reason)?;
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

        // 3. The lock is live on the hub (`LockState::Locked`). Check whether the conflict input
        //    is still unspent in both confirmed blocks and the mempool.
        let input_unspent = self.btc.get_txout(round.conflict_input).await?.is_some();

        match round.state {
            TakerRoundState::Locking | TakerRoundState::Locked => {
                if input_unspent {
                    let conflict_tx = decode_stored_tx(&round.conflict_tx_hex, "conflict")?;
                    self.btc.broadcast(&conflict_tx).await?;
                    self.store
                        .lock()
                        .expect("TakerStore lock poisoned")
                        .mark_conflict_broadcast(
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
                    self.store
                        .lock()
                        .expect("TakerStore lock poisoned")
                        .mark_conflict_broadcast(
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
                if input_unspent {
                    if let Some(final_hex) = round.final_tx_hex.as_deref() {
                        let final_tx = decode_stored_tx(final_hex, "finalized coinjoin")?;
                        match self.btc.broadcast(&final_tx).await {
                            Ok(_) => {
                                self.store
                                    .lock()
                                    .expect("TakerStore lock poisoned")
                                    .mark_broadcast(&round_id)?;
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
                            Err(err) => {
                                tracing::warn!(
                                    %round_id,
                                    %lock_id,
                                    %err,
                                    "finalized CoinJoin broadcast failed during recovery; broadcasting pre-signed conflict tx"
                                );
                                let conflict_tx =
                                    decode_stored_tx(&round.conflict_tx_hex, "conflict")?;
                                self.btc.broadcast(&conflict_tx).await?;
                                let reason = format!(
                                    "finalized coinjoin broadcast failed during recovery ({err}); broadcast pre-signed conflict tx"
                                );
                                self.store
                                    .lock()
                                    .expect("TakerStore lock poisoned")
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
                    self.btc.broadcast(&conflict_tx).await?;
                    self.store
                        .lock()
                        .expect("TakerStore lock poisoned")
                        .mark_conflict_broadcast(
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
                        self.store
                            .lock()
                            .expect("TakerStore lock poisoned")
                            .mark_broadcast(&round_id)?;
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
                if input_unspent {
                    let conflict_tx = decode_stored_tx(&round.conflict_tx_hex, "conflict")?;
                    self.btc.broadcast(&conflict_tx).await?;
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

    /// Executes a complete ZeroChange round (CoinJoin or PayJoin) over any [`MakerTransport`]
    /// (HTTP or Nostr NIP-17): discovers Maker offers, generates PoDLE if supported, fills
    /// concurrently, pre-signs and persists a conflict transaction, funds the LiCash `tx-lock`,
    /// collects signatures concurrently, persists the finalized transaction, and broadcasts it
    /// (or broadcasts the pre-signed conflict refund transaction on post-lock failure).
    pub async fn run_round<MT: MakerTransport>(
        &self,
        transport: &MT,
        config: &RoundConfig,
    ) -> Result<CoinJoinOutcome, CoreError> {
        if config.equal_sat < DUST_LIMIT_SAT {
            return Err(CoreError::Validation(format!(
                "equal_sat ({}) is below dust limit ({DUST_LIMIT_SAT})",
                config.equal_sat
            )));
        }
        if config.mode == RoundMode::CoinJoin
            && config.payment_sat.is_some_and(|p| p != config.equal_sat)
        {
            return Err(CoreError::Validation(
                "payment_sat cannot differ from equal_sat in coin_join mode".into(),
            ));
        }
        let taker_output_sat = config.payment_sat.unwrap_or(config.equal_sat);
        if taker_output_sat < DUST_LIMIT_SAT {
            return Err(CoreError::Validation(format!(
                "payment_sat ({taker_output_sat}) is below dust limit ({DUST_LIMIT_SAT})"
            )));
        }
        if config.min_makers == 0 || config.min_makers > MAX_MAKERS_PER_ROUND {
            return Err(CoreError::Validation(format!(
                "min_makers must be in 1..={MAX_MAKERS_PER_ROUND}, got {}",
                config.min_makers
            )));
        }
        if config.lock_expiry_blocks < 2 {
            return Err(CoreError::Validation(format!(
                "lock_expiry_blocks ({}) must be >= 2 for a non-empty conflict-sighting window",
                config.lock_expiry_blocks
            )));
        }

        let round_id = Uuid::new_v4().to_string();
        let session = Arc::new(transport.start_session().await?);
        let outcome = self
            .run_round_with_session(transport, &session, config, &round_id)
            .await;
        session.close().await;
        outcome
    }

    async fn run_round_with_session<MT: MakerTransport>(
        &self,
        transport: &MT,
        session: &Arc<MT::Session>,
        config: &RoundConfig,
        round_id: &str,
    ) -> Result<CoinJoinOutcome, CoreError> {
        let target_hub = config.hub_url.trim_end_matches('/');
        let network_name = self.wallet.network().name();

        // 1. Discover and filter compatible Maker offers, sorted deterministically by fee ascending.
        let mut compatible: Vec<PeerOffer<MT::Peer>> = transport
            .discover_offers(Some(&config.hub_url), Some(network_name))
            .await?
            .into_iter()
            .filter(|entry| {
                entry.offer.hub.trim_end_matches('/') == target_hub
                    && entry.offer.network.eq_ignore_ascii_case(network_name)
                    && entry.offer.modes.contains(&config.mode)
                    && config.equal_sat >= entry.offer.min_equal_sat
                    && config.equal_sat <= entry.offer.max_equal_sat
                    && entry.offer.max_ecash_change_sat > 0
                    && entry.offer.max_expiry_blocks >= config.lock_expiry_blocks
            })
            .collect();

        compatible.sort_by(|a, b| {
            a.offer
                .fee_for(config.equal_sat)
                .cmp(&b.offer.fee_for(config.equal_sat))
                .then_with(|| a.offer.maker_id.cmp(&b.offer.maker_id))
                .then_with(|| a.peer.cmp(&b.peer))
        });

        if compatible.len() < config.min_makers {
            return Err(CoreError::InsufficientMakers {
                found: compatible.len(),
                required: config.min_makers,
            });
        }

        // 2. List Taker P2WPKH UTXOs (excluding conflict inputs pinned to active unrecovered rounds)
        //    and pick the primary UTXO for PoDLE + conflict capability.
        let active_conflict_inputs: HashSet<OutPoint> = self
            .store
            .lock()
            .expect("TakerStore lock poisoned")
            .active_conflict_inputs()?;
        let mut utxos: Vec<WalletUtxo> = self
            .btc
            .list_unspent(config.min_confirmations)
            .await?
            .into_iter()
            .filter(|u| {
                u.script_pubkey.is_p2wpkh() && !active_conflict_inputs.contains(&u.outpoint)
            })
            .collect();
        utxos.sort_by(|a, b| {
            b.amount_sat
                .cmp(&a.amount_sat)
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });

        let min_conflict_utxo = config.conflict_fee_sat.saturating_add(DUST_LIMIT_SAT);
        let first_idx = utxos
            .iter()
            .position(|u| u.amount_sat > min_conflict_utxo)
            .ok_or_else(|| {
                CoreError::InsufficientLiquidity(format!(
                    "no taker P2WPKH UTXO > conflict_fee + dust ({min_conflict_utxo} sat)"
                ))
            })?;
        let first_utxo = utxos.remove(first_idx);

        // 3. Create anti-snooping PoDLE proof if the Bitcoin wallet can export the UTXO secret key;
        //    otherwise restrict compatible makers to those advertising `require_podle == false`.
        let podle = match self.btc.secret_key_for_outpoint(first_utxo.outpoint).await? {
            Some(sk) => Some(PodleProof::create(&sk, first_utxo.outpoint, round_id)?),
            None => {
                compatible.retain(|entry| !entry.offer.require_podle);
                if compatible.len() < config.min_makers {
                    return Err(CoreError::Validation(format!(
                        "Bitcoin wallet cannot export secret keys for PoDLE (outpoint {}), and only {} of {} required compatible makers accept --no-podle",
                        first_utxo.outpoint,
                        compatible.len(),
                        config.min_makers
                    )));
                }
                None
            }
        };

        // 4. Send Fill requests concurrently to chosen Makers.
        let network = self.btc.network();
        let candidates: Vec<PeerOffer<MT::Peer>> = compatible
            .into_iter()
            .take(MAX_MAKERS_PER_ROUND)
            .collect();
        let fill_req = FillRequest {
            round_id: round_id.to_string(),
            mode: config.mode,
            hub: config.hub_url.clone(),
            equal_sat: config.equal_sat,
            target_delta_sat: None,
            podle,
        };

        let mut fill_join_set = JoinSet::new();
        for (idx, candidate) in candidates.iter().enumerate() {
            let session = Arc::clone(session);
            let peer = candidate.peer.clone();
            let req = fill_req.clone();
            fill_join_set.spawn(async move {
                let res = session.fill(&peer, &req).await;
                (idx, res)
            });
        }

        let taker_owned_outpoints: HashSet<OutPoint> = self
            .btc
            .list_unspent(0)
            .await?
            .into_iter()
            .map(|u| u.outpoint)
            .collect();

        let mut valid_fills: Vec<(usize, MT::Peer, MakerContribution, String)> = Vec::new();
        let mut extra_aborts: Vec<(MT::Peer, String)> = Vec::new();

        while let Some(joined) = fill_join_set.join_next().await {
            match joined {
                Ok((idx, Ok(resp))) => {
                    let candidate = &candidates[idx];
                    let peer_label = candidate.peer.to_string();
                    let abort_token = resp.abort_token.clone();
                    match validate_fill_response(
                        &peer_label,
                        round_id,
                        config.equal_sat,
                        &candidate.offer,
                        resp,
                        network,
                    ) {
                        Ok(contrib) => {
                            match self
                                .verify_maker_inputs_onchain(
                                    &peer_label,
                                    &contrib.inputs,
                                    &taker_owned_outpoints,
                                )
                                .await
                            {
                                Ok(()) => {
                                    valid_fills.push((
                                        idx,
                                        candidate.peer.clone(),
                                        contrib,
                                        abort_token,
                                    ));
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        maker = %peer_label,
                                        %err,
                                        "rejecting maker fill with unverified on-chain inputs"
                                    );
                                    extra_aborts.push((candidate.peer.clone(), abort_token));
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                maker = %peer_label,
                                %err,
                                "rejecting invalid maker fill response"
                            );
                            extra_aborts.push((candidate.peer.clone(), abort_token));
                        }
                    }
                }
                Ok((idx, Err(err))) => {
                    tracing::warn!(
                        maker = %candidates[idx].peer,
                        %err,
                        "maker fill request failed"
                    );
                }
                Err(join_err) => {
                    tracing::warn!(%join_err, "maker fill task failed");
                }
            }
        }

        if !extra_aborts.is_empty() {
            abort_makers(session, &extra_aborts, round_id, "invalid fill response").await;
        }

        // Restore deterministic fee-ascending order.
        valid_fills.sort_by_key(|(idx, _, _, _)| *idx);

        // Keep PayJoin strictly bounded to `min_makers`, aborting any surplus fills.
        if config.mode == RoundMode::PayJoin && valid_fills.len() > config.min_makers {
            let surplus: Vec<(MT::Peer, String)> = valid_fills
                .drain(config.min_makers..)
                .map(|(_, peer, _, tok)| (peer, tok))
                .collect();
            abort_makers(session, &surplus, round_id, "surplus payjoin fill").await;
        }

        let filled: Vec<(MT::Peer, MakerContribution, String)> = valid_fills
            .into_iter()
            .map(|(_, peer, contrib, tok)| (peer, contrib, tok))
            .collect();
        let filled_abort_targets: Vec<(MT::Peer, String)> = filled
            .iter()
            .map(|(peer, _, tok)| (peer.clone(), tok.clone()))
            .collect();

        if filled.len() < config.min_makers {
            abort_makers(
                session,
                &filled_abort_targets,
                round_id,
                "insufficient makers filled",
            )
            .await;
            return Err(CoreError::InsufficientMakers {
                found: filled.len(),
                required: config.min_makers,
            });
        }

        // 5. Determine Taker output addresses, compute exact dynamic miner fee if `miner_fee_sat == 0`,
        //    select Taker inputs, build changeless CoinJoin PSBT, and pre-sign conflict tx.
        let taker_equal_address = match &config.recipient_address {
            Some(addr) => addr.clone(),
            None => match self.btc.fresh_address().await {
                Ok(addr) => addr,
                Err(err) => {
                    abort_makers(session, &filled_abort_targets, round_id, "taker address error")
                        .await;
                    return Err(err.into());
                }
            },
        };
        let taker_change_address = match self.btc.fresh_address().await {
            Ok(addr) => addr,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "taker change address error",
                )
                .await;
                return Err(err.into());
            }
        };

        let sum_excess: u64 = filled
            .iter()
            .try_fold(0u64, |acc, (_, m, _)| acc.checked_add(m.excess_sat))
            .ok_or_else(|| CoreError::Validation("maker excess sum overflow".into()))?;
        let taker_output_sat = config.payment_sat.unwrap_or(config.equal_sat);
        let dynamic_feerate = if config.miner_fee_sat == 0 {
            match self.btc.estimate_feerate_sat_per_vb(3).await {
                Ok(rate) => Some(rate.max(1)),
                Err(err) => {
                    abort_makers(
                        session,
                        &filled_abort_targets,
                        round_id,
                        "feerate estimation error",
                    )
                    .await;
                    return Err(err.into());
                }
            }
        } else {
            None
        };

        let maker_input_count: usize = filled.iter().map(|(_, m, _)| m.inputs.len()).sum();
        let maker_output_spks: Vec<ScriptBuf> = filled
            .iter()
            .map(|(_, m, _)| m.equal_address.script_pubkey())
            .collect();
        let taker_equal_spk = taker_equal_address.script_pubkey();
        let taker_change_spk = taker_change_address.script_pubkey();

        let (selected_taker, effective_miner_fee_input) = match select_coinjoin_taker_inputs_and_fee(
            first_utxo,
            utxos,
            sum_excess,
            taker_output_sat,
            config.miner_fee_sat,
            dynamic_feerate,
            maker_input_count,
            &maker_output_spks,
            taker_equal_spk.as_script(),
            taker_change_spk.as_script(),
        ) {
            Ok(selected) => selected,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "insufficient taker liquidity",
                )
                .await;
                return Err(err);
            }
        };

        let taker_outpoints: Vec<OutPoint> = selected_taker.iter().map(|u| u.outpoint).collect();
        let taker_inputs: Vec<UtxoRef> = selected_taker.iter().map(wallet_utxo_to_ref).collect();
        let taker_contrib = TakerContribution {
            inputs: taker_inputs.clone(),
            equal_address: taker_equal_address,
            change_address: taker_change_address.clone(),
            payment_sat: config.payment_sat,
        };
        let maker_contribs: Vec<MakerContribution> =
            filled.iter().map(|(_, c, _)| c.clone()).collect();

        let built = match build_changeless_coinjoin(
            config.mode,
            config.equal_sat,
            effective_miner_fee_input,
            &taker_contrib,
            &maker_contribs,
        ) {
            Ok(b) => b,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "failed to build coinjoin PSBT",
                )
                .await;
                return Err(err.into());
            }
        };

        let conflict_tx = match self
            .build_and_sign_conflict_tx(
                &taker_inputs[0],
                &taker_change_address,
                config.conflict_fee_sat,
            )
            .await
        {
            Ok(tx) => tx,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "failed to pre-sign conflict tx",
                )
                .await;
                return Err(err);
            }
        };
        let conflict_txid = conflict_tx.compute_txid();
        let conflict_tx_hex = serialize_hex(&conflict_tx);

        // 6. Refresh hub info, persist pre-signed conflict tx BEFORE locking, and fund the tx-lock.
        let hub_info = match self.wallet.hub_info(&config.hub_url).await {
            Ok(info) => info,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "hub info unavailable",
                )
                .await;
                return Err(err.into());
            }
        };
        let Some(locks) = hub_info.locks.as_ref() else {
            abort_makers(
                session,
                &filled_abort_targets,
                round_id,
                "hub does not support locks",
            )
            .await;
            return Err(CoreError::Validation(format!(
                "hub '{}' does not advertise chain lock terms",
                config.hub_url
            )));
        };

        let expiry = locks.height.saturating_add(config.lock_expiry_blocks);
        let depth = config.min_depth.max(locks.tx_depth());
        let latest_expiry = match locks.latest_expiry(depth) {
            Ok(max) => max,
            Err(p) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "invalid hub lock terms",
                )
                .await;
                return Err(CoreError::Validation(format!(
                    "hub '{}' advertised invalid lock terms: {p}",
                    config.hub_url
                )));
            }
        };
        if expiry > latest_expiry {
            abort_makers(
                session,
                &filled_abort_targets,
                round_id,
                "lock expiry exceeds hub latest_expiry",
            )
            .await;
            return Err(CoreError::Validation(format!(
                "computed lock expiry ({expiry}) exceeds hub latest_expiry ({latest_expiry}) for depth {depth}"
            )));
        }
        let terms = TxLockTerms {
            start: None,
            expiry: Some(expiry),
            depth: Some(config.min_depth),
        };

        // Persist the round in `Locking` state with the finalized conflict transaction BEFORE
        // sending `lock_tx` to the hub, so even a crash mid-`lock_tx` is recoverable.
        let persist_res = self
            .store
            .lock()
            .expect("TakerStore lock poisoned")
            .insert_locking_round(&NewTakerRound {
                round_id,
                hub_url: &config.hub_url,
                mode: config.mode,
                equal_sat: config.equal_sat,
                coinjoin_txid: built.txid,
                conflict_txid,
                conflict_input: taker_outpoints[0],
                spent_outpoints: &taker_outpoints,
                conflict_tx_hex: &conflict_tx_hex,
                lock_expiry: expiry,
                min_depth: depth,
            });
        if let Err(err) = persist_res {
            abort_makers(
                session,
                &filled_abort_targets,
                round_id,
                "failed to persist taker recovery state",
            )
            .await;
            return Err(err);
        }

        let (lock, handovers) = match self
            .wallet
            .lock_tx(&config.hub_url, &built.payees, &built.unsigned_tx_bytes, terms)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                // `Wallet::lock_tx` writes the lock to SQLite before contacting the hub; check
                // whether a live/pending lock was recorded before marking the round abandoned.
                let err_msg = err.to_string();
                match find_tx_lock_in_wallet(&self.wallet, built.txid) {
                    Ok(Some(existing)) => {
                        let store = self.store.lock().expect("TakerStore lock poisoned");
                        let _ = store.set_lock_info(round_id, &existing.id, existing.expiry);
                        if matches!(existing.state, LockState::Abandoned(_)) {
                            let _ = store.mark_abandoned(round_id, &err_msg);
                        } else {
                            let _ = store.record_error(round_id, &err_msg);
                            tracing::error!(
                                %round_id,
                                lock_id = %existing.id,
                                state = ?existing.state,
                                %err,
                                "lock_tx returned error after recording lock in wallet; run `recover` to settle or conflict-refund"
                            );
                        }
                    }
                    _ => {
                        let _ = self
                            .store
                            .lock()
                            .expect("TakerStore lock poisoned")
                            .mark_abandoned(round_id, &err_msg);
                    }
                }
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "failed to create licash tx-lock",
                )
                .await;
                return Err(err.into());
            }
        };

        self.store
            .lock()
            .expect("TakerStore lock poisoned")
            .mark_locked(round_id, &lock.id, lock.expiry)?;

        if handovers.len() != filled.len() {
            let reason = format!(
                "hub returned {} handovers for {} makers",
                handovers.len(),
                filled.len()
            );
            return self
                .abort_with_presigned_conflict(
                    session,
                    &filled_abort_targets,
                    round_id,
                    &lock.id,
                    &conflict_tx,
                    reason,
                )
                .await;
        }

        // 7 & 8. Request signatures from all Makers concurrently, or abort with the pre-signed conflict tx.
        let psbt_b64 = psbt_to_base64(&built.psbt);
        let input_index_by_outpoint: HashMap<OutPoint, usize> = built
            .psbt
            .unsigned_tx
            .input
            .iter()
            .enumerate()
            .map(|(idx, txin)| (txin.previous_output, idx))
            .collect();

        let mut sign_join_set = JoinSet::new();
        for (idx, ((peer, _, _), handover)) in filled.iter().zip(&handovers).enumerate() {
            let session = Arc::clone(session);
            let peer = peer.clone();
            let sign_req = SignRequest {
                round_id: round_id.to_string(),
                psbt_base64: psbt_b64.clone(),
                tx_handover_hex: hex::encode(handover.to_bytes()),
                min_depth: depth,
                expiry: lock.expiry,
            };
            sign_join_set.spawn(async move {
                let res = session.sign(&peer, &sign_req).await;
                (idx, res)
            });
        }

        let mut maker_partials_indexed: Vec<Option<Psbt>> = vec![None; filled.len()];
        let mut first_sign_failure: Option<String> = None;

        while let Some(joined) = sign_join_set.join_next().await {
            match joined {
                Ok((idx, Ok(resp))) => {
                    let (peer, contrib, _) = &filled[idx];
                    let peer_label = peer.to_string();
                    match validate_sign_response(
                        &peer_label,
                        round_id,
                        &built.psbt,
                        &input_index_by_outpoint,
                        contrib,
                        resp,
                    ) {
                        Ok(partial) => {
                            maker_partials_indexed[idx] = Some(partial);
                        }
                        Err(err) => {
                            let reason = format!(
                                "maker '{}' ({peer_label}) returned invalid partial PSBT: {err}",
                                contrib.maker_id
                            );
                            if first_sign_failure.is_none() {
                                first_sign_failure = Some(reason);
                            }
                        }
                    }
                }
                Ok((idx, Err(err))) => {
                    let (peer, contrib, _) = &filled[idx];
                    let reason = format!(
                        "maker '{}' ({peer}) failed to sign: {err}",
                        contrib.maker_id
                    );
                    if first_sign_failure.is_none() {
                        first_sign_failure = Some(reason);
                    }
                }
                Err(join_err) => {
                    let reason = format!("maker signing task failed: {join_err}");
                    if first_sign_failure.is_none() {
                        first_sign_failure = Some(reason);
                    }
                }
            }
        }

        if let Some(reason) = first_sign_failure {
            tracing::warn!(%round_id, %reason, "aborting round with pre-signed conflict tx");
            return self
                .abort_with_presigned_conflict(
                    session,
                    &filled_abort_targets,
                    round_id,
                    &lock.id,
                    &conflict_tx,
                    reason,
                )
                .await;
        }

        let maker_partials: Vec<Psbt> = maker_partials_indexed.into_iter().flatten().collect();

        // 9. Optional withholding test hook (for expiry default-pay and post-lock crash testing).
        if config.skip_broadcast_for_test {
            return Ok(CoinJoinOutcome::WithheldForTest {
                round_id: round_id.to_string(),
                txid: built.txid,
                lock_id: lock.id,
                expiry: lock.expiry,
                depth,
            });
        }

        // 10. Sign Taker inputs, merge + finalize all partial PSBTs, persist finalized tx, and broadcast.
        //     Any post-lock error MUST broadcast the pre-signed conflict tx so the tx-lock refunds.
        let taker_partial = match self
            .btc
            .sign_psbt_inputs(&built.psbt, &taker_outpoints)
            .await
        {
            Ok(partial) => partial,
            Err(err) => {
                let reason = format!("taker PSBT signing failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting round with pre-signed conflict tx");
                return self
                    .abort_with_presigned_conflict(
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &conflict_tx,
                        reason,
                    )
                    .await;
            }
        };

        let mut all_partials = Vec::with_capacity(1 + maker_partials.len());
        all_partials.push(taker_partial);
        all_partials.extend(maker_partials);

        let final_tx = match merge_and_finalize_p2wpkh_psbt(&built.psbt, &all_partials) {
            Ok(tx) => tx,
            Err(err) => {
                let reason = format!("PSBT finalization failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting round with pre-signed conflict tx");
                return self
                    .abort_with_presigned_conflict(
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &conflict_tx,
                        reason,
                    )
                    .await;
            }
        };

        // Persist the finalized CoinJoin transaction BEFORE calling broadcast so a crash
        // mid-broadcast can still complete the round cleanly on recovery.
        let final_tx_hex = serialize_hex(&final_tx);
        self.store
            .lock()
            .expect("TakerStore lock poisoned")
            .mark_finalized(round_id, &final_tx_hex)?;

        let txid = match self.btc.broadcast(&final_tx).await {
            Ok(txid) => txid,
            Err(err) => {
                let reason = format!("coinjoin broadcast failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting round with pre-signed conflict tx");
                return self
                    .abort_with_presigned_conflict(
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &conflict_tx,
                        reason,
                    )
                    .await;
            }
        };

        self.store
            .lock()
            .expect("TakerStore lock poisoned")
            .mark_broadcast(round_id)?;

        let makers_paid: Vec<(String, u64)> = filled
            .iter()
            .map(|(_, c, _)| (c.maker_id.clone(), c.excess_sat.saturating_add(c.fee_sat)))
            .collect();

        tracing::info!(
            %round_id,
            %txid,
            lock_id = %lock.id,
            makers = makers_paid.len(),
            taker_change_sat = ?built.taker_change_sat,
            effective_miner_fee_sat = built.effective_miner_fee_sat,
            "ZeroChange round broadcast"
        );

        Ok(CoinJoinOutcome::Broadcast {
            round_id: round_id.to_string(),
            txid,
            tx: final_tx,
            lock_id: lock.id,
            makers_paid,
            taker_change_sat: built.taker_change_sat,
            effective_miner_fee_sat: built.effective_miner_fee_sat,
        })
    }

    /// Executes a Bidirectional Zero-Change PayJoin (`Auto`, `ChangeSweep`, or `TopUp`) over any
    /// [`MakerTransport`] (HTTP or Nostr NIP-17) with strictly 2 outputs (recipient payment +
    /// Maker output) and zero on-chain change for both parties.
    pub async fn run_payjoin<MT: MakerTransport>(
        &self,
        transport: &MT,
        config: &PayJoinConfig,
    ) -> Result<PayJoinOutcome, CoreError> {
        if config.payment_sat < DUST_LIMIT_SAT {
            return Err(CoreError::Validation(format!(
                "payment_sat ({}) is below dust limit ({DUST_LIMIT_SAT})",
                config.payment_sat
            )));
        }
        if config.lock_expiry_blocks < 2 {
            return Err(CoreError::Validation(format!(
                "lock_expiry_blocks ({}) must be >= 2 for a non-empty conflict-sighting window",
                config.lock_expiry_blocks
            )));
        }
        let network = self.btc.network();
        if !config
            .recipient_address
            .as_unchecked()
            .is_valid_for_network(network)
        {
            return Err(CoreError::Address(format!(
                "recipient_address '{}' is not valid for network {network}",
                config.recipient_address
            )));
        }
        let recipient_spk = config.recipient_address.script_pubkey();
        if let Some(explicit_miner_fee) = config.miner_fee_sat {
            let min_miner_fee = payjoin_tx_vbytes(1, recipient_spk.as_script());
            if explicit_miner_fee < min_miner_fee {
                return Err(CoreError::Validation(format!(
                    "miner_fee_sat ({explicit_miner_fee}) is below 1 sat/vB minimum ({min_miner_fee} sat)"
                )));
            }
        }
        if let Some(explicit_conflict_fee) = config.conflict_fee_sat {
            let min_conflict_fee = estimate_p2wpkh_tx_vbytes(1, 1);
            if explicit_conflict_fee < min_conflict_fee {
                return Err(CoreError::Validation(format!(
                    "conflict_fee_sat ({explicit_conflict_fee}) is below 1 sat/vB minimum ({min_conflict_fee} sat)"
                )));
            }
        }

        let session = Arc::new(transport.start_session().await?);
        let outcome = self
            .run_payjoin_with_session(transport, &session, config)
            .await;
        session.close().await;
        outcome
    }

    async fn run_payjoin_with_session<MT: MakerTransport>(
        &self,
        transport: &MT,
        session: &Arc<MT::Session>,
        config: &PayJoinConfig,
    ) -> Result<PayJoinOutcome, CoreError> {
        let target_hub = config.hub_url.trim_end_matches('/');
        let network_name = self.wallet.network().name();
        let recipient_spk = config.recipient_address.script_pubkey();

        // 1. Discover Maker offers matching normalized hub URL and Bitcoin network.
        let offers: Vec<PeerOffer<MT::Peer>> = transport
            .discover_offers(Some(&config.hub_url), Some(network_name))
            .await?
            .into_iter()
            .filter(|entry| {
                entry.offer.hub.trim_end_matches('/') == target_hub
                    && entry.offer.network.eq_ignore_ascii_case(network_name)
            })
            .collect();

        // 2. List spendable Taker P2WPKH UTXOs (excluding conflict inputs pinned to active rounds).
        let active_conflict_inputs: HashSet<OutPoint> = self
            .store
            .lock()
            .expect("TakerStore lock poisoned")
            .active_conflict_inputs()?;
        let utxos: Vec<WalletUtxo> = self
            .btc
            .list_unspent(config.min_confirmations)
            .await?
            .into_iter()
            .filter(|u| {
                u.script_pubkey.is_p2wpkh() && !active_conflict_inputs.contains(&u.outpoint)
            })
            .collect();
        if utxos.is_empty() {
            return Err(CoreError::InsufficientLiquidity(
                "no spendable taker P2WPKH UTXOs available".into(),
            ));
        }

        // 3. Query dynamic feerates when miner_fee_sat or conflict_fee_sat is omitted.
        let payjoin_feerate = match config.miner_fee_sat {
            Some(_) => 0,
            None => self.btc.estimate_feerate_sat_per_vb(3).await?.max(1),
        };
        let conflict_fee_sat = match config.conflict_fee_sat {
            Some(fee) => fee,
            None => {
                let conflict_feerate = self.btc.estimate_feerate_sat_per_vb(2).await?.max(1);
                conflict_feerate.saturating_mul(estimate_p2wpkh_tx_vbytes(1, 1))
            }
        };

        // 4. Select UTXOs and resolve PayJoin direction + compatible Makers.
        let available_ecash_sat = self.available_hub_ecash_sat(target_hub);
        let plan = select_payjoin_plan(
            config.direction,
            config.payment_sat,
            config.miner_fee_sat,
            payjoin_feerate,
            conflict_fee_sat,
            available_ecash_sat,
            recipient_spk.as_script(),
            config.lock_expiry_blocks,
            config.min_depth,
            &utxos,
            &offers,
        )?;

        match plan {
            SelectedPayJoinPlan::ChangeSweep(candidate) => {
                validate_explicit_payjoin_miner_fee(
                    config.miner_fee_sat,
                    candidate.taker_utxos.len(),
                    recipient_spk.as_script(),
                )?;
                match self
                    .execute_change_sweep(session, config, candidate)
                    .await
                {
                    Ok(outcome) => Ok(outcome),
                    Err(ChangeSweepError::AfterSigning(err)) => Err(err),
                    Err(ChangeSweepError::BeforeSigning(sweep_err)) => {
                        if config.direction == PayJoinDirectionPreference::Auto {
                            if let Some(selection) = select_top_up_candidate(
                                config.payment_sat,
                                config.miner_fee_sat,
                                payjoin_feerate,
                                conflict_fee_sat,
                                available_ecash_sat,
                                recipient_spk.as_script(),
                                config.lock_expiry_blocks,
                                &utxos,
                                &offers,
                            )
                            .filter(|s| !s.candidate.makers.is_empty())
                            {
                                validate_explicit_payjoin_miner_fee(
                                    config.miner_fee_sat,
                                    selection.candidate.taker_utxos.len(),
                                    recipient_spk.as_script(),
                                )?;
                                tracing::warn!(
                                    %sweep_err,
                                    "change_sweep failed before signing in Auto mode; falling back to top_up"
                                );
                                return self
                                    .execute_top_up(
                                        session,
                                        config,
                                        conflict_fee_sat,
                                        selection.candidate,
                                    )
                                    .await;
                            }
                        }
                        Err(sweep_err)
                    }
                }
            }
            SelectedPayJoinPlan::TopUp(candidate) => {
                validate_explicit_payjoin_miner_fee(
                    config.miner_fee_sat,
                    candidate.taker_utxos.len(),
                    recipient_spk.as_script(),
                )?;
                self.execute_top_up(session, config, conflict_fee_sat, candidate)
                    .await
            }
        }
    }

    fn available_hub_ecash_sat(&self, target_hub: &str) -> u64 {
        match self.wallet.balance() {
            Ok(balances) => balances
                .into_iter()
                .filter(|entry| entry.hub.trim_end_matches('/') == target_hub)
                .fold(0u64, |acc, entry| {
                    acc.saturating_add(entry.available.sat_floor())
                }),
            Err(err) => {
                tracing::warn!(
                    %err,
                    "failed to query taker LiCash wallet balance for TopUp selection"
                );
                0
            }
        }
    }

    async fn verify_maker_inputs_onchain(
        &self,
        peer_label: &str,
        maker_inputs: &[UtxoRef],
        taker_owned_outpoints: &HashSet<OutPoint>,
    ) -> Result<(), CoreError> {
        for utxo in maker_inputs {
            let op = utxo.to_outpoint()?;
            if taker_owned_outpoints.contains(&op) {
                return Err(CoreError::MakerError {
                    url: peer_label.to_string(),
                    status: None,
                    message: format!("maker proposed taker-owned outpoint {op}"),
                });
            }
            let declared_txout = utxo.to_txout()?;
            if !declared_txout.script_pubkey.is_p2wpkh() {
                return Err(CoreError::MakerError {
                    url: peer_label.to_string(),
                    status: None,
                    message: format!("maker input {op} scriptPubKey is not P2WPKH"),
                });
            }
            let Some(chain_txout) = self.btc.get_txout(op).await? else {
                return Err(CoreError::MakerError {
                    url: peer_label.to_string(),
                    status: None,
                    message: format!("maker input {op} does not exist or is already spent"),
                });
            };
            if chain_txout.value != declared_txout.value
                || chain_txout.script_pubkey != declared_txout.script_pubkey
            {
                return Err(CoreError::MakerError {
                    url: peer_label.to_string(),
                    status: None,
                    message: format!(
                        "maker input {op} does not match on-chain UTXO (declared {} sat, chain {} sat)",
                        declared_txout.value.to_sat(),
                        chain_txout.value.to_sat()
                    ),
                });
            }
        }
        Ok(())
    }

    async fn execute_change_sweep<S: RoundSession + 'static>(
        &self,
        session: &Arc<S>,
        config: &PayJoinConfig,
        mut candidate: PayJoinCandidate<S::Peer>,
    ) -> Result<PayJoinOutcome, ChangeSweepError> {
        let primary_outpoint = candidate.taker_utxos[0].outpoint;
        let sk_opt = self
            .btc
            .secret_key_for_outpoint(primary_outpoint)
            .await
            .map_err(|e| ChangeSweepError::BeforeSigning(e.into()))?;
        if sk_opt.is_none() {
            candidate.makers.retain(|entry| !entry.offer.require_podle);
            if candidate.makers.is_empty() {
                return Err(ChangeSweepError::BeforeSigning(CoreError::Validation(format!(
                    "Bitcoin wallet cannot export secret keys for PoDLE (outpoint {primary_outpoint}), and no compatible change_sweep makers accept --no-podle"
                ))));
            }
        }

        let taker_outpoints: Vec<OutPoint> =
            candidate.taker_utxos.iter().map(|u| u.outpoint).collect();
        let mut taker_owned_outpoints: HashSet<OutPoint> = self
            .btc
            .list_unspent(0)
            .await
            .map_err(|e| ChangeSweepError::BeforeSigning(e.into()))?
            .into_iter()
            .map(|u| u.outpoint)
            .collect();
        taker_owned_outpoints.extend(taker_outpoints.iter().copied());

        let taker_refs: Vec<UtxoRef> = candidate
            .taker_utxos
            .iter()
            .map(wallet_utxo_to_ref)
            .collect();
        let taker_licash_addr = self.wallet.address();
        let taker_licash_address_hex = hex::encode(taker_licash_addr.to_bytes());
        let network = self.btc.network();
        let target_hub = config.hub_url.trim_end_matches('/');

        let mut last_err: Option<CoreError> = None;

        for maker in candidate.makers {
            let round_id = Uuid::new_v4().to_string();
            let peer = maker.peer;
            let peer_label = peer.to_string();
            let offer = maker.offer;

            let podle = sk_opt
                .map(|sk| PodleProof::create(&sk, primary_outpoint, &round_id))
                .transpose()
                .map_err(|e| ChangeSweepError::BeforeSigning(e.into()))?;
            let fill_req = FillRequest {
                round_id: round_id.clone(),
                mode: RoundMode::ChangeSweep,
                hub: config.hub_url.clone(),
                equal_sat: candidate.delta_sat,
                target_delta_sat: Some(candidate.delta_sat),
                podle,
            };

            let fill = match session.fill(&peer, &fill_req).await {
                Ok(resp) => resp,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "change_sweep fill request failed; trying next maker"
                    );
                    last_err = Some(err);
                    continue;
                }
            };
            let abort_token = fill.abort_token.clone();
            let abort_target = [(peer.clone(), abort_token)];

            let maker_out_addr = match validate_sweep_fill_response(
                &peer_label,
                &round_id,
                candidate.delta_sat,
                &offer,
                &fill,
                network,
            ) {
                Ok(addr) => addr,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "rejecting invalid change_sweep fill response"
                    );
                    abort_makers(session, &abort_target, &round_id, "invalid sweep fill response")
                        .await;
                    last_err = Some(err);
                    continue;
                }
            };

            if let Err(err) = self
                .verify_maker_inputs_onchain(&peer_label, &fill.inputs, &taker_owned_outpoints)
                .await
            {
                tracing::warn!(
                    maker = %peer_label,
                    %round_id,
                    %err,
                    "rejecting change_sweep fill with unverified on-chain maker inputs"
                );
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "unverified maker inputs",
                )
                .await;
                last_err = Some(err);
                continue;
            }

            let built = match build_zero_change_payjoin(
                PayJoinDirection::ChangeSweep,
                config.payment_sat,
                candidate.miner_fee_sat,
                &taker_refs,
                &config.recipient_address,
                &fill.inputs,
                &maker_out_addr,
                taker_licash_addr,
                fill.fee_sat,
            ) {
                Ok(b) => b,
                Err(err) => {
                    abort_makers(session, &abort_target, &round_id, "failed to build sweep PSBT")
                        .await;
                    last_err = Some(err.into());
                    continue;
                }
            };

            let hub_info = match self.wallet.hub_info(&config.hub_url).await {
                Ok(info) => info,
                Err(err) => {
                    abort_makers(session, &abort_target, &round_id, "hub info unavailable").await;
                    return Err(ChangeSweepError::BeforeSigning(err.into()));
                }
            };
            let Some(locks) = hub_info.locks.as_ref() else {
                abort_makers(session, &abort_target, &round_id, "hub does not support locks").await;
                return Err(ChangeSweepError::BeforeSigning(CoreError::Validation(format!(
                    "hub '{}' does not advertise chain lock terms",
                    config.hub_url
                ))));
            };

            let depth = config
                .min_depth
                .max(offer.min_depth)
                .max(locks.tx_depth());
            let requested_expiry = locks
                .height
                .saturating_add(config.lock_expiry_blocks.min(offer.max_expiry_blocks));
            let latest_expiry = match locks.latest_expiry(depth) {
                Ok(max) => max,
                Err(p) => {
                    abort_makers(session, &abort_target, &round_id, "invalid hub lock terms").await;
                    return Err(ChangeSweepError::BeforeSigning(CoreError::Validation(format!(
                        "hub '{}' advertised invalid lock terms: {p}",
                        config.hub_url
                    ))));
                }
            };
            let expiry = requested_expiry.min(latest_expiry);
            if expiry < locks.height.saturating_add(2) {
                let err = CoreError::Validation(format!(
                    "change_sweep expiry ({expiry}) leaves < 2 blocks above hub height ({}) for depth {depth}",
                    locks.height
                ));
                abort_makers(session, &abort_target, &round_id, "insufficient lock window").await;
                last_err = Some(err);
                continue;
            }

            let lock_req = SweepLockRequest {
                round_id: round_id.clone(),
                psbt_base64: psbt_to_base64(&built.psbt),
                taker_licash_address_hex: taker_licash_address_hex.clone(),
                min_depth: depth,
                expiry,
            };

            let lock_resp = match session.sweep_lock(&peer, &lock_req).await {
                Ok(resp) => resp,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "change_sweep sweep_lock failed; trying next maker"
                    );
                    abort_makers(session, &abort_target, &round_id, "sweep_lock failed").await;
                    last_err = Some(err);
                    continue;
                }
            };

            if lock_resp.round_id != round_id {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "sweep_lock round_id mismatch: expected '{round_id}', got '{}'",
                        lock_resp.round_id
                    ),
                };
                abort_makers(session, &abort_target, &round_id, "invalid sweep_lock round_id")
                    .await;
                last_err = Some(err);
                continue;
            }
            if lock_resp.min_depth != depth {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "sweep_lock min_depth ({}) != requested ({depth})",
                        lock_resp.min_depth
                    ),
                };
                abort_makers(session, &abort_target, &round_id, "invalid sweep_lock min_depth")
                    .await;
                last_err = Some(err);
                continue;
            }
            if lock_resp.expiry > expiry {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "sweep_lock expiry ({}) > requested ({expiry})",
                        lock_resp.expiry
                    ),
                };
                abort_makers(session, &abort_target, &round_id, "invalid sweep_lock expiry").await;
                last_err = Some(err);
                continue;
            }
            let handover_bytes = match hex::decode(&lock_resp.tx_handover_hex) {
                Ok(bytes) => bytes,
                Err(err) => {
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "invalid sweep_lock tx_handover_hex",
                    )
                    .await;
                    last_err = Some(err.into());
                    continue;
                }
            };

            // Prevent cross-hub TxHandover substitution BEFORE calling `accept_tx_lock`.
            let handed = match TxHandover::from_bytes(&handover_bytes) {
                Ok(h) => h,
                Err(err) => {
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "invalid sweep_lock tx_handover",
                    )
                    .await;
                    last_err = Some(CoreError::MakerError {
                        url: peer_label.clone(),
                        status: None,
                        message: format!("invalid sweep_lock TxHandover bytes: {err}"),
                    });
                    continue;
                }
            };
            if handed.hub.trim_end_matches('/') != target_hub {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "sweep_lock handover hub mismatch: expected '{target_hub}', got '{}'",
                        handed.hub.trim_end_matches('/')
                    ),
                };
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "sweep_lock handover hub mismatch",
                )
                .await;
                last_err = Some(err);
                continue;
            }

            let payout_msat = Msat::from_sat(built.payout_sat).ok_or_else(|| {
                ChangeSweepError::BeforeSigning(CoreError::Validation(
                    "change_sweep payout exceeds Msat range".into(),
                ))
            })?;
            let expected = TxExpected {
                txid: built.txid_bytes,
                amount: payout_msat,
                min_depth: depth,
                latest_expiry: lock_resp.expiry,
            };

            let owed = match self.wallet.accept_tx_lock(&handover_bytes, &expected).await {
                Ok(owed) => owed,
                Err(err) => {
                    let is_local = is_local_accept_tx_lock_error(&err);
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        is_local_error = is_local,
                        %err,
                        "taker rejected Maker's change_sweep tx-lock handover"
                    );
                    abort_makers(session, &abort_target, &round_id, "tx-lock handover rejected")
                        .await;
                    if is_local {
                        // Local wallet / contract / hub error will fail for every Maker on this
                        // hub; stop immediately instead of griefing remaining Makers.
                        return Err(ChangeSweepError::BeforeSigning(err.into()));
                    }
                    last_err = Some(err.into());
                    continue;
                }
            };

            if owed.hub.trim_end_matches('/') != target_hub {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "accepted tx-lock hub mismatch: expected '{target_hub}', got '{}'",
                        owed.hub.trim_end_matches('/')
                    ),
                };
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "accepted tx-lock hub mismatch",
                )
                .await;
                last_err = Some(err);
                continue;
            }
            if owed.depth != depth {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "accepted tx-lock depth mismatch: expected {depth}, got {}",
                        owed.depth
                    ),
                };
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "accepted tx-lock depth mismatch",
                )
                .await;
                last_err = Some(err);
                continue;
            }

            if self.skip_sweep_finalize_for_test.load(Ordering::SeqCst) {
                return Err(ChangeSweepError::AfterSigning(CoreError::Other(
                    "sweep finalize skipped for test".into(),
                )));
            }

            let taker_partial = self
                .btc
                .sign_psbt_inputs(&built.psbt, &taker_outpoints)
                .await
                .map_err(|e| ChangeSweepError::BeforeSigning(e.into()))?;

            // Persist the incoming sweep in `signing` state BEFORE transmitting our partial
            // signatures to the Maker so a crash/timeout mid-`sweep_finalize` keeps these UTXOs
            // reserved until the owed tx-lock settles.
            self.store
                .lock()
                .expect("TakerStore lock poisoned")
                .insert_incoming_sweep(&NewIncomingSweep {
                    round_id: &round_id,
                    hub_url: &config.hub_url,
                    txid: built.txid,
                    lock_id: &owed.id,
                    spent_outpoints: &taker_outpoints,
                })
                .map_err(ChangeSweepError::BeforeSigning)?;

            let fin_req = SweepFinalizeRequest {
                round_id: round_id.clone(),
                partial_psbt_base64: psbt_to_base64(&taker_partial),
            };
            let fin_resp = session
                .sweep_finalize(&peer, &fin_req)
                .await
                .map_err(ChangeSweepError::AfterSigning)?;

            if fin_resp.round_id != round_id {
                return Err(ChangeSweepError::AfterSigning(CoreError::MakerError {
                    url: peer_label,
                    status: None,
                    message: format!(
                        "sweep_finalize round_id mismatch: expected '{round_id}', got '{}'",
                        fin_resp.round_id
                    ),
                }));
            }
            let final_tx: Transaction = deserialize_hex(&fin_resp.tx_hex).map_err(|e| {
                ChangeSweepError::AfterSigning(CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!("invalid sweep_finalize tx_hex: {e}"),
                })
            })?;
            let actual_txid = final_tx.compute_txid();
            if actual_txid != built.txid || fin_resp.txid != built.txid.to_string() {
                return Err(ChangeSweepError::AfterSigning(CoreError::MakerError {
                    url: peer_label,
                    status: None,
                    message: format!(
                        "sweep_finalize txid mismatch: expected {}, got response '{}' / tx '{}'",
                        built.txid, fin_resp.txid, actual_txid
                    ),
                }));
            }
            verify_finalized_p2wpkh_tx(&final_tx, &built.psbt).map_err(|e| {
                ChangeSweepError::AfterSigning(CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!("invalid finalized sweep transaction: {e}"),
                })
            })?;

            // Best-effort local broadcast so Taker never relies solely on Maker propagation, while
            // still rejecting consensus/signature failures.
            match self.btc.broadcast(&final_tx).await {
                Ok(_) => {}
                Err(err) => {
                    let already_broadcast = match &err {
                        BtcError::DoubleSpend(_) => self
                            .btc
                            .get_txout(taker_outpoints[0])
                            .await
                            .map_err(|e| ChangeSweepError::AfterSigning(e.into()))?
                            .is_none(),
                        BtcError::Rpc { code, message } => {
                            let lower = message.to_ascii_lowercase();
                            *code == -27
                                || lower.contains("already in block chain")
                                || lower.contains("txn-already-known")
                                || lower.contains("txn-already-in-mempool")
                        }
                        _ => false,
                    };
                    if already_broadcast {
                        tracing::debug!(
                            %round_id,
                            txid = %built.txid,
                            %err,
                            "change_sweep final_tx already present in mempool or chain"
                        );
                    } else {
                        return Err(ChangeSweepError::AfterSigning(err.into()));
                    }
                }
            }

            self.store
                .lock()
                .expect("TakerStore lock poisoned")
                .mark_incoming_sweep_broadcast(&round_id)
                .map_err(ChangeSweepError::AfterSigning)?;

            tracing::info!(
                %round_id,
                txid = %built.txid,
                lock_id = %owed.id,
                maker_id = %offer.maker_id,
                payment_sat = config.payment_sat,
                delta_sat = candidate.delta_sat,
                offchain_payout_sat = built.payout_sat,
                miner_fee_sat = candidate.miner_fee_sat,
                "ZeroChange ChangeSweep PayJoin broadcast"
            );

            return Ok(PayJoinOutcome {
                round_id,
                direction: PayJoinDirection::ChangeSweep,
                txid: built.txid,
                tx_hex: fin_resp.tx_hex,
                lock_id: owed.id,
                lock_expiry: lock_resp.expiry,
                payment_sat: config.payment_sat,
                delta_sat: candidate.delta_sat,
                maker_fee_sat: fill.fee_sat,
                offchain_payout_sat: built.payout_sat,
                miner_fee_sat: candidate.miner_fee_sat,
                maker_id: offer.maker_id,
                maker_output_sat: built.maker_output_sat,
            });
        }

        Err(ChangeSweepError::BeforeSigning(
            last_err.unwrap_or(CoreError::InsufficientMakers {
                found: 0,
                required: 1,
            }),
        ))
    }

    async fn execute_top_up<S: RoundSession + 'static>(
        &self,
        session: &Arc<S>,
        config: &PayJoinConfig,
        conflict_fee_sat: u64,
        mut candidate: PayJoinCandidate<S::Peer>,
    ) -> Result<PayJoinOutcome, CoreError> {
        let primary_outpoint = candidate.taker_utxos[0].outpoint;
        let sk_opt = self.btc.secret_key_for_outpoint(primary_outpoint).await?;
        if sk_opt.is_none() {
            candidate.makers.retain(|entry| !entry.offer.require_podle);
            if candidate.makers.is_empty() {
                return Err(CoreError::Validation(format!(
                    "Bitcoin wallet cannot export secret keys for PoDLE (outpoint {primary_outpoint}), and no compatible pay_join makers accept --no-podle"
                )));
            }
        }

        let taker_outpoints: Vec<OutPoint> =
            candidate.taker_utxos.iter().map(|u| u.outpoint).collect();
        let mut taker_owned_outpoints: HashSet<OutPoint> = self
            .btc
            .list_unspent(0)
            .await?
            .into_iter()
            .map(|u| u.outpoint)
            .collect();
        taker_owned_outpoints.extend(taker_outpoints.iter().copied());

        let taker_refs: Vec<UtxoRef> = candidate
            .taker_utxos
            .iter()
            .map(wallet_utxo_to_ref)
            .collect();
        let network = self.btc.network();

        let mut last_err: Option<CoreError> = None;

        for maker in candidate.makers {
            let round_id = Uuid::new_v4().to_string();
            let peer = maker.peer;
            let peer_label = peer.to_string();
            let offer = maker.offer;

            let podle = sk_opt
                .map(|sk| PodleProof::create(&sk, primary_outpoint, &round_id))
                .transpose()?;
            let fill_req = FillRequest {
                round_id: round_id.clone(),
                mode: RoundMode::PayJoin,
                hub: config.hub_url.clone(),
                equal_sat: candidate.delta_sat,
                target_delta_sat: Some(candidate.delta_sat),
                podle,
            };

            let fill = match session.fill(&peer, &fill_req).await {
                Ok(resp) => resp,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "top_up fill request failed; trying next maker"
                    );
                    last_err = Some(err);
                    continue;
                }
            };
            let abort_token = fill.abort_token.clone();
            let abort_target = [(peer.clone(), abort_token.clone())];

            let contrib = match validate_topup_fill_response(
                &peer_label,
                &round_id,
                candidate.delta_sat,
                &offer,
                fill,
                network,
            ) {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "rejecting invalid top_up fill response"
                    );
                    abort_makers(session, &abort_target, &round_id, "invalid top_up fill response")
                        .await;
                    last_err = Some(err);
                    continue;
                }
            };

            if let Err(err) = self
                .verify_maker_inputs_onchain(&peer_label, &contrib.inputs, &taker_owned_outpoints)
                .await
            {
                tracing::warn!(
                    maker = %peer_label,
                    %round_id,
                    %err,
                    "rejecting top_up fill with unverified on-chain maker inputs"
                );
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "unverified maker inputs",
                )
                .await;
                last_err = Some(err);
                continue;
            }

            let built = match build_zero_change_payjoin(
                PayJoinDirection::TopUp,
                config.payment_sat,
                candidate.miner_fee_sat,
                &taker_refs,
                &config.recipient_address,
                &contrib.inputs,
                &contrib.equal_address,
                contrib.licash_address,
                contrib.fee_sat,
            ) {
                Ok(b) => b,
                Err(err) => {
                    abort_makers(session, &abort_target, &round_id, "failed to build top_up PSBT")
                        .await;
                    last_err = Some(err.into());
                    continue;
                }
            };

            let conflict_refund_addr = match self.btc.fresh_address().await {
                Ok(addr) => addr,
                Err(err) => {
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "taker conflict refund address error",
                    )
                    .await;
                    return Err(err.into());
                }
            };
            let conflict_tx = match self
                .build_and_sign_conflict_tx(&taker_refs[0], &conflict_refund_addr, conflict_fee_sat)
                .await
            {
                Ok(tx) => tx,
                Err(err) => {
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "failed to pre-sign conflict tx",
                    )
                    .await;
                    return Err(err);
                }
            };
            let conflict_txid = conflict_tx.compute_txid();
            let conflict_tx_hex = serialize_hex(&conflict_tx);

            let hub_info = match self.wallet.hub_info(&config.hub_url).await {
                Ok(info) => info,
                Err(err) => {
                    abort_makers(session, &abort_target, &round_id, "hub info unavailable").await;
                    return Err(err.into());
                }
            };
            let Some(locks) = hub_info.locks.as_ref() else {
                abort_makers(session, &abort_target, &round_id, "hub does not support locks").await;
                return Err(CoreError::Validation(format!(
                    "hub '{}' does not advertise chain lock terms",
                    config.hub_url
                )));
            };

            let depth = config
                .min_depth
                .max(offer.min_depth)
                .max(locks.tx_depth());
            // Never allow an untrusted Maker to shrink Taker's conflict-sighting window below
            // `config.lock_expiry_blocks`.
            let expiry = locks.height.saturating_add(config.lock_expiry_blocks);
            let latest_expiry = match locks.latest_expiry(depth) {
                Ok(max) => max,
                Err(p) => {
                    abort_makers(session, &abort_target, &round_id, "invalid hub lock terms").await;
                    return Err(CoreError::Validation(format!(
                        "hub '{}' advertised invalid lock terms: {p}",
                        config.hub_url
                    )));
                }
            };
            if expiry > latest_expiry {
                let err = CoreError::Validation(format!(
                    "computed top_up lock expiry ({expiry}) exceeds hub latest_expiry ({latest_expiry}) for depth {depth}"
                ));
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "lock expiry exceeds hub latest_expiry",
                )
                .await;
                last_err = Some(err);
                continue;
            }
            let terms = TxLockTerms {
                start: None,
                expiry: Some(expiry),
                depth: Some(depth),
            };

            // Persist the round in `Locking` state with the pre-signed conflict tx BEFORE calling
            // `Wallet::lock_tx` so even a crash mid-`lock_tx` is recoverable without keys.
            let persist_res = self
                .store
                .lock()
                .expect("TakerStore lock poisoned")
                .insert_locking_round(&NewTakerRound {
                    round_id: &round_id,
                    hub_url: &config.hub_url,
                    mode: RoundMode::PayJoin,
                    equal_sat: built.maker_output_sat,
                    coinjoin_txid: built.txid,
                    conflict_txid,
                    conflict_input: taker_outpoints[0],
                    spent_outpoints: &taker_outpoints,
                    conflict_tx_hex: &conflict_tx_hex,
                    lock_expiry: expiry,
                    min_depth: depth,
                });
            if let Err(err) = persist_res {
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "failed to persist taker recovery state",
                )
                .await;
                return Err(err);
            }

            let (lock, handovers) = match self
                .wallet
                .lock_tx(
                    &config.hub_url,
                    &[built.payee],
                    &built.unsigned_tx_bytes,
                    terms,
                )
                .await
            {
                Ok(res) => res,
                Err(err) => {
                    let err_msg = err.to_string();
                    match find_tx_lock_in_wallet(&self.wallet, built.txid) {
                        Ok(Some(existing)) => {
                            let store = self.store.lock().expect("TakerStore lock poisoned");
                            let _ = store.set_lock_info(&round_id, &existing.id, existing.expiry);
                            if matches!(existing.state, LockState::Abandoned(_)) {
                                let _ = store.mark_abandoned(&round_id, &err_msg);
                            } else {
                                let _ = store.record_error(&round_id, &err_msg);
                                tracing::error!(
                                    %round_id,
                                    lock_id = %existing.id,
                                    state = ?existing.state,
                                    %err,
                                    "top_up lock_tx returned error after recording lock in wallet; run `recover` to settle or conflict-refund"
                                );
                            }
                        }
                        _ => {
                            let _ = self
                                .store
                                .lock()
                                .expect("TakerStore lock poisoned")
                                .mark_abandoned(&round_id, &err_msg);
                        }
                    }
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "failed to create licash tx-lock",
                    )
                    .await;
                    return Err(err.into());
                }
            };

            // Immediately persist `lock_id` and transition to `Locked`.
            self.store
                .lock()
                .expect("TakerStore lock poisoned")
                .mark_locked(&round_id, &lock.id, lock.expiry)?;

            // From here on, ANY failure MUST broadcast the pre-signed conflict transaction so
            // the certified LiCash `tx-lock` refunds cleanly.
            if handovers.len() != 1 {
                let reason = format!(
                    "hub returned {} handovers for single top_up maker",
                    handovers.len()
                );
                return Err(self
                    .abort_payjoin_with_conflict(
                        session,
                        &abort_target[0],
                        &round_id,
                        &lock.id,
                        &conflict_tx,
                        reason,
                    )
                    .await);
            }

            let sign_req = SignRequest {
                round_id: round_id.clone(),
                psbt_base64: psbt_to_base64(&built.psbt),
                tx_handover_hex: hex::encode(handovers[0].to_bytes()),
                min_depth: depth,
                expiry: lock.expiry,
            };

            let sign_resp = match session.sign(&peer, &sign_req).await {
                Ok(resp) => resp,
                Err(err) => {
                    let reason = format!(
                        "maker '{}' ({peer_label}) failed to sign: {err}",
                        contrib.maker_id
                    );
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
            };

            let input_index_by_outpoint: HashMap<OutPoint, usize> = built
                .psbt
                .unsigned_tx
                .input
                .iter()
                .enumerate()
                .map(|(idx, txin)| (txin.previous_output, idx))
                .collect();

            let maker_partial = match validate_sign_response(
                &peer_label,
                &round_id,
                &built.psbt,
                &input_index_by_outpoint,
                &contrib,
                sign_resp,
            ) {
                Ok(partial) => partial,
                Err(err) => {
                    let reason = format!(
                        "maker '{}' ({peer_label}) returned invalid partial PSBT: {err}",
                        contrib.maker_id
                    );
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
            };

            let taker_partial = match self
                .btc
                .sign_psbt_inputs(&built.psbt, &taker_outpoints)
                .await
            {
                Ok(partial) => partial,
                Err(err) => {
                    let reason = format!("taker PSBT signing failed: {err}");
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
            };

            let final_tx =
                match merge_and_finalize_p2wpkh_psbt(&built.psbt, &[taker_partial, maker_partial]) {
                    Ok(tx) if tx.compute_txid() == built.txid => tx,
                    Ok(tx) => {
                        let reason = format!(
                            "finalized top_up txid mismatch: expected {}, got {}",
                            built.txid,
                            tx.compute_txid()
                        );
                        tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                        return Err(self
                            .abort_payjoin_with_conflict(
                                session,
                                &abort_target[0],
                                &round_id,
                                &lock.id,
                                &conflict_tx,
                                reason,
                            )
                            .await);
                    }
                    Err(err) => {
                        let reason = format!("PSBT finalization failed: {err}");
                        tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                        return Err(self
                            .abort_payjoin_with_conflict(
                                session,
                                &abort_target[0],
                                &round_id,
                                &lock.id,
                                &conflict_tx,
                                reason,
                            )
                            .await);
                    }
                };

            // Persist the finalized PayJoin transaction BEFORE calling broadcast.
            let final_tx_hex = serialize_hex(&final_tx);
            self.store
                .lock()
                .expect("TakerStore lock poisoned")
                .mark_finalized(&round_id, &final_tx_hex)?;

            let txid = match self.btc.broadcast(&final_tx).await {
                Ok(txid) => txid,
                Err(err) => {
                    let reason = format!("top_up payjoin broadcast failed: {err}");
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
            };

            self.store
                .lock()
                .expect("TakerStore lock poisoned")
                .mark_broadcast(&round_id)?;

            tracing::info!(
                %round_id,
                %txid,
                lock_id = %lock.id,
                maker_id = %offer.maker_id,
                payment_sat = config.payment_sat,
                delta_sat = candidate.delta_sat,
                offchain_payout_sat = built.payout_sat,
                miner_fee_sat = candidate.miner_fee_sat,
                "ZeroChange TopUp PayJoin broadcast"
            );

            return Ok(PayJoinOutcome {
                round_id,
                direction: PayJoinDirection::TopUp,
                txid,
                tx_hex: final_tx_hex,
                lock_id: lock.id,
                lock_expiry: lock.expiry,
                payment_sat: config.payment_sat,
                delta_sat: candidate.delta_sat,
                maker_fee_sat: contrib.fee_sat,
                offchain_payout_sat: built.payout_sat,
                miner_fee_sat: candidate.miner_fee_sat,
                maker_id: offer.maker_id,
                maker_output_sat: built.maker_output_sat,
            });
        }

        Err(last_err.unwrap_or(CoreError::InsufficientMakers {
            found: 0,
            required: 1,
        }))
    }

    async fn abort_payjoin_with_conflict<S: RoundSession + 'static>(
        &self,
        session: &Arc<S>,
        maker: &(S::Peer, String),
        round_id: &str,
        lock_id: &str,
        conflict_tx: &Transaction,
        reason: String,
    ) -> CoreError {
        match self
            .abort_with_presigned_conflict(
                session,
                std::slice::from_ref(maker),
                round_id,
                lock_id,
                conflict_tx,
                reason,
            )
            .await
        {
            Ok(CoinJoinOutcome::AbortedWithConflict {
                conflict_txid,
                reason,
                ..
            }) => CoreError::Other(format!(
                "top_up payjoin aborted with pre-signed conflict tx {conflict_txid} (lock {lock_id}): {reason}"
            )),
            Ok(_) => CoreError::Other(format!(
                "top_up payjoin aborted with pre-signed conflict tx (lock {lock_id})"
            )),
            Err(err) => err,
        }
    }

    async fn build_and_sign_conflict_tx(
        &self,
        conflict_input: &UtxoRef,
        refund_address: &Address,
        conflict_fee_sat: u64,
    ) -> Result<Transaction, CoreError> {
        let conflict_outpoint = conflict_input.to_outpoint()?;
        let conflict_psbt = build_conflict_tx(conflict_input, refund_address, conflict_fee_sat)?;
        let signed_conflict = self
            .btc
            .sign_psbt_inputs(&conflict_psbt, &[conflict_outpoint])
            .await?;
        Ok(merge_and_finalize_p2wpkh_psbt(
            &conflict_psbt,
            &[signed_conflict],
        )?)
    }

    async fn abort_with_presigned_conflict<S: RoundSession + 'static>(
        &self,
        session: &Arc<S>,
        makers: &[(S::Peer, String)],
        round_id: &str,
        lock_id: &str,
        conflict_tx: &Transaction,
        reason: String,
    ) -> Result<CoinJoinOutcome, CoreError> {
        abort_makers(session, makers, round_id, &reason).await;

        let conflict_txid = match self.btc.broadcast(conflict_tx).await {
            Ok(txid) => txid,
            Err(err) => {
                let err_msg = format!(
                    "conflict tx broadcast failed after '{reason}': {err} (run `recover` to retry)"
                );
                let _ = self
                    .store
                    .lock()
                    .expect("TakerStore lock poisoned")
                    .record_error(round_id, &err_msg);
                return Err(err.into());
            }
        };

        self.store
            .lock()
            .expect("TakerStore lock poisoned")
            .mark_conflict_broadcast(round_id, Some(&reason))?;

        Ok(CoinJoinOutcome::AbortedWithConflict {
            round_id: round_id.to_string(),
            lock_id: lock_id.to_string(),
            conflict_txid,
            reason,
        })
    }
}

fn find_tx_lock_in_wallet<T: Transport>(
    wallet: &Wallet<T>,
    coinjoin_txid: Txid,
) -> Result<Option<Lock>, CoreError> {
    let target = coinjoin_txid.to_byte_array();
    let locks = wallet.locks()?;
    Ok(locks.into_iter().find(|l| l.tx && l.hash == target))
}

fn decode_stored_tx(tx_hex: &str, label: &str) -> Result<Transaction, CoreError> {
    deserialize_hex(tx_hex).map_err(|e| {
        CoreError::Validation(format!(
            "failed to deserialize stored {label} transaction hex: {e}"
        ))
    })
}

async fn abort_makers<S: RoundSession + 'static>(
    session: &Arc<S>,
    makers: &[(S::Peer, String)],
    round_id: &str,
    reason: &str,
) {
    let mut join_set = JoinSet::new();
    for (peer, abort_token) in makers {
        let session = Arc::clone(session);
        let peer = peer.clone();
        let req = AbortRequest {
            round_id: round_id.to_string(),
            abort_token: abort_token.clone(),
            reason: reason.to_string(),
        };
        join_set.spawn(async move {
            if let Err(err) = session.abort(&peer, &req).await {
                tracing::debug!(maker = %peer, round_id = %req.round_id, %err, "best-effort abort request failed");
            }
        });
    }
    while join_set.join_next().await.is_some() {}
}

fn wallet_utxo_to_ref(utxo: &WalletUtxo) -> UtxoRef {
    UtxoRef {
        txid: utxo.outpoint.txid.to_string(),
        vout: utxo.outpoint.vout,
        amount_sat: utxo.amount_sat,
        script_pubkey_hex: hex::encode(utxo.script_pubkey.as_bytes()),
    }
}

fn validate_fill_response(
    url: &str,
    expected_round_id: &str,
    equal_sat: u64,
    offer: &MakerOffer,
    resp: MakerFillResponse,
    network: bitcoin::Network,
) -> Result<MakerContribution, CoreError> {
    if resp.round_id != expected_round_id {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "round_id mismatch: expected '{expected_round_id}', got '{}'",
                resp.round_id
            ),
        });
    }
    if resp.inputs.is_empty() {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: "maker returned zero inputs".into(),
        });
    }

    let sum_in: u64 = resp
        .inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.amount_sat))
        .ok_or_else(|| CoreError::Validation("maker input sum overflow".into()))?;
    if sum_in < equal_sat {
        return Err(CoreError::Validation(format!(
            "maker '{}' input sum ({sum_in}) < equal_sat ({equal_sat})",
            offer.maker_id
        )));
    }
    let expected_excess = sum_in - equal_sat;
    if resp.excess_sat != expected_excess {
        return Err(CoreError::Validation(format!(
            "maker '{}' excess mismatch: declared {}, expected {expected_excess}",
            offer.maker_id, resp.excess_sat
        )));
    }
    let advertised_fee = offer.fee_for(equal_sat);
    if resp.fee_sat > advertised_fee {
        return Err(CoreError::Validation(format!(
            "maker '{}' fee ({}) exceeds advertised fee ({advertised_fee})",
            offer.maker_id, resp.fee_sat
        )));
    }
    if resp.total_payout_sat() == 0 {
        return Err(CoreError::Validation(format!(
            "maker '{}' total payout must be > 0",
            offer.maker_id
        )));
    }

    let equal_address = Address::from_str(&resp.equal_address)
        .map_err(|e| CoreError::Address(format!("invalid maker equal_address: {e}")))?
        .require_network(network)
        .map_err(|e| CoreError::Address(format!("maker equal_address network mismatch: {e}")))?;
    let licash_address = resp.licash_address()?;

    Ok(MakerContribution {
        maker_id: offer.maker_id.clone(),
        inputs: resp.inputs,
        equal_address,
        licash_address,
        excess_sat: resp.excess_sat,
        fee_sat: resp.fee_sat,
    })
}

fn validate_sign_response(
    url: &str,
    expected_round_id: &str,
    base_psbt: &Psbt,
    input_index_by_outpoint: &HashMap<OutPoint, usize>,
    contrib: &MakerContribution,
    resp: SignResponse,
) -> Result<Psbt, CoreError> {
    if resp.round_id != expected_round_id {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "sign response round_id mismatch: expected '{expected_round_id}', got '{}'",
                resp.round_id
            ),
        });
    }

    let partial = psbt_from_base64(&resp.partial_psbt_base64)?;
    if partial.unsigned_tx != base_psbt.unsigned_tx {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: "partial PSBT unsigned_tx does not match round transaction".into(),
        });
    }
    if partial.inputs.len() != base_psbt.inputs.len() {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: "partial PSBT input count mismatch".into(),
        });
    }

    for utxo in &contrib.inputs {
        let op = utxo.to_outpoint()?;
        let Some(&idx) = input_index_by_outpoint.get(&op) else {
            return Err(CoreError::Validation(format!(
                "maker input {op} not found in base PSBT"
            )));
        };
        let psbt_in = &partial.inputs[idx];
        let has_sig = !psbt_in.partial_sigs.is_empty()
            || psbt_in
                .final_script_witness
                .as_ref()
                .is_some_and(|w| !w.is_empty());
        if !has_sig {
            return Err(CoreError::MakerError {
                url: url.to_string(),
                status: None,
                message: format!("maker did not sign input {idx} ({op})"),
            });
        }
    }

    Ok(partial)
}

#[derive(Debug)]
enum ChangeSweepError {
    /// Failed before Taker released any signature (safe to fall back to TopUp in `Auto` mode).
    BeforeSigning(CoreError),
    /// Failed after Taker signed or persisted an incoming sweep (must NOT fall back to TopUp).
    AfterSigning(CoreError),
}

fn is_local_accept_tx_lock_error(err: &licash_wallet::Error) -> bool {
    match err {
        licash_wallet::Error::Setup(_)
        | licash_wallet::Error::Storage(_)
        | licash_wallet::Error::Unavailable { .. }
        | licash_wallet::Error::UnknownHub(_)
        | licash_wallet::Error::Chain(_)
        | licash_wallet::Error::Disputed { .. }
        | licash_wallet::Error::ContractEndsSoon { .. }
        | licash_wallet::Error::Unprotected { .. } => true,
        licash_wallet::Error::Invalid(msg) => {
            let lower = msg.to_ascii_lowercase();
            (lower.contains("is unprotected at") && !lower.contains("is not of the chain"))
                || lower.contains("knows no contract")
                || lower.contains("no contract of graph")
        }
        _ => false,
    }
}

fn max_acceptable_sweep_depth(config_min_depth: u32) -> u32 {
    config_min_depth.max(6).saturating_add(12)
}

fn dummy_p2wpkh_script() -> ScriptBuf {
    let mut bytes = [0u8; 22];
    bytes[0] = 0x00;
    bytes[1] = 0x14;
    ScriptBuf::from_bytes(bytes.to_vec())
}

fn payjoin_tx_vbytes(num_taker_inputs: usize, recipient_script: &Script) -> u64 {
    let maker_p2wpkh = dummy_p2wpkh_script();
    estimate_p2wpkh_tx_vbytes_for_outputs(
        num_taker_inputs.saturating_add(1),
        &[recipient_script, maker_p2wpkh.as_script()],
    )
}

fn validate_explicit_payjoin_miner_fee(
    explicit_miner_fee_sat: Option<u64>,
    num_taker_inputs: usize,
    recipient_script: &Script,
) -> Result<(), CoreError> {
    if let Some(fee) = explicit_miner_fee_sat {
        let min_fee = payjoin_tx_vbytes(num_taker_inputs, recipient_script);
        if fee < min_fee {
            return Err(CoreError::Validation(format!(
                "miner_fee_sat ({fee}) is below 1 sat/vB minimum ({min_fee} sat) for {}-input PayJoin",
                num_taker_inputs.saturating_add(1)
            )));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn select_coinjoin_taker_inputs_and_fee(
    first_utxo: WalletUtxo,
    remaining_utxos: Vec<WalletUtxo>,
    sum_excess: u64,
    taker_output_sat: u64,
    explicit_miner_fee_sat: u64,
    dynamic_feerate_sat_per_vb: Option<u64>,
    maker_input_count: usize,
    maker_output_spks: &[ScriptBuf],
    taker_equal_spk: &Script,
    taker_change_spk: &Script,
) -> Result<(Vec<WalletUtxo>, u64), CoreError> {
    let mut base_scripts: Vec<&Script> = Vec::with_capacity(maker_output_spks.len() + 1);
    base_scripts.extend(maker_output_spks.iter().map(ScriptBuf::as_script));
    base_scripts.push(taker_equal_spk);

    let mut with_change_scripts: Vec<&Script> = Vec::with_capacity(base_scripts.len() + 1);
    with_change_scripts.extend(base_scripts.iter().copied());
    with_change_scripts.push(taker_change_spk);

    let min_change_sat = DUST_LIMIT_SAT.max(taker_change_spk.minimal_non_dust().to_sat());

    let resolve_fee_for_state =
        |selected_len: usize, sum_taker_in: u64| -> Result<Option<u64>, CoreError> {
            let available = sum_taker_in.saturating_add(sum_excess);
            match dynamic_feerate_sat_per_vb {
                None => {
                    let required = taker_output_sat
                        .checked_add(explicit_miner_fee_sat)
                        .ok_or_else(|| {
                            CoreError::Validation(
                                "taker_output_sat + miner_fee_sat overflow".into(),
                            )
                        })?;
                    if available >= required {
                        Ok(Some(explicit_miner_fee_sat))
                    } else {
                        Ok(None)
                    }
                }
                Some(feerate) => {
                    let total_inputs = maker_input_count.saturating_add(selected_len);
                    let fee_without_change = feerate.saturating_mul(
                        estimate_p2wpkh_tx_vbytes_for_outputs(total_inputs, &base_scripts),
                    );
                    let fee_with_change = feerate.saturating_mul(
                        estimate_p2wpkh_tx_vbytes_for_outputs(total_inputs, &with_change_scripts),
                    );
                    let req_with_change = taker_output_sat
                        .checked_add(fee_with_change)
                        .ok_or_else(|| {
                            CoreError::Validation(
                                "taker_output_sat + dynamic miner_fee_sat overflow".into(),
                            )
                        })?;
                    if available >= req_with_change {
                        // Either emits a change output at exact `fee_with_change` or absorbs
                        // sub-dust residual into a fee >= `fee_with_change` > `fee_without_change`.
                        return Ok(Some(fee_with_change));
                    }
                    let req_without_change = taker_output_sat
                        .checked_add(fee_without_change)
                        .ok_or_else(|| {
                            CoreError::Validation(
                                "taker_output_sat + dynamic miner_fee_sat overflow".into(),
                            )
                        })?;
                    if available >= req_without_change
                        && available - req_without_change < min_change_sat
                    {
                        // Residual is strictly below change dust, so no change output is emitted
                        // and `effective_miner_fee_sat >= fee_without_change`.
                        return Ok(Some(fee_without_change));
                    }
                    Ok(None)
                }
            }
        };

    let mut selected_taker = vec![first_utxo];
    let mut sum_taker_in = selected_taker[0].amount_sat;
    if let Some(fee) = resolve_fee_for_state(selected_taker.len(), sum_taker_in)? {
        return Ok((selected_taker, fee));
    }

    for utxo in remaining_utxos {
        sum_taker_in = sum_taker_in.saturating_add(utxo.amount_sat);
        selected_taker.push(utxo);
        if let Some(fee) = resolve_fee_for_state(selected_taker.len(), sum_taker_in)? {
            return Ok((selected_taker, fee));
        }
    }

    let final_min_fee = match dynamic_feerate_sat_per_vb {
        None => explicit_miner_fee_sat,
        Some(feerate) => {
            let total_inputs = maker_input_count.saturating_add(selected_taker.len());
            feerate.saturating_mul(estimate_p2wpkh_tx_vbytes_for_outputs(
                total_inputs,
                &with_change_scripts,
            ))
        }
    };
    let required_taker_side = taker_output_sat.saturating_add(final_min_fee);
    Err(CoreError::InsufficientLiquidity(format!(
        "taker inputs ({sum_taker_in} sat) + maker excess ({sum_excess} sat) < required ({required_taker_side} sat)"
    )))
}

#[derive(Debug, Clone)]
struct PayJoinCandidate<P> {
    taker_utxos: Vec<WalletUtxo>,
    miner_fee_sat: u64,
    delta_sat: u64,
    makers: Vec<PeerOffer<P>>,
}

#[derive(Debug, Clone)]
struct TopUpSelection<P> {
    candidate: PayJoinCandidate<P>,
    any_maker_capable_without_taker_balance: bool,
}

#[derive(Debug, Clone)]
enum SelectedPayJoinPlan<P> {
    ChangeSweep(PayJoinCandidate<P>),
    TopUp(PayJoinCandidate<P>),
}

fn payjoin_miner_fee_sat(
    explicit_miner_fee_sat: Option<u64>,
    payjoin_feerate_sat_per_vb: u64,
    num_taker_inputs: usize,
    recipient_script: &Script,
) -> u64 {
    explicit_miner_fee_sat.unwrap_or_else(|| {
        payjoin_feerate_sat_per_vb
            .saturating_mul(payjoin_tx_vbytes(num_taker_inputs, recipient_script))
    })
}

fn compatible_change_sweep_makers<P: Clone + Ord>(
    offers: &[PeerOffer<P>],
    delta_sat: u64,
    config_min_depth: u32,
) -> Vec<PeerOffer<P>> {
    let max_depth = max_acceptable_sweep_depth(config_min_depth);
    let mut compatible: Vec<PeerOffer<P>> = offers
        .iter()
        .filter(|entry| {
            if !entry.offer.modes.contains(&RoundMode::ChangeSweep) {
                return false;
            }
            if entry.offer.min_depth > max_depth || entry.offer.max_expiry_blocks < 2 {
                return false;
            }
            let fee = entry.offer.fee_for_delta(delta_sat);
            delta_sat > fee && entry.offer.max_ecash_spend_sat >= delta_sat - fee
        })
        .cloned()
        .collect();

    compatible.sort_by(|a, b| {
        a.offer
            .fee_for_delta(delta_sat)
            .cmp(&b.offer.fee_for_delta(delta_sat))
            .then_with(|| a.offer.maker_id.cmp(&b.offer.maker_id))
            .then_with(|| a.peer.cmp(&b.peer))
    });
    compatible
}

fn compatible_topup_makers<P: Clone + Ord>(
    offers: &[PeerOffer<P>],
    delta_sat: u64,
    available_ecash_sat: u64,
    lock_expiry_blocks: u32,
) -> (Vec<PeerOffer<P>>, bool) {
    let mut compatible = Vec::new();
    let mut any_maker_capable = false;

    for entry in offers {
        if !entry.offer.modes.contains(&RoundMode::PayJoin)
            || entry.offer.max_ecash_change_sat == 0
            || entry.offer.max_expiry_blocks < lock_expiry_blocks
        {
            continue;
        }
        let fee = entry.offer.fee_for_delta(delta_sat);
        let Some(total_payout) = delta_sat.checked_add(fee) else {
            continue;
        };
        if entry.offer.max_ecash_change_sat < total_payout {
            continue;
        }
        any_maker_capable = true;
        if available_ecash_sat >= total_payout {
            compatible.push(entry.clone());
        }
    }

    compatible.sort_by(|a, b| {
        a.offer
            .fee_for_delta(delta_sat)
            .cmp(&b.offer.fee_for_delta(delta_sat))
            .then_with(|| a.offer.maker_id.cmp(&b.offer.maker_id))
            .then_with(|| a.peer.cmp(&b.peer))
    });
    (compatible, any_maker_capable)
}

#[allow(clippy::too_many_arguments)]
fn select_change_sweep_candidate<P: Clone + Ord>(
    payment_sat: u64,
    explicit_miner_fee_sat: Option<u64>,
    payjoin_feerate_sat_per_vb: u64,
    recipient_script: &Script,
    config_min_depth: u32,
    utxos: &[WalletUtxo],
    offers: &[PeerOffer<P>],
) -> Option<PayJoinCandidate<P>> {
    let m1 = payjoin_miner_fee_sat(
        explicit_miner_fee_sat,
        payjoin_feerate_sat_per_vb,
        1,
        recipient_script,
    );
    let mut fallback: Option<PayJoinCandidate<P>> = None;
    let req1_opt = payment_sat.checked_add(m1);

    if let Some(req1) = req1_opt {
        let mut singles: Vec<&WalletUtxo> = utxos.iter().filter(|u| u.amount_sat > req1).collect();
        singles.sort_by(|a, b| {
            a.amount_sat
                .cmp(&b.amount_sat)
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });

        for utxo in singles {
            let delta_sat = utxo.amount_sat - req1;
            let makers = compatible_change_sweep_makers(offers, delta_sat, config_min_depth);
            let candidate = PayJoinCandidate {
                taker_utxos: vec![utxo.clone()],
                miner_fee_sat: m1,
                delta_sat,
                makers,
            };
            if !candidate.makers.is_empty() {
                return Some(candidate);
            }
            if fallback.is_none() {
                fallback = Some(candidate);
            }
        }
    }

    // No single UTXO yielded a compatible ChangeSweep maker; try multi-input accumulation
    // (largest UTXOs first), excluding UTXOs that individually already exceeded `req1` (their
    // delta_sat already exceeded all Makers' `max_ecash_spend_sat`, and adding inputs only grows
    // delta_sat) so smaller UTXOs can combine cleanly.
    let mut desc: Vec<&WalletUtxo> = match req1_opt {
        Some(req1) => utxos.iter().filter(|u| u.amount_sat <= req1).collect(),
        None => utxos.iter().collect(),
    };
    desc.sort_by(|a, b| {
        b.amount_sat
            .cmp(&a.amount_sat)
            .then_with(|| a.outpoint.cmp(&b.outpoint))
    });

    let mut selected: Vec<WalletUtxo> = Vec::with_capacity(desc.len());
    let mut sum: u64 = 0;
    for utxo in desc {
        sum = sum.saturating_add(utxo.amount_sat);
        selected.push(utxo.clone());
        if selected.len() < 2 {
            continue;
        }
        let m_k = payjoin_miner_fee_sat(
            explicit_miner_fee_sat,
            payjoin_feerate_sat_per_vb,
            selected.len(),
            recipient_script,
        );
        let Some(req_k) = payment_sat.checked_add(m_k) else {
            continue;
        };
        if sum > req_k {
            let delta_sat = sum - req_k;
            let makers = compatible_change_sweep_makers(offers, delta_sat, config_min_depth);
            let candidate = PayJoinCandidate {
                taker_utxos: selected.clone(),
                miner_fee_sat: m_k,
                delta_sat,
                makers,
            };
            if !candidate.makers.is_empty() {
                return Some(candidate);
            }
            if fallback.is_none() {
                fallback = Some(candidate);
            }
        }
    }

    fallback
}

#[allow(clippy::too_many_arguments)]
fn select_top_up_candidate<P: Clone + Ord>(
    payment_sat: u64,
    explicit_miner_fee_sat: Option<u64>,
    payjoin_feerate_sat_per_vb: u64,
    conflict_fee_sat: u64,
    available_ecash_sat: u64,
    recipient_script: &Script,
    lock_expiry_blocks: u32,
    utxos: &[WalletUtxo],
    offers: &[PeerOffer<P>],
) -> Option<TopUpSelection<P>> {
    let min_conflict_utxo = conflict_fee_sat.saturating_add(DUST_LIMIT_SAT);
    let m1 = payjoin_miner_fee_sat(
        explicit_miner_fee_sat,
        payjoin_feerate_sat_per_vb,
        1,
        recipient_script,
    );
    let req1 = payment_sat.checked_add(m1)?;

    // Prefer the largest single UTXO with `conflict_fee + dust < amount < payment + m1`
    // to minimize off-chain ecash delta while keeping `taker_inputs[0]` conflict-capable.
    let mut primary_candidates: Vec<&WalletUtxo> = utxos
        .iter()
        .filter(|u| u.amount_sat > min_conflict_utxo && u.amount_sat < req1)
        .collect();
    primary_candidates.sort_by(|a, b| {
        b.amount_sat
            .cmp(&a.amount_sat)
            .then_with(|| a.outpoint.cmp(&b.outpoint))
    });
    let first = (*primary_candidates.first()?).clone();

    let mut selected = vec![first.clone()];
    let mut sum = first.amount_sat;
    let mut miner_fee_sat = m1;
    let mut delta_sat = req1 - sum;

    let (mut makers, mut any_maker_capable) =
        compatible_topup_makers(offers, delta_sat, available_ecash_sat, lock_expiry_blocks);

    if makers.is_empty() {
        // Greedily add additional UTXOs (largest first) while staying strictly below
        // `payment_sat + m_next` and strictly reducing `delta_sat`.
        let mut remaining: Vec<&WalletUtxo> = utxos
            .iter()
            .filter(|u| u.outpoint != first.outpoint)
            .collect();
        remaining.sort_by(|a, b| {
            b.amount_sat
                .cmp(&a.amount_sat)
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });

        for utxo in remaining {
            let next_k = selected.len().saturating_add(1);
            let m_next = payjoin_miner_fee_sat(
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                next_k,
                recipient_script,
            );
            let Some(req_next) = payment_sat.checked_add(m_next) else {
                continue;
            };
            let Some(new_sum) = sum.checked_add(utxo.amount_sat) else {
                continue;
            };
            if new_sum < req_next {
                let new_delta = req_next - new_sum;
                if new_delta < delta_sat {
                    selected.push(utxo.clone());
                    sum = new_sum;
                    miner_fee_sat = m_next;
                    delta_sat = new_delta;
                    let (next_makers, next_capable) = compatible_topup_makers(
                        offers,
                        delta_sat,
                        available_ecash_sat,
                        lock_expiry_blocks,
                    );
                    makers = next_makers;
                    any_maker_capable = any_maker_capable || next_capable;
                    if !makers.is_empty() {
                        break;
                    }
                }
            }
        }
    }

    Some(TopUpSelection {
        candidate: PayJoinCandidate {
            taker_utxos: selected,
            miner_fee_sat,
            delta_sat,
            makers,
        },
        any_maker_capable_without_taker_balance: any_maker_capable,
    })
}

#[allow(clippy::too_many_arguments)]
fn select_payjoin_plan<P: Clone + Ord>(
    preference: PayJoinDirectionPreference,
    payment_sat: u64,
    explicit_miner_fee_sat: Option<u64>,
    payjoin_feerate_sat_per_vb: u64,
    conflict_fee_sat: u64,
    available_ecash_sat: u64,
    recipient_script: &Script,
    lock_expiry_blocks: u32,
    config_min_depth: u32,
    utxos: &[WalletUtxo],
    offers: &[PeerOffer<P>],
) -> Result<SelectedPayJoinPlan<P>, CoreError> {
    match preference {
        PayJoinDirectionPreference::ChangeSweep => {
            let Some(candidate) = select_change_sweep_candidate(
                payment_sat,
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                recipient_script,
                config_min_depth,
                utxos,
                offers,
            ) else {
                return Err(CoreError::InsufficientLiquidity(format!(
                    "taker UTXOs cannot exceed payment_sat ({payment_sat}) + miner fee for change_sweep"
                )));
            };
            if candidate.makers.is_empty() {
                return Err(CoreError::InsufficientMakers {
                    found: 0,
                    required: 1,
                });
            }
            Ok(SelectedPayJoinPlan::ChangeSweep(candidate))
        }
        PayJoinDirectionPreference::TopUp => {
            let Some(selection) = select_top_up_candidate(
                payment_sat,
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                conflict_fee_sat,
                available_ecash_sat,
                recipient_script,
                lock_expiry_blocks,
                utxos,
                offers,
            ) else {
                return Err(CoreError::InsufficientLiquidity(format!(
                    "no eligible taker P2WPKH UTXO between conflict_fee + dust ({} sat) and payment_sat ({payment_sat}) + miner fee for top_up",
                    conflict_fee_sat.saturating_add(DUST_LIMIT_SAT)
                )));
            };
            if selection.candidate.makers.is_empty() {
                if selection.any_maker_capable_without_taker_balance {
                    return Err(CoreError::InsufficientLiquidity(format!(
                        "insufficient taker LiCash balance ({available_ecash_sat} sat) to cover top_up delta ({} sat) + maker fee",
                        selection.candidate.delta_sat
                    )));
                }
                return Err(CoreError::InsufficientMakers {
                    found: 0,
                    required: 1,
                });
            }
            Ok(SelectedPayJoinPlan::TopUp(selection.candidate))
        }
        PayJoinDirectionPreference::Auto => {
            let sweep = select_change_sweep_candidate(
                payment_sat,
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                recipient_script,
                config_min_depth,
                utxos,
                offers,
            );
            if let Some(candidate) = sweep.as_ref().filter(|c| !c.makers.is_empty()) {
                return Ok(SelectedPayJoinPlan::ChangeSweep(candidate.clone()));
            }

            let topup = select_top_up_candidate(
                payment_sat,
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                conflict_fee_sat,
                available_ecash_sat,
                recipient_script,
                lock_expiry_blocks,
                utxos,
                offers,
            );
            if let Some(selection) = topup.as_ref().filter(|s| !s.candidate.makers.is_empty()) {
                return Ok(SelectedPayJoinPlan::TopUp(selection.candidate.clone()));
            }

            if let Some(selection) = topup {
                if selection.any_maker_capable_without_taker_balance {
                    return Err(CoreError::InsufficientLiquidity(format!(
                        "no compatible change_sweep maker found, and taker LiCash balance ({available_ecash_sat} sat) is insufficient for top_up delta ({} sat) + maker fee",
                        selection.candidate.delta_sat
                    )));
                }
                return Err(CoreError::InsufficientMakers {
                    found: 0,
                    required: 1,
                });
            }
            if sweep.is_some() {
                return Err(CoreError::InsufficientMakers {
                    found: 0,
                    required: 1,
                });
            }
            Err(CoreError::InsufficientLiquidity(format!(
                "taker UTXOs cannot execute either change_sweep or top_up for payment_sat ({payment_sat})"
            )))
        }
    }
}

fn validate_sweep_fill_response(
    url: &str,
    expected_round_id: &str,
    delta_sat: u64,
    offer: &MakerOffer,
    resp: &MakerFillResponse,
    network: bitcoin::Network,
) -> Result<Address, CoreError> {
    if resp.round_id != expected_round_id {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "round_id mismatch: expected '{expected_round_id}', got '{}'",
                resp.round_id
            ),
        });
    }
    if resp.inputs.len() != 1 {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "maker must return exactly 1 input for change_sweep, got {}",
                resp.inputs.len()
            ),
        });
    }

    let sum_maker_in: u64 = resp
        .inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.amount_sat))
        .ok_or_else(|| CoreError::Validation("maker input sum overflow".into()))?;

    if resp.excess_sat != delta_sat {
        return Err(CoreError::Validation(format!(
            "maker '{}' change_sweep delta mismatch: declared {}, expected {delta_sat}",
            offer.maker_id, resp.excess_sat
        )));
    }
    let advertised_fee = offer.fee_for_delta(delta_sat);
    if resp.fee_sat > advertised_fee {
        return Err(CoreError::Validation(format!(
            "maker '{}' fee ({}) exceeds advertised fee ({advertised_fee})",
            offer.maker_id, resp.fee_sat
        )));
    }
    if delta_sat <= resp.fee_sat {
        return Err(CoreError::Validation(format!(
            "maker '{}' change_sweep fee ({}) must be < delta_sat ({delta_sat})",
            offer.maker_id, resp.fee_sat
        )));
    }

    let expected_maker_out = sum_maker_in
        .checked_add(delta_sat)
        .ok_or_else(|| CoreError::Validation("maker output sum overflow".into()))?;
    if let Some(declared_out) = resp.maker_output_sat {
        if declared_out != expected_maker_out {
            return Err(CoreError::Validation(format!(
                "maker '{}' maker_output_sat mismatch: declared {declared_out}, expected {expected_maker_out}",
                offer.maker_id
            )));
        }
    }

    Address::from_str(&resp.equal_address)
        .map_err(|e| CoreError::Address(format!("invalid maker equal_address: {e}")))?
        .require_network(network)
        .map_err(|e| CoreError::Address(format!("maker equal_address network mismatch: {e}")))
}

fn validate_topup_fill_response(
    url: &str,
    expected_round_id: &str,
    delta_sat: u64,
    offer: &MakerOffer,
    resp: MakerFillResponse,
    network: bitcoin::Network,
) -> Result<MakerContribution, CoreError> {
    if resp.round_id != expected_round_id {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "round_id mismatch: expected '{expected_round_id}', got '{}'",
                resp.round_id
            ),
        });
    }
    if resp.inputs.len() != 1 {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "maker must return exactly 1 input for top_up, got {}",
                resp.inputs.len()
            ),
        });
    }

    let sum_maker_in: u64 = resp
        .inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.amount_sat))
        .ok_or_else(|| CoreError::Validation("maker input sum overflow".into()))?;
    let min_maker_in = delta_sat
        .checked_add(DUST_LIMIT_SAT)
        .ok_or_else(|| CoreError::Validation("delta_sat + dust overflow".into()))?;
    if sum_maker_in < min_maker_in {
        return Err(CoreError::Validation(format!(
            "maker '{}' input sum ({sum_maker_in}) < delta_sat + dust ({min_maker_in})",
            offer.maker_id
        )));
    }
    if resp.excess_sat != delta_sat {
        return Err(CoreError::Validation(format!(
            "maker '{}' top_up delta mismatch: declared {}, expected {delta_sat}",
            offer.maker_id, resp.excess_sat
        )));
    }
    let advertised_fee = offer.fee_for_delta(delta_sat);
    if resp.fee_sat > advertised_fee {
        return Err(CoreError::Validation(format!(
            "maker '{}' fee ({}) exceeds advertised fee ({advertised_fee})",
            offer.maker_id, resp.fee_sat
        )));
    }

    let expected_maker_out = sum_maker_in - delta_sat;
    if let Some(declared_out) = resp.maker_output_sat {
        if declared_out != expected_maker_out {
            return Err(CoreError::Validation(format!(
                "maker '{}' maker_output_sat mismatch: declared {declared_out}, expected {expected_maker_out}",
                offer.maker_id
            )));
        }
    }

    let equal_address = Address::from_str(&resp.equal_address)
        .map_err(|e| CoreError::Address(format!("invalid maker equal_address: {e}")))?
        .require_network(network)
        .map_err(|e| CoreError::Address(format!("maker equal_address network mismatch: {e}")))?;
    let licash_address = resp.licash_address()?;

    Ok(MakerContribution {
        maker_id: offer.maker_id.clone(),
        inputs: resp.inputs,
        equal_address,
        licash_address,
        excess_sat: resp.excess_sat,
        fee_sat: resp.fee_sat,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Network, ScriptBuf};
    use licash::address::OwnerKeys;

    fn sample_p2wpkh_script(byte: u8) -> ScriptBuf {
        let mut bytes = vec![0x00, 0x14];
        bytes.extend_from_slice(&[byte; 20]);
        ScriptBuf::from_bytes(bytes)
    }

    fn make_utxo(id: u8, amount_sat: u64) -> WalletUtxo {
        WalletUtxo {
            outpoint: OutPoint::new(Txid::from_byte_array([id; 32]), 0),
            amount_sat,
            script_pubkey: sample_p2wpkh_script(id),
            confirmations: 6,
            pubkey: None,
        }
    }

    fn make_offer(
        maker_id: &str,
        modes: Vec<RoundMode>,
        fee_base_sat: u64,
        fee_ppm: u64,
        max_ecash_change_sat: u64,
        max_ecash_spend_sat: u64,
    ) -> PeerOffer<String> {
        PeerOffer {
            peer: format!("http://{maker_id}.local"),
            offer: MakerOffer {
                network: "regtest".into(),
                hub: "https://hub.example".into(),
                maker_id: maker_id.into(),
                min_equal_sat: 10_000,
                max_equal_sat: 10_000_000,
                max_ecash_change_sat,
                max_ecash_spend_sat,
                fee_base_sat,
                fee_ppm,
                min_depth: 1,
                max_expiry_blocks: 60,
                min_confirmations: 1,
                modes,
                require_podle: true,
            },
            created_at: None,
        }
    }

    #[test]
    fn payjoin_direction_preference_serde_snake_case() {
        assert_eq!(
            serde_json::to_string(&PayJoinDirectionPreference::Auto).unwrap(),
            "\"auto\""
        );
        assert_eq!(
            serde_json::to_string(&PayJoinDirectionPreference::ChangeSweep).unwrap(),
            "\"change_sweep\""
        );
        assert_eq!(
            serde_json::to_string(&PayJoinDirectionPreference::TopUp).unwrap(),
            "\"top_up\""
        );
        assert_eq!(
            serde_json::from_str::<PayJoinDirectionPreference>("\"auto\"").unwrap(),
            PayJoinDirectionPreference::Auto
        );
        assert_eq!(
            serde_json::from_str::<PayJoinDirectionPreference>("\"change_sweep\"").unwrap(),
            PayJoinDirectionPreference::ChangeSweep
        );
        assert_eq!(
            serde_json::from_str::<PayJoinDirectionPreference>("\"top_up\"").unwrap(),
            PayJoinDirectionPreference::TopUp
        );
    }

    #[test]
    fn change_sweep_prefers_smallest_single_utxo_and_sorts_makers_by_fee() {
        let utxos = vec![
            make_utxo(1, 500_000),
            make_utxo(2, 120_000),
            make_utxo(3, 40_000),
        ];
        let offers = vec![
            make_offer(
                "maker-expensive",
                vec![RoundMode::ChangeSweep],
                1_000,
                500,
                500_000,
                500_000,
            ),
            make_offer(
                "maker-cheap",
                vec![RoundMode::ChangeSweep],
                200,
                100,
                500_000,
                500_000,
            ),
            make_offer(
                "maker-no-sweep",
                vec![RoundMode::PayJoin],
                50,
                0,
                500_000,
                500_000,
            ),
        ];

        // Dynamic fee with 5 sat/vB for 2 inputs, 2 outputs.
        let feerate = 5;
        let recipient_spk = sample_p2wpkh_script(99);
        let expected_fee = feerate * estimate_p2wpkh_tx_vbytes(2, 2);
        let plan = select_payjoin_plan(
            PayJoinDirectionPreference::Auto,
            50_000,
            None,
            feerate,
            500,
            0,
            recipient_spk.as_script(),
            30,
            1,
            &utxos,
            &offers,
        )
        .expect("should select change_sweep");

        match plan {
            SelectedPayJoinPlan::ChangeSweep(c) => {
                assert_eq!(c.taker_utxos.len(), 1);
                assert_eq!(c.taker_utxos[0].amount_sat, 120_000);
                assert_eq!(c.miner_fee_sat, expected_fee);
                assert_eq!(c.delta_sat, 120_000 - 50_000 - expected_fee);
                assert_eq!(c.makers.len(), 2);
                assert_eq!(c.makers[0].offer.maker_id, "maker-cheap");
                assert_eq!(c.makers[1].offer.maker_id, "maker-expensive");
            }
            other => panic!("expected ChangeSweep, got {other:?}"),
        }
    }

    #[test]
    fn change_sweep_accumulates_largest_utxos_when_no_single_exceeds_payment() {
        let utxos = vec![
            make_utxo(1, 30_000),
            make_utxo(2, 45_000),
            make_utxo(3, 10_000),
        ];
        let offers = vec![make_offer(
            "maker-1",
            vec![RoundMode::ChangeSweep],
            200,
            0,
            0,
            100_000,
        )];

        let feerate = 2;
        let recipient_spk = sample_p2wpkh_script(99);
        let expected_fee = feerate * estimate_p2wpkh_tx_vbytes(3, 2);
        let plan = select_payjoin_plan(
            PayJoinDirectionPreference::ChangeSweep,
            60_000,
            None,
            feerate,
            500,
            0,
            recipient_spk.as_script(),
            30,
            1,
            &utxos,
            &offers,
        )
        .expect("should accumulate two largest UTXOs");

        match plan {
            SelectedPayJoinPlan::ChangeSweep(c) => {
                assert_eq!(c.taker_utxos.len(), 2);
                assert_eq!(c.taker_utxos[0].amount_sat, 45_000);
                assert_eq!(c.taker_utxos[1].amount_sat, 30_000);
                assert_eq!(c.miner_fee_sat, expected_fee);
                assert_eq!(c.delta_sat, 75_000 - 60_000 - expected_fee);
            }
            other => panic!("expected ChangeSweep, got {other:?}"),
        }
    }

    #[test]
    fn top_up_prefers_largest_single_utxo_and_greedily_accumulates_when_ecash_tight() {
        let utxos = vec![
            make_utxo(1, 45_000),
            make_utxo(2, 35_000),
            make_utxo(3, 20_000),
        ];
        let offers = vec![make_offer(
            "maker-topup",
            vec![RoundMode::PayJoin],
            300,
            0,
            100_000,
            0,
        )];
        let recipient_spk = sample_p2wpkh_script(99);

        // Plenty of ecash: picks largest single UTXO (45_000) to minimize delta.
        let plan = select_payjoin_plan(
            PayJoinDirectionPreference::TopUp,
            100_000,
            Some(500),
            1,
            300,
            80_000,
            recipient_spk.as_script(),
            30,
            1,
            &utxos,
            &offers,
        )
        .expect("single-input top_up");
        match plan {
            SelectedPayJoinPlan::TopUp(c) => {
                assert_eq!(c.taker_utxos.len(), 1);
                assert_eq!(c.taker_utxos[0].amount_sat, 45_000);
                assert_eq!(c.delta_sat, 55_500);
            }
            other => panic!("expected TopUp, got {other:?}"),
        }

        // Tight ecash (25_000): 45_000 alone leaves delta 55_500 > 25_000, so adds 35_000 ->
        // sum 80_000 < 100_500, delta 20_500, total payout 20_800 <= 25_000!
        let plan = select_payjoin_plan(
            PayJoinDirectionPreference::Auto,
            100_000,
            Some(500),
            1,
            300,
            25_000,
            recipient_spk.as_script(),
            30,
            1,
            &utxos,
            &offers,
        )
        .expect("multi-input top_up");
        match plan {
            SelectedPayJoinPlan::TopUp(c) => {
                assert_eq!(c.taker_utxos.len(), 2);
                assert_eq!(c.taker_utxos[0].amount_sat, 45_000);
                assert_eq!(c.taker_utxos[1].amount_sat, 35_000);
                assert_eq!(c.delta_sat, 20_500);
            }
            other => panic!("expected TopUp, got {other:?}"),
        }
    }

    #[test]
    fn top_up_rejects_conflict_incapable_utxo_and_reports_insufficient_ecash() {
        let offers = vec![make_offer(
            "maker-topup",
            vec![RoundMode::PayJoin],
            300,
            0,
            100_000,
            0,
        )];
        let recipient_spk = sample_p2wpkh_script(99);

        // UTXO <= conflict_fee (500) + dust (546) cannot fund conflict tx.
        let tiny_utxos = vec![make_utxo(1, 1_046)];
        let err = select_payjoin_plan(
            PayJoinDirectionPreference::TopUp,
            10_000,
            Some(400),
            1,
            500,
            50_000,
            recipient_spk.as_script(),
            30,
            1,
            &tiny_utxos,
            &offers,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::InsufficientLiquidity(_)));

        // Valid UTXO, capable maker, but Taker has 0 ecash -> InsufficientLiquidity.
        let valid_utxos = vec![make_utxo(2, 40_000)];
        let err = select_payjoin_plan(
            PayJoinDirectionPreference::Auto,
            60_000,
            Some(500),
            1,
            500,
            0,
            recipient_spk.as_script(),
            30,
            1,
            &valid_utxos,
            &offers,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::InsufficientLiquidity(_)));
    }

    #[test]
    fn validate_sweep_and_topup_fill_responses() {
        let offer = make_offer(
            "m1",
            vec![RoundMode::PayJoin, RoundMode::ChangeSweep],
            500,
            1_000,
            500_000,
            500_000,
        )
        .offer;
        let owner = OwnerKeys::from_seed(&[42u8; 32]).unwrap();
        let addr_hex = hex::encode(owner.address().to_bytes());
        let regtest_addr = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string();
        let utxo = UtxoRef {
            txid: "11".repeat(32),
            vout: 0,
            amount_sat: 100_000,
            script_pubkey_hex: hex::encode(sample_p2wpkh_script(1).as_bytes()),
        };

        // Valid ChangeSweep fill
        let delta = 25_000;
        let fee = offer.fee_for_delta(delta);
        let sweep_fill = MakerFillResponse {
            round_id: "r1".into(),
            inputs: vec![utxo.clone()],
            equal_address: regtest_addr.clone(),
            maker_output_sat: Some(125_000),
            licash_address_hex: addr_hex.clone(),
            excess_sat: delta,
            fee_sat: fee,
            abort_token: "tok".into(),
        };
        assert!(validate_sweep_fill_response(
            "http://m1",
            "r1",
            delta,
            &offer,
            &sweep_fill,
            Network::Regtest
        )
        .is_ok());

        // Mismatched maker_output_sat rejected
        let mut bad_sweep = sweep_fill.clone();
        bad_sweep.maker_output_sat = Some(124_999);
        assert!(validate_sweep_fill_response(
            "http://m1",
            "r1",
            delta,
            &offer,
            &bad_sweep,
            Network::Regtest
        )
        .is_err());

        // Excessive fee rejected
        let mut bad_fee = sweep_fill.clone();
        bad_fee.fee_sat = fee + 1;
        assert!(validate_sweep_fill_response(
            "http://m1",
            "r1",
            delta,
            &offer,
            &bad_fee,
            Network::Regtest
        )
        .is_err());

        // Valid TopUp fill
        let topup_fill = MakerFillResponse {
            round_id: "r2".into(),
            inputs: vec![utxo.clone()],
            equal_address: regtest_addr,
            maker_output_sat: Some(75_000),
            licash_address_hex: addr_hex,
            excess_sat: delta,
            fee_sat: fee,
            abort_token: "tok".into(),
        };
        let contrib = validate_topup_fill_response(
            "http://m1",
            "r2",
            delta,
            &offer,
            topup_fill.clone(),
            Network::Regtest,
        )
        .expect("valid topup fill");
        assert_eq!(contrib.excess_sat, delta);
        assert_eq!(contrib.fee_sat, fee);

        // TopUp fill with maker input < delta + dust rejected
        let mut too_small = topup_fill.clone();
        too_small.inputs[0].amount_sat = delta + DUST_LIMIT_SAT - 1;
        too_small.maker_output_sat = Some(DUST_LIMIT_SAT - 1);
        assert!(validate_topup_fill_response(
            "http://m1",
            "r2",
            delta,
            &offer,
            too_small,
            Network::Regtest
        )
        .is_err());

        // Multi-input Maker fills must be rejected for both ChangeSweep and TopUp.
        let mut two_in_sweep = sweep_fill.clone();
        two_in_sweep.inputs.push(utxo.clone());
        two_in_sweep.maker_output_sat = Some(225_000);
        assert!(validate_sweep_fill_response(
            "http://m1",
            "r1",
            delta,
            &offer,
            &two_in_sweep,
            Network::Regtest
        )
        .is_err());

        let mut two_in_topup = topup_fill;
        two_in_topup.inputs.push(utxo);
        two_in_topup.maker_output_sat = Some(175_000);
        assert!(validate_topup_fill_response(
            "http://m1",
            "r2",
            delta,
            &offer,
            two_in_topup,
            Network::Regtest
        )
        .is_err());
    }

    #[test]
    fn topup_filters_short_max_expiry_and_sweep_caps_min_depth() {
        let mut short_expiry = make_offer(
            "maker-short",
            vec![RoundMode::PayJoin],
            200,
            0,
            500_000,
            0,
        );
        short_expiry.offer.max_expiry_blocks = 10;
        let mut good_expiry = make_offer(
            "maker-good",
            vec![RoundMode::PayJoin],
            300,
            0,
            500_000,
            0,
        );
        good_expiry.offer.max_expiry_blocks = 30;

        let (makers, capable) = compatible_topup_makers(
            &[short_expiry, good_expiry],
            20_000,
            100_000,
            20,
        );
        assert!(capable);
        assert_eq!(makers.len(), 1);
        assert_eq!(makers[0].offer.maker_id, "maker-good");

        // ChangeSweep rejects excessive min_depth (500-block freeze attack) and max_expiry_blocks < 2.
        let mut freeze_maker = make_offer(
            "maker-freeze",
            vec![RoundMode::ChangeSweep],
            100,
            0,
            0,
            500_000,
        );
        freeze_maker.offer.min_depth = 500;
        let mut tiny_expiry_maker = make_offer(
            "maker-tiny-exp",
            vec![RoundMode::ChangeSweep],
            100,
            0,
            0,
            500_000,
        );
        tiny_expiry_maker.offer.max_expiry_blocks = 1;
        let mut ok_sweep = make_offer(
            "maker-ok",
            vec![RoundMode::ChangeSweep],
            200,
            0,
            0,
            500_000,
        );
        ok_sweep.offer.min_depth = 6;

        let sweep_makers = compatible_change_sweep_makers(
            &[freeze_maker, tiny_expiry_maker, ok_sweep],
            20_000,
            1,
        );
        assert_eq!(sweep_makers.len(), 1);
        assert_eq!(sweep_makers[0].offer.maker_id, "maker-ok");
    }

    #[test]
    fn change_sweep_multi_utxo_fallback_skips_oversized_single_utxo() {
        // Large 1_000_000 sat UTXO individually exceeds payment + fee with delta ~940_000,
        // which exceeds Maker's 50_000 max_ecash_spend_sat. Smaller UTXOs (45_000 + 30_000)
        // must combine cleanly to produce delta ~14_500 <= 50_000!
        let utxos = vec![
            make_utxo(1, 1_000_000),
            make_utxo(2, 45_000),
            make_utxo(3, 30_000),
        ];
        let offers = vec![make_offer(
            "maker-capped",
            vec![RoundMode::ChangeSweep],
            200,
            0,
            0,
            50_000,
        )];
        let recipient_spk = sample_p2wpkh_script(99);
        let plan = select_payjoin_plan(
            PayJoinDirectionPreference::ChangeSweep,
            60_000,
            None,
            2,
            500,
            0,
            recipient_spk.as_script(),
            30,
            1,
            &utxos,
            &offers,
        )
        .expect("should combine smaller UTXOs instead of sticking to oversized UTXO");

        match plan {
            SelectedPayJoinPlan::ChangeSweep(c) => {
                assert_eq!(c.taker_utxos.len(), 2);
                assert_eq!(c.taker_utxos[0].amount_sat, 45_000);
                assert_eq!(c.taker_utxos[1].amount_sat, 30_000);
                assert_eq!(c.makers.len(), 1);
            }
            other => panic!("expected ChangeSweep, got {other:?}"),
        }
    }

    #[test]
    fn script_aware_payjoin_vbytes_and_min_fee_floor() {
        let p2wpkh = sample_p2wpkh_script(1);
        let mut p2tr_bytes = vec![0x51, 0x20];
        p2tr_bytes.extend_from_slice(&[0xaa; 32]);
        let p2tr = ScriptBuf::from_bytes(p2tr_bytes);

        let vbytes_p2wpkh = payjoin_tx_vbytes(1, p2wpkh.as_script());
        let vbytes_p2tr = payjoin_tx_vbytes(1, p2tr.as_script());
        assert_eq!(vbytes_p2wpkh, estimate_p2wpkh_tx_vbytes(2, 2));
        assert_eq!(vbytes_p2tr, vbytes_p2wpkh + 12);

        // Explicit miner fee below 1 sat/vB for P2TR is rejected; exact floor is accepted.
        assert!(validate_explicit_payjoin_miner_fee(
            Some(vbytes_p2tr - 1),
            1,
            p2tr.as_script()
        )
        .is_err());
        assert!(validate_explicit_payjoin_miner_fee(
            Some(vbytes_p2tr),
            1,
            p2tr.as_script()
        )
        .is_ok());
    }

    #[test]
    fn dynamic_coinjoin_fee_accounts_for_all_inputs_and_outputs() {
        let maker_spks = vec![
            sample_p2wpkh_script(10),
            sample_p2wpkh_script(11),
            sample_p2wpkh_script(12),
        ];
        let taker_eq = sample_p2wpkh_script(20);
        let taker_chg = sample_p2wpkh_script(21);
        let feerate = 5;

        // 3 maker inputs + 1 taker input = 4 inputs, 5 outputs (with change).
        let expected_fee = feerate * estimate_p2wpkh_tx_vbytes(4, 5);
        let (selected, fee) = select_coinjoin_taker_inputs_and_fee(
            make_utxo(1, 200_000),
            vec![make_utxo(2, 50_000)],
            10_000,
            100_000,
            0,
            Some(feerate),
            3,
            &maker_spks,
            taker_eq.as_script(),
            taker_chg.as_script(),
        )
        .expect("dynamic fee with change");
        assert_eq!(selected.len(), 1);
        assert_eq!(fee, expected_fee);

        // When first UTXO covers payment + 1-input fee WITHOUT change only by falling short,
        // selecting a second UTXO recomputes the 5-input dynamic fee cleanly.
        let expected_fee_5in = feerate * estimate_p2wpkh_tx_vbytes(5, 5);
        let (selected2, fee2) = select_coinjoin_taker_inputs_and_fee(
            make_utxo(1, 90_000),
            vec![make_utxo(2, 50_000)],
            5_000,
            100_000,
            0,
            Some(feerate),
            3,
            &maker_spks,
            taker_eq.as_script(),
            taker_chg.as_script(),
        )
        .expect("dynamic fee with 2 taker inputs");
        assert_eq!(selected2.len(), 2);
        assert_eq!(fee2, expected_fee_5in);
    }

    #[test]
    fn local_accept_tx_lock_error_classification() {
        assert!(is_local_accept_tx_lock_error(
            &licash_wallet::Error::UnknownHub("https://hub".into())
        ));
        assert!(is_local_accept_tx_lock_error(
            &licash_wallet::Error::Chain("no chain".into())
        ));
        assert!(is_local_accept_tx_lock_error(
            &licash_wallet::Error::Invalid(
                "the transaction lock is unprotected at https://hub: no contract of graph 20 or later protects notes there".into()
            )
        ));
        // Maker-specific defects must NOT short-circuit other Makers.
        assert!(!is_local_accept_tx_lock_error(
            &licash_wallet::Error::Invalid("the transaction lock pays 1 sat, not the 2 sat expected".into())
        ));
        assert!(!is_local_accept_tx_lock_error(
            &licash_wallet::Error::Invalid(
                "the transaction lock is unprotected at https://hub: its checkpoint, block 100, is not of the chain".into()
            )
        ));
    }
}
