//! JSON output DTOs and human-readable formatting helpers for `zerochange-taker`.

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::Txid;
use licash_api::Settled;
use licash_wallet::{LockState, TxOwed};
use serde::Serialize;
use zerochange_cli::truncate_id;
use zerochange_core::{CoinJoinOutcome, PersistedTakerRound, RecoveredRound};
use zerochange_proto::{MakerOffer, RoundMode};

#[derive(Debug, Serialize)]
pub(crate) struct OfferEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) npub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) created_at: Option<u64>,
    pub(crate) offer: MakerOffer,
}

#[derive(Debug, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum OutcomeJson {
    Broadcast {
        round_id: String,
        txid: String,
        tx_hex: String,
        lock_id: String,
        makers_paid: Vec<MakerPaidJson>,
        taker_change_sat: Option<u64>,
        effective_miner_fee_sat: u64,
    },
    WithheldForTest {
        round_id: String,
        txid: String,
        lock_id: String,
        expiry: u32,
        depth: u32,
    },
    AbortedWithConflict {
        round_id: String,
        lock_id: String,
        conflict_txid: String,
        reason: String,
    },
}

#[derive(Debug, Serialize)]
pub(crate) struct MakerPaidJson {
    pub(crate) maker_id: String,
    pub(crate) payout_sat: u64,
}

impl From<&CoinJoinOutcome> for OutcomeJson {
    fn from(outcome: &CoinJoinOutcome) -> Self {
        match outcome {
            CoinJoinOutcome::Broadcast {
                round_id,
                txid,
                tx,
                lock_id,
                makers_paid,
                taker_change_sat,
                effective_miner_fee_sat,
            } => Self::Broadcast {
                round_id: round_id.clone(),
                txid: txid.to_string(),
                tx_hex: serialize_hex(tx),
                lock_id: lock_id.clone(),
                makers_paid: makers_paid
                    .iter()
                    .map(|(maker_id, payout_sat)| MakerPaidJson {
                        maker_id: maker_id.clone(),
                        payout_sat: *payout_sat,
                    })
                    .collect(),
                taker_change_sat: *taker_change_sat,
                effective_miner_fee_sat: *effective_miner_fee_sat,
            },
            CoinJoinOutcome::WithheldForTest {
                round_id,
                txid,
                lock_id,
                expiry,
                depth,
            } => Self::WithheldForTest {
                round_id: round_id.clone(),
                txid: txid.to_string(),
                lock_id: lock_id.clone(),
                expiry: *expiry,
                depth: *depth,
            },
            CoinJoinOutcome::AbortedWithConflict {
                round_id,
                lock_id,
                conflict_txid,
                reason,
            } => Self::AbortedWithConflict {
                round_id: round_id.clone(),
                lock_id: lock_id.clone(),
                conflict_txid: conflict_txid.to_string(),
                reason: reason.clone(),
            },
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusJson {
    pub(crate) address_hex: String,
    pub(crate) network: String,
    pub(crate) balances: Vec<BalanceJson>,
    pub(crate) locks: Vec<LockJson>,
    pub(crate) owed_tx_locks: Vec<OwedTxLockJson>,
    pub(crate) taker_rounds: Vec<TakerRoundJson>,
}

#[derive(Debug, Serialize)]
pub(crate) struct TakerRoundJson {
    pub(crate) round_id: String,
    pub(crate) hub_url: String,
    pub(crate) mode: RoundMode,
    pub(crate) equal_sat: u64,
    pub(crate) coinjoin_txid: String,
    pub(crate) conflict_txid: String,
    pub(crate) lock_id: Option<String>,
    pub(crate) lock_expiry: u32,
    pub(crate) min_depth: u32,
    pub(crate) state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) last_error: Option<String>,
}

impl From<&PersistedTakerRound> for TakerRoundJson {
    fn from(r: &PersistedTakerRound) -> Self {
        Self {
            round_id: r.round_id.clone(),
            hub_url: r.hub_url.clone(),
            mode: r.mode,
            equal_sat: r.equal_sat,
            coinjoin_txid: r.coinjoin_txid.to_string(),
            conflict_txid: r.conflict_txid.to_string(),
            lock_id: r.lock_id.clone(),
            lock_expiry: r.lock_expiry,
            min_depth: r.min_depth,
            state: r.state.as_str().to_string(),
            last_error: r.last_error.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct BalanceJson {
    pub(crate) hub: String,
    pub(crate) available_msat: u64,
    pub(crate) pending_msat: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct LockJson {
    pub(crate) id: String,
    pub(crate) hub: String,
    pub(crate) tx_lock: bool,
    pub(crate) amount_msat: u64,
    pub(crate) fee_msat: u64,
    pub(crate) expiry: u32,
    pub(crate) state: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct OwedTxLockJson {
    pub(crate) id: String,
    pub(crate) hub: String,
    pub(crate) txid: String,
    pub(crate) amount_msat: u64,
    pub(crate) start: u32,
    pub(crate) expiry: u32,
    pub(crate) depth: u32,
    pub(crate) settled: Option<String>,
}

impl From<&TxOwed> for OwedTxLockJson {
    fn from(o: &TxOwed) -> Self {
        Self {
            id: o.id.clone(),
            hub: o.hub.clone(),
            txid: Txid::from_byte_array(o.txid).to_string(),
            amount_msat: o.amount.msat(),
            start: o.start,
            expiry: o.expiry,
            depth: o.depth,
            settled: o.settled.map(format_settled),
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct RecoverJson {
    pub(crate) recovered_rounds: Vec<RecoveredRound>,
    pub(crate) settled_owed_locks: Vec<OwedTxLockJson>,
}

pub(crate) fn format_modes(modes: &[RoundMode]) -> String {
    modes
        .iter()
        .map(|m| match m {
            RoundMode::CoinJoin => "coinjoin",
            RoundMode::PayJoin => "payjoin",
            RoundMode::ChangeSweep => "change_sweep",
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn format_lock_state(state: &LockState) -> String {
    match state {
        LockState::Requested => "requested".to_string(),
        LockState::Locked => "locked".to_string(),
        LockState::Paid(secret) => format!("paid({})", truncate_id(&hex::encode(secret), 16)),
        LockState::Refunded => "refunded".to_string(),
        LockState::Abandoned(reason) => format!("abandoned({reason})"),
        other => format!("{other:?}"),
    }
}

pub(crate) fn format_settled(settled: Settled) -> String {
    match settled {
        Settled::Pay => "pay".to_string(),
        Settled::Refund => "refund".to_string(),
    }
}
