//! Transport-agnostic ZeroChange Taker CoinJoin / PayJoin orchestrator over LiCash `tx-lock`s,
//! with SQLite crash-recovery persistence for pre-signed conflict and finalized transactions.

mod coinjoin;
mod payjoin;
mod recovery;
mod store;

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use bitcoin::{Address, OutPoint, Transaction, Txid};
use licash_wallet::{Transport, Wallet};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use zerochange_btc::{BitcoinBackend, WalletUtxo};
use zerochange_proto::{
    build_conflict_tx, merge_and_finalize_p2wpkh_psbt, AbortRequest, PayJoinDirection, RoundMode,
    UtxoRef,
};

use crate::transport::RoundSession;
use crate::CoreError;

pub use store::{
    IncomingSweepState, PersistedIncomingSweep, PersistedTakerRound, TakerRoundState, TakerStore,
};

/// Maximum maker inputs accepted in a single CoinJoin `MakerFillResponse` (prevents RPC DoS).
pub(super) const MAX_MAKER_INPUTS_PER_FILL: usize = 64;

/// Minimum blocks before `lock_expiry` at which Taker recovery RBF-broadcasts its pre-signed
/// conflict transaction if the CoinJoin/PayJoin is still unconfirmed.
pub(super) const RECOVERY_EXPIRY_SAFETY_MARGIN_BLOCKS: u32 = 2;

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
    pub(super) wallet: Arc<Wallet<T>>,
    pub(super) btc: Arc<B>,
    pub(super) store: Mutex<TakerStore>,
    pub(super) skip_sweep_finalize_for_test: AtomicBool,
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

    pub(super) fn lock_store(&self) -> Result<MutexGuard<'_, TakerStore>, CoreError> {
        self.store
            .lock()
            .map_err(|_| CoreError::Other("TakerStore lock poisoned".into()))
    }

    /// Test hook: when enabled, [`TakerClient::run_payjoin`] in [`PayJoinDirection::ChangeSweep`]
    /// returns an error immediately after accepting the Maker's outgoing `tx-lock` without sending
    /// `SweepFinalizeRequest`, enabling E2E tests of Maker conflict-tx recovery.
    pub fn set_skip_sweep_finalize_for_test(&self, skip: bool) {
        self.skip_sweep_finalize_for_test
            .store(skip, Ordering::SeqCst);
    }

    /// Lists all non-terminal persisted incoming Change-Sweep records, ordered oldest-first.
    pub fn active_incoming_sweeps(&self) -> Result<Vec<PersistedIncomingSweep>, CoreError> {
        self.lock_store()?.active_incoming_sweeps()
    }

    /// Lists all persisted Taker rounds (active and terminal), ordered newest-first.
    pub fn list_rounds(&self) -> Result<Vec<PersistedTakerRound>, CoreError> {
        self.lock_store()?.list_rounds()
    }

    /// Lists all non-terminal persisted Taker rounds, ordered oldest-first.
    pub fn active_rounds(&self) -> Result<Vec<PersistedTakerRound>, CoreError> {
        self.lock_store()?.active_rounds()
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

    pub(super) async fn verify_maker_inputs_onchain(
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

    pub(super) async fn build_and_sign_conflict_tx(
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

pub(super) fn wallet_utxo_to_ref(utxo: &WalletUtxo) -> UtxoRef {
    UtxoRef {
        txid: utxo.outpoint.txid.to_string(),
        vout: utxo.outpoint.vout,
        amount_sat: utxo.amount_sat,
        script_pubkey_hex: hex::encode(utxo.script_pubkey.as_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::coinjoin::select_coinjoin_taker_inputs_and_fee;
    use super::payjoin::{
        compatible_change_sweep_makers, compatible_topup_makers, is_local_accept_tx_lock_error,
        payjoin_tx_vbytes, select_payjoin_plan, validate_explicit_payjoin_miner_fee,
        validate_sweep_fill_response, validate_topup_fill_response, SelectedPayJoinPlan,
    };
    use super::*;
    use crate::transport::PeerOffer;
    use bitcoin::hashes::Hash as _;
    use bitcoin::{Network, ScriptBuf};
    use licash::address::OwnerKeys;
    use zerochange_proto::{
        estimate_p2wpkh_tx_vbytes, MakerFillResponse, MakerOffer, DUST_LIMIT_SAT,
    };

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
        let mut short_expiry =
            make_offer("maker-short", vec![RoundMode::PayJoin], 200, 0, 500_000, 0);
        short_expiry.offer.max_expiry_blocks = 10;
        let mut good_expiry =
            make_offer("maker-good", vec![RoundMode::PayJoin], 300, 0, 500_000, 0);
        good_expiry.offer.max_expiry_blocks = 30;

        let (makers, capable) =
            compatible_topup_makers(&[short_expiry, good_expiry], 20_000, 100_000, 20);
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
        let mut ok_sweep = make_offer("maker-ok", vec![RoundMode::ChangeSweep], 200, 0, 0, 500_000);
        ok_sweep.offer.min_depth = 6;

        let sweep_makers =
            compatible_change_sweep_makers(&[freeze_maker, tiny_expiry_maker, ok_sweep], 20_000, 1);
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
        assert!(
            validate_explicit_payjoin_miner_fee(Some(vbytes_p2tr - 1), 1, p2tr.as_script())
                .is_err()
        );
        assert!(
            validate_explicit_payjoin_miner_fee(Some(vbytes_p2tr), 1, p2tr.as_script()).is_ok()
        );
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
        assert!(is_local_accept_tx_lock_error(&licash_wallet::Error::Chain(
            "no chain".into()
        )));
        assert!(is_local_accept_tx_lock_error(
            &licash_wallet::Error::Invalid(
                "the transaction lock is unprotected at https://hub: no contract of graph 20 or later protects notes there".into()
            )
        ));
        // Maker-specific defects must NOT short-circuit other Makers.
        assert!(!is_local_accept_tx_lock_error(
            &licash_wallet::Error::Invalid(
                "the transaction lock pays 1 sat, not the 2 sat expected".into()
            )
        ));
        assert!(!is_local_accept_tx_lock_error(
            &licash_wallet::Error::Invalid(
                "the transaction lock is unprotected at https://hub: its checkpoint, block 100, is not of the chain".into()
            )
        ));
    }
}
