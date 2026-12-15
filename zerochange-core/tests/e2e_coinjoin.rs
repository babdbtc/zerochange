//! Full cryptographic end-to-end tests for ZeroChange CoinJoin & PayJoin over real
//! `licash_hub::Hub`, `licash_wallet::Wallet`, `SimChain`, `SimWallet`, and localhost `axum` HTTP.

mod common;

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::PsbtSighashType;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::EcdsaSighashType;
use bitcoin::{Address, Amount, Network, OutPoint, Psbt, Transaction, TxOut, Txid};
use licash::spend::ChainProfile;
use licash_api::Settled;
use licash_wallet::{LockState, Msat, TxLockTerms};
use reqwest::StatusCode;
use tokio::net::TcpListener;
use zerochange_btc::{
    BdkWallet, BitcoinWallet, BoxFuture, BtcError, ChainSource, ChainTip, SimChain, SimWallet,
    SplitBackend,
};
use zerochange_core::taker::IncomingSweepState;
use zerochange_core::{
    CoinJoinOutcome, CoreError, HeadroomContext, HeadroomProvider, HttpTransport, MakerConfig,
    MakerService, OutgoingSweepAction, OutgoingSweepState, PayJoinConfig,
    PayJoinDirectionPreference, RecoveryAction, RoundConfig, TakerClient, TakerRoundState,
};
use zerochange_proto::{
    build_changeless_coinjoin, build_zero_change_payjoin, estimate_p2wpkh_psbt_vbytes,
    estimate_p2wpkh_tx_vbytes, psbt_from_base64, psbt_to_base64, AbortRequest, AbortResponse,
    FillRequest, MakerContribution, MakerFillResponse, MakerOffer, PayJoinDirection, PodleProof,
    RoundMode, SignRequest, SweepFinalizeRequest, SweepFinalizeResponse, SweepLockRequest,
    SweepLockResponse, TakerContribution, UtxoRef,
};

use common::{
    create_licash_wallet, default_maker_config, held_ecash, InProcessHub, InProcessTransport,
    TestWallet, HUB_URL,
};

struct RunningMaker {
    service: Arc<MakerService<InProcessTransport, SimWallet>>,
    url: String,
    licash: TestWallet,
    btc: Arc<SimWallet>,
}

async fn spawn_maker(
    hub: &Arc<InProcessHub>,
    sim_chain: &SimChain,
    seed: u8,
    config: MakerConfig,
    funding_sat: u64,
) -> RunningMaker {
    let btc = Arc::new(sim_chain.new_wallet(&config.maker_id));
    sim_chain.fund(&btc, funding_sat).expect("fund maker");
    hub.sync_from_sim(sim_chain);

    let licash = create_licash_wallet(hub, seed, Some(sim_chain)).await;
    let service = Arc::new(
        MakerService::open(licash.wallet.clone(), btc.clone(), config).expect("MakerService::open"),
    );
    let router = service.clone().router();

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind localhost");
    let addr = listener.local_addr().expect("local_addr");
    let url = format!("http://{addr}");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("axum serve");
    });

    RunningMaker {
        service,
        url,
        licash,
        btc,
    }
}

#[tokio::test]
async fn changeless_coinjoin_3_makers_happy_path() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // Fund Taker on-chain and with LiCash ecash notes.
    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 1, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    // Start 3 Makers with arbitrary UTXO sizes (all above equal_sat = 5_000_000).
    let maker_funds = [5_082_000u64, 5_140_000u64, 5_035_000u64];
    let mut makers = Vec::new();
    for (idx, &amount) in maker_funds.iter().enumerate() {
        let id = format!("maker-{}", idx + 1);
        let cfg = default_maker_config(&id);
        makers.push(spawn_maker(&hub, &sim, (idx + 10) as u8, cfg, amount).await);
    }

    let equal_sat = 5_000_000u64;
    let miner_fee_sat = 2_000u64;
    let depth = 1u32;

    let transport = HttpTransport::direct(makers.iter().map(|m| m.url.clone()).collect())
        .expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());
    let outcome = taker
        .run_round(
            &transport,
            &RoundConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::CoinJoin,
                equal_sat,
                payment_sat: None,
                miner_fee_sat,
                conflict_fee_sat: 1_000,
                min_makers: 3,
                lock_expiry_blocks: 40,
                min_depth: depth,
                min_confirmations: 1,
                recipient_address: None,
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect("run_round happy path");

    let (txid, tx, lock_id, makers_paid, taker_change_sat) = match outcome {
        CoinJoinOutcome::Broadcast {
            txid,
            tx,
            lock_id,
            makers_paid,
            taker_change_sat,
            ..
        } => (txid, tx, lock_id, makers_paid, taker_change_sat),
        other => panic!("expected Broadcast outcome, got {other:?}"),
    };

    // Verify changeless structure: 4 equal outputs + 1 taker change output (ZERO maker change outputs!).
    assert_eq!(
        tx.output.len(),
        5,
        "expected 4 equal + 1 taker change outputs"
    );
    let equal_count = tx
        .output
        .iter()
        .filter(|o| o.value == Amount::from_sat(equal_sat))
        .count();
    assert_eq!(equal_count, 4, "expected 4 equal outputs");

    let expected_taker_change = (5_500_000 + 82_000 + 140_000 + 35_000) - equal_sat - miner_fee_sat;
    assert_eq!(taker_change_sat, Some(expected_taker_change));
    let change_count = tx
        .output
        .iter()
        .filter(|o| o.value == Amount::from_sat(expected_taker_change))
        .count();
    assert_eq!(change_count, 1, "expected exactly 1 taker change output");

    // Mine 1 block to confirm X + `depth` blocks to bury it, then sync hub.
    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    let paid_map: HashMap<String, u64> = makers_paid.into_iter().collect();

    // Verify all 3 makers settle as Pay with exact (excess_i + fee_i) in real LiCash notes.
    for (maker, &fund_sat) in makers.iter().zip(&maker_funds) {
        let excess = fund_sat - equal_sat;
        let fee = maker.service.offer().fee_for(equal_sat);
        let expected_payout = excess + fee;
        assert_eq!(
            paid_map.get(&maker.service.config().maker_id),
            Some(&expected_payout)
        );

        let settled = maker
            .service
            .poll_settlements()
            .await
            .expect("poll_settlements");
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].settled, Some(Settled::Pay));
        assert_eq!(
            held_ecash(&maker.licash.wallet),
            Msat::sats(expected_payout)
        );
        assert_eq!(
            maker.service.available_headroom_sat(),
            maker.service.config().max_ecash_change_sat - expected_payout
        );
    }

    // Verify Taker's lock is Paid(txid).
    let taker_lock = taker_licash
        .wallet
        .follow_lock(&lock_id)
        .await
        .expect("follow_lock");
    assert_eq!(taker_lock.state, LockState::Paid(txid.to_byte_array()));
}

#[tokio::test]
async fn flaky_maker_abort_triggers_conflict_and_tx_lock_refund() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 21, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let mut cfg1 = default_maker_config("maker-1");
    let mut cfg2 = default_maker_config("maker-2");
    let mut cfg3 = default_maker_config("maker-3-flaky");
    cfg1.fee_base_sat = 400;
    cfg2.fee_base_sat = 500;
    cfg3.fee_base_sat = 600;
    cfg3.refuse_signing_for_test = true;

    let makers = [
        spawn_maker(&hub, &sim, 22, cfg1, 5_050_000).await,
        spawn_maker(&hub, &sim, 23, cfg2, 5_070_000).await,
        spawn_maker(&hub, &sim, 24, cfg3, 5_090_000).await,
    ];

    let depth = 1u32;
    let transport = HttpTransport::direct(makers.iter().map(|m| m.url.clone()).collect())
        .expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());
    let outcome = taker
        .run_round(
            &transport,
            &RoundConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::CoinJoin,
                equal_sat: 5_000_000,
                payment_sat: None,
                miner_fee_sat: 2_000,
                conflict_fee_sat: 1_500,
                min_makers: 3,
                lock_expiry_blocks: 40,
                min_depth: depth,
                min_confirmations: 1,
                recipient_address: None,
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect("run_round should return AbortedWithConflict");

    let lock_id = match outcome {
        CoinJoinOutcome::AbortedWithConflict {
            lock_id,
            conflict_txid,
            reason,
            ..
        } => {
            assert!(
                reason.contains("503") || reason.contains("maker-3-flaky"),
                "unexpected abort reason: {reason}"
            );
            assert_eq!(sim.mempool_len(), 1, "conflict tx must be in mempool");
            let _ = conflict_txid;
            lock_id
        }
        other => panic!("expected AbortedWithConflict, got {other:?}"),
    };

    // Mine conflict tx + burial depth and sync hub.
    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    // Taker's tx-lock must refund.
    let taker_lock = taker_licash
        .wallet
        .follow_lock(&lock_id)
        .await
        .expect("follow_lock");
    assert_eq!(taker_lock.state, LockState::Refunded);

    // Every maker receives 0 ecash notes and clears its pending lock headroom.
    for maker in &makers {
        let settled = maker
            .service
            .poll_settlements()
            .await
            .expect("poll_settlements");
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].settled, Some(Settled::Refund));
        assert_eq!(held_ecash(&maker.licash.wallet), Msat::ZERO);
        assert_eq!(
            maker.service.available_headroom_sat(),
            maker.service.config().max_ecash_change_sat
        );
    }
}

#[tokio::test]
async fn taker_withholding_pays_makers_by_default_at_expiry() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 31, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let maker_funds = [5_045_000u64, 5_095_000u64];
    let makers = [
        spawn_maker(
            &hub,
            &sim,
            32,
            default_maker_config("maker-1"),
            maker_funds[0],
        )
        .await,
        spawn_maker(
            &hub,
            &sim,
            33,
            default_maker_config("maker-2"),
            maker_funds[1],
        )
        .await,
    ];

    let equal_sat = 5_000_000u64;
    let transport = HttpTransport::direct(makers.iter().map(|m| m.url.clone()).collect())
        .expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());
    let outcome = taker
        .run_round(
            &transport,
            &RoundConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::CoinJoin,
                equal_sat,
                payment_sat: None,
                miner_fee_sat: 2_000,
                conflict_fee_sat: 1_000,
                min_makers: 2,
                lock_expiry_blocks: 12,
                min_depth: 1,
                min_confirmations: 1,
                recipient_address: None,
                skip_broadcast_for_test: true,
            },
        )
        .await
        .expect("run_round withheld");

    let (txid, lock_id, expiry, depth) = match outcome {
        CoinJoinOutcome::WithheldForTest {
            txid,
            lock_id,
            expiry,
            depth,
            ..
        } => (txid, lock_id, expiry, depth),
        other => panic!("expected WithheldForTest, got {other:?}"),
    };

    assert_eq!(sim.mempool_len(), 0, "tx must be withheld (not broadcast)");

    // Mine past expiry + depth with neither X nor any conflict mined.
    let current_height = sim.tip().height;
    let blocks_to_mine = (expiry + depth).saturating_sub(current_height) + 1;
    sim.mine(blocks_to_mine);
    hub.sync_from_sim(&sim);

    // Makers must settle by default as Pay and receive their full expected notes!
    for (maker, &fund_sat) in makers.iter().zip(&maker_funds) {
        let expected_payout = (fund_sat - equal_sat) + maker.service.offer().fee_for(equal_sat);
        let settled = maker
            .service
            .poll_settlements()
            .await
            .expect("poll_settlements");
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].settled, Some(Settled::Pay));
        assert_eq!(
            held_ecash(&maker.licash.wallet),
            Msat::sats(expected_payout)
        );
    }

    let taker_lock = taker_licash
        .wallet
        .follow_lock(&lock_id)
        .await
        .expect("follow_lock");
    assert_eq!(taker_lock.state, LockState::Paid(txid.to_byte_array()));
}

#[tokio::test]
async fn two_party_changeless_payjoin_change_to_ecash() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let recipient_btc = Arc::new(sim.new_wallet("recipient"));
    let recipient_address = recipient_btc.new_address();

    sim.fund(&taker_btc, 5_300_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 41, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 400_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let mut lp_cfg = default_maker_config("payjoin-lp");
    lp_cfg.modes = vec![RoundMode::PayJoin];
    let lp_fund = 5_125_000u64;
    let lp = spawn_maker(&hub, &sim, 42, lp_cfg, lp_fund).await;

    let payment_sat = 5_000_000u64;
    let miner_fee_sat = 1_500u64;
    let depth = 1u32;

    let transport = HttpTransport::direct(vec![lp.url.clone()]).expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());
    let outcome = taker
        .run_round(
            &transport,
            &RoundConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::PayJoin,
                equal_sat: payment_sat,
                payment_sat: None,
                miner_fee_sat,
                conflict_fee_sat: 1_000,
                min_makers: 1,
                lock_expiry_blocks: 30,
                min_depth: depth,
                min_confirmations: 1,
                recipient_address: Some(recipient_address.clone()),
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect("payjoin run_round");

    let (txid, tx, lock_id) = match outcome {
        CoinJoinOutcome::Broadcast {
            txid, tx, lock_id, ..
        } => (txid, tx, lock_id),
        other => panic!("expected Broadcast, got {other:?}"),
    };

    // PayJoin outputs: recipient 5_000_000 + LP equal 5_000_000 + taker change (ZERO LP change output!).
    assert_eq!(tx.output.len(), 3);
    let recipient_outputs: Vec<u64> = tx
        .output
        .iter()
        .filter(|o| o.script_pubkey == recipient_address.script_pubkey())
        .map(|o| o.value.to_sat())
        .collect();
    assert_eq!(recipient_outputs, vec![payment_sat]);

    // Mine and sync.
    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    // Recipient wallet sees its confirmed 5_000_000 sat UTXO on-chain.
    let recipient_utxos = recipient_btc
        .list_unspent(1)
        .await
        .expect("recipient utxos");
    assert_eq!(recipient_utxos.len(), 1);
    assert_eq!(recipient_utxos[0].amount_sat, payment_sat);

    // LP receives exact (excess + fee) in LiCash ecash notes.
    let expected_lp_payout = (lp_fund - payment_sat) + lp.service.offer().fee_for(payment_sat);
    let settled = lp.service.poll_settlements().await.expect("lp settlements");
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].settled, Some(Settled::Pay));
    assert_eq!(
        held_ecash(&lp.licash.wallet),
        Msat::sats(expected_lp_payout)
    );

    let taker_lock = taker_licash
        .wallet
        .follow_lock(&lock_id)
        .await
        .expect("follow_lock");
    assert_eq!(taker_lock.state, LockState::Paid(txid.to_byte_array()));
}

#[tokio::test]
async fn podle_replay_and_headroom_enforcement() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let utxo_a = sim.fund(&taker_btc, 5_500_000).expect("fund taker A");
    let utxo_b = sim.fund(&taker_btc, 5_500_000).expect("fund taker B");
    hub.sync_from_sim(&sim);

    let mut cfg = default_maker_config("maker-strict");
    cfg.max_ecash_change_sat = 50_000;
    cfg.min_equal_sat = 4_000_000;
    cfg.max_equal_sat = 6_000_000;
    cfg.require_podle = true;

    let maker = spawn_maker(&hub, &sim, 51, cfg, 5_030_000).await;
    let http = reqwest::Client::new();

    // (a) Valid PoDLE succeeds first time, then replay with same key/commitment is rejected with 4xx.
    let sk_a = taker_btc
        .secret_key_for_outpoint(utxo_a.outpoint)
        .await
        .expect("sk lookup")
        .expect("sk present");

    let podle_1 = PodleProof::create(&sk_a, utxo_a.outpoint, "round-1").expect("podle 1");
    let fill_1 = FillRequest {
        round_id: "round-1".to_string(),
        mode: RoundMode::CoinJoin,
        hub: HUB_URL.to_string(),
        equal_sat: 5_000_000,
        target_delta_sat: None,
        podle: Some(podle_1),
    };
    let resp_1 = http
        .post(format!("{}/v1/fill", maker.url))
        .json(&fill_1)
        .send()
        .await
        .expect("fill 1 http");
    assert!(resp_1.status().is_success(), "first fill should succeed");
    let fill_1_body: MakerFillResponse = resp_1.json().await.expect("fill 1 json");

    let abort_resp = http
        .post(format!("{}/v1/abort", maker.url))
        .json(&AbortRequest {
            round_id: "round-1".to_string(),
            abort_token: fill_1_body.abort_token,
            reason: "test cleanup".to_string(),
        })
        .send()
        .await
        .expect("abort http");
    assert!(abort_resp.status().is_success());
    assert_eq!(maker.service.available_headroom_sat(), 50_000);

    let podle_replay = PodleProof::create(&sk_a, utxo_a.outpoint, "round-2").expect("podle 2");
    let fill_replay = FillRequest {
        round_id: "round-2".to_string(),
        mode: RoundMode::CoinJoin,
        hub: HUB_URL.to_string(),
        equal_sat: 5_000_000,
        target_delta_sat: None,
        podle: Some(podle_replay),
    };
    let resp_replay = http
        .post(format!("{}/v1/fill", maker.url))
        .json(&fill_replay)
        .send()
        .await
        .expect("fill replay http");
    assert!(
        resp_replay.status().is_client_error(),
        "replayed PoDLE must be rejected with 4xx, got {}",
        resp_replay.status()
    );

    // (b) Fresh PoDLE on a different UTXO, but equal_sat produces excess + fee > max_ecash_change_sat.
    let sk_b = taker_btc
        .secret_key_for_outpoint(utxo_b.outpoint)
        .await
        .expect("sk B lookup")
        .expect("sk B present");
    let podle_fresh = PodleProof::create(&sk_b, utxo_b.outpoint, "round-3").expect("podle 3");
    let fill_over_headroom = FillRequest {
        round_id: "round-3".to_string(),
        mode: RoundMode::CoinJoin,
        hub: HUB_URL.to_string(),
        equal_sat: 4_900_000,
        target_delta_sat: None,
        podle: Some(podle_fresh),
    };
    let resp_headroom = http
        .post(format!("{}/v1/fill", maker.url))
        .json(&fill_over_headroom)
        .send()
        .await
        .expect("fill over headroom http");
    assert!(
        resp_headroom.status().is_client_error(),
        "request exceeding max_ecash_change_sat headroom must be rejected with 4xx, got {}",
        resp_headroom.status()
    );
}

#[tokio::test]
async fn abort_requires_valid_token_and_is_rejected_after_sign() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let utxo_a = sim.fund(&taker_btc, 5_500_000).expect("fund taker A");
    let utxo_b = sim.fund(&taker_btc, 5_500_000).expect("fund taker B");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 61, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let maker_fund = 5_060_000u64;
    let equal_sat = 5_000_000u64;
    let maker = spawn_maker(
        &hub,
        &sim,
        62,
        default_maker_config("maker-auth"),
        maker_fund,
    )
    .await;
    let http = reqwest::Client::new();

    let sk_a = taker_btc
        .secret_key_for_outpoint(utxo_a.outpoint)
        .await
        .expect("sk A lookup")
        .expect("sk A present");
    let round_id = "round-auth-check".to_string();
    let podle_a = PodleProof::create(&sk_a, utxo_a.outpoint, &round_id).expect("podle A");

    let fill_resp: MakerFillResponse = http
        .post(format!("{}/v1/fill", maker.url))
        .json(&FillRequest {
            round_id: round_id.clone(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat,
            target_delta_sat: None,
            podle: Some(podle_a),
        })
        .send()
        .await
        .expect("fill http")
        .error_for_status()
        .expect("fill 2xx")
        .json()
        .await
        .expect("fill json");

    let expected_payout = fill_resp.total_payout_sat();
    assert_eq!(
        maker.service.available_headroom_sat(),
        maker.service.config().max_ecash_change_sat - expected_payout
    );

    // 1. Bogus abort_token -> 403 Forbidden, UTXO remains reserved.
    let bogus_abort = http
        .post(format!("{}/v1/abort", maker.url))
        .json(&AbortRequest {
            round_id: round_id.clone(),
            abort_token: "bogus-token".to_string(),
            reason: "unauthorized hijack attempt".to_string(),
        })
        .send()
        .await
        .expect("bogus abort http");
    assert_eq!(bogus_abort.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        maker.service.available_headroom_sat(),
        maker.service.config().max_ecash_change_sat - expected_payout
    );

    // 2. Complete lock_tx + POST /v1/sign.
    let taker_contrib = TakerContribution {
        inputs: vec![UtxoRef {
            txid: utxo_a.outpoint.txid.to_string(),
            vout: utxo_a.outpoint.vout,
            amount_sat: utxo_a.amount_sat,
            script_pubkey_hex: hex::encode(utxo_a.script_pubkey.as_bytes()),
        }],
        equal_address: taker_btc.new_address(),
        change_address: taker_btc.new_address(),
        payment_sat: None,
    };
    let maker_equal_address = Address::from_str(&fill_resp.equal_address)
        .expect("parse maker equal address")
        .require_network(Network::Regtest)
        .expect("regtest network");
    let maker_contrib = MakerContribution {
        maker_id: maker.service.config().maker_id.clone(),
        inputs: fill_resp.inputs.clone(),
        equal_address: maker_equal_address,
        licash_address: fill_resp.licash_address().expect("licash address"),
        excess_sat: fill_resp.excess_sat,
        fee_sat: fill_resp.fee_sat,
    };

    let built = build_changeless_coinjoin(
        RoundMode::CoinJoin,
        equal_sat,
        2_000,
        &taker_contrib,
        &[maker_contrib],
    )
    .expect("build coinjoin");

    let hub_info = taker_licash
        .wallet
        .hub_info(HUB_URL)
        .await
        .expect("hub_info");
    let locks = hub_info.locks.expect("hub locks");
    let expiry = locks.height + 30;
    let depth = 1u32.max(locks.tx_depth());
    let (lock, handovers) = taker_licash
        .wallet
        .lock_tx(
            HUB_URL,
            &built.payees,
            &built.unsigned_tx_bytes,
            TxLockTerms {
                start: None,
                expiry: Some(expiry),
                depth: Some(1),
            },
        )
        .await
        .expect("lock_tx");

    let sign_resp = http
        .post(format!("{}/v1/sign", maker.url))
        .json(&SignRequest {
            round_id: round_id.clone(),
            psbt_base64: psbt_to_base64(&built.psbt),
            tx_handover_hex: hex::encode(handovers[0].to_bytes()),
            min_depth: depth,
            expiry: lock.expiry,
        })
        .send()
        .await
        .expect("sign http");
    assert_eq!(sign_resp.status(), StatusCode::OK);

    // 3. Abort AFTER signing with the REAL abort_token -> 409 Conflict, UTXO stays reserved!
    let post_sign_abort = http
        .post(format!("{}/v1/abort", maker.url))
        .json(&AbortRequest {
            round_id: round_id.clone(),
            abort_token: fill_resp.abort_token,
            reason: "post-sign abort attempt".to_string(),
        })
        .send()
        .await
        .expect("post-sign abort http");
    assert_eq!(post_sign_abort.status(), StatusCode::CONFLICT);

    // Verify Maker's UTXO is still reserved (cannot be double-allocated to another round).
    let sk_b = taker_btc
        .secret_key_for_outpoint(utxo_b.outpoint)
        .await
        .expect("sk B lookup")
        .expect("sk B present");
    let podle_b = PodleProof::create(&sk_b, utxo_b.outpoint, "round-second").expect("podle B");
    let second_fill = http
        .post(format!("{}/v1/fill", maker.url))
        .json(&FillRequest {
            round_id: "round-second".to_string(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat,
            target_delta_sat: None,
            podle: Some(podle_b),
        })
        .send()
        .await
        .expect("second fill http");
    assert_eq!(second_fill.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn expired_unsigned_reservation_is_pruned_and_utxo_freed() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let utxo_a = sim.fund(&taker_btc, 5_500_000).expect("fund taker A");
    let utxo_b = sim.fund(&taker_btc, 5_500_000).expect("fund taker B");
    hub.sync_from_sim(&sim);

    let mut cfg = default_maker_config("maker-ttl");
    cfg.reservation_ttl_secs = 1;
    let max_headroom = cfg.max_ecash_change_sat;
    let maker = spawn_maker(&hub, &sim, 71, cfg, 5_050_000).await;
    let http = reqwest::Client::new();

    let sk_a = taker_btc
        .secret_key_for_outpoint(utxo_a.outpoint)
        .await
        .expect("sk A lookup")
        .expect("sk A present");
    let podle_a = PodleProof::create(&sk_a, utxo_a.outpoint, "round-ttl-1").expect("podle A");

    let fill_1: MakerFillResponse = http
        .post(format!("{}/v1/fill", maker.url))
        .json(&FillRequest {
            round_id: "round-ttl-1".to_string(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat: 5_000_000,
            target_delta_sat: None,
            podle: Some(podle_a),
        })
        .send()
        .await
        .expect("fill 1 http")
        .error_for_status()
        .expect("fill 1 2xx")
        .json()
        .await
        .expect("fill 1 json");

    assert!(
        maker.service.available_headroom_sat() < max_headroom,
        "headroom must drop while reservation is active"
    );

    // Walk away without signing; wait for reservation TTL to expire.
    tokio::time::sleep(Duration::from_secs(2)).await;

    assert_eq!(
        maker.service.available_headroom_sat(),
        max_headroom,
        "headroom must automatically return to full capacity after TTL"
    );

    // A new round can immediately fill the exact same Maker UTXO.
    let sk_b = taker_btc
        .secret_key_for_outpoint(utxo_b.outpoint)
        .await
        .expect("sk B lookup")
        .expect("sk B present");
    let podle_b = PodleProof::create(&sk_b, utxo_b.outpoint, "round-ttl-2").expect("podle B");

    let fill_2: MakerFillResponse = http
        .post(format!("{}/v1/fill", maker.url))
        .json(&FillRequest {
            round_id: "round-ttl-2".to_string(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat: 5_000_000,
            target_delta_sat: None,
            podle: Some(podle_b),
        })
        .send()
        .await
        .expect("fill 2 http")
        .error_for_status()
        .expect("fill 2 2xx")
        .json()
        .await
        .expect("fill 2 json");

    assert_eq!(
        fill_2.inputs, fill_1.inputs,
        "expired reservation UTXO must be freed and reused"
    );
}

#[tokio::test]
async fn headroom_stays_reduced_after_settlement_and_state_persists_across_restart() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let taker_utxo = sim.fund(&taker_btc, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let sk_taker = taker_btc
        .secret_key_for_outpoint(taker_utxo.outpoint)
        .await
        .expect("sk lookup")
        .expect("sk present");

    let taker_licash = create_licash_wallet(&hub, 81, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let state_dir = tempfile::tempdir().expect("state tempdir");
    let state_db_path = state_dir.path().join("maker_state.sqlite");

    let mut cfg = default_maker_config("maker-persistent");
    cfg.state_db_path = Some(state_db_path);
    let maker_fund = 5_080_000u64;
    let equal_sat = 5_000_000u64;
    let maker = spawn_maker(&hub, &sim, 82, cfg.clone(), maker_fund).await;
    let max_headroom = cfg.max_ecash_change_sat;

    let transport = HttpTransport::direct(vec![maker.url.clone()]).expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());
    let outcome = taker
        .run_round(
            &transport,
            &RoundConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::CoinJoin,
                equal_sat,
                payment_sat: None,
                miner_fee_sat: 2_000,
                conflict_fee_sat: 1_000,
                min_makers: 1,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
                recipient_address: None,
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect("coinjoin round");
    assert!(matches!(outcome, CoinJoinOutcome::Broadcast { .. }));

    sim.mine(2);
    hub.sync_from_sim(&sim);

    let expected_payout = (maker_fund - equal_sat) + maker.service.offer().fee_for(equal_sat);
    let settled = maker
        .service
        .poll_settlements()
        .await
        .expect("poll_settlements");
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].settled, Some(Settled::Pay));
    assert_eq!(
        held_ecash(&maker.licash.wallet),
        Msat::sats(expected_payout)
    );
    assert_eq!(
        maker.service.available_headroom_sat(),
        max_headroom - expected_payout,
        "headroom must remain reduced by settled ecash balance"
    );

    // Drop old MakerService and reopen from the same SQLite state DB + LiCash wallet.
    let wallet_reopen = maker.licash.wallet.clone();
    let btc_reopen = maker.btc.clone();
    let _licash_guard = maker.licash;
    drop(maker.service);

    let restarted =
        Arc::new(MakerService::open(wallet_reopen, btc_reopen, cfg).expect("reopen MakerService"));
    assert_eq!(
        restarted.available_headroom_sat(),
        max_headroom - expected_payout,
        "headroom must stay accurately reduced after restart"
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind restarted");
    let addr = listener.local_addr().expect("restarted addr");
    let restarted_url = format!("http://{addr}");
    let router = restarted.clone().router();
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("axum serve");
    });

    // Replaying the previous PoDLE secret key/commitment must STILL be rejected with 409 Conflict!
    let podle_replay = PodleProof::create(&sk_taker, taker_utxo.outpoint, "round-after-restart")
        .expect("podle replay");
    let http = reqwest::Client::new();
    let replay_resp = http
        .post(format!("{restarted_url}/v1/fill"))
        .json(&FillRequest {
            round_id: "round-after-restart".to_string(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat,
            target_delta_sat: None,
            podle: Some(podle_replay),
        })
        .send()
        .await
        .expect("replay fill http");
    assert_eq!(
        replay_resp.status(),
        StatusCode::CONFLICT,
        "persisted PoDLE commitment must reject replay across restart with 409 Conflict"
    );
}

/// [`ChainSource`] wrapper around `SimChain` that rejects broadcasting multi-input CoinJoin
/// transactions (simulating a Maker UTXO double-spend or mempool rejection) while allowing
/// 1-input conflict refund transactions.
struct FailingBroadcastChain {
    inner: SimChain,
}

impl ChainSource for FailingBroadcastChain {
    fn network(&self) -> Network {
        self.inner.network()
    }

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>> {
        ChainSource::tip(&self.inner)
    }

    fn get_txout(&self, outpoint: OutPoint) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        ChainSource::get_txout(&self.inner, outpoint)
    }

    fn broadcast(&self, tx: &Transaction) -> BoxFuture<'_, Result<Txid, BtcError>> {
        if tx.input.len() > 1 {
            let offending = tx.input[1].previous_output;
            return Box::pin(async move { Err(BtcError::DoubleSpend(offending)) });
        }
        ChainSource::broadcast(&self.inner, tx)
    }

    fn checkpoint(
        &self,
        height: u32,
    ) -> BoxFuture<'_, Result<licash::chain::Checkpoint, BtcError>> {
        ChainSource::checkpoint(&self.inner, height)
    }

    fn estimate_feerate_sat_per_vb(
        &self,
        conf_target: u32,
    ) -> BoxFuture<'_, Result<u64, BtcError>> {
        ChainSource::estimate_feerate_sat_per_vb(&self.inner, conf_target)
    }
}

#[tokio::test]
async fn broadcast_failure_after_lock_triggers_automatic_conflict_refund() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_sim = sim.new_wallet("taker");
    sim.fund(&taker_sim, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 91, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let makers = [
        spawn_maker(&hub, &sim, 92, default_maker_config("maker-1"), 5_040_000).await,
        spawn_maker(&hub, &sim, 93, default_maker_config("maker-2"), 5_075_000).await,
    ];

    let failing_btc = Arc::new(SplitBackend::new(
        FailingBroadcastChain { inner: sim.clone() },
        taker_sim,
    ));
    let depth = 1u32;
    let transport = HttpTransport::direct(makers.iter().map(|m| m.url.clone()).collect())
        .expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), failing_btc);
    let outcome = taker
        .run_round(
            &transport,
            &RoundConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::CoinJoin,
                equal_sat: 5_000_000,
                payment_sat: None,
                miner_fee_sat: 2_000,
                conflict_fee_sat: 1_500,
                min_makers: 2,
                lock_expiry_blocks: 40,
                min_depth: depth,
                min_confirmations: 1,
                recipient_address: None,
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect("broadcast failure must automatically abort with conflict");

    let lock_id = match outcome {
        CoinJoinOutcome::AbortedWithConflict {
            lock_id, reason, ..
        } => {
            assert!(
                reason.contains("broadcast") || reason.contains("double spend"),
                "unexpected conflict reason: {reason}"
            );
            assert_eq!(sim.mempool_len(), 1, "conflict tx must be in mempool");
            lock_id
        }
        other => panic!("expected AbortedWithConflict, got {other:?}"),
    };

    // Mine conflict tx + burial depth, sync hub, and verify Taker's tx-lock refunds.
    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    let taker_lock = taker_licash
        .wallet
        .follow_lock(&lock_id)
        .await
        .expect("follow_lock");
    assert_eq!(taker_lock.state, LockState::Refunded);

    for maker in &makers {
        let settled = maker
            .service
            .poll_settlements()
            .await
            .expect("poll_settlements");
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].settled, Some(Settled::Refund));
        assert_eq!(held_ecash(&maker.licash.wallet), Msat::ZERO);
        assert_eq!(
            maker.service.available_headroom_sat(),
            maker.service.config().max_ecash_change_sat
        );
    }
}

/// Regression test: a malicious Taker who includes an unoffered UTXO belonging to the Maker
/// in the CoinJoin PSBT MUST be rejected BEFORE `accept_tx_lock` and MUST NEVER get a signature.
#[tokio::test]
async fn maker_rejects_psbt_spending_unoffered_maker_utxo() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let taker_utxo = sim.fund(&taker_btc, 5_500_000).expect("fund taker");

    // Fund Maker with TWO UTXOs: 5_050_000 (will be offered) and 5_200_000 (unoffered target).
    let maker_btc = Arc::new(sim.new_wallet("maker-target"));
    let _offered_utxo = sim.fund(&maker_btc, 5_050_000).expect("fund maker small");
    let unoffered_utxo = sim.fund(&maker_btc, 5_200_000).expect("fund maker large");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 141, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let maker_licash = create_licash_wallet(&hub, 142, Some(&sim)).await;
    let maker_service = Arc::new(
        MakerService::open(
            maker_licash.wallet.clone(),
            maker_btc.clone(),
            default_maker_config("maker-target"),
        )
        .expect("MakerService::open"),
    );

    let equal_sat = 5_000_000u64;
    let round_id = "round-unoffered-attack".to_string();
    let sk_taker = taker_btc
        .secret_key_for_outpoint(taker_utxo.outpoint)
        .await
        .expect("sk lookup")
        .expect("sk present");
    let podle = PodleProof::create(&sk_taker, taker_utxo.outpoint, &round_id).expect("podle");

    let fill_resp = maker_service
        .handle_fill_request(FillRequest {
            round_id: round_id.clone(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat,
            target_delta_sat: None,
            podle: Some(podle),
        })
        .await
        .expect("fill must succeed");

    // Maliciously add the Maker's unoffered UTXO as if it were a Taker input (draining it into Taker's change).
    let evil_taker_contrib = TakerContribution {
        inputs: vec![
            UtxoRef {
                txid: taker_utxo.outpoint.txid.to_string(),
                vout: taker_utxo.outpoint.vout,
                amount_sat: taker_utxo.amount_sat,
                script_pubkey_hex: hex::encode(taker_utxo.script_pubkey.as_bytes()),
            },
            UtxoRef {
                txid: unoffered_utxo.outpoint.txid.to_string(),
                vout: unoffered_utxo.outpoint.vout,
                amount_sat: unoffered_utxo.amount_sat,
                script_pubkey_hex: hex::encode(unoffered_utxo.script_pubkey.as_bytes()),
            },
        ],
        equal_address: taker_btc.new_address(),
        change_address: taker_btc.new_address(),
        payment_sat: None,
    };
    let maker_equal_address = Address::from_str(&fill_resp.equal_address)
        .expect("parse address")
        .require_network(Network::Regtest)
        .expect("regtest");
    let maker_contrib = MakerContribution {
        maker_id: "maker-target".to_string(),
        inputs: fill_resp.inputs.clone(),
        equal_address: maker_equal_address,
        licash_address: fill_resp.licash_address().expect("licash addr"),
        excess_sat: fill_resp.excess_sat,
        fee_sat: fill_resp.fee_sat,
    };

    let evil_built = build_changeless_coinjoin(
        RoundMode::CoinJoin,
        equal_sat,
        2_000,
        &evil_taker_contrib,
        &[maker_contrib],
    )
    .expect("build evil coinjoin");

    let hub_info = taker_licash
        .wallet
        .hub_info(HUB_URL)
        .await
        .expect("hub_info");
    let locks = hub_info.locks.expect("locks");
    let (lock, handovers) = taker_licash
        .wallet
        .lock_tx(
            HUB_URL,
            &evil_built.payees,
            &evil_built.unsigned_tx_bytes,
            TxLockTerms {
                start: None,
                expiry: Some(locks.height + 30),
                depth: Some(1),
            },
        )
        .await
        .expect("lock_tx");

    let reject = maker_service
        .handle_sign_request(SignRequest {
            round_id: round_id.clone(),
            psbt_base64: psbt_to_base64(&evil_built.psbt),
            tx_handover_hex: hex::encode(handovers[0].to_bytes()),
            min_depth: 1,
            expiry: lock.expiry,
        })
        .await
        .expect_err("Maker MUST reject PSBT spending an unoffered Maker UTXO");

    assert_eq!(reject.status, 400);
    assert!(
        reject.message.contains("unoffered maker input"),
        "unexpected rejection message: {}",
        reject.message
    );
    // Rejection must have happened BEFORE accepting the tx-lock!
    assert!(
        maker_licash
            .wallet
            .owed_tx_locks()
            .expect("owed_tx_locks")
            .is_empty(),
        "Maker must not accept tx-lock for an evil PSBT"
    );
}

/// Regression test: concurrent `sign` and `abort` calls for the same `round_id` cannot race.
#[tokio::test]
async fn concurrent_sign_and_abort_requests_cannot_race() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let taker_utxo = sim.fund(&taker_btc, 5_500_000).expect("fund taker");
    let maker = spawn_maker(
        &hub,
        &sim,
        152,
        default_maker_config("maker-race"),
        5_060_000,
    )
    .await;

    let taker_licash = create_licash_wallet(&hub, 151, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let equal_sat = 5_000_000u64;
    let round_id = "round-concurrent-race".to_string();
    let sk_taker = taker_btc
        .secret_key_for_outpoint(taker_utxo.outpoint)
        .await
        .expect("sk lookup")
        .expect("sk present");
    let podle = PodleProof::create(&sk_taker, taker_utxo.outpoint, &round_id).expect("podle");

    let fill_resp = maker
        .service
        .handle_fill_request(FillRequest {
            round_id: round_id.clone(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat,
            target_delta_sat: None,
            podle: Some(podle),
        })
        .await
        .expect("fill");

    let taker_contrib = TakerContribution {
        inputs: vec![UtxoRef {
            txid: taker_utxo.outpoint.txid.to_string(),
            vout: taker_utxo.outpoint.vout,
            amount_sat: taker_utxo.amount_sat,
            script_pubkey_hex: hex::encode(taker_utxo.script_pubkey.as_bytes()),
        }],
        equal_address: taker_btc.new_address(),
        change_address: taker_btc.new_address(),
        payment_sat: None,
    };
    let maker_equal_address = Address::from_str(&fill_resp.equal_address)
        .expect("parse address")
        .require_network(Network::Regtest)
        .expect("regtest");
    let maker_contrib = MakerContribution {
        maker_id: "maker-race".to_string(),
        inputs: fill_resp.inputs.clone(),
        equal_address: maker_equal_address,
        licash_address: fill_resp.licash_address().expect("licash addr"),
        excess_sat: fill_resp.excess_sat,
        fee_sat: fill_resp.fee_sat,
    };

    let built = build_changeless_coinjoin(
        RoundMode::CoinJoin,
        equal_sat,
        2_000,
        &taker_contrib,
        &[maker_contrib],
    )
    .expect("build coinjoin");

    let hub_info = taker_licash
        .wallet
        .hub_info(HUB_URL)
        .await
        .expect("hub_info");
    let locks = hub_info.locks.expect("locks");
    let (lock, handovers) = taker_licash
        .wallet
        .lock_tx(
            HUB_URL,
            &built.payees,
            &built.unsigned_tx_bytes,
            TxLockTerms {
                start: None,
                expiry: Some(locks.height + 30),
                depth: Some(1),
            },
        )
        .await
        .expect("lock_tx");

    let sign_req = SignRequest {
        round_id: round_id.clone(),
        psbt_base64: psbt_to_base64(&built.psbt),
        tx_handover_hex: hex::encode(handovers[0].to_bytes()),
        min_depth: 1,
        expiry: lock.expiry,
    };
    let abort_req = AbortRequest {
        round_id: round_id.clone(),
        abort_token: fill_resp.abort_token.clone(),
        reason: "concurrent race abort".to_string(),
    };

    let s1 = maker.service.clone();
    let s2 = maker.service.clone();
    let s3 = maker.service.clone();
    let (res1, res2, abort_res) = tokio::join!(
        s1.handle_sign_request(sign_req.clone()),
        s2.handle_sign_request(sign_req),
        async move { s3.handle_abort_request(abort_req) }
    );

    let ok_count = usize::from(res1.is_ok()) + usize::from(res2.is_ok());
    let conflict_count = usize::from(matches!(&res1, Err(e) if e.status == 409))
        + usize::from(matches!(&res2, Err(e) if e.status == 409));
    assert_eq!(ok_count, 1, "exactly one sign request must succeed");
    assert_eq!(conflict_count, 1, "duplicate sign must return 409 Conflict");

    let abort_err = abort_res.expect_err("concurrent abort during/after sign must be rejected");
    assert_eq!(abort_err.status, 409);
}

/// Verifies that an injected [`HeadroomProvider`] dynamically governs Maker offer capacity and
/// fill admission (the drop-in seam for `licash-contracts`).
#[tokio::test]
async fn custom_headroom_provider_overrides_static_cap() {
    struct DynamicContractHeadroom(Arc<AtomicU64>);

    impl HeadroomProvider for DynamicContractHeadroom {
        fn available_headroom_sat(&self, ctx: &HeadroomContext<'_>) -> u64 {
            self.0
                .load(Ordering::Relaxed)
                .saturating_sub(ctx.reserved_unsigned_sat)
        }
    }

    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let maker_btc = Arc::new(sim.new_wallet("maker-dynamic"));
    sim.fund(&maker_btc, 5_040_000).expect("fund maker");
    hub.sync_from_sim(&sim);

    let maker_licash = create_licash_wallet(&hub, 161, Some(&sim)).await;
    let mut cfg = default_maker_config("maker-dynamic");
    cfg.require_podle = false;
    cfg.max_ecash_change_sat = 1_000_000;

    let live_cap = Arc::new(AtomicU64::new(10_000));
    let maker = MakerService::open_with_headroom(
        maker_licash.wallet.clone(),
        maker_btc,
        cfg,
        Arc::new(DynamicContractHeadroom(live_cap.clone())),
    )
    .expect("open_with_headroom");

    // At 10_000 sat live capacity, excess (40_000) + fee (3_000) = 43_000 must be rejected.
    assert_eq!(maker.offer().max_ecash_change_sat, 10_000);
    let err = maker
        .handle_fill_request(FillRequest {
            round_id: "r-low-cap".to_string(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat: 5_000_000,
            target_delta_sat: None,
            podle: None,
        })
        .await
        .expect_err("must reject when dynamic provider reports 10_000 sat");
    assert_eq!(err.status, 422);

    // Raise dynamic contract headroom to 60_000 sat -> fill succeeds and reserves 43_000 sat.
    live_cap.store(60_000, Ordering::Relaxed);
    assert_eq!(maker.offer().max_ecash_change_sat, 60_000);
    let fill = maker
        .handle_fill_request(FillRequest {
            round_id: "r-high-cap".to_string(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat: 5_000_000,
            target_delta_sat: None,
            podle: None,
        })
        .await
        .expect("fill must succeed once dynamic provider allows 60_000 sat");
    assert_eq!(
        maker.available_headroom_sat(),
        60_000 - fill.total_payout_sat()
    );
}

#[tokio::test]
async fn arbitrary_amount_2_party_payjoin_zero_equal_fingerprint() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let merchant_btc = Arc::new(sim.new_wallet("merchant"));
    let merchant_address = merchant_btc.new_address();

    // Taker funds 3_602_000 sat; LP funds 5_125_000 sat with equal_sat = 5_000_000 -> LP excess = 125_000.
    // Merchant payment = 3_725_000 sat, miner fee = 1_500 sat:
    // Taker residual = (3_602_000 + 125_000) - 3_725_000 - 1_500 = 500 sat (< 546 dust, absorbed!).
    // Result: 2-input, 2-output PayJoin (3_725_000 sat + 5_000_000 sat) — ZERO equal outputs, ZERO change outputs!
    sim.fund(&taker_btc, 3_602_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 171, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 400_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let mut lp_cfg = default_maker_config("payjoin-arb-lp");
    lp_cfg.modes = vec![RoundMode::PayJoin];
    let lp_fund = 5_125_000u64;
    let lp = spawn_maker(&hub, &sim, 172, lp_cfg, lp_fund).await;

    let lp_equal_sat = 5_000_000u64;
    let payment_sat = 3_725_000u64;
    let miner_fee_sat = 1_500u64;
    let depth = 1u32;

    let transport = HttpTransport::direct(vec![lp.url.clone()]).expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());
    let outcome = taker
        .run_round(
            &transport,
            &RoundConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::PayJoin,
                equal_sat: lp_equal_sat,
                payment_sat: Some(payment_sat),
                miner_fee_sat,
                conflict_fee_sat: 1_000,
                min_makers: 1,
                lock_expiry_blocks: 30,
                min_depth: depth,
                min_confirmations: 1,
                recipient_address: Some(merchant_address.clone()),
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect("arbitrary-amount payjoin run_round");

    let (txid, tx, lock_id, taker_change_sat, effective_miner_fee_sat) = match outcome {
        CoinJoinOutcome::Broadcast {
            txid,
            tx,
            lock_id,
            taker_change_sat,
            effective_miner_fee_sat,
            ..
        } => (txid, tx, lock_id, taker_change_sat, effective_miner_fee_sat),
        other => panic!("expected Broadcast, got {other:?}"),
    };

    // Literally 2 inputs and 2 distinct-value outputs (ZERO equal-output fingerprint, ZERO change outputs!).
    assert_eq!(tx.input.len(), 2);
    assert_eq!(tx.output.len(), 2);
    assert_eq!(taker_change_sat, None);
    assert_eq!(effective_miner_fee_sat, 2_000); // 1_500 + 500 absorbed dust

    let merchant_vals: Vec<u64> = tx
        .output
        .iter()
        .filter(|o| o.script_pubkey == merchant_address.script_pubkey())
        .map(|o| o.value.to_sat())
        .collect();
    assert_eq!(merchant_vals, vec![payment_sat]);
    assert_eq!(
        tx.output
            .iter()
            .filter(|o| o.value.to_sat() == lp_equal_sat)
            .count(),
        1
    );

    // Mine and verify on-chain merchant receipt + off-chain LP settlement.
    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    let merchant_utxos = merchant_btc.list_unspent(1).await.expect("merchant utxos");
    assert_eq!(merchant_utxos.len(), 1);
    assert_eq!(merchant_utxos[0].amount_sat, payment_sat);

    let expected_lp_payout = (lp_fund - lp_equal_sat) + lp.service.offer().fee_for(lp_equal_sat);
    let settled = lp.service.poll_settlements().await.expect("lp settlements");
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].settled, Some(Settled::Pay));
    assert_eq!(
        held_ecash(&lp.licash.wallet),
        Msat::sats(expected_lp_payout)
    );

    let taker_lock = taker_licash
        .wallet
        .follow_lock(&lock_id)
        .await
        .expect("follow_lock");
    assert_eq!(taker_lock.state, LockState::Paid(txid.to_byte_array()));
}

/// Full end-to-end changeless CoinJoin with real PoDLE proofs using BDK P2WPKH descriptor
/// wallets (`BdkWallet` + `SplitBackend<SimChain, BdkWallet>`) for both Taker and Maker.
#[tokio::test]
async fn bdk_taker_and_maker_changeless_coinjoin_with_podle() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let (taker_ext, taker_int) = BdkWallet::generate_descriptors(Network::Regtest).unwrap();
    let taker_bdk = BdkWallet::open(Network::Regtest, &taker_ext, &taker_int, None).unwrap();
    let taker_addr = taker_bdk.new_address().unwrap();
    sim.fund_address(&taker_addr, 5_500_000).unwrap();

    let (maker_ext, maker_int) = BdkWallet::generate_descriptors(Network::Regtest).unwrap();
    let maker_bdk = BdkWallet::open(Network::Regtest, &maker_ext, &maker_int, None).unwrap();
    let maker_addr = maker_bdk.new_address().unwrap();
    let maker_fund = 5_075_000u64;
    sim.fund_address(&maker_addr, maker_fund).unwrap();

    taker_bdk.sync_from_sim(&sim).unwrap();
    maker_bdk.sync_from_sim(&sim).unwrap();
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 181, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 400_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let maker_licash = create_licash_wallet(&hub, 182, Some(&sim)).await;
    let maker_backend = Arc::new(SplitBackend::new(sim.clone(), maker_bdk.clone()));
    let mut maker_cfg = default_maker_config("bdk-maker");
    maker_cfg.require_podle = true; // Verify real PoDLE proof derived from BDK Taker descriptor!
    let maker_service = Arc::new(
        MakerService::open(maker_licash.wallet.clone(), maker_backend, maker_cfg)
            .expect("MakerService::open"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let maker_url = format!("http://{}", listener.local_addr().unwrap());
    let router = maker_service.clone().router();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let equal_sat = 5_000_000u64;
    let miner_fee_sat = 2_000u64;
    let depth = 1u32;

    let taker_backend = Arc::new(SplitBackend::new(sim.clone(), taker_bdk.clone()));
    let transport = HttpTransport::direct(vec![maker_url]).unwrap();
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_backend);
    let outcome = taker
        .run_round(
            &transport,
            &RoundConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::CoinJoin,
                equal_sat,
                payment_sat: None,
                miner_fee_sat,
                conflict_fee_sat: 1_000,
                min_makers: 1,
                lock_expiry_blocks: 40,
                min_depth: depth,
                min_confirmations: 1,
                recipient_address: None,
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect("BDK CoinJoin with PoDLE must succeed");

    let (txid, lock_id) = match outcome {
        CoinJoinOutcome::Broadcast { txid, lock_id, .. } => (txid, lock_id),
        other => panic!("expected Broadcast, got {other:?}"),
    };

    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);
    taker_bdk.sync_from_sim(&sim).unwrap();
    maker_bdk.sync_from_sim(&sim).unwrap();

    // Maker BDK wallet holds ONLY its single confirmed 5_000_000 sat equal output (zero change!).
    let maker_utxos = maker_bdk.list_unspent(1).await.unwrap();
    assert_eq!(maker_utxos.len(), 1);
    assert_eq!(maker_utxos[0].amount_sat, equal_sat);

    // Maker settles exact (excess + fee) in real LiCash ecash notes.
    let expected_payout = (maker_fund - equal_sat) + maker_service.offer().fee_for(equal_sat);
    let settled = maker_service.poll_settlements().await.unwrap();
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].settled, Some(Settled::Pay));
    assert_eq!(
        held_ecash(&maker_licash.wallet),
        Msat::sats(expected_payout)
    );

    let taker_lock = taker_licash.wallet.follow_lock(&lock_id).await.unwrap();
    assert_eq!(taker_lock.state, LockState::Paid(txid.to_byte_array()));
}

/// [`BitcoinWallet`] that refuses all signing/key calls to prove crash recovery works purely from
/// persisted finalized / pre-signed transactions without needing Bitcoin wallet signing keys.
struct NoSigningWallet;

impl BitcoinWallet for NoSigningWallet {
    fn list_unspent(
        &self,
        _min_conf: u32,
    ) -> BoxFuture<'_, Result<Vec<zerochange_btc::WalletUtxo>, BtcError>> {
        Box::pin(async {
            Err(BtcError::Signing(
                "wallet keys unavailable during recovery".into(),
            ))
        })
    }

    fn fresh_address(&self) -> BoxFuture<'_, Result<Address, BtcError>> {
        Box::pin(async {
            Err(BtcError::Signing(
                "wallet keys unavailable during recovery".into(),
            ))
        })
    }

    fn sign_psbt_inputs(
        &self,
        _psbt: &bitcoin::Psbt,
        _inputs_to_sign: &[OutPoint],
    ) -> BoxFuture<'_, Result<bitcoin::Psbt, BtcError>> {
        Box::pin(async {
            Err(BtcError::Signing(
                "recovery must not require signing keys".into(),
            ))
        })
    }

    fn secret_key_for_outpoint(
        &self,
        _outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<zerochange_btc::Zeroizing<[u8; 32]>>, BtcError>> {
        Box::pin(async {
            Err(BtcError::Signing(
                "recovery must not require secret keys".into(),
            ))
        })
    }
}

/// [`ChainSource`] wrapper that notifies `hit` when `broadcast` is called and then suspends
/// indefinitely so a test can cancel `run_round` mid-broadcast (simulating a hard process kill
/// immediately after `TakerRoundState::Finalized` is persisted).
struct HangOnBroadcastChain {
    inner: SimChain,
    hit: Arc<tokio::sync::Notify>,
}

impl ChainSource for HangOnBroadcastChain {
    fn network(&self) -> Network {
        self.inner.network()
    }

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>> {
        ChainSource::tip(&self.inner)
    }

    fn get_txout(&self, outpoint: OutPoint) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        ChainSource::get_txout(&self.inner, outpoint)
    }

    fn broadcast(&self, _tx: &Transaction) -> BoxFuture<'_, Result<Txid, BtcError>> {
        let hit = Arc::clone(&self.hit);
        Box::pin(async move {
            hit.notify_one();
            std::future::pending::<Result<Txid, BtcError>>().await
        })
    }

    fn checkpoint(
        &self,
        height: u32,
    ) -> BoxFuture<'_, Result<licash::chain::Checkpoint, BtcError>> {
        ChainSource::checkpoint(&self.inner, height)
    }

    fn estimate_feerate_sat_per_vb(
        &self,
        conf_target: u32,
    ) -> BoxFuture<'_, Result<u64, BtcError>> {
        ChainSource::estimate_feerate_sat_per_vb(&self.inner, conf_target)
    }
}

/// Simulates a Taker crash after creating the LiCash `tx-lock` (before Taker signing/broadcast),
/// then restarts against the persisted SQLite recovery DB with NO Bitcoin signing keys and
/// verifies `recover_rounds()` broadcasts the pre-signed conflict tx and refunds the lock.
#[tokio::test]
async fn taker_crash_after_lock_recovers_via_presigned_conflict_without_keys() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 191, None).await;
    let initial_ecash = 500_000u64;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), initial_ecash);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let maker = spawn_maker(&hub, &sim, 192, default_maker_config("maker-1"), 5_060_000).await;

    let temp_dir = std::env::temp_dir().join(format!(
        "zerochange-taker-crash-lock-{}",
        uuid::Uuid::new_v4()
    ));
    let state_db = temp_dir.join("taker.sqlite");
    let depth = 1u32;

    let (round_id, lock_id) = {
        let transport = HttpTransport::direct(vec![maker.url.clone()]).unwrap();
        let taker = TakerClient::open(
            taker_licash.wallet.clone(),
            taker_btc.clone(),
            Some(&state_db),
        )
        .expect("open taker with state DB");

        // `skip_broadcast_for_test` stops right after Maker signing while `state == Locked`.
        let outcome = taker
            .run_round(
                &transport,
                &RoundConfig {
                    hub_url: HUB_URL.to_string(),
                    mode: RoundMode::CoinJoin,
                    equal_sat: 5_000_000,
                    payment_sat: None,
                    miner_fee_sat: 2_000,
                    conflict_fee_sat: 1_000,
                    min_makers: 1,
                    lock_expiry_blocks: 40,
                    min_depth: depth,
                    min_confirmations: 1,
                    recipient_address: None,
                    skip_broadcast_for_test: true,
                },
            )
            .await
            .expect("run_round paused after lock");

        match outcome {
            CoinJoinOutcome::WithheldForTest {
                round_id, lock_id, ..
            } => (round_id, lock_id),
            other => panic!("expected WithheldForTest, got {other:?}"),
        }
        // Original `TakerClient` dropped here (simulating process crash).
    };

    // Restart with a keyless read-only ChainSource backend against the same SQLite recovery DB.
    let keyless_btc = Arc::new(SplitBackend::new(sim.clone(), NoSigningWallet));
    let recovered_taker =
        TakerClient::open(taker_licash.wallet.clone(), keyless_btc, Some(&state_db))
            .expect("reopen taker with state DB");

    let interrupted = recovered_taker.interrupted_rounds().unwrap();
    assert_eq!(interrupted.len(), 1);
    assert_eq!(interrupted[0].round_id, round_id);
    assert_eq!(interrupted[0].state, TakerRoundState::Locked);

    // First recovery pass broadcasts the pre-signed conflict tx without touching signing keys.
    let first_pass = recovered_taker
        .recover_rounds()
        .await
        .expect("first recover_rounds");
    assert_eq!(first_pass.len(), 1);
    assert_eq!(first_pass[0].previous_state, TakerRoundState::Locked);
    assert_eq!(
        first_pass[0].current_state,
        TakerRoundState::ConflictBroadcast
    );
    assert!(matches!(
        &first_pass[0].action,
        RecoveryAction::BroadcastConflict { lock_id: lid, .. } if lid == &lock_id
    ));
    assert_eq!(sim.mempool_len(), 1, "conflict tx must be in mempool");

    // Second recovery pass before mining is idempotent (no double broadcast).
    let second_pass = recovered_taker
        .recover_rounds()
        .await
        .expect("second recover_rounds");
    assert_eq!(second_pass.len(), 1);
    assert_eq!(
        second_pass[0].action,
        RecoveryAction::AwaitingSettlement {
            lock_id: lock_id.clone(),
            state: TakerRoundState::ConflictBroadcast,
        }
    );

    // Mine confirmation + depth blocks, sync hub, and settle via recover_rounds().
    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    let final_pass = recovered_taker
        .recover_rounds()
        .await
        .expect("final recover_rounds");
    assert_eq!(final_pass.len(), 1);
    assert_eq!(
        final_pass[0].current_state,
        TakerRoundState::SettledRefunded
    );
    assert_eq!(
        final_pass[0].action,
        RecoveryAction::SettledRefunded {
            lock_id: lock_id.clone(),
        }
    );
    assert!(recovered_taker.active_rounds().unwrap().is_empty());

    // Taker recovered its locked ecash (minus small hub refund fee) and Maker settled Refund.
    assert!(held_ecash(&taker_licash.wallet) > Msat::sats(initial_ecash - 10_000));
    let maker_settled = maker.service.poll_settlements().await.unwrap();
    assert_eq!(maker_settled.len(), 1);
    assert_eq!(maker_settled[0].settled, Some(Settled::Refund));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

/// Simulates a hard Taker process kill right after persisting `TakerRoundState::Finalized` and
/// before `final_tx` reaches the Bitcoin mempool. On restart, `recover_rounds()` broadcasts the
/// persisted finalized CoinJoin transaction and settles `SettledPaid`.
#[tokio::test]
async fn taker_crash_after_finalization_completes_coinjoin_on_recovery() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_sim = sim.new_wallet("taker");
    sim.fund(&taker_sim, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 193, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let maker_fund = 5_070_000u64;
    let maker = spawn_maker(&hub, &sim, 194, default_maker_config("maker-1"), maker_fund).await;

    let temp_dir = std::env::temp_dir().join(format!(
        "zerochange-taker-crash-finalized-{}",
        uuid::Uuid::new_v4()
    ));
    let state_db = temp_dir.join("taker.sqlite");
    let depth = 1u32;
    let equal_sat = 5_000_000u64;

    {
        let hit = Arc::new(tokio::sync::Notify::new());
        let hanging_btc = Arc::new(SplitBackend::new(
            HangOnBroadcastChain {
                inner: sim.clone(),
                hit: Arc::clone(&hit),
            },
            taker_sim,
        ));
        let transport = HttpTransport::direct(vec![maker.url.clone()]).unwrap();
        let taker = TakerClient::open(taker_licash.wallet.clone(), hanging_btc, Some(&state_db))
            .expect("open taker");

        let cfg = RoundConfig {
            hub_url: HUB_URL.to_string(),
            mode: RoundMode::CoinJoin,
            equal_sat,
            payment_sat: None,
            miner_fee_sat: 2_000,
            conflict_fee_sat: 1_000,
            min_makers: 1,
            lock_expiry_blocks: 40,
            min_depth: depth,
            min_confirmations: 1,
            recipient_address: None,
            skip_broadcast_for_test: false,
        };

        // Abort `run_round` the instant `broadcast(&final_tx)` is entered (simulated SIGKILL).
        tokio::select! {
            res = taker.run_round(&transport, &cfg) => {
                panic!("run_round should have been cancelled mid-broadcast, got {res:?}");
            }
            _ = hit.notified() => {}
        }
        assert_eq!(
            sim.mempool_len(),
            0,
            "final_tx was not broadcast before crash"
        );
    }

    // Restart keyless Taker against the persisted state DB.
    let keyless_btc = Arc::new(SplitBackend::new(sim.clone(), NoSigningWallet));
    let recovered_taker =
        TakerClient::open(taker_licash.wallet.clone(), keyless_btc, Some(&state_db)).unwrap();

    let interrupted = recovered_taker.interrupted_rounds().unwrap();
    assert_eq!(interrupted.len(), 1);
    assert_eq!(interrupted[0].state, TakerRoundState::Finalized);
    assert!(interrupted[0].final_tx_hex.is_some());
    let expected_txid = interrupted[0].coinjoin_txid;

    // First recovery pass broadcasts the persisted finalized CoinJoin tx!
    let pass1 = recovered_taker.recover_rounds().await.unwrap();
    assert_eq!(pass1.len(), 1);
    assert_eq!(pass1[0].previous_state, TakerRoundState::Finalized);
    assert_eq!(pass1[0].current_state, TakerRoundState::Broadcast);
    assert!(matches!(
        &pass1[0].action,
        RecoveryAction::BroadcastCoinJoin { txid, .. } if txid == &expected_txid.to_string()
    ));
    assert_eq!(sim.mempool_len(), 1);

    // Mine + sync hub; second recovery pass settles `SettledPaid`.
    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    let pass2 = recovered_taker.recover_rounds().await.unwrap();
    assert_eq!(pass2.len(), 1);
    assert_eq!(pass2[0].current_state, TakerRoundState::SettledPaid);
    assert!(matches!(
        &pass2[0].action,
        RecoveryAction::SettledPaid { txid, .. } if txid == &expected_txid.to_string()
    ));
    assert!(recovered_taker.active_rounds().unwrap().is_empty());

    // Maker settles Pay for exact (excess + fee).
    let expected_payout = (maker_fund - equal_sat) + maker.service.offer().fee_for(equal_sat);
    let maker_settled = maker.service.poll_settlements().await.unwrap();
    assert_eq!(maker_settled.len(), 1);
    assert_eq!(maker_settled[0].settled, Some(Settled::Pay));
    assert_eq!(
        held_ecash(&maker.licash.wallet),
        Msat::sats(expected_payout)
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

/// Simulates a crash in `TakerRoundState::Finalized` where the finalized CoinJoin is rejected on
/// recovery (e.g. a Maker input was double-spent while Taker was down). `recover_rounds()` must
/// automatically fall back to broadcasting the pre-signed conflict tx and refund the lock.
#[tokio::test]
async fn taker_crash_after_finalization_falls_back_to_conflict_when_coinjoin_rejected() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_sim = sim.new_wallet("taker");
    sim.fund(&taker_sim, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 195, None).await;
    let initial_ecash = 500_000u64;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), initial_ecash);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let maker = spawn_maker(&hub, &sim, 196, default_maker_config("maker-1"), 5_065_000).await;

    let temp_dir = std::env::temp_dir().join(format!(
        "zerochange-taker-crash-fallback-{}",
        uuid::Uuid::new_v4()
    ));
    let state_db = temp_dir.join("taker.sqlite");
    let depth = 1u32;

    {
        let hit = Arc::new(tokio::sync::Notify::new());
        let hanging_btc = Arc::new(SplitBackend::new(
            HangOnBroadcastChain {
                inner: sim.clone(),
                hit: Arc::clone(&hit),
            },
            taker_sim,
        ));
        let transport = HttpTransport::direct(vec![maker.url.clone()]).unwrap();
        let taker = TakerClient::open(taker_licash.wallet.clone(), hanging_btc, Some(&state_db))
            .expect("open taker");

        let cfg = RoundConfig {
            hub_url: HUB_URL.to_string(),
            mode: RoundMode::CoinJoin,
            equal_sat: 5_000_000,
            payment_sat: None,
            miner_fee_sat: 2_000,
            conflict_fee_sat: 1_000,
            min_makers: 1,
            lock_expiry_blocks: 40,
            min_depth: depth,
            min_confirmations: 1,
            recipient_address: None,
            skip_broadcast_for_test: false,
        };

        tokio::select! {
            res = taker.run_round(&transport, &cfg) => {
                panic!("run_round should have been cancelled mid-broadcast, got {res:?}");
            }
            _ = hit.notified() => {}
        }
    }

    // Restart with `FailingBroadcastChain` (rejects multi-input CoinJoin, accepts 1-input conflict).
    let fallback_btc = Arc::new(SplitBackend::new(
        FailingBroadcastChain { inner: sim.clone() },
        NoSigningWallet,
    ));
    let recovered_taker =
        TakerClient::open(taker_licash.wallet.clone(), fallback_btc, Some(&state_db)).unwrap();

    let pass1 = recovered_taker.recover_rounds().await.unwrap();
    assert_eq!(pass1.len(), 1);
    assert_eq!(pass1[0].previous_state, TakerRoundState::Finalized);
    assert_eq!(pass1[0].current_state, TakerRoundState::ConflictBroadcast);
    assert!(matches!(
        pass1[0].action,
        RecoveryAction::BroadcastConflict { .. }
    ));
    assert_eq!(sim.mempool_len(), 1);

    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    let pass2 = recovered_taker.recover_rounds().await.unwrap();
    assert_eq!(pass2.len(), 1);
    assert_eq!(pass2[0].current_state, TakerRoundState::SettledRefunded);
    assert!(recovered_taker.active_rounds().unwrap().is_empty());
    assert!(held_ecash(&taker_licash.wallet) > Msat::sats(initial_ecash - 10_000));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

/// Verifies that if `Wallet::lock_tx` fails before creating any lock (e.g. insufficient ecash),
/// the `Locking` row is cleanly marked `Abandoned` so no stale recovery entries linger.
#[tokio::test]
async fn taker_failed_lock_tx_before_cert_marks_round_abandoned() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    // Taker has ZERO ecash on the hub, so `lock_tx` fails before recording any lock.
    let taker_licash = create_licash_wallet(&hub, 197, None).await;
    let maker = spawn_maker(&hub, &sim, 198, default_maker_config("maker-1"), 5_050_000).await;

    let temp_dir = std::env::temp_dir().join(format!(
        "zerochange-taker-failed-lock-{}",
        uuid::Uuid::new_v4()
    ));
    let state_db = temp_dir.join("taker.sqlite");

    let transport = HttpTransport::direct(vec![maker.url.clone()]).unwrap();
    let taker = TakerClient::open(taker_licash.wallet.clone(), taker_btc, Some(&state_db)).unwrap();
    let err = taker
        .run_round(
            &transport,
            &RoundConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::CoinJoin,
                equal_sat: 5_000_000,
                payment_sat: None,
                miner_fee_sat: 2_000,
                conflict_fee_sat: 1_000,
                min_makers: 1,
                lock_expiry_blocks: 40,
                min_depth: 1,
                min_confirmations: 1,
                recipient_address: None,
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect_err("lock_tx with zero ecash must fail");
    assert!(
        err.to_string().contains("licash wallet error"),
        "unexpected error: {err}"
    );

    assert!(taker.active_rounds().unwrap().is_empty());
    let rounds = taker.list_rounds().unwrap();
    assert_eq!(rounds.len(), 1);
    assert_eq!(rounds[0].state, TakerRoundState::Abandoned);
    assert!(rounds[0].last_error.is_some());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn change_sweep_payjoin_zero_change_from_zero_ecash() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // Taker starts with 0 LiCash ecash and a single 100_000 sat UTXO.
    // Wire `Some(&sim)` so Taker's LiCash wallet has reveal guards + checkpoints for incoming tx-locks.
    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 100_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 201, Some(&sim)).await;
    assert_eq!(held_ecash(&taker_licash.wallet), Msat::ZERO);

    // Maker starts with 200_000 sat L1 UTXO and 50_000 sat LiCash ecash.
    let mut maker_cfg = default_maker_config("sweep-maker");
    maker_cfg.fee_base_sat = 500;
    maker_cfg.fee_ppm = 500;
    maker_cfg.min_depth = 1;
    let maker = spawn_maker(&hub, &sim, 202, maker_cfg, 200_000).await;
    let maker_mint = hub.mint_payment(&maker.licash.wallet.address(), 50_000);
    maker
        .licash
        .wallet
        .receive(&maker_mint)
        .expect("maker receive ecash");

    // Merchant is a fresh address on a separate wallet.
    let merchant_btc = Arc::new(sim.new_wallet("merchant"));
    let merchant_addr = merchant_btc.new_address();

    let transport = HttpTransport::direct(vec![maker.url.clone()]).expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());

    let payment_sat = 80_000u64;
    let outcome = taker
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_addr.clone(),
                payment_sat,
                direction: PayJoinDirectionPreference::ChangeSweep,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect("change_sweep run_payjoin");

    assert_eq!(outcome.direction, PayJoinDirection::ChangeSweep);
    assert_eq!(outcome.payment_sat, payment_sat);
    assert_eq!(
        outcome.miner_fee_sat,
        2 * estimate_p2wpkh_tx_vbytes(2, 2),
        "dynamic feerate estimation should use SimChain default 2 sat/vB for 2-in/2-out P2WPKH"
    );

    let tx: Transaction = deserialize_hex(&outcome.tx_hex).expect("deserialize payjoin tx");
    assert_eq!(tx.compute_txid(), outcome.txid);
    assert_eq!(tx.input.len(), 2, "expected exact 2 inputs");
    assert_eq!(tx.output.len(), 2, "expected exact 2 outputs (zero change)");

    let expected_maker_out = 200_000 + outcome.delta_sat;
    assert_eq!(outcome.maker_output_sat, expected_maker_out);

    let merchant_outs: Vec<u64> = tx
        .output
        .iter()
        .filter(|o| o.script_pubkey == merchant_addr.script_pubkey())
        .map(|o| o.value.to_sat())
        .collect();
    assert_eq!(merchant_outs, vec![payment_sat]);

    let other_outs: Vec<u64> = tx
        .output
        .iter()
        .filter(|o| o.script_pubkey != merchant_addr.script_pubkey())
        .map(|o| o.value.to_sat())
        .collect();
    assert_eq!(other_outs, vec![expected_maker_out]);

    // Mine 2 blocks (1 confirmation + 1 burial depth) and sync hub.
    sim.mine(2);
    hub.sync_from_sim(&sim);

    let taker_settled = taker
        .poll_owed_locks()
        .await
        .expect("taker poll_owed_locks");
    assert_eq!(taker_settled.len(), 1);
    assert_eq!(taker_settled[0].settled, Some(Settled::Pay));

    let maker_updates = maker
        .service
        .poll_outgoing_sweeps()
        .await
        .expect("maker poll_outgoing_sweeps");
    assert_eq!(maker_updates.len(), 1);
    assert_eq!(
        maker_updates[0].current_state,
        OutgoingSweepState::SettledPaid
    );
    assert!(matches!(
        &maker_updates[0].action,
        OutgoingSweepAction::SettledPaid { txid, .. } if txid == &outcome.txid.to_string()
    ));

    // Taker now owns its swept change privately in LiCash ecash.
    assert_eq!(
        held_ecash(&taker_licash.wallet),
        Msat::sats(outcome.offchain_payout_sat)
    );

    // Merchant sees confirmed 80_000 sat UTXO.
    let merchant_utxos = merchant_btc.list_unspent(1).await.expect("merchant utxos");
    assert_eq!(merchant_utxos.len(), 1);
    assert_eq!(merchant_utxos[0].amount_sat, payment_sat);

    // Maker sees confirmed (200_000 + delta_sat) UTXO and its sweep reservation is released.
    let maker_utxos = maker.btc.list_unspent(1).await.expect("maker utxos");
    assert_eq!(maker_utxos.len(), 1);
    assert_eq!(maker_utxos[0].amount_sat, expected_maker_out);
    assert!(
        maker
            .service
            .active_outgoing_sweeps()
            .expect("active_outgoing_sweeps")
            .is_empty(),
        "maker UTXO reservation must be released after sweep settlement"
    );
}

#[tokio::test]
async fn topup_payjoin_zero_change_2in_2out() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // Taker starts with a 50_000 sat UTXO and 50_000 sat LiCash ecash.
    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 50_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 203, Some(&sim)).await;
    let taker_mint = hub.mint_payment(&taker_licash.wallet.address(), 50_000);
    taker_licash
        .wallet
        .receive(&taker_mint)
        .expect("taker receive ecash");

    // Maker starts with a 200_000 sat UTXO and 0 LiCash ecash.
    let mut maker_cfg = default_maker_config("topup-maker");
    maker_cfg.fee_base_sat = 500;
    maker_cfg.fee_ppm = 500;
    maker_cfg.min_depth = 1;
    let maker = spawn_maker(&hub, &sim, 204, maker_cfg, 200_000).await;
    assert_eq!(held_ecash(&maker.licash.wallet), Msat::ZERO);

    let merchant_btc = Arc::new(sim.new_wallet("merchant"));
    let merchant_addr = merchant_btc.new_address();

    let transport = HttpTransport::direct(vec![maker.url.clone()]).expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());

    let payment_sat = 80_000u64;
    let outcome = taker
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_addr.clone(),
                payment_sat,
                direction: PayJoinDirectionPreference::TopUp,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect("topup run_payjoin");

    assert_eq!(outcome.direction, PayJoinDirection::TopUp);
    assert_eq!(outcome.payment_sat, payment_sat);
    assert_eq!(
        outcome.offchain_payout_sat,
        outcome.delta_sat + outcome.maker_fee_sat
    );
    assert_eq!(outcome.miner_fee_sat, 2 * estimate_p2wpkh_tx_vbytes(2, 2));

    let tx: Transaction = deserialize_hex(&outcome.tx_hex).expect("deserialize payjoin tx");
    assert_eq!(tx.compute_txid(), outcome.txid);
    assert_eq!(tx.input.len(), 2, "expected exact 2 inputs");
    assert_eq!(tx.output.len(), 2, "expected exact 2 outputs (zero change)");

    let expected_maker_out = 200_000 - outcome.delta_sat;
    assert_eq!(outcome.maker_output_sat, expected_maker_out);

    let merchant_outs: Vec<u64> = tx
        .output
        .iter()
        .filter(|o| o.script_pubkey == merchant_addr.script_pubkey())
        .map(|o| o.value.to_sat())
        .collect();
    assert_eq!(merchant_outs, vec![payment_sat]);

    let other_outs: Vec<u64> = tx
        .output
        .iter()
        .filter(|o| o.script_pubkey != merchant_addr.script_pubkey())
        .map(|o| o.value.to_sat())
        .collect();
    assert_eq!(other_outs, vec![expected_maker_out]);

    // Mine 2 blocks and sync hub.
    sim.mine(2);
    hub.sync_from_sim(&sim);

    // Settle Maker and Taker.
    let maker_settled = maker
        .service
        .poll_settlements()
        .await
        .expect("maker poll_settlements");
    assert_eq!(maker_settled.len(), 1);
    assert_eq!(maker_settled[0].settled, Some(Settled::Pay));

    let taker_recovered = taker.recover_rounds().await.expect("taker recover_rounds");
    assert_eq!(taker_recovered.len(), 1);
    assert_eq!(
        taker_recovered[0].current_state,
        TakerRoundState::SettledPaid
    );
    assert!(matches!(
        &taker_recovered[0].action,
        RecoveryAction::SettledPaid { txid, .. } if txid == &outcome.txid.to_string()
    ));

    // Verify balances and UTXOs.
    assert_eq!(
        held_ecash(&maker.licash.wallet),
        Msat::sats(outcome.offchain_payout_sat)
    );

    let merchant_utxos = merchant_btc.list_unspent(1).await.expect("merchant utxos");
    assert_eq!(merchant_utxos.len(), 1);
    assert_eq!(merchant_utxos[0].amount_sat, payment_sat);

    let maker_utxos = maker.btc.list_unspent(1).await.expect("maker utxos");
    assert_eq!(maker_utxos.len(), 1);
    assert_eq!(maker_utxos[0].amount_sat, expected_maker_out);
}

#[tokio::test]
async fn bidirectional_maker_self_rebalancing_auto_payjoin() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // One Maker starts with 200_000 sat L1 UTXO + 50_000 sat LiCash ecash.
    let mut maker_cfg = default_maker_config("rebalance-maker");
    maker_cfg.fee_base_sat = 500;
    maker_cfg.fee_ppm = 500;
    maker_cfg.min_depth = 1;
    let maker = spawn_maker(&hub, &sim, 205, maker_cfg, 200_000).await;
    let maker_mint = hub.mint_payment(&maker.licash.wallet.address(), 50_000);
    maker
        .licash
        .wallet
        .receive(&maker_mint)
        .expect("maker receive ecash");
    assert_eq!(held_ecash(&maker.licash.wallet), Msat::sats(50_000));

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 100_000).expect("fund taker round 1");
    hub.sync_from_sim(&sim);
    let taker_licash = create_licash_wallet(&hub, 206, Some(&sim)).await;
    assert_eq!(held_ecash(&taker_licash.wallet), Msat::ZERO);

    let merchant_btc = Arc::new(sim.new_wallet("merchant"));
    let transport = HttpTransport::direct(vec![maker.url.clone()]).expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());

    // Round 1: Taker has 0 ecash + 100_000 sat UTXO, pays 80_000 sat with Auto -> ChangeSweep!
    let r1 = taker
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_btc.new_address(),
                payment_sat: 80_000,
                direction: PayJoinDirectionPreference::Auto,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect("round 1 auto payjoin");

    assert_eq!(
        r1.direction,
        PayJoinDirection::ChangeSweep,
        "Auto must pick ChangeSweep when Taker has excess L1 and 0 ecash"
    );
    let tx1: Transaction = deserialize_hex(&r1.tx_hex).expect("deserialize tx1");
    assert_eq!(tx1.input.len(), 2);
    assert_eq!(tx1.output.len(), 2);

    sim.mine(2);
    hub.sync_from_sim(&sim);

    let r1_taker_settled = taker.poll_owed_locks().await.expect("r1 taker settle");
    assert_eq!(r1_taker_settled.len(), 1);
    assert_eq!(r1_taker_settled[0].settled, Some(Settled::Pay));

    let r1_maker_updates = maker
        .service
        .poll_outgoing_sweeps()
        .await
        .expect("r1 maker settle");
    assert_eq!(r1_maker_updates.len(), 1);
    assert_eq!(
        r1_maker_updates[0].current_state,
        OutgoingSweepState::SettledPaid
    );

    let maker_ecash_after_r1 = held_ecash(&maker.licash.wallet);
    let taker_ecash_after_r1 = held_ecash(&taker_licash.wallet);
    assert!(
        maker_ecash_after_r1 < Msat::sats(50_000),
        "maker ecash should decrease after ChangeSweep: got {maker_ecash_after_r1:?}"
    );
    assert!(
        taker_ecash_after_r1 > Msat::sats(15_000),
        "taker should receive > 15_000 sat swept ecash: got {taker_ecash_after_r1:?}"
    );
    assert_eq!(taker_ecash_after_r1, Msat::sats(r1.offchain_payout_sat));

    // Round 2: Fund Taker with a 50_000 sat UTXO and pay 60_000 sat with Auto -> TopUp using swept ecash!
    sim.fund(&taker_btc, 50_000).expect("fund taker round 2");
    hub.sync_from_sim(&sim);

    let r2 = taker
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_btc.new_address(),
                payment_sat: 60_000,
                direction: PayJoinDirectionPreference::Auto,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect("round 2 auto payjoin");

    assert_eq!(
        r2.direction,
        PayJoinDirection::TopUp,
        "Auto must pick TopUp when Taker UTXO < payment_sat and has swept ecash"
    );
    let tx2: Transaction = deserialize_hex(&r2.tx_hex).expect("deserialize tx2");
    assert_eq!(tx2.input.len(), 2);
    assert_eq!(tx2.output.len(), 2);

    sim.mine(2);
    hub.sync_from_sim(&sim);

    let r2_maker_settled = maker
        .service
        .poll_settlements()
        .await
        .expect("r2 maker settle");
    assert_eq!(r2_maker_settled.len(), 1);
    assert_eq!(r2_maker_settled[0].settled, Some(Settled::Pay));

    let r2_taker_recovered = taker.recover_rounds().await.expect("r2 taker recover");
    assert_eq!(r2_taker_recovered.len(), 1);
    assert_eq!(
        r2_taker_recovered[0].current_state,
        TakerRoundState::SettledPaid
    );

    // Maker self-rebalanced its LiCash ecash inventory upward!
    let maker_ecash_after_r2 = held_ecash(&maker.licash.wallet);
    assert!(
        maker_ecash_after_r2 > maker_ecash_after_r1,
        "maker ecash should increase after TopUp: before={maker_ecash_after_r1:?}, after={maker_ecash_after_r2:?}"
    );
    assert_eq!(
        maker_ecash_after_r2,
        maker_ecash_after_r1 + Msat::sats(r2.offchain_payout_sat)
    );
}

#[tokio::test]
async fn change_sweep_flaky_taker_triggers_maker_conflict_refund() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // Maker with immediate sweep_sign_timeout_secs = 0, funded with 200_000 L1 + 50_000 LiCash.
    let mut maker_cfg = default_maker_config("flaky-sweep-maker");
    maker_cfg.sweep_sign_timeout_secs = 0;
    maker_cfg.fee_base_sat = 500;
    maker_cfg.fee_ppm = 500;
    maker_cfg.min_depth = 1;
    let maker = spawn_maker(&hub, &sim, 207, maker_cfg, 200_000).await;
    let maker_initial_utxo =
        maker.btc.list_unspent(1).await.expect("maker initial utxo")[0].clone();
    let maker_mint = hub.mint_payment(&maker.licash.wallet.address(), 50_000);
    maker
        .licash
        .wallet
        .receive(&maker_mint)
        .expect("maker receive ecash");

    // Taker funded with 100_000 L1 and wired with `Some(&sim)`, skipping sweep finalize.
    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let taker_initial_utxo = sim.fund(&taker_btc, 100_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 208, Some(&sim)).await;
    let merchant_btc = Arc::new(sim.new_wallet("merchant"));

    let transport = HttpTransport::direct(vec![maker.url.clone()]).expect("HttpTransport::direct");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());
    taker.set_skip_sweep_finalize_for_test(true);

    let err = taker
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_btc.new_address(),
                payment_sat: 80_000,
                direction: PayJoinDirectionPreference::ChangeSweep,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect_err("flaky taker skipping finalize should return an error");
    assert!(
        err.to_string().contains("sweep finalize skipped for test"),
        "unexpected error: {err}"
    );

    // Maker has 1 active outgoing sweep in Locked state.
    let active = maker
        .service
        .active_outgoing_sweeps()
        .expect("active_outgoing_sweeps");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].state, OutgoingSweepState::Locked);
    let expected_conflict_txid = active[0].conflict_txid;

    // First poll broadcasts Maker's pre-signed conflict tx because sign_deadline elapsed.
    let pass1 = maker
        .service
        .poll_outgoing_sweeps()
        .await
        .expect("maker poll pass 1");
    assert_eq!(pass1.len(), 1);
    assert_eq!(pass1[0].previous_state, OutgoingSweepState::Locked);
    assert_eq!(
        pass1[0].current_state,
        OutgoingSweepState::ConflictBroadcast
    );
    assert!(matches!(
        &pass1[0].action,
        OutgoingSweepAction::BroadcastConflict { conflict_txid, .. }
            if conflict_txid == &expected_conflict_txid.to_string()
    ));
    assert_eq!(sim.mempool_len(), 1, "maker conflict tx must be in mempool");

    // Mine 2 blocks + sync hub -> second poll settles Refunded!
    sim.mine(2);
    hub.sync_from_sim(&sim);

    let pass2 = maker
        .service
        .poll_outgoing_sweeps()
        .await
        .expect("maker poll pass 2");
    assert_eq!(pass2.len(), 1);
    assert_eq!(pass2[0].current_state, OutgoingSweepState::SettledRefunded);
    assert!(matches!(
        &pass2[0].action,
        OutgoingSweepAction::SettledRefunded { .. }
    ));
    assert!(maker
        .service
        .active_outgoing_sweeps()
        .expect("active sweeps after refund")
        .is_empty());

    // Maker's L1 UTXO moved to its conflict refund address.
    let maker_utxos = maker
        .btc
        .list_unspent(1)
        .await
        .expect("maker utxos after refund");
    assert_eq!(maker_utxos.len(), 1);
    assert_eq!(maker_utxos[0].outpoint.txid, expected_conflict_txid);
    assert_ne!(maker_utxos[0].outpoint, maker_initial_utxo.outpoint);

    // Taker's 100_000 sat UTXO is still unspent.
    let taker_utxos = taker_btc.list_unspent(1).await.expect("taker utxos");
    assert_eq!(taker_utxos.len(), 1);
    assert_eq!(taker_utxos[0].outpoint, taker_initial_utxo.outpoint);
    assert_eq!(taker_utxos[0].amount_sat, 100_000);

    // Maker's LiCash ecash was refunded (minus small HUB_FEE) and Taker received 0 ecash.
    let taker_settled = taker.poll_owed_locks().await.expect("taker poll owed");
    assert_eq!(taker_settled.len(), 1);
    assert_eq!(taker_settled[0].settled, Some(Settled::Refund));
    assert_eq!(held_ecash(&taker_licash.wallet), Msat::ZERO);
    assert!(
        held_ecash(&maker.licash.wallet) > Msat::sats(49_000),
        "maker ecash should be refunded: got {:?}",
        held_ecash(&maker.licash.wallet)
    );
}

#[tokio::test]
async fn change_sweep_maker_crash_recovery_after_lock_refunds_via_conflict() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let maker_db_dir = tempfile::tempdir().expect("maker tempdir");
    let maker_db_path = maker_db_dir.path().join("maker.sqlite");

    let mut maker_cfg = default_maker_config("crash-sweep-maker");
    maker_cfg.sweep_sign_timeout_secs = 0;
    maker_cfg.fee_base_sat = 500;
    maker_cfg.fee_ppm = 500;
    maker_cfg.min_depth = 1;
    maker_cfg.state_db_path = Some(maker_db_path.clone());

    let maker_btc = Arc::new(sim.new_wallet(&maker_cfg.maker_id));
    let maker_initial_utxo = sim.fund(&maker_btc, 200_000).expect("fund maker");
    hub.sync_from_sim(&sim);

    let maker_licash = create_licash_wallet(&hub, 209, Some(&sim)).await;
    let maker_mint = hub.mint_payment(&maker_licash.wallet.address(), 50_000);
    maker_licash
        .wallet
        .receive(&maker_mint)
        .expect("maker receive ecash");

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let taker_initial_utxo = sim.fund(&taker_btc, 100_000).expect("fund taker");
    hub.sync_from_sim(&sim);
    let taker_licash = create_licash_wallet(&hub, 210, Some(&sim)).await;
    let merchant_btc = Arc::new(sim.new_wallet("merchant"));

    // Run Maker #1, let flaky Taker skip finalize after Maker persists the Locked sweep, then crash Maker #1.
    let expected_conflict_txid = {
        let service = Arc::new(
            MakerService::open(
                maker_licash.wallet.clone(),
                maker_btc.clone(),
                maker_cfg.clone(),
            )
            .expect("MakerService::open"),
        );
        let router = service.clone().router();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind localhost");
        let addr = listener.local_addr().expect("local_addr");
        let url = format!("http://{addr}");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let transport = HttpTransport::direct(vec![url]).expect("HttpTransport::direct");
        let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());
        taker.set_skip_sweep_finalize_for_test(true);

        let err = taker
            .run_payjoin(
                &transport,
                &PayJoinConfig {
                    hub_url: HUB_URL.to_string(),
                    recipient_address: merchant_btc.new_address(),
                    payment_sat: 80_000,
                    direction: PayJoinDirectionPreference::ChangeSweep,
                    miner_fee_sat: None,
                    conflict_fee_sat: None,
                    lock_expiry_blocks: 30,
                    min_depth: 1,
                    min_confirmations: 1,
                },
            )
            .await
            .expect_err("flaky taker should error after sweep lock");
        assert!(
            err.to_string().contains("sweep finalize skipped for test"),
            "unexpected error: {err}"
        );

        let active = service
            .active_outgoing_sweeps()
            .expect("active_outgoing_sweeps before crash");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].state, OutgoingSweepState::Locked);
        let conflict_txid = active[0].conflict_txid;

        // Simulate hard Maker crash: abort HTTP server and drop original MakerService.
        server_task.abort();
        let _ = server_task.await;
        drop(service);
        conflict_txid
    };

    // Instantiate a brand-new MakerService against the same SQLite DB, Wallet, and SimWallet.
    let recovered_maker =
        MakerService::open(maker_licash.wallet.clone(), maker_btc.clone(), maker_cfg)
            .expect("recovered MakerService::open");

    let persisted = recovered_maker
        .active_outgoing_sweeps()
        .expect("recovered active_outgoing_sweeps");
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].state, OutgoingSweepState::Locked);
    assert_eq!(persisted[0].conflict_txid, expected_conflict_txid);

    // First poll broadcasts the persisted conflict tx from SQLite.
    let pass1 = recovered_maker
        .poll_outgoing_sweeps()
        .await
        .expect("recovered poll pass 1");
    assert_eq!(pass1.len(), 1);
    assert_eq!(pass1[0].previous_state, OutgoingSweepState::Locked);
    assert_eq!(
        pass1[0].current_state,
        OutgoingSweepState::ConflictBroadcast
    );
    assert!(matches!(
        &pass1[0].action,
        OutgoingSweepAction::BroadcastConflict { conflict_txid, .. }
            if conflict_txid == &expected_conflict_txid.to_string()
    ));
    assert_eq!(
        sim.mempool_len(),
        1,
        "persisted conflict tx must be in mempool"
    );

    // Mine 2 blocks + sync hub -> second poll settles Refunded and frees UTXO!
    sim.mine(2);
    hub.sync_from_sim(&sim);

    let pass2 = recovered_maker
        .poll_outgoing_sweeps()
        .await
        .expect("recovered poll pass 2");
    assert_eq!(pass2.len(), 1);
    assert_eq!(pass2[0].current_state, OutgoingSweepState::SettledRefunded);
    assert!(matches!(
        &pass2[0].action,
        OutgoingSweepAction::SettledRefunded { .. }
    ));
    assert!(recovered_maker
        .active_outgoing_sweeps()
        .expect("active sweeps after recovery")
        .is_empty());

    // Verify Maker L1 UTXO moved to conflict tx, Taker UTXO untouched, and Maker ecash refunded.
    let maker_utxos = maker_btc.list_unspent(1).await.expect("maker utxos");
    assert_eq!(maker_utxos.len(), 1);
    assert_eq!(maker_utxos[0].outpoint.txid, expected_conflict_txid);
    assert_ne!(maker_utxos[0].outpoint, maker_initial_utxo.outpoint);

    let taker_utxos = taker_btc.list_unspent(1).await.expect("taker utxos");
    assert_eq!(taker_utxos.len(), 1);
    assert_eq!(taker_utxos[0].outpoint, taker_initial_utxo.outpoint);

    assert!(
        held_ecash(&maker_licash.wallet) > Msat::sats(49_000),
        "recovered maker ecash should be refunded: got {:?}",
        held_ecash(&maker_licash.wallet)
    );
    assert_eq!(held_ecash(&taker_licash.wallet), Msat::ZERO);
}

#[tokio::test]
async fn sighash_type_injection_rejected_in_coinjoin_and_change_sweep() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    let taker_cj_utxo = sim.fund(&taker_btc, 5_500_000).expect("fund taker cj");
    let taker_sweep_utxo = sim.fund(&taker_btc, 100_000).expect("fund taker sweep");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 211, Some(&sim)).await;
    let taker_mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash
        .wallet
        .receive(&taker_mint)
        .expect("taker receive ecash");

    let maker_cfg = default_maker_config("sighash-maker");
    let maker = spawn_maker(&hub, &sim, 212, maker_cfg, 5_060_000).await;
    let maker_mint = hub.mint_payment(&maker.licash.wallet.address(), 50_000);
    maker
        .licash
        .wallet
        .receive(&maker_mint)
        .expect("maker receive ecash");

    let http = reqwest::Client::new();
    let bad_sighash = PsbtSighashType::from(EcdsaSighashType::NonePlusAnyoneCanPay);

    // 1. CoinJoin: inject NONE|ANYONECANPAY on Maker's input and send POST /v1/sign -> 400 Bad Request.
    let sk_cj = taker_btc
        .secret_key_for_outpoint(taker_cj_utxo.outpoint)
        .await
        .expect("sk cj lookup")
        .expect("sk cj present");
    let cj_round_id = "sighash-coinjoin-round".to_string();
    let equal_sat = 5_000_000u64;
    let podle_cj =
        PodleProof::create(&sk_cj, taker_cj_utxo.outpoint, &cj_round_id).expect("podle cj");
    let cj_fill: MakerFillResponse = http
        .post(format!("{}/v1/fill", maker.url))
        .json(&FillRequest {
            round_id: cj_round_id.clone(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat,
            target_delta_sat: None,
            podle: Some(podle_cj),
        })
        .send()
        .await
        .expect("cj fill http")
        .error_for_status()
        .expect("cj fill 2xx")
        .json()
        .await
        .expect("cj fill json");

    let taker_cj_contrib = TakerContribution {
        inputs: vec![UtxoRef {
            txid: taker_cj_utxo.outpoint.txid.to_string(),
            vout: taker_cj_utxo.outpoint.vout,
            amount_sat: taker_cj_utxo.amount_sat,
            script_pubkey_hex: hex::encode(taker_cj_utxo.script_pubkey.as_bytes()),
        }],
        equal_address: taker_btc.new_address(),
        change_address: taker_btc.new_address(),
        payment_sat: None,
    };
    let maker_cj_addr = Address::from_str(&cj_fill.equal_address)
        .expect("parse maker equal address")
        .require_network(Network::Regtest)
        .expect("regtest");
    let maker_cj_op = cj_fill.inputs[0].to_outpoint().expect("maker cj outpoint");
    let maker_cj_contrib = MakerContribution {
        maker_id: maker.service.config().maker_id.clone(),
        inputs: cj_fill.inputs.clone(),
        equal_address: maker_cj_addr,
        licash_address: cj_fill.licash_address().expect("maker licash address"),
        excess_sat: cj_fill.excess_sat,
        fee_sat: cj_fill.fee_sat,
    };

    let mut built_cj = build_changeless_coinjoin(
        RoundMode::CoinJoin,
        equal_sat,
        2_000,
        &taker_cj_contrib,
        &[maker_cj_contrib],
    )
    .expect("build coinjoin");
    let maker_cj_idx = built_cj
        .psbt
        .unsigned_tx
        .input
        .iter()
        .position(|txin| txin.previous_output == maker_cj_op)
        .expect("maker input index in coinjoin");
    built_cj.psbt.inputs[maker_cj_idx].sighash_type = Some(bad_sighash);

    let hub_info = taker_licash
        .wallet
        .hub_info(HUB_URL)
        .await
        .expect("hub_info");
    let locks = hub_info.locks.expect("hub locks");
    let expiry = locks.height + 30;
    let depth = 1u32.max(locks.tx_depth());
    let (cj_lock, cj_handovers) = taker_licash
        .wallet
        .lock_tx(
            HUB_URL,
            &built_cj.payees,
            &built_cj.unsigned_tx_bytes,
            TxLockTerms {
                start: None,
                expiry: Some(expiry),
                depth: Some(depth),
            },
        )
        .await
        .expect("lock_tx for coinjoin");

    let sign_resp = http
        .post(format!("{}/v1/sign", maker.url))
        .json(&SignRequest {
            round_id: cj_round_id.clone(),
            psbt_base64: psbt_to_base64(&built_cj.psbt),
            tx_handover_hex: hex::encode(cj_handovers[0].to_bytes()),
            min_depth: depth,
            expiry: cj_lock.expiry,
        })
        .send()
        .await
        .expect("sign http");
    assert_eq!(
        sign_resp.status(),
        StatusCode::BAD_REQUEST,
        "Maker must reject non-SIGHASH_ALL injection in CoinJoin /v1/sign"
    );
    assert!(
        maker
            .licash
            .wallet
            .owed_tx_locks()
            .expect("owed_tx_locks")
            .is_empty(),
        "Maker must never accept tx-lock or sign when sighash_type is injected"
    );

    // Abort the rejected CoinJoin reservation cleanly to release Maker's UTXO for ChangeSweep.
    let abort_resp: AbortResponse = http
        .post(format!("{}/v1/abort", maker.url))
        .json(&AbortRequest {
            round_id: cj_round_id,
            abort_token: cj_fill.abort_token,
            reason: "release after sighash rejection".to_string(),
        })
        .send()
        .await
        .expect("abort http")
        .error_for_status()
        .expect("abort 2xx")
        .json()
        .await
        .expect("abort json");
    assert!(
        abort_resp.released,
        "rejected CoinJoin reservation should still be abortable"
    );

    // 2. ChangeSweep: inject NONE|ANYONECANPAY on Maker's input and send POST /v1/sweep/lock -> 400 Bad Request.
    let merchant_btc = Arc::new(sim.new_wallet("merchant"));
    let merchant_addr = merchant_btc.new_address();
    let payment_sat = 80_000u64;
    let miner_fee_sat = 2 * estimate_p2wpkh_tx_vbytes(2, 2);
    let delta_sat = taker_sweep_utxo.amount_sat - payment_sat - miner_fee_sat;

    let sk_sweep = taker_btc
        .secret_key_for_outpoint(taker_sweep_utxo.outpoint)
        .await
        .expect("sk sweep lookup")
        .expect("sk sweep present");
    let sweep_round_id = "sighash-sweep-round".to_string();
    let podle_sweep = PodleProof::create(&sk_sweep, taker_sweep_utxo.outpoint, &sweep_round_id)
        .expect("podle sweep");
    let sweep_fill: MakerFillResponse = http
        .post(format!("{}/v1/fill", maker.url))
        .json(&FillRequest {
            round_id: sweep_round_id.clone(),
            mode: RoundMode::ChangeSweep,
            hub: HUB_URL.to_string(),
            equal_sat: delta_sat,
            target_delta_sat: Some(delta_sat),
            podle: Some(podle_sweep),
        })
        .send()
        .await
        .expect("sweep fill http")
        .error_for_status()
        .expect("sweep fill 2xx")
        .json()
        .await
        .expect("sweep fill json");

    let maker_sweep_addr = Address::from_str(&sweep_fill.equal_address)
        .expect("parse maker sweep address")
        .require_network(Network::Regtest)
        .expect("regtest");
    let maker_sweep_op = sweep_fill.inputs[0]
        .to_outpoint()
        .expect("maker sweep outpoint");
    let taker_sweep_ref = UtxoRef {
        txid: taker_sweep_utxo.outpoint.txid.to_string(),
        vout: taker_sweep_utxo.outpoint.vout,
        amount_sat: taker_sweep_utxo.amount_sat,
        script_pubkey_hex: hex::encode(taker_sweep_utxo.script_pubkey.as_bytes()),
    };
    let mut built_sweep = build_zero_change_payjoin(
        PayJoinDirection::ChangeSweep,
        payment_sat,
        miner_fee_sat,
        &[taker_sweep_ref],
        &merchant_addr,
        &sweep_fill.inputs,
        &maker_sweep_addr,
        taker_licash.wallet.address(),
        sweep_fill.fee_sat,
    )
    .expect("build zero-change sweep payjoin");
    let maker_sweep_idx = built_sweep
        .psbt
        .unsigned_tx
        .input
        .iter()
        .position(|txin| txin.previous_output == maker_sweep_op)
        .expect("maker input index in sweep");
    built_sweep.psbt.inputs[maker_sweep_idx].sighash_type = Some(bad_sighash);

    let sweep_lock_resp = http
        .post(format!("{}/v1/sweep/lock", maker.url))
        .json(&SweepLockRequest {
            round_id: sweep_round_id,
            psbt_base64: psbt_to_base64(&built_sweep.psbt),
            taker_licash_address_hex: hex::encode(taker_licash.wallet.address().to_bytes()),
            min_depth: depth,
            expiry,
        })
        .send()
        .await
        .expect("sweep lock http");
    assert_eq!(
        sweep_lock_resp.status(),
        StatusCode::BAD_REQUEST,
        "Maker must reject non-SIGHASH_ALL injection in ChangeSweep /v1/sweep/lock"
    );
    assert!(
        maker
            .service
            .active_outgoing_sweeps()
            .expect("active_outgoing_sweeps")
            .is_empty(),
        "Maker must never lock ecash on rejected /v1/sweep/lock"
    );
    assert_eq!(
        held_ecash(&maker.licash.wallet),
        Msat::sats(50_000),
        "Maker ecash balance must remain untouched"
    );
}

#[tokio::test]
async fn empty_conflict_window_expiry_rejected_in_both_directions() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // Part A (ChangeSweep): POST /v1/sweep/lock with expiry = tip + 1 -> 400 Bad Request, 0 ecash locked.
    let taker_a_btc = Arc::new(sim.new_wallet("taker-a"));
    let taker_a_utxo = sim.fund(&taker_a_btc, 100_000).expect("fund taker A");
    hub.sync_from_sim(&sim);

    let taker_a_licash = create_licash_wallet(&hub, 213, Some(&sim)).await;
    let merchant_btc = Arc::new(sim.new_wallet("merchant"));
    let merchant_addr = merchant_btc.new_address();

    let mut sweep_maker_cfg = default_maker_config("sweep-expiry-maker");
    sweep_maker_cfg.min_sweep_expiry_blocks = 1; // Even if misconfigured to 1, Maker clamps >= 2.
    let sweep_maker = spawn_maker(&hub, &sim, 214, sweep_maker_cfg, 200_000).await;
    let sweep_maker_mint = hub.mint_payment(&sweep_maker.licash.wallet.address(), 50_000);
    sweep_maker
        .licash
        .wallet
        .receive(&sweep_maker_mint)
        .expect("sweep maker receive ecash");

    let http = reqwest::Client::new();
    let payment_sat = 80_000u64;
    let miner_fee_sat = 2 * estimate_p2wpkh_tx_vbytes(2, 2);
    let delta_sat = taker_a_utxo.amount_sat - payment_sat - miner_fee_sat;

    let sk_a = taker_a_btc
        .secret_key_for_outpoint(taker_a_utxo.outpoint)
        .await
        .expect("sk A")
        .expect("sk A present");
    let sweep_round_id = "empty-window-sweep".to_string();
    let podle_a =
        PodleProof::create(&sk_a, taker_a_utxo.outpoint, &sweep_round_id).expect("podle A");
    let sweep_fill: MakerFillResponse = http
        .post(format!("{}/v1/fill", sweep_maker.url))
        .json(&FillRequest {
            round_id: sweep_round_id.clone(),
            mode: RoundMode::ChangeSweep,
            hub: HUB_URL.to_string(),
            equal_sat: delta_sat,
            target_delta_sat: Some(delta_sat),
            podle: Some(podle_a),
        })
        .send()
        .await
        .expect("sweep fill http")
        .error_for_status()
        .expect("sweep fill 2xx")
        .json()
        .await
        .expect("sweep fill json");

    let maker_sweep_addr = Address::from_str(&sweep_fill.equal_address)
        .expect("parse maker sweep addr")
        .require_network(Network::Regtest)
        .expect("regtest");
    let taker_a_ref = UtxoRef {
        txid: taker_a_utxo.outpoint.txid.to_string(),
        vout: taker_a_utxo.outpoint.vout,
        amount_sat: taker_a_utxo.amount_sat,
        script_pubkey_hex: hex::encode(taker_a_utxo.script_pubkey.as_bytes()),
    };
    let built_sweep = build_zero_change_payjoin(
        PayJoinDirection::ChangeSweep,
        payment_sat,
        miner_fee_sat,
        &[taker_a_ref],
        &merchant_addr,
        &sweep_fill.inputs,
        &maker_sweep_addr,
        taker_a_licash.wallet.address(),
        sweep_fill.fee_sat,
    )
    .expect("build sweep payjoin");

    let tip = sim.tip().height;
    let empty_window_resp = http
        .post(format!("{}/v1/sweep/lock", sweep_maker.url))
        .json(&SweepLockRequest {
            round_id: sweep_round_id,
            psbt_base64: psbt_to_base64(&built_sweep.psbt),
            taker_licash_address_hex: hex::encode(taker_a_licash.wallet.address().to_bytes()),
            min_depth: 1,
            expiry: tip + 1,
        })
        .send()
        .await
        .expect("sweep lock http");
    assert_eq!(
        empty_window_resp.status(),
        StatusCode::BAD_REQUEST,
        "Maker must reject empty (H, H+1) conflict window in ChangeSweep"
    );
    assert!(sweep_maker
        .service
        .active_outgoing_sweeps()
        .expect("active_outgoing_sweeps")
        .is_empty());
    assert_eq!(
        held_ecash(&sweep_maker.licash.wallet),
        Msat::sats(50_000),
        "Maker must lock 0 ecash when expiry window is empty"
    );

    // Part B (TopUp): malicious Maker advertising max_expiry_blocks = 1 is refused by Taker.
    let taker_b_btc = Arc::new(sim.new_wallet("taker-b"));
    sim.fund(&taker_b_btc, 50_000).expect("fund taker B");
    hub.sync_from_sim(&sim);

    let taker_b_licash = create_licash_wallet(&hub, 215, Some(&sim)).await;
    let taker_b_mint = hub.mint_payment(&taker_b_licash.wallet.address(), 50_000);
    taker_b_licash
        .wallet
        .receive(&taker_b_mint)
        .expect("taker B receive ecash");

    let mut malicious_maker_cfg = default_maker_config("short-expiry-maker");
    malicious_maker_cfg.max_expiry_blocks = 1;
    malicious_maker_cfg.fee_base_sat = 0;
    malicious_maker_cfg.fee_ppm = 0;
    let malicious_maker = spawn_maker(&hub, &sim, 216, malicious_maker_cfg, 200_000).await;

    let transport = HttpTransport::direct(vec![malicious_maker.url.clone()]).expect("transport");
    let taker_b = TakerClient::new(taker_b_licash.wallet.clone(), taker_b_btc.clone());

    let err = taker_b
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_addr.clone(),
                payment_sat: 80_000,
                direction: PayJoinDirectionPreference::TopUp,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 12,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect_err("Taker must refuse Maker whose max_expiry_blocks < lock_expiry_blocks");
    assert!(
        matches!(err, CoreError::InsufficientMakers { .. }),
        "expected CoreError::InsufficientMakers, got {err:?}"
    );
    assert_eq!(
        held_ecash(&taker_b_licash.wallet),
        Msat::sats(50_000),
        "Taker must lock 0 ecash when refusing malicious short-expiry Maker"
    );
    assert!(taker_b.active_rounds().expect("active_rounds").is_empty());

    // Passing lock_expiry_blocks = 1 directly must fail with CoreError::Validation(_).
    let validation_err = taker_b
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_addr,
                payment_sat: 80_000,
                direction: PayJoinDirectionPreference::TopUp,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 1,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect_err("lock_expiry_blocks = 1 must be rejected as Validation error");
    assert!(
        matches!(validation_err, CoreError::Validation(_)),
        "expected CoreError::Validation, got {validation_err:?}"
    );
    assert_eq!(held_ecash(&taker_b_licash.wallet), Msat::sats(50_000));
}

#[tokio::test]
async fn change_sweep_rejects_underfunded_conflict_utxo_at_high_feerate() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // Part 1: At 50 sat/vB, a Maker with a single tiny 1_000 sat UTXO cannot afford its conflict tx.
    sim.set_feerate_sat_per_vb(50);

    let taker_btc = Arc::new(sim.new_wallet("taker-high-fee"));
    sim.fund(&taker_btc, 100_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 217, Some(&sim)).await;
    let merchant_btc = Arc::new(sim.new_wallet("merchant"));
    let merchant_addr = merchant_btc.new_address();

    let mut tiny_maker_cfg = default_maker_config("tiny-utxo-maker");
    tiny_maker_cfg.conflict_fee_sat = None;
    let tiny_maker = spawn_maker(&hub, &sim, 218, tiny_maker_cfg, 1_000).await;
    let tiny_mint = hub.mint_payment(&tiny_maker.licash.wallet.address(), 50_000);
    tiny_maker
        .licash
        .wallet
        .receive(&tiny_mint)
        .expect("tiny maker receive ecash");

    let transport = HttpTransport::direct(vec![tiny_maker.url.clone()]).expect("transport");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());

    let err = taker
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_addr.clone(),
                payment_sat: 70_000,
                direction: PayJoinDirectionPreference::ChangeSweep,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect_err("Maker with 1_000 sat UTXO at 50 sat/vB must reject ChangeSweep");
    assert!(
        matches!(err, CoreError::MakerError { .. }),
        "expected MakerError from underfunded conflict UTXO, got {err:?}"
    );
    assert!(tiny_maker
        .service
        .active_outgoing_sweeps()
        .expect("active_outgoing_sweeps")
        .is_empty());
    assert_eq!(
        held_ecash(&tiny_maker.licash.wallet),
        Msat::sats(50_000),
        "Maker must lock 0 ecash when its UTXO cannot cover conflict fee + dust"
    );

    // Part 2: Direct HTTP test — fill at 1 sat/vB with a 2_000 sat UTXO, then spike feerate to
    // 50 sat/vB before POST /v1/sweep/lock -> 409 Conflict (never silently clamps conflict_fee_sat).
    sim.set_feerate_sat_per_vb(1);

    let taker2_btc = Arc::new(sim.new_wallet("taker-spike"));
    let taker2_utxo = sim.fund(&taker2_btc, 100_000).expect("fund taker 2");
    hub.sync_from_sim(&sim);

    let taker2_licash = create_licash_wallet(&hub, 219, Some(&sim)).await;

    let mut spike_maker_cfg = default_maker_config("spike-maker");
    spike_maker_cfg.conflict_fee_sat = None;
    let spike_maker = spawn_maker(&hub, &sim, 220, spike_maker_cfg, 2_000).await;
    let spike_mint = hub.mint_payment(&spike_maker.licash.wallet.address(), 50_000);
    spike_maker
        .licash
        .wallet
        .receive(&spike_mint)
        .expect("spike maker receive ecash");

    let http = reqwest::Client::new();
    let payment_sat = 70_000u64;
    // Set miner_fee_sat high enough to satisfy the 50 sat/vB PSBT miner-fee floor after the spike
    // so /v1/sweep/lock reaches the conflict-fee affordability guard and returns 409 Conflict.
    let miner_fee_sat = 50 * estimate_p2wpkh_tx_vbytes(2, 2);
    let delta_sat = taker2_utxo.amount_sat - payment_sat - miner_fee_sat;

    let sk2 = taker2_btc
        .secret_key_for_outpoint(taker2_utxo.outpoint)
        .await
        .expect("sk2")
        .expect("sk2 present");
    let round_id = "feerate-spike-sweep".to_string();
    let podle2 = PodleProof::create(&sk2, taker2_utxo.outpoint, &round_id).expect("podle 2");

    let fill_resp: MakerFillResponse = http
        .post(format!("{}/v1/fill", spike_maker.url))
        .json(&FillRequest {
            round_id: round_id.clone(),
            mode: RoundMode::ChangeSweep,
            hub: HUB_URL.to_string(),
            equal_sat: delta_sat,
            target_delta_sat: Some(delta_sat),
            podle: Some(podle2),
        })
        .send()
        .await
        .expect("spike fill http")
        .error_for_status()
        .expect("fill at 1 sat/vB with 2_000 sat UTXO should succeed")
        .json()
        .await
        .expect("spike fill json");

    let maker_out_addr = Address::from_str(&fill_resp.equal_address)
        .expect("parse maker addr")
        .require_network(Network::Regtest)
        .expect("regtest");
    let taker2_ref = UtxoRef {
        txid: taker2_utxo.outpoint.txid.to_string(),
        vout: taker2_utxo.outpoint.vout,
        amount_sat: taker2_utxo.amount_sat,
        script_pubkey_hex: hex::encode(taker2_utxo.script_pubkey.as_bytes()),
    };
    let built = build_zero_change_payjoin(
        PayJoinDirection::ChangeSweep,
        payment_sat,
        miner_fee_sat,
        &[taker2_ref],
        &merchant_addr,
        &fill_resp.inputs,
        &maker_out_addr,
        taker2_licash.wallet.address(),
        fill_resp.fee_sat,
    )
    .expect("build spike sweep payjoin");

    // Raise feerate to 50 sat/vB before calling /v1/sweep/lock!
    sim.set_feerate_sat_per_vb(50);
    let expiry = sim.tip().height + 30;

    let lock_resp = http
        .post(format!("{}/v1/sweep/lock", spike_maker.url))
        .json(&SweepLockRequest {
            round_id,
            psbt_base64: psbt_to_base64(&built.psbt),
            taker_licash_address_hex: hex::encode(taker2_licash.wallet.address().to_bytes()),
            min_depth: 1,
            expiry,
        })
        .send()
        .await
        .expect("spike sweep lock http");
    assert_eq!(
        lock_resp.status(),
        StatusCode::CONFLICT,
        "Maker must return 409 Conflict instead of clamping conflict_fee_sat downward"
    );
    assert!(spike_maker
        .service
        .active_outgoing_sweeps()
        .expect("active_outgoing_sweeps")
        .is_empty());
    assert_eq!(
        held_ecash(&spike_maker.licash.wallet),
        Msat::sats(50_000),
        "Maker must lock 0 ecash when feerate spikes past conflict UTXO capacity"
    );
}

#[derive(Clone)]
struct HangOnSignProxyState {
    client: reqwest::Client,
    target_url: String,
    hit: Arc<tokio::sync::Notify>,
}

async fn proxy_offer(
    State(state): State<HangOnSignProxyState>,
) -> Result<Json<MakerOffer>, StatusCode> {
    let resp = state
        .client
        .get(format!("{}/v1/offer", state.target_url))
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let offer = resp
        .json::<MakerOffer>()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(offer))
}

async fn proxy_fill(
    State(state): State<HangOnSignProxyState>,
    Json(req): Json<FillRequest>,
) -> Result<Json<MakerFillResponse>, StatusCode> {
    let resp = state
        .client
        .post(format!("{}/v1/fill", state.target_url))
        .json(&req)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !resp.status().is_success() {
        return Err(StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY));
    }
    let body = resp
        .json::<MakerFillResponse>()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(body))
}

async fn proxy_abort(
    State(state): State<HangOnSignProxyState>,
    Json(req): Json<AbortRequest>,
) -> Result<Json<AbortResponse>, StatusCode> {
    let resp = state
        .client
        .post(format!("{}/v1/abort", state.target_url))
        .json(&req)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !resp.status().is_success() {
        return Err(StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY));
    }
    let body = resp
        .json::<AbortResponse>()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(body))
}

async fn proxy_hang_on_sign(
    State(state): State<HangOnSignProxyState>,
    Json(_req): Json<SignRequest>,
) -> StatusCode {
    state.hit.notify_one();
    std::future::pending::<StatusCode>().await
}

#[tokio::test]
async fn topup_flaky_maker_conflict_refund_and_taker_crash_recovery() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Part A: Flaky Maker refuses signing -> Taker broadcasts pre-signed conflict tx and refunds ecash.
    {
        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let hub = InProcessHub::new(HUB_URL, &sim);

        let taker_btc = Arc::new(sim.new_wallet("taker-a"));
        sim.fund(&taker_btc, 50_000).expect("fund taker A");
        hub.sync_from_sim(&sim);

        let taker_licash = create_licash_wallet(&hub, 221, Some(&sim)).await;
        let mint = hub.mint_payment(&taker_licash.wallet.address(), 50_000);
        taker_licash
            .wallet
            .receive(&mint)
            .expect("taker A receive ecash");

        let mut maker_cfg = default_maker_config("flaky-topup-maker");
        maker_cfg.refuse_signing_for_test = true;
        maker_cfg.min_depth = 1;
        let maker = spawn_maker(&hub, &sim, 222, maker_cfg, 200_000).await;

        let merchant_btc = Arc::new(sim.new_wallet("merchant-a"));
        let transport = HttpTransport::direct(vec![maker.url.clone()]).expect("transport");
        let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());

        let err = taker
            .run_payjoin(
                &transport,
                &PayJoinConfig {
                    hub_url: HUB_URL.to_string(),
                    recipient_address: merchant_btc.new_address(),
                    payment_sat: 80_000,
                    direction: PayJoinDirectionPreference::TopUp,
                    miner_fee_sat: None,
                    conflict_fee_sat: None,
                    lock_expiry_blocks: 30,
                    min_depth: 1,
                    min_confirmations: 1,
                },
            )
            .await
            .expect_err("TopUp with flaky Maker must fail and broadcast conflict tx");
        assert!(
            err.to_string().contains("failed to sign") || err.to_string().contains("conflict"),
            "unexpected error: {err}"
        );
        assert_eq!(
            sim.mempool_len(),
            1,
            "Taker's pre-signed conflict tx must be in mempool"
        );
        let active = taker.active_rounds().expect("active_rounds");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].state, TakerRoundState::ConflictBroadcast);

        sim.mine(2);
        hub.sync_from_sim(&sim);

        let recovered = taker.recover_rounds().await.expect("recover_rounds");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].current_state, TakerRoundState::SettledRefunded);
        assert!(matches!(
            recovered[0].action,
            RecoveryAction::SettledRefunded { .. }
        ));
        assert!(taker.active_rounds().expect("active_rounds").is_empty());
        assert!(
            held_ecash(&taker_licash.wallet) > Msat::sats(49_000),
            "Taker ecash must be refunded after conflict confirmation: got {:?}",
            held_ecash(&taker_licash.wallet)
        );
        assert_eq!(held_ecash(&maker.licash.wallet), Msat::ZERO);
    }

    // Part B: Taker crashes in `Locked` state right after `lock_tx` during TopUp -> keyless recovery
    // broadcasts pre-signed conflict tx and settles `SettledRefunded`.
    {
        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let hub = InProcessHub::new(HUB_URL, &sim);

        let taker_btc = Arc::new(sim.new_wallet("taker-b"));
        sim.fund(&taker_btc, 50_000).expect("fund taker B");
        hub.sync_from_sim(&sim);

        let taker_licash = create_licash_wallet(&hub, 223, Some(&sim)).await;
        let mint = hub.mint_payment(&taker_licash.wallet.address(), 50_000);
        taker_licash
            .wallet
            .receive(&mint)
            .expect("taker B receive ecash");

        let mut maker_cfg = default_maker_config("crash-topup-maker");
        maker_cfg.min_depth = 1;
        let maker = spawn_maker(&hub, &sim, 224, maker_cfg, 200_000).await;

        // Proxy hangs when `/v1/sign` is hit (immediately after Taker persists `Locked` to SQLite),
        // letting `tokio::select!` simulate a hard crash before signing/broadcast.
        let sign_hit = Arc::new(tokio::sync::Notify::new());
        let proxy_state = HangOnSignProxyState {
            client: reqwest::Client::new(),
            target_url: maker.url.clone(),
            hit: Arc::clone(&sign_hit),
        };
        let proxy_router = Router::new()
            .route("/v1/offer", get(proxy_offer))
            .route("/v1/fill", post(proxy_fill))
            .route("/v1/abort", post(proxy_abort))
            .route("/v1/sign", post(proxy_hang_on_sign))
            .with_state(proxy_state);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_url = format!("http://{}", listener.local_addr().expect("proxy addr"));
        let proxy_task = tokio::spawn(async move {
            let _ = axum::serve(listener, proxy_router).await;
        });

        let merchant_btc = Arc::new(sim.new_wallet("merchant-b"));
        let temp_dir = tempfile::tempdir().expect("taker db tempdir");
        let state_db = temp_dir.path().join("taker-topup.sqlite");

        {
            let transport = HttpTransport::direct(vec![proxy_url]).expect("transport");
            let taker = TakerClient::open(
                taker_licash.wallet.clone(),
                taker_btc.clone(),
                Some(&state_db),
            )
            .expect("open taker with persistent SQLite store");

            let cfg = PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_btc.new_address(),
                payment_sat: 80_000,
                direction: PayJoinDirectionPreference::TopUp,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            };

            tokio::select! {
                res = taker.run_payjoin(&transport, &cfg) => {
                    panic!("run_payjoin should have been aborted after lock_tx, got {res:?}");
                }
                _ = sign_hit.notified() => {}
            }
            assert_eq!(
                sim.mempool_len(),
                0,
                "no tx broadcast before simulated crash"
            );
        }

        proxy_task.abort();
        let _ = proxy_task.await;

        // Reopen with keyless ChainSource (`NoSigningWallet`) against the same SQLite DB.
        let keyless_btc = Arc::new(SplitBackend::new(sim.clone(), NoSigningWallet));
        let recovered_taker =
            TakerClient::open(taker_licash.wallet.clone(), keyless_btc, Some(&state_db))
                .expect("reopen keyless taker");

        let interrupted = recovered_taker
            .interrupted_rounds()
            .expect("interrupted_rounds");
        assert_eq!(interrupted.len(), 1);
        assert_eq!(interrupted[0].state, TakerRoundState::Locked);
        let lock_id = interrupted[0]
            .lock_id
            .clone()
            .expect("lock_id persisted before crash");

        let pass1 = recovered_taker
            .recover_rounds()
            .await
            .expect("keyless recover pass 1");
        assert_eq!(pass1.len(), 1);
        assert_eq!(pass1[0].previous_state, TakerRoundState::Locked);
        assert_eq!(pass1[0].current_state, TakerRoundState::ConflictBroadcast);
        assert!(matches!(
            &pass1[0].action,
            RecoveryAction::BroadcastConflict { lock_id: lid, .. } if lid == &lock_id
        ));
        assert_eq!(
            sim.mempool_len(),
            1,
            "keyless recovery must broadcast pre-signed conflict tx"
        );

        sim.mine(2);
        hub.sync_from_sim(&sim);

        let pass2 = recovered_taker
            .recover_rounds()
            .await
            .expect("keyless recover pass 2");
        assert_eq!(pass2.len(), 1);
        assert_eq!(pass2[0].current_state, TakerRoundState::SettledRefunded);
        assert_eq!(pass2[0].action, RecoveryAction::SettledRefunded { lock_id });
        assert!(recovered_taker
            .active_rounds()
            .expect("active_rounds")
            .is_empty());
        assert!(
            held_ecash(&taker_licash.wallet) > Msat::sats(49_000),
            "Taker ecash must be refunded after keyless recovery: got {:?}",
            held_ecash(&taker_licash.wallet)
        );
    }
}

#[tokio::test]
async fn p2tr_recipient_and_multi_utxo_zero_change_payjoin_at_1sat_vb() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    sim.set_feerate_sat_per_vb(1);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // Real Taproot P2TR (`bcrt1p...`) recipient address.
    let secp = Secp256k1::new();
    let recipient_sk = SecretKey::from_slice(&[0x42; 32]).expect("p2tr secret key");
    let (xonly, _parity) = PublicKey::from_secret_key(&secp, &recipient_sk).x_only_public_key();
    let p2tr_recipient = Address::p2tr(&secp, xonly, None, Network::Regtest);
    assert!(
        p2tr_recipient.to_string().starts_with("bcrt1p"),
        "expected regtest P2TR address, got {p2tr_recipient}"
    );

    // Maker: 200_000 sat BTC + 25_000 sat Licash with max_ecash_spend_sat = Some(25_000).
    let mut maker_cfg = default_maker_config("p2tr-sweep-maker");
    maker_cfg.max_ecash_spend_sat = Some(25_000);
    maker_cfg.fee_base_sat = 500;
    maker_cfg.fee_ppm = 500;
    maker_cfg.min_depth = 1;
    let maker = spawn_maker(&hub, &sim, 225, maker_cfg, 200_000).await;
    let maker_mint = hub.mint_payment(&maker.licash.wallet.address(), 25_000);
    maker
        .licash
        .wallet
        .receive(&maker_mint)
        .expect("maker receive ecash");

    // Taker: one oversized 200_000 sat UTXO (~120k change > 25k cap!) + two 50_000 sat UTXOs
    // (combined 100_000 sat -> ~19.7k change fits inside Maker's 25k cap!).
    let taker_btc = Arc::new(sim.new_wallet("p2tr-taker"));
    let oversized_utxo = sim.fund(&taker_btc, 200_000).expect("fund oversized utxo");
    let small_utxo_1 = sim.fund(&taker_btc, 50_000).expect("fund small utxo 1");
    let small_utxo_2 = sim.fund(&taker_btc, 50_000).expect("fund small utxo 2");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 226, Some(&sim)).await;
    let transport = HttpTransport::direct(vec![maker.url.clone()]).expect("transport");
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());

    let payment_sat = 80_000u64;
    let outcome = taker
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: p2tr_recipient.clone(),
                payment_sat,
                direction: PayJoinDirectionPreference::ChangeSweep,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect("P2TR multi-UTXO ChangeSweep at 1 sat/vB must succeed");

    assert_eq!(outcome.direction, PayJoinDirection::ChangeSweep);
    assert_eq!(outcome.payment_sat, payment_sat);

    let actual_tx: Transaction = deserialize_hex(&outcome.tx_hex).expect("deserialize tx");
    assert_eq!(actual_tx.compute_txid(), outcome.txid);
    assert_eq!(
        actual_tx.input.len(),
        3,
        "expected 2 taker inputs + 1 maker input"
    );
    assert_eq!(
        actual_tx.output.len(),
        2,
        "expected exact 2 outputs (zero change)"
    );

    // Verify Taker selected the two 50_000 sat UTXOs and left the oversized 200_000 sat UTXO untouched.
    let tx_inputs: Vec<OutPoint> = actual_tx.input.iter().map(|i| i.previous_output).collect();
    assert!(tx_inputs.contains(&small_utxo_1.outpoint));
    assert!(tx_inputs.contains(&small_utxo_2.outpoint));
    assert!(!tx_inputs.contains(&oversized_utxo.outpoint));

    // Verify P2TR recipient output and Maker output.
    let p2tr_outs: Vec<u64> = actual_tx
        .output
        .iter()
        .filter(|o| o.script_pubkey == p2tr_recipient.script_pubkey())
        .map(|o| o.value.to_sat())
        .collect();
    assert_eq!(p2tr_outs, vec![payment_sat]);

    // Build an unsigned PSBT from actual_tx to compare `estimate_p2wpkh_psbt_vbytes`.
    let mut stripped_tx = actual_tx.clone();
    for txin in &mut stripped_tx.input {
        txin.script_sig = bitcoin::ScriptBuf::new();
        txin.witness.clear();
    }
    let unsigned_psbt = Psbt::from_unsigned_tx(stripped_tx).expect("Psbt::from_unsigned_tx");
    let expected_psbt_vbytes = estimate_p2wpkh_psbt_vbytes(&unsigned_psbt);
    let p2wpkh_only_vbytes = estimate_p2wpkh_tx_vbytes(3, 2);
    assert_eq!(
        expected_psbt_vbytes,
        p2wpkh_only_vbytes + 12,
        "P2TR output adds +12 vB over P2WPKH-only estimate"
    );
    assert_eq!(
        outcome.miner_fee_sat, expected_psbt_vbytes,
        "at 1 sat/vB, miner_fee_sat must equal estimate_p2wpkh_psbt_vbytes"
    );
    assert!(
        (actual_tx.vsize() as u64) <= outcome.miner_fee_sat,
        "actual vsize ({}) must be <= miner_fee_sat ({}) so actual feerate >= 1.0 sat/vB",
        actual_tx.vsize(),
        outcome.miner_fee_sat
    );

    // Mine 2 blocks, sync hub, and verify settlement.
    sim.mine(2);
    hub.sync_from_sim(&sim);

    let taker_settled = taker
        .poll_owed_locks()
        .await
        .expect("taker poll_owed_locks");
    assert_eq!(taker_settled.len(), 1);
    assert_eq!(taker_settled[0].settled, Some(Settled::Pay));

    let maker_updates = maker
        .service
        .poll_outgoing_sweeps()
        .await
        .expect("maker poll_outgoing_sweeps");
    assert_eq!(maker_updates.len(), 1);
    assert_eq!(
        maker_updates[0].current_state,
        OutgoingSweepState::SettledPaid
    );

    assert_eq!(
        held_ecash(&taker_licash.wallet),
        Msat::sats(outcome.offchain_payout_sat)
    );
    let taker_remaining = taker_btc
        .list_unspent(1)
        .await
        .expect("taker remaining utxos");
    assert_eq!(taker_remaining.len(), 1);
    assert_eq!(taker_remaining[0].outpoint, oversized_utxo.outpoint);
    assert_eq!(taker_remaining[0].amount_sat, 200_000);
}

#[tokio::test]
async fn bdk_wallet_bidirectional_zero_change_payjoin() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // BDK P2WPKH descriptor wallets for both Taker and Maker.
    let (taker_ext, taker_int) = BdkWallet::generate_descriptors(Network::Regtest).unwrap();
    let taker_bdk = BdkWallet::open(Network::Regtest, &taker_ext, &taker_int, None).unwrap();
    let taker_addr_1 = taker_bdk.new_address().unwrap();
    sim.fund_address(&taker_addr_1, 100_000).unwrap();

    let (maker_ext, maker_int) = BdkWallet::generate_descriptors(Network::Regtest).unwrap();
    let maker_bdk = BdkWallet::open(Network::Regtest, &maker_ext, &maker_int, None).unwrap();
    let maker_addr = maker_bdk.new_address().unwrap();
    sim.fund_address(&maker_addr, 200_000).unwrap();

    taker_bdk.sync_from_sim(&sim).unwrap();
    maker_bdk.sync_from_sim(&sim).unwrap();
    hub.sync_from_sim(&sim);

    // Taker starts with 0 LiCash ecash (wired with `Some(&sim)` for incoming ChangeSweep guards).
    let taker_licash = create_licash_wallet(&hub, 227, Some(&sim)).await;
    assert_eq!(held_ecash(&taker_licash.wallet), Msat::ZERO);

    let maker_licash = create_licash_wallet(&hub, 228, Some(&sim)).await;
    let maker_mint = hub.mint_payment(&maker_licash.wallet.address(), 50_000);
    maker_licash
        .wallet
        .receive(&maker_mint)
        .expect("maker receive ecash");

    let maker_backend = Arc::new(SplitBackend::new(sim.clone(), maker_bdk.clone()));
    let mut maker_cfg = default_maker_config("bdk-bidirectional-maker");
    maker_cfg.require_podle = true;
    maker_cfg.fee_base_sat = 500;
    maker_cfg.fee_ppm = 500;
    maker_cfg.min_depth = 1;
    let maker_service = Arc::new(
        MakerService::open(maker_licash.wallet.clone(), maker_backend, maker_cfg)
            .expect("MakerService::open"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let maker_url = format!("http://{}", listener.local_addr().unwrap());
    let router = maker_service.clone().router();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let merchant_btc = Arc::new(sim.new_wallet("bdk-merchant"));
    let taker_backend = Arc::new(SplitBackend::new(sim.clone(), taker_bdk.clone()));
    let transport = HttpTransport::direct(vec![maker_url]).unwrap();
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_backend);

    // Round 1: Auto -> ChangeSweep with real BDK PoDLE proof.
    let r1 = taker
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_btc.new_address(),
                payment_sat: 80_000,
                direction: PayJoinDirectionPreference::Auto,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect("BDK Round 1 Auto -> ChangeSweep must succeed");

    assert_eq!(r1.direction, PayJoinDirection::ChangeSweep);
    let tx1: Transaction = deserialize_hex(&r1.tx_hex).expect("deserialize tx1");
    assert_eq!(tx1.input.len(), 2);
    assert_eq!(
        tx1.output.len(),
        2,
        "Round 1 must be strictly 2-output zero-change"
    );

    sim.mine(2);
    hub.sync_from_sim(&sim);
    taker_bdk.sync_from_sim(&sim).unwrap();
    maker_bdk.sync_from_sim(&sim).unwrap();

    let r1_taker_settled = taker.poll_owed_locks().await.expect("r1 taker settle");
    assert_eq!(r1_taker_settled.len(), 1);
    assert_eq!(r1_taker_settled[0].settled, Some(Settled::Pay));

    let r1_maker_updates = maker_service
        .poll_outgoing_sweeps()
        .await
        .expect("r1 maker settle");
    assert_eq!(r1_maker_updates.len(), 1);
    assert_eq!(
        r1_maker_updates[0].current_state,
        OutgoingSweepState::SettledPaid
    );

    let taker_ecash_after_r1 = held_ecash(&taker_licash.wallet);
    assert_eq!(taker_ecash_after_r1, Msat::sats(r1.offchain_payout_sat));
    let maker_utxos_r1 = maker_bdk.list_unspent(1).await.unwrap();
    assert_eq!(maker_utxos_r1.len(), 1);
    assert_eq!(maker_utxos_r1[0].amount_sat, 200_000 + r1.delta_sat);

    // Round 2: Fund Taker BDK with a fresh 50_000 sat UTXO and pay 60_000 sat with Auto -> TopUp
    // spending freshly swept LiCash ecash + a fresh BDK PoDLE proof.
    let taker_addr_2 = taker_bdk.new_address().unwrap();
    sim.fund_address(&taker_addr_2, 50_000).unwrap();
    taker_bdk.sync_from_sim(&sim).unwrap();
    maker_bdk.sync_from_sim(&sim).unwrap();
    hub.sync_from_sim(&sim);

    let maker_ecash_before_r2 = held_ecash(&maker_licash.wallet);
    let r2 = taker
        .run_payjoin(
            &transport,
            &PayJoinConfig {
                hub_url: HUB_URL.to_string(),
                recipient_address: merchant_btc.new_address(),
                payment_sat: 60_000,
                direction: PayJoinDirectionPreference::Auto,
                miner_fee_sat: None,
                conflict_fee_sat: None,
                lock_expiry_blocks: 30,
                min_depth: 1,
                min_confirmations: 1,
            },
        )
        .await
        .expect("BDK Round 2 Auto -> TopUp must succeed");

    assert_eq!(r2.direction, PayJoinDirection::TopUp);
    let tx2: Transaction = deserialize_hex(&r2.tx_hex).expect("deserialize tx2");
    assert_eq!(tx2.input.len(), 2);
    assert_eq!(
        tx2.output.len(),
        2,
        "Round 2 must be strictly 2-output zero-change"
    );

    sim.mine(2);
    hub.sync_from_sim(&sim);
    taker_bdk.sync_from_sim(&sim).unwrap();
    maker_bdk.sync_from_sim(&sim).unwrap();

    let r2_maker_settled = maker_service
        .poll_settlements()
        .await
        .expect("r2 maker settle");
    assert_eq!(r2_maker_settled.len(), 1);
    assert_eq!(r2_maker_settled[0].settled, Some(Settled::Pay));

    let r2_taker_recovered = taker.recover_rounds().await.expect("r2 taker recover");
    assert_eq!(r2_taker_recovered.len(), 1);
    assert_eq!(
        r2_taker_recovered[0].current_state,
        TakerRoundState::SettledPaid
    );

    assert_eq!(
        held_ecash(&maker_licash.wallet),
        maker_ecash_before_r2 + Msat::sats(r2.offchain_payout_sat)
    );
    let maker_utxos_r2 = maker_bdk.list_unspent(1).await.unwrap();
    assert_eq!(maker_utxos_r2.len(), 1);
    assert_eq!(
        maker_utxos_r2[0].amount_sat,
        (200_000 + r1.delta_sat) - r2.delta_sat
    );
    let merchant_utxos = merchant_btc.list_unspent(1).await.unwrap();
    let merchant_total: u64 = merchant_utxos.iter().map(|u| u.amount_sat).sum();
    assert_eq!(merchant_total, 80_000 + 60_000);
}

#[derive(Clone)]
struct UnsignedFinalizeProxyState {
    client: reqwest::Client,
    target_url: String,
}

async fn uf_proxy_offer(
    State(state): State<UnsignedFinalizeProxyState>,
) -> Result<Json<MakerOffer>, StatusCode> {
    let resp = state
        .client
        .get(format!("{}/v1/offer", state.target_url))
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let offer = resp
        .json::<MakerOffer>()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(offer))
}

async fn uf_proxy_fill(
    State(state): State<UnsignedFinalizeProxyState>,
    Json(req): Json<FillRequest>,
) -> Result<Json<MakerFillResponse>, StatusCode> {
    let resp = state
        .client
        .post(format!("{}/v1/fill", state.target_url))
        .json(&req)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !resp.status().is_success() {
        return Err(StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY));
    }
    let body = resp
        .json::<MakerFillResponse>()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(body))
}

async fn uf_proxy_abort(
    State(state): State<UnsignedFinalizeProxyState>,
    Json(req): Json<AbortRequest>,
) -> Result<Json<AbortResponse>, StatusCode> {
    let resp = state
        .client
        .post(format!("{}/v1/abort", state.target_url))
        .json(&req)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !resp.status().is_success() {
        return Err(StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY));
    }
    let body = resp
        .json::<AbortResponse>()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(body))
}

async fn uf_proxy_sweep_lock(
    State(state): State<UnsignedFinalizeProxyState>,
    Json(req): Json<SweepLockRequest>,
) -> Result<Json<SweepLockResponse>, StatusCode> {
    let resp = state
        .client
        .post(format!("{}/v1/sweep/lock", state.target_url))
        .json(&req)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !resp.status().is_success() {
        return Err(StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY));
    }
    let body = resp
        .json::<SweepLockResponse>()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(body))
}

async fn uf_proxy_sweep_finalize(
    Json(req): Json<SweepFinalizeRequest>,
) -> Result<Json<SweepFinalizeResponse>, StatusCode> {
    let psbt = psbt_from_base64(&req.partial_psbt_base64).map_err(|_| StatusCode::BAD_REQUEST)?;
    // Return matching `txid` with the unsigned transaction (empty witnesses!).
    let unsigned_tx = psbt.unsigned_tx;
    let real_txid = unsigned_tx.compute_txid();
    let unsigned_tx_hex = serialize_hex(&unsigned_tx);
    Ok(Json(SweepFinalizeResponse {
        round_id: req.round_id,
        txid: real_txid.to_string(),
        tx_hex: unsigned_tx_hex,
    }))
}

/// [`ChainSource`] wrapper over [`SimChain`] that overrides `tip().height` when `tip_override > 0`
/// while delegating `get_txout`, `get_confirmed_txout`, `broadcast`, `checkpoint`, and feerate.
struct TipOverrideChain {
    inner: SimChain,
    tip_override: Arc<AtomicU32>,
}

impl ChainSource for TipOverrideChain {
    fn network(&self) -> Network {
        self.inner.network()
    }

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>> {
        let override_height = self.tip_override.load(Ordering::SeqCst);
        Box::pin(async move {
            let mut tip = ChainSource::tip(&self.inner).await?;
            if override_height > 0 {
                tip.height = override_height;
            }
            Ok(tip)
        })
    }

    fn get_txout(&self, outpoint: OutPoint) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        ChainSource::get_txout(&self.inner, outpoint)
    }

    fn get_confirmed_txout(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        ChainSource::get_confirmed_txout(&self.inner, outpoint)
    }

    fn broadcast(&self, tx: &Transaction) -> BoxFuture<'_, Result<Txid, BtcError>> {
        ChainSource::broadcast(&self.inner, tx)
    }

    fn checkpoint(
        &self,
        height: u32,
    ) -> BoxFuture<'_, Result<licash::chain::Checkpoint, BtcError>> {
        ChainSource::checkpoint(&self.inner, height)
    }

    fn estimate_feerate_sat_per_vb(
        &self,
        conf_target: u32,
    ) -> BoxFuture<'_, Result<u64, BtcError>> {
        ChainSource::estimate_feerate_sat_per_vb(&self.inner, conf_target)
    }
}

#[tokio::test]
async fn change_sweep_rejects_unsigned_finalize_tx_and_rbf_recovers_mempool_stuck_before_expiry() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Part A: Proxy returns matching txid with unsigned tx_hex (empty witnesses) on /v1/sweep/finalize.
    // Taker MUST reject it and keep Taker's signed outpoint pinned in TakerStore.
    {
        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let hub = InProcessHub::new(HUB_URL, &sim);

        let taker_btc = Arc::new(sim.new_wallet("uf-taker"));
        let taker_utxo = sim.fund(&taker_btc, 100_000).expect("fund taker");
        hub.sync_from_sim(&sim);

        let taker_licash = create_licash_wallet(&hub, 229, Some(&sim)).await;
        let merchant_btc = Arc::new(sim.new_wallet("uf-merchant"));

        let mut maker_cfg = default_maker_config("uf-maker");
        maker_cfg.min_depth = 1;
        let maker = spawn_maker(&hub, &sim, 230, maker_cfg, 200_000).await;
        let maker_mint = hub.mint_payment(&maker.licash.wallet.address(), 50_000);
        maker
            .licash
            .wallet
            .receive(&maker_mint)
            .expect("maker receive ecash");

        let proxy_state = UnsignedFinalizeProxyState {
            client: reqwest::Client::new(),
            target_url: maker.url.clone(),
        };
        let proxy_router = Router::new()
            .route("/v1/offer", get(uf_proxy_offer))
            .route("/v1/fill", post(uf_proxy_fill))
            .route("/v1/abort", post(uf_proxy_abort))
            .route("/v1/sweep/lock", post(uf_proxy_sweep_lock))
            .route("/v1/sweep/finalize", post(uf_proxy_sweep_finalize))
            .with_state(proxy_state);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind uf proxy");
        let proxy_url = format!("http://{}", listener.local_addr().expect("uf proxy addr"));
        let proxy_task = tokio::spawn(async move {
            let _ = axum::serve(listener, proxy_router).await;
        });

        let transport = HttpTransport::direct(vec![proxy_url]).expect("transport");
        let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());

        let err = taker
            .run_payjoin(
                &transport,
                &PayJoinConfig {
                    hub_url: HUB_URL.to_string(),
                    recipient_address: merchant_btc.new_address(),
                    payment_sat: 80_000,
                    direction: PayJoinDirectionPreference::ChangeSweep,
                    miner_fee_sat: None,
                    conflict_fee_sat: None,
                    lock_expiry_blocks: 30,
                    min_depth: 1,
                    min_confirmations: 1,
                },
            )
            .await
            .expect_err("Taker must reject unsigned tx_hex in SweepFinalizeResponse");
        assert!(
            err.to_string()
                .contains("invalid finalized sweep transaction"),
            "unexpected error: {err}"
        );

        // Verify TakerStore recorded the signed incoming sweep with Taker's outpoint pinned.
        let active_sweeps = taker
            .active_incoming_sweeps()
            .expect("active_incoming_sweeps");
        assert_eq!(active_sweeps.len(), 1);
        assert_eq!(active_sweeps[0].state, IncomingSweepState::Signing);
        assert!(
            active_sweeps[0]
                .spent_outpoints
                .contains(&taker_utxo.outpoint),
            "TakerStore must record signed outpoint in active incoming sweep"
        );

        // Confirm `active_conflict_inputs` prevents Taker from double-spending the pinned UTXO.
        let second_err = taker
            .run_payjoin(
                &transport,
                &PayJoinConfig {
                    hub_url: HUB_URL.to_string(),
                    recipient_address: merchant_btc.new_address(),
                    payment_sat: 80_000,
                    direction: PayJoinDirectionPreference::ChangeSweep,
                    miner_fee_sat: None,
                    conflict_fee_sat: None,
                    lock_expiry_blocks: 30,
                    min_depth: 1,
                    min_confirmations: 1,
                },
            )
            .await
            .expect_err("pinned outpoint must be excluded from subsequent PayJoin selection");
        assert!(
            matches!(second_err, CoreError::InsufficientLiquidity(_)),
            "expected InsufficientLiquidity due to pinned active_conflict_inputs, got {second_err:?}"
        );

        proxy_task.abort();
        let _ = proxy_task.await;
    }

    // Part B: Mempool-stuck `Broadcast` ChangeSweep RBF recovery before `lock_expiry`.
    {
        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let hub = InProcessHub::new(HUB_URL, &sim);

        let tip_override = Arc::new(AtomicU32::new(0));
        let maker_sim_wallet = sim.new_wallet("rbf-sweep-maker");
        let maker_initial_utxo = sim
            .fund(&maker_sim_wallet, 200_000)
            .expect("fund rbf maker");
        hub.sync_from_sim(&sim);

        let maker_licash = create_licash_wallet(&hub, 231, Some(&sim)).await;
        let maker_mint = hub.mint_payment(&maker_licash.wallet.address(), 50_000);
        maker_licash
            .wallet
            .receive(&maker_mint)
            .expect("rbf maker receive ecash");

        let mut maker_cfg = default_maker_config("rbf-sweep-maker");
        maker_cfg.fee_base_sat = 500;
        maker_cfg.fee_ppm = 500;
        maker_cfg.min_depth = 1;
        maker_cfg.conflict_fee_sat = None;

        let maker_backend = Arc::new(SplitBackend::new(
            TipOverrideChain {
                inner: sim.clone(),
                tip_override: Arc::clone(&tip_override),
            },
            maker_sim_wallet,
        ));
        let maker_service = Arc::new(
            MakerService::open(
                maker_licash.wallet.clone(),
                maker_backend.clone(),
                maker_cfg,
            )
            .expect("MakerService::open"),
        );

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind rbf maker");
        let maker_url = format!("http://{}", listener.local_addr().expect("rbf maker addr"));
        let router = maker_service.clone().router();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let taker_btc = Arc::new(sim.new_wallet("rbf-taker"));
        sim.fund(&taker_btc, 100_000).expect("fund rbf taker");
        hub.sync_from_sim(&sim);

        let taker_licash = create_licash_wallet(&hub, 232, Some(&sim)).await;
        let merchant_btc = Arc::new(sim.new_wallet("rbf-merchant"));
        let transport = HttpTransport::direct(vec![maker_url]).expect("transport");
        let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone());

        // Complete a normal ChangeSweep so `final_tx` sits unconfirmed in SimChain's mempool.
        let outcome = taker
            .run_payjoin(
                &transport,
                &PayJoinConfig {
                    hub_url: HUB_URL.to_string(),
                    recipient_address: merchant_btc.new_address(),
                    payment_sat: 80_000,
                    direction: PayJoinDirectionPreference::ChangeSweep,
                    miner_fee_sat: None,
                    conflict_fee_sat: None,
                    lock_expiry_blocks: 30,
                    min_depth: 1,
                    min_confirmations: 1,
                },
            )
            .await
            .expect("normal ChangeSweep broadcast into mempool");

        assert_eq!(
            sim.mempool_len(),
            1,
            "final_tx must sit in mempool unconfirmed"
        );
        assert!(
            sim.get_txout(maker_initial_utxo.outpoint).is_none(),
            "maker UTXO must be spent in mempool by final_tx"
        );
        assert!(
            sim.get_confirmed_txout(maker_initial_utxo.outpoint)
                .is_some(),
            "maker UTXO must still be unconfirmed on-chain"
        );

        let active = maker_service
            .active_outgoing_sweeps()
            .expect("active_outgoing_sweeps");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].state, OutgoingSweepState::Broadcast);
        let lock_expiry = active[0].lock_expiry;
        let expected_conflict_txid = active[0].conflict_txid;
        assert_ne!(expected_conflict_txid, outcome.txid);

        // Simulate chain tip advancing near `lock_expiry` while `final_tx` stays stuck in mempool.
        tip_override.store(lock_expiry - 1, Ordering::SeqCst);

        let pass1 = maker_service
            .poll_outgoing_sweeps()
            .await
            .expect("poll_outgoing_sweeps near expiry");
        assert_eq!(pass1.len(), 1);
        assert_eq!(pass1[0].previous_state, OutgoingSweepState::Broadcast);
        assert_eq!(
            pass1[0].current_state,
            OutgoingSweepState::ConflictBroadcast
        );
        assert!(matches!(
            &pass1[0].action,
            OutgoingSweepAction::BroadcastConflict { conflict_txid, .. }
                if conflict_txid == &expected_conflict_txid.to_string()
        ));
        assert_eq!(
            sim.mempool_len(),
            1,
            "Maker's higher-fee conflict_tx must RBF-replace final_tx in SimChain mempool"
        );

        // Restore real tip height, mine 2 blocks, sync hub -> settles SettledRefunded!
        tip_override.store(0, Ordering::SeqCst);
        sim.mine(2);
        hub.sync_from_sim(&sim);

        let pass2 = maker_service
            .poll_outgoing_sweeps()
            .await
            .expect("poll_outgoing_sweeps after mining conflict");
        assert_eq!(pass2.len(), 1);
        assert_eq!(pass2[0].current_state, OutgoingSweepState::SettledRefunded);
        assert!(matches!(
            &pass2[0].action,
            OutgoingSweepAction::SettledRefunded { .. }
        ));
        assert!(maker_service
            .active_outgoing_sweeps()
            .expect("active_outgoing_sweeps after refund")
            .is_empty());

        // Verify Maker's conflict tx confirmed (NOT final_tx), Merchant got 0, Maker ecash refunded.
        let maker_utxos = maker_backend
            .list_unspent(1)
            .await
            .expect("maker utxos after RBF refund");
        assert_eq!(maker_utxos.len(), 1);
        assert_eq!(maker_utxos[0].outpoint.txid, expected_conflict_txid);
        assert!(
            merchant_btc
                .list_unspent(1)
                .await
                .expect("merchant utxos")
                .is_empty(),
            "evicted final_tx must not confirm"
        );
        assert!(
            held_ecash(&maker_licash.wallet) > Msat::sats(49_000),
            "Maker ecash must be refunded after RBF conflict confirmation: got {:?}",
            held_ecash(&maker_licash.wallet)
        );
        assert_eq!(held_ecash(&taker_licash.wallet), Msat::ZERO);
    }
}
