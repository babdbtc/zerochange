//! Full cryptographic end-to-end tests for ZeroChange CoinJoin over Nostr (`kind 38340`
//! orderbook discovery + NIP-17 / NIP-44 / NIP-59 gift-wrapped P2P transport), real
//! `licash_hub::Hub`, `licash_wallet::Wallet`, `SimChain`, `SimWallet`, and in-process
//! `nostr_sdk::prelude::MockRelay` (zero HTTP Maker servers).

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::hashes::Hash as _;
use bitcoin::Amount;
use licash::spend::ChainProfile;
use licash_api::Settled;
use licash_wallet::{LockState, Msat};
use nostr::prelude::{Keys, PublicKey};
use nostr_sdk::prelude::{Client, MockRelay};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zerochange_btc::{SimChain, SimWallet};
use zerochange_core::{
    build_nostr_client, discover_makers, CoinJoinOutcome, MakerConfig, MakerService,
    NostrMakerNode, NostrTransport, RoundConfig, TakerClient,
};
use zerochange_proto::RoundMode;

use common::{
    create_licash_wallet, default_maker_config, held_ecash, InProcessHub, InProcessTransport,
    TestWallet, HUB_URL,
};

struct RunningNostrMaker {
    service: Arc<MakerService<InProcessTransport, SimWallet>>,
    pubkey: PublicKey,
    client: Client,
    licash: TestWallet,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RunningNostrMaker {
    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
        self.client.shutdown().await;
    }
}

async fn spawn_nostr_maker(
    hub: &Arc<InProcessHub>,
    sim_chain: &SimChain,
    relay_url: &str,
    seed: u8,
    config: MakerConfig,
    funding_sat: u64,
) -> RunningNostrMaker {
    let btc = Arc::new(sim_chain.new_wallet(&config.maker_id));
    sim_chain.fund(&btc, funding_sat).expect("fund maker");
    hub.sync_from_sim(sim_chain);

    let licash = create_licash_wallet(hub, seed, Some(sim_chain)).await;
    let service = Arc::new(
        MakerService::open(licash.wallet.clone(), btc, config).expect("MakerService::open"),
    );

    let keys = Keys::generate();
    let client = build_nostr_client(
        Some(&keys),
        &[relay_url.to_string()],
        None,
        Duration::from_secs(5),
    )
    .await
    .expect("build maker nostr client");

    let node = Arc::new(NostrMakerNode::new(service.clone(), keys, client.clone()));
    let pubkey = node.pubkey();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        node.run_loop(300, 60, shutdown_rx)
            .await
            .expect("NostrMakerNode::run_loop");
    });

    RunningNostrMaker {
        service,
        pubkey,
        client,
        licash,
        shutdown_tx,
        task,
    }
}

async fn wait_for_makers_on_relay(client: &Client, expected_pubkeys: &[PublicKey]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let found = discover_makers(
            client,
            Some(HUB_URL),
            Some("regtest"),
            Duration::from_secs(2),
        )
        .await
        .expect("discover_makers");

        if expected_pubkeys
            .iter()
            .all(|pk| found.iter().any(|d| d.pubkey == *pk))
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for all {} makers to advertise on MockRelay (found {})",
            expected_pubkeys.len(),
            found.len()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn nostr_discovery_and_changeless_coinjoin_3_makers() {
    let relay = MockRelay::run().await.expect("start MockRelay");
    let relay_url = relay.url().await.to_string();

    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    // Fund Taker on-chain and with real LiCash ecash notes.
    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 101, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    // Start 3 Nostr-only Makers (no HTTP servers at all).
    let maker_funds = [5_082_000u64, 5_140_000u64, 5_035_000u64];
    let mut makers = Vec::new();
    for (idx, &amount) in maker_funds.iter().enumerate() {
        let id = format!("nostr-maker-{}", idx + 1);
        let cfg = default_maker_config(&id);
        makers.push(spawn_nostr_maker(&hub, &sim, &relay_url, (idx + 110) as u8, cfg, amount).await);
    }

    let taker_nostr = build_nostr_client(None, &[relay_url], None, Duration::from_secs(5))
        .await
        .expect("build taker nostr client");

    let expected_pubkeys: Vec<PublicKey> = makers.iter().map(|m| m.pubkey).collect();
    wait_for_makers_on_relay(&taker_nostr, &expected_pubkeys).await;

    let equal_sat = 5_000_000u64;
    let miner_fee_sat = 2_000u64;
    let depth = 1u32;

    let transport = NostrTransport::new(
        taker_nostr.clone(),
        vec![], // Discover all 3 Makers from Nostr orderbook!
        Duration::from_secs(5),
        Duration::from_secs(15),
    );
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
        .expect("nostr run_round happy path");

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

    // Verify changeless structure: 4 equal outputs + 1 taker change (ZERO maker change outputs!).
    assert_eq!(tx.output.len(), 5, "expected 4 equal + 1 taker change outputs");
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

    // Mine 1 + depth blocks and sync hub.
    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    let paid_map: HashMap<String, u64> = makers_paid.into_iter().collect();

    // Verify all 3 Makers settle as Pay with exact (excess_i + fee_i) in real LiCash notes.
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
        assert_eq!(held_ecash(&maker.licash.wallet), Msat::sats(expected_payout));
        assert_eq!(
            maker.service.available_headroom_sat(),
            maker.service.config().max_ecash_change_sat - expected_payout
        );
    }

    // Verify Taker lock is Paid(txid).
    let taker_lock = taker_licash
        .wallet
        .follow_lock(&lock_id)
        .await
        .expect("follow_lock");
    assert_eq!(taker_lock.state, LockState::Paid(txid.to_byte_array()));

    taker_nostr.shutdown().await;
    for maker in makers {
        maker.shutdown().await;
    }
}

#[tokio::test]
async fn nostr_flaky_maker_abort_and_conflict_refund() {
    let relay = MockRelay::run().await.expect("start MockRelay");
    let relay_url = relay.url().await.to_string();

    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_btc = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_btc, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 121, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let mut cfg1 = default_maker_config("nostr-maker-1");
    let mut cfg2 = default_maker_config("nostr-maker-2");
    let mut cfg3 = default_maker_config("nostr-maker-3-flaky");
    cfg1.fee_base_sat = 400;
    cfg2.fee_base_sat = 500;
    cfg3.fee_base_sat = 600;
    cfg3.refuse_signing_for_test = true;

    let makers = [
        spawn_nostr_maker(&hub, &sim, &relay_url, 122, cfg1, 5_050_000).await,
        spawn_nostr_maker(&hub, &sim, &relay_url, 123, cfg2, 5_070_000).await,
        spawn_nostr_maker(&hub, &sim, &relay_url, 124, cfg3, 5_090_000).await,
    ];

    let taker_nostr = build_nostr_client(None, &[relay_url], None, Duration::from_secs(5))
        .await
        .expect("build taker nostr client");

    let expected_pubkeys: Vec<PublicKey> = makers.iter().map(|m| m.pubkey).collect();
    wait_for_makers_on_relay(&taker_nostr, &expected_pubkeys).await;

    let depth = 1u32;
    let transport = NostrTransport::new(
        taker_nostr.clone(),
        vec![],
        Duration::from_secs(5),
        Duration::from_secs(15),
    );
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
        .expect("nostr run_round should return AbortedWithConflict");

    let lock_id = match outcome {
        CoinJoinOutcome::AbortedWithConflict {
            lock_id,
            conflict_txid,
            reason,
            ..
        } => {
            assert!(
                reason.contains("503") || reason.contains("nostr-maker-3-flaky"),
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

    taker_nostr.shutdown().await;
    for maker in makers {
        maker.shutdown().await;
    }
}
