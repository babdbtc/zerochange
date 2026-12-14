//! Full cryptographic end-to-end tests for ZeroChange CoinJoin over Nostr (`kind 38340`
//! orderbook discovery + NIP-17 / NIP-44 / NIP-59 gift-wrapped P2P transport), real
//! `licash_hub::Hub`, `licash_wallet::Wallet`, `SimChain`, `SimWallet`, and in-process
//! `nostr_sdk::prelude::MockRelay` (zero HTTP Maker servers).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::hashes::Hash as _;
use bitcoin::Amount;
use licash::address::{Address as LicashAddress, Ephemeral, OwnerKeys};
use licash::authorization::{Authorization, SignedProposal};
use licash::claim::Branch;
use licash::crypto::tagged_hash;
use licash::note::{IssuerKeys, Keyset, Note};
use licash::spend::{ChainProfile, Output, Proposal, SpendWitness};
use licash_api::{
    Code, Evidenced, Inquire, Issued, Lock, LockState as ApiLockState, Locked, Offer, Offered,
    Payment, Problem, Refund, RefundReleased, Released, Settle, Settled, SpendFee,
};
use licash_hub::{Error as HubError, Hub, Policy, Reads, Settled as HubSettled, Timing};
use licash_wallet::{LockState, Msat, Protection, Response, Transport, Wallet};
use nostr::prelude::{Keys, PublicKey};
use nostr_sdk::prelude::{Client, MockRelay};
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zerochange_btc::{SimChain, SimWallet};
use zerochange_core::{
    build_nostr_client, discover_makers, CoinJoinOutcome, MakerConfig, MakerService,
    NostrMakerNode, NostrTakerConfig, TakerClient,
};
use zerochange_proto::RoundMode;

const HUB_URL: &str = "http://hub.test";
const HUB_FEE: SpendFee = SpendFee {
    base: Msat::sats(2),
};

const TEST_TIMING: Timing = Timing {
    window: 100,
    reaction: 2,
    min_depth: 1,
    tx_min_depth: 1,
    max_headers: 4032,
    bury: 6,
    max_lag: 120,
};

struct InProcessHub {
    url: String,
    hub: Arc<Hub>,
    seed_path: PathBuf,
    last_synced_height: Mutex<u32>,
    _dir: TempDir,
}

impl InProcessHub {
    fn new(url: &str, sim_chain: &SimChain) -> Arc<Self> {
        let dir = tempfile::tempdir().expect("tempdir");
        let seed_path = dir.path().join("seed");
        let db_path = dir.path().join("hub.sqlite");

        Hub::init(&seed_path, &db_path).expect("Hub::init");
        let policy = Policy {
            spend: HUB_FEE,
            lock: HUB_FEE,
            refund: HUB_FEE,
            output_msat: Msat::ZERO,
            timing: TEST_TIMING,
        };
        let hub = Arc::new(Hub::open(&seed_path, &db_path, policy).expect("Hub::open"));
        hub.read_with(Arc::new(|| Reads::wide(100_000)));

        let genesis_cp = sim_chain.checkpoint(0).expect("genesis checkpoint");
        hub.add_checkpoint(&genesis_cp).expect("add_checkpoint(0)");

        let instance = Arc::new(Self {
            url: url.trim_end_matches('/').to_string(),
            hub,
            seed_path,
            last_synced_height: Mutex::new(0),
            _dir: dir,
        });
        instance.sync_from_sim(sim_chain);
        instance
    }

    fn sync_from_sim(&self, sim_chain: &SimChain) {
        let mut last = self.last_synced_height.lock().expect("sync lock");
        let blocks = sim_chain.blocks_from(*last + 1);
        for (height, block) in blocks {
            self.hub
                .observe(height, &block)
                .expect("hub.observe block");
            *last = height;
        }
        let tip = sim_chain.tip();
        if tip.height > 0 {
            let reached = self
                .hub
                .synced(tip.height, &tip.hash.to_byte_array())
                .expect("hub.synced");
            assert!(reached, "hub did not reach synced tip height {}", tip.height);
        }
    }

    fn issuer(&self) -> (IssuerKeys, Keyset) {
        let text = std::fs::read_to_string(&self.seed_path).expect("read hub seed");
        let mut seed = [0u8; 32];
        hex::decode_to_slice(text.trim(), &mut seed).expect("decode hub seed hex");
        let keys = IssuerKeys::from_seed(&seed, 0);
        let keyset = keys.keyset().clone();
        (keys, keyset)
    }

    fn mint_payment(&self, to: &LicashAddress, amount_sat: u64) -> Payment {
        let (keys, keyset) = self.issuer();
        let amount = Msat::sats(amount_sat);
        let fee = self.hub.info().policy.fees().spending().due(1);
        let payer = OwnerKeys::from_seed(&[0xfa; 32]).expect("payer owner keys");
        let (note, minted) = mint_note(&keys, &payer, amount + fee);

        let ephemeral = Ephemeral::random();
        let output = ephemeral
            .derive(to, amount, Branch::Pay, 0)
            .expect("derive output");
        let proposal = Proposal::new(
            &keyset,
            vec![note.message().clone()],
            ephemeral.public(),
            vec![Output::from_derivation(&keyset, &output).expect("output from derivation")],
            fee,
            None,
        )
        .expect("build mint proposal");
        let witness = SpendWitness::prove(
            &keyset,
            &proposal,
            &[note.to_value().expect("note to value")],
            &[output.opening().clone()],
        )
        .expect("prove mint spend");
        let grant = self.hub.offer(&proposal, &witness).expect("hub.offer");
        let owner_secret = minted
            .ownership()
            .owner_secret(payer.spend_secret())
            .expect("owner secret");
        let signed = SignedProposal::sign(
            &keyset,
            proposal,
            Authorization::Granted(Box::new(grant)),
            &[owner_secret],
        )
        .expect("sign mint proposal");
        let unlock = self.hub.release(&signed, &witness).expect("hub.release");
        Payment::new(&self.url, &signed, &unlock)
    }

    fn serve(&self, url: &str, body: Option<Vec<u8>>) -> Result<Response, String> {
        let at = url.find("/v1/").ok_or_else(|| "no /v1/ path".to_string())?;
        let (site, path) = url.split_at(at);
        if site.trim_end_matches('/') != self.url {
            return Err(format!("unknown hub host: {site}"));
        }

        let answer = match (path, body) {
            (licash_api::INFO, None) => {
                let info = self.hub.advertise().map_err(hub_problem);
                info.map(|i| serde_json::to_vec(&i).expect("serialize info"))
            }
            (path, None) if path.starts_with("/v1/lock/") => {
                serve_lock_state(&self.hub, &path["/v1/lock/".len()..])
            }
            (path, Some(body)) => serve_post(&self.hub, path, &body),
            _ => Err(Problem::invalid("no such route")),
        };

        Ok(match answer {
            Ok(body) => Response { status: 200, body },
            Err(problem) => Response {
                status: problem.code.status(),
                body: serde_json::to_vec(&problem).expect("serialize problem"),
            },
        })
    }
}

fn mint_note(
    keys: &IssuerKeys,
    to: &OwnerKeys,
    amount: Msat,
) -> (Note, licash::note::Derivation) {
    let d = Ephemeral::random()
        .derive(&to.address(), amount, Branch::Pay, 0)
        .expect("derive minted note");
    let c = d.commitment(keys.keyset());
    let ctx = tagged_hash("zerochange/test/nostr-mint", &[&c.0]);
    let issued = keys.value().issue(&ctx, 0, &c).expect("issue note");
    let note = Note::new(keys.keyset(), d.opening(), ctx, 0, issued).expect("Note::new");
    (note, d)
}

fn serve_post(hub: &Hub, path: &str, body: &[u8]) -> Result<Vec<u8>, Problem> {
    let json_err = |e: serde_json::Error| Problem::invalid(e.to_string());
    let lookup = |id: &[u8; 32]| hub.keyset(id);

    let encoded = match path {
        licash_api::OFFER => {
            let offer: Offer = serde_json::from_slice(body).map_err(json_err)?;
            let (proposal, witness) = offer.decode(lookup)?;
            let holds = offer.holds()?;
            let grant = hub
                .offer_held(&proposal, &witness, holds.as_deref())
                .map_err(hub_problem)?;
            serde_json::to_vec(&Offered::new(&grant)?)
        }
        licash_api::INQUIRE => {
            let inquire: Inquire = serde_json::from_slice(body).map_err(json_err)?;
            let (keyset, at, notes) = inquire.decode()?;
            let evidence = hub.inquire(&keyset, at, &notes).map_err(hub_problem)?;
            serde_json::to_vec(&Evidenced::new(&evidence))
        }
        licash_api::RELEASE => {
            let release: licash_api::inbox::Release =
                serde_json::from_slice(body).map_err(json_err)?;
            let (signed, witness) = release.release.decode(lookup)?;
            let unlock = hub.release(&signed, &witness).map_err(hub_problem)?;
            serde_json::to_vec(&licash_api::inbox::Released {
                released: Released::new(&unlock),
                kept: false,
            })
        }
        licash_api::LOCK => {
            let lock: Lock = serde_json::from_slice(body).map_err(json_err)?;
            let (signed, witness) = lock.decode(lookup)?;
            let cert = match lock.transaction() {
                Some(tx) => hub.lock_tx(&signed, &witness, tx),
                None => hub.lock(&signed, &witness),
            }
            .map_err(hub_problem)?;
            serde_json::to_vec(&Locked::new(&cert))
        }
        decide if decide.starts_with("/v1/lock/") && decide.ends_with("/decide") => {
            let id_str = &decide["/v1/lock/".len()..decide.len() - "/decide".len()];
            let id = licash_api::lock_id(id_str)?;
            let decision = hub.decide(&id).map_err(hub_problem)?;
            let branch = match decision.branch {
                HubSettled::Pay => Settled::Pay,
                HubSettled::Refund => Settled::Refund,
            };
            serde_json::to_vec(&licash_api::Decided {
                branch,
                issuances: Issued::new(&decision.issued).issuances,
            })
        }
        licash_api::SETTLE => {
            let settle: Settle = serde_json::from_slice(body).map_err(json_err)?;
            let (id, preimage) = settle.decode()?;
            let issued = hub.settle(&id, &preimage).map_err(hub_problem)?;
            serde_json::to_vec(&Issued::new(&issued))
        }
        licash_api::REFUND => {
            let refund: Refund = serde_json::from_slice(body).map_err(json_err)?;
            let issued = hub.refund(&refund.decode()?).map_err(hub_problem)?;
            serde_json::to_vec(&Issued::new(&issued))
        }
        licash_api::REFUND_RELEASED => {
            let refund: RefundReleased = serde_json::from_slice(body).map_err(json_err)?;
            let (id, releases) = refund.decode()?;
            let issued = hub.refund_released(&id, &releases).map_err(hub_problem)?;
            serde_json::to_vec(&Issued::new(&issued))
        }
        _ => return Err(Problem::invalid("no such route")),
    };

    Ok(encoded.expect("serialize response"))
}

fn serve_lock_state(hub: &Hub, id_str: &str) -> Result<Vec<u8>, Problem> {
    let id = licash_api::lock_id(id_str)?;
    if let Some(lock) = hub.tx_locked(&id).map_err(hub_problem)? {
        let map_branch = |s: HubSettled| match s {
            HubSettled::Pay => Settled::Pay,
            HubSettled::Refund => Settled::Refund,
        };
        let mut state = ApiLockState::new(
            &lock.proposal,
            &lock.certificate,
            lock.settled.map(map_branch),
            None,
        )
        .with_signatures(&hub.lock_signatures(&id).map_err(hub_problem)?)
        .of_transaction(lock.decision.map(map_branch));
        if let Some(cp) = hub
            .checkpoint_named(lock.terms.checkpoint())
            .map_err(hub_problem)?
        {
            state = state.with_checkpoint(&cp);
        }
        return Ok(serde_json::to_vec(&state).expect("serialize lock state"));
    }
    let lock = hub.locked(&id).map_err(hub_problem)?;
    let signatures = hub.lock_signatures(&id).map_err(hub_problem)?;
    let settled = lock.settled.map(|s| match s {
        HubSettled::Pay => Settled::Pay,
        HubSettled::Refund => Settled::Refund,
    });
    let state = ApiLockState::new(&lock.proposal, &lock.certificate, settled, lock.preimage)
        .with_signatures(&signatures);
    Ok(serde_json::to_vec(&state).expect("serialize lock state"))
}

fn hub_problem(err: HubError) -> Problem {
    let code = match &err {
        HubError::Refused(r) => r.code(),
        HubError::Invalid(_) => Code::Invalid,
        _ => Code::Unavailable,
    };
    Problem::new(code, err.to_string())
}

#[derive(Clone)]
struct InProcessTransport(Arc<InProcessHub>);

impl Transport for InProcessTransport {
    fn request(
        &self,
        url: &str,
        body: Option<Vec<u8>>,
    ) -> impl std::future::Future<Output = Result<Response, String>> + Send {
        let hub = self.0.clone();
        let url = url.to_string();
        async move { hub.serve(&url, body) }
    }
}

struct TestWallet {
    wallet: Arc<Wallet<InProcessTransport>>,
    _dir: TempDir,
}

async fn create_licash_wallet(
    hub: &Arc<InProcessHub>,
    seed: u8,
    sim_chain: Option<&SimChain>,
) -> TestWallet {
    let dir = tempfile::tempdir().expect("wallet tempdir");
    let wallet = Arc::new(
        Wallet::create(
            &dir.path().join("wallet.sqlite"),
            &[seed; 32],
            ChainProfile::Core30DefaultRegtest,
            InProcessTransport(hub.clone()),
        )
        .expect("Wallet::create"),
    );
    wallet.add_hub(HUB_URL).await.expect("wallet.add_hub");

    if let Some(chain) = sim_chain {
        wallet.guard_reveals(Arc::new(|r| match r.tx {
            Some(_) => Ok(Protection::Claimable),
            None => Ok(Protection::NoContract),
        }));
        let chain_clone = chain.clone();
        wallet.see_checkpoints(Arc::new(move |height| {
            let cp = chain_clone.checkpoint(height);
            Box::pin(async move { cp.map_err(|e| e.to_string()) })
        }));
    }

    TestWallet { wallet, _dir: dir }
}

fn held_ecash(wallet: &Wallet<InProcessTransport>) -> Msat {
    wallet
        .balance()
        .expect("wallet.balance")
        .first()
        .map_or(Msat::ZERO, |b| b.available)
}

fn default_maker_config(id: &str) -> MakerConfig {
    MakerConfig {
        hub_url: HUB_URL.to_string(),
        maker_id: id.to_string(),
        network: "regtest".to_string(),
        min_equal_sat: 1_000_000,
        max_equal_sat: 10_000_000,
        max_ecash_change_sat: 1_000_000,
        fee_base_sat: 500,
        fee_ppm: 500,
        min_depth: 1,
        max_expiry_blocks: 60,
        min_confirmations: 1,
        modes: vec![RoundMode::CoinJoin, RoundMode::PayJoin],
        require_podle: true,
        refuse_signing_for_test: false,
        state_db_path: None,
        reservation_ttl_secs: 120,
    }
}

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

    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone())
        .expect("TakerClient::new");
    let outcome = taker
        .run_round_nostr(
            &taker_nostr,
            &NostrTakerConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::CoinJoin,
                equal_sat,
                miner_fee_sat,
                conflict_fee_sat: 1_000,
                maker_pubkeys: vec![], // Discover all 3 Makers from Nostr orderbook!
                min_makers: 3,
                lock_expiry_blocks: 40,
                min_depth: depth,
                min_confirmations: 1,
                recipient_address: None,
                discovery_timeout: Duration::from_secs(5),
                rpc_timeout: Duration::from_secs(15),
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect("run_round_nostr happy path");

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
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone())
        .expect("TakerClient::new");
    let outcome = taker
        .run_round_nostr(
            &taker_nostr,
            &NostrTakerConfig {
                hub_url: HUB_URL.to_string(),
                mode: RoundMode::CoinJoin,
                equal_sat: 5_000_000,
                miner_fee_sat: 2_000,
                conflict_fee_sat: 1_500,
                maker_pubkeys: vec![],
                min_makers: 3,
                lock_expiry_blocks: 40,
                min_depth: depth,
                min_confirmations: 1,
                recipient_address: None,
                discovery_timeout: Duration::from_secs(5),
                rpc_timeout: Duration::from_secs(15),
                skip_broadcast_for_test: false,
            },
        )
        .await
        .expect("run_round_nostr should return AbortedWithConflict");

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
