//! Full cryptographic end-to-end tests for ZeroChange CoinJoin & PayJoin over real
//! `licash_hub::Hub`, `licash_wallet::Wallet`, `SimChain`, `SimWallet`, and localhost `axum` HTTP.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bitcoin::hashes::Hash as _;
use bitcoin::{Address, Amount, Network, OutPoint, Psbt, Transaction, TxOut, Txid};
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
use licash_wallet::{LockState, Msat, Protection, Response, Transport, TxLockTerms, Wallet};
use reqwest::StatusCode;
use std::str::FromStr;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use zerochange_btc::{BitcoinBackend, BoxFuture, BtcError, ChainTip, SimChain, SimWallet, WalletUtxo};
use zerochange_core::{CoinJoinOutcome, MakerConfig, MakerService, TakerClient, TakerConfig};
use zerochange_proto::{
    build_changeless_coinjoin, psbt_to_base64, AbortRequest, FillRequest, MakerContribution,
    MakerFillResponse, PodleProof, RoundMode, SignRequest, TakerContribution, UtxoRef,
};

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

/// Self-contained in-process LiCash Hub wired to a `SimChain` and implementing `Transport`.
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
        // Enable tx-locks and wide 64-output branches on the hub.
        hub.read_with(Arc::new(|| Reads::wide(100_000)));

        // Anchor the hub to genesis checkpoint 0 from SimChain.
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

    /// Feeds every newly mined `SimChain` block to `hub.observe` and marks the tip `hub.synced`.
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

    /// Mints a real blind-value LiCash payment of `amount_sat` to `to` using the hub's `IssuerKeys`.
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
    let ctx = tagged_hash("zerochange/test/mint", &[&c.0]);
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

    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone())
        .expect("TakerClient::new");
    let outcome = taker
        .run_round(&TakerConfig {
            hub_url: HUB_URL.to_string(),
            mode: RoundMode::CoinJoin,
            equal_sat,
            miner_fee_sat,
            conflict_fee_sat: 1_000,
            maker_urls: makers.iter().map(|m| m.url.clone()).collect(),
            min_makers: 3,
            lock_expiry_blocks: 40,
            min_depth: depth,
            min_confirmations: 1,
            recipient_address: None,
            skip_broadcast_for_test: false,
        })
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

    // Mine 1 block to confirm X + `depth` blocks to bury it, then sync hub.
    sim.mine(1 + depth);
    hub.sync_from_sim(&sim);

    let paid_map: HashMap<String, u64> = makers_paid.into_iter().collect();

    // Verify all 3 makers settle as Pay with exact (excess_i + fee_i) in real LiCash notes.
    for (maker, &fund_sat) in makers.iter().zip(&maker_funds) {
        let excess = fund_sat - equal_sat;
        let fee = maker.service.offer().fee_for(equal_sat);
        let expected_payout = excess + fee;
        assert_eq!(paid_map.get(&maker.service.config().maker_id), Some(&expected_payout));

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
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone())
        .expect("TakerClient::new");
    let outcome = taker
        .run_round(&TakerConfig {
            hub_url: HUB_URL.to_string(),
            mode: RoundMode::CoinJoin,
            equal_sat: 5_000_000,
            miner_fee_sat: 2_000,
            conflict_fee_sat: 1_500,
            maker_urls: makers.iter().map(|m| m.url.clone()).collect(),
            min_makers: 3,
            lock_expiry_blocks: 40,
            min_depth: depth,
            min_confirmations: 1,
            recipient_address: None,
            skip_broadcast_for_test: false,
        })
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
        spawn_maker(&hub, &sim, 32, default_maker_config("maker-1"), maker_funds[0]).await,
        spawn_maker(&hub, &sim, 33, default_maker_config("maker-2"), maker_funds[1]).await,
    ];

    let equal_sat = 5_000_000u64;
    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone())
        .expect("TakerClient::new");
    let outcome = taker
        .run_round(&TakerConfig {
            hub_url: HUB_URL.to_string(),
            mode: RoundMode::CoinJoin,
            equal_sat,
            miner_fee_sat: 2_000,
            conflict_fee_sat: 1_000,
            maker_urls: makers.iter().map(|m| m.url.clone()).collect(),
            min_makers: 2,
            lock_expiry_blocks: 12,
            min_depth: 1,
            min_confirmations: 1,
            recipient_address: None,
            skip_broadcast_for_test: true,
        })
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
        assert_eq!(held_ecash(&maker.licash.wallet), Msat::sats(expected_payout));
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

    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone())
        .expect("TakerClient::new");
    let outcome = taker
        .run_round(&TakerConfig {
            hub_url: HUB_URL.to_string(),
            mode: RoundMode::PayJoin,
            equal_sat: payment_sat,
            miner_fee_sat,
            conflict_fee_sat: 1_000,
            maker_urls: vec![lp.url.clone()],
            min_makers: 1,
            lock_expiry_blocks: 30,
            min_depth: depth,
            min_confirmations: 1,
            recipient_address: Some(recipient_address.clone()),
            skip_broadcast_for_test: false,
        })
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
    let recipient_utxos = recipient_btc.list_unspent(1).await.expect("recipient utxos");
    assert_eq!(recipient_utxos.len(), 1);
    assert_eq!(recipient_utxos[0].amount_sat, payment_sat);

    // LP receives exact (excess + fee) in LiCash ecash notes.
    let expected_lp_payout = (lp_fund - payment_sat) + lp.service.offer().fee_for(payment_sat);
    let settled = lp.service.poll_settlements().await.expect("lp settlements");
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].settled, Some(Settled::Pay));
    assert_eq!(held_ecash(&lp.licash.wallet), Msat::sats(expected_lp_payout));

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

    // Maker UTXO = 5_030_000 sat.
    // For equal_sat = 5_000_000: excess = 30_000, fee = 3_000 => payout = 33_000 <= 50_000 (allowed).
    // For equal_sat = 4_900_000: excess = 130_000, fee = 2_950 => payout = 132_950 > 50_000 (rejected!).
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

    // Abort round-1 using its valid abort_token so UTXO and headroom are released before testing replay.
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

    // Replay same PoDLE secret key on a new round_id -> must be rejected with 4xx!
    let podle_replay = PodleProof::create(&sk_a, utxo_a.outpoint, "round-2").expect("podle 2");
    let fill_replay = FillRequest {
        round_id: "round-2".to_string(),
        mode: RoundMode::CoinJoin,
        hub: HUB_URL.to_string(),
        equal_sat: 5_000_000,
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
    let maker = spawn_maker(&hub, &sim, 62, default_maker_config("maker-auth"), maker_fund).await;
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

    // Capture the Taker's secret key before the CoinJoin spends `taker_utxo` so we can
    // attempt a PoDLE replay after restarting the Maker.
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
    cfg.state_db_path = Some(state_db_path.clone());
    let maker_fund = 5_080_000u64;
    let equal_sat = 5_000_000u64;
    let maker = spawn_maker(&hub, &sim, 82, cfg.clone(), maker_fund).await;
    let max_headroom = cfg.max_ecash_change_sat;

    let taker = TakerClient::new(taker_licash.wallet.clone(), taker_btc.clone())
        .expect("TakerClient::new");
    let outcome = taker
        .run_round(&TakerConfig {
            hub_url: HUB_URL.to_string(),
            mode: RoundMode::CoinJoin,
            equal_sat,
            miner_fee_sat: 2_000,
            conflict_fee_sat: 1_000,
            maker_urls: vec![maker.url.clone()],
            min_makers: 1,
            lock_expiry_blocks: 30,
            min_depth: 1,
            min_confirmations: 1,
            recipient_address: None,
            skip_broadcast_for_test: false,
        })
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
    assert_eq!(held_ecash(&maker.licash.wallet), Msat::sats(expected_payout));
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

    let restarted = Arc::new(
        MakerService::open(wallet_reopen, btc_reopen, cfg).expect("reopen MakerService"),
    );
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
    let podle_replay =
        PodleProof::create(&sk_taker, taker_utxo.outpoint, "round-after-restart")
            .expect("podle replay");
    let http = reqwest::Client::new();
    let replay_resp = http
        .post(format!("{restarted_url}/v1/fill"))
        .json(&FillRequest {
            round_id: "round-after-restart".to_string(),
            mode: RoundMode::CoinJoin,
            hub: HUB_URL.to_string(),
            equal_sat,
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

/// Wrapper around `SimWallet` that rejects broadcasting multi-input CoinJoin transactions
/// (simulating a Maker UTXO double-spend or mempool rejection) while allowing 1-input conflict txs.
struct FailingBroadcastBackend {
    inner: Arc<SimWallet>,
}

impl BitcoinBackend for FailingBroadcastBackend {
    fn network(&self) -> Network {
        self.inner.network()
    }

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>> {
        self.inner.tip()
    }

    fn list_unspent(&self, min_conf: u32) -> BoxFuture<'_, Result<Vec<WalletUtxo>, BtcError>> {
        self.inner.list_unspent(min_conf)
    }

    fn fresh_address(&self) -> BoxFuture<'_, Result<Address, BtcError>> {
        self.inner.fresh_address()
    }

    fn get_txout(&self, outpoint: OutPoint) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        self.inner.get_txout(outpoint)
    }

    fn sign_psbt(&self, psbt: &Psbt) -> BoxFuture<'_, Result<Psbt, BtcError>> {
        self.inner.sign_psbt(psbt)
    }

    fn broadcast(&self, tx: &Transaction) -> BoxFuture<'_, Result<Txid, BtcError>> {
        if tx.input.len() > 1 {
            let offending = tx.input[1].previous_output;
            return Box::pin(async move { Err(BtcError::DoubleSpend(offending)) });
        }
        self.inner.broadcast(tx)
    }

    fn checkpoint(
        &self,
        height: u32,
    ) -> BoxFuture<'_, Result<licash::chain::Checkpoint, BtcError>> {
        self.inner.checkpoint(height)
    }

    fn secret_key_for_outpoint(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<[u8; 32]>, BtcError>> {
        self.inner.secret_key_for_outpoint(outpoint)
    }
}

#[tokio::test]
async fn broadcast_failure_after_lock_triggers_automatic_conflict_refund() {
    let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
    let hub = InProcessHub::new(HUB_URL, &sim);

    let taker_sim = Arc::new(sim.new_wallet("taker"));
    sim.fund(&taker_sim, 5_500_000).expect("fund taker");
    hub.sync_from_sim(&sim);

    let taker_licash = create_licash_wallet(&hub, 91, None).await;
    let mint = hub.mint_payment(&taker_licash.wallet.address(), 500_000);
    taker_licash.wallet.receive(&mint).expect("taker receive");

    let makers = [
        spawn_maker(&hub, &sim, 92, default_maker_config("maker-1"), 5_040_000).await,
        spawn_maker(&hub, &sim, 93, default_maker_config("maker-2"), 5_075_000).await,
    ];

    let failing_btc = Arc::new(FailingBroadcastBackend {
        inner: taker_sim.clone(),
    });
    let depth = 1u32;
    let taker =
        TakerClient::new(taker_licash.wallet.clone(), failing_btc).expect("TakerClient::new");
    let outcome = taker
        .run_round(&TakerConfig {
            hub_url: HUB_URL.to_string(),
            mode: RoundMode::CoinJoin,
            equal_sat: 5_000_000,
            miner_fee_sat: 2_000,
            conflict_fee_sat: 1_500,
            maker_urls: makers.iter().map(|m| m.url.clone()).collect(),
            min_makers: 2,
            lock_expiry_blocks: 40,
            min_depth: depth,
            min_confirmations: 1,
            recipient_address: None,
            skip_broadcast_for_test: false,
        })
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
