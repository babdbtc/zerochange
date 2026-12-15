//! Shared in-process LiCash Hub, wallet factory, and Maker config helpers for E2E tests.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bitcoin::hashes::Hash as _;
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
use licash_wallet::{Msat, Protection, Response, Transport, Wallet};
use tempfile::TempDir;
use zerochange_btc::SimChain;
use zerochange_core::MakerConfig;
use zerochange_proto::RoundMode;

pub const HUB_URL: &str = "http://hub.test";
pub const HUB_FEE: SpendFee = SpendFee {
    base: Msat::sats(2),
};

pub const TEST_TIMING: Timing = Timing {
    window: 100,
    reaction: 2,
    min_depth: 1,
    tx_min_depth: 1,
    max_headers: 4032,
    bury: 6,
    max_lag: 120,
};

/// Self-contained in-process LiCash Hub wired to a `SimChain` and implementing `Transport`.
pub struct InProcessHub {
    url: String,
    hub: Arc<Hub>,
    seed_path: PathBuf,
    last_synced_height: Mutex<u32>,
    _dir: TempDir,
}

impl InProcessHub {
    pub fn new(url: &str, sim_chain: &SimChain) -> Arc<Self> {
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
    pub fn sync_from_sim(&self, sim_chain: &SimChain) {
        let mut last = self.last_synced_height.lock().expect("sync lock");
        let blocks = sim_chain.blocks_from(*last + 1);
        for (height, block) in blocks {
            self.hub.observe(height, &block).expect("hub.observe block");
            *last = height;
        }
        let tip = sim_chain.tip();
        if tip.height > 0 {
            let reached = self
                .hub
                .synced(tip.height, &tip.hash.to_byte_array())
                .expect("hub.synced");
            assert!(
                reached,
                "hub did not reach synced tip height {}",
                tip.height
            );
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
    pub fn mint_payment(&self, to: &LicashAddress, amount_sat: u64) -> Payment {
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

    pub fn serve(&self, url: &str, body: Option<Vec<u8>>) -> Result<Response, String> {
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

fn mint_note(keys: &IssuerKeys, to: &OwnerKeys, amount: Msat) -> (Note, licash::note::Derivation) {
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
pub struct InProcessTransport(pub Arc<InProcessHub>);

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

pub struct TestWallet {
    pub wallet: Arc<Wallet<InProcessTransport>>,
    pub _dir: TempDir,
}

pub async fn create_licash_wallet(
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

pub fn held_ecash(wallet: &Wallet<InProcessTransport>) -> Msat {
    wallet
        .balance()
        .expect("wallet.balance")
        .first()
        .map_or(Msat::ZERO, |b| b.available)
}

pub fn default_maker_config(id: &str) -> MakerConfig {
    MakerConfig {
        hub_url: HUB_URL.to_string(),
        maker_id: id.to_string(),
        network: "regtest".to_string(),
        min_equal_sat: 1_000_000,
        max_equal_sat: 10_000_000,
        max_ecash_change_sat: 1_000_000,
        max_ecash_spend_sat: None,
        fee_base_sat: 500,
        fee_ppm: 500,
        min_depth: 1,
        max_expiry_blocks: 60,
        min_sweep_expiry_blocks: 6,
        min_confirmations: 1,
        modes: vec![
            RoundMode::CoinJoin,
            RoundMode::PayJoin,
            RoundMode::ChangeSweep,
        ],
        require_podle: true,
        refuse_signing_for_test: false,
        state_db_path: None,
        reservation_ttl_secs: 120,
        sweep_sign_timeout_secs: 60,
        conflict_fee_sat: None,
    }
}
