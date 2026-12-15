//! `zerochange-maker` daemon serving changeless CoinJoin / PayJoin liquidity over LiCash
//! via HTTP and/or Nostr (`kind 38340` orderbook + NIP-17 encrypted P2P transport).

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context};
use clap::Parser;
use licash::spend::ChainProfile;
use nostr::prelude::ToBech32;
use tokio::net::TcpListener;
use tokio::sync::watch;
use zerochange_btc::ChainSource;
use zerochange_cli::{
    configure_maker_reveal_guard, init_tracing, load_or_create_nostr_keys, open_bitcoin_backend,
    open_licash_wallet, open_licash_wallet_offline, parse_network, parse_socks5_addr,
    wait_for_shutdown_signal, wire_chain_checkpoints, BitcoinBackendArgs, BitcoinBackendConfig,
    ContractHeadroom,
};
use zerochange_core::{
    build_nostr_client, HeadroomProvider, MakerConfig, MakerService, NostrMakerNode,
};
use zerochange_proto::{estimate_p2wpkh_tx_vbytes, MakerOffer, RoundMode, NOSTR_OFFER_KIND};
use zeroize::Zeroize as _;

const HTTP_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

/// ZeroChange Maker HTTP daemon offering changeless CoinJoin and PayJoin liquidity over LiCash.
#[derive(Parser)]
#[command(name = "zerochange-maker", version, about)]
struct MakerCli {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    wallet: PathBuf,

    /// LiCash hub base URL (e.g. https://hub.example or http://127.0.0.1:8080).
    #[arg(long, env = "ZEROCHANGE_HUB")]
    hub: String,

    #[command(flatten)]
    btc: BitcoinBackendArgs,

    /// Bitcoin / LiCash network: regtest, mutinynet, signet, or bitcoin (mainnet).
    #[arg(long, default_value = "mutinynet")]
    network: String,

    /// HTTP listen socket address for the Maker API (/v1/offer, /v1/fill, /v1/sign, /v1/abort).
    #[arg(long, default_value = "127.0.0.1:9101")]
    listen: SocketAddr,

    /// Public Maker identifier (defaults to a hex prefix of the LiCash wallet address).
    #[arg(long)]
    maker_id: Option<String>,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub and Esplora HTTP requests.
    #[arg(long)]
    proxy: Option<String>,

    /// Minimum equal output denomination in satoshis.
    #[arg(long, default_value_t = 100_000)]
    min_equal_sat: u64,

    /// Maximum equal output denomination in satoshis.
    #[arg(long, default_value_t = 10_000_000)]
    max_equal_sat: u64,

    /// Maximum total unsettled ecash change headroom in satoshis.
    #[arg(long, default_value_t = 500_000)]
    max_ecash_change: u64,

    /// Optional cap on outgoing LiCash ecash spent in Change-Sweep PayJoin rounds (in satoshis).
    /// When omitted, advertises up to the full available hub balance.
    #[arg(long)]
    max_ecash_spend: Option<u64>,

    /// Seconds to wait for Taker finalization after locking outgoing Change-Sweep ecash
    /// before recovery broadcasts the Maker's pre-signed conflict transaction.
    #[arg(long, default_value_t = 60)]
    sweep_sign_timeout_secs: u64,

    /// Optional explicit miner fee in satoshis for the Maker's pre-signed Change-Sweep
    /// conflict transaction (when omitted, dynamically estimated from chain feerate).
    #[arg(long)]
    conflict_fee_sat: Option<u64>,

    /// Flat maker fee base in satoshis.
    #[arg(long, default_value_t = 500)]
    fee_base: u64,

    /// Proportional maker fee in parts-per-million of equal_sat.
    #[arg(long, default_value_t = 1_000)]
    fee_ppm: u64,

    /// Minimum confirmation depth required for tx-lock settlement (defaults to 1 on regtest, 6 otherwise).
    #[arg(long)]
    min_depth: Option<u32>,

    /// Maximum lock expiry window in blocks above chain tip accepted by this Maker.
    #[arg(long, default_value_t = 144)]
    max_expiry_blocks: u32,

    /// Minimum lock expiry window in blocks above hub tip required for outgoing Change-Sweep
    /// tx-locks (must be >= 2 and <= `--max-expiry-blocks`).
    #[arg(long, default_value_t = 6)]
    min_sweep_expiry_blocks: u32,

    /// Minimum confirmations required for Maker UTXOs selected for rounds.
    #[arg(long, default_value_t = 1)]
    min_confirmations: u32,

    /// Disable PoDLE anti-snooping requirement (for Core RPC taker wallets without raw key export).
    #[arg(long, default_value_t = false)]
    no_podle: bool,

    /// Allow accepting tx-locks without a Lichen graph-20+ recovery contract guard.
    /// ONLY permitted on test networks (regtest, signet, mutinynet) against dev/mock hubs.
    #[arg(long, default_value_t = false)]
    allow_unprotected_dev: bool,

    /// Optional path to the Maker SQLite state DB (reservations + used PoDLE commitments).
    /// Defaults to `<wallet>.zerochange.sqlite` beside the wallet file.
    #[arg(long)]
    state_db: Option<PathBuf>,

    /// TTL in seconds for unsigned round reservations before UTXOs and headroom are freed.
    #[arg(long, default_value_t = 120)]
    reservation_ttl: u64,

    /// Background interval in seconds for polling owed tx-lock settlements and refreshing chain tip.
    #[arg(long, default_value_t = 15)]
    poll_secs: u64,

    /// Comma-separated Nostr relay URLs (e.g. wss://relay.damus.io,wss://nos.lol) to publish
    /// kind 38340 Maker offers and serve NIP-17 encrypted P2P CoinJoin RPCs.
    #[arg(long, env = "ZEROCHANGE_RELAYS", value_delimiter = ',')]
    relays: Vec<String>,

    /// Optional Nostr secret key (64-char hex or nsec1...); overrides `<wallet>.nostr.key`.
    #[arg(long, env = "ZEROCHANGE_NOSTR_SECRET")]
    nostr_secret: Option<String>,

    /// Optional SOCKS5 proxy address/URL (e.g. 127.0.0.1:9050 or socks5h://127.0.0.1:9050) for
    /// Nostr relay connections. Falls back to `--proxy` if `--proxy` parses as a SOCKS5 SocketAddr.
    #[arg(long)]
    nostr_proxy: Option<String>,

    /// NIP-40 expiration TTL in seconds for published Nostr kind 38340 offer events.
    #[arg(long, default_value_t = 3600)]
    offer_ttl_secs: u64,

    /// Interval in seconds between periodic Nostr kind 38340 offer republishes.
    #[arg(long, default_value_t = 900)]
    republish_secs: u64,

    /// Run Nostr-only without binding any HTTP port (requires `--relays`).
    #[arg(long, default_value_t = false)]
    no_http: bool,

    /// Print a Nostr kind 38340 offer event JSON template to stdout and exit.
    #[arg(long, default_value_t = false)]
    print_nostr_offer: bool,

    /// Emit structured JSON logs to stderr.
    #[arg(long, default_value_t = false)]
    json_log: bool,
}

impl fmt::Debug for MakerCli {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MakerCli")
            .field("wallet", &self.wallet)
            .field("hub", &self.hub)
            .field("btc", &self.btc)
            .field("network", &self.network)
            .field("listen", &self.listen)
            .field("maker_id", &self.maker_id)
            .field("has_proxy", &self.proxy.is_some())
            .field("min_equal_sat", &self.min_equal_sat)
            .field("max_equal_sat", &self.max_equal_sat)
            .field("max_ecash_change", &self.max_ecash_change)
            .field("max_ecash_spend", &self.max_ecash_spend)
            .field("fee_base", &self.fee_base)
            .field("fee_ppm", &self.fee_ppm)
            .field("min_depth", &self.min_depth)
            .field("max_expiry_blocks", &self.max_expiry_blocks)
            .field("min_sweep_expiry_blocks", &self.min_sweep_expiry_blocks)
            .field("no_podle", &self.no_podle)
            .field("allow_unprotected_dev", &self.allow_unprotected_dev)
            .field("relays", &self.relays)
            .field("has_nostr_secret", &self.nostr_secret.is_some())
            .field("has_nostr_proxy", &self.nostr_proxy.is_some())
            .field("no_http", &self.no_http)
            .finish()
    }
}

impl MakerCli {
    fn cleaned_relays(&self) -> Vec<String> {
        self.relays
            .iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect()
    }

    fn resolved_nostr_proxy(&self) -> anyhow::Result<Option<SocketAddr>> {
        if let Some(raw) = self.nostr_proxy.as_deref() {
            return Ok(Some(parse_socks5_addr(raw)?));
        }
        if let Some(raw) = self.proxy.as_deref() {
            // Fail closed rather than silently connecting directly without a proxy when the
            // operator configured `--proxy` (which would leak the Maker's IP to Nostr relays).
            let addr = parse_socks5_addr(raw).context(
                "Nostr mode with --proxy requires a SOCKS5 ip:port address (or pass --nostr-proxy explicitly)",
            )?;
            return Ok(Some(addr));
        }
        Ok(None)
    }

    fn validate(&self) -> anyhow::Result<Vec<String>> {
        self.btc.validate(self.print_nostr_offer)?;

        if self.min_equal_sat > self.max_equal_sat {
            bail!(
                "--min-equal-sat ({}) must be <= --max-equal-sat ({})",
                self.min_equal_sat,
                self.max_equal_sat
            );
        }
        if let Some(fee) = self.conflict_fee_sat {
            let min_conflict_fee = estimate_p2wpkh_tx_vbytes(1, 1);
            if fee < min_conflict_fee {
                bail!(
                    "--conflict-fee-sat ({fee}) is too low: conflict fee must be at least 1 sat/vB ({min_conflict_fee} sat for a 1-in 1-out P2WPKH conflict tx)"
                );
            }
        }
        if self.poll_secs == 0 {
            bail!("--poll-secs must be at least 1");
        }
        if self.reservation_ttl == 0 {
            bail!("--reservation-ttl must be at least 1");
        }
        if self.sweep_sign_timeout_secs == 0 {
            bail!("--sweep-sign-timeout-secs must be at least 1");
        }
        if self.min_sweep_expiry_blocks < 2 {
            bail!(
                "--min-sweep-expiry-blocks ({}) must be at least 2 (LiCash conflict observation window (start, expiry) is strict)",
                self.min_sweep_expiry_blocks
            );
        }
        if self.min_sweep_expiry_blocks > self.max_expiry_blocks {
            bail!(
                "--min-sweep-expiry-blocks ({}) must be <= --max-expiry-blocks ({})",
                self.min_sweep_expiry_blocks,
                self.max_expiry_blocks
            );
        }
        let relays = self.cleaned_relays();
        if self.no_http && relays.is_empty() {
            bail!("--no-http requires at least one Nostr relay via --relays or ZEROCHANGE_RELAYS");
        }
        if !relays.is_empty() {
            if self.offer_ttl_secs == 0 {
                bail!("--offer-ttl-secs must be at least 1");
            }
            if self.republish_secs == 0 {
                bail!("--republish-secs must be at least 1");
            }
        }
        Ok(relays)
    }

    fn resolved_min_depth(&self, profile: ChainProfile) -> u32 {
        self.min_depth.unwrap_or_else(|| {
            if profile == ChainProfile::Core30DefaultRegtest {
                1
            } else {
                6
            }
        })
    }

    fn resolved_state_db(&self) -> PathBuf {
        if let Some(path) = &self.state_db {
            return path.clone();
        }
        let mut os = self.wallet.as_os_str().to_os_string();
        os.push(".zerochange.sqlite");
        PathBuf::from(os)
    }

    fn build_config(&self, profile: ChainProfile, maker_id: String) -> MakerConfig {
        MakerConfig {
            hub_url: self.hub.clone(),
            maker_id,
            network: profile.name().to_string(),
            min_equal_sat: self.min_equal_sat,
            max_equal_sat: self.max_equal_sat,
            max_ecash_change_sat: self.max_ecash_change,
            max_ecash_spend_sat: self.max_ecash_spend,
            fee_base_sat: self.fee_base,
            fee_ppm: self.fee_ppm,
            min_depth: self.resolved_min_depth(profile),
            max_expiry_blocks: self.max_expiry_blocks,
            min_sweep_expiry_blocks: self.min_sweep_expiry_blocks,
            min_confirmations: self.min_confirmations,
            modes: vec![
                RoundMode::CoinJoin,
                RoundMode::PayJoin,
                RoundMode::ChangeSweep,
            ],
            require_podle: !self.no_podle,
            refuse_signing_for_test: false,
            state_db_path: Some(self.resolved_state_db()),
            reservation_ttl_secs: self.reservation_ttl,
            sweep_sign_timeout_secs: self.sweep_sign_timeout_secs,
            conflict_fee_sat: self.conflict_fee_sat,
        }
    }
}

fn default_maker_id_from_address(address_bytes: &[u8]) -> String {
    let encoded = hex::encode(address_bytes);
    let prefix_len = encoded.len().min(16);
    format!("maker-{}", &encoded[..prefix_len])
}

fn build_nostr_offer_template(offer: &MakerOffer) -> anyhow::Result<serde_json::Value> {
    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let content =
        serde_json::to_string(offer).context("failed to serialize MakerOffer content JSON")?;
    Ok(serde_json::json!({
        "kind": NOSTR_OFFER_KIND,
        "created_at": created_at,
        "tags": offer.nostr_tags(),
        "content": content,
    }))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = MakerCli::parse();
    init_tracing(args.json_log);

    let (btc_network, chain_profile) = parse_network(&args.network)?;
    let relays = args.validate()?;

    // Handle --print-nostr-offer without requiring live hub or Bitcoin Core RPC connectivity.
    if args.print_nostr_offer {
        let maker_id = match &args.maker_id {
            Some(id) => id.clone(),
            None => {
                let wallet = open_licash_wallet_offline(&args.wallet, args.proxy.as_deref())?;
                default_maker_id_from_address(&wallet.address().to_bytes())
            }
        };
        let cfg = args.build_config(chain_profile, maker_id);
        let offer = MakerOffer {
            network: cfg.network,
            hub: cfg.hub_url,
            maker_id: cfg.maker_id,
            min_equal_sat: cfg.min_equal_sat,
            max_equal_sat: cfg.max_equal_sat,
            max_ecash_change_sat: cfg.max_ecash_change_sat,
            max_ecash_spend_sat: args.max_ecash_spend.unwrap_or(0),
            fee_base_sat: cfg.fee_base_sat,
            fee_ppm: cfg.fee_ppm,
            min_depth: cfg.min_depth,
            max_expiry_blocks: cfg.max_expiry_blocks,
            min_confirmations: cfg.min_confirmations,
            modes: cfg.modes,
            require_podle: cfg.require_podle,
        };
        let event_json = build_nostr_offer_template(&offer)?;
        println!("{}", serde_json::to_string_pretty(&event_json)?);
        return Ok(());
    }

    // Bind the HTTP listener BEFORE starting Nostr or background poll tasks so an EADDRINUSE
    // failure never advertises a dead Maker offer to relays.
    let http_listener = if args.no_http {
        None
    } else {
        let listener = TcpListener::bind(args.listen)
            .await
            .with_context(|| format!("failed to bind HTTP listener on {}", args.listen))?;
        Some(listener)
    };

    let wallet = open_licash_wallet(&args.wallet, &args.hub, args.proxy.as_deref()).await?;
    if wallet.network() != chain_profile {
        bail!(
            "LiCash wallet network '{}' does not match --network '{}'",
            wallet.network(),
            chain_profile
        );
    }

    configure_maker_reveal_guard(
        &wallet,
        &args.wallet,
        chain_profile,
        args.allow_unprotected_dev,
    )?;

    let btc = open_bitcoin_backend(BitcoinBackendConfig {
        rpc_url: args.btc.rpc_url.as_deref(),
        esplora_url: args.btc.esplora_url.as_deref(),
        proxy: args.proxy.as_deref(),
        network: btc_network,
        profile: chain_profile,
        wallet_path: &args.wallet,
        bdk_descriptor: args.btc.bdk_descriptor.as_deref(),
        bdk_change_descriptor: args.btc.bdk_change_descriptor.as_deref(),
        bdk_db: args.btc.bdk_db.as_deref(),
        bdk_birthday: args.btc.bdk_birthday,
    })?;
    btc.sync().await?;
    let tip = wire_chain_checkpoints(&wallet, Arc::clone(&btc)).await?;
    let shared_tip = Arc::new(AtomicU32::new(tip.height));

    let maker_id = args
        .maker_id
        .clone()
        .unwrap_or_else(|| default_maker_id_from_address(&wallet.address().to_bytes()));
    let config = args.build_config(chain_profile, maker_id);

    let (maker, contract_headroom) = if args.allow_unprotected_dev {
        (
            Arc::new(
                MakerService::open(Arc::clone(&wallet), Arc::clone(&btc), config.clone())
                    .context("failed to open Maker state database")?,
            ),
            None,
        )
    } else {
        let min_remaining = config.max_expiry_blocks.saturating_add(config.min_depth);
        let headroom = Arc::new(ContractHeadroom::new(
            Arc::clone(&wallet),
            args.wallet.clone(),
            config.hub_url.clone(),
            Arc::clone(&shared_tip),
            config.max_ecash_change_sat,
            min_remaining,
        ));
        let svc = Arc::new(
            MakerService::open_with_headroom(
                Arc::clone(&wallet),
                Arc::clone(&btc),
                config.clone(),
                Arc::clone(&headroom) as Arc<dyn HeadroomProvider>,
            )
            .context("failed to open Maker state database")?,
        );
        if svc.available_headroom_sat() == 0 {
            tracing::warn!(
                hub = %config.hub_url,
                wallet = %args.wallet.display(),
                "no live graph-20+ recovery contract headroom available for this hub; Maker will advertise 0 headroom until a live contract covers this hub (or pass --allow-unprotected-dev on test networks)"
            );
        }
        (svc, Some(headroom))
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let nostr_task = if !relays.is_empty() {
        let nostr_proxy = args.resolved_nostr_proxy()?;
        let nostr_keys = load_or_create_nostr_keys(&args.wallet, args.nostr_secret.as_deref())?;
        let pubkey_hex = nostr_keys.public_key().to_hex();
        let npub = nostr_keys
            .public_key()
            .to_bech32()
            .unwrap_or_else(|_| pubkey_hex.clone());

        let nostr_client = build_nostr_client(
            Some(&nostr_keys),
            &relays,
            nostr_proxy,
            Duration::from_secs(10),
        )
        .await
        .context("failed to connect Nostr client for Maker")?;

        let nostr_node = Arc::new(NostrMakerNode::new(
            Arc::clone(&maker),
            nostr_keys,
            nostr_client.clone(),
        ));

        tracing::info!(
            maker_id = %config.maker_id,
            nostr_npub = %npub,
            nostr_pubkey = %pubkey_hex,
            relays = ?relays,
            has_nostr_proxy = nostr_proxy.is_some(),
            offer_ttl_secs = args.offer_ttl_secs,
            republish_secs = args.republish_secs,
            "starting Nostr kind 38340 orderbook + NIP-17 P2P transport"
        );

        let offer_ttl_secs = args.offer_ttl_secs;
        let republish_secs = args.republish_secs;
        let nostr_shutdown_rx = shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            let res = nostr_node
                .run_loop(offer_ttl_secs, republish_secs, nostr_shutdown_rx)
                .await;
            if let Err(ref err) = res {
                tracing::error!(%err, "Nostr maker node exited with error");
            }
            res
        });

        Some((nostr_client, handle))
    } else {
        None
    };

    // Extract non-secret runtime settings and zeroize startup secrets before entering serve loop.
    let poll_secs = args.poll_secs;
    let no_http = args.no_http;
    let listen_addr = args.listen;
    args.btc.zeroize_secrets();
    if let Some(ref mut s) = args.nostr_secret {
        s.zeroize();
    }
    if let Some(ref mut s) = args.proxy {
        s.zeroize();
    }
    if let Some(ref mut s) = args.nostr_proxy {
        s.zeroize();
    }
    drop(args);

    let poll_maker = Arc::clone(&maker);
    let poll_wallet = Arc::clone(&wallet);
    let poll_btc = Arc::clone(&btc);
    let poll_tip = Arc::clone(&shared_tip);
    let mut poll_shutdown_rx = shutdown_rx.clone();

    let poll_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(poll_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate first tick since we just fetched the tip at startup.
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = poll_shutdown_rx.changed() => {
                    tracing::info!("settlement polling task shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    if let Err(err) = poll_btc.sync().await {
                        tracing::warn!(%err, "failed to sync BDK wallet");
                    }
                    match poll_btc.tip().await {
                        Ok(tip) => {
                            poll_tip.store(tip.height, Ordering::Relaxed);
                            poll_wallet.saw_tip(tip.height);
                            tracing::debug!(tip_height = tip.height, "refreshed Bitcoin chain tip");
                        }
                        Err(err) => {
                            tracing::warn!(%err, "failed to refresh Bitcoin chain tip");
                        }
                    }

                    // Refresh cached `licash-contracts` headroom off the async worker pool so
                    // `GET /v1/offer` remains O(1) non-blocking.
                    if let Some(ref headroom) = contract_headroom {
                        headroom.refresh_async().await;
                    }

                    // `poll_settlements` settles incoming owed locks AND advances/recovers outgoing
                    // Change-Sweep locks in a single pass.
                    match poll_maker.poll_settlements().await {
                        Ok(settled) => {
                            let headroom_sat = poll_maker.available_headroom_sat();
                            let available_ecash_spend_sat = poll_maker.available_ecash_spend_sat();
                            for owed in settled {
                                tracing::info!(
                                    lock_id = %owed.id,
                                    amount = %owed.amount,
                                    branch = ?owed.settled,
                                    headroom_sat,
                                    available_ecash_spend_sat,
                                    "settled owed tx-lock"
                                );
                            }
                            tracing::debug!(
                                headroom_sat,
                                available_ecash_spend_sat,
                                "completed settlement & outgoing sweep poll"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(%err, "failed to poll tx-lock settlements and outgoing sweeps");
                        }
                    }
                }
            }
        }
    });

    if no_http {
        tracing::info!(
            maker_id = %config.maker_id,
            network = %config.network,
            hub = %config.hub_url,
            tip_height = tip.height,
            min_equal_sat = config.min_equal_sat,
            max_equal_sat = config.max_equal_sat,
            headroom_sat = maker.available_headroom_sat(),
            available_ecash_spend_sat = maker.available_ecash_spend_sat(),
            min_depth = config.min_depth,
            require_podle = config.require_podle,
            poll_secs,
            "zerochange-maker running in Nostr-only mode (--no-http)"
        );

        let (nostr_client, mut nostr_handle) =
            nostr_task.ok_or_else(|| anyhow::anyhow!("--no-http requires non-empty --relays"))?;
        let mut nostr_result = None;

        tokio::select! {
            sig = wait_for_shutdown_signal() => {
                tracing::info!(signal = sig, "shutting down zerochange-maker");
            }
            res = &mut nostr_handle => {
                nostr_result = Some(res);
            }
        }

        let _ = shutdown_tx.send(true);
        if nostr_result.is_none() {
            nostr_result = Some(nostr_handle.await);
        }
        nostr_client.shutdown().await;
        if let Err(err) = poll_handle.await {
            tracing::error!(%err, "settlement polling task panicked during shutdown");
        }

        match nostr_result {
            Some(Ok(Err(err))) => return Err(err).context("Nostr maker node exited with error"),
            Some(Err(join_err)) => return Err(join_err).context("Nostr maker node task panicked"),
            _ => return Ok(()),
        }
    }

    let listener =
        http_listener.ok_or_else(|| anyhow::anyhow!("HTTP listener not bound in HTTP mode"))?;
    let router = Arc::clone(&maker).router();
    let local_addr = listener.local_addr().unwrap_or(listen_addr);

    tracing::info!(
        maker_id = %config.maker_id,
        listen = %local_addr,
        network = %config.network,
        hub = %config.hub_url,
        tip_height = tip.height,
        min_equal_sat = config.min_equal_sat,
        max_equal_sat = config.max_equal_sat,
        headroom_sat = maker.available_headroom_sat(),
        available_ecash_spend_sat = maker.available_ecash_spend_sat(),
        min_depth = config.min_depth,
        require_podle = config.require_podle,
        poll_secs,
        "zerochange-maker listening"
    );

    let mut http_shutdown_rx = shutdown_rx.clone();
    let mut http_server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = http_shutdown_rx.changed().await;
            })
            .await
    });

    let mut nostr_early_result = None;
    let mut http_early_result = None;
    let mut nostr_client_and_handle = nostr_task;

    tokio::select! {
        sig = wait_for_shutdown_signal() => {
            tracing::info!(signal = sig, "shutting down zerochange-maker");
        }
        res = &mut http_server => {
            http_early_result = Some(res);
        }
        res = async {
            match nostr_client_and_handle.as_mut() {
                Some((_, handle)) => handle.await,
                None => std::future::pending().await,
            }
        } => {
            nostr_early_result = Some(res);
        }
    }

    let _ = shutdown_tx.send(true);

    let http_res = match http_early_result {
        Some(res) => Some(res),
        None => match tokio::time::timeout(HTTP_GRACEFUL_DRAIN_TIMEOUT, &mut http_server).await {
            Ok(res) => Some(res),
            Err(_) => {
                tracing::warn!(
                    timeout_secs = HTTP_GRACEFUL_DRAIN_TIMEOUT.as_secs(),
                    "HTTP graceful shutdown timed out; aborting remaining connections"
                );
                http_server.abort();
                None
            }
        },
    };

    if let Err(err) = poll_handle.await {
        tracing::error!(%err, "settlement polling task panicked during shutdown");
    }

    let mut nostr_err: Option<anyhow::Error> = None;
    if let Some((nostr_client, nostr_handle)) = nostr_client_and_handle {
        let res = match nostr_early_result {
            Some(r) => r,
            None => nostr_handle.await,
        };
        nostr_client.shutdown().await;
        match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                nostr_err =
                    Some(anyhow::Error::from(err).context("Nostr maker node exited with error"));
            }
            Err(join_err) => {
                nostr_err =
                    Some(anyhow::Error::from(join_err).context("Nostr maker node task panicked"));
            }
        }
    }

    if let Some(res) = http_res {
        res.context("zerochange-maker HTTP server task panicked")?
            .context("zerochange-maker HTTP server exited with error")?;
    }
    if let Some(err) = nostr_err {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_maker_cli_defaults_and_overrides() {
        let cli = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://user:pass@127.0.0.1:18443/wallet/maker",
        ])
        .unwrap();

        assert_eq!(cli.wallet, PathBuf::from("/tmp/maker.sqlite"));
        assert_eq!(cli.hub, "https://hub.example");
        assert_eq!(cli.network, "mutinynet");
        assert_eq!(cli.listen, "127.0.0.1:9101".parse::<SocketAddr>().unwrap());
        assert_eq!(cli.min_equal_sat, 100_000);
        assert_eq!(cli.max_equal_sat, 10_000_000);
        assert_eq!(cli.max_ecash_change, 500_000);
        assert_eq!(cli.max_ecash_spend, None);
        assert_eq!(cli.sweep_sign_timeout_secs, 60);
        assert_eq!(cli.conflict_fee_sat, None);
        assert_eq!(cli.fee_base, 500);
        assert_eq!(cli.fee_ppm, 1_000);
        assert_eq!(cli.min_depth, None);
        assert_eq!(cli.resolved_min_depth(ChainProfile::Mutinynet), 6);
        assert_eq!(
            cli.resolved_min_depth(ChainProfile::Core30DefaultRegtest),
            1
        );
        assert_eq!(cli.max_expiry_blocks, 144);
        assert_eq!(cli.min_sweep_expiry_blocks, 6);
        assert_eq!(cli.min_confirmations, 1);
        assert!(!cli.no_podle);
        assert!(!cli.allow_unprotected_dev);
        assert_eq!(cli.poll_secs, 15);
        assert!(cli.relays.is_empty());
        assert!(cli.nostr_secret.is_none());
        assert!(cli.nostr_proxy.is_none());
        assert_eq!(cli.offer_ttl_secs, 3600);
        assert_eq!(cli.republish_secs, 900);
        assert!(!cli.no_http);
        assert!(!cli.print_nostr_offer);
        assert!(!cli.json_log);
    }

    #[test]
    fn parse_maker_cli_all_flags_and_nostr_offer_template() {
        let cli = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "http://127.0.0.1:8080",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--network",
            "regtest",
            "--listen",
            "127.0.0.1:9202",
            "--maker-id",
            "alice-maker",
            "--proxy",
            "socks5h://127.0.0.1:9050",
            "--min-equal-sat",
            "50000",
            "--max-equal-sat",
            "2000000",
            "--max-ecash-change",
            "300000",
            "--max-ecash-spend",
            "250000",
            "--sweep-sign-timeout-secs",
            "90",
            "--conflict-fee-sat",
            "1500",
            "--fee-base",
            "250",
            "--fee-ppm",
            "500",
            "--min-depth",
            "2",
            "--max-expiry-blocks",
            "80",
            "--min-sweep-expiry-blocks",
            "12",
            "--min-confirmations",
            "3",
            "--no-podle",
            "--allow-unprotected-dev",
            "--poll-secs",
            "5",
            "--print-nostr-offer",
            "--json-log",
        ])
        .unwrap();

        assert_eq!(cli.maker_id.as_deref(), Some("alice-maker"));
        assert_eq!(cli.proxy.as_deref(), Some("socks5h://127.0.0.1:9050"));
        assert_eq!(cli.min_depth, Some(2));
        assert_eq!(cli.min_sweep_expiry_blocks, 12);
        assert_eq!(cli.max_ecash_spend, Some(250_000));
        assert_eq!(cli.sweep_sign_timeout_secs, 90);
        assert_eq!(cli.conflict_fee_sat, Some(1_500));
        assert!(cli.no_podle);
        assert!(cli.allow_unprotected_dev);
        assert!(cli.print_nostr_offer);
        assert!(cli.json_log);

        let cfg = cli.build_config(ChainProfile::Core30DefaultRegtest, "alice-maker".into());
        assert!(!cfg.require_podle);
        assert_eq!(cfg.min_depth, 2);
        assert_eq!(cfg.min_sweep_expiry_blocks, 12);
        assert_eq!(cfg.max_ecash_spend_sat, Some(250_000));
        assert_eq!(cfg.sweep_sign_timeout_secs, 90);
        assert_eq!(cfg.conflict_fee_sat, Some(1_500));
        assert_eq!(
            cfg.modes,
            vec![
                RoundMode::CoinJoin,
                RoundMode::PayJoin,
                RoundMode::ChangeSweep,
            ]
        );

        let offer = MakerOffer {
            network: cfg.network,
            hub: cfg.hub_url,
            maker_id: cfg.maker_id,
            min_equal_sat: cfg.min_equal_sat,
            max_equal_sat: cfg.max_equal_sat,
            max_ecash_change_sat: cfg.max_ecash_change_sat,
            max_ecash_spend_sat: cli.max_ecash_spend.unwrap_or(0),
            fee_base_sat: cfg.fee_base_sat,
            fee_ppm: cfg.fee_ppm,
            min_depth: cfg.min_depth,
            max_expiry_blocks: cfg.max_expiry_blocks,
            min_confirmations: cfg.min_confirmations,
            modes: cfg.modes,
            require_podle: cfg.require_podle,
        };
        let template = build_nostr_offer_template(&offer).unwrap();
        assert_eq!(template["kind"], NOSTR_OFFER_KIND);
        let parsed_content: MakerOffer =
            serde_json::from_str(template["content"].as_str().unwrap()).unwrap();
        assert_eq!(parsed_content, offer);
        assert_eq!(parsed_content.max_ecash_spend_sat, 250_000);
        assert!(parsed_content.modes.contains(&RoundMode::ChangeSweep));
    }

    #[test]
    fn parse_maker_cli_nostr_flags_and_validation() {
        let cli = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--relays",
            "wss://relay1.example,wss://relay2.example",
            "--nostr-secret",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "--proxy",
            "socks5h://127.0.0.1:9050",
            "--offer-ttl-secs",
            "1800",
            "--republish-secs",
            "300",
            "--no-http",
        ])
        .unwrap();

        let relays = cli.validate().unwrap();
        assert_eq!(
            relays,
            vec![
                "wss://relay1.example".to_string(),
                "wss://relay2.example".to_string()
            ]
        );
        assert!(cli.no_http);
        assert_eq!(cli.offer_ttl_secs, 1800);
        assert_eq!(cli.republish_secs, 300);
        assert_eq!(
            cli.resolved_nostr_proxy().unwrap(),
            Some("127.0.0.1:9050".parse().unwrap())
        );

        // Explicit --nostr-proxy overrides --proxy.
        let cli_override = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--relays",
            "wss://relay.example",
            "--proxy",
            "socks5h://127.0.0.1:9050",
            "--nostr-proxy",
            "127.0.0.1:9150",
        ])
        .unwrap();
        assert_eq!(
            cli_override.resolved_nostr_proxy().unwrap(),
            Some("127.0.0.1:9150".parse().unwrap())
        );

        // --no-http without --relays is rejected.
        let cli_no_relays = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--no-http",
        ])
        .unwrap();
        let err = cli_no_relays.validate().unwrap_err();
        assert!(err.to_string().contains("--no-http"));

        // --sweep-sign-timeout-secs 0 is rejected.
        let cli_zero_sweep_timeout = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--sweep-sign-timeout-secs",
            "0",
        ])
        .unwrap();
        let err = cli_zero_sweep_timeout.validate().unwrap_err();
        assert!(err.to_string().contains("--sweep-sign-timeout-secs"));
    }

    #[test]
    fn validate_maker_min_sweep_expiry_blocks_bounds() {
        for invalid in ["0", "1"] {
            let cli = MakerCli::try_parse_from([
                "zerochange-maker",
                "--wallet",
                "/tmp/maker.sqlite",
                "--hub",
                "https://hub.example",
                "--rpc-url",
                "http://127.0.0.1:18443",
                "--min-sweep-expiry-blocks",
                invalid,
            ])
            .unwrap();
            let err = cli.validate().unwrap_err();
            assert!(
                err.to_string().contains("--min-sweep-expiry-blocks"),
                "unexpected error for {invalid}: {err}"
            );
        }

        // Exceeding --max-expiry-blocks is rejected.
        let cli_above_max = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--max-expiry-blocks",
            "10",
            "--min-sweep-expiry-blocks",
            "11",
        ])
        .unwrap();
        let err = cli_above_max.validate().unwrap_err();
        assert!(err.to_string().contains("--min-sweep-expiry-blocks"));
        assert!(err.to_string().contains("--max-expiry-blocks"));

        // Exact lower and upper boundary values are accepted.
        let cli_boundary = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--max-expiry-blocks",
            "2",
            "--min-sweep-expiry-blocks",
            "2",
        ])
        .unwrap();
        assert!(cli_boundary.validate().is_ok());
    }

    #[test]
    fn parse_and_validate_maker_esplora_flags() {
        let (ext, _) =
            zerochange_btc::BdkWallet::generate_descriptors(bitcoin::Network::Signet).unwrap();

        // --esplora-url + --bdk-descriptor parses and validates cleanly.
        let cli_ok = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--bdk-descriptor",
            &ext,
        ])
        .unwrap();
        assert!(cli_ok.btc.rpc_url.is_none());
        assert_eq!(
            cli_ok.btc.esplora_url.as_deref(),
            Some("https://mutinynet.com/api")
        );
        assert!(cli_ok.validate().is_ok());

        // Debug output must redact secret credentials, descriptors, and proxy URLs.
        let cli_secret = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://alice:supersecretpass@127.0.0.1:18443",
            "--bdk-descriptor",
            &ext,
            "--nostr-secret",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "--proxy",
            "http://proxyuser:proxypass@127.0.0.1:8080",
        ])
        .unwrap();
        let dbg = format!("{cli_secret:?}");
        assert!(!dbg.contains("supersecretpass"));
        assert!(!dbg.contains(&ext));
        assert!(!dbg.contains("proxypass"));
        assert!(!dbg.contains("0000000000000000000000000000000000000000000000000000000000000001"));

        // Non-SOCKS5 --proxy fails closed for Nostr instead of silently connecting directly.
        let proxy_err = cli_secret.resolved_nostr_proxy().unwrap_err();
        assert!(!proxy_err.to_string().contains("proxypass"));

        // --esplora-url without --bdk-descriptor fails validation.
        let cli_no_bdk = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
        ])
        .unwrap();
        let err = cli_no_bdk.validate().unwrap_err();
        assert!(err.to_string().contains("--bdk-descriptor"));

        // Both --rpc-url and --esplora-url fails validation.
        let cli_both = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--bdk-descriptor",
            &ext,
        ])
        .unwrap();
        let err = cli_both.validate().unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"));

        // Neither --rpc-url nor --esplora-url fails validation for normal runs...
        let cli_neither = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
        ])
        .unwrap();
        let err = cli_neither.validate().unwrap_err();
        assert!(err.to_string().contains("--rpc-url"));
        assert!(err.to_string().contains("--esplora-url"));

        // ...but --print-nostr-offer does not require a Bitcoin chain source.
        let cli_print_only = MakerCli::try_parse_from([
            "zerochange-maker",
            "--wallet",
            "/tmp/maker.sqlite",
            "--hub",
            "https://hub.example",
            "--print-nostr-offer",
        ])
        .unwrap();
        assert!(cli_print_only.validate().is_ok());
    }
}
