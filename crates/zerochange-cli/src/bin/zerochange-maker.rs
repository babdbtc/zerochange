//! `zerochange-maker` HTTP daemon serving changeless CoinJoin / PayJoin liquidity over LiCash.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context};
use clap::Parser;
use licash::spend::ChainProfile;
use tokio::net::TcpListener;
use tokio::sync::watch;
use zerochange_btc::{BitcoinBackend, CoreRpcBackend};
use zerochange_cli::{
    configure_maker_reveal_guard, init_tracing, open_licash_wallet, open_licash_wallet_offline,
    parse_network, wire_chain_checkpoints,
};
use zerochange_core::{MakerConfig, MakerService};
use zerochange_proto::{MakerOffer, RoundMode, NOSTR_OFFER_KIND};

/// ZeroChange Maker HTTP daemon offering changeless CoinJoin and PayJoin liquidity over LiCash.
#[derive(Debug, Parser)]
#[command(name = "zerochange-maker", version, about)]
struct MakerCli {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    wallet: PathBuf,

    /// LiCash hub base URL (e.g. https://hub.example or http://127.0.0.1:8080).
    #[arg(long, env = "ZEROCHANGE_HUB")]
    hub: String,

    /// Bitcoin Core JSON-RPC URL (e.g. http://user:pass@127.0.0.1:18443/wallet/maker).
    #[arg(long, env = "ZEROCHANGE_RPC_URL")]
    rpc_url: String,

    /// Bitcoin / LiCash network: regtest, mutinynet, signet, or bitcoin (mainnet).
    #[arg(long, default_value = "mutinynet")]
    network: String,

    /// HTTP listen socket address for the Maker API (/v1/offer, /v1/fill, /v1/sign, /v1/abort).
    #[arg(long, default_value = "127.0.0.1:9101")]
    listen: SocketAddr,

    /// Public Maker identifier (defaults to a hex prefix of the LiCash wallet address).
    #[arg(long)]
    maker_id: Option<String>,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub HTTP requests.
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

    /// Print a Nostr kind 38340 offer event JSON template to stdout and exit.
    #[arg(long, default_value_t = false)]
    print_nostr_offer: bool,

    /// Emit structured JSON logs to stderr.
    #[arg(long, default_value_t = false)]
    json_log: bool,
}

impl MakerCli {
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
            fee_base_sat: self.fee_base,
            fee_ppm: self.fee_ppm,
            min_depth: self.resolved_min_depth(profile),
            max_expiry_blocks: self.max_expiry_blocks,
            min_confirmations: self.min_confirmations,
            modes: vec![RoundMode::CoinJoin, RoundMode::PayJoin],
            require_podle: !self.no_podle,
            refuse_signing_for_test: false,
            state_db_path: Some(self.resolved_state_db()),
            reservation_ttl_secs: self.reservation_ttl,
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
    let args = MakerCli::parse();
    init_tracing(args.json_log);

    let (btc_network, chain_profile) = parse_network(&args.network)?;

    if args.min_equal_sat > args.max_equal_sat {
        bail!(
            "--min-equal-sat ({}) must be <= --max-equal-sat ({})",
            args.min_equal_sat,
            args.max_equal_sat
        );
    }
    if args.poll_secs == 0 {
        bail!("--poll-secs must be at least 1");
    }
    if args.reservation_ttl == 0 {
        bail!("--reservation-ttl must be at least 1");
    }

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

    let wallet = open_licash_wallet(&args.wallet, &args.hub, args.proxy.as_deref()).await?;
    if wallet.network() != chain_profile {
        bail!(
            "LiCash wallet network '{}' does not match --network '{}'",
            wallet.network(),
            chain_profile
        );
    }

    configure_maker_reveal_guard(&wallet, chain_profile, args.allow_unprotected_dev)?;

    let btc = Arc::new(
        CoreRpcBackend::new(&args.rpc_url, btc_network, chain_profile)
            .context("failed to initialize Bitcoin Core RPC backend")?,
    );
    let tip = wire_chain_checkpoints(&wallet, Arc::clone(&btc)).await?;

    let maker_id = args
        .maker_id
        .clone()
        .unwrap_or_else(|| default_maker_id_from_address(&wallet.address().to_bytes()));
    let config = args.build_config(chain_profile, maker_id);

    let maker = Arc::new(
        MakerService::open(Arc::clone(&wallet), Arc::clone(&btc), config.clone())
            .context("failed to open Maker state database")?,
    );
    let router = Arc::clone(&maker).router();

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("failed to bind HTTP listener on {}", args.listen))?;
    let local_addr = listener.local_addr().unwrap_or(args.listen);

    tracing::info!(
        maker_id = %config.maker_id,
        listen = %local_addr,
        network = %config.network,
        hub = %config.hub_url,
        tip_height = tip.height,
        min_equal_sat = config.min_equal_sat,
        max_equal_sat = config.max_equal_sat,
        headroom_sat = maker.available_headroom_sat(),
        min_depth = config.min_depth,
        require_podle = config.require_podle,
        poll_secs = args.poll_secs,
        "zerochange-maker listening"
    );

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let poll_maker = Arc::clone(&maker);
    let poll_wallet = Arc::clone(&wallet);
    let poll_btc = Arc::clone(&btc);
    let poll_secs = args.poll_secs;

    let poll_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(poll_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate first tick since we just fetched the tip at startup.
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    tracing::info!("settlement polling task shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    match poll_btc.tip().await {
                        Ok(tip) => {
                            poll_wallet.saw_tip(tip.height);
                            tracing::debug!(tip_height = tip.height, "refreshed Bitcoin chain tip");
                        }
                        Err(err) => {
                            tracing::warn!(%err, "failed to refresh Bitcoin chain tip");
                        }
                    }

                    match poll_maker.poll_settlements().await {
                        Ok(settled) => {
                            for owed in settled {
                                tracing::info!(
                                    lock_id = %owed.id,
                                    amount = %owed.amount,
                                    branch = ?owed.settled,
                                    headroom_sat = poll_maker.available_headroom_sat(),
                                    "settled owed tx-lock"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(%err, "failed to poll owed tx-lock settlements");
                        }
                    }
                }
            }
        }
    });

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            if let Err(err) = tokio::signal::ctrl_c().await {
                tracing::warn!(%err, "failed to install Ctrl-C handler");
            } else {
                tracing::info!("received Ctrl-C; shutting down zerochange-maker");
            }
            let _ = shutdown_tx.send(true);
        })
        .await
        .context("zerochange-maker HTTP server exited with error")?;

    let _ = poll_handle.await;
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
        assert_eq!(cli.fee_base, 500);
        assert_eq!(cli.fee_ppm, 1_000);
        assert_eq!(cli.min_depth, None);
        assert_eq!(cli.resolved_min_depth(ChainProfile::Mutinynet), 6);
        assert_eq!(
            cli.resolved_min_depth(ChainProfile::Core30DefaultRegtest),
            1
        );
        assert_eq!(cli.max_expiry_blocks, 144);
        assert_eq!(cli.min_confirmations, 1);
        assert!(!cli.no_podle);
        assert!(!cli.allow_unprotected_dev);
        assert_eq!(cli.poll_secs, 15);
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
            "--fee-base",
            "250",
            "--fee-ppm",
            "500",
            "--min-depth",
            "2",
            "--max-expiry-blocks",
            "80",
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
        assert!(cli.no_podle);
        assert!(cli.allow_unprotected_dev);
        assert!(cli.print_nostr_offer);
        assert!(cli.json_log);

        let cfg = cli.build_config(ChainProfile::Core30DefaultRegtest, "alice-maker".into());
        assert!(!cfg.require_podle);
        assert_eq!(cfg.min_depth, 2);

        let offer = MakerOffer {
            network: cfg.network,
            hub: cfg.hub_url,
            maker_id: cfg.maker_id,
            min_equal_sat: cfg.min_equal_sat,
            max_equal_sat: cfg.max_equal_sat,
            max_ecash_change_sat: cfg.max_ecash_change_sat,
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
    }
}
