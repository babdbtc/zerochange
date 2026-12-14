//! `zerochange-taker` CLI for discovering Maker offers, executing changeless CoinJoins/PayJoins,
//! and inspecting LiCash wallet balances and tx-locks.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{bail, Context};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::{Address, Txid};
use clap::{Args, Parser, Subcommand, ValueEnum};
use licash_api::Settled;
use licash_transport::Http;
use licash_wallet::{LockState, Transport};
use serde::Serialize;
use zerochange_btc::CoreRpcBackend;
use zerochange_cli::{
    init_tracing, open_licash_wallet, open_licash_wallet_offline, parse_network,
    wire_chain_checkpoints,
};
use zerochange_core::{CoinJoinOutcome, TakerClient, TakerConfig};
use zerochange_proto::{MakerOffer, RoundMode};

/// ZeroChange Taker CLI for changeless CoinJoin / PayJoin rounds over LiCash.
#[derive(Debug, Parser)]
#[command(name = "zerochange-taker", version, about)]
struct TakerCli {
    /// Emit structured JSON logs to stderr.
    #[arg(long, global = true, default_value_t = false)]
    json_log: bool,

    #[command(subcommand)]
    command: TakerCommand,
}

#[derive(Debug, Subcommand)]
enum TakerCommand {
    /// Query GET /v1/offer across one or more Maker URLs.
    Offers(OffersArgs),

    /// Execute a changeless CoinJoin (or PayJoin) round with one or more Makers.
    Coinjoin(CoinjoinArgs),

    /// Print LiCash wallet hub balances, active locks, and owed tx-locks.
    Status(StatusArgs),
}

#[derive(Debug, Args)]
struct OffersArgs {
    /// Comma-separated Maker base URLs (e.g. http://127.0.0.1:9101,http://127.0.0.1:9102).
    #[arg(long, required = true, value_delimiter = ',')]
    makers: Vec<String>,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for Maker HTTP requests.
    #[arg(long)]
    proxy: Option<String>,

    /// Output fetched offers as JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliRoundMode {
    Coinjoin,
    Payjoin,
}

impl From<CliRoundMode> for RoundMode {
    fn from(mode: CliRoundMode) -> Self {
        match mode {
            CliRoundMode::Coinjoin => RoundMode::CoinJoin,
            CliRoundMode::Payjoin => RoundMode::PayJoin,
        }
    }
}

#[derive(Debug, Args)]
struct CoinjoinArgs {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    wallet: PathBuf,

    /// LiCash hub base URL (e.g. https://hub.example or http://127.0.0.1:8080).
    #[arg(long, env = "ZEROCHANGE_HUB")]
    hub: String,

    /// Bitcoin Core JSON-RPC URL (e.g. http://user:pass@127.0.0.1:18443/wallet/taker).
    #[arg(long, env = "ZEROCHANGE_RPC_URL")]
    rpc_url: String,

    /// Bitcoin / LiCash network: regtest, mutinynet, signet, or bitcoin (mainnet).
    #[arg(long, default_value = "mutinynet")]
    network: String,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub HTTP requests.
    #[arg(long)]
    proxy: Option<String>,

    /// Equal output denomination in satoshis.
    #[arg(long)]
    equal_sat: u64,

    /// Target Bitcoin miner fee in satoshis for the CoinJoin transaction.
    #[arg(long, default_value_t = 2_000)]
    miner_fee_sat: u64,

    /// Miner fee in satoshis for an emergency conflict refund transaction if a Maker aborts.
    #[arg(long, default_value_t = 1_000)]
    conflict_fee_sat: u64,

    /// Comma-separated Maker base URLs (e.g. http://127.0.0.1:9101,http://127.0.0.1:9102).
    #[arg(long, required = true, value_delimiter = ',')]
    makers: Vec<String>,

    /// Minimum number of compatible Makers required to execute the round.
    #[arg(long, default_value_t = 1)]
    min_makers: usize,

    /// Relative tx-lock expiry in blocks above hub height.
    #[arg(long, default_value_t = 40)]
    lock_expiry_blocks: u32,

    /// Minimum confirmation depth for tx-lock settlement.
    #[arg(long, default_value_t = 6)]
    min_depth: u32,

    /// Minimum confirmations required on Taker UTXOs.
    #[arg(long, default_value_t = 1)]
    min_confirmations: u32,

    /// Optional external Bitcoin recipient address for a Spend-Join / PayJoin payment.
    #[arg(long)]
    recipient: Option<String>,

    /// Round operating mode: coinjoin or payjoin.
    #[arg(long, value_enum, default_value_t = CliRoundMode::Coinjoin)]
    mode: CliRoundMode,

    /// Output the round outcome as JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    wallet: PathBuf,

    /// Optional LiCash hub URL to ensure is trusted and refreshed before reporting status.
    #[arg(long, env = "ZEROCHANGE_HUB")]
    hub: Option<String>,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub HTTP requests.
    #[arg(long)]
    proxy: Option<String>,

    /// Output wallet status as JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct OfferEntry {
    url: String,
    offer: MakerOffer,
}

#[derive(Debug, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum OutcomeJson {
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
struct MakerPaidJson {
    maker_id: String,
    payout_sat: u64,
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
struct StatusJson {
    address_hex: String,
    network: String,
    balances: Vec<BalanceJson>,
    locks: Vec<LockJson>,
    owed_tx_locks: Vec<OwedTxLockJson>,
}

#[derive(Debug, Serialize)]
struct BalanceJson {
    hub: String,
    available_msat: u64,
    pending_msat: u64,
}

#[derive(Debug, Serialize)]
struct LockJson {
    id: String,
    hub: String,
    tx_lock: bool,
    amount_msat: u64,
    fee_msat: u64,
    expiry: u32,
    state: String,
}

#[derive(Debug, Serialize)]
struct OwedTxLockJson {
    id: String,
    hub: String,
    txid: String,
    amount_msat: u64,
    start: u32,
    expiry: u32,
    depth: u32,
    settled: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = TakerCli::parse();
    init_tracing(cli.json_log);

    match cli.command {
        TakerCommand::Offers(args) => run_offers(args).await,
        TakerCommand::Coinjoin(args) => run_coinjoin(args).await,
        TakerCommand::Status(args) => run_status(args).await,
    }
}

async fn run_offers(args: OffersArgs) -> anyhow::Result<()> {
    let http = Http::new(args.proxy.as_deref()).context("failed to initialize HTTP transport")?;
    let mut fetched = Vec::new();

    for raw_url in &args.makers {
        let base = raw_url.trim().trim_end_matches('/').to_string();
        if base.is_empty() {
            continue;
        }
        let endpoint = format!("{base}/v1/offer");
        match http.request(&endpoint, None).await {
            Ok(resp) if (200..300).contains(&resp.status) => {
                match serde_json::from_slice::<MakerOffer>(&resp.body) {
                    Ok(offer) => fetched.push(OfferEntry { url: base, offer }),
                    Err(err) => {
                        tracing::warn!(url = %base, %err, "failed to decode maker offer JSON");
                    }
                }
            }
            Ok(resp) => {
                tracing::warn!(
                    url = %base,
                    status = resp.status,
                    "maker /v1/offer returned non-2xx status"
                );
            }
            Err(err) => {
                tracing::warn!(url = %base, %err, "failed to reach maker /v1/offer");
            }
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&fetched)?);
        return Ok(());
    }

    if fetched.is_empty() {
        println!("No valid Maker offers returned.");
        return Ok(());
    }

    println!(
        "{:<28} {:<18} {:<10} {:<21} {:<12} {:<15} {:<5} {:<16} HUB",
        "URL",
        "MAKER ID",
        "NETWORK",
        "EQUAL RANGE (SAT)",
        "HEADROOM",
        "FEE (BASE+PPM)",
        "DEPTH",
        "MODES"
    );
    println!("{}", "-".repeat(145));
    for entry in &fetched {
        let o = &entry.offer;
        let range = format!("{}..{}", o.min_equal_sat, o.max_equal_sat);
        let fee = format!("{}+{}ppm", o.fee_base_sat, o.fee_ppm);
        let modes = o
            .modes
            .iter()
            .map(|m| match m {
                RoundMode::CoinJoin => "coinjoin",
                RoundMode::PayJoin => "payjoin",
            })
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{:<28} {:<18} {:<10} {:<21} {:<12} {:<15} {:<5} {:<16} {}",
            entry.url,
            o.maker_id,
            o.network,
            range,
            o.max_ecash_change_sat,
            fee,
            o.min_depth,
            modes,
            o.hub
        );
    }

    Ok(())
}

async fn run_coinjoin(args: CoinjoinArgs) -> anyhow::Result<()> {
    let (btc_network, chain_profile) = parse_network(&args.network)?;

    let recipient_address = match &args.recipient {
        Some(raw) => {
            let parsed = Address::from_str(raw)
                .with_context(|| format!("invalid --recipient Bitcoin address '{raw}'"))?
                .require_network(btc_network)
                .with_context(|| {
                    format!("--recipient address '{raw}' does not match network '{btc_network}'")
                })?;
            Some(parsed)
        }
        None => None,
    };

    let maker_urls: Vec<String> = args
        .makers
        .into_iter()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .collect();
    if maker_urls.is_empty() {
        bail!("--makers must contain at least one non-empty Maker URL");
    }

    let wallet = open_licash_wallet(&args.wallet, &args.hub, args.proxy.as_deref()).await?;
    if wallet.network() != chain_profile {
        bail!(
            "LiCash wallet network '{}' does not match --network '{}'",
            wallet.network(),
            chain_profile
        );
    }

    let btc = Arc::new(
        CoreRpcBackend::new(&args.rpc_url, btc_network, chain_profile)
            .context("failed to initialize Bitcoin Core RPC backend")?,
    );
    let tip = wire_chain_checkpoints(&wallet, Arc::clone(&btc)).await?;
    tracing::info!(
        network = %chain_profile.name(),
        tip_height = tip.height,
        hub = %args.hub,
        makers = maker_urls.len(),
        equal_sat = args.equal_sat,
        "starting ZeroChange round"
    );

    let taker = TakerClient::new(wallet, btc).context("failed to initialize TakerClient")?;
    let config = TakerConfig {
        hub_url: args.hub,
        mode: args.mode.into(),
        equal_sat: args.equal_sat,
        miner_fee_sat: args.miner_fee_sat,
        conflict_fee_sat: args.conflict_fee_sat,
        maker_urls,
        min_makers: args.min_makers,
        lock_expiry_blocks: args.lock_expiry_blocks,
        min_depth: args.min_depth,
        min_confirmations: args.min_confirmations,
        recipient_address,
        skip_broadcast_for_test: false,
    };

    let outcome = taker.run_round(&config).await?;

    if args.json {
        let dto = OutcomeJson::from(&outcome);
        println!("{}", serde_json::to_string_pretty(&dto)?);
        return Ok(());
    }

    match &outcome {
        CoinJoinOutcome::Broadcast {
            round_id,
            txid,
            lock_id,
            makers_paid,
            taker_change_sat,
            effective_miner_fee_sat,
            ..
        } => {
            println!("Round broadcast successfully!");
            println!("  round_id:                {round_id}");
            println!("  txid:                    {txid}");
            println!("  licash_lock_id:          {lock_id}");
            println!("  effective_miner_fee_sat: {effective_miner_fee_sat}");
            match taker_change_sat {
                Some(change) => println!("  taker_change_sat:        {change}"),
                None => println!("  taker_change_sat:        0 (changeless)"),
            }
            println!("  makers_paid ({}):", makers_paid.len());
            for (maker_id, payout_sat) in makers_paid {
                println!("    - {maker_id}: {payout_sat} sat (via LiCash tx-lock)");
            }
        }
        CoinJoinOutcome::WithheldForTest {
            round_id,
            txid,
            lock_id,
            expiry,
            depth,
        } => {
            println!("Round withheld for test:");
            println!("  round_id:       {round_id}");
            println!("  txid:           {txid}");
            println!("  licash_lock_id: {lock_id}");
            println!("  expiry:         {expiry}");
            println!("  depth:          {depth}");
        }
        CoinJoinOutcome::AbortedWithConflict {
            round_id,
            lock_id,
            conflict_txid,
            reason,
        } => {
            println!("Round aborted with conflict refund transaction:");
            println!("  round_id:       {round_id}");
            println!("  licash_lock_id: {lock_id}");
            println!("  conflict_txid:  {conflict_txid}");
            println!("  reason:         {reason}");
        }
    }

    Ok(())
}

async fn run_status(args: StatusArgs) -> anyhow::Result<()> {
    let wallet = match args.hub.as_deref() {
        Some(hub) => open_licash_wallet(&args.wallet, hub, args.proxy.as_deref()).await?,
        None => open_licash_wallet_offline(&args.wallet, args.proxy.as_deref())?,
    };

    let address_hex = hex::encode(wallet.address().to_bytes());
    let network = wallet.network().name().to_string();
    let balances = wallet.balance().context("failed to query wallet balances")?;
    let locks = wallet.locks().context("failed to query wallet locks")?;
    let owed_tx_locks = wallet
        .owed_tx_locks()
        .context("failed to query owed tx-locks")?;

    if args.json {
        let dto = StatusJson {
            address_hex,
            network,
            balances: balances
                .iter()
                .map(|b| BalanceJson {
                    hub: b.hub.clone(),
                    available_msat: b.available.msat(),
                    pending_msat: b.pending.msat(),
                })
                .collect(),
            locks: locks
                .iter()
                .map(|l| LockJson {
                    id: l.id.clone(),
                    hub: l.hub.clone(),
                    tx_lock: l.tx,
                    amount_msat: l.amount.msat(),
                    fee_msat: l.fee.msat(),
                    expiry: l.expiry,
                    state: format_lock_state(&l.state),
                })
                .collect(),
            owed_tx_locks: owed_tx_locks
                .iter()
                .map(|o| OwedTxLockJson {
                    id: o.id.clone(),
                    hub: o.hub.clone(),
                    txid: Txid::from_byte_array(o.txid).to_string(),
                    amount_msat: o.amount.msat(),
                    start: o.start,
                    expiry: o.expiry,
                    depth: o.depth,
                    settled: o.settled.map(format_settled),
                })
                .collect(),
        };
        println!("{}", serde_json::to_string_pretty(&dto)?);
        return Ok(());
    }

    println!("LiCash Wallet Status");
    println!("  network: {network}");
    println!("  address: {address_hex}");

    println!("\nHub Balances ({}):", balances.len());
    if balances.is_empty() {
        println!("  (no trusted hubs)");
    } else {
        for b in &balances {
            println!(
                "  {:<40} available: {:>12} ({} sat)   pending: {:>12} ({} sat)",
                b.hub,
                b.available,
                b.available.sat_floor(),
                b.pending,
                b.pending.sat_floor()
            );
        }
    }

    println!("\nActive / Recorded Outgoing Locks ({}):", locks.len());
    if locks.is_empty() {
        println!("  (none)");
    } else {
        for l in &locks {
            let kind = if l.tx { "tx-lock" } else { "lock" };
            println!(
                "  {} [{}] hub={} amount={} fee={} expiry={} state={}",
                &l.id[..l.id.len().min(16)],
                kind,
                l.hub,
                l.amount,
                l.fee,
                l.expiry,
                format_lock_state(&l.state)
            );
        }
    }

    println!("\nOwed Incoming Tx-Locks ({}):", owed_tx_locks.len());
    if owed_tx_locks.is_empty() {
        println!("  (none)");
    } else {
        for o in &owed_tx_locks {
            let txid = Txid::from_byte_array(o.txid);
            let settled = o
                .settled
                .map(format_settled)
                .unwrap_or_else(|| "pending".to_string());
            println!(
                "  {} hub={} txid={} amount={} window={}..{} depth={} status={}",
                &o.id[..o.id.len().min(16)],
                o.hub,
                txid,
                o.amount,
                o.start,
                o.expiry,
                o.depth,
                settled
            );
        }
    }

    Ok(())
}

fn format_lock_state(state: &LockState) -> String {
    match state {
        LockState::Requested => "requested".to_string(),
        LockState::Locked => "locked".to_string(),
        LockState::Paid(secret) => format!("paid({})", &hex::encode(secret)[..16]),
        LockState::Refunded => "refunded".to_string(),
        LockState::Abandoned(reason) => format!("abandoned({reason})"),
        other => format!("{other:?}"),
    }
}

fn format_settled(settled: Settled) -> String {
    match settled {
        Settled::Pay => "pay".to_string(),
        Settled::Refund => "refund".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_taker_offers_subcommand() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "offers",
            "--makers",
            "http://127.0.0.1:9101,http://127.0.0.1:9102",
            "--json",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Offers(args) => {
                assert_eq!(
                    args.makers,
                    vec![
                        "http://127.0.0.1:9101".to_string(),
                        "http://127.0.0.1:9102".to_string()
                    ]
                );
                assert!(args.json);
                assert!(args.proxy.is_none());
            }
            other => panic!("expected Offers subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_coinjoin_subcommand_defaults_and_overrides() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://user:pass@127.0.0.1:18443/wallet/taker",
            "--equal-sat",
            "250000",
            "--makers",
            "http://127.0.0.1:9101,http://127.0.0.1:9102",
            "--mode",
            "payjoin",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--json",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Coinjoin(args) => {
                assert_eq!(args.wallet, PathBuf::from("/tmp/taker.sqlite"));
                assert_eq!(args.hub, "https://hub.example");
                assert_eq!(args.network, "mutinynet");
                assert_eq!(args.equal_sat, 250_000);
                assert_eq!(args.miner_fee_sat, 2_000);
                assert_eq!(args.conflict_fee_sat, 1_000);
                assert_eq!(args.min_makers, 1);
                assert_eq!(args.lock_expiry_blocks, 40);
                assert_eq!(args.min_depth, 6);
                assert_eq!(args.min_confirmations, 1);
                assert_eq!(args.mode, CliRoundMode::Payjoin);
                assert_eq!(RoundMode::from(args.mode), RoundMode::PayJoin);
                assert_eq!(
                    args.recipient.as_deref(),
                    Some("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
                );
                assert!(args.json);
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_status_subcommand() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "status",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "http://127.0.0.1:8080",
            "--proxy",
            "socks5h://127.0.0.1:9050",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Status(args) => {
                assert_eq!(args.wallet, PathBuf::from("/tmp/taker.sqlite"));
                assert_eq!(args.hub.as_deref(), Some("http://127.0.0.1:8080"));
                assert_eq!(args.proxy.as_deref(), Some("socks5h://127.0.0.1:9050"));
                assert!(!args.json);
            }
            other => panic!("expected Status subcommand, got {other:?}"),
        }
    }
}
