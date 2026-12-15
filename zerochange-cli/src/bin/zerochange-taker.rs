//! `zerochange-taker` CLI for discovering Maker offers, executing changeless CoinJoins/PayJoins,
//! and inspecting LiCash wallet balances and tx-locks.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::{Address, Txid};
use clap::{Args, Parser, Subcommand, ValueEnum};
use licash_api::Settled;
use licash_wallet::LockState;
use nostr::prelude::{PublicKey, ToBech32};
use serde::Serialize;
use zerochange_btc::{ChainSource, SplitBackend};
use zerochange_cli::{
    configure_reveal_guard, init_tracing, open_bitcoin_backend, open_chain_source,
    open_licash_wallet, open_licash_wallet_offline, parse_network, parse_public_key,
    parse_socks5_addr, wire_chain_checkpoints, NoSigningWallet,
};
use zerochange_core::{
    build_nostr_client, CoinJoinOutcome, HttpTransport, MakerTransport, NostrTransport,
    PayJoinConfig, PayJoinDirectionPreference, PersistedTakerRound, RecoveredRound, RecoveryAction,
    RoundConfig, TakerClient, TakerStore, DEFAULT_HTTP_TIMEOUT,
};
use zerochange_proto::{estimate_p2wpkh_tx_vbytes, MakerOffer, PayJoinDirection, RoundMode};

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
    /// Query Maker offers over HTTP (`--makers`) and/or Nostr kind 38340 orderbook (`--relays`).
    Offers(OffersArgs),

    /// Execute a changeless CoinJoin (or PayJoin) round with one or more Makers.
    Coinjoin(Box<CoinjoinArgs>),

    /// Execute a Bidirectional Zero-Change PayJoin payment (Change-Sweep or Top-Up) to a recipient.
    Pay(Box<PayArgs>),

    /// Recover interrupted or unsettled Taker rounds (re-broadcast finalized CoinJoin or pre-signed
    /// conflict transaction and poll hub tx-lock settlement).
    Recover(RecoverArgs),

    /// Print LiCash wallet hub balances, active locks, owed tx-locks, and persisted Taker rounds.
    Status(StatusArgs),
}

#[derive(Debug, Args)]
struct OffersArgs {
    /// Comma-separated Maker base URLs (e.g. http://127.0.0.1:9101,http://127.0.0.1:9102).
    #[arg(long, value_delimiter = ',')]
    makers: Vec<String>,

    /// Comma-separated Nostr relay URLs (e.g. wss://relay.damus.io,wss://nos.lol) to discover
    /// kind 38340 Maker offers.
    #[arg(long, env = "ZEROCHANGE_RELAYS", value_delimiter = ',')]
    relays: Vec<String>,

    /// Optional LiCash hub URL filter for Nostr kind 38340 discovery.
    #[arg(long)]
    hub: Option<String>,

    /// Optional network filter (e.g. mainnet, mutinynet, signet, regtest) for Nostr discovery.
    #[arg(long)]
    network: Option<String>,

    /// Timeout in seconds when querying Nostr relays for kind 38340 Maker offers.
    #[arg(long, default_value_t = 5)]
    discovery_timeout_secs: u64,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for HTTP and Nostr connections.
    #[arg(long)]
    proxy: Option<String>,

    /// Output fetched offers as JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

impl OffersArgs {
    fn validate(&self) -> anyhow::Result<(Vec<String>, Vec<String>)> {
        let makers: Vec<String> = self
            .makers
            .iter()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();
        let relays: Vec<String> = self
            .relays
            .iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        if makers.is_empty() && relays.is_empty() {
            bail!("at least one of --makers or --relays must be provided");
        }
        if !relays.is_empty() && self.discovery_timeout_secs == 0 {
            bail!("--discovery-timeout-secs must be at least 1");
        }
        Ok((makers, relays))
    }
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
    rpc_url: Option<String>,

    /// Esplora HTTP REST API base URL (e.g. https://mutinynet.com/api); requires `--bdk-descriptor`.
    #[arg(long, env = "ZEROCHANGE_ESPLORA_URL")]
    esplora_url: Option<String>,

    /// Optional BDK P2WPKH external descriptor (`wpkh(xprv.../84'/.../0'/0/*)`) to use a local
    /// BDK wallet with full PoDLE proof support (synced via `--rpc-url` or `--esplora-url`).
    #[arg(long, env = "ZEROCHANGE_BDK_DESCRIPTOR")]
    bdk_descriptor: Option<String>,

    /// Optional BDK P2WPKH internal (change) descriptor; inferred from `--bdk-descriptor` if omitted.
    #[arg(long, env = "ZEROCHANGE_BDK_CHANGE_DESCRIPTOR")]
    bdk_change_descriptor: Option<String>,

    /// Optional path to the BDK wallet persistence store (defaults to `<wallet>.bdk.store`).
    #[arg(long)]
    bdk_db: Option<PathBuf>,

    /// Optional starting block height when syncing a fresh BDK wallet from `--rpc-url`.
    #[arg(long)]
    bdk_birthday: Option<u32>,

    /// Bitcoin / LiCash network: regtest, mutinynet, signet, or bitcoin (mainnet).
    #[arg(long, default_value = "mutinynet")]
    network: String,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub and Esplora HTTP requests.
    #[arg(long)]
    proxy: Option<String>,

    /// Equal output denomination in satoshis (or LP output denomination in PayJoin mode).
    #[arg(long)]
    equal_sat: u64,

    /// Optional arbitrary recipient payment amount in satoshis (PayJoin mode only; defaults to `--equal-sat`).
    #[arg(long)]
    payment_sat: Option<u64>,

    /// Target Bitcoin miner fee in satoshis for the CoinJoin transaction
    /// (when omitted, dynamically estimated from chain feerate).
    #[arg(long)]
    miner_fee_sat: Option<u64>,

    /// Miner fee in satoshis for an emergency conflict refund transaction if a Maker aborts
    /// (when omitted, dynamically estimated from chain feerate).
    #[arg(long)]
    conflict_fee_sat: Option<u64>,

    /// Comma-separated Maker base URLs for HTTP mode (e.g. http://127.0.0.1:9101,http://127.0.0.1:9102).
    #[arg(long, value_delimiter = ',')]
    makers: Vec<String>,

    /// Comma-separated Nostr relay URLs for NIP-17 mode (e.g. wss://relay.damus.io,wss://nos.lol).
    #[arg(long, env = "ZEROCHANGE_RELAYS", value_delimiter = ',')]
    relays: Vec<String>,

    /// Optional comma-separated Maker Nostr public keys (npub1... or 64-char hex) to allowlist in Nostr mode.
    #[arg(long, value_delimiter = ',')]
    maker_pubkeys: Vec<String>,

    /// Timeout in seconds when querying Nostr relays for kind 38340 Maker offers.
    #[arg(long, default_value_t = 5)]
    discovery_timeout_secs: u64,

    /// Timeout in seconds for each NIP-17 Maker fill/sign RPC request.
    #[arg(long, default_value_t = 30)]
    rpc_timeout_secs: u64,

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

    /// Optional path to the Taker SQLite crash-recovery state DB
    /// (defaults to `<wallet>.zerochange-taker.sqlite`).
    #[arg(long)]
    state_db: Option<PathBuf>,

    /// Output the round outcome as JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliPayJoinDirection {
    Auto,
    Sweep,
    Topup,
}

impl From<CliPayJoinDirection> for PayJoinDirectionPreference {
    fn from(dir: CliPayJoinDirection) -> Self {
        match dir {
            CliPayJoinDirection::Auto => PayJoinDirectionPreference::Auto,
            CliPayJoinDirection::Sweep => PayJoinDirectionPreference::ChangeSweep,
            CliPayJoinDirection::Topup => PayJoinDirectionPreference::TopUp,
        }
    }
}

#[derive(Debug, Args)]
struct PayArgs {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    wallet: PathBuf,

    /// LiCash hub base URL (e.g. https://hub.example or http://127.0.0.1:8080).
    #[arg(long, env = "ZEROCHANGE_HUB")]
    hub: String,

    /// Bitcoin Core JSON-RPC URL (e.g. http://user:pass@127.0.0.1:18443/wallet/taker).
    #[arg(long, env = "ZEROCHANGE_RPC_URL")]
    rpc_url: Option<String>,

    /// Esplora HTTP REST API base URL (e.g. https://mutinynet.com/api); requires `--bdk-descriptor`.
    #[arg(long, env = "ZEROCHANGE_ESPLORA_URL")]
    esplora_url: Option<String>,

    /// Optional BDK P2WPKH external descriptor (`wpkh(xprv.../84'/.../0'/0/*)`) to use a local
    /// BDK wallet with full PoDLE proof support (synced via `--rpc-url` or `--esplora-url`).
    #[arg(long, env = "ZEROCHANGE_BDK_DESCRIPTOR")]
    bdk_descriptor: Option<String>,

    /// Optional BDK P2WPKH internal (change) descriptor; inferred from `--bdk-descriptor` if omitted.
    #[arg(long, env = "ZEROCHANGE_BDK_CHANGE_DESCRIPTOR")]
    bdk_change_descriptor: Option<String>,

    /// Optional path to the BDK wallet persistence store (defaults to `<wallet>.bdk.store`).
    #[arg(long)]
    bdk_db: Option<PathBuf>,

    /// Optional starting block height when syncing a fresh BDK wallet from `--rpc-url`.
    #[arg(long)]
    bdk_birthday: Option<u32>,

    /// Bitcoin / LiCash network: regtest, mutinynet, signet, or bitcoin (mainnet).
    #[arg(long, default_value = "mutinynet")]
    network: String,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub, Esplora HTTP, and Nostr requests.
    #[arg(long)]
    proxy: Option<String>,

    /// Optional path to the Taker SQLite crash-recovery state DB
    /// (defaults to `<wallet>.zerochange-taker.sqlite`).
    #[arg(long)]
    state_db: Option<PathBuf>,

    /// External Bitcoin recipient address to pay.
    #[arg(long)]
    recipient: String,

    /// Exact payment amount in satoshis to send to `--recipient`.
    #[arg(long)]
    amount_sat: u64,

    /// Preferred PayJoin direction: auto (sweep first, then topup), sweep, or topup.
    #[arg(long, value_enum, default_value_t = CliPayJoinDirection::Auto)]
    direction: CliPayJoinDirection,

    /// Optional explicit Bitcoin miner fee in satoshis (when omitted, dynamically estimated from chain feerate).
    #[arg(long)]
    miner_fee_sat: Option<u64>,

    /// Optional explicit miner fee in satoshis for a TopUp pre-signed conflict refund transaction
    /// (when omitted, dynamically estimated from chain feerate).
    #[arg(long)]
    conflict_fee_sat: Option<u64>,

    /// Relative tx-lock expiry in blocks above hub height.
    #[arg(long, default_value_t = 40)]
    lock_expiry_blocks: u32,

    /// Minimum confirmation depth for tx-lock settlement.
    #[arg(long, default_value_t = 6)]
    min_depth: u32,

    /// Minimum confirmations required on Taker UTXOs.
    #[arg(long, default_value_t = 1)]
    min_confirmations: u32,

    /// Allow accepting incoming Change-Sweep tx-locks without a Lichen graph-20+ recovery contract guard.
    /// ONLY permitted on test networks (regtest, signet, mutinynet) against dev/mock hubs.
    #[arg(long, default_value_t = false)]
    allow_unprotected_dev: bool,

    /// Comma-separated Maker base URLs for HTTP mode (e.g. http://127.0.0.1:9101,http://127.0.0.1:9102).
    #[arg(long, value_delimiter = ',')]
    makers: Vec<String>,

    /// Comma-separated Nostr relay URLs for NIP-17 mode (e.g. wss://relay.damus.io,wss://nos.lol).
    #[arg(long, env = "ZEROCHANGE_RELAYS", value_delimiter = ',')]
    relays: Vec<String>,

    /// Optional comma-separated Maker Nostr public keys (npub1... or 64-char hex) to allowlist in Nostr mode.
    #[arg(long, value_delimiter = ',')]
    maker_pubkeys: Vec<String>,

    /// Timeout in seconds when querying Nostr relays for kind 38340 Maker offers.
    #[arg(long, default_value_t = 5)]
    discovery_timeout_secs: u64,

    /// Timeout in seconds for each NIP-17 Maker fill/sign RPC request.
    #[arg(long, default_value_t = 30)]
    rpc_timeout_secs: u64,

    /// Output the PayJoin outcome as JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug)]
enum CoinjoinTransport {
    Http {
        maker_urls: Vec<String>,
    },
    Nostr {
        relays: Vec<String>,
        maker_pubkeys: Vec<PublicKey>,
    },
}

fn resolve_maker_transport(
    makers: &[String],
    relays: &[String],
    maker_pubkeys: &[String],
    discovery_timeout_secs: u64,
    rpc_timeout_secs: u64,
) -> anyhow::Result<CoinjoinTransport> {
    let maker_urls: Vec<String> = makers
        .iter()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .collect();
    let relays: Vec<String> = relays
        .iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect();

    match (maker_urls.is_empty(), relays.is_empty()) {
        (true, true) => {
            bail!("exactly one of --makers (HTTP mode) or --relays (Nostr NIP-17 mode) must be provided");
        }
        (false, false) => {
            bail!("--makers and --relays are mutually exclusive; specify only one transport mode");
        }
        (false, true) => {
            if !maker_pubkeys.is_empty() {
                bail!("--maker-pubkeys can only be used with --relays (Nostr mode)");
            }
            Ok(CoinjoinTransport::Http { maker_urls })
        }
        (true, false) => {
            if discovery_timeout_secs == 0 {
                bail!("--discovery-timeout-secs must be at least 1");
            }
            if rpc_timeout_secs == 0 {
                bail!("--rpc-timeout-secs must be at least 1");
            }
            let maker_pubkeys = maker_pubkeys
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(parse_public_key)
                .collect::<anyhow::Result<Vec<_>>>()?;
            Ok(CoinjoinTransport::Nostr {
                relays,
                maker_pubkeys,
            })
        }
    }
}

fn validate_chain_source_args(
    rpc_url: Option<&str>,
    esplora_url: Option<&str>,
    bdk_descriptor: Option<&str>,
    require_wallet_for_esplora: bool,
) -> anyhow::Result<()> {
    let has_rpc = rpc_url.map(str::trim).is_some_and(|s| !s.is_empty());
    let has_esplora = esplora_url.map(str::trim).is_some_and(|s| !s.is_empty());
    let has_bdk = bdk_descriptor.map(str::trim).is_some_and(|s| !s.is_empty());

    match (has_rpc, has_esplora) {
        (true, true) => {
            bail!("--rpc-url and --esplora-url are mutually exclusive; specify either --rpc-url or --esplora-url");
        }
        (false, false) => {
            bail!("specify either --rpc-url or --esplora-url");
        }
        (false, true) if require_wallet_for_esplora && !has_bdk => {
            bail!("--esplora-url requires --bdk-descriptor for signing and UTXO management");
        }
        _ => Ok(()),
    }
}

fn validate_lock_expiry_and_fees(
    lock_expiry_blocks: u32,
    miner_fee_sat: Option<u64>,
    conflict_fee_sat: Option<u64>,
) -> anyhow::Result<()> {
    if lock_expiry_blocks < 2 {
        bail!(
            "--lock-expiry-blocks ({lock_expiry_blocks}) must be at least 2 because LiCash observes conflict transactions strictly inside (start, expiry)"
        );
    }
    if let Some(0) = miner_fee_sat {
        bail!(
            "--miner-fee-sat must be at least 1 sat (omit --miner-fee-sat for dynamic feerate estimation)"
        );
    }
    let min_conflict_fee = estimate_p2wpkh_tx_vbytes(1, 1);
    if let Some(fee) = conflict_fee_sat {
        if fee < min_conflict_fee {
            bail!(
                "--conflict-fee-sat ({fee}) is too low: conflict fee must be at least 1 sat/vB ({min_conflict_fee} sat for a 1-in 1-out P2WPKH conflict tx)"
            );
        }
    }
    Ok(())
}

impl CoinjoinArgs {
    fn validate(&self) -> anyhow::Result<()> {
        validate_chain_source_args(
            self.rpc_url.as_deref(),
            self.esplora_url.as_deref(),
            self.bdk_descriptor.as_deref(),
            true,
        )?;
        validate_lock_expiry_and_fees(
            self.lock_expiry_blocks,
            self.miner_fee_sat,
            self.conflict_fee_sat,
        )?;
        if let Some(p) = self.payment_sat {
            if self.mode != CliRoundMode::Payjoin && p != self.equal_sat {
                bail!("--payment-sat differing from --equal-sat requires --mode payjoin");
            }
        }
        Ok(())
    }

    fn resolve_transport(&self) -> anyhow::Result<CoinjoinTransport> {
        resolve_maker_transport(
            &self.makers,
            &self.relays,
            &self.maker_pubkeys,
            self.discovery_timeout_secs,
            self.rpc_timeout_secs,
        )
    }
}

impl PayArgs {
    fn validate(&self) -> anyhow::Result<()> {
        validate_chain_source_args(
            self.rpc_url.as_deref(),
            self.esplora_url.as_deref(),
            self.bdk_descriptor.as_deref(),
            true,
        )?;
        // `TakerClient::run_payjoin` additionally enforces the exact script-aware `>= 1 sat/vB`
        // minimum for explicit `--miner-fee-sat` once inputs and recipient script are known.
        validate_lock_expiry_and_fees(
            self.lock_expiry_blocks,
            self.miner_fee_sat,
            self.conflict_fee_sat,
        )
    }

    fn resolve_transport(&self) -> anyhow::Result<CoinjoinTransport> {
        resolve_maker_transport(
            &self.makers,
            &self.relays,
            &self.maker_pubkeys,
            self.discovery_timeout_secs,
            self.rpc_timeout_secs,
        )
    }
}

#[derive(Debug, Args)]
struct RecoverArgs {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    wallet: PathBuf,

    /// Optional LiCash hub URL to ensure is trusted and refreshed before recovering rounds.
    #[arg(long, env = "ZEROCHANGE_HUB")]
    hub: Option<String>,

    /// Bitcoin Core JSON-RPC URL used as ChainSource for UTXO status and raw tx broadcast.
    #[arg(long, env = "ZEROCHANGE_RPC_URL")]
    rpc_url: Option<String>,

    /// Esplora HTTP REST API base URL used as keyless ChainSource for UTXO status and raw tx broadcast.
    #[arg(long, env = "ZEROCHANGE_ESPLORA_URL")]
    esplora_url: Option<String>,

    /// Bitcoin / LiCash network: regtest, mutinynet, signet, or bitcoin (mainnet).
    #[arg(long, default_value = "mutinynet")]
    network: String,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub and Esplora HTTP requests.
    #[arg(long)]
    proxy: Option<String>,

    /// Optional path to the Taker SQLite crash-recovery state DB
    /// (defaults to `<wallet>.zerochange-taker.sqlite`).
    #[arg(long)]
    state_db: Option<PathBuf>,

    /// Output recovery actions as JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

impl RecoverArgs {
    fn validate(&self) -> anyhow::Result<()> {
        // Recovery is strictly keyless: require either --rpc-url or --esplora-url, never a BDK descriptor.
        validate_chain_source_args(
            self.rpc_url.as_deref(),
            self.esplora_url.as_deref(),
            None,
            false,
        )
    }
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

    /// Optional path to the Taker SQLite crash-recovery state DB
    /// (defaults to `<wallet>.zerochange-taker.sqlite`).
    #[arg(long)]
    state_db: Option<PathBuf>,

    /// Output wallet status as JSON.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct OfferEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    npub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<u64>,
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
    taker_rounds: Vec<TakerRoundJson>,
}

#[derive(Debug, Serialize)]
struct TakerRoundJson {
    round_id: String,
    hub_url: String,
    mode: RoundMode,
    equal_sat: u64,
    coinjoin_txid: String,
    conflict_txid: String,
    lock_id: Option<String>,
    lock_expiry: u32,
    min_depth: u32,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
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

#[derive(Debug, Serialize)]
struct RecoverJson {
    recovered_rounds: Vec<RecoveredRound>,
    settled_owed_locks: Vec<OwedTxLockJson>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = TakerCli::parse();
    init_tracing(cli.json_log);

    match cli.command {
        TakerCommand::Offers(args) => run_offers(args).await,
        TakerCommand::Coinjoin(args) => run_coinjoin(*args).await,
        TakerCommand::Pay(args) => run_pay(*args).await,
        TakerCommand::Recover(args) => run_recover(args).await,
        TakerCommand::Status(args) => run_status(args).await,
    }
}

fn resolved_taker_state_db(wallet: &std::path::Path, explicit: Option<&PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path.clone();
    }
    let mut os = wallet.as_os_str().to_os_string();
    os.push(".zerochange-taker.sqlite");
    PathBuf::from(os)
}

fn format_modes(modes: &[RoundMode]) -> String {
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

async fn run_offers(args: OffersArgs) -> anyhow::Result<()> {
    let (makers, relays) = args.validate()?;

    let mut http_fetched = Vec::new();
    if !makers.is_empty() {
        let http_transport =
            HttpTransport::new(makers, args.proxy.as_deref(), DEFAULT_HTTP_TIMEOUT)
                .context("failed to initialize HTTP Maker transport")?;
        let discovered = http_transport
            .discover_offers(args.hub.as_deref(), args.network.as_deref())
            .await
            .context("failed to fetch HTTP Maker offers")?;
        for entry in discovered {
            http_fetched.push(OfferEntry {
                url: Some(entry.peer),
                npub: None,
                pubkey: None,
                created_at: entry.created_at,
                offer: entry.offer,
            });
        }
    }

    let mut nostr_fetched = Vec::new();
    if !relays.is_empty() {
        let socks5_proxy = args
            .proxy
            .as_deref()
            .map(parse_socks5_addr)
            .transpose()
            .context(
                "Nostr discovery requires --proxy to be a SOCKS5 socket address (e.g. socks5h://127.0.0.1:9050)",
            )?;

        let client = build_nostr_client(None, &relays, socks5_proxy, Duration::from_secs(10))
            .await
            .context("failed to connect to Nostr relays")?;
        let nostr_transport = NostrTransport::new(
            client.clone(),
            Vec::new(),
            Duration::from_secs(args.discovery_timeout_secs),
            DEFAULT_HTTP_TIMEOUT,
        );
        let discovered_res = nostr_transport
            .discover_offers(args.hub.as_deref(), args.network.as_deref())
            .await;
        client.shutdown().await;
        let discovered = discovered_res.context("failed to discover Makers over Nostr")?;

        for m in discovered {
            let pubkey_hex = m.peer.to_hex();
            let npub = m.peer.to_bech32().unwrap_or_else(|_| pubkey_hex.clone());
            nostr_fetched.push(OfferEntry {
                url: None,
                npub: Some(npub),
                pubkey: Some(pubkey_hex),
                created_at: m.created_at,
                offer: m.offer,
            });
        }
    }

    if args.json {
        let mut combined = Vec::with_capacity(http_fetched.len() + nostr_fetched.len());
        combined.extend(http_fetched);
        combined.extend(nostr_fetched);
        println!("{}", serde_json::to_string_pretty(&combined)?);
        return Ok(());
    }

    if http_fetched.is_empty() && nostr_fetched.is_empty() {
        println!("No valid Maker offers returned.");
        return Ok(());
    }

    if !http_fetched.is_empty() {
        println!(
            "{:<28} {:<18} {:<10} {:<21} {:<12} {:<12} {:<15} {:<5} {:<30} HUB",
            "URL",
            "MAKER ID",
            "NETWORK",
            "EQUAL RANGE (SAT)",
            "HEADROOM",
            "ECASH SPEND",
            "FEE (BASE+PPM)",
            "DEPTH",
            "MODES"
        );
        println!("{}", "-".repeat(172));
        for entry in &http_fetched {
            let o = &entry.offer;
            let range = format!("{}..{}", o.min_equal_sat, o.max_equal_sat);
            let fee = format!("{}+{}ppm", o.fee_base_sat, o.fee_ppm);
            let modes = format_modes(&o.modes);
            println!(
                "{:<28} {:<18} {:<10} {:<21} {:<12} {:<12} {:<15} {:<5} {:<30} {}",
                entry.url.as_deref().unwrap_or(""),
                o.maker_id,
                o.network,
                range,
                o.max_ecash_change_sat,
                o.max_ecash_spend_sat,
                fee,
                o.min_depth,
                modes,
                o.hub
            );
        }
    }

    if !nostr_fetched.is_empty() {
        if !http_fetched.is_empty() {
            println!();
        }
        println!(
            "{:<64} {:<64} {:<18} {:<10} {:<21} {:<12} {:<12} {:<15} {:<5} {:<30} HUB",
            "NPUB",
            "PUBKEY",
            "MAKER ID",
            "NETWORK",
            "EQUAL RANGE (SAT)",
            "HEADROOM",
            "ECASH SPEND",
            "FEE (BASE+PPM)",
            "DEPTH",
            "MODES"
        );
        println!("{}", "-".repeat(278));
        for entry in &nostr_fetched {
            let o = &entry.offer;
            let range = format!("{}..{}", o.min_equal_sat, o.max_equal_sat);
            let fee = format!("{}+{}ppm", o.fee_base_sat, o.fee_ppm);
            let modes = format_modes(&o.modes);
            println!(
                "{:<64} {:<64} {:<18} {:<10} {:<21} {:<12} {:<12} {:<15} {:<5} {:<30} {}",
                entry.npub.as_deref().unwrap_or(""),
                entry.pubkey.as_deref().unwrap_or(""),
                o.maker_id,
                o.network,
                range,
                o.max_ecash_change_sat,
                o.max_ecash_spend_sat,
                fee,
                o.min_depth,
                modes,
                o.hub
            );
        }
    }

    Ok(())
}

async fn run_coinjoin(args: CoinjoinArgs) -> anyhow::Result<()> {
    let (btc_network, chain_profile) = parse_network(&args.network)?;
    args.validate()?;
    let transport = args.resolve_transport()?;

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

    let nostr_socks5_proxy = match &transport {
        CoinjoinTransport::Nostr { .. } => args
            .proxy
            .as_deref()
            .map(parse_socks5_addr)
            .transpose()
            .context(
                "Nostr mode requires --proxy to be a SOCKS5 socket address (e.g. socks5h://127.0.0.1:9050)",
            )?,
        CoinjoinTransport::Http { .. } => None,
    };

    let wallet = open_licash_wallet(&args.wallet, &args.hub, args.proxy.as_deref()).await?;
    if wallet.network() != chain_profile {
        bail!(
            "LiCash wallet network '{}' does not match --network '{}'",
            wallet.network(),
            chain_profile
        );
    }

    let btc = open_bitcoin_backend(
        args.rpc_url.as_deref(),
        args.esplora_url.as_deref(),
        args.proxy.as_deref(),
        btc_network,
        chain_profile,
        &args.wallet,
        args.bdk_descriptor.as_deref(),
        args.bdk_change_descriptor.as_deref(),
        args.bdk_db.as_deref(),
        args.bdk_birthday,
    )?;
    btc.sync().await?;
    let tip = wire_chain_checkpoints(&wallet, Arc::clone(&btc)).await?;

    // Pass `0` when `--miner-fee-sat` is omitted so `TakerClient::run_round` computes exact
    // post-fill dynamic vbytes across all joined Makers and Taker inputs.
    let miner_fee_sat = args.miner_fee_sat.unwrap_or(0);
    let conflict_fee_sat = match args.conflict_fee_sat {
        Some(fee) => fee,
        None => {
            let feerate = btc
                .estimate_feerate_sat_per_vb(2)
                .await
                .context("failed to estimate confirmation feerate for conflict tx fee")?;
            let vbytes = estimate_p2wpkh_tx_vbytes(1, 1);
            feerate.saturating_mul(vbytes)
        }
    };

    let state_db = resolved_taker_state_db(&args.wallet, args.state_db.as_ref());
    let taker = TakerClient::open(wallet, btc, Some(&state_db)).with_context(|| {
        format!(
            "failed to open Taker recovery state DB at '{}'",
            state_db.display()
        )
    })?;
    let interrupted = taker
        .interrupted_rounds()
        .context("failed to query interrupted Taker rounds")?;
    if !interrupted.is_empty() {
        bail!(
            "found {} interrupted Taker round(s) in '{}' (first round_id={}, state={}); run `zerochange-taker recover` before starting a new round",
            interrupted.len(),
            state_db.display(),
            interrupted[0].round_id,
            interrupted[0].state,
        );
    }
    let round_cfg = RoundConfig {
        hub_url: args.hub.clone(),
        mode: args.mode.into(),
        equal_sat: args.equal_sat,
        payment_sat: args.payment_sat,
        miner_fee_sat,
        conflict_fee_sat,
        min_makers: args.min_makers,
        lock_expiry_blocks: args.lock_expiry_blocks,
        min_depth: args.min_depth,
        min_confirmations: args.min_confirmations,
        recipient_address,
        skip_broadcast_for_test: false,
    };

    let outcome = match transport {
        CoinjoinTransport::Http { maker_urls } => {
            tracing::info!(
                network = %chain_profile.name(),
                tip_height = tip.height,
                hub = %args.hub,
                transport = "http",
                makers = maker_urls.len(),
                equal_sat = args.equal_sat,
                "starting ZeroChange round"
            );
            let http_transport = HttpTransport::new(
                maker_urls,
                args.proxy.as_deref(),
                Duration::from_secs(args.rpc_timeout_secs.max(1)),
            )
            .context("failed to initialize HTTP Maker transport")?;
            taker.run_round(&http_transport, &round_cfg).await?
        }
        CoinjoinTransport::Nostr {
            relays,
            maker_pubkeys,
        } => {
            tracing::info!(
                network = %chain_profile.name(),
                tip_height = tip.height,
                hub = %args.hub,
                transport = "nostr",
                relays = ?relays,
                maker_pubkeys = maker_pubkeys.len(),
                equal_sat = args.equal_sat,
                "starting ZeroChange round over Nostr NIP-17"
            );
            let client =
                build_nostr_client(None, &relays, nostr_socks5_proxy, Duration::from_secs(10))
                    .await
                    .context("failed to connect to Nostr relays")?;
            let nostr_transport = NostrTransport::new(
                client.clone(),
                maker_pubkeys,
                Duration::from_secs(args.discovery_timeout_secs),
                Duration::from_secs(args.rpc_timeout_secs),
            );
            let outcome_res = taker.run_round(&nostr_transport, &round_cfg).await;
            client.shutdown().await;
            outcome_res?
        }
    };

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

async fn run_pay(args: PayArgs) -> anyhow::Result<()> {
    let (btc_network, chain_profile) = parse_network(&args.network)?;
    args.validate()?;
    let transport = args.resolve_transport()?;

    let recipient_address = Address::from_str(&args.recipient)
        .with_context(|| format!("invalid --recipient Bitcoin address '{}'", args.recipient))?
        .require_network(btc_network)
        .with_context(|| {
            format!(
                "--recipient address '{}' does not match network '{btc_network}'",
                args.recipient
            )
        })?;

    let nostr_socks5_proxy = match &transport {
        CoinjoinTransport::Nostr { .. } => args
            .proxy
            .as_deref()
            .map(parse_socks5_addr)
            .transpose()
            .context(
                "Nostr mode requires --proxy to be a SOCKS5 socket address (e.g. socks5h://127.0.0.1:9050)",
            )?,
        CoinjoinTransport::Http { .. } => None,
    };

    let wallet = open_licash_wallet(&args.wallet, &args.hub, args.proxy.as_deref()).await?;
    if wallet.network() != chain_profile {
        bail!(
            "LiCash wallet network '{}' does not match --network '{}'",
            wallet.network(),
            chain_profile
        );
    }

    configure_reveal_guard(
        &wallet,
        &args.wallet,
        chain_profile,
        args.allow_unprotected_dev,
    )?;

    let btc = open_bitcoin_backend(
        args.rpc_url.as_deref(),
        args.esplora_url.as_deref(),
        args.proxy.as_deref(),
        btc_network,
        chain_profile,
        &args.wallet,
        args.bdk_descriptor.as_deref(),
        args.bdk_change_descriptor.as_deref(),
        args.bdk_db.as_deref(),
        args.bdk_birthday,
    )?;
    btc.sync().await?;
    let tip = wire_chain_checkpoints(&wallet, Arc::clone(&btc)).await?;

    let state_db = resolved_taker_state_db(&args.wallet, args.state_db.as_ref());
    let taker = TakerClient::open(wallet, btc, Some(&state_db)).with_context(|| {
        format!(
            "failed to open Taker recovery state DB at '{}'",
            state_db.display()
        )
    })?;
    let interrupted = taker
        .interrupted_rounds()
        .context("failed to query interrupted Taker rounds")?;
    if !interrupted.is_empty() {
        bail!(
            "found {} interrupted Taker round(s) in '{}' (first round_id={}, state={}); run `zerochange-taker recover` before starting a new payment",
            interrupted.len(),
            state_db.display(),
            interrupted[0].round_id,
            interrupted[0].state,
        );
    }

    let payjoin_cfg = PayJoinConfig {
        hub_url: args.hub.clone(),
        recipient_address,
        payment_sat: args.amount_sat,
        direction: args.direction.into(),
        miner_fee_sat: args.miner_fee_sat,
        conflict_fee_sat: args.conflict_fee_sat,
        lock_expiry_blocks: args.lock_expiry_blocks,
        min_depth: args.min_depth,
        min_confirmations: args.min_confirmations,
    };

    let outcome = match transport {
        CoinjoinTransport::Http { maker_urls } => {
            tracing::info!(
                network = %chain_profile.name(),
                tip_height = tip.height,
                hub = %args.hub,
                transport = "http",
                makers = maker_urls.len(),
                amount_sat = args.amount_sat,
                direction = ?payjoin_cfg.direction,
                "starting Bidirectional Zero-Change PayJoin"
            );
            let http_transport = HttpTransport::new(
                maker_urls,
                args.proxy.as_deref(),
                Duration::from_secs(args.rpc_timeout_secs.max(1)),
            )
            .context("failed to initialize HTTP Maker transport")?;
            taker.run_payjoin(&http_transport, &payjoin_cfg).await?
        }
        CoinjoinTransport::Nostr {
            relays,
            maker_pubkeys,
        } => {
            tracing::info!(
                network = %chain_profile.name(),
                tip_height = tip.height,
                hub = %args.hub,
                transport = "nostr",
                relays = ?relays,
                maker_pubkeys = maker_pubkeys.len(),
                amount_sat = args.amount_sat,
                direction = ?payjoin_cfg.direction,
                "starting Bidirectional Zero-Change PayJoin over Nostr NIP-17"
            );
            let client =
                build_nostr_client(None, &relays, nostr_socks5_proxy, Duration::from_secs(10))
                    .await
                    .context("failed to connect to Nostr relays")?;
            let nostr_transport = NostrTransport::new(
                client.clone(),
                maker_pubkeys,
                Duration::from_secs(args.discovery_timeout_secs),
                Duration::from_secs(args.rpc_timeout_secs),
            );
            let outcome_res = taker.run_payjoin(&nostr_transport, &payjoin_cfg).await;
            client.shutdown().await;
            outcome_res?
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        return Ok(());
    }

    let direction_label = match outcome.direction {
        PayJoinDirection::ChangeSweep => "change_sweep (maker absorbs excess, pays taker ecash)",
        PayJoinDirection::TopUp => "top_up (maker covers deficit, receives taker ecash)",
    };
    println!("Zero-Change PayJoin broadcast successfully!");
    println!("  round_id:            {}", outcome.round_id);
    println!("  direction:           {direction_label}");
    println!("  txid:                {}", outcome.txid);
    println!("  payment_sat:         {}", outcome.payment_sat);
    println!("  delta_sat:           {}", outcome.delta_sat);
    println!("  maker_id:            {}", outcome.maker_id);
    println!("  maker_fee_sat:       {}", outcome.maker_fee_sat);
    println!("  offchain_payout_sat: {}", outcome.offchain_payout_sat);
    println!("  miner_fee_sat:       {}", outcome.miner_fee_sat);
    println!("  maker_output_sat:    {}", outcome.maker_output_sat);
    println!("  licash_lock_id:      {}", outcome.lock_id);
    println!("  lock_expiry:         {}", outcome.lock_expiry);

    Ok(())
}

async fn run_recover(args: RecoverArgs) -> anyhow::Result<()> {
    let (btc_network, chain_profile) = parse_network(&args.network)?;
    args.validate()?;
    let wallet = match args.hub.as_deref() {
        Some(hub) => open_licash_wallet(&args.wallet, hub, args.proxy.as_deref()).await?,
        None => open_licash_wallet_offline(&args.wallet, args.proxy.as_deref())?,
    };
    if wallet.network() != chain_profile {
        bail!(
            "LiCash wallet network '{}' does not match --network '{}'",
            wallet.network(),
            chain_profile
        );
    }

    // Recovery only needs a ChainSource (get_txout + broadcast + checkpoints); no wallet keys needed.
    let chain = open_chain_source(
        args.rpc_url.as_deref(),
        args.esplora_url.as_deref(),
        args.proxy.as_deref(),
        btc_network,
        chain_profile,
    )?;
    let tip = wire_chain_checkpoints(&wallet, Arc::clone(&chain)).await?;
    let btc = Arc::new(SplitBackend::new((*chain).clone(), NoSigningWallet));
    let state_db = resolved_taker_state_db(&args.wallet, args.state_db.as_ref());

    let taker = TakerClient::open(wallet, btc, Some(&state_db)).with_context(|| {
        format!(
            "failed to open Taker recovery state DB at '{}'",
            state_db.display()
        )
    })?;

    tracing::info!(
        network = %chain_profile.name(),
        tip_height = tip.height,
        state_db = %state_db.display(),
        "checking persisted Taker rounds for crash recovery"
    );
    let recovered = taker
        .recover_rounds()
        .await
        .context("failed to recover persisted Taker rounds")?;
    let settled_owed = taker
        .poll_owed_locks()
        .await
        .context("failed to poll incoming owed tx-locks")?;

    if args.json {
        let dto = RecoverJson {
            recovered_rounds: recovered,
            settled_owed_locks: settled_owed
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

    if recovered.is_empty() && settled_owed.is_empty() {
        println!("No active Taker rounds to recover and no newly settled incoming tx-locks.");
        return Ok(());
    }

    if !recovered.is_empty() {
        println!("Recovered Taker Rounds ({}):", recovered.len());
        for r in &recovered {
            let detail = match &r.action {
                RecoveryAction::SettledPaid { lock_id, txid } => {
                    format!(
                        "settled_paid (lock={}, txid={txid})",
                        &lock_id[..lock_id.len().min(16)]
                    )
                }
                RecoveryAction::SettledRefunded { lock_id } => {
                    format!("settled_refunded (lock={})", &lock_id[..lock_id.len().min(16)])
                }
                RecoveryAction::Abandoned { reason } => format!("abandoned ({reason})"),
                RecoveryAction::BroadcastCoinJoin { lock_id, txid } => {
                    format!(
                        "broadcast_coinjoin (lock={}, txid={txid})",
                        &lock_id[..lock_id.len().min(16)]
                    )
                }
                RecoveryAction::BroadcastConflict {
                    lock_id,
                    conflict_txid,
                } => format!(
                    "broadcast_conflict (lock={}, conflict_txid={conflict_txid})",
                    &lock_id[..lock_id.len().min(16)]
                ),
                RecoveryAction::AwaitingSettlement { lock_id, state } => format!(
                    "awaiting_settlement (lock={}, state={state})",
                    &lock_id[..lock_id.len().min(16)]
                ),
            };
            println!(
                "  {} [{} -> {}] {}",
                r.round_id, r.previous_state, r.current_state, detail
            );
        }
    }

    if !settled_owed.is_empty() {
        if !recovered.is_empty() {
            println!();
        }
        println!("Settled Incoming Tx-Locks ({}):", settled_owed.len());
        for o in &settled_owed {
            let txid = Txid::from_byte_array(o.txid);
            let branch = o
                .settled
                .map(format_settled)
                .unwrap_or_else(|| "pending".to_string());
            println!(
                "  {} hub={} txid={} amount={} branch={}",
                &o.id[..o.id.len().min(16)],
                o.hub,
                txid,
                o.amount,
                branch
            );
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
    let state_db = resolved_taker_state_db(&args.wallet, args.state_db.as_ref());
    let taker_rounds = if state_db.exists() {
        TakerStore::open(Some(&state_db))
            .with_context(|| {
                format!(
                    "failed to open Taker recovery state DB at '{}'",
                    state_db.display()
                )
            })?
            .list_rounds()
            .context("failed to read persisted Taker rounds")?
    } else {
        Vec::new()
    };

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
            taker_rounds: taker_rounds.iter().map(TakerRoundJson::from).collect(),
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

    println!("\nPersisted Taker Rounds ({}):", taker_rounds.len());
    if taker_rounds.is_empty() {
        println!("  (none)");
    } else {
        for r in &taker_rounds {
            let lock_prefix = r
                .lock_id
                .as_deref()
                .map(|id| &id[..id.len().min(16)])
                .unwrap_or("none");
            println!(
                "  {} [{}] hub={} equal_sat={} lock={} expiry={} txid={}",
                r.round_id, r.state, r.hub_url, r.equal_sat, lock_prefix, r.lock_expiry, r.coinjoin_txid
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
            "--payment-sat",
            "175000",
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
                assert_eq!(args.payment_sat, Some(175_000));
                assert_eq!(args.miner_fee_sat, None);
                assert_eq!(args.conflict_fee_sat, None);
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

    #[test]
    fn parse_taker_offers_nostr_relays_and_validation() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "offers",
            "--relays",
            "wss://relay1.example,wss://relay2.example",
            "--hub",
            "https://hub.example",
            "--network",
            "mutinynet",
            "--discovery-timeout-secs",
            "12",
            "--json",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Offers(args) => {
                let (makers, relays) = args.validate().unwrap();
                assert!(makers.is_empty());
                assert_eq!(
                    relays,
                    vec![
                        "wss://relay1.example".to_string(),
                        "wss://relay2.example".to_string()
                    ]
                );
                assert_eq!(args.hub.as_deref(), Some("https://hub.example"));
                assert_eq!(args.network.as_deref(), Some("mutinynet"));
                assert_eq!(args.discovery_timeout_secs, 12);
                assert!(args.json);
            }
            other => panic!("expected Offers subcommand, got {other:?}"),
        }

        // Neither --makers nor --relays fails validation.
        let cli_empty = TakerCli::try_parse_from(["zerochange-taker", "offers"]).unwrap();
        match cli_empty.command {
            TakerCommand::Offers(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("--makers or --relays"));
            }
            other => panic!("expected Offers subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_coinjoin_nostr_relays_and_maker_pubkeys() {
        let k1 = nostr::prelude::Keys::generate();
        let k2 = nostr::prelude::Keys::generate();
        let pk1_npub = k1.public_key().to_bech32().unwrap();
        let pk2_hex = k2.public_key().to_hex();
        let pubkeys_arg = format!("{pk1_npub},{pk2_hex}");

        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--equal-sat",
            "500000",
            "--relays",
            "wss://relay1.example,wss://relay2.example",
            "--maker-pubkeys",
            &pubkeys_arg,
            "--discovery-timeout-secs",
            "8",
            "--rpc-timeout-secs",
            "45",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Coinjoin(args) => {
                assert_eq!(args.discovery_timeout_secs, 8);
                assert_eq!(args.rpc_timeout_secs, 45);
                match args.resolve_transport().unwrap() {
                    CoinjoinTransport::Nostr {
                        relays,
                        maker_pubkeys,
                    } => {
                        assert_eq!(
                            relays,
                            vec![
                                "wss://relay1.example".to_string(),
                                "wss://relay2.example".to_string()
                            ]
                        );
                        assert_eq!(maker_pubkeys, vec![k1.public_key(), k2.public_key()]);
                    }
                    other => panic!("expected Nostr transport, got {other:?}"),
                }
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        // Specifying both --makers and --relays is rejected.
        let cli_both = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--equal-sat",
            "500000",
            "--makers",
            "http://127.0.0.1:9101",
            "--relays",
            "wss://relay.example",
        ])
        .unwrap();
        match cli_both.command {
            TakerCommand::Coinjoin(args) => {
                let err = args.resolve_transport().unwrap_err();
                assert!(err.to_string().contains("mutually exclusive"));
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        // Specifying neither --makers nor --relays is rejected.
        let cli_neither = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--equal-sat",
            "500000",
        ])
        .unwrap();
        match cli_neither.command {
            TakerCommand::Coinjoin(args) => {
                let err = args.resolve_transport().unwrap_err();
                assert!(err.to_string().contains("exactly one"));
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_recover_subcommand_and_state_db_resolution() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "recover",
            "--wallet",
            "/tmp/taker.sqlite",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--network",
            "regtest",
            "--state-db",
            "/tmp/custom-taker-state.sqlite",
            "--json",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Recover(args) => {
                assert_eq!(args.wallet, PathBuf::from("/tmp/taker.sqlite"));
                assert_eq!(args.rpc_url.as_deref(), Some("http://127.0.0.1:18443"));
                assert!(args.esplora_url.is_none());
                assert!(args.validate().is_ok());
                assert_eq!(args.network, "regtest");
                assert!(args.hub.is_none());
                assert!(args.json);
                assert_eq!(
                    resolved_taker_state_db(&args.wallet, args.state_db.as_ref()),
                    PathBuf::from("/tmp/custom-taker-state.sqlite")
                );
                assert_eq!(
                    resolved_taker_state_db(&args.wallet, None),
                    PathBuf::from("/tmp/taker.sqlite.zerochange-taker.sqlite")
                );
            }
            other => panic!("expected Recover subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_pay_subcommand_directions_fees_and_transports() {
        // Defaults: --direction auto, dynamic fees (None), --allow-unprotected-dev false, HTTP transport.
        let cli_auto = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();

        match cli_auto.command {
            TakerCommand::Pay(args) => {
                assert_eq!(args.network, "mutinynet");
                assert_eq!(args.recipient, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
                assert_eq!(args.amount_sat, 150_000);
                assert_eq!(args.direction, CliPayJoinDirection::Auto);
                assert_eq!(
                    PayJoinDirectionPreference::from(args.direction),
                    PayJoinDirectionPreference::Auto
                );
                assert_eq!(args.miner_fee_sat, None);
                assert_eq!(args.conflict_fee_sat, None);
                assert_eq!(args.lock_expiry_blocks, 40);
                assert_eq!(args.min_depth, 6);
                assert_eq!(args.min_confirmations, 1);
                assert!(!args.allow_unprotected_dev);
                assert!(!args.json);
                match args.resolve_transport().unwrap() {
                    CoinjoinTransport::Http { maker_urls } => {
                        assert_eq!(maker_urls, vec!["http://127.0.0.1:9101".to_string()]);
                    }
                    other => panic!("expected Http transport, got {other:?}"),
                }
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // Explicit --direction sweep, fee overrides, --allow-unprotected-dev, and Nostr transport.
        let maker_key = nostr::prelude::Keys::generate();
        let maker_npub = maker_key.public_key().to_bech32().unwrap();
        let cli_sweep = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "120000",
            "--direction",
            "sweep",
            "--miner-fee-sat",
            "1200",
            "--conflict-fee-sat",
            "800",
            "--allow-unprotected-dev",
            "--relays",
            "wss://relay.example",
            "--maker-pubkeys",
            &maker_npub,
            "--json",
        ])
        .unwrap();

        match cli_sweep.command {
            TakerCommand::Pay(args) => {
                assert_eq!(args.direction, CliPayJoinDirection::Sweep);
                assert_eq!(
                    PayJoinDirectionPreference::from(args.direction),
                    PayJoinDirectionPreference::ChangeSweep
                );
                assert_eq!(args.miner_fee_sat, Some(1_200));
                assert_eq!(args.conflict_fee_sat, Some(800));
                assert!(args.allow_unprotected_dev);
                assert!(args.json);
                match args.resolve_transport().unwrap() {
                    CoinjoinTransport::Nostr {
                        relays,
                        maker_pubkeys,
                    } => {
                        assert_eq!(relays, vec!["wss://relay.example".to_string()]);
                        assert_eq!(maker_pubkeys, vec![maker_key.public_key()]);
                    }
                    other => panic!("expected Nostr transport, got {other:?}"),
                }
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // Explicit --direction topup.
        let cli_topup = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "300000",
            "--direction",
            "topup",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();

        match cli_topup.command {
            TakerCommand::Pay(args) => {
                assert_eq!(args.direction, CliPayJoinDirection::Topup);
                assert_eq!(
                    PayJoinDirectionPreference::from(args.direction),
                    PayJoinDirectionPreference::TopUp
                );
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // Mutually exclusive --makers and --relays rejected.
        let cli_both = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
            "--makers",
            "http://127.0.0.1:9101",
            "--relays",
            "wss://relay.example",
        ])
        .unwrap();
        match cli_both.command {
            TakerCommand::Pay(args) => {
                let err = args.resolve_transport().unwrap_err();
                assert!(err.to_string().contains("mutually exclusive"));
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // Missing both --makers and --relays rejected.
        let cli_neither = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
        ])
        .unwrap();
        match cli_neither.command {
            TakerCommand::Pay(args) => {
                let err = args.resolve_transport().unwrap_err();
                assert!(err.to_string().contains("exactly one"));
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }
    }

    #[test]
    fn validate_coinjoin_and_pay_lock_expiry_and_fee_args() {
        let min_conflict_fee = estimate_p2wpkh_tx_vbytes(1, 1);
        assert_eq!(min_conflict_fee, 110);

        let parse_coinjoin = |extra: &[&str]| -> Box<CoinjoinArgs> {
            let mut argv = vec![
                "zerochange-taker",
                "coinjoin",
                "--wallet",
                "/tmp/taker.sqlite",
                "--hub",
                "https://hub.example",
                "--rpc-url",
                "http://127.0.0.1:18443",
                "--equal-sat",
                "250000",
                "--makers",
                "http://127.0.0.1:9101",
            ];
            argv.extend_from_slice(extra);
            match TakerCli::try_parse_from(argv).unwrap().command {
                TakerCommand::Coinjoin(args) => args,
                other => panic!("expected Coinjoin subcommand, got {other:?}"),
            }
        };

        let parse_pay = |extra: &[&str]| -> Box<PayArgs> {
            let mut argv = vec![
                "zerochange-taker",
                "pay",
                "--wallet",
                "/tmp/taker.sqlite",
                "--hub",
                "https://hub.example",
                "--rpc-url",
                "http://127.0.0.1:18443",
                "--recipient",
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
                "--amount-sat",
                "150000",
                "--makers",
                "http://127.0.0.1:9101",
            ];
            argv.extend_from_slice(extra);
            match TakerCli::try_parse_from(argv).unwrap().command {
                TakerCommand::Pay(args) => args,
                other => panic!("expected Pay subcommand, got {other:?}"),
            }
        };

        // Defaults and exact minimum boundary values pass validation.
        assert!(parse_coinjoin(&[]).validate().is_ok());
        assert!(parse_pay(&[]).validate().is_ok());
        assert!(parse_coinjoin(&[
            "--lock-expiry-blocks",
            "2",
            "--conflict-fee-sat",
            "110",
            "--miner-fee-sat",
            "1",
        ])
        .validate()
        .is_ok());
        assert!(parse_pay(&[
            "--lock-expiry-blocks",
            "2",
            "--conflict-fee-sat",
            "110",
            "--miner-fee-sat",
            "1",
        ])
        .validate()
        .is_ok());

        // --lock-expiry-blocks < 2 is rejected on both coinjoin and pay.
        for bad_expiry in ["0", "1"] {
            let cj_err = parse_coinjoin(&["--lock-expiry-blocks", bad_expiry])
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                cj_err.contains("--lock-expiry-blocks") && cj_err.contains("(start, expiry)"),
                "unexpected coinjoin expiry error: {cj_err}"
            );

            let pay_err = parse_pay(&["--lock-expiry-blocks", bad_expiry])
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                pay_err.contains("--lock-expiry-blocks") && pay_err.contains("(start, expiry)"),
                "unexpected pay expiry error: {pay_err}"
            );
        }

        // --conflict-fee-sat < 110 is rejected on both coinjoin and pay.
        for bad_conflict_fee in ["0", "109"] {
            let cj_err = parse_coinjoin(&["--conflict-fee-sat", bad_conflict_fee])
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                cj_err.contains("conflict fee must be at least 1 sat/vB"),
                "unexpected coinjoin conflict fee error: {cj_err}"
            );

            let pay_err = parse_pay(&["--conflict-fee-sat", bad_conflict_fee])
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                pay_err.contains("conflict fee must be at least 1 sat/vB"),
                "unexpected pay conflict fee error: {pay_err}"
            );
        }

        // --miner-fee-sat 0 is rejected on both coinjoin and pay.
        let cj_err = parse_coinjoin(&["--miner-fee-sat", "0"])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            cj_err.contains("--miner-fee-sat"),
            "unexpected coinjoin miner fee error: {cj_err}"
        );

        let pay_err = parse_pay(&["--miner-fee-sat", "0"])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            pay_err.contains("--miner-fee-sat"),
            "unexpected pay miner fee error: {pay_err}"
        );
    }

    #[test]
    fn parse_and_validate_taker_esplora_flags() {
        let (ext, _) = zerochange_btc::BdkWallet::generate_descriptors(bitcoin::Network::Signet)
            .unwrap();

        // `pay --esplora-url ... --bdk-descriptor ...` parses and validates cleanly.
        let cli_pay_ok = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--bdk-descriptor",
            &ext,
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_pay_ok.command {
            TakerCommand::Pay(args) => {
                assert!(args.rpc_url.is_none());
                assert_eq!(
                    args.esplora_url.as_deref(),
                    Some("https://mutinynet.com/api")
                );
                assert!(args.validate().is_ok());
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // `pay --esplora-url ...` without `--bdk-descriptor` fails validation.
        let cli_pay_no_bdk = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_pay_no_bdk.command {
            TakerCommand::Pay(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("--bdk-descriptor"));
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // `coinjoin --rpc-url ... --esplora-url ...` fails validation.
        let cli_cj_both = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--bdk-descriptor",
            &ext,
            "--equal-sat",
            "250000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_cj_both.command {
            TakerCommand::Coinjoin(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("mutually exclusive"));
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        // `coinjoin --esplora-url ... --bdk-descriptor ...` passes validation,
        // and `--esplora-url` without `--bdk-descriptor` fails.
        let cli_cj_ok = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--bdk-descriptor",
            &ext,
            "--equal-sat",
            "250000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_cj_ok.command {
            TakerCommand::Coinjoin(args) => {
                assert!(args.validate().is_ok());
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        let cli_cj_no_bdk = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--equal-sat",
            "250000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_cj_no_bdk.command {
            TakerCommand::Coinjoin(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("--bdk-descriptor"));
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        // `recover --esplora-url https://mutinynet.com/api` parses & validates cleanly WITHOUT --bdk-descriptor.
        let cli_recover_esplora = TakerCli::try_parse_from([
            "zerochange-taker",
            "recover",
            "--wallet",
            "/tmp/taker.sqlite",
            "--esplora-url",
            "https://mutinynet.com/api",
        ])
        .unwrap();
        match cli_recover_esplora.command {
            TakerCommand::Recover(args) => {
                assert!(args.rpc_url.is_none());
                assert_eq!(
                    args.esplora_url.as_deref(),
                    Some("https://mutinynet.com/api")
                );
                assert!(args.validate().is_ok());
            }
            other => panic!("expected Recover subcommand, got {other:?}"),
        }

        // `recover` with both --rpc-url and --esplora-url fails validation.
        let cli_recover_both = TakerCli::try_parse_from([
            "zerochange-taker",
            "recover",
            "--wallet",
            "/tmp/taker.sqlite",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--esplora-url",
            "https://mutinynet.com/api",
        ])
        .unwrap();
        match cli_recover_both.command {
            TakerCommand::Recover(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("mutually exclusive"));
            }
            other => panic!("expected Recover subcommand, got {other:?}"),
        }

        // `recover` with neither --rpc-url nor --esplora-url fails validation.
        let cli_recover_neither = TakerCli::try_parse_from([
            "zerochange-taker",
            "recover",
            "--wallet",
            "/tmp/taker.sqlite",
        ])
        .unwrap();
        match cli_recover_neither.command {
            TakerCommand::Recover(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("--rpc-url"));
                assert!(err.to_string().contains("--esplora-url"));
            }
            other => panic!("expected Recover subcommand, got {other:?}"),
        }
    }
}
