//! CLI argument definitions and validation for `zerochange-taker`.

use std::fmt;
use std::path::PathBuf;

use anyhow::bail;
use clap::{Args, Parser, Subcommand, ValueEnum};
use nostr::prelude::PublicKey;
use zerochange_cli::{parse_public_key, BitcoinBackendArgs, ChainSourceArgs};
use zerochange_core::PayJoinDirectionPreference;
use zerochange_proto::{estimate_p2wpkh_tx_vbytes, RoundMode};

/// ZeroChange Taker CLI for changeless CoinJoin / PayJoin rounds over LiCash.
#[derive(Debug, Parser)]
#[command(name = "zerochange-taker", version, about)]
pub(crate) struct TakerCli {
    /// Emit structured JSON logs to stderr.
    #[arg(long, global = true, default_value_t = false)]
    pub(crate) json_log: bool,

    #[command(subcommand)]
    pub(crate) command: TakerCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum TakerCommand {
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

#[derive(Args)]
pub(crate) struct OffersArgs {
    /// Comma-separated Maker base URLs (e.g. http://127.0.0.1:9101,http://127.0.0.1:9102).
    #[arg(long, value_delimiter = ',')]
    pub(crate) makers: Vec<String>,

    /// Comma-separated Nostr relay URLs (e.g. wss://relay.damus.io,wss://nos.lol) to discover
    /// kind 38340 Maker offers.
    #[arg(long, env = "ZEROCHANGE_RELAYS", value_delimiter = ',')]
    pub(crate) relays: Vec<String>,

    /// Optional LiCash hub URL filter for Nostr kind 38340 discovery.
    #[arg(long)]
    pub(crate) hub: Option<String>,

    /// Optional network filter (e.g. mainnet, mutinynet, signet, regtest) for Nostr discovery.
    #[arg(long)]
    pub(crate) network: Option<String>,

    /// Timeout in seconds when querying Nostr relays for kind 38340 Maker offers.
    #[arg(long, default_value_t = 5)]
    pub(crate) discovery_timeout_secs: u64,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for HTTP and Nostr connections.
    #[arg(long)]
    pub(crate) proxy: Option<String>,

    /// Output fetched offers as JSON.
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

impl fmt::Debug for OffersArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OffersArgs")
            .field("makers", &self.makers)
            .field("relays", &self.relays)
            .field("hub", &self.hub)
            .field("network", &self.network)
            .field("discovery_timeout_secs", &self.discovery_timeout_secs)
            .field("has_proxy", &self.proxy.is_some())
            .field("json", &self.json)
            .finish()
    }
}

impl OffersArgs {
    pub(crate) fn validate(&self) -> anyhow::Result<(Vec<String>, Vec<String>)> {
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
pub(crate) enum CliRoundMode {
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

#[derive(Args)]
pub(crate) struct CoinjoinArgs {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    pub(crate) wallet: PathBuf,

    /// LiCash hub base URL (e.g. https://hub.example or http://127.0.0.1:8080).
    #[arg(long, env = "ZEROCHANGE_HUB")]
    pub(crate) hub: String,

    #[command(flatten)]
    pub(crate) btc: BitcoinBackendArgs,

    /// Bitcoin / LiCash network: regtest, mutinynet, signet, or bitcoin (mainnet).
    #[arg(long, default_value = "mutinynet")]
    pub(crate) network: String,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub and Esplora HTTP requests.
    #[arg(long)]
    pub(crate) proxy: Option<String>,

    /// Equal output denomination in satoshis (or LP output denomination in PayJoin mode).
    #[arg(long)]
    pub(crate) equal_sat: u64,

    /// Optional arbitrary recipient payment amount in satoshis (PayJoin mode only; defaults to `--equal-sat`).
    #[arg(long)]
    pub(crate) payment_sat: Option<u64>,

    /// Target Bitcoin miner fee in satoshis for the CoinJoin transaction
    /// (when omitted, dynamically estimated from chain feerate).
    #[arg(long)]
    pub(crate) miner_fee_sat: Option<u64>,

    /// Miner fee in satoshis for an emergency conflict refund transaction if a Maker aborts
    /// (when omitted, dynamically estimated from chain feerate).
    #[arg(long)]
    pub(crate) conflict_fee_sat: Option<u64>,

    /// Comma-separated Maker base URLs for HTTP mode (e.g. http://127.0.0.1:9101,http://127.0.0.1:9102).
    #[arg(long, value_delimiter = ',')]
    pub(crate) makers: Vec<String>,

    /// Comma-separated Nostr relay URLs for NIP-17 mode (e.g. wss://relay.damus.io,wss://nos.lol).
    #[arg(long, env = "ZEROCHANGE_RELAYS", value_delimiter = ',')]
    pub(crate) relays: Vec<String>,

    /// Optional comma-separated Maker Nostr public keys (npub1... or 64-char hex) to allowlist in Nostr mode.
    #[arg(long, value_delimiter = ',')]
    pub(crate) maker_pubkeys: Vec<String>,

    /// Timeout in seconds when querying Nostr relays for kind 38340 Maker offers.
    #[arg(long, default_value_t = 5)]
    pub(crate) discovery_timeout_secs: u64,

    /// Timeout in seconds for each Maker fill/sign RPC request (HTTP and Nostr NIP-17).
    #[arg(long, default_value_t = 30)]
    pub(crate) rpc_timeout_secs: u64,

    /// Minimum number of compatible Makers required to execute the round.
    #[arg(long, default_value_t = 1)]
    pub(crate) min_makers: usize,

    /// Relative tx-lock expiry in blocks above hub height.
    #[arg(long, default_value_t = 40)]
    pub(crate) lock_expiry_blocks: u32,

    /// Minimum confirmation depth for tx-lock settlement.
    #[arg(long, default_value_t = 6)]
    pub(crate) min_depth: u32,

    /// Minimum confirmations required on Taker UTXOs.
    #[arg(long, default_value_t = 1)]
    pub(crate) min_confirmations: u32,

    /// Optional external Bitcoin recipient address for a Spend-Join / PayJoin payment.
    #[arg(long)]
    pub(crate) recipient: Option<String>,

    /// Round operating mode: coinjoin or payjoin.
    #[arg(long, value_enum, default_value_t = CliRoundMode::Coinjoin)]
    pub(crate) mode: CliRoundMode,

    /// Optional path to the Taker SQLite crash-recovery state DB
    /// (defaults to `<wallet>.zerochange-taker.sqlite`).
    #[arg(long)]
    pub(crate) state_db: Option<PathBuf>,

    /// Output the round outcome as JSON.
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

impl fmt::Debug for CoinjoinArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoinjoinArgs")
            .field("wallet", &self.wallet)
            .field("hub", &self.hub)
            .field("btc", &self.btc)
            .field("network", &self.network)
            .field("has_proxy", &self.proxy.is_some())
            .field("equal_sat", &self.equal_sat)
            .field("payment_sat", &self.payment_sat)
            .field("miner_fee_sat", &self.miner_fee_sat)
            .field("conflict_fee_sat", &self.conflict_fee_sat)
            .field("makers", &self.makers)
            .field("relays", &self.relays)
            .field("maker_pubkeys", &self.maker_pubkeys)
            .field("discovery_timeout_secs", &self.discovery_timeout_secs)
            .field("rpc_timeout_secs", &self.rpc_timeout_secs)
            .field("min_makers", &self.min_makers)
            .field("lock_expiry_blocks", &self.lock_expiry_blocks)
            .field("min_depth", &self.min_depth)
            .field("min_confirmations", &self.min_confirmations)
            .field("recipient", &self.recipient)
            .field("mode", &self.mode)
            .field("state_db", &self.state_db)
            .field("json", &self.json)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliPayJoinDirection {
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

#[derive(Args)]
pub(crate) struct PayArgs {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    pub(crate) wallet: PathBuf,

    /// LiCash hub base URL (e.g. https://hub.example or http://127.0.0.1:8080).
    #[arg(long, env = "ZEROCHANGE_HUB")]
    pub(crate) hub: String,

    #[command(flatten)]
    pub(crate) btc: BitcoinBackendArgs,

    /// Bitcoin / LiCash network: regtest, mutinynet, signet, or bitcoin (mainnet).
    #[arg(long, default_value = "mutinynet")]
    pub(crate) network: String,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub, Esplora HTTP, and Nostr requests.
    #[arg(long)]
    pub(crate) proxy: Option<String>,

    /// Optional path to the Taker SQLite crash-recovery state DB
    /// (defaults to `<wallet>.zerochange-taker.sqlite`).
    #[arg(long)]
    pub(crate) state_db: Option<PathBuf>,

    /// External Bitcoin recipient address to pay.
    #[arg(long)]
    pub(crate) recipient: String,

    /// Exact payment amount in satoshis to send to `--recipient`.
    #[arg(long)]
    pub(crate) amount_sat: u64,

    /// Preferred PayJoin direction: auto (sweep first, then topup), sweep, or topup.
    #[arg(long, value_enum, default_value_t = CliPayJoinDirection::Auto)]
    pub(crate) direction: CliPayJoinDirection,

    /// Optional explicit Bitcoin miner fee in satoshis (when omitted, dynamically estimated from chain feerate).
    #[arg(long)]
    pub(crate) miner_fee_sat: Option<u64>,

    /// Optional explicit miner fee in satoshis for a TopUp pre-signed conflict refund transaction
    /// (when omitted, dynamically estimated from chain feerate).
    #[arg(long)]
    pub(crate) conflict_fee_sat: Option<u64>,

    /// Relative tx-lock expiry in blocks above hub height.
    #[arg(long, default_value_t = 40)]
    pub(crate) lock_expiry_blocks: u32,

    /// Minimum confirmation depth for tx-lock settlement.
    #[arg(long, default_value_t = 6)]
    pub(crate) min_depth: u32,

    /// Minimum confirmations required on Taker UTXOs.
    #[arg(long, default_value_t = 1)]
    pub(crate) min_confirmations: u32,

    /// Allow accepting incoming Change-Sweep tx-locks without a Lichen graph-20+ recovery contract guard.
    /// ONLY permitted on test networks (regtest, signet, mutinynet) against dev/mock hubs.
    #[arg(long, default_value_t = false)]
    pub(crate) allow_unprotected_dev: bool,

    /// Comma-separated Maker base URLs for HTTP mode (e.g. http://127.0.0.1:9101,http://127.0.0.1:9102).
    #[arg(long, value_delimiter = ',')]
    pub(crate) makers: Vec<String>,

    /// Comma-separated Nostr relay URLs for NIP-17 mode (e.g. wss://relay.damus.io,wss://nos.lol).
    #[arg(long, env = "ZEROCHANGE_RELAYS", value_delimiter = ',')]
    pub(crate) relays: Vec<String>,

    /// Optional comma-separated Maker Nostr public keys (npub1... or 64-char hex) to allowlist in Nostr mode.
    #[arg(long, value_delimiter = ',')]
    pub(crate) maker_pubkeys: Vec<String>,

    /// Timeout in seconds when querying Nostr relays for kind 38340 Maker offers.
    #[arg(long, default_value_t = 5)]
    pub(crate) discovery_timeout_secs: u64,

    /// Timeout in seconds for each Maker fill/sign RPC request (HTTP and Nostr NIP-17).
    #[arg(long, default_value_t = 30)]
    pub(crate) rpc_timeout_secs: u64,

    /// Output the PayJoin outcome as JSON.
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

impl fmt::Debug for PayArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PayArgs")
            .field("wallet", &self.wallet)
            .field("hub", &self.hub)
            .field("btc", &self.btc)
            .field("network", &self.network)
            .field("has_proxy", &self.proxy.is_some())
            .field("state_db", &self.state_db)
            .field("recipient", &self.recipient)
            .field("amount_sat", &self.amount_sat)
            .field("direction", &self.direction)
            .field("miner_fee_sat", &self.miner_fee_sat)
            .field("conflict_fee_sat", &self.conflict_fee_sat)
            .field("lock_expiry_blocks", &self.lock_expiry_blocks)
            .field("min_depth", &self.min_depth)
            .field("min_confirmations", &self.min_confirmations)
            .field("allow_unprotected_dev", &self.allow_unprotected_dev)
            .field("makers", &self.makers)
            .field("relays", &self.relays)
            .field("maker_pubkeys", &self.maker_pubkeys)
            .field("discovery_timeout_secs", &self.discovery_timeout_secs)
            .field("rpc_timeout_secs", &self.rpc_timeout_secs)
            .field("json", &self.json)
            .finish()
    }
}

#[derive(Debug)]
pub(crate) enum CoinjoinTransport {
    Http {
        maker_urls: Vec<String>,
    },
    Nostr {
        relays: Vec<String>,
        maker_pubkeys: Vec<PublicKey>,
    },
}

pub(crate) fn resolve_maker_transport(
    makers: &[String],
    relays: &[String],
    maker_pubkeys: &[String],
    discovery_timeout_secs: u64,
    rpc_timeout_secs: u64,
) -> anyhow::Result<CoinjoinTransport> {
    if rpc_timeout_secs == 0 {
        bail!("--rpc-timeout-secs must be at least 1");
    }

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

pub(crate) fn validate_lock_expiry_and_fees(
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
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        self.btc.validate(false)?;
        if self.equal_sat == 0 {
            bail!("--equal-sat must be greater than 0");
        }
        if self.min_makers == 0 {
            bail!("--min-makers must be at least 1");
        }
        validate_lock_expiry_and_fees(
            self.lock_expiry_blocks,
            self.miner_fee_sat,
            self.conflict_fee_sat,
        )?;
        if let Some(p) = self.payment_sat {
            if p == 0 {
                bail!("--payment-sat must be greater than 0");
            }
            if self.mode != CliRoundMode::Payjoin && p != self.equal_sat {
                bail!("--payment-sat differing from --equal-sat requires --mode payjoin");
            }
        }
        Ok(())
    }

    pub(crate) fn resolve_transport(&self) -> anyhow::Result<CoinjoinTransport> {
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
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        self.btc.validate(false)?;
        if self.amount_sat == 0 {
            bail!("--amount-sat must be greater than 0");
        }
        // `TakerClient::run_payjoin` additionally enforces the exact script-aware `>= 1 sat/vB`
        // minimum for explicit `--miner-fee-sat` once inputs and recipient script are known.
        validate_lock_expiry_and_fees(
            self.lock_expiry_blocks,
            self.miner_fee_sat,
            self.conflict_fee_sat,
        )
    }

    pub(crate) fn resolve_transport(&self) -> anyhow::Result<CoinjoinTransport> {
        resolve_maker_transport(
            &self.makers,
            &self.relays,
            &self.maker_pubkeys,
            self.discovery_timeout_secs,
            self.rpc_timeout_secs,
        )
    }
}

#[derive(Args)]
pub(crate) struct RecoverArgs {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    pub(crate) wallet: PathBuf,

    /// Optional LiCash hub URL to ensure is trusted and refreshed before recovering rounds.
    #[arg(long, env = "ZEROCHANGE_HUB")]
    pub(crate) hub: Option<String>,

    #[command(flatten)]
    pub(crate) chain: ChainSourceArgs,

    /// Bitcoin / LiCash network: regtest, mutinynet, signet, or bitcoin (mainnet).
    #[arg(long, default_value = "mutinynet")]
    pub(crate) network: String,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub and Esplora HTTP requests.
    #[arg(long)]
    pub(crate) proxy: Option<String>,

    /// Optional path to the Taker SQLite crash-recovery state DB
    /// (defaults to `<wallet>.zerochange-taker.sqlite`).
    #[arg(long)]
    pub(crate) state_db: Option<PathBuf>,

    /// Output recovery actions as JSON.
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

impl fmt::Debug for RecoverArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoverArgs")
            .field("wallet", &self.wallet)
            .field("hub", &self.hub)
            .field("chain", &self.chain)
            .field("network", &self.network)
            .field("has_proxy", &self.proxy.is_some())
            .field("state_db", &self.state_db)
            .field("json", &self.json)
            .finish()
    }
}

impl RecoverArgs {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        // Recovery is strictly keyless: require either --rpc-url or --esplora-url, never a BDK descriptor.
        self.chain.validate()
    }
}

#[derive(Args)]
pub(crate) struct StatusArgs {
    /// Path to the LiCash SQLite wallet file.
    #[arg(long, env = "ZEROCHANGE_WALLET")]
    pub(crate) wallet: PathBuf,

    /// Optional LiCash hub URL to ensure is trusted and refreshed before reporting status.
    #[arg(long, env = "ZEROCHANGE_HUB")]
    pub(crate) hub: Option<String>,

    /// Optional SOCKS5h proxy URL (e.g. socks5h://127.0.0.1:9050) for LiCash hub HTTP requests.
    #[arg(long)]
    pub(crate) proxy: Option<String>,

    /// Optional path to the Taker SQLite crash-recovery state DB
    /// (defaults to `<wallet>.zerochange-taker.sqlite`).
    #[arg(long)]
    pub(crate) state_db: Option<PathBuf>,

    /// Output wallet status as JSON.
    #[arg(long, default_value_t = false)]
    pub(crate) json: bool,
}

impl fmt::Debug for StatusArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatusArgs")
            .field("wallet", &self.wallet)
            .field("hub", &self.hub)
            .field("has_proxy", &self.proxy.is_some())
            .field("state_db", &self.state_db)
            .field("json", &self.json)
            .finish()
    }
}
