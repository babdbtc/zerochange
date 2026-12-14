//! Shared helpers for `zerochange-maker` and `zerochange-taker` CLIs.

use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Context};
use licash::spend::ChainProfile;
use licash_api::FEATURE_TX_LOCKS;
use licash_transport::Http;
use licash_wallet::{Protection, Transport, Wallet};
use tracing_subscriber::EnvFilter;
use zerochange_btc::{BitcoinBackend, ChainTip, CoreRpcBackend};

/// Initialize global `tracing` subscriber writing to `stderr` so `stdout` stays clean
/// for machine-readable output (`--json`, `--print-nostr-offer`).
pub fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if json {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
    }
}

/// Parse a CLI network identifier (`bitcoin`/`mainnet`, `signet`, `mutinynet`, `regtest`)
/// into its corresponding `(bitcoin::Network, licash::spend::ChainProfile)` pair.
pub fn parse_network(s: &str) -> anyhow::Result<(bitcoin::Network, ChainProfile)> {
    match s.trim().to_ascii_lowercase().as_str() {
        "bitcoin" | "mainnet" => Ok((bitcoin::Network::Bitcoin, ChainProfile::Core30Mainnet)),
        "signet" => Ok((bitcoin::Network::Signet, ChainProfile::Core30Signet)),
        "mutinynet" => Ok((bitcoin::Network::Signet, ChainProfile::Mutinynet)),
        "regtest" => Ok((bitcoin::Network::Regtest, ChainProfile::Core30DefaultRegtest)),
        other => bail!(
            "unsupported network '{other}': expected one of bitcoin (mainnet), signet, mutinynet, or regtest"
        ),
    }
}

/// Open an existing LiCash SQLite wallet at `path` using [`licash_transport::Http`] without
/// touching any hub over the network.
pub fn open_licash_wallet_offline(
    path: &Path,
    proxy: Option<&str>,
) -> anyhow::Result<Arc<Wallet<Http>>> {
    if !path.exists() {
        bail!(
            "LiCash wallet file '{}' does not exist. Create and fund it first via `licash-wallet init` (or pass --wallet / ZEROCHANGE_WALLET).",
            path.display()
        );
    }
    let http = Http::new(proxy).context("failed to initialize LiCash HTTP transport")?;
    let wallet = Wallet::open(path, http)
        .with_context(|| format!("failed to open LiCash wallet at '{}'", path.display()))?;
    Ok(Arc::new(wallet))
}

/// Open an existing LiCash SQLite wallet, ensure `hub_url` is trusted via `wallet.add_hub`,
/// and verify that the hub advertises [`FEATURE_TX_LOCKS`].
pub async fn open_licash_wallet(
    path: &Path,
    hub_url: &str,
    proxy: Option<&str>,
) -> anyhow::Result<Arc<Wallet<Http>>> {
    let wallet = open_licash_wallet_offline(path, proxy)?;

    let normalized = hub_url.trim_end_matches('/');
    let existing = wallet
        .hubs()
        .context("failed to read trusted hubs from LiCash wallet")?
        .into_iter()
        .find(|(url, _)| url.trim_end_matches('/') == normalized);

    let info = match existing {
        Some((_, cached)) => match wallet.relearn_hub(hub_url).await {
            Ok(fresh) => fresh,
            Err(err) => {
                tracing::warn!(
                    hub = %hub_url,
                    %err,
                    "failed to refresh hub info; using cached hub metadata"
                );
                cached
            }
        },
        None => wallet
            .add_hub(hub_url)
            .await
            .with_context(|| format!("failed to add/trust LiCash hub '{hub_url}'"))?,
    };

    if !info.features.iter().any(|f| f == FEATURE_TX_LOCKS) {
        tracing::warn!(
            hub = %hub_url,
            feature = FEATURE_TX_LOCKS,
            "hub does not advertise `{FEATURE_TX_LOCKS}`; ZeroChange rounds require a hub supporting transaction locks"
        );
    }

    Ok(wallet)
}

/// Wire Bitcoin Core RPC checkpoints into `wallet.see_checkpoints(...)` and seed the wallet's
/// locally observed chain tip via `wallet.saw_tip(tip.height)`.
pub async fn wire_chain_checkpoints<T: Transport>(
    wallet: &Wallet<T>,
    btc: Arc<CoreRpcBackend>,
) -> anyhow::Result<ChainTip> {
    let tip = btc
        .tip()
        .await
        .context("failed to fetch Bitcoin chain tip from Core RPC")?;
    wallet.saw_tip(tip.height);

    let btc_for_cp = Arc::clone(&btc);
    wallet.see_checkpoints(Arc::new(move |height| {
        let btc = Arc::clone(&btc_for_cp);
        Box::pin(async move { btc.checkpoint(height).await.map_err(|e| e.to_string()) })
    }));

    Ok(tip)
}

/// Configure `wallet.guard_reveals(...)` for a ZeroChange Maker accepting LiCash `tx-lock`s.
///
/// In production, `accept_tx_lock` MUST be backed by a Lichen graph-20+ recovery contract guard
/// (via `licash-contracts`) so the Maker can claim owed ecash on Bitcoin if the hub defaults.
/// When `allow_unprotected_dev` is explicitly enabled on a test network (`regtest`, `signet`,
/// `mutinynet`), this wires a permissive dev reveal guard for testing against dev/mock hubs.
pub fn configure_maker_reveal_guard<T: Transport>(
    wallet: &Wallet<T>,
    profile: ChainProfile,
    allow_unprotected_dev: bool,
) -> anyhow::Result<()> {
    if allow_unprotected_dev {
        if !profile.is_test() {
            bail!(
                "--allow-unprotected-dev is forbidden on mainnet ('{}'); it is only permitted on test networks (regtest, signet, mutinynet)",
                profile.name()
            );
        }
        tracing::warn!(
            network = %profile.name(),
            "UNPROTECTED DEV MODE: wiring permissive reveal guard without a Lichen recovery contract; DO NOT USE WITH REAL FUNDS"
        );
        wallet.guard_reveals(Arc::new(|r| match r.tx {
            Some(_) => Ok(Protection::Claimable),
            None => Ok(Protection::NoContract),
        }));
        return Ok(());
    }

    bail!(
        "No Lichen recovery contract guard is configured for `accept_tx_lock`.\n\
         In production, a ZeroChange Maker must wire `wallet.guard_reveals(...)` via a Lichen graph-20+ \
         recovery contract (e.g. `licash-contracts`) so owed tx-locks are claimable on Bitcoin if the hub defaults.\n\
         For testing on regtest/signet/mutinynet against dev or mock hubs, re-run with `--allow-unprotected-dev`."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_network_supports_all_known_networks_and_rejects_unknown() {
        assert_eq!(
            parse_network("bitcoin").unwrap(),
            (bitcoin::Network::Bitcoin, ChainProfile::Core30Mainnet)
        );
        assert_eq!(
            parse_network("mainnet").unwrap(),
            (bitcoin::Network::Bitcoin, ChainProfile::Core30Mainnet)
        );
        assert_eq!(
            parse_network("MAINNET").unwrap(),
            (bitcoin::Network::Bitcoin, ChainProfile::Core30Mainnet)
        );
        assert_eq!(
            parse_network("signet").unwrap(),
            (bitcoin::Network::Signet, ChainProfile::Core30Signet)
        );
        assert_eq!(
            parse_network("mutinynet").unwrap(),
            (bitcoin::Network::Signet, ChainProfile::Mutinynet)
        );
        assert_eq!(
            parse_network("regtest").unwrap(),
            (bitcoin::Network::Regtest, ChainProfile::Core30DefaultRegtest)
        );

        let err = parse_network("testnet3").unwrap_err();
        assert!(err.to_string().contains("unsupported network"));
    }

    #[test]
    fn open_licash_wallet_missing_file_gives_helpful_error() {
        let missing = Path::new("/tmp/zerochange-nonexistent-wallet-file-12345.sqlite");
        let err = match open_licash_wallet_offline(missing, None) {
            Ok(_) => panic!("expected missing wallet error"),
            Err(err) => err,
        };
        let msg = err.to_string();
        assert!(msg.contains("does not exist"), "unexpected error: {msg}");
        assert!(msg.contains("licash-wallet init"), "unexpected error: {msg}");
    }

    #[test]
    fn reveal_guard_rejects_mainnet_and_unprotected_default() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.sqlite");
        let http = Http::new(None).unwrap();
        let wallet =
            Wallet::create(&wallet_path, &[9u8; 32], ChainProfile::Core30DefaultRegtest, http)
                .unwrap();

        // Default (false) fails clearly with instructions.
        let err = configure_maker_reveal_guard(&wallet, ChainProfile::Core30DefaultRegtest, false)
            .unwrap_err();
        assert!(err.to_string().contains("--allow-unprotected-dev"));

        // True on mainnet is strictly forbidden.
        let err = configure_maker_reveal_guard(&wallet, ChainProfile::Core30Mainnet, true)
            .unwrap_err();
        assert!(err.to_string().contains("forbidden on mainnet"));

        // True on test network succeeds.
        configure_maker_reveal_guard(&wallet, ChainProfile::Core30DefaultRegtest, true).unwrap();
    }
}
