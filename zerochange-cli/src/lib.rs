//! Shared helpers for `zerochange-maker` and `zerochange-taker` CLIs.

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context};
use licash::spend::ChainProfile;
use licash_api::FEATURE_TX_LOCKS;
use licash_transport::Http;
use licash_wallet::{Protection, Transport, Wallet};
use nostr::prelude::{Keys, PublicKey};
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

/// Parse a SOCKS5 proxy address given either as `<ip>:<port>` (e.g. `127.0.0.1:9050`)
/// or with a `socks5://` / `socks5h://` scheme prefix.
pub fn parse_socks5_addr(raw: &str) -> anyhow::Result<SocketAddr> {
    let trimmed = raw.trim();
    let without_scheme = if trimmed
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("socks5h://"))
    {
        &trimmed[10..]
    } else if trimmed
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("socks5://"))
    {
        &trimmed[9..]
    } else {
        trimmed
    };
    let addr_str = without_scheme.trim_end_matches('/');
    addr_str.parse::<SocketAddr>().with_context(|| {
        format!(
            "invalid SOCKS5 proxy address '{raw}': expected <ip>:<port>, socks5://<ip>:<port>, or socks5h://<ip>:<port>"
        )
    })
}

/// Derive the default sidecar Nostr secret key path (`<wallet_path>.nostr.key`).
pub fn default_nostr_key_path(wallet_path: &Path) -> PathBuf {
    let mut os = wallet_path.as_os_str().to_os_string();
    os.push(".nostr.key");
    PathBuf::from(os)
}

/// Load or create a Nostr [`Keys`] identity for a ZeroChange node.
///
/// - If `explicit_secret` is `Some(s)`, parses `s` via [`Keys::parse`] (hex or `nsec1...`).
/// - Otherwise reads `<wallet_path>.nostr.key` if it exists (trimmed hex or `nsec1...`),
///   or generates a fresh keypair and persists its hex secret to `<wallet_path>.nostr.key`
///   with mode `0600` on Unix.
pub fn load_or_create_nostr_keys(
    wallet_path: &Path,
    explicit_secret: Option<&str>,
) -> anyhow::Result<Keys> {
    if let Some(secret) = explicit_secret {
        return Keys::parse(secret.trim())
            .context("invalid Nostr secret key: expected 64-char hex or nsec1...");
    }

    let key_path = default_nostr_key_path(wallet_path);
    if key_path.exists() {
        let raw = fs::read_to_string(&key_path).with_context(|| {
            format!("failed to read Nostr secret key file '{}'", key_path.display())
        })?;
        return Keys::parse(raw.trim()).with_context(|| {
            format!(
                "invalid Nostr secret key in '{}': expected 64-char hex or nsec1...",
                key_path.display()
            )
        });
    }

    let keys = Keys::generate();
    let secret_hex = keys.secret_key().to_secret_hex();

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut file = open_opts.open(&key_path).with_context(|| {
        format!(
            "failed to create Nostr secret key file '{}'",
            key_path.display()
        )
    })?;
    writeln!(file, "{secret_hex}").with_context(|| {
        format!(
            "failed to write Nostr secret key file '{}'",
            key_path.display()
        )
    })?;
    file.sync_all().with_context(|| {
        format!(
            "failed to flush Nostr secret key file '{}'",
            key_path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).with_context(|| {
            format!(
                "failed to set 0600 permissions on Nostr secret key file '{}'",
                key_path.display()
            )
        })?;
    }

    Ok(keys)
}

/// Parse a Nostr [`PublicKey`] from 64-character hex or `npub1...` bech32 encoding.
pub fn parse_public_key(s: &str) -> anyhow::Result<PublicKey> {
    PublicKey::parse(s.trim())
        .with_context(|| format!("invalid Nostr public key '{s}': expected 64-char hex or npub1..."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::ToBech32;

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

    #[test]
    fn parse_socks5_addr_accepts_plain_and_prefixed_and_rejects_invalid() {
        let expected: SocketAddr = "127.0.0.1:9050".parse().unwrap();
        assert_eq!(parse_socks5_addr("127.0.0.1:9050").unwrap(), expected);
        assert_eq!(
            parse_socks5_addr("socks5://127.0.0.1:9050").unwrap(),
            expected
        );
        assert_eq!(
            parse_socks5_addr("socks5h://127.0.0.1:9050").unwrap(),
            expected
        );
        assert_eq!(
            parse_socks5_addr("  SOCKS5H://127.0.0.1:9050/  ").unwrap(),
            expected
        );
        assert_eq!(
            parse_socks5_addr("socks5h://[::1]:9050").unwrap(),
            "[::1]:9050".parse::<SocketAddr>().unwrap()
        );

        assert!(parse_socks5_addr("http://127.0.0.1:9050").is_err());
        assert!(parse_socks5_addr("socks5h://localhost:9050").is_err());
        assert!(parse_socks5_addr("not-a-socket-addr").is_err());
    }

    #[test]
    fn load_or_create_nostr_keys_generates_persists_reloads_and_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("maker.sqlite");
        let key_path = default_nostr_key_path(&wallet_path);
        assert!(!key_path.exists());

        // First call generates and persists the key with 0600 permissions on Unix.
        let created = load_or_create_nostr_keys(&wallet_path, None).unwrap();
        assert!(key_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Second call reloads the exact same identity from disk.
        let reloaded = load_or_create_nostr_keys(&wallet_path, None).unwrap();
        assert_eq!(created.public_key(), reloaded.public_key());

        // Explicit hex secret overrides the file.
        let other = Keys::generate();
        let hex_secret = other.secret_key().to_secret_hex();
        let from_hex = load_or_create_nostr_keys(&wallet_path, Some(&hex_secret)).unwrap();
        assert_eq!(from_hex.public_key(), other.public_key());

        // Explicit nsec secret overrides the file.
        let nsec_secret = other.secret_key().to_bech32().unwrap();
        let from_nsec = load_or_create_nostr_keys(&wallet_path, Some(&nsec_secret)).unwrap();
        assert_eq!(from_nsec.public_key(), other.public_key());

        // Invalid explicit secret fails cleanly.
        assert!(load_or_create_nostr_keys(&wallet_path, Some("not-a-valid-key")).is_err());
    }

    #[test]
    fn parse_public_key_supports_hex_and_npub_and_rejects_invalid() {
        let keys = Keys::generate();
        let expected = keys.public_key();
        let hex_pk = expected.to_hex();
        let npub_pk = expected.to_bech32().unwrap();

        assert_eq!(parse_public_key(&hex_pk).unwrap(), expected);
        assert_eq!(parse_public_key(&npub_pk).unwrap(), expected);
        assert_eq!(parse_public_key(&format!("  {npub_pk}\n")).unwrap(), expected);
        assert!(parse_public_key("not-a-pubkey").is_err());
    }
}
