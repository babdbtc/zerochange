//! Shared helpers for `zerochange-maker` and `zerochange-taker` CLIs.

use std::fmt;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context};
use clap::Args;
use licash::spend::ChainProfile;
use licash_api::FEATURE_TX_LOCKS;
use licash_transport::Http;
use licash_wallet::{Protection, Transport, Wallet};
use nostr::prelude::{Keys, PublicKey};
use tracing_subscriber::EnvFilter;
use zerochange_btc::{
    BdkWallet, BitcoinWallet, BoxFuture, BtcError, ChainSource, ChainTip, CoreRpcBackend,
    EsploraBackend, WalletUtxo, Zeroizing,
};
use zerochange_core::{HeadroomContext, HeadroomProvider, StaticCapHeadroom};

/// Shared CLI flags for selecting a Bitcoin [`ChainSource`] (`--rpc-url` or `--esplora-url`).
#[derive(Clone, Args)]
pub struct ChainSourceArgs {
    /// Bitcoin Core JSON-RPC URL (e.g. http://user:pass@127.0.0.1:18443/wallet/name).
    #[arg(long, env = "ZEROCHANGE_RPC_URL")]
    pub rpc_url: Option<String>,

    /// Esplora HTTP REST API base URL (e.g. https://mutinynet.com/api).
    #[arg(long, env = "ZEROCHANGE_ESPLORA_URL")]
    pub esplora_url: Option<String>,
}

impl fmt::Debug for ChainSourceArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainSourceArgs")
            .field("has_rpc_url", &self.rpc_url.is_some())
            .field("has_esplora_url", &self.esplora_url.is_some())
            .finish()
    }
}

impl ChainSourceArgs {
    /// Validates that exactly one of `--rpc-url` or `--esplora-url` is provided.
    pub fn validate(&self) -> anyhow::Result<()> {
        let has_rpc = self
            .rpc_url
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let has_esplora = self
            .esplora_url
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        match (has_rpc, has_esplora) {
            (true, true) => {
                bail!("--rpc-url and --esplora-url are mutually exclusive; specify either --rpc-url or --esplora-url");
            }
            (false, false) => {
                bail!("specify either --rpc-url or --esplora-url");
            }
            _ => Ok(()),
        }
    }

    /// Zeroizes sensitive credential URLs in place after backend construction.
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize as _;
        if let Some(ref mut s) = self.rpc_url {
            s.zeroize();
        }
        self.rpc_url = None;
    }
}

/// Shared CLI flags for selecting a Bitcoin chain source + optional local BDK descriptor wallet.
#[derive(Clone, Args)]
pub struct BitcoinBackendArgs {
    /// Bitcoin Core JSON-RPC URL (e.g. http://user:pass@127.0.0.1:18443/wallet/name).
    #[arg(long, env = "ZEROCHANGE_RPC_URL")]
    pub rpc_url: Option<String>,

    /// Esplora HTTP REST API base URL (e.g. https://mutinynet.com/api); requires `--bdk-descriptor`.
    #[arg(long, env = "ZEROCHANGE_ESPLORA_URL")]
    pub esplora_url: Option<String>,

    /// Optional BDK P2WPKH external descriptor (`wpkh(xprv.../84'/.../0'/0/*)`) to use a local
    /// BDK wallet with full PoDLE proof support (synced via `--rpc-url` or `--esplora-url`).
    #[arg(long, env = "ZEROCHANGE_BDK_DESCRIPTOR")]
    pub bdk_descriptor: Option<String>,

    /// Optional BDK P2WPKH internal (change) descriptor; inferred from `--bdk-descriptor` if omitted.
    #[arg(long, env = "ZEROCHANGE_BDK_CHANGE_DESCRIPTOR")]
    pub bdk_change_descriptor: Option<String>,

    /// Optional path to the BDK wallet persistence store (defaults to `<wallet>.bdk.store`).
    #[arg(long)]
    pub bdk_db: Option<PathBuf>,

    /// Optional starting block height when syncing a fresh BDK wallet from `--rpc-url`.
    #[arg(long)]
    pub bdk_birthday: Option<u32>,
}

impl fmt::Debug for BitcoinBackendArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitcoinBackendArgs")
            .field("has_rpc_url", &self.rpc_url.is_some())
            .field("has_esplora_url", &self.esplora_url.is_some())
            .field("has_bdk_descriptor", &self.bdk_descriptor.is_some())
            .field(
                "has_bdk_change_descriptor",
                &self.bdk_change_descriptor.is_some(),
            )
            .field("bdk_db", &self.bdk_db)
            .field("bdk_birthday", &self.bdk_birthday)
            .finish()
    }
}

impl BitcoinBackendArgs {
    /// Validates chain-source exclusivity and BDK flag dependencies.
    pub fn validate(&self, allow_missing_chain_source: bool) -> anyhow::Result<()> {
        let has_rpc = self
            .rpc_url
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let has_esplora = self
            .esplora_url
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let has_bdk = self
            .bdk_descriptor
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());

        match (has_rpc, has_esplora) {
            (true, true) => {
                bail!("--rpc-url and --esplora-url are mutually exclusive; specify either --rpc-url or --esplora-url");
            }
            (false, false) if !allow_missing_chain_source => {
                bail!("specify either --rpc-url or --esplora-url");
            }
            (false, true) if !has_bdk => {
                bail!("--esplora-url requires --bdk-descriptor for signing and UTXO management");
            }
            _ => {}
        }
        if !has_bdk
            && (self.bdk_change_descriptor.is_some()
                || self.bdk_db.is_some()
                || self.bdk_birthday.is_some())
        {
            bail!("--bdk-change-descriptor, --bdk-db, and --bdk-birthday require --bdk-descriptor");
        }
        Ok(())
    }

    /// Zeroizes sensitive credential/descriptor strings in place after backend construction.
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize as _;
        if let Some(ref mut s) = self.rpc_url {
            s.zeroize();
        }
        if let Some(ref mut s) = self.bdk_descriptor {
            s.zeroize();
        }
        if let Some(ref mut s) = self.bdk_change_descriptor {
            s.zeroize();
        }
        self.rpc_url = None;
        self.bdk_descriptor = None;
        self.bdk_change_descriptor = None;
    }
}

/// Truncates `s` to at most `max_chars` Unicode scalar values (never panics on multi-byte UTF-8).
pub fn truncate_id(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Waits for either `SIGINT` (`Ctrl-C`) or (on Unix) `SIGTERM`, returning a human-readable signal label.
pub async fn wait_for_shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if let Err(err) = res {
                            tracing::warn!(%err, "failed to listen for SIGINT");
                        }
                        "SIGINT"
                    }
                    _ = sigterm.recv() => "SIGTERM",
                }
            }
            Err(err) => {
                tracing::warn!(%err, "failed to install SIGTERM handler; falling back to SIGINT");
                let _ = tokio::signal::ctrl_c().await;
                "SIGINT"
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(%err, "failed to listen for Ctrl-C");
        }
        "SIGINT"
    }
}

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

/// Default BIP-84 address discovery stop-gap when syncing a BDK wallet against Esplora.
pub const DEFAULT_ESPLORA_STOP_GAP: usize = 20;

/// Bitcoin backend selected by CLI flags: Bitcoin Core's built-in wallet RPC, a local BDK
/// P2WPKH descriptor wallet synced from Bitcoin Core RPC, or a local BDK P2WPKH descriptor
/// wallet synced from an Esplora HTTP REST server.
pub enum CliBitcoinBackend {
    CoreRpc(Arc<CoreRpcBackend>),
    BdkRpc {
        rpc: Arc<CoreRpcBackend>,
        wallet: BdkWallet,
        birthday: Option<u32>,
    },
    BdkEsplora {
        esplora: Arc<EsploraBackend>,
        wallet: BdkWallet,
    },
}

impl CliBitcoinBackend {
    /// Returns `true` when backed by a local BDK descriptor wallet (supporting Taker PoDLE).
    pub fn is_bdk(&self) -> bool {
        matches!(self, Self::BdkRpc { .. } | Self::BdkEsplora { .. })
    }

    /// Syncs new chain state when using a BDK descriptor wallet (no-op for Core RPC wallet).
    pub async fn sync(&self) -> anyhow::Result<()> {
        match self {
            Self::CoreRpc(_) => {}
            Self::BdkRpc {
                rpc,
                wallet,
                birthday,
            } => {
                let height = wallet
                    .sync_from_rpc(rpc, *birthday)
                    .await
                    .context("failed to sync BDK wallet from Bitcoin Core RPC")?;
                tracing::debug!(
                    bdk_tip_height = height,
                    "synced BDK wallet from Bitcoin Core RPC"
                );
            }
            Self::BdkEsplora { esplora, wallet } => {
                let height = wallet
                    .sync_from_esplora(esplora, DEFAULT_ESPLORA_STOP_GAP)
                    .await
                    .context("failed to sync BDK wallet from Esplora")?;
                tracing::debug!(bdk_tip_height = height, "synced BDK wallet from Esplora");
            }
        }
        Ok(())
    }
}

impl ChainSource for CliBitcoinBackend {
    fn network(&self) -> bitcoin::Network {
        match self {
            Self::CoreRpc(rpc) | Self::BdkRpc { rpc, .. } => rpc.network(),
            Self::BdkEsplora { esplora, .. } => esplora.network(),
        }
    }

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>> {
        match self {
            Self::CoreRpc(rpc) | Self::BdkRpc { rpc, .. } => rpc.tip(),
            Self::BdkEsplora { esplora, .. } => esplora.tip(),
        }
    }

    fn get_txout(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> BoxFuture<'_, Result<Option<bitcoin::TxOut>, BtcError>> {
        match self {
            Self::CoreRpc(rpc) | Self::BdkRpc { rpc, .. } => rpc.get_txout(outpoint),
            Self::BdkEsplora { esplora, .. } => esplora.get_txout(outpoint),
        }
    }

    fn get_confirmed_txout(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> BoxFuture<'_, Result<Option<bitcoin::TxOut>, BtcError>> {
        match self {
            Self::CoreRpc(rpc) | Self::BdkRpc { rpc, .. } => rpc.get_confirmed_txout(outpoint),
            Self::BdkEsplora { esplora, .. } => esplora.get_confirmed_txout(outpoint),
        }
    }

    fn broadcast(
        &self,
        tx: &bitcoin::Transaction,
    ) -> BoxFuture<'_, Result<bitcoin::Txid, BtcError>> {
        match self {
            Self::CoreRpc(rpc) | Self::BdkRpc { rpc, .. } => rpc.broadcast(tx),
            Self::BdkEsplora { esplora, .. } => esplora.broadcast(tx),
        }
    }

    fn checkpoint(
        &self,
        height: u32,
    ) -> BoxFuture<'_, Result<licash::chain::Checkpoint, BtcError>> {
        match self {
            Self::CoreRpc(rpc) | Self::BdkRpc { rpc, .. } => rpc.checkpoint(height),
            Self::BdkEsplora { esplora, .. } => esplora.checkpoint(height),
        }
    }

    fn estimate_feerate_sat_per_vb(
        &self,
        conf_target: u32,
    ) -> BoxFuture<'_, Result<u64, BtcError>> {
        match self {
            Self::CoreRpc(rpc) | Self::BdkRpc { rpc, .. } => {
                rpc.estimate_feerate_sat_per_vb(conf_target)
            }
            Self::BdkEsplora { esplora, .. } => esplora.estimate_feerate_sat_per_vb(conf_target),
        }
    }
}

impl BitcoinWallet for CliBitcoinBackend {
    fn list_unspent(&self, min_conf: u32) -> BoxFuture<'_, Result<Vec<WalletUtxo>, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.list_unspent(min_conf),
            Self::BdkRpc { wallet, .. } | Self::BdkEsplora { wallet, .. } => {
                wallet.list_unspent(min_conf)
            }
        }
    }

    fn fresh_address(&self) -> BoxFuture<'_, Result<bitcoin::Address, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.fresh_address(),
            Self::BdkRpc { wallet, .. } | Self::BdkEsplora { wallet, .. } => wallet.fresh_address(),
        }
    }

    fn sign_psbt_inputs(
        &self,
        psbt: &bitcoin::Psbt,
        inputs_to_sign: &[bitcoin::OutPoint],
    ) -> BoxFuture<'_, Result<bitcoin::Psbt, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.sign_psbt_inputs(psbt, inputs_to_sign),
            Self::BdkRpc { wallet, .. } | Self::BdkEsplora { wallet, .. } => {
                wallet.sign_psbt_inputs(psbt, inputs_to_sign)
            }
        }
    }

    fn secret_key_for_outpoint(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<[u8; 32]>>, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.secret_key_for_outpoint(outpoint),
            Self::BdkRpc { wallet, .. } | Self::BdkEsplora { wallet, .. } => {
                wallet.secret_key_for_outpoint(outpoint)
            }
        }
    }
}

/// Read-only Bitcoin [`ChainSource`] selected by CLI flags (`--rpc-url` or `--esplora-url`),
/// used for keyless crash recovery without loading Bitcoin wallet signing keys.
#[derive(Clone)]
pub enum CliChainSource {
    CoreRpc(Arc<CoreRpcBackend>),
    Esplora(Arc<EsploraBackend>),
}

impl ChainSource for CliChainSource {
    fn network(&self) -> bitcoin::Network {
        match self {
            Self::CoreRpc(rpc) => rpc.network(),
            Self::Esplora(esplora) => esplora.network(),
        }
    }

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.tip(),
            Self::Esplora(esplora) => esplora.tip(),
        }
    }

    fn get_txout(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> BoxFuture<'_, Result<Option<bitcoin::TxOut>, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.get_txout(outpoint),
            Self::Esplora(esplora) => esplora.get_txout(outpoint),
        }
    }

    fn get_confirmed_txout(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> BoxFuture<'_, Result<Option<bitcoin::TxOut>, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.get_confirmed_txout(outpoint),
            Self::Esplora(esplora) => esplora.get_confirmed_txout(outpoint),
        }
    }

    fn broadcast(
        &self,
        tx: &bitcoin::Transaction,
    ) -> BoxFuture<'_, Result<bitcoin::Txid, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.broadcast(tx),
            Self::Esplora(esplora) => esplora.broadcast(tx),
        }
    }

    fn checkpoint(
        &self,
        height: u32,
    ) -> BoxFuture<'_, Result<licash::chain::Checkpoint, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.checkpoint(height),
            Self::Esplora(esplora) => esplora.checkpoint(height),
        }
    }

    fn estimate_feerate_sat_per_vb(
        &self,
        conf_target: u32,
    ) -> BoxFuture<'_, Result<u64, BtcError>> {
        match self {
            Self::CoreRpc(rpc) => rpc.estimate_feerate_sat_per_vb(conf_target),
            Self::Esplora(esplora) => esplora.estimate_feerate_sat_per_vb(conf_target),
        }
    }
}

/// Keyless [`BitcoinWallet`] placeholder that refuses all wallet/signing operations, used to
/// pair [`CliChainSource`] with [`zerochange_btc::SplitBackend`] during `zerochange-taker recover`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSigningWallet;

impl BitcoinWallet for NoSigningWallet {
    fn list_unspent(&self, _min_conf: u32) -> BoxFuture<'_, Result<Vec<WalletUtxo>, BtcError>> {
        Box::pin(async {
            Err(BtcError::Signing(
                "wallet keys unavailable during keyless recovery".into(),
            ))
        })
    }

    fn fresh_address(&self) -> BoxFuture<'_, Result<bitcoin::Address, BtcError>> {
        Box::pin(async {
            Err(BtcError::Signing(
                "wallet keys unavailable during keyless recovery".into(),
            ))
        })
    }

    fn sign_psbt_inputs(
        &self,
        _psbt: &bitcoin::Psbt,
        _inputs_to_sign: &[bitcoin::OutPoint],
    ) -> BoxFuture<'_, Result<bitcoin::Psbt, BtcError>> {
        Box::pin(async {
            Err(BtcError::Signing(
                "recovery must not require signing keys".into(),
            ))
        })
    }

    fn secret_key_for_outpoint(
        &self,
        _outpoint: bitcoin::OutPoint,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<[u8; 32]>>, BtcError>> {
        Box::pin(async {
            Err(BtcError::Signing(
                "recovery must not require secret keys".into(),
            ))
        })
    }
}

/// Opens a keyless [`CliChainSource`] backed by either Bitcoin Core JSON-RPC (`--rpc-url`)
/// or an Esplora HTTP REST server (`--esplora-url`).
pub fn open_chain_source(
    rpc_url: Option<&str>,
    esplora_url: Option<&str>,
    proxy: Option<&str>,
    network: bitcoin::Network,
    profile: ChainProfile,
) -> anyhow::Result<Arc<CliChainSource>> {
    let rpc_url = rpc_url.map(str::trim).filter(|s| !s.is_empty());
    let esplora_url = esplora_url.map(str::trim).filter(|s| !s.is_empty());

    match (rpc_url, esplora_url) {
        (Some(_), Some(_)) => {
            bail!("--rpc-url and --esplora-url are mutually exclusive; specify either --rpc-url or --esplora-url");
        }
        (None, None) => {
            bail!("specify either --rpc-url or --esplora-url");
        }
        (Some(url), None) => {
            let rpc = Arc::new(
                CoreRpcBackend::new(url, network, profile)
                    .context("failed to initialize Bitcoin Core RPC backend")?,
            );
            Ok(Arc::new(CliChainSource::CoreRpc(rpc)))
        }
        (None, Some(url)) => {
            let esplora = Arc::new(
                EsploraBackend::with_proxy(url, network, profile, proxy)
                    .context("failed to initialize Esplora backend")?,
            );
            Ok(Arc::new(CliChainSource::Esplora(esplora)))
        }
    }
}

/// Derive the default sidecar BDK store path (`<wallet_path>.bdk.store`).
pub fn default_bdk_store_path(wallet_path: &Path) -> PathBuf {
    let mut os = wallet_path.as_os_str().to_os_string();
    os.push(".bdk.store");
    PathBuf::from(os)
}

/// Derive an internal (change) descriptor from a standard BIP-84 external descriptor ending in
/// `/0/*)` by replacing the branch index with `/1/*)`.
pub fn derive_internal_descriptor(external: &str) -> anyhow::Result<String> {
    let trimmed = external.trim();
    if let Some(prefix) = trimmed.strip_suffix("/0/*)") {
        return Ok(format!("{prefix}/1/*)"));
    }
    bail!(
        "cannot infer --bdk-change-descriptor from external descriptor (expected suffix `/0/*)`); pass --bdk-change-descriptor explicitly"
    );
}

/// Configuration parameters for [`open_bitcoin_backend`].
pub struct BitcoinBackendConfig<'a> {
    pub rpc_url: Option<&'a str>,
    pub esplora_url: Option<&'a str>,
    pub proxy: Option<&'a str>,
    pub network: bitcoin::Network,
    pub profile: ChainProfile,
    pub wallet_path: &'a Path,
    pub bdk_descriptor: Option<&'a str>,
    pub bdk_change_descriptor: Option<&'a str>,
    pub bdk_db: Option<&'a Path>,
    pub bdk_birthday: Option<u32>,
}

fn open_bdk_wallet_for_cli(
    network: bitcoin::Network,
    wallet_path: &Path,
    ext_desc: &str,
    bdk_change_descriptor: Option<&str>,
    bdk_db: Option<&Path>,
) -> anyhow::Result<BdkWallet> {
    let int_desc = Zeroizing::new(
        match bdk_change_descriptor
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => explicit.to_string(),
            None => derive_internal_descriptor(ext_desc)?,
        },
    );
    let store_path = bdk_db
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_bdk_store_path(wallet_path));
    BdkWallet::open(network, ext_desc, int_desc.as_str(), Some(&store_path))
        .context("failed to initialize BDK P2WPKH descriptor wallet")
}

/// Opens a [`CliBitcoinBackend`] backed by Bitcoin Core RPC wallet, a local BDK descriptor
/// wallet synced from Bitcoin Core RPC, or a local BDK descriptor wallet synced from Esplora.
pub fn open_bitcoin_backend(
    cfg: BitcoinBackendConfig<'_>,
) -> anyhow::Result<Arc<CliBitcoinBackend>> {
    let rpc_url = cfg.rpc_url.map(str::trim).filter(|s| !s.is_empty());
    let esplora_url = cfg.esplora_url.map(str::trim).filter(|s| !s.is_empty());

    match (rpc_url, esplora_url) {
        (Some(_), Some(_)) => {
            bail!("--rpc-url and --esplora-url are mutually exclusive; specify either --rpc-url or --esplora-url");
        }
        (None, None) => {
            bail!("specify either --rpc-url or --esplora-url");
        }
        (None, Some(url)) => {
            let Some(ext_desc) = cfg.bdk_descriptor.map(str::trim).filter(|s| !s.is_empty()) else {
                bail!("--esplora-url requires --bdk-descriptor for signing and UTXO management");
            };
            if let Some(birthday) = cfg.bdk_birthday {
                tracing::debug!(
                    bdk_birthday = birthday,
                    "--bdk-birthday is only used for Bitcoin Core RPC block scanning and is ignored with --esplora-url"
                );
            }
            let esplora = Arc::new(
                EsploraBackend::with_proxy(url, cfg.network, cfg.profile, cfg.proxy)
                    .context("failed to initialize Esplora backend")?,
            );
            let wallet = open_bdk_wallet_for_cli(
                cfg.network,
                cfg.wallet_path,
                ext_desc,
                cfg.bdk_change_descriptor,
                cfg.bdk_db,
            )?;

            Ok(Arc::new(CliBitcoinBackend::BdkEsplora { esplora, wallet }))
        }
        (Some(url), None) => {
            let rpc = Arc::new(
                CoreRpcBackend::new(url, cfg.network, cfg.profile)
                    .context("failed to initialize Bitcoin Core RPC backend")?,
            );

            let Some(ext_desc) = cfg.bdk_descriptor.map(str::trim).filter(|s| !s.is_empty()) else {
                if cfg.bdk_change_descriptor.is_some()
                    || cfg.bdk_db.is_some()
                    || cfg.bdk_birthday.is_some()
                {
                    bail!("--bdk-change-descriptor, --bdk-db, and --bdk-birthday require --bdk-descriptor");
                }
                return Ok(Arc::new(CliBitcoinBackend::CoreRpc(rpc)));
            };

            let wallet = open_bdk_wallet_for_cli(
                cfg.network,
                cfg.wallet_path,
                ext_desc,
                cfg.bdk_change_descriptor,
                cfg.bdk_db,
            )?;

            Ok(Arc::new(CliBitcoinBackend::BdkRpc {
                rpc,
                wallet,
                birthday: cfg.bdk_birthday,
            }))
        }
    }
}

/// Wire a [`ChainSource`]'s checkpoints into `wallet.see_checkpoints(...)` and seed the
/// wallet's locally observed chain tip via `wallet.saw_tip(tip.height)`.
pub async fn wire_chain_checkpoints<T: Transport, C: ChainSource + 'static>(
    wallet: &Wallet<T>,
    chain: Arc<C>,
) -> anyhow::Result<ChainTip> {
    let tip = chain
        .tip()
        .await
        .context("failed to fetch Bitcoin chain tip")?;
    wallet.saw_tip(tip.height);

    let chain_for_cp = Arc::clone(&chain);
    wallet.see_checkpoints(Arc::new(move |height| {
        let chain = Arc::clone(&chain_for_cp);
        Box::pin(async move { chain.checkpoint(height).await.map_err(|e| e.to_string()) })
    }));

    Ok(tip)
}

/// Configure `wallet.guard_reveals(...)` for a ZeroChange node (Maker or Taker) accepting
/// incoming LiCash `tx-lock`s (e.g. Maker receiving CoinJoin/TopUp locks, or Taker receiving
/// incoming `ChangeSweep` PayJoin locks).
///
/// By default (`allow_unprotected_dev == false`), wires the real Lichen graph-20+ unilateral-exit
/// recovery contract guard via [`licash_contracts::holder::activation::guard_reveals`] so
/// `accept_tx_lock` only accepts locks backed by a live recovery contract in `wallet_path`.
///
/// When `allow_unprotected_dev` is explicitly enabled on a test network (`regtest`, `signet`,
/// `mutinynet`), wires a permissive dev reveal guard for testing against dev/mock hubs.
pub fn configure_reveal_guard<T: Transport>(
    wallet: &Wallet<T>,
    wallet_path: &Path,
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

    licash_contracts::holder::activation::guard_reveals(wallet, wallet_path);
    tracing::info!(
        wallet = %wallet_path.display(),
        network = %profile.name(),
        "wired Lichen recovery contract reveal guard via licash-contracts"
    );
    Ok(())
}

/// Alias for [`configure_reveal_guard`] retained for Maker callers and backwards compatibility.
pub fn configure_maker_reveal_guard<T: Transport>(
    wallet: &Wallet<T>,
    wallet_path: &Path,
    profile: ChainProfile,
    allow_unprotected_dev: bool,
) -> anyhow::Result<()> {
    configure_reveal_guard(wallet, wallet_path, profile, allow_unprotected_dev)
}

/// [`HeadroomProvider`] backed by live `licash-contracts` recovery contracts in a wallet file.
///
/// Computes remaining protected ecash capacity across live contracts for `hub_url` whose
/// `assert_height` extends past `tip + min_remaining_blocks`, caches the raw contract capacity
/// atomically (refreshed via [`Self::refresh_async`] off the Tokio worker pool), subtracts
/// unsigned in-flight Maker reservations, and clamps to `max_ecash_change_sat`. Fails closed to
/// `0` on any error or when no eligible live contract exists.
pub struct ContractHeadroom<T: Transport + 'static> {
    wallet: Arc<Wallet<T>>,
    wallet_path: PathBuf,
    hub_url: String,
    tip: Arc<AtomicU32>,
    max_ecash_change_sat: u64,
    min_remaining_blocks: u32,
    cached_contract_remaining: Arc<AtomicU64>,
}

impl<T: Transport + 'static> ContractHeadroom<T> {
    pub fn new(
        wallet: Arc<Wallet<T>>,
        wallet_path: PathBuf,
        hub_url: String,
        tip: Arc<AtomicU32>,
        max_ecash_change_sat: u64,
        min_remaining_blocks: u32,
    ) -> Self {
        let this = Self {
            wallet,
            wallet_path,
            hub_url,
            tip,
            max_ecash_change_sat,
            min_remaining_blocks,
            cached_contract_remaining: Arc::new(AtomicU64::new(0)),
        };
        this.refresh_sync();
        this
    }

    fn compute_contract_remaining(
        wallet: &Wallet<T>,
        wallet_path: &Path,
        hub_url: &str,
        tip: u32,
        min_remaining_blocks: u32,
    ) -> u64 {
        if tip == 0 {
            return 0;
        }
        let contracts = match licash_contracts::holder::list(wallet_path) {
            Ok(list) => list,
            Err(err) => {
                tracing::warn!(
                    wallet = %wallet_path.display(),
                    %err,
                    "failed to list licash-contracts; failing headroom closed to 0"
                );
                return 0;
            }
        };
        let covered = match licash_contracts::holder::coverage(wallet, wallet_path, &contracts, tip)
        {
            Ok(map) => map,
            Err(err) => {
                tracing::warn!(
                    wallet = %wallet_path.display(),
                    %err,
                    "failed to compute licash-contracts coverage; failing headroom closed to 0"
                );
                return 0;
            }
        };

        let target_hub = hub_url.trim_end_matches('/');
        let min_assert_height = tip.saturating_add(min_remaining_blocks);

        contracts
            .iter()
            .filter(|c| c.hub.trim_end_matches('/') == target_hub)
            .filter(|c| c.live(tip) && c.assert_height > min_assert_height)
            .fold(0u64, |acc, c| {
                let used = covered.get(&c.id).copied().unwrap_or(0);
                let free = u64::from(c.cap).saturating_sub(used);
                acc.saturating_add(free)
            })
    }

    /// Synchronously refreshes the cached `licash-contracts` remaining headroom snapshot.
    pub fn refresh_sync(&self) -> u64 {
        let tip = self.tip.load(Ordering::Relaxed);
        let remaining = Self::compute_contract_remaining(
            &self.wallet,
            &self.wallet_path,
            &self.hub_url,
            tip,
            self.min_remaining_blocks,
        );
        self.cached_contract_remaining
            .store(remaining, Ordering::Release);
        remaining
    }

    /// Asynchronously refreshes the cached `licash-contracts` remaining headroom snapshot on a
    /// Tokio blocking thread so HTTP handlers (`GET /v1/offer`) never block async worker threads.
    pub async fn refresh_async(&self) -> u64 {
        let wallet = Arc::clone(&self.wallet);
        let wallet_path = self.wallet_path.clone();
        let hub_url = self.hub_url.clone();
        let tip = self.tip.load(Ordering::Relaxed);
        let min_remaining_blocks = self.min_remaining_blocks;
        let cache = Arc::clone(&self.cached_contract_remaining);
        match tokio::task::spawn_blocking(move || {
            let remaining = Self::compute_contract_remaining(
                &wallet,
                &wallet_path,
                &hub_url,
                tip,
                min_remaining_blocks,
            );
            cache.store(remaining, Ordering::Release);
            remaining
        })
        .await
        {
            Ok(remaining) => remaining,
            Err(err) => {
                tracing::warn!(%err, "contract headroom refresh task failed; failing closed to 0");
                self.cached_contract_remaining.store(0, Ordering::Release);
                0
            }
        }
    }
}

impl<T: Transport + 'static> HeadroomProvider for ContractHeadroom<T> {
    fn available_headroom_sat(&self, ctx: &HeadroomContext<'_>) -> u64 {
        let static_cap =
            StaticCapHeadroom::new(self.max_ecash_change_sat).available_headroom_sat(ctx);
        if static_cap == 0 || self.tip.load(Ordering::Relaxed) == 0 {
            return 0;
        }
        let contract_remaining = self.cached_contract_remaining.load(Ordering::Acquire);
        contract_remaining
            .saturating_sub(ctx.reserved_unsigned_sat)
            .min(static_cap)
    }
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
    addr_str.parse::<SocketAddr>().map_err(|_| {
        anyhow::anyhow!(
            "invalid SOCKS5 proxy address: expected <ip>:<port>, socks5://<ip>:<port>, or socks5h://<ip>:<port>"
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if let Ok(meta) = fs::metadata(&key_path) {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    tracing::warn!(
                        path = %key_path.display(),
                        mode = format!("{mode:04o}"),
                        "Nostr secret key file has overly permissive permissions; tighten to 0600"
                    );
                }
            }
        }
        let raw = Zeroizing::new(fs::read_to_string(&key_path).with_context(|| {
            format!(
                "failed to read Nostr secret key file '{}'",
                key_path.display()
            )
        })?);
        return Keys::parse(raw.trim()).with_context(|| {
            format!(
                "invalid Nostr secret key in '{}': expected 64-char hex or nsec1...",
                key_path.display()
            )
        });
    }

    let keys = Keys::generate();
    let secret_hex = Zeroizing::new(keys.secret_key().to_secret_hex());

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
    let write_res = (|| -> anyhow::Result<()> {
        writeln!(file, "{}", secret_hex.as_str()).with_context(|| {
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
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).with_context(
                || {
                    format!(
                        "failed to set 0600 permissions on Nostr secret key file '{}'",
                        key_path.display()
                    )
                },
            )?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = fs::remove_file(&key_path);
        return Err(err);
    }

    Ok(keys)
}

/// Parse a Nostr [`PublicKey`] from 64-character hex or `npub1...` bech32 encoding.
pub fn parse_public_key(s: &str) -> anyhow::Result<PublicKey> {
    PublicKey::parse(s.trim()).with_context(|| {
        format!("invalid Nostr public key '{s}': expected 64-char hex or npub1...")
    })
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
            (
                bitcoin::Network::Regtest,
                ChainProfile::Core30DefaultRegtest
            )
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
        assert!(
            msg.contains("licash-wallet init"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn reveal_guard_wires_contracts_by_default_and_forbids_dev_on_mainnet() {
        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("wallet.sqlite");
        let http = Http::new(None).unwrap();
        let wallet = Arc::new(
            Wallet::create(
                &wallet_path,
                &[9u8; 32],
                ChainProfile::Core30DefaultRegtest,
                http,
            )
            .unwrap(),
        );

        // Default (false) wires real licash-contracts reveal guard cleanly.
        configure_maker_reveal_guard(
            &wallet,
            &wallet_path,
            ChainProfile::Core30DefaultRegtest,
            false,
        )
        .unwrap();

        // ContractHeadroom fails closed to 0 when no live recovery contracts exist in the wallet.
        let tip = Arc::new(AtomicU32::new(100));
        let headroom = ContractHeadroom::new(
            Arc::clone(&wallet),
            wallet_path.clone(),
            "https://hub.example".to_string(),
            tip,
            1_000_000,
            150,
        );
        let ctx = HeadroomContext {
            hub_url: "https://hub.example",
            hub_balance_sat: 0,
            pending_owed_sat: 0,
            reserved_unsigned_sat: 0,
        };
        assert_eq!(headroom.available_headroom_sat(&ctx), 0);

        // --allow-unprotected-dev on mainnet is strictly forbidden for both shared and Maker helpers.
        let err =
            configure_maker_reveal_guard(&wallet, &wallet_path, ChainProfile::Core30Mainnet, true)
                .unwrap_err();
        assert!(err.to_string().contains("forbidden on mainnet"));

        let err_shared =
            configure_reveal_guard(&wallet, &wallet_path, ChainProfile::Core30Mainnet, true)
                .unwrap_err();
        assert!(err_shared.to_string().contains("forbidden on mainnet"));

        // --allow-unprotected-dev on test network succeeds.
        configure_maker_reveal_guard(
            &wallet,
            &wallet_path,
            ChainProfile::Core30DefaultRegtest,
            true,
        )
        .unwrap();
    }

    #[test]
    fn derive_internal_descriptor_and_bdk_backend_validation() {
        let (ext, expected_int) =
            BdkWallet::generate_descriptors(bitcoin::Network::Regtest).unwrap();
        assert_eq!(derive_internal_descriptor(&ext).unwrap(), expected_int);
        assert!(derive_internal_descriptor("wpkh(tprv.../84'/1'/0'/*)").is_err());

        let dir = tempfile::tempdir().unwrap();
        let wallet_path = dir.path().join("maker.sqlite");

        // CoreRpc backend when no BDK descriptor is passed.
        let core_backend = open_bitcoin_backend(BitcoinBackendConfig {
            rpc_url: Some("http://127.0.0.1:18443"),
            esplora_url: None,
            proxy: None,
            network: bitcoin::Network::Regtest,
            profile: ChainProfile::Core30DefaultRegtest,
            wallet_path: &wallet_path,
            bdk_descriptor: None,
            bdk_change_descriptor: None,
            bdk_db: None,
            bdk_birthday: None,
        })
        .unwrap();
        assert!(!core_backend.is_bdk());

        // Passing --bdk-birthday without --bdk-descriptor fails clearly.
        assert!(open_bitcoin_backend(BitcoinBackendConfig {
            rpc_url: Some("http://127.0.0.1:18443"),
            esplora_url: None,
            proxy: None,
            network: bitcoin::Network::Regtest,
            profile: ChainProfile::Core30DefaultRegtest,
            wallet_path: &wallet_path,
            bdk_descriptor: None,
            bdk_change_descriptor: None,
            bdk_db: None,
            bdk_birthday: Some(100),
        })
        .is_err());

        // BDK + RPC backend opens and infers internal descriptor automatically.
        let bdk_backend = open_bitcoin_backend(BitcoinBackendConfig {
            rpc_url: Some("http://127.0.0.1:18443"),
            esplora_url: None,
            proxy: None,
            network: bitcoin::Network::Regtest,
            profile: ChainProfile::Core30DefaultRegtest,
            wallet_path: &wallet_path,
            bdk_descriptor: Some(&ext),
            bdk_change_descriptor: None,
            bdk_db: None,
            bdk_birthday: Some(10),
        })
        .unwrap();
        assert!(bdk_backend.is_bdk());
        assert!(matches!(&*bdk_backend, CliBitcoinBackend::BdkRpc { .. }));
        assert!(default_bdk_store_path(&wallet_path).exists());

        // Missing both --rpc-url and --esplora-url fails clearly.
        let err_neither = match open_bitcoin_backend(BitcoinBackendConfig {
            rpc_url: None,
            esplora_url: None,
            proxy: None,
            network: bitcoin::Network::Regtest,
            profile: ChainProfile::Core30DefaultRegtest,
            wallet_path: &wallet_path,
            bdk_descriptor: Some(&ext),
            bdk_change_descriptor: None,
            bdk_db: None,
            bdk_birthday: None,
        }) {
            Ok(_) => panic!("expected missing chain source error"),
            Err(err) => err,
        };
        assert!(err_neither.to_string().contains("--rpc-url"));
        assert!(err_neither.to_string().contains("--esplora-url"));

        // Passing both --rpc-url and --esplora-url fails clearly.
        let err_both = match open_bitcoin_backend(BitcoinBackendConfig {
            rpc_url: Some("http://127.0.0.1:18443"),
            esplora_url: Some("https://mutinynet.com/api"),
            proxy: None,
            network: bitcoin::Network::Signet,
            profile: ChainProfile::Mutinynet,
            wallet_path: &wallet_path,
            bdk_descriptor: Some(&ext),
            bdk_change_descriptor: None,
            bdk_db: None,
            bdk_birthday: None,
        }) {
            Ok(_) => panic!("expected mutually exclusive chain source error"),
            Err(err) => err,
        };
        assert!(err_both.to_string().contains("mutually exclusive"));

        // --esplora-url without --bdk-descriptor fails clearly.
        let err_esplora_no_bdk = match open_bitcoin_backend(BitcoinBackendConfig {
            rpc_url: None,
            esplora_url: Some("https://mutinynet.com/api"),
            proxy: None,
            network: bitcoin::Network::Signet,
            profile: ChainProfile::Mutinynet,
            wallet_path: &wallet_path,
            bdk_descriptor: None,
            bdk_change_descriptor: None,
            bdk_db: None,
            bdk_birthday: None,
        }) {
            Ok(_) => panic!("expected --bdk-descriptor requirement error"),
            Err(err) => err,
        };
        assert!(err_esplora_no_bdk.to_string().contains("--bdk-descriptor"));

        // --esplora-url + --bdk-descriptor opens BdkEsplora cleanly (and tolerates --bdk-birthday).
        let esplora_wallet_path = dir.path().join("esplora.sqlite");
        let (signet_ext, _) = BdkWallet::generate_descriptors(bitcoin::Network::Signet).unwrap();
        let esplora_backend = open_bitcoin_backend(BitcoinBackendConfig {
            rpc_url: None,
            esplora_url: Some("https://mutinynet.com/api"),
            proxy: Some("socks5h://127.0.0.1:9050"),
            network: bitcoin::Network::Signet,
            profile: ChainProfile::Mutinynet,
            wallet_path: &esplora_wallet_path,
            bdk_descriptor: Some(&signet_ext),
            bdk_change_descriptor: None,
            bdk_db: None,
            bdk_birthday: Some(500),
        })
        .unwrap();
        assert!(esplora_backend.is_bdk());
        assert!(matches!(
            &*esplora_backend,
            CliBitcoinBackend::BdkEsplora { .. }
        ));
        assert_eq!(esplora_backend.network(), bitcoin::Network::Signet);
        assert!(default_bdk_store_path(&esplora_wallet_path).exists());
    }

    #[test]
    fn open_chain_source_selects_rpc_or_esplora_and_validates_exclusivity() {
        let rpc = open_chain_source(
            Some("http://127.0.0.1:18443"),
            None,
            None,
            bitcoin::Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();
        assert!(matches!(&*rpc, CliChainSource::CoreRpc(_)));
        assert_eq!(rpc.network(), bitcoin::Network::Regtest);

        let esplora = open_chain_source(
            None,
            Some("https://mutinynet.com/api"),
            Some("socks5h://127.0.0.1:9050"),
            bitcoin::Network::Signet,
            ChainProfile::Mutinynet,
        )
        .unwrap();
        assert!(matches!(&*esplora, CliChainSource::Esplora(_)));
        assert_eq!(esplora.network(), bitcoin::Network::Signet);

        let err_both = match open_chain_source(
            Some("http://127.0.0.1:18443"),
            Some("https://mutinynet.com/api"),
            None,
            bitcoin::Network::Signet,
            ChainProfile::Mutinynet,
        ) {
            Ok(_) => panic!("expected mutually exclusive error"),
            Err(err) => err,
        };
        assert!(err_both.to_string().contains("mutually exclusive"));

        let err_neither = match open_chain_source(
            None,
            None,
            None,
            bitcoin::Network::Signet,
            ChainProfile::Mutinynet,
        ) {
            Ok(_) => panic!("expected missing chain source error"),
            Err(err) => err,
        };
        assert!(err_neither.to_string().contains("--rpc-url"));
        assert!(err_neither.to_string().contains("--esplora-url"));
    }

    #[tokio::test]
    async fn no_signing_wallet_refuses_all_wallet_and_signing_calls() {
        let wallet = NoSigningWallet;
        assert!(matches!(
            wallet.list_unspent(1).await,
            Err(BtcError::Signing(_))
        ));
        assert!(matches!(
            wallet.fresh_address().await,
            Err(BtcError::Signing(_))
        ));
        let empty_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        let psbt = bitcoin::Psbt::from_unsigned_tx(empty_tx).unwrap();
        assert!(matches!(
            wallet.sign_psbt_inputs(&psbt, &[]).await,
            Err(BtcError::Signing(_))
        ));
        assert!(matches!(
            wallet
                .secret_key_for_outpoint(bitcoin::OutPoint::null())
                .await,
            Err(BtcError::Signing(_))
        ));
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
        assert_eq!(
            parse_public_key(&format!("  {npub_pk}\n")).unwrap(),
            expected
        );
        assert!(parse_public_key("not-a-pubkey").is_err());
    }
}
