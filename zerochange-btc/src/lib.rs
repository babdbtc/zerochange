//! Bitcoin backend traits (`ChainSource`, `BitcoinWallet`, `BitcoinBackend`),
//! Bitcoin Core RPC client, BDK P2WPKH descriptor wallet, and in-memory regtest simulator.

pub mod bdk;
pub mod esplora;
pub mod rpc;
pub mod sim;
mod util;

use std::future::Future;
use std::pin::Pin;

use bitcoin::{
    Address, BlockHash, CompressedPublicKey, Network, OutPoint, Psbt, ScriptBuf, Transaction,
    TxOut, Txid,
};
use licash::chain::Checkpoint;
use serde::{Deserialize, Serialize};
pub use zeroize::Zeroizing;

pub use bdk::BdkWallet;
pub use esplora::EsploraBackend;
pub use rpc::{BlockHeaderInfo, CoreRpcBackend};
pub use sim::{finalize_p2wpkh_psbt, SimChain, SimWallet};

/// Boxed `Send` future returned by [`BitcoinBackend`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by Bitcoin backends.
#[derive(Debug, thiserror::Error)]
pub enum BtcError {
    #[error("invalid RPC URL: {0}")]
    InvalidUrl(String),

    #[error("HTTP transport error: {0}")]
    Http(reqwest::Error),

    #[error("Bitcoin Core RPC error {code}: {message}")]
    Rpc { code: i64, message: String },

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),

    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("Bitcoin consensus encoding error: {0}")]
    Consensus(String),

    #[error("Bitcoin address error: {0}")]
    Address(String),

    #[error("PSBT error: {0}")]
    Psbt(String),

    #[error("signing error: {0}")]
    Signing(String),

    #[error("transaction verification failed: {0}")]
    Verification(String),

    #[error("double spend of outpoint {0}")]
    DoubleSpend(OutPoint),

    #[error("missing UTXO {0}")]
    MissingUtxo(OutPoint),

    #[error("invalid block height {height} (chain tip is {tip})")]
    InvalidBlockHeight { height: u32, tip: u32 },

    #[error("checkpoint error: {0}")]
    Checkpoint(String),

    #[error("{0}")]
    Other(String),
}

/// An unspent transaction output owned by a wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletUtxo {
    pub outpoint: OutPoint,
    pub amount_sat: u64,
    pub script_pubkey: ScriptBuf,
    pub confirmations: u32,
    #[serde(default, with = "opt_compressed_pubkey")]
    pub pubkey: Option<CompressedPublicKey>,
}

mod opt_compressed_pubkey {
    use bitcoin::CompressedPublicKey;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::str::FromStr;

    pub fn serialize<S>(
        value: &Option<CompressedPublicKey>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(pk) => serializer.serialize_some(&pk.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<CompressedPublicKey>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(s) => CompressedPublicKey::from_str(&s)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

/// Best chain tip height and block hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTip {
    pub height: u32,
    pub hash: BlockHash,
}

/// Async interface to Bitcoin chain data and transaction broadcast
/// (Bitcoin Core RPC, Esplora, or [`SimChain`]).
pub trait ChainSource: Send + Sync {
    fn network(&self) -> Network;

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>>;

    fn get_txout(&self, outpoint: OutPoint) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>>;

    /// Returns the confirmed unspent output at `outpoint` (ignoring unconfirmed mempool spends).
    fn get_confirmed_txout(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        self.get_txout(outpoint)
    }

    fn broadcast(&self, tx: &Transaction) -> BoxFuture<'_, Result<Txid, BtcError>>;

    fn checkpoint(&self, height: u32) -> BoxFuture<'_, Result<Checkpoint, BtcError>>;

    /// Estimates a conservative confirmation feerate in sat/vB (always >= 1) for `conf_target` blocks.
    fn estimate_feerate_sat_per_vb(&self, conf_target: u32)
        -> BoxFuture<'_, Result<u64, BtcError>>;
}

/// Async interface to a Bitcoin wallet capable of listing UTXOs, generating fresh addresses,
/// signing explicitly allowlisted PSBT inputs, and optionally exporting PoDLE secret keys.
pub trait BitcoinWallet: Send + Sync {
    fn list_unspent(&self, min_conf: u32) -> BoxFuture<'_, Result<Vec<WalletUtxo>, BtcError>>;

    fn fresh_address(&self) -> BoxFuture<'_, Result<Address, BtcError>>;

    /// Signs ONLY wallet-owned inputs in `psbt` whose outpoints appear in `inputs_to_sign`.
    ///
    /// Implementations MUST refuse (return [`BtcError::Signing`]) if the PSBT contains a
    /// wallet-owned input outside `inputs_to_sign` rather than silently signing unapproved inputs.
    fn sign_psbt_inputs(
        &self,
        psbt: &Psbt,
        inputs_to_sign: &[OutPoint],
    ) -> BoxFuture<'_, Result<Psbt, BtcError>>;

    fn secret_key_for_outpoint(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<[u8; 32]>>, BtcError>>;
}

/// Combined Bitcoin chain data source and wallet.
///
/// Automatically implemented for any type implementing both [`ChainSource`] and [`BitcoinWallet`],
/// or composed from separate implementations via [`SplitBackend`].
pub trait BitcoinBackend: ChainSource + BitcoinWallet {}

impl<T: ChainSource + BitcoinWallet> BitcoinBackend for T {}

/// Composes an independent [`ChainSource`] (e.g. Core RPC or Esplora) and [`BitcoinWallet`]
/// (e.g. BDK or [`SimWallet`]) into a single [`BitcoinBackend`].
#[derive(Clone, Debug)]
pub struct SplitBackend<C, W> {
    chain: C,
    wallet: W,
}

impl<C, W> SplitBackend<C, W> {
    pub fn new(chain: C, wallet: W) -> Self {
        Self { chain, wallet }
    }

    pub fn chain(&self) -> &C {
        &self.chain
    }

    pub fn wallet(&self) -> &W {
        &self.wallet
    }
}

impl<C: ChainSource, W: Send + Sync> ChainSource for SplitBackend<C, W> {
    fn network(&self) -> Network {
        self.chain.network()
    }

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>> {
        self.chain.tip()
    }

    fn get_txout(&self, outpoint: OutPoint) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        self.chain.get_txout(outpoint)
    }

    fn get_confirmed_txout(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        self.chain.get_confirmed_txout(outpoint)
    }

    fn broadcast(&self, tx: &Transaction) -> BoxFuture<'_, Result<Txid, BtcError>> {
        self.chain.broadcast(tx)
    }

    fn checkpoint(&self, height: u32) -> BoxFuture<'_, Result<Checkpoint, BtcError>> {
        self.chain.checkpoint(height)
    }

    fn estimate_feerate_sat_per_vb(
        &self,
        conf_target: u32,
    ) -> BoxFuture<'_, Result<u64, BtcError>> {
        self.chain.estimate_feerate_sat_per_vb(conf_target)
    }
}

impl<C: Send + Sync, W: BitcoinWallet> BitcoinWallet for SplitBackend<C, W> {
    fn list_unspent(&self, min_conf: u32) -> BoxFuture<'_, Result<Vec<WalletUtxo>, BtcError>> {
        self.wallet.list_unspent(min_conf)
    }

    fn fresh_address(&self) -> BoxFuture<'_, Result<Address, BtcError>> {
        self.wallet.fresh_address()
    }

    fn sign_psbt_inputs(
        &self,
        psbt: &Psbt,
        inputs_to_sign: &[OutPoint],
    ) -> BoxFuture<'_, Result<Psbt, BtcError>> {
        self.wallet.sign_psbt_inputs(psbt, inputs_to_sign)
    }

    fn secret_key_for_outpoint(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<[u8; 32]>>, BtcError>> {
        self.wallet.secret_key_for_outpoint(outpoint)
    }
}
