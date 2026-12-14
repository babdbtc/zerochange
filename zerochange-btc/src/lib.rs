//! Bitcoin backend trait, Bitcoin Core RPC client, and in-memory regtest simulator.

pub mod rpc;
pub mod sim;

use std::future::Future;
use std::pin::Pin;

use bitcoin::{Address, BlockHash, CompressedPublicKey, Network, OutPoint, Psbt, ScriptBuf, Transaction, TxOut, Txid};
use licash::chain::Checkpoint;
use serde::{Deserialize, Serialize};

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
    Http(#[from] reqwest::Error),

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

/// Async interface to a Bitcoin wallet + chain node (Core RPC or simulator).
pub trait BitcoinBackend: Send + Sync {
    fn network(&self) -> Network;

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>>;

    fn list_unspent(&self, min_conf: u32) -> BoxFuture<'_, Result<Vec<WalletUtxo>, BtcError>>;

    fn fresh_address(&self) -> BoxFuture<'_, Result<Address, BtcError>>;

    fn get_txout(&self, outpoint: OutPoint) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>>;

    fn sign_psbt(&self, psbt: &Psbt) -> BoxFuture<'_, Result<Psbt, BtcError>>;

    fn broadcast(&self, tx: &Transaction) -> BoxFuture<'_, Result<Txid, BtcError>>;

    fn checkpoint(&self, height: u32) -> BoxFuture<'_, Result<Checkpoint, BtcError>>;

    fn secret_key_for_outpoint(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<[u8; 32]>, BtcError>>;
}
