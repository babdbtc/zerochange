//! ZeroChange Maker daemon and Taker CoinJoin orchestrator over LiCash `tx-lock`s.

mod db_util;
pub mod maker;
pub mod taker;
pub mod transport;
mod tx_util;

use thiserror::Error;
use zerochange_btc::BtcError;
use zerochange_proto::ProtoError;

pub use maker::{
    HeadroomContext, HeadroomProvider, MakerConfig, MakerReject, MakerService, OutgoingSweepAction,
    OutgoingSweepRecord, OutgoingSweepState, OutgoingSweepUpdate, StaticCapHeadroom,
};
pub use taker::{
    CoinJoinOutcome, PayJoinConfig, PayJoinDirectionPreference, PayJoinOutcome,
    PersistedTakerRound, RecoveredRound, RecoveryAction, RoundConfig, TakerClient, TakerRoundState,
    TakerStore,
};
pub use transport::http::{maker_router, HttpRoundSession, HttpTransport, DEFAULT_HTTP_TIMEOUT};
pub use transport::nostr::{
    build_nostr_client, discover_makers, DiscoveredMaker, NostrMakerNode, NostrRpcRequest,
    NostrRpcResponse, NostrRpcSession, NostrTransport, NOSTR_MAKER_TAG,
};
pub use transport::{MakerTransport, PeerOffer, RoundSession};

/// Unified error type returned by ZeroChange Maker and Taker core operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),

    #[error("bitcoin backend error: {0}")]
    Btc(#[from] BtcError),

    #[error("licash wallet error: {0}")]
    Wallet(#[from] licash_wallet::Error),

    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),

    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Nostr transport error: {0}")]
    Nostr(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),

    #[error("invalid bitcoin address: {0}")]
    Address(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("insufficient liquidity: {0}")]
    InsufficientLiquidity(String),

    #[error("insufficient compatible makers: found {found}, required at least {required}")]
    InsufficientMakers { found: usize, required: usize },

    #[error("maker {url} error (status {status:?}): {message}")]
    MakerError {
        url: String,
        status: Option<u16>,
        message: String,
    },

    #[error("{0}")]
    Other(String),
}
