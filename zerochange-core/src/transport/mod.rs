//! Unified P2P transport abstractions (`MakerTransport` / `RoundSession`) with
//! HTTP (`http`) and Nostr `kind 38340` + NIP-17 (`nostr`) implementations.

pub mod http;
pub mod nostr;

use std::fmt::Display;
use std::future::Future;
use std::pin::Pin;

use zerochange_proto::{
    AbortRequest, AbortResponse, FillRequest, MakerFillResponse, MakerOffer, SignRequest,
    SignResponse, SweepFinalizeRequest, SweepFinalizeResponse, SweepLockRequest, SweepLockResponse,
};

use crate::CoreError;

/// Boxed `Send` future returned by transport trait methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A Maker offer discovered from a [`MakerTransport`], tagged with its transport peer identity.
#[derive(Debug, Clone)]
pub struct PeerOffer<P> {
    pub peer: P,
    pub offer: MakerOffer,
    pub created_at: Option<u64>,
}

/// Per-round P2P RPC session between a Taker and one or more Makers.
///
/// For HTTP this is stateless; for Nostr NIP-17 this owns the fresh ephemeral per-round keypair,
/// relay subscription, and background response demuxer.
pub trait RoundSession: Send + Sync {
    type Peer: Clone + Eq + Ord + Send + Sync + Display + 'static;

    fn fill(
        &self,
        peer: &Self::Peer,
        req: &FillRequest,
    ) -> BoxFuture<'_, Result<MakerFillResponse, CoreError>>;

    fn sign(
        &self,
        peer: &Self::Peer,
        req: &SignRequest,
    ) -> BoxFuture<'_, Result<SignResponse, CoreError>>;

    /// Best-effort pre-sign abort notice asking `peer` to release reserved UTXOs.
    fn abort(
        &self,
        peer: &Self::Peer,
        req: &AbortRequest,
    ) -> BoxFuture<'_, Result<AbortResponse, CoreError>>;

    /// Change-Sweep step 2: sends the unsigned 2-output PayJoin PSBT so `peer` can create an
    /// outgoing LiCash `tx-lock` paying the Taker.
    fn sweep_lock(
        &self,
        peer: &Self::Peer,
        req: &SweepLockRequest,
    ) -> BoxFuture<'_, Result<SweepLockResponse, CoreError>>;

    /// Change-Sweep step 3: sends the Taker-signed partial PSBT so `peer` can counter-sign,
    /// finalize, and broadcast the PayJoin transaction.
    fn sweep_finalize(
        &self,
        peer: &Self::Peer,
        req: &SweepFinalizeRequest,
    ) -> BoxFuture<'_, Result<SweepFinalizeResponse, CoreError>>;

    /// Releases any session resources (e.g. unsubscribing ephemeral Nostr relay filters).
    fn close(&self) -> BoxFuture<'_, ()>;
}

/// Peer-to-peer Maker discovery and per-round session factory.
pub trait MakerTransport: Send + Sync {
    type Peer: Clone + Eq + Ord + Send + Sync + Display + 'static;
    type Session: RoundSession<Peer = Self::Peer> + 'static;

    /// Discovers Maker offers, optionally filtered by `hub_url` and `network`.
    fn discover_offers(
        &self,
        hub_url: Option<&str>,
        network: Option<&str>,
    ) -> BoxFuture<'_, Result<Vec<PeerOffer<Self::Peer>>, CoreError>>;

    /// Starts a fresh per-round [`RoundSession`].
    fn start_session(&self) -> BoxFuture<'_, Result<Self::Session, CoreError>>;
}
