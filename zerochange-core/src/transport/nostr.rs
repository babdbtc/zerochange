//! Decentralized Nostr orderbook (`kind 38340`) and NIP-17 (NIP-44 + NIP-59 gift-wrapped)
//! P2P transport for ZeroChange Makers and Takers.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use licash_wallet::Transport;
use nostr::nips::nip59::{GiftWrapBuilder, UnwrappedGift};
use nostr::prelude::{
    EventBuilder, EventId, Filter, FinalizeEvent, FinalizeUnsignedEvent, Keys, Kind, PublicKey,
    SubscriptionId, Tag, Timestamp,
};
use nostr_sdk::prelude::{Client, ClientNotification, Proxy, RelayLimits, SignerAuthenticator};
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;
use zerochange_btc::BitcoinBackend;
use zerochange_proto::{
    AbortRequest, AbortResponse, FillRequest, MakerFillResponse, MakerOffer, SignRequest,
    SignResponse, SweepFinalizeRequest, SweepFinalizeResponse, SweepLockRequest, SweepLockResponse,
    NOSTR_OFFER_KIND,
};

use crate::maker::MakerService;
use crate::transport::{BoxFuture, MakerTransport, PeerOffer, RoundSession};
use crate::CoreError;

/// Nostr `#t` hashtag used to advertise and discover ZeroChange Maker offers.
pub const NOSTR_MAKER_TAG: &str = "zerochange-maker";

const MAX_GIFT_WRAP_BYTES: u32 = 512 * 1024;
const MAX_SEEN_EVENTS: usize = 8 * 1024;
const MAX_OFFER_EVENTS: usize = 500;
const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;
const MAX_CONCURRENT_NOSTR_RPCS: usize = 32;
const NOSTR_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Encrypted NIP-17 RPC request sent from a Taker to a Maker inside a NIP-59 gift wrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NostrRpcRequest {
    Fill {
        req_id: String,
        request: FillRequest,
    },
    Sign {
        req_id: String,
        request: SignRequest,
    },
    Abort {
        req_id: String,
        request: AbortRequest,
    },
    SweepLock {
        req_id: String,
        request: SweepLockRequest,
    },
    SweepFinalize {
        req_id: String,
        request: SweepFinalizeRequest,
    },
}

impl NostrRpcRequest {
    /// Returns the correlation identifier for this RPC request.
    pub fn req_id(&self) -> &str {
        match self {
            Self::Fill { req_id, .. }
            | Self::Sign { req_id, .. }
            | Self::Abort { req_id, .. }
            | Self::SweepLock { req_id, .. }
            | Self::SweepFinalize { req_id, .. } => req_id,
        }
    }
}

/// Encrypted NIP-17 RPC response sent from a Maker back to a Taker inside a NIP-59 gift wrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NostrRpcResponse {
    Fill {
        req_id: String,
        response: MakerFillResponse,
    },
    Sign {
        req_id: String,
        response: SignResponse,
    },
    Abort {
        req_id: String,
        response: AbortResponse,
    },
    SweepLock {
        req_id: String,
        response: SweepLockResponse,
    },
    SweepFinalize {
        req_id: String,
        response: SweepFinalizeResponse,
    },
    Error {
        req_id: String,
        status: u16,
        message: String,
    },
}

impl NostrRpcResponse {
    /// Returns the correlation identifier matching the originating [`NostrRpcRequest`].
    pub fn req_id(&self) -> &str {
        match self {
            Self::Fill { req_id, .. }
            | Self::Sign { req_id, .. }
            | Self::Abort { req_id, .. }
            | Self::SweepLock { req_id, .. }
            | Self::SweepFinalize { req_id, .. }
            | Self::Error { req_id, .. } => req_id,
        }
    }
}

/// Builds and connects a [`nostr_sdk::Client`] configured with GiftWrap size limits,
/// optional NIP-42 authentication keys, and optional SOCKS5 proxy routing.
pub async fn build_nostr_client(
    keys: Option<&Keys>,
    relays: &[String],
    socks5_proxy: Option<SocketAddr>,
    connect_timeout: Duration,
) -> Result<Client, CoreError> {
    if relays.is_empty() {
        return Err(CoreError::Validation(
            "at least one Nostr relay URL is required".into(),
        ));
    }

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut limits = RelayLimits::default();
    limits.events = limits
        .events
        .set_max_size_per_kind(Kind::GiftWrap, Some(MAX_GIFT_WRAP_BYTES));

    let mut builder = Client::builder().relay_limits(limits);
    if let Some(addr) = socks5_proxy {
        builder = builder.proxy(Proxy::all(addr));
    }
    if let Some(keys) = keys {
        builder = builder.authenticator(SignerAuthenticator::new(keys.clone()));
    }

    let client = builder.build();
    for url in relays {
        client
            .add_relay(url.as_str())
            .await
            .map_err(|e| CoreError::Nostr(format!("failed to add relay '{url}': {e}")))?;
    }

    client.connect().and_wait(connect_timeout).await;
    Ok(client)
}

/// A verified Maker offer discovered from Nostr `kind 38340` orderbook events.
#[derive(Debug, Clone)]
pub struct DiscoveredMaker {
    pub pubkey: PublicKey,
    pub offer: MakerOffer,
    pub created_at: u64,
}

/// Queries connected Nostr relays for unexpired, signature-verified `kind 38340`
/// ZeroChange Maker offers, optionally filtered by `hub_url` and `network`,
/// deduplicated by `(pubkey, normalized_hub)` keeping the newest `created_at`.
pub async fn discover_makers(
    client: &Client,
    hub_url: Option<&str>,
    network: Option<&str>,
    timeout: Duration,
) -> Result<Vec<DiscoveredMaker>, CoreError> {
    let filter = Filter::new()
        .kind(Kind::Custom(NOSTR_OFFER_KIND))
        .hashtag(NOSTR_MAKER_TAG)
        .limit(MAX_OFFER_EVENTS);

    let events = client
        .fetch_events(filter)
        .timeout(timeout)
        .await
        .map_err(|e| CoreError::Nostr(format!("failed to fetch maker offers from relays: {e}")))?;

    let now = Timestamp::now();
    let target_hub = hub_url.map(|h| h.trim_end_matches('/'));
    let target_network = network.map(str::trim);

    let mut dedup: HashMap<(PublicKey, String), DiscoveredMaker> = HashMap::new();

    for event in events {
        if event.kind != Kind::Custom(NOSTR_OFFER_KIND) {
            continue;
        }
        if event.is_expired_at(now) || event.verify().is_err() {
            continue;
        }

        let Ok(offer) = serde_json::from_str::<MakerOffer>(&event.content) else {
            continue;
        };

        let normalized_hub = offer.hub.trim_end_matches('/').to_string();
        if let Some(hub) = target_hub {
            if normalized_hub != hub {
                continue;
            }
        }
        if let Some(net) = target_network {
            if !offer.network.eq_ignore_ascii_case(net) {
                continue;
            }
        }

        let created_at = event.created_at.as_secs();
        let key = (event.pubkey, normalized_hub);
        if dedup
            .get(&key)
            .is_none_or(|existing| created_at > existing.created_at)
        {
            dedup.insert(
                key,
                DiscoveredMaker {
                    pubkey: event.pubkey,
                    offer,
                    created_at,
                },
            );
        }
    }

    let mut found: Vec<DiscoveredMaker> = dedup.into_values().collect();
    found.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.pubkey.cmp(&b.pubkey))
    });
    Ok(found)
}

/// Nostr-backed ZeroChange Maker node that advertises its `kind 38340` offer and serves
/// `fill`, `sign`, and `abort` RPCs over NIP-17 (NIP-44 + NIP-59) gift-wrapped messages.
pub struct NostrMakerNode<T: Transport + 'static, B: BitcoinBackend + 'static> {
    maker: Arc<MakerService<T, B>>,
    keys: Keys,
    client: Client,
}

impl<T: Transport + 'static, B: BitcoinBackend + 'static> NostrMakerNode<T, B> {
    /// Creates a new [`NostrMakerNode`] wrapping an initialized [`MakerService`], Nostr
    /// [`Keys`], and connected [`Client`].
    pub fn new(maker: Arc<MakerService<T, B>>, keys: Keys, client: Client) -> Self {
        Self {
            maker,
            keys,
            client,
        }
    }

    /// Returns this Maker's Nostr public key.
    pub fn pubkey(&self) -> PublicKey {
        self.keys.public_key()
    }

    /// Returns a reference to the underlying [`MakerService`].
    pub fn maker(&self) -> &Arc<MakerService<T, B>> {
        &self.maker
    }

    /// Returns a reference to the connected Nostr [`Client`].
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Signs and publishes a fresh addressable `kind 38340` Maker offer event with a NIP-40
    /// expiration `ttl_secs` seconds in the future.
    pub async fn publish_offer(&self, ttl_secs: u64) -> Result<EventId, CoreError> {
        let offer = self.maker.offer();
        let content = serde_json::to_string(&offer)?;
        let at = Timestamp::now();
        let tags = [
            Tag::identifier(offer.hub.clone()),
            Tag::hashtag(NOSTR_MAKER_TAG),
            Tag::custom("network", [offer.network.clone()]),
            Tag::custom("hub", [offer.hub.clone()]),
            Tag::expiration(at + Duration::from_secs(ttl_secs)),
        ];

        let event = EventBuilder::new(Kind::Custom(NOSTR_OFFER_KIND), content)
            .tags(tags)
            .custom_created_at(at)
            .finalize(&self.keys)
            .map_err(|e| CoreError::Nostr(format!("failed to sign offer event: {e}")))?;

        let output = self
            .client
            .send_event(&event)
            .await
            .map_err(|e| CoreError::Nostr(format!("failed to publish offer event: {e}")))?;
        if output.success.is_empty() {
            return Err(CoreError::Nostr(
                "no Nostr relay accepted the maker offer event".into(),
            ));
        }

        Ok(event.id)
    }

    /// Runs the Maker's Nostr subscription and periodic offer republish loop until `shutdown`
    /// transitions to `true` (or its sender is dropped).
    pub async fn run_loop(
        self: Arc<Self>,
        offer_ttl_secs: u64,
        republish_secs: u64,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        if *shutdown.borrow() {
            return Ok(());
        }

        let started_at = Timestamp::now().as_secs();
        let min_rumor_ts = started_at.saturating_sub(CLOCK_SKEW_TOLERANCE_SECS);

        // Subscribe to incoming GiftWraps BEFORE publishing our offer so no request is missed.
        // Do NOT pass `.since(...)` because NIP-59 randomizes outer GiftWrap created_at up to ~2 days in the past.
        let mut notifications = self.client.notifications();
        let filter = Filter::new()
            .kind(Kind::GiftWrap)
            .pubkey(self.keys.public_key());
        let sub_id = self
            .client
            .subscribe(filter)
            .await
            .map_err(|e| CoreError::Nostr(format!("failed to subscribe to gift wraps: {e}")))?
            .value;

        self.publish_offer(offer_ttl_secs).await?;

        let mut republish_tick = tokio::time::interval(Duration::from_secs(republish_secs.max(1)));
        republish_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick since we just published above.
        republish_tick.tick().await;

        let mut seen = SeenEvents::default();
        let rpc_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_NOSTR_RPCS));
        let mut in_flight_rpcs: JoinSet<()> = JoinSet::new();

        if !*shutdown.borrow() {
            loop {
                // Reap completed RPC tasks opportunistically so `JoinSet` stays bounded.
                while in_flight_rpcs.try_join_next().is_some() {}

                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = republish_tick.tick() => {
                        if let Err(err) = self.publish_offer(offer_ttl_secs).await {
                            tracing::warn!(
                                maker_id = %self.maker.config().maker_id,
                                %err,
                                "failed to republish Nostr maker offer"
                            );
                        }
                    }
                    maybe_notification = notifications.next() => {
                        let Some(notification) = maybe_notification else {
                            break;
                        };
                        let ClientNotification::Event { event, .. } = notification else {
                            continue;
                        };
                        if event.kind != Kind::GiftWrap || seen.contains(&event.id) {
                            continue;
                        }
                        seen.insert(event.id);

                        let Ok(permit) = Arc::clone(&rpc_semaphore).try_acquire_owned() else {
                            tracing::warn!(
                                maker_id = %self.maker.config().maker_id,
                                "dropping NIP-17 gift wrap: concurrent RPC limit reached"
                            );
                            continue;
                        };

                        let node = Arc::clone(&self);
                        in_flight_rpcs.spawn(async move {
                            let _permit = permit;
                            let keys = node.keys.clone();
                            let unwrap_res = tokio::task::spawn_blocking(move || {
                                UnwrappedGift::from_gift_wrap(&keys, &event)
                            })
                            .await;
                            let Ok(Ok(gift)) = unwrap_res else {
                                return;
                            };
                            if gift.rumor.kind != Kind::PrivateDirectMessage {
                                return;
                            }
                            if gift.rumor.created_at.as_secs() < min_rumor_ts {
                                return;
                            }

                            let Ok(rpc_req) = serde_json::from_str::<NostrRpcRequest>(&gift.rumor.content) else {
                                tracing::debug!(
                                    maker_id = %node.maker.config().maker_id,
                                    sender = %gift.sender,
                                    "ignoring non-RPC NIP-17 message"
                                );
                                return;
                            };

                            let sender = gift.sender;
                            let rpc_resp = node.dispatch_rpc(rpc_req).await;
                            if let Err(err) = send_gift_wrap(&node.client, &node.keys, sender, &rpc_resp).await {
                                tracing::warn!(
                                    maker_id = %node.maker.config().maker_id,
                                    recipient = %sender,
                                    req_id = %rpc_resp.req_id(),
                                    %err,
                                    "failed to send NIP-17 RPC response"
                                );
                            }
                        });
                    }
                }
            }
        }

        let _ = self.client.unsubscribe(&sub_id).await;
        // Drain in-flight RPCs up to a bounded grace timeout before exiting.
        let _ = tokio::time::timeout(NOSTR_SHUTDOWN_DRAIN_TIMEOUT, async {
            while in_flight_rpcs.join_next().await.is_some() {}
        })
        .await;
        in_flight_rpcs.abort_all();
        Ok(())
    }

    async fn dispatch_rpc(&self, rpc_req: NostrRpcRequest) -> NostrRpcResponse {
        match rpc_req {
            NostrRpcRequest::Fill { req_id, request } => {
                match self.maker.handle_fill_request(request).await {
                    Ok(response) => NostrRpcResponse::Fill { req_id, response },
                    Err(reject) => NostrRpcResponse::Error {
                        req_id,
                        status: reject.status,
                        message: reject.message,
                    },
                }
            }
            NostrRpcRequest::Sign { req_id, request } => {
                match self.maker.handle_sign_request(request).await {
                    Ok(response) => NostrRpcResponse::Sign { req_id, response },
                    Err(reject) => NostrRpcResponse::Error {
                        req_id,
                        status: reject.status,
                        message: reject.message,
                    },
                }
            }
            NostrRpcRequest::Abort { req_id, request } => {
                match self.maker.handle_abort_request(request) {
                    Ok(response) => NostrRpcResponse::Abort { req_id, response },
                    Err(reject) => NostrRpcResponse::Error {
                        req_id,
                        status: reject.status,
                        message: reject.message,
                    },
                }
            }
            NostrRpcRequest::SweepLock { req_id, request } => {
                match self.maker.handle_sweep_lock_request(request).await {
                    Ok(response) => NostrRpcResponse::SweepLock { req_id, response },
                    Err(reject) => NostrRpcResponse::Error {
                        req_id,
                        status: reject.status,
                        message: reject.message,
                    },
                }
            }
            NostrRpcRequest::SweepFinalize { req_id, request } => {
                match self.maker.handle_sweep_finalize_request(request).await {
                    Ok(response) => NostrRpcResponse::SweepFinalize { req_id, response },
                    Err(reject) => NostrRpcResponse::Error {
                        req_id,
                        status: reject.status,
                        message: reject.message,
                    },
                }
            }
        }
    }
}

/// Nostr (`kind 38340` orderbook + NIP-17 gift-wrapped RPC) implementation of [`MakerTransport`].
#[derive(Clone)]
pub struct NostrTransport {
    client: Client,
    maker_pubkeys: Vec<PublicKey>,
    discovery_timeout: Duration,
    rpc_timeout: Duration,
}

impl NostrTransport {
    pub fn new(
        client: Client,
        maker_pubkeys: Vec<PublicKey>,
        discovery_timeout: Duration,
        rpc_timeout: Duration,
    ) -> Self {
        Self {
            client,
            maker_pubkeys,
            discovery_timeout,
            rpc_timeout,
        }
    }

    pub fn client(&self) -> &Client {
        &self.client
    }
}

impl MakerTransport for NostrTransport {
    type Peer = PublicKey;
    type Session = NostrRpcSession;

    fn discover_offers(
        &self,
        hub_url: Option<&str>,
        network: Option<&str>,
    ) -> BoxFuture<'_, Result<Vec<PeerOffer<PublicKey>>, CoreError>> {
        let client = self.client.clone();
        let hub_url = hub_url.map(str::to_string);
        let network = network.map(str::to_string);
        let allowlist = self.maker_pubkeys.clone();
        let timeout = self.discovery_timeout;

        Box::pin(async move {
            let discovered =
                discover_makers(&client, hub_url.as_deref(), network.as_deref(), timeout).await?;
            Ok(discovered
                .into_iter()
                .filter(|m| allowlist.is_empty() || allowlist.contains(&m.pubkey))
                .map(|m| PeerOffer {
                    peer: m.pubkey,
                    offer: m.offer,
                    created_at: Some(m.created_at),
                })
                .collect())
        })
    }

    fn start_session(&self) -> BoxFuture<'_, Result<Self::Session, CoreError>> {
        let client = self.client.clone();
        let rpc_timeout = self.rpc_timeout;
        Box::pin(async move { NostrRpcSession::start(client, rpc_timeout).await })
    }
}

type PendingMap = Arc<Mutex<HashMap<(PublicKey, String), oneshot::Sender<NostrRpcResponse>>>>;

/// Ephemeral per-round Nostr NIP-17 RPC session with a fresh keypair and background demuxer.
pub struct NostrRpcSession {
    client: Client,
    keys: Keys,
    rpc_timeout: Duration,
    pending: PendingMap,
    lifecycle: Mutex<Option<(SubscriptionId, JoinHandle<()>)>>,
}

impl Drop for NostrRpcSession {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.lifecycle.lock() {
            if let Some((_, handle)) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl NostrRpcSession {
    async fn start(client: Client, rpc_timeout: Duration) -> Result<Self, CoreError> {
        let keys = Keys::generate();
        let my_pubkey = keys.public_key();
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));

        // Subscribe BEFORE sending any requests so replies are never missed.
        // Do NOT put `.since(...)` on GiftWrap filters because NIP-59 randomizes created_at.
        let mut notifications = client.notifications();
        let filter = Filter::new().kind(Kind::GiftWrap).pubkey(my_pubkey);
        let sub_id = client
            .subscribe(filter)
            .await
            .map_err(|e| CoreError::Nostr(format!("failed to subscribe to taker gift wraps: {e}")))?
            .value;

        let demux_keys = keys.clone();
        let demux_pending = Arc::clone(&pending);
        let demux_task = tokio::spawn(async move {
            let mut seen = SeenEvents::default();
            while let Some(notification) = notifications.next().await {
                let ClientNotification::Event { event, .. } = notification else {
                    continue;
                };
                if event.kind != Kind::GiftWrap || seen.contains(&event.id) {
                    continue;
                }
                seen.insert(event.id);

                let keys = demux_keys.clone();
                let unwrap_res = tokio::task::spawn_blocking(move || {
                    UnwrappedGift::from_gift_wrap(&keys, &event)
                })
                .await;
                let Ok(Ok(gift)) = unwrap_res else {
                    continue;
                };
                if gift.rumor.kind != Kind::PrivateDirectMessage {
                    continue;
                }
                let Ok(resp) = serde_json::from_str::<NostrRpcResponse>(&gift.rumor.content) else {
                    continue;
                };

                let key = (gift.sender, resp.req_id().to_string());
                let tx = demux_pending
                    .lock()
                    .ok()
                    .and_then(|mut map| map.remove(&key));
                if let Some(tx) = tx {
                    let _ = tx.send(resp);
                }
            }
        });

        Ok(Self {
            client,
            keys,
            rpc_timeout,
            pending,
            lifecycle: Mutex::new(Some((sub_id, demux_task))),
        })
    }

    async fn call(
        &self,
        recipient: PublicKey,
        req: NostrRpcRequest,
    ) -> Result<NostrRpcResponse, CoreError> {
        struct PendingGuard {
            pending: PendingMap,
            key: (PublicKey, String),
        }
        impl Drop for PendingGuard {
            fn drop(&mut self) {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&self.key);
                }
            }
        }

        let req_id = req.req_id().to_string();
        let key = (recipient, req_id);
        let (tx, rx) = oneshot::channel();

        {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| CoreError::Nostr("NostrRpcSession pending lock poisoned".into()))?;
            pending.insert(key.clone(), tx);
        }
        let _guard = PendingGuard {
            pending: Arc::clone(&self.pending),
            key,
        };

        send_gift_wrap(&self.client, &self.keys, recipient, &req).await?;

        match tokio::time::timeout(self.rpc_timeout, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(CoreError::Nostr(format!(
                "Nostr RPC demuxer closed while waiting for {}",
                recipient.to_hex()
            ))),
            Err(_) => Err(CoreError::MakerError {
                url: recipient.to_hex(),
                status: None,
                message: format!("NIP-17 RPC timed out after {}s", self.rpc_timeout.as_secs()),
            }),
        }
    }

    fn call_typed<T: Send + 'static>(
        &self,
        peer: &PublicKey,
        label: &'static str,
        build_req: impl FnOnce(String) -> NostrRpcRequest + Send + 'static,
        extract: impl FnOnce(NostrRpcResponse) -> Result<T, Box<NostrRpcResponse>> + Send + 'static,
    ) -> BoxFuture<'_, Result<T, CoreError>> {
        let recipient = *peer;
        Box::pin(async move {
            let req_id = Uuid::new_v4().to_string();
            let resp = self.call(recipient, build_req(req_id)).await?;
            match extract(resp) {
                Ok(val) => Ok(val),
                Err(boxed) => match *boxed {
                    NostrRpcResponse::Error {
                        status, message, ..
                    } => Err(CoreError::MakerError {
                        url: recipient.to_hex(),
                        status: Some(status),
                        message,
                    }),
                    other => Err(CoreError::MakerError {
                        url: recipient.to_hex(),
                        status: None,
                        message: format!(
                            "unexpected NIP-17 response to {label} request: {other:?}"
                        ),
                    }),
                },
            }
        })
    }
}

impl RoundSession for NostrRpcSession {
    type Peer = PublicKey;

    fn fill(
        &self,
        peer: &PublicKey,
        req: &FillRequest,
    ) -> BoxFuture<'_, Result<MakerFillResponse, CoreError>> {
        let request = req.clone();
        self.call_typed(
            peer,
            "fill",
            move |req_id| NostrRpcRequest::Fill { req_id, request },
            |resp| match resp {
                NostrRpcResponse::Fill { response, .. } => Ok(response),
                other => Err(Box::new(other)),
            },
        )
    }

    fn sign(
        &self,
        peer: &PublicKey,
        req: &SignRequest,
    ) -> BoxFuture<'_, Result<SignResponse, CoreError>> {
        let request = req.clone();
        self.call_typed(
            peer,
            "sign",
            move |req_id| NostrRpcRequest::Sign { req_id, request },
            |resp| match resp {
                NostrRpcResponse::Sign { response, .. } => Ok(response),
                other => Err(Box::new(other)),
            },
        )
    }

    fn abort(
        &self,
        peer: &PublicKey,
        req: &AbortRequest,
    ) -> BoxFuture<'_, Result<AbortResponse, CoreError>> {
        // Send abort gift-wrap without waiting for a Maker reply so aborting an offline/flaky
        // peer never blocks emergency conflict-tx broadcast for `rpc_timeout`.
        let recipient = *peer;
        let rpc_req = NostrRpcRequest::Abort {
            req_id: Uuid::new_v4().to_string(),
            request: req.clone(),
        };
        Box::pin(async move {
            send_gift_wrap(&self.client, &self.keys, recipient, &rpc_req).await?;
            Ok(AbortResponse { released: true })
        })
    }

    fn sweep_lock(
        &self,
        peer: &PublicKey,
        req: &SweepLockRequest,
    ) -> BoxFuture<'_, Result<SweepLockResponse, CoreError>> {
        let request = req.clone();
        self.call_typed(
            peer,
            "sweep_lock",
            move |req_id| NostrRpcRequest::SweepLock { req_id, request },
            |resp| match resp {
                NostrRpcResponse::SweepLock { response, .. } => Ok(response),
                other => Err(Box::new(other)),
            },
        )
    }

    fn sweep_finalize(
        &self,
        peer: &PublicKey,
        req: &SweepFinalizeRequest,
    ) -> BoxFuture<'_, Result<SweepFinalizeResponse, CoreError>> {
        let request = req.clone();
        self.call_typed(
            peer,
            "sweep_finalize",
            move |req_id| NostrRpcRequest::SweepFinalize { req_id, request },
            |resp| match resp {
                NostrRpcResponse::SweepFinalize { response, .. } => Ok(response),
                other => Err(Box::new(other)),
            },
        )
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        let taken = self.lifecycle.lock().ok().and_then(|mut g| g.take());
        Box::pin(async move {
            if let Some((sub_id, handle)) = taken {
                handle.abort();
                let _ = self.client.unsubscribe(&sub_id).await;
            }
        })
    }
}

async fn send_gift_wrap<P: Serialize>(
    client: &Client,
    sender_keys: &Keys,
    recipient: PublicKey,
    payload: &P,
) -> Result<EventId, CoreError> {
    let payload_json = serde_json::to_string(payload)?;
    let keys = sender_keys.clone();
    let wrap = tokio::task::spawn_blocking(move || {
        let rumor = EventBuilder::new(Kind::PrivateDirectMessage, payload_json)
            .finalize_unsigned(keys.public_key());
        GiftWrapBuilder::new(recipient, rumor)
            .finalize(&keys)
            .map_err(|e| CoreError::Nostr(format!("failed to build NIP-59 gift wrap: {e}")))
    })
    .await
    .map_err(|e| CoreError::Nostr(format!("NIP-59 gift-wrap task failed: {e}")))??;

    let output = client
        .send_event(&wrap)
        .await
        .map_err(|e| CoreError::Nostr(format!("failed to send NIP-59 gift wrap: {e}")))?;
    if output.success.is_empty() {
        return Err(CoreError::Nostr(
            "no Nostr relay accepted the NIP-59 gift wrap".into(),
        ));
    }
    Ok(wrap.id)
}

#[derive(Default)]
struct SeenEvents {
    newer: HashSet<EventId>,
    older: HashSet<EventId>,
}

impl SeenEvents {
    fn contains(&self, id: &EventId) -> bool {
        self.newer.contains(id) || self.older.contains(id)
    }

    fn insert(&mut self, id: EventId) {
        if self.newer.len() >= MAX_SEEN_EVENTS / 2 {
            self.older = std::mem::take(&mut self.newer);
        }
        self.newer.insert(id);
    }
}
