//! Decentralized Nostr orderbook (`kind 38340`) and NIP-17 (NIP-44 + NIP-59 gift-wrapped)
//! P2P transport for ZeroChange Makers and Takers.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::{Address, OutPoint, Psbt};
use futures_util::StreamExt;
use licash_wallet::{Transport, TxLockTerms};
use nostr::nips::nip59::{GiftWrapBuilder, UnwrappedGift};
use nostr::prelude::{
    EventBuilder, EventId, Filter, FinalizeEvent, FinalizeUnsignedEvent, Keys, Kind, PublicKey,
    SubscriptionId, Tag, Timestamp,
};
use nostr_sdk::prelude::{Client, ClientNotification, Proxy, RelayLimits, SignerAuthenticator};
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;
use zerochange_btc::{BitcoinBackend, WalletUtxo};
use zerochange_proto::{
    build_changeless_coinjoin, merge_and_finalize_p2wpkh_psbt, psbt_to_base64, AbortRequest,
    AbortResponse, FillRequest, MakerContribution, MakerFillResponse, MakerOffer, PodleProof,
    RoundMode, SignRequest, SignResponse, TakerContribution, UtxoRef, DUST_LIMIT_SAT,
    MAX_MAKERS_PER_ROUND, NOSTR_OFFER_KIND,
};

use crate::maker::MakerService;
use crate::taker::{
    validate_fill_response, validate_sign_response, wallet_utxo_to_ref, CoinJoinOutcome,
    TakerClient,
};
use crate::CoreError;

/// Nostr `#t` hashtag used to advertise and discover ZeroChange Maker offers.
pub const NOSTR_MAKER_TAG: &str = "zerochange-maker";

const MAX_GIFT_WRAP_BYTES: u32 = 512 * 1024;
const MAX_SEEN_EVENTS: usize = 8 * 1024;
const MAX_OFFER_EVENTS: usize = 500;
const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;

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
}

impl NostrRpcRequest {
    /// Returns the correlation identifier for this RPC request.
    pub fn req_id(&self) -> &str {
        match self {
            Self::Fill { req_id, .. }
            | Self::Sign { req_id, .. }
            | Self::Abort { req_id, .. } => req_id,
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

        if !*shutdown.borrow() {
            loop {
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

                        let Ok(gift) = UnwrappedGift::from_gift_wrap(&self.keys, &event) else {
                            continue;
                        };
                        if gift.rumor.kind != Kind::PrivateDirectMessage {
                            continue;
                        }
                        if gift.rumor.created_at.as_secs() < min_rumor_ts {
                            continue;
                        }

                        let Ok(rpc_req) = serde_json::from_str::<NostrRpcRequest>(&gift.rumor.content) else {
                            tracing::debug!(
                                maker_id = %self.maker.config().maker_id,
                                sender = %gift.sender,
                                "ignoring non-RPC NIP-17 message"
                            );
                            continue;
                        };

                        let node = Arc::clone(&self);
                        let sender = gift.sender;
                        tokio::spawn(async move {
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
        }
    }
}

/// Configuration for executing a ZeroChange round as Taker over Nostr (`kind 38340` + NIP-17).
#[derive(Debug, Clone)]
pub struct NostrTakerConfig {
    pub hub_url: String,
    pub mode: RoundMode,
    pub equal_sat: u64,
    pub miner_fee_sat: u64,
    pub conflict_fee_sat: u64,
    pub maker_pubkeys: Vec<PublicKey>,
    pub min_makers: usize,
    pub lock_expiry_blocks: u32,
    pub min_depth: u32,
    pub min_confirmations: u32,
    pub recipient_address: Option<Address>,
    pub discovery_timeout: Duration,
    pub rpc_timeout: Duration,
    pub skip_broadcast_for_test: bool,
}

impl<T: Transport, B: BitcoinBackend> TakerClient<T, B> {
    /// Executes a complete ZeroChange round over Nostr: discovers Makers from `kind 38340`
    /// offers, generates a fresh ephemeral keypair for this round, negotiates `fill`/`sign`/`abort`
    /// exclusively over NIP-17 (NIP-44 + NIP-59) gift wraps, funds the LiCash `tx-lock`,
    /// and broadcasts the final transaction (or conflict tx on abort).
    pub async fn run_round_nostr(
        &self,
        client: &Client,
        config: &NostrTakerConfig,
    ) -> Result<CoinJoinOutcome, CoreError> {
        if config.equal_sat < DUST_LIMIT_SAT {
            return Err(CoreError::Validation(format!(
                "equal_sat ({}) is below dust limit ({DUST_LIMIT_SAT})",
                config.equal_sat
            )));
        }
        if config.min_makers == 0 || config.min_makers > MAX_MAKERS_PER_ROUND {
            return Err(CoreError::Validation(format!(
                "min_makers must be in 1..={MAX_MAKERS_PER_ROUND}, got {}",
                config.min_makers
            )));
        }

        let round_id = Uuid::new_v4().to_string();
        let session = NostrRpcSession::start(client).await?;
        let outcome = self
            .run_round_nostr_with_session(client, config, &round_id, &session)
            .await;
        session.close(client).await;
        outcome
    }

    async fn run_round_nostr_with_session(
        &self,
        client: &Client,
        config: &NostrTakerConfig,
        round_id: &str,
        session: &NostrRpcSession,
    ) -> Result<CoinJoinOutcome, CoreError> {
        let target_hub = config.hub_url.trim_end_matches('/');
        let network_name = self.wallet.network().name();

        // 1. Discover and filter compatible Maker offers on Nostr, sorted by fee ascending.
        let mut compatible: Vec<DiscoveredMaker> = discover_makers(
            client,
            Some(&config.hub_url),
            Some(network_name),
            config.discovery_timeout,
        )
        .await?
        .into_iter()
        .filter(|m| config.maker_pubkeys.is_empty() || config.maker_pubkeys.contains(&m.pubkey))
        .filter(|m| {
            m.offer.hub.trim_end_matches('/') == target_hub
                && m.offer.modes.contains(&config.mode)
                && config.equal_sat >= m.offer.min_equal_sat
                && config.equal_sat <= m.offer.max_equal_sat
                && m.offer.max_ecash_change_sat > 0
        })
        .collect();

        compatible.sort_by(|a, b| {
            a.offer
                .fee_for(config.equal_sat)
                .cmp(&b.offer.fee_for(config.equal_sat))
                .then_with(|| a.offer.maker_id.cmp(&b.offer.maker_id))
                .then_with(|| a.pubkey.cmp(&b.pubkey))
        });

        if compatible.len() < config.min_makers {
            return Err(CoreError::InsufficientMakers {
                found: compatible.len(),
                required: config.min_makers,
            });
        }

        // 2. List Taker P2WPKH UTXOs and pick the primary UTXO for PoDLE + conflict capability.
        let mut utxos: Vec<WalletUtxo> = self
            .btc
            .list_unspent(config.min_confirmations)
            .await?
            .into_iter()
            .filter(|u| u.script_pubkey.is_p2wpkh())
            .collect();
        utxos.sort_by(|a, b| {
            b.amount_sat
                .cmp(&a.amount_sat)
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });

        let min_conflict_utxo = config.conflict_fee_sat.saturating_add(DUST_LIMIT_SAT);
        let first_idx = utxos
            .iter()
            .position(|u| u.amount_sat > min_conflict_utxo)
            .ok_or_else(|| {
                CoreError::InsufficientLiquidity(format!(
                    "no taker P2WPKH UTXO > conflict_fee + dust ({min_conflict_utxo} sat)"
                ))
            })?;
        let first_utxo = utxos.remove(first_idx);

        // 3. Create anti-snooping PoDLE proof if the Bitcoin backend can export the secret key;
        //    otherwise restrict to makers advertising `require_podle == false`.
        let podle = match self.btc.secret_key_for_outpoint(first_utxo.outpoint).await? {
            Some(sk) => Some(PodleProof::create(&sk, first_utxo.outpoint, round_id)?),
            None => {
                compatible.retain(|m| !m.offer.require_podle);
                if compatible.len() < config.min_makers {
                    return Err(CoreError::Validation(format!(
                        "Bitcoin backend cannot export secret keys for PoDLE (outpoint {}), and only {} of {} required compatible makers accept --no-podle",
                        first_utxo.outpoint,
                        compatible.len(),
                        config.min_makers
                    )));
                }
                None
            }
        };

        // 4. Send NIP-17 Fill requests concurrently to chosen Makers.
        let network = self.btc.network();
        let candidates: Vec<DiscoveredMaker> = compatible
            .into_iter()
            .take(MAX_MAKERS_PER_ROUND)
            .collect();
        let fill_req = FillRequest {
            round_id: round_id.to_string(),
            mode: config.mode,
            hub: config.hub_url.clone(),
            equal_sat: config.equal_sat,
            podle,
        };

        let mut fill_join_set = JoinSet::new();
        for (idx, candidate) in candidates.iter().enumerate() {
            let client = client.clone();
            let session_handle = session.handle();
            let pubkey = candidate.pubkey;
            let req = fill_req.clone();
            let rpc_timeout = config.rpc_timeout;
            fill_join_set.spawn(async move {
                let res = session_handle
                    .request_fill(&client, pubkey, req, rpc_timeout)
                    .await;
                (idx, res)
            });
        }

        let mut valid_fills: Vec<(usize, PublicKey, MakerContribution, String)> = Vec::new();
        let mut extra_aborts: Vec<(PublicKey, String)> = Vec::new();

        while let Some(joined) = fill_join_set.join_next().await {
            match joined {
                Ok((idx, Ok(resp))) => {
                    let candidate = &candidates[idx];
                    let pubkey_hex = candidate.pubkey.to_hex();
                    let abort_token = resp.abort_token.clone();
                    match validate_fill_response(
                        &pubkey_hex,
                        round_id,
                        config.equal_sat,
                        &candidate.offer,
                        resp,
                        network,
                    ) {
                        Ok(contrib) => {
                            valid_fills.push((idx, candidate.pubkey, contrib, abort_token));
                        }
                        Err(err) => {
                            tracing::warn!(
                                maker = %pubkey_hex,
                                %err,
                                "rejecting invalid Nostr maker fill response"
                            );
                            extra_aborts.push((candidate.pubkey, abort_token));
                        }
                    }
                }
                Ok((idx, Err(err))) => {
                    tracing::warn!(
                        maker = %candidates[idx].pubkey.to_hex(),
                        %err,
                        "Nostr maker fill request failed"
                    );
                }
                Err(join_err) => {
                    tracing::warn!(%join_err, "Nostr maker fill task failed");
                }
            }
        }

        if !extra_aborts.is_empty() {
            session
                .abort_makers(client, &extra_aborts, round_id, "invalid fill response")
                .await;
        }

        // Restore deterministic fee-ascending order.
        valid_fills.sort_by_key(|(idx, _, _, _)| *idx);

        // Keep PayJoin strictly bounded to `min_makers`, aborting any surplus fills.
        if config.mode == RoundMode::PayJoin && valid_fills.len() > config.min_makers {
            let surplus: Vec<(PublicKey, String)> = valid_fills
                .drain(config.min_makers..)
                .map(|(_, pk, _, tok)| (pk, tok))
                .collect();
            session
                .abort_makers(client, &surplus, round_id, "surplus payjoin fill")
                .await;
        }

        let filled: Vec<(PublicKey, MakerContribution, String)> = valid_fills
            .into_iter()
            .map(|(_, pk, contrib, tok)| (pk, contrib, tok))
            .collect();
        let filled_abort_targets: Vec<(PublicKey, String)> = filled
            .iter()
            .map(|(pk, _, tok)| (*pk, tok.clone()))
            .collect();

        if filled.len() < config.min_makers {
            session
                .abort_makers(
                    client,
                    &filled_abort_targets,
                    round_id,
                    "insufficient makers filled",
                )
                .await;
            return Err(CoreError::InsufficientMakers {
                found: filled.len(),
                required: config.min_makers,
            });
        }

        // Finish selecting Taker inputs now that Makers' excess is known.
        let sum_excess: u64 = filled
            .iter()
            .try_fold(0u64, |acc, (_, m, _)| acc.checked_add(m.excess_sat))
            .ok_or_else(|| CoreError::Validation("maker excess sum overflow".into()))?;
        let required_taker_side = config
            .equal_sat
            .checked_add(config.miner_fee_sat)
            .ok_or_else(|| CoreError::Validation("equal_sat + miner_fee_sat overflow".into()))?;

        let mut selected_taker = vec![first_utxo];
        let mut sum_taker_in = selected_taker[0].amount_sat;
        for utxo in utxos {
            if sum_taker_in.saturating_add(sum_excess) >= required_taker_side {
                break;
            }
            sum_taker_in = sum_taker_in.saturating_add(utxo.amount_sat);
            selected_taker.push(utxo);
        }

        if sum_taker_in.saturating_add(sum_excess) < required_taker_side {
            session
                .abort_makers(
                    client,
                    &filled_abort_targets,
                    round_id,
                    "insufficient taker liquidity",
                )
                .await;
            return Err(CoreError::InsufficientLiquidity(format!(
                "taker inputs ({sum_taker_in} sat) + maker excess ({sum_excess} sat) < required ({required_taker_side} sat)"
            )));
        }

        // 5. Build changeless CoinJoin PSBT.
        let taker_equal_address = match &config.recipient_address {
            Some(addr) => addr.clone(),
            None => match self.btc.fresh_address().await {
                Ok(addr) => addr,
                Err(err) => {
                    session
                        .abort_makers(
                            client,
                            &filled_abort_targets,
                            round_id,
                            "taker address error",
                        )
                        .await;
                    return Err(err.into());
                }
            },
        };
        let taker_change_address = match self.btc.fresh_address().await {
            Ok(addr) => addr,
            Err(err) => {
                session
                    .abort_makers(
                        client,
                        &filled_abort_targets,
                        round_id,
                        "taker change address error",
                    )
                    .await;
                return Err(err.into());
            }
        };

        let taker_inputs: Vec<UtxoRef> = selected_taker.iter().map(wallet_utxo_to_ref).collect();
        let taker_contrib = TakerContribution {
            inputs: taker_inputs.clone(),
            equal_address: taker_equal_address,
            change_address: taker_change_address.clone(),
        };
        let maker_contribs: Vec<MakerContribution> =
            filled.iter().map(|(_, c, _)| c.clone()).collect();

        let built = match build_changeless_coinjoin(
            config.mode,
            config.equal_sat,
            config.miner_fee_sat,
            &taker_contrib,
            &maker_contribs,
        ) {
            Ok(b) => b,
            Err(err) => {
                session
                    .abort_makers(
                        client,
                        &filled_abort_targets,
                        round_id,
                        "failed to build coinjoin PSBT",
                    )
                    .await;
                return Err(err.into());
            }
        };

        // 6. Refresh hub info and fund the LiCash tx-lock for all Makers atomically.
        let hub_info = match self.wallet.hub_info(&config.hub_url).await {
            Ok(info) => info,
            Err(err) => {
                session
                    .abort_makers(
                        client,
                        &filled_abort_targets,
                        round_id,
                        "hub info unavailable",
                    )
                    .await;
                return Err(err.into());
            }
        };
        let Some(locks) = hub_info.locks.as_ref() else {
            session
                .abort_makers(
                    client,
                    &filled_abort_targets,
                    round_id,
                    "hub does not support locks",
                )
                .await;
            return Err(CoreError::Validation(format!(
                "hub '{}' does not advertise chain lock terms",
                config.hub_url
            )));
        };

        let expiry = locks.height.saturating_add(config.lock_expiry_blocks);
        let depth = config.min_depth.max(locks.tx_depth());
        let terms = TxLockTerms {
            start: None,
            expiry: Some(expiry),
            depth: Some(config.min_depth),
        };

        let (lock, handovers) = match self
            .wallet
            .lock_tx(&config.hub_url, &built.payees, &built.unsigned_tx_bytes, terms)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                session
                    .abort_makers(
                        client,
                        &filled_abort_targets,
                        round_id,
                        "failed to create licash tx-lock",
                    )
                    .await;
                return Err(err.into());
            }
        };

        if handovers.len() != filled.len() {
            let reason = format!(
                "hub returned {} handovers for {} makers",
                handovers.len(),
                filled.len()
            );
            return self
                .abort_with_conflict_nostr(
                    client,
                    session,
                    &filled_abort_targets,
                    round_id,
                    &lock.id,
                    &taker_inputs[0],
                    &taker_change_address,
                    config.conflict_fee_sat,
                    reason,
                )
                .await;
        }

        // 7 & 8. Request signatures from all Makers concurrently over NIP-17, or abort with conflict tx.
        let psbt_b64 = psbt_to_base64(&built.psbt);
        let input_index_by_outpoint: HashMap<OutPoint, usize> = built
            .psbt
            .unsigned_tx
            .input
            .iter()
            .enumerate()
            .map(|(idx, txin)| (txin.previous_output, idx))
            .collect();

        let mut sign_join_set = JoinSet::new();
        for (idx, ((pubkey, _, _), handover)) in filled.iter().zip(&handovers).enumerate() {
            let client = client.clone();
            let session_handle = session.handle();
            let pubkey = *pubkey;
            let sign_req = SignRequest {
                round_id: round_id.to_string(),
                psbt_base64: psbt_b64.clone(),
                tx_handover_hex: hex::encode(handover.to_bytes()),
                min_depth: depth,
                expiry: lock.expiry,
            };
            let rpc_timeout = config.rpc_timeout;
            sign_join_set.spawn(async move {
                let res = session_handle
                    .request_sign(&client, pubkey, sign_req, rpc_timeout)
                    .await;
                (idx, res)
            });
        }

        let mut maker_partials_indexed: Vec<Option<Psbt>> = vec![None; filled.len()];
        let mut first_sign_failure: Option<String> = None;

        while let Some(joined) = sign_join_set.join_next().await {
            match joined {
                Ok((idx, Ok(resp))) => {
                    let (pubkey, contrib, _) = &filled[idx];
                    let pubkey_hex = pubkey.to_hex();
                    match validate_sign_response(
                        &pubkey_hex,
                        round_id,
                        &built.psbt,
                        &input_index_by_outpoint,
                        contrib,
                        resp,
                    ) {
                        Ok(partial) => {
                            maker_partials_indexed[idx] = Some(partial);
                        }
                        Err(err) => {
                            let reason = format!(
                                "maker '{}' ({pubkey_hex}) returned invalid partial PSBT: {err}",
                                contrib.maker_id
                            );
                            if first_sign_failure.is_none() {
                                first_sign_failure = Some(reason);
                            }
                        }
                    }
                }
                Ok((idx, Err(err))) => {
                    let (pubkey, contrib, _) = &filled[idx];
                    let reason = format!(
                        "maker '{}' ({}) failed to sign: {err}",
                        contrib.maker_id,
                        pubkey.to_hex()
                    );
                    if first_sign_failure.is_none() {
                        first_sign_failure = Some(reason);
                    }
                }
                Err(join_err) => {
                    let reason = format!("maker signing task failed: {join_err}");
                    if first_sign_failure.is_none() {
                        first_sign_failure = Some(reason);
                    }
                }
            }
        }

        if let Some(reason) = first_sign_failure {
            tracing::warn!(%round_id, %reason, "aborting Nostr round with conflict tx");
            return self
                .abort_with_conflict_nostr(
                    client,
                    session,
                    &filled_abort_targets,
                    round_id,
                    &lock.id,
                    &taker_inputs[0],
                    &taker_change_address,
                    config.conflict_fee_sat,
                    reason,
                )
                .await;
        }

        let maker_partials: Vec<Psbt> = maker_partials_indexed.into_iter().flatten().collect();

        // 9. Optional withholding test hook.
        if config.skip_broadcast_for_test {
            return Ok(CoinJoinOutcome::WithheldForTest {
                round_id: round_id.to_string(),
                txid: built.txid,
                lock_id: lock.id,
                expiry: lock.expiry,
                depth,
            });
        }

        // 10. Sign Taker inputs, merge + finalize all partial PSBTs, and broadcast final tx.
        //     Any post-lock failure MUST broadcast the conflict tx so the tx-lock refunds.
        let taker_partial = match self.btc.sign_psbt(&built.psbt).await {
            Ok(partial) => partial,
            Err(err) => {
                let reason = format!("taker PSBT signing failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting Nostr round with conflict tx");
                return self
                    .abort_with_conflict_nostr(
                        client,
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &taker_inputs[0],
                        &taker_change_address,
                        config.conflict_fee_sat,
                        reason,
                    )
                    .await;
            }
        };

        let mut all_partials = Vec::with_capacity(1 + maker_partials.len());
        all_partials.push(taker_partial);
        all_partials.extend(maker_partials);

        let final_tx = match merge_and_finalize_p2wpkh_psbt(&built.psbt, &all_partials) {
            Ok(tx) => tx,
            Err(err) => {
                let reason = format!("PSBT finalization failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting Nostr round with conflict tx");
                return self
                    .abort_with_conflict_nostr(
                        client,
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &taker_inputs[0],
                        &taker_change_address,
                        config.conflict_fee_sat,
                        reason,
                    )
                    .await;
            }
        };

        let txid = match self.btc.broadcast(&final_tx).await {
            Ok(txid) => txid,
            Err(err) => {
                let reason = format!("coinjoin broadcast failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting Nostr round with conflict tx");
                return self
                    .abort_with_conflict_nostr(
                        client,
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &taker_inputs[0],
                        &taker_change_address,
                        config.conflict_fee_sat,
                        reason,
                    )
                    .await;
            }
        };

        let makers_paid: Vec<(String, u64)> = filled
            .iter()
            .map(|(_, c, _)| (c.maker_id.clone(), c.excess_sat.saturating_add(c.fee_sat)))
            .collect();

        tracing::info!(
            %round_id,
            %txid,
            lock_id = %lock.id,
            makers = makers_paid.len(),
            taker_change_sat = ?built.taker_change_sat,
            effective_miner_fee_sat = built.effective_miner_fee_sat,
            "ZeroChange Nostr round broadcast"
        );

        Ok(CoinJoinOutcome::Broadcast {
            round_id: round_id.to_string(),
            txid,
            tx: final_tx,
            lock_id: lock.id,
            makers_paid,
            taker_change_sat: built.taker_change_sat,
            effective_miner_fee_sat: built.effective_miner_fee_sat,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn abort_with_conflict_nostr(
        &self,
        client: &Client,
        session: &NostrRpcSession,
        makers: &[(PublicKey, String)],
        round_id: &str,
        lock_id: &str,
        conflict_input: &UtxoRef,
        refund_address: &Address,
        conflict_fee_sat: u64,
        reason: String,
    ) -> Result<CoinJoinOutcome, CoreError> {
        session.abort_makers(client, makers, round_id, &reason).await;

        let conflict_txid = self
            .broadcast_conflict_tx(conflict_input, refund_address, conflict_fee_sat)
            .await?;

        Ok(CoinJoinOutcome::AbortedWithConflict {
            round_id: round_id.to_string(),
            lock_id: lock_id.to_string(),
            conflict_txid,
            reason,
        })
    }
}

type PendingMap = Arc<Mutex<HashMap<(PublicKey, String), oneshot::Sender<NostrRpcResponse>>>>;

/// Ephemeral per-round Nostr NIP-17 RPC session with a background demuxer.
struct NostrRpcSession {
    keys: Keys,
    sub_id: SubscriptionId,
    pending: PendingMap,
    demux_task: JoinHandle<()>,
}

#[derive(Clone)]
struct NostrRpcHandle {
    keys: Keys,
    pending: PendingMap,
}

impl NostrRpcSession {
    async fn start(client: &Client) -> Result<Self, CoreError> {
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
            .map_err(|e| {
                CoreError::Nostr(format!("failed to subscribe to taker gift wraps: {e}"))
            })?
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

                let Ok(gift) = UnwrappedGift::from_gift_wrap(&demux_keys, &event) else {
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
                    .expect("NostrRpcSession pending lock poisoned")
                    .remove(&key);
                if let Some(tx) = tx {
                    let _ = tx.send(resp);
                }
            }
        });

        Ok(Self {
            keys,
            sub_id,
            pending,
            demux_task,
        })
    }

    fn handle(&self) -> NostrRpcHandle {
        NostrRpcHandle {
            keys: self.keys.clone(),
            pending: Arc::clone(&self.pending),
        }
    }

    async fn abort_makers(
        &self,
        client: &Client,
        makers: &[(PublicKey, String)],
        round_id: &str,
        reason: &str,
    ) {
        let mut join_set = JoinSet::new();
        for &(pubkey, ref abort_token) in makers {
            let client = client.clone();
            let keys = self.keys.clone();
            let req = NostrRpcRequest::Abort {
                req_id: Uuid::new_v4().to_string(),
                request: AbortRequest {
                    round_id: round_id.to_string(),
                    abort_token: abort_token.clone(),
                    reason: reason.to_string(),
                },
            };
            join_set.spawn(async move {
                if let Err(err) = send_gift_wrap(&client, &keys, pubkey, &req).await {
                    tracing::debug!(
                        maker = %pubkey.to_hex(),
                        %err,
                        "best-effort Nostr abort request failed"
                    );
                }
            });
        }
        while join_set.join_next().await.is_some() {}
    }

    async fn close(self, client: &Client) {
        self.demux_task.abort();
        let _ = client.unsubscribe(&self.sub_id).await;
    }
}

impl NostrRpcHandle {
    async fn call(
        &self,
        client: &Client,
        recipient: PublicKey,
        req: NostrRpcRequest,
        timeout: Duration,
    ) -> Result<NostrRpcResponse, CoreError> {
        let req_id = req.req_id().to_string();
        let key = (recipient, req_id);
        let (tx, rx) = oneshot::channel();

        {
            let mut pending = self
                .pending
                .lock()
                .expect("NostrRpcSession pending lock poisoned");
            pending.insert(key.clone(), tx);
        }

        if let Err(err) = send_gift_wrap(client, &self.keys, recipient, &req).await {
            self.pending
                .lock()
                .expect("NostrRpcSession pending lock poisoned")
                .remove(&key);
            return Err(err);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => {
                self.pending
                    .lock()
                    .expect("NostrRpcSession pending lock poisoned")
                    .remove(&key);
                Err(CoreError::Nostr(format!(
                    "Nostr RPC demuxer closed while waiting for {}",
                    recipient.to_hex()
                )))
            }
            Err(_) => {
                self.pending
                    .lock()
                    .expect("NostrRpcSession pending lock poisoned")
                    .remove(&key);
                Err(CoreError::MakerError {
                    url: recipient.to_hex(),
                    status: None,
                    message: format!("NIP-17 RPC timed out after {}s", timeout.as_secs()),
                })
            }
        }
    }

    async fn request_fill(
        &self,
        client: &Client,
        recipient: PublicKey,
        request: FillRequest,
        timeout: Duration,
    ) -> Result<MakerFillResponse, CoreError> {
        let req_id = Uuid::new_v4().to_string();
        let resp = self
            .call(client, recipient, NostrRpcRequest::Fill { req_id, request }, timeout)
            .await?;
        match resp {
            NostrRpcResponse::Fill { response, .. } => Ok(response),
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
                message: format!("unexpected NIP-17 response to fill request: {other:?}"),
            }),
        }
    }

    async fn request_sign(
        &self,
        client: &Client,
        recipient: PublicKey,
        request: SignRequest,
        timeout: Duration,
    ) -> Result<SignResponse, CoreError> {
        let req_id = Uuid::new_v4().to_string();
        let resp = self
            .call(client, recipient, NostrRpcRequest::Sign { req_id, request }, timeout)
            .await?;
        match resp {
            NostrRpcResponse::Sign { response, .. } => Ok(response),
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
                message: format!("unexpected NIP-17 response to sign request: {other:?}"),
            }),
        }
    }
}

async fn send_gift_wrap<P: Serialize>(
    client: &Client,
    sender_keys: &Keys,
    recipient: PublicKey,
    payload: &P,
) -> Result<EventId, CoreError> {
    let payload_json = serde_json::to_string(payload)?;
    let rumor = EventBuilder::new(Kind::PrivateDirectMessage, payload_json)
        .finalize_unsigned(sender_keys.public_key());
    let wrap = GiftWrapBuilder::new(recipient, rumor)
        .finalize(sender_keys)
        .map_err(|e| CoreError::Nostr(format!("failed to build NIP-59 gift wrap: {e}")))?;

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
