//! HTTP transport implementation for ZeroChange Makers (Axum server) and Takers
//! (`reqwest` client with optional SOCKS5/HTTP proxy support).

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use licash_wallet::Transport;
use serde::Serialize;
use tokio::task::JoinSet;
use zerochange_btc::BitcoinBackend;
use zerochange_proto::{
    AbortRequest, AbortResponse, FillRequest, MakerFillResponse, MakerOffer, SignRequest,
    SignResponse, SweepFinalizeRequest, SweepFinalizeResponse, SweepLockRequest, SweepLockResponse,
};

use crate::maker::{MakerReject, MakerService};
use crate::transport::{BoxFuture, MakerTransport, PeerOffer, RoundSession};
use crate::CoreError;

/// Default per-request HTTP timeout for [`HttpTransport`].
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Builds an [`axum::Router`] exposing `/v1/offer`, `/v1/fill`, `/v1/sign`, `/v1/abort`,
/// `/v1/sweep/lock`, and `/v1/sweep/finalize` backed by `service`.
pub fn maker_router<T: Transport + 'static, B: BitcoinBackend + 'static>(
    service: Arc<MakerService<T, B>>,
) -> Router {
    Router::new()
        .route("/v1/offer", get(handle_offer::<T, B>))
        .route("/v1/fill", post(handle_fill::<T, B>))
        .route("/v1/sign", post(handle_sign::<T, B>))
        .route("/v1/abort", post(handle_abort::<T, B>))
        .route("/v1/sweep/lock", post(handle_sweep_lock::<T, B>))
        .route("/v1/sweep/finalize", post(handle_sweep_finalize::<T, B>))
        .with_state(service)
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl From<MakerReject> for ApiError {
    fn from(err: MakerReject) -> Self {
        let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self {
            status,
            message: err.message,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(ErrorBody { error: self.message })).into_response()
    }
}

async fn handle_offer<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
) -> Json<MakerOffer> {
    Json(service.offer())
}

async fn handle_fill<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
    Json(req): Json<FillRequest>,
) -> Result<Json<MakerFillResponse>, ApiError> {
    service
        .handle_fill_request(req)
        .await
        .map(Json)
        .map_err(ApiError::from)
}

async fn handle_sign<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
    Json(req): Json<SignRequest>,
) -> Result<Json<SignResponse>, ApiError> {
    service
        .handle_sign_request(req)
        .await
        .map(Json)
        .map_err(ApiError::from)
}

async fn handle_abort<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
    Json(req): Json<AbortRequest>,
) -> Result<Json<AbortResponse>, ApiError> {
    service
        .handle_abort_request(req)
        .map(Json)
        .map_err(ApiError::from)
}

async fn handle_sweep_lock<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
    Json(req): Json<SweepLockRequest>,
) -> Result<Json<SweepLockResponse>, ApiError> {
    service
        .handle_sweep_lock_request(req)
        .await
        .map(Json)
        .map_err(ApiError::from)
}

async fn handle_sweep_finalize<T: Transport + 'static, B: BitcoinBackend + 'static>(
    State(service): State<Arc<MakerService<T, B>>>,
    Json(req): Json<SweepFinalizeRequest>,
) -> Result<Json<SweepFinalizeResponse>, ApiError> {
    service
        .handle_sweep_finalize_request(req)
        .await
        .map(Json)
        .map_err(ApiError::from)
}

/// Direct HTTP [`MakerTransport`] querying a static list of Maker base URLs.
#[derive(Clone, Debug)]
pub struct HttpTransport {
    client: reqwest::Client,
    maker_urls: Vec<String>,
}

impl HttpTransport {
    /// Creates an [`HttpTransport`] targeting `maker_urls`, optionally routing all HTTP
    /// requests through `proxy` (e.g. `socks5h://127.0.0.1:9050`).
    pub fn new(
        maker_urls: Vec<String>,
        proxy: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, CoreError> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut builder = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(proxy_url) = proxy {
            let trimmed = proxy_url.trim();
            if !trimmed.is_empty() {
                builder = builder.proxy(reqwest::Proxy::all(trimmed)?);
            }
        }
        let client = builder.build()?;
        let normalized = maker_urls
            .into_iter()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();

        Ok(Self {
            client,
            maker_urls: normalized,
        })
    }

    /// Convenience constructor with default timeout and no proxy (primarily for local testing).
    pub fn direct(maker_urls: Vec<String>) -> Result<Self, CoreError> {
        Self::new(maker_urls, None, DEFAULT_HTTP_TIMEOUT)
    }
}

/// Stateless HTTP [`RoundSession`] backed by a shared [`reqwest::Client`].
#[derive(Clone, Debug)]
pub struct HttpRoundSession {
    client: reqwest::Client,
}

impl MakerTransport for HttpTransport {
    type Peer = String;
    type Session = HttpRoundSession;

    fn discover_offers(
        &self,
        hub_url: Option<&str>,
        network: Option<&str>,
    ) -> BoxFuture<'_, Result<Vec<PeerOffer<String>>, CoreError>> {
        let client = self.client.clone();
        let urls = self.maker_urls.clone();
        let target_hub = hub_url.map(|h| h.trim_end_matches('/').to_string());
        let target_network = network.map(|n| n.trim().to_string());

        Box::pin(async move {
            let mut join_set = JoinSet::new();
            for (idx, base) in urls.into_iter().enumerate() {
                let client = client.clone();
                join_set.spawn(async move {
                    let endpoint = format!("{base}/v1/offer");
                    let offer = match client.get(&endpoint).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            match resp.json::<MakerOffer>().await {
                                Ok(offer) => Some(offer),
                                Err(err) => {
                                    tracing::warn!(url = %base, %err, "failed to parse maker offer JSON");
                                    None
                                }
                            }
                        }
                        Ok(resp) => {
                            tracing::warn!(url = %base, status = %resp.status(), "maker offer endpoint returned non-2xx");
                            None
                        }
                        Err(err) => {
                            tracing::warn!(url = %base, %err, "failed to fetch maker offer");
                            None
                        }
                    };
                    (idx, base, offer)
                });
            }

            let mut indexed = Vec::new();
            while let Some(joined) = join_set.join_next().await {
                if let Ok((idx, base, Some(offer))) = joined {
                    if let Some(ref hub) = target_hub {
                        if offer.hub.trim_end_matches('/') != hub {
                            continue;
                        }
                    }
                    if let Some(ref net) = target_network {
                        if !offer.network.eq_ignore_ascii_case(net) {
                            continue;
                        }
                    }
                    indexed.push((
                        idx,
                        PeerOffer {
                            peer: base,
                            offer,
                            created_at: None,
                        },
                    ));
                }
            }
            indexed.sort_by_key(|(idx, _)| *idx);
            Ok(indexed.into_iter().map(|(_, entry)| entry).collect())
        })
    }

    fn start_session(&self) -> BoxFuture<'_, Result<Self::Session, CoreError>> {
        let client = self.client.clone();
        Box::pin(async move { Ok(HttpRoundSession { client }) })
    }
}

impl RoundSession for HttpRoundSession {
    type Peer = String;

    fn fill(
        &self,
        peer: &String,
        req: &FillRequest,
    ) -> BoxFuture<'_, Result<MakerFillResponse, CoreError>> {
        let client = self.client.clone();
        let peer = peer.clone();
        let req = req.clone();
        Box::pin(async move {
            let endpoint = format!("{}/v1/fill", peer.trim_end_matches('/'));
            let resp = client.post(&endpoint).json(&req).send().await?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(CoreError::MakerError {
                    url: peer,
                    status: Some(status.as_u16()),
                    message: body,
                });
            }
            Ok(resp.json::<MakerFillResponse>().await?)
        })
    }

    fn sign(
        &self,
        peer: &String,
        req: &SignRequest,
    ) -> BoxFuture<'_, Result<SignResponse, CoreError>> {
        let client = self.client.clone();
        let peer = peer.clone();
        let req = req.clone();
        Box::pin(async move {
            let endpoint = format!("{}/v1/sign", peer.trim_end_matches('/'));
            let resp = client.post(&endpoint).json(&req).send().await?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(CoreError::MakerError {
                    url: peer,
                    status: Some(status.as_u16()),
                    message: body,
                });
            }
            Ok(resp.json::<SignResponse>().await?)
        })
    }

    fn abort(
        &self,
        peer: &String,
        req: &AbortRequest,
    ) -> BoxFuture<'_, Result<AbortResponse, CoreError>> {
        let client = self.client.clone();
        let peer = peer.clone();
        let req = req.clone();
        Box::pin(async move {
            let endpoint = format!("{}/v1/abort", peer.trim_end_matches('/'));
            let resp = client.post(&endpoint).json(&req).send().await?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(CoreError::MakerError {
                    url: peer,
                    status: Some(status.as_u16()),
                    message: body,
                });
            }
            Ok(resp.json::<AbortResponse>().await?)
        })
    }

    fn sweep_lock(
        &self,
        peer: &String,
        req: &SweepLockRequest,
    ) -> BoxFuture<'_, Result<SweepLockResponse, CoreError>> {
        let client = self.client.clone();
        let peer = peer.clone();
        let req = req.clone();
        Box::pin(async move {
            let endpoint = format!("{}/v1/sweep/lock", peer.trim_end_matches('/'));
            let resp = client.post(&endpoint).json(&req).send().await?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(CoreError::MakerError {
                    url: peer,
                    status: Some(status.as_u16()),
                    message: body,
                });
            }
            Ok(resp.json::<SweepLockResponse>().await?)
        })
    }

    fn sweep_finalize(
        &self,
        peer: &String,
        req: &SweepFinalizeRequest,
    ) -> BoxFuture<'_, Result<SweepFinalizeResponse, CoreError>> {
        let client = self.client.clone();
        let peer = peer.clone();
        let req = req.clone();
        Box::pin(async move {
            let endpoint = format!("{}/v1/sweep/finalize", peer.trim_end_matches('/'));
            let resp = client.post(&endpoint).json(&req).send().await?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(CoreError::MakerError {
                    url: peer,
                    status: Some(status.as_u16()),
                    message: body,
                });
            }
            Ok(resp.json::<SweepFinalizeResponse>().await?)
        })
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}
