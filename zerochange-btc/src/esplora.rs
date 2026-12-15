//! Esplora HTTP REST backend implementing [`ChainSource`].
//!
//! Compatible with Blockstream Esplora, mempool.space, and Mutinynet REST APIs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bitcoin::block::Header;
use bitcoin::consensus;
use bitcoin::{Address, Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use licash::chain::Checkpoint;
use licash::spend::ChainProfile;
use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::{BoxFuture, BtcError, ChainSource, ChainTip};

/// Number of confirmed transactions returned per Esplora `/address/:addr/txs` page.
const ESPLORA_CHAIN_PAGE_SIZE: usize = 25;

/// Confirmation status of an Esplora transaction.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct EsploraTxStatus {
    pub confirmed: bool,
    #[serde(default)]
    pub block_height: Option<u32>,
    #[serde(default)]
    pub block_hash: Option<BlockHash>,
    #[serde(default)]
    pub block_time: Option<u64>,
}

/// Summary of a transaction returned by Esplora `/address/:address/txs`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct EsploraTx {
    pub txid: Txid,
    pub status: EsploraTxStatus,
}

#[derive(Deserialize)]
struct EsploraBlockInfo {
    id: String,
    height: u32,
}

#[derive(Deserialize)]
struct EsploraBlockStatus {
    in_best_chain: bool,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Deserialize)]
struct EsploraOutspend {
    spent: bool,
    #[serde(default)]
    status: Option<EsploraTxStatus>,
}

#[derive(Deserialize)]
struct EsploraVout {
    scriptpubkey: String,
    value: u64,
}

#[derive(Deserialize)]
struct EsploraTxDetail {
    txid: Txid,
    vout: Vec<EsploraVout>,
    status: EsploraTxStatus,
}

struct ParsedEsploraUrl {
    /// Sanitized base URL without userinfo, query string, fragment, or trailing `/`.
    base_url: String,
    /// Optional `Authorization: Basic ...` header extracted from URL userinfo.
    auth_header: Option<String>,
    /// Optional query string preserved for requests but omitted from redacted displays.
    query: Option<String>,
}

/// Redacts userinfo and query/fragment components from an HTTP(S) URL.
pub(crate) fn redact_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let (scheme, rest) = if let Some(r) = without_query.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = without_query.strip_prefix("https://") {
        ("https", r)
    } else {
        return "<redacted-url>".to_string();
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let hostport = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    let trimmed_path = path.trim_end_matches('/');
    format!("{scheme}://{hostport}{trimmed_path}")
}

fn parse_esplora_url(raw: &str) -> Result<ParsedEsploraUrl, BtcError> {
    let trimmed = raw.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (before_query, query_opt) = match without_frag.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (without_frag, None),
    };

    let (scheme, rest) = if let Some(r) = before_query.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = before_query.strip_prefix("https://") {
        ("https", r)
    } else {
        return Err(BtcError::InvalidUrl(
            "Esplora URL must start with http:// or https://".into(),
        ));
    };

    if rest.is_empty() {
        return Err(BtcError::InvalidUrl("missing host in Esplora URL".into()));
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() {
        return Err(BtcError::InvalidUrl(
            "empty authority in Esplora URL".into(),
        ));
    }

    let (userinfo, hostport) = match authority.rfind('@') {
        Some(idx) => (Some(&authority[..idx]), &authority[idx + 1..]),
        None => (None, authority),
    };

    validate_hostport(hostport)?;

    let auth_header = match userinfo {
        Some(info) => {
            let (raw_user, raw_pass) = match info.find(':') {
                Some(idx) => (&info[..idx], &info[idx + 1..]),
                None => (info, ""),
            };
            let user = percent_decode(raw_user)?;
            let pass = percent_decode(raw_pass)?;
            let encoded = BASE64_STANDARD.encode(format!("{user}:{pass}"));
            Some(format!("Basic {encoded}"))
        }
        None => None,
    };

    let trimmed_path = path.trim_end_matches('/');
    let base_url = format!("{scheme}://{hostport}{trimmed_path}");
    let query = query_opt.filter(|q| !q.is_empty()).map(str::to_string);

    Ok(ParsedEsploraUrl {
        base_url,
        auth_header,
        query,
    })
}

fn validate_hostport(hostport: &str) -> Result<(), BtcError> {
    if hostport.is_empty() {
        return Err(BtcError::InvalidUrl("missing host in Esplora URL".into()));
    }
    if hostport.starts_with('[') {
        let close = hostport
            .find(']')
            .ok_or_else(|| BtcError::InvalidUrl("unclosed IPv6 host bracket".into()))?;
        if close <= 1 {
            return Err(BtcError::InvalidUrl("empty IPv6 host".into()));
        }
        let after = &hostport[close + 1..];
        if !after.is_empty() {
            let port_str = after
                .strip_prefix(':')
                .ok_or_else(|| BtcError::InvalidUrl(format!("invalid host/port: {hostport}")))?;
            parse_port(port_str)?;
        }
        return Ok(());
    }

    let (host, port_opt) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(BtcError::InvalidUrl(format!("invalid host: {hostport}")));
    }
    if let Some(port_str) = port_opt {
        parse_port(port_str)?;
    }
    Ok(())
}

fn parse_port(port_str: &str) -> Result<u16, BtcError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| BtcError::InvalidUrl(format!("invalid port: {port_str}")))?;
    if port == 0 {
        return Err(BtcError::InvalidUrl("port cannot be 0".into()));
    }
    Ok(port)
}

fn percent_decode(input: &str) -> Result<String, BtcError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(BtcError::InvalidUrl(
                    "truncated percent-encoding in Esplora URL".into(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| BtcError::InvalidUrl("invalid UTF-8 in Esplora URL credentials".into()))
}

fn hex_nibble(b: u8) -> Result<u8, BtcError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(BtcError::InvalidUrl(
            "invalid hex escape in Esplora URL credentials".into(),
        )),
    }
}

/// Convert an Esplora floating-point feerate in sat/vB into a conservative ceiling integer
/// feerate (always >= 1), avoiding IEEE-754 phantom `+1` on exact integer rates such as `51.0`.
///
/// Returns `None` for non-positive, non-finite, or overflowing rates.
pub fn esplora_sat_per_vb_ceil(rate: f64) -> Option<u64> {
    if !rate.is_finite() || rate <= 0.0 || rate > 1e15 {
        return None;
    }
    let milli_sat_per_vb = (rate * 1_000.0).round() as u64;
    Some(milli_sat_per_vb.div_ceil(1_000).max(1))
}

/// Esplora HTTP REST backend implementing [`ChainSource`].
#[derive(Clone)]
pub struct EsploraBackend {
    client: reqwest::Client,
    base_url: String,
    redacted_url: String,
    auth_header: Option<String>,
    query: Option<String>,
    has_proxy: bool,
    network: Network,
    profile: ChainProfile,
}

impl fmt::Debug for EsploraBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EsploraBackend")
            .field("base_url", &self.redacted_url)
            .field("has_auth", &self.auth_header.is_some())
            .field("has_query", &self.query.is_some())
            .field("has_proxy", &self.has_proxy)
            .field("network", &self.network)
            .field("profile", &self.profile)
            .finish()
    }
}

impl EsploraBackend {
    /// Construct a new Esplora HTTP REST client without a proxy.
    pub fn new(base_url: &str, network: Network, profile: ChainProfile) -> Result<Self, BtcError> {
        Self::with_proxy(base_url, network, profile, None)
    }

    /// Construct a new Esplora HTTP REST client with an optional HTTP/SOCKS proxy URL.
    pub fn with_proxy(
        base_url: &str,
        network: Network,
        profile: ChainProfile,
        proxy: Option<&str>,
    ) -> Result<Self, BtcError> {
        let parsed = parse_esplora_url(base_url)?;
        let redacted_url = redact_url(base_url);

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());

        let proxy_trimmed = proxy.map(str::trim).filter(|s| !s.is_empty());
        let has_proxy = if let Some(proxy_url) = proxy_trimmed {
            let proxy_cfg = reqwest::Proxy::all(proxy_url)
                .map_err(|e| BtcError::InvalidUrl(format!("invalid proxy URL: {e}")))?;
            builder = builder.proxy(proxy_cfg);
            true
        } else {
            false
        };

        let client = builder.build()?;

        Ok(Self {
            client,
            base_url: parsed.base_url,
            redacted_url,
            auth_header: parsed.auth_header,
            query: parsed.query,
            has_proxy,
            network,
            profile,
        })
    }

    /// Sanitized Esplora base URL with userinfo and query parameters stripped.
    pub fn base_url_redacted(&self) -> String {
        self.redacted_url.clone()
    }

    /// Configured Licash chain profile.
    pub fn profile(&self) -> ChainProfile {
        self.profile
    }

    fn build_url(&self, path: &str) -> String {
        match &self.query {
            Some(q) => format!("{}{path}?{q}", self.base_url),
            None => format!("{}{path}", self.base_url),
        }
    }

    async fn get_optional(&self, path: &str) -> Result<Option<reqwest::Response>, BtcError> {
        let url = self.build_url(path);
        tracing::debug!(endpoint = %self.redacted_url, path, "sending Esplora GET request");
        let mut req = self.client.get(&url);
        if let Some(auth) = &self.auth_header {
            req = req.header(reqwest::header::AUTHORIZATION, auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(BtcError::Other(format!(
                "Esplora GET {path} failed with HTTP {status}: {}",
                body.trim()
            )));
        }
        Ok(Some(resp))
    }

    async fn get_text(&self, path: &str) -> Result<String, BtcError> {
        let resp = self
            .get_optional(path)
            .await?
            .ok_or_else(|| BtcError::Other(format!("Esplora GET {path} returned HTTP 404")))?;
        Ok(resp.text().await?)
    }

    async fn get_text_optional(&self, path: &str) -> Result<Option<String>, BtcError> {
        match self.get_optional(path).await? {
            Some(resp) => Ok(Some(resp.text().await?)),
            None => Ok(None),
        }
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, BtcError> {
        let resp = self
            .get_optional(path)
            .await?
            .ok_or_else(|| BtcError::Other(format!("Esplora GET {path} returned HTTP 404")))?;
        let bytes = resp.bytes().await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn get_json_optional<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<Option<T>, BtcError> {
        match self.get_optional(path).await? {
            Some(resp) => {
                let bytes = resp.bytes().await?;
                Ok(Some(serde_json::from_slice(&bytes)?))
            }
            None => Ok(None),
        }
    }

    /// Fetch the canonical block hash at `height` (`GET /block-height/{height}`).
    pub async fn get_block_hash(&self, height: u32) -> Result<BlockHash, BtcError> {
        let text = self.get_text(&format!("/block-height/{height}")).await?;
        let trimmed = text.trim();
        BlockHash::from_str(trimmed)
            .map_err(|e| BtcError::Other(format!("invalid block hash `{trimmed}`: {e}")))
    }

    /// Fetch the 80-byte consensus block header for `hash` (`GET /block/{hash}/header`)
    /// and verify that `header.block_hash() == *hash`.
    pub async fn get_block_header(&self, hash: &BlockHash) -> Result<Header, BtcError> {
        let text = self.get_text(&format!("/block/{hash}/header")).await?;
        let raw = hex::decode(text.trim())?;
        if raw.len() != 80 {
            return Err(BtcError::Consensus(format!(
                "expected 80-byte block header for {hash}, got {} bytes",
                raw.len()
            )));
        }
        let header: Header =
            consensus::deserialize(&raw).map_err(|e| BtcError::Consensus(e.to_string()))?;
        let computed = header.block_hash();
        if computed != *hash {
            return Err(BtcError::Verification(format!(
                "Esplora returned header with hash {computed}, expected {hash}"
            )));
        }
        Ok(header)
    }

    /// Fetch the full consensus-decoded transaction for `txid` (`GET /tx/{txid}/hex`),
    /// returning `Ok(None)` on HTTP 404 and verifying `tx.compute_txid() == *txid`.
    pub async fn get_tx_hex(&self, txid: &Txid) -> Result<Option<Transaction>, BtcError> {
        let Some(text) = self.get_text_optional(&format!("/tx/{txid}/hex")).await? else {
            return Ok(None);
        };
        let raw = hex::decode(text.trim())?;
        let tx: Transaction =
            consensus::deserialize(&raw).map_err(|e| BtcError::Consensus(e.to_string()))?;
        let computed = tx.compute_txid();
        if computed != *txid {
            return Err(BtcError::Verification(format!(
                "Esplora returned transaction with txid {computed}, expected {txid}"
            )));
        }
        Ok(Some(tx))
    }

    /// Fetch all transactions for `address` (`GET /address/{address}/txs`), automatically
    /// following Esplora chain pagination (`/address/{address}/txs/chain/{last_seen_txid}`)
    /// whenever a confirmed page contains at least 25 transactions.
    pub async fn get_address_txs(&self, address: &Address) -> Result<Vec<EsploraTx>, BtcError> {
        let first_page: Vec<EsploraTx> = self
            .get_json(&format!("/address/{address}/txs"))
            .await?;

        let mut seen: HashSet<Txid> = HashSet::with_capacity(first_page.len());
        let mut all: Vec<EsploraTx> = Vec::with_capacity(first_page.len());
        let mut confirmed_count = 0usize;
        let mut last_confirmed_txid: Option<Txid> = None;

        for tx in first_page {
            if tx.status.confirmed {
                confirmed_count += 1;
                last_confirmed_txid = Some(tx.txid);
            }
            if seen.insert(tx.txid) {
                all.push(tx);
            }
        }

        if confirmed_count < ESPLORA_CHAIN_PAGE_SIZE {
            return Ok(all);
        }

        let mut cursor = last_confirmed_txid;
        while let Some(last_seen) = cursor {
            let page: Vec<EsploraTx> = self
                .get_json(&format!("/address/{address}/txs/chain/{last_seen}"))
                .await?;
            let page_len = page.len();
            let mut next_cursor: Option<Txid> = None;
            let mut added_any = false;

            for tx in page {
                next_cursor = Some(tx.txid);
                if seen.insert(tx.txid) {
                    added_any = true;
                    all.push(tx);
                }
            }

            if page_len < ESPLORA_CHAIN_PAGE_SIZE || !added_any {
                break;
            }
            cursor = next_cursor;
        }

        Ok(all)
    }

    async fn tip_impl(&self) -> Result<ChainTip, BtcError> {
        let hash_text = self.get_text("/blocks/tip/hash").await?;
        let trimmed = hash_text.trim();
        let hash = BlockHash::from_str(trimmed)
            .map_err(|e| BtcError::Other(format!("invalid tip block hash `{trimmed}`: {e}")))?;

        let info: EsploraBlockInfo = self.get_json(&format!("/block/{hash}")).await?;
        let info_hash = BlockHash::from_str(info.id.trim()).map_err(|e| {
            BtcError::Other(format!("invalid block id `{}` from Esplora: {e}", info.id))
        })?;
        if info_hash != hash {
            return Err(BtcError::Verification(format!(
                "Esplora /block/{hash} returned mismatched block id {info_hash}"
            )));
        }

        Ok(ChainTip {
            height: info.height,
            hash,
        })
    }

    async fn get_txout_impl(
        &self,
        outpoint: OutPoint,
        confirmed_only: bool,
    ) -> Result<Option<TxOut>, BtcError> {
        let outspend_path = format!("/tx/{}/outspend/{}", outpoint.txid, outpoint.vout);
        let Some(outspend) = self.get_json_optional::<EsploraOutspend>(&outspend_path).await?
        else {
            return Ok(None);
        };

        if confirmed_only {
            if outspend.spent && outspend.status.as_ref().is_some_and(|s| s.confirmed) {
                return Ok(None);
            }
        } else if outspend.spent {
            return Ok(None);
        }

        let tx_path = format!("/tx/{}", outpoint.txid);
        let Some(tx) = self.get_json_optional::<EsploraTxDetail>(&tx_path).await? else {
            return Ok(None);
        };
        if tx.txid != outpoint.txid {
            return Err(BtcError::Verification(format!(
                "Esplora /tx/{} returned mismatched txid {}",
                outpoint.txid, tx.txid
            )));
        }
        if confirmed_only && !tx.status.confirmed {
            return Ok(None);
        }
        let Some(vout) = tx.vout.get(outpoint.vout as usize) else {
            return Ok(None);
        };
        let script_bytes = hex::decode(&vout.scriptpubkey)?;
        Ok(Some(TxOut {
            value: Amount::from_sat(vout.value),
            script_pubkey: ScriptBuf::from_bytes(script_bytes),
        }))
    }

    async fn broadcast_impl(&self, tx: &Transaction) -> Result<Txid, BtcError> {
        let tx_hex = consensus::encode::serialize_hex(tx);
        let expected_txid = tx.compute_txid();
        let url = self.build_url("/tx");
        tracing::debug!(endpoint = %self.redacted_url, txid = %expected_txid, "broadcasting tx via Esplora");

        let mut req = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .body(tx_hex);
        if let Some(auth) = &self.auth_header {
            req = req.header(reqwest::header::AUTHORIZATION, auth);
        }

        let resp = req.send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(BtcError::Rpc {
                code: -(status.as_u16() as i64),
                message: body.trim().to_string(),
            });
        }

        let returned = Txid::from_str(body.trim()).map_err(|e| {
            BtcError::Other(format!(
                "Esplora broadcast returned invalid txid `{}`: {e}",
                body.trim()
            ))
        })?;
        if returned != expected_txid {
            return Err(BtcError::Verification(format!(
                "Esplora broadcast returned txid {returned}, expected {expected_txid}"
            )));
        }
        Ok(returned)
    }

    async fn checkpoint_impl(&self, height: u32) -> Result<Checkpoint, BtcError> {
        let start = height.saturating_sub(10);
        let mut headers: Vec<Header> = Vec::with_capacity((height - start + 1) as usize);
        let mut anchor_hash = None;

        for h in start..=height {
            let hash = self.get_block_hash(h).await?;
            let header = self.get_block_header(&hash).await?;
            if let Some(prev) = headers.last() {
                if header.prev_blockhash != prev.block_hash() {
                    return Err(BtcError::Checkpoint(
                        "chain reorganized while building checkpoint; retry".into(),
                    ));
                }
            }
            headers.push(header);
            if h == height {
                anchor_hash = Some(hash);
            }
        }

        let anchor_hash = anchor_hash.expect("range start..=height is non-empty");
        let status: EsploraBlockStatus = self
            .get_json(&format!("/block/{anchor_hash}/status"))
            .await?;
        if !status.in_best_chain || status.height != Some(height) {
            return Err(BtcError::Checkpoint(format!(
                "block {anchor_hash} is not active in best chain at height {height} (in_best_chain={}, status_height={:?})",
                status.in_best_chain, status.height
            )));
        }

        let period_start = match self.profile.retarget_interval() {
            Some(interval) => {
                let first_height = height - (height % interval);
                let first_hash = self.get_block_hash(first_height).await?;
                let first_header = self.get_block_header(&first_hash).await?;
                Some(first_header.time)
            }
            None => None,
        };

        let anchor = *headers.last().expect("headers is non-empty");
        let header_bytes: [u8; 80] = consensus::serialize(&anchor)
            .try_into()
            .map_err(|_| BtcError::Checkpoint("serialized header is not 80 bytes".into()))?;
        let times: Vec<u32> = headers.iter().map(|h| h.time).collect();

        Checkpoint::new(self.profile, height, header_bytes, times, period_start)
            .map_err(|e| BtcError::Checkpoint(format!("checkpoint at height {height}: {e}")))
    }

    async fn estimate_feerate_sat_per_vb_impl(&self, conf_target: u32) -> Result<u64, BtcError> {
        let raw: HashMap<String, f64> = self.get_json("/fee-estimates").await?;
        let mut estimates: BTreeMap<u32, u64> = BTreeMap::new();
        for (k, v) in raw {
            if let (Ok(blocks), Some(rate)) = (k.parse::<u32>(), esplora_sat_per_vb_ceil(v)) {
                estimates.insert(blocks, rate);
            }
        }

        let target = conf_target.clamp(1, 1008);
        if let Some(&rate) = estimates.get(&target) {
            return Ok(rate);
        }
        if let Some((_, &rate)) = estimates.range(..=target).next_back() {
            return Ok(rate);
        }
        if let Some((_, &rate)) = estimates.iter().next() {
            return Ok(rate);
        }
        Ok(1)
    }
}

impl ChainSource for EsploraBackend {
    fn network(&self) -> Network {
        self.network
    }

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>> {
        Box::pin(self.tip_impl())
    }

    fn get_txout(&self, outpoint: OutPoint) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        Box::pin(self.get_txout_impl(outpoint, false))
    }

    fn get_confirmed_txout(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        Box::pin(self.get_txout_impl(outpoint, true))
    }

    fn broadcast(&self, tx: &Transaction) -> BoxFuture<'_, Result<Txid, BtcError>> {
        let tx = tx.clone();
        Box::pin(async move { self.broadcast_impl(&tx).await })
    }

    fn checkpoint(&self, height: u32) -> BoxFuture<'_, Result<Checkpoint, BtcError>> {
        Box::pin(self.checkpoint_impl(height))
    }

    fn estimate_feerate_sat_per_vb(&self, conf_target: u32) -> BoxFuture<'_, Result<u64, BtcError>> {
        Box::pin(self.estimate_feerate_sat_per_vb_impl(conf_target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SimChain;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use serde_json::json;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Minimal HTTP/1.1 mock Esplora server for offline wire-protocol tests.
    async fn spawn_mock_esplora_server<F>(handler: F) -> String
    where
        F: Fn(&str, &str, &str) -> (u16, &'static str, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 262_144];
                    let mut filled = 0usize;
                    let header_end;
                    loop {
                        let n = stream.read(&mut buf[filled..]).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        filled += n;
                        if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }

                    let headers_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let request_line = headers_str.lines().next().unwrap_or("");
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    let content_len = headers_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);

                    while filled < header_end + content_len {
                        let n = stream.read(&mut buf[filled..]).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        filled += n;
                    }

                    let body =
                        String::from_utf8_lossy(&buf[header_end..header_end + content_len])
                            .to_string();
                    let (status, content_type, resp_body) = handler(method, path, &body);
                    let status_text = match status {
                        200 => "OK",
                        400 => "Bad Request",
                        404 => "Not Found",
                        _ => "Internal Server Error",
                    };
                    let http = format!(
                        "HTTP/1.1 {status} {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                    let _ = stream.write_all(resp_body.as_bytes()).await;
                });
            }
        });

        format!("http://{addr}/api/")
    }

    #[test]
    fn debug_and_redacted_url_strip_userinfo_and_query_params() {
        let backend = EsploraBackend::with_proxy(
            "https://alice:supersecret@esplora.example.com:8443/api/?api_key=topsecretkey#frag",
            Network::Bitcoin,
            ChainProfile::Core30Mainnet,
            Some("socks5h://proxyuser:proxypass@127.0.0.1:9050"),
        )
        .unwrap();

        assert_eq!(
            backend.base_url_redacted(),
            "https://esplora.example.com:8443/api"
        );
        assert_eq!(backend.network(), Network::Bitcoin);
        assert_eq!(backend.profile(), ChainProfile::Core30Mainnet);

        let dbg = format!("{backend:?}");
        assert!(dbg.contains("https://esplora.example.com:8443/api"));
        assert!(!dbg.contains("alice"));
        assert!(!dbg.contains("supersecret"));
        assert!(!dbg.contains("api_key"));
        assert!(!dbg.contains("topsecretkey"));
        assert!(!dbg.contains("proxyuser"));
        assert!(!dbg.contains("proxypass"));

        // Invalid URLs rejected.
        for bad in ["", "ftp://host/api", "esplora.example.com", "http://", "http://host:0"] {
            assert!(matches!(
                EsploraBackend::new(bad, Network::Regtest, ChainProfile::Core30DefaultRegtest),
                Err(BtcError::InvalidUrl(_))
            ));
        }

        // Empty proxy string is treated as no proxy.
        let no_proxy = EsploraBackend::with_proxy(
            "http://127.0.0.1:3000/",
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
            Some("   "),
        )
        .unwrap();
        assert!(!no_proxy.has_proxy);
    }

    #[test]
    fn esplora_sat_per_vb_ceil_avoids_ieee754_phantom_plus_one() {
        assert_eq!(esplora_sat_per_vb_ceil(51.0), Some(51));
        assert_eq!(esplora_sat_per_vb_ceil(1.0), Some(1));
        assert_eq!(esplora_sat_per_vb_ceil(0.5), Some(1));
        assert_eq!(esplora_sat_per_vb_ceil(0.0001), Some(1));
        assert_eq!(esplora_sat_per_vb_ceil(12.5), Some(13));
        assert_eq!(esplora_sat_per_vb_ceil(51.01), Some(52));
        assert_eq!(esplora_sat_per_vb_ceil(51.00000000000001), Some(51));
        assert_eq!(esplora_sat_per_vb_ceil(0.0), None);
        assert_eq!(esplora_sat_per_vb_ceil(-5.0), None);
        assert_eq!(esplora_sat_per_vb_ceil(f64::NAN), None);
        assert_eq!(esplora_sat_per_vb_ceil(f64::INFINITY), None);
        assert_eq!(esplora_sat_per_vb_ceil(1e20), None);
    }

    #[tokio::test]
    async fn tip_txouts_confirmed_vs_mempool_and_broadcast() {
        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        sim.mine(5);
        let tip_block = sim.blocks_from(5).pop().unwrap().1;
        let tip_hash = tip_block.block_hash();
        let w = sim.new_wallet("alice");
        let addr = w.new_address();
        let spk_hex = hex::encode(addr.script_pubkey().as_bytes());

        let txid_confirmed =
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000011")
                .unwrap();
        let txid_unconfirmed =
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000022")
                .unwrap();
        let txid_missing =
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000033")
                .unwrap();

        let broadcast_ok_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: addr.script_pubkey(),
            }],
        };
        let broadcast_ok_hex = consensus::encode::serialize_hex(&broadcast_ok_tx);
        let broadcast_ok_txid = broadcast_ok_tx.compute_txid();

        let broadcast_mismatch_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(1),
            input: vec![],
            output: vec![],
        };
        let broadcast_mismatch_hex = consensus::encode::serialize_hex(&broadcast_mismatch_tx);

        let broadcast_err_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(2),
            input: vec![],
            output: vec![],
        };
        let broadcast_err_hex = consensus::encode::serialize_hex(&broadcast_err_tx);

        let spk_hex_c = spk_hex.clone();
        let ok_hex_c = broadcast_ok_hex.clone();
        let mismatch_hex_c = broadcast_mismatch_hex.clone();
        let err_hex_c = broadcast_err_hex.clone();
        let url = spawn_mock_esplora_server(move |method, path, body| match (method, path) {
            ("GET", "/api/blocks/tip/hash") => (200, "text/plain", tip_hash.to_string()),
            ("GET", p) if p == format!("/api/block/{tip_hash}") => (
                200,
                "application/json",
                json!({ "id": tip_hash.to_string(), "height": 5 }).to_string(),
            ),
            // vout 0: unspent confirmed
            ("GET", p) if p == format!("/api/tx/{txid_confirmed}/outspend/0") => (
                200,
                "application/json",
                json!({ "spent": false }).to_string(),
            ),
            // vout 1: spent in mempool (confirmed == false)
            ("GET", p) if p == format!("/api/tx/{txid_confirmed}/outspend/1") => (
                200,
                "application/json",
                json!({ "spent": true, "status": { "confirmed": false } }).to_string(),
            ),
            // vout 2: spent in a confirmed block
            ("GET", p) if p == format!("/api/tx/{txid_confirmed}/outspend/2") => (
                200,
                "application/json",
                json!({ "spent": true, "status": { "confirmed": true, "block_height": 5 } })
                    .to_string(),
            ),
            ("GET", p) if p == format!("/api/tx/{txid_confirmed}") => (
                200,
                "application/json",
                json!({
                    "txid": txid_confirmed.to_string(),
                    "status": { "confirmed": true, "block_height": 4 },
                    "vout": [
                        { "value": 100_000, "scriptpubkey": spk_hex_c },
                        { "value": 200_000, "scriptpubkey": spk_hex_c },
                        { "value": 300_000, "scriptpubkey": spk_hex_c }
                    ]
                })
                .to_string(),
            ),
            // Unconfirmed creation tx
            ("GET", p) if p == format!("/api/tx/{txid_unconfirmed}/outspend/0") => (
                200,
                "application/json",
                json!({ "spent": false }).to_string(),
            ),
            ("GET", p) if p == format!("/api/tx/{txid_unconfirmed}") => (
                200,
                "application/json",
                json!({
                    "txid": txid_unconfirmed.to_string(),
                    "status": { "confirmed": false },
                    "vout": [
                        { "value": 50_000, "scriptpubkey": spk_hex_c }
                    ]
                })
                .to_string(),
            ),
            // Missing tx -> 404
            ("GET", p) if p == format!("/api/tx/{txid_missing}/outspend/0") => {
                (404, "text/plain", "Transaction not found".to_string())
            }
            ("POST", "/api/tx") if body == ok_hex_c => {
                (200, "text/plain", broadcast_ok_txid.to_string())
            }
            ("POST", "/api/tx") if body == mismatch_hex_c => {
                // Return wrong txid to trigger client verification failure.
                (200, "text/plain", txid_confirmed.to_string())
            }
            ("POST", "/api/tx") if body == err_hex_c => (
                400,
                "text/plain",
                "sendrawtransaction RPC error: {\"code\":-27,\"message\":\"Transaction already in block chain\"}".to_string(),
            ),
            other => panic!("unexpected request: {other:?}"),
        })
        .await;

        let esplora =
            EsploraBackend::new(&url, Network::Regtest, ChainProfile::Core30DefaultRegtest)
                .unwrap();

        let tip = esplora.tip().await.unwrap();
        assert_eq!(tip.height, 5);
        assert_eq!(tip.hash, tip_hash);

        // vout 0: unspent confirmed -> both get_txout & get_confirmed_txout return Some.
        let op0 = OutPoint::new(txid_confirmed, 0);
        let out0 = esplora.get_txout(op0).await.unwrap().unwrap();
        assert_eq!(out0.value, Amount::from_sat(100_000));
        assert_eq!(out0.script_pubkey, addr.script_pubkey());
        assert_eq!(esplora.get_confirmed_txout(op0).await.unwrap(), Some(out0));

        // vout 1: mempool-spent -> get_txout is None, get_confirmed_txout is STILL Some!
        let op1 = OutPoint::new(txid_confirmed, 1);
        assert!(esplora.get_txout(op1).await.unwrap().is_none());
        let conf1 = esplora.get_confirmed_txout(op1).await.unwrap().unwrap();
        assert_eq!(conf1.value, Amount::from_sat(200_000));

        // vout 2: confirmed-spent -> both are None.
        let op2 = OutPoint::new(txid_confirmed, 2);
        assert!(esplora.get_txout(op2).await.unwrap().is_none());
        assert!(esplora.get_confirmed_txout(op2).await.unwrap().is_none());

        // Unconfirmed creation -> get_txout is Some, get_confirmed_txout is None.
        let op_unconf = OutPoint::new(txid_unconfirmed, 0);
        assert_eq!(
            esplora.get_txout(op_unconf).await.unwrap().unwrap().value,
            Amount::from_sat(50_000)
        );
        assert!(esplora.get_confirmed_txout(op_unconf).await.unwrap().is_none());

        // Missing tx (404) -> both are None.
        let op_missing = OutPoint::new(txid_missing, 0);
        assert!(esplora.get_txout(op_missing).await.unwrap().is_none());
        assert!(esplora.get_confirmed_txout(op_missing).await.unwrap().is_none());

        // Broadcast happy path.
        assert_eq!(
            esplora.broadcast(&broadcast_ok_tx).await.unwrap(),
            broadcast_ok_txid
        );

        // Broadcast txid mismatch -> Verification error.
        let err = esplora.broadcast(&broadcast_mismatch_tx).await.unwrap_err();
        assert!(matches!(err, BtcError::Verification(_)), "got: {err}");

        // Broadcast HTTP 400 -> BtcError::Rpc preserving message for already-known detection.
        let err = esplora.broadcast(&broadcast_err_tx).await.unwrap_err();
        match err {
            BtcError::Rpc { code, message } => {
                assert_eq!(code, -400);
                assert!(message.contains("already in block chain"));
            }
            other => panic!("expected BtcError::Rpc, got: {other}"),
        }
    }

    #[tokio::test]
    async fn checkpoint_with_retarget_period_start_and_reorg_detection() {
        // 1. Valid 11-block window (heights 5..=15) on regtest matching SimChain::checkpoint.
        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        sim.mine(15);
        let blocks = sim.blocks_from(0);
        let sim_cp = sim.checkpoint(15).unwrap();

        let blocks_ok = blocks.clone();
        let url_ok = spawn_mock_esplora_server(move |method, path, _body| {
            assert_eq!(method, "GET");
            if let Some(h_str) = path.strip_prefix("/api/block-height/") {
                let h: usize = h_str.parse().unwrap();
                return (200, "text/plain", blocks_ok[h].1.block_hash().to_string());
            }
            if let Some(rest) = path.strip_prefix("/api/block/") {
                if let Some(hash_str) = rest.strip_suffix("/header") {
                    let (_, blk) = blocks_ok
                        .iter()
                        .find(|(_, b)| b.block_hash().to_string() == hash_str)
                        .unwrap();
                    return (200, "text/plain", hex::encode(consensus::serialize(&blk.header)));
                }
                if let Some(hash_str) = rest.strip_suffix("/status") {
                    let (h, _) = blocks_ok
                        .iter()
                        .find(|(_, b)| b.block_hash().to_string() == hash_str)
                        .unwrap();
                    return (
                        200,
                        "application/json",
                        json!({ "in_best_chain": true, "height": h }).to_string(),
                    );
                }
            }
            panic!("unexpected request: {path}");
        })
        .await;

        let esplora_ok = EsploraBackend::new(
            &url_ok,
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();
        let esplora_cp = esplora_ok.checkpoint(15).await.unwrap();
        assert_eq!(esplora_cp.commitment(), sim_cp.commitment());

        // 2. Retarget `period_start` branch on Core30Signet (retarget_interval = Some(2016)).
        let signet_genesis = bitcoin::constants::genesis_block(Network::Signet);
        let signet_hash = signet_genesis.block_hash();
        let signet_header_hex = hex::encode(consensus::serialize(&signet_genesis.header));
        let height_fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let height_fetches_srv = height_fetches.clone();

        let url_signet = spawn_mock_esplora_server(move |method, path, _body| {
            assert_eq!(method, "GET");
            if path == "/api/block-height/0" {
                height_fetches_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return (200, "text/plain", signet_hash.to_string());
            }
            if path == format!("/api/block/{signet_hash}/header") {
                return (200, "text/plain", signet_header_hex.clone());
            }
            if path == format!("/api/block/{signet_hash}/status") {
                return (
                    200,
                    "application/json",
                    json!({ "in_best_chain": true, "height": 0 }).to_string(),
                );
            }
            panic!("unexpected request: {path}");
        })
        .await;

        let esplora_signet =
            EsploraBackend::new(&url_signet, Network::Signet, ChainProfile::Core30Signet).unwrap();
        let signet_cp = esplora_signet.checkpoint(0).await.unwrap();
        let expected_signet_cp = Checkpoint::genesis(ChainProfile::Core30Signet).unwrap();
        assert_eq!(signet_cp.commitment(), expected_signet_cp.commitment());
        // Height 0 fetched once for anchor and once for retarget period_start.
        assert_eq!(height_fetches.load(std::sync::atomic::Ordering::SeqCst), 2);

        // 3. Reorg detection: return block 2's hash & valid header at height 10 so
        // header.prev_blockhash != prev.block_hash().
        let blocks_reorg = blocks.clone();
        let url_reorg = spawn_mock_esplora_server(move |method, path, _body| {
            assert_eq!(method, "GET");
            if let Some(h_str) = path.strip_prefix("/api/block-height/") {
                let h: usize = h_str.parse().unwrap();
                let mapped = if h == 10 { 2 } else { h };
                return (
                    200,
                    "text/plain",
                    blocks_reorg[mapped].1.block_hash().to_string(),
                );
            }
            if let Some(rest) = path.strip_prefix("/api/block/") {
                if let Some(hash_str) = rest.strip_suffix("/header") {
                    let (_, blk) = blocks_reorg
                        .iter()
                        .find(|(_, b)| b.block_hash().to_string() == hash_str)
                        .unwrap();
                    return (200, "text/plain", hex::encode(consensus::serialize(&blk.header)));
                }
            }
            panic!("unexpected request: {path}");
        })
        .await;

        let esplora_reorg = EsploraBackend::new(
            &url_reorg,
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();
        let err = esplora_reorg.checkpoint(15).await.unwrap_err();
        assert!(
            matches!(err, BtcError::Checkpoint(ref msg) if msg.contains("reorganized")),
            "expected reorg Checkpoint error, got: {err}"
        );
    }

    #[tokio::test]
    async fn estimate_feerate_selection_and_fallbacks() {
        let url_full = spawn_mock_esplora_server(move |_m, path, _b| {
            assert_eq!(path, "/api/fee-estimates");
            (
                200,
                "application/json",
                json!({
                    "2": 51.0,
                    "6": 12.5,
                    "10": 5.0,
                    "1008": 1.2
                })
                .to_string(),
            )
        })
        .await;
        let esplora =
            EsploraBackend::new(&url_full, Network::Bitcoin, ChainProfile::Core30Mainnet).unwrap();

        // Exact match with integer float 51.0 -> 51 (no phantom +1).
        assert_eq!(esplora.estimate_feerate_sat_per_vb(2).await.unwrap(), 51);
        // Exact match with fractional float 12.5 -> 13.
        assert_eq!(esplora.estimate_feerate_sat_per_vb(6).await.unwrap(), 13);
        // Conservative fallback (largest key <= target): target 8 -> key 6 (13), not key 10 (5).
        assert_eq!(esplora.estimate_feerate_sat_per_vb(8).await.unwrap(), 13);
        // Target smaller than smallest key (1 < 2) -> smallest available key 2 (51).
        assert_eq!(esplora.estimate_feerate_sat_per_vb(1).await.unwrap(), 51);
        // Clamps conf_target 5000 -> 1008 -> 2.
        assert_eq!(esplora.estimate_feerate_sat_per_vb(5000).await.unwrap(), 2);

        // Empty map -> falls back to 1 sat/vB.
        let url_empty = spawn_mock_esplora_server(move |_m, path, _b| {
            assert_eq!(path, "/api/fee-estimates");
            (200, "application/json", "{}".to_string())
        })
        .await;
        let esplora_empty =
            EsploraBackend::new(&url_empty, Network::Regtest, ChainProfile::Core30DefaultRegtest)
                .unwrap();
        assert_eq!(esplora_empty.estimate_feerate_sat_per_vb(3).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn get_address_txs_paginates_confirmed_history() {
        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        let addr = sim.new_wallet("paginated").new_address();

        let make_tx = |i: u8| {
            let mut bytes = [0u8; 32];
            bytes[0] = i;
            let txid: Txid = bitcoin::hashes::Hash::from_byte_array(bytes);
            json!({
                "txid": txid.to_string(),
                "status": {
                    "confirmed": true,
                    "block_height": 100u32 + (i as u32),
                    "block_time": 1_700_000_000u64 + (i as u64)
                }
            })
        };

        let page1: Vec<_> = (1u8..=25).map(make_tx).collect();
        let last_txid_page1 = page1.last().unwrap()["txid"].as_str().unwrap().to_string();
        let page2: Vec<_> = (26u8..=28).map(make_tx).collect();

        let addr_str = addr.to_string();
        let page1_json = serde_json::to_string(&page1).unwrap();
        let page2_json = serde_json::to_string(&page2).unwrap();

        let url = spawn_mock_esplora_server(move |_m, path, _b| {
            if path == format!("/api/address/{addr_str}/txs") {
                (200, "application/json", page1_json.clone())
            } else if path == format!("/api/address/{addr_str}/txs/chain/{last_txid_page1}") {
                (200, "application/json", page2_json.clone())
            } else {
                panic!("unexpected path: {path}");
            }
        })
        .await;

        let esplora =
            EsploraBackend::new(&url, Network::Regtest, ChainProfile::Core30DefaultRegtest)
                .unwrap();
        let txs = esplora.get_address_txs(&addr).await.unwrap();
        assert_eq!(txs.len(), 28);
    }
}
