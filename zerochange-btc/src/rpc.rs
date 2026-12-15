//! Bitcoin Core JSON-RPC backend implementing [`ChainSource`] and [`BitcoinWallet`].

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bitcoin::block::Header;
use bitcoin::consensus;
use bitcoin::psbt::PsbtSighashType;
use bitcoin::sighash::EcdsaSighashType;
use bitcoin::{
    Address, Amount, Block, BlockHash, Network, OutPoint, Psbt, ScriptBuf, Transaction, TxOut, Txid,
};
use licash::chain::Checkpoint;
use licash::spend::ChainProfile;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::util::{
    build_checkpoint_from_headers, error_snippet, percent_decode, read_capped_bytes,
    sanitize_http_error, validate_hostport,
};
use crate::{BitcoinWallet, BoxFuture, BtcError, ChainSource, ChainTip, WalletUtxo};

/// Maximum JSON-RPC response payload accepted from Bitcoin Core (16 MiB, covers full hex blocks).
const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Parsed components of a Bitcoin Core RPC URL.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ParsedRpcUrl {
    /// Sanitized HTTP(S) endpoint without credentials (`http://host:port[/path]`).
    pub endpoint: String,
    /// Optional `Authorization: Basic ...` header value.
    pub auth_header: Option<Zeroizing<String>>,
}

impl fmt::Debug for ParsedRpcUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedRpcUrl")
            .field("endpoint", &self.endpoint)
            .field("has_auth", &self.auth_header.is_some())
            .finish()
    }
}

/// Parse an RPC URL of the form `http[s]://[user[:pass]@]host[:port][/wallet/name]`.
pub(crate) fn parse_rpc_url(raw: &str) -> Result<ParsedRpcUrl, BtcError> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        return Err(BtcError::InvalidUrl(
            "RPC URL must start with http:// or https://".into(),
        ));
    };

    if rest.is_empty() {
        return Err(BtcError::InvalidUrl("missing host in RPC URL".into()));
    }

    // Split authority and path at the first '/'.
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() {
        return Err(BtcError::InvalidUrl("empty authority in RPC URL".into()));
    }

    // Split optional userinfo@hostport using the last '@' in authority so passwords
    // containing literal '@' still parse if unencoded.
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(idx) => (Some(&authority[..idx]), &authority[idx + 1..]),
        None => (None, authority),
    };

    validate_hostport(hostport, "RPC URL")?;

    let auth_header = match userinfo {
        Some(info) => {
            let (raw_user, raw_pass) = match info.find(':') {
                Some(idx) => (&info[..idx], &info[idx + 1..]),
                None => (info, ""),
            };
            let user = Zeroizing::new(percent_decode(raw_user, "RPC URL")?);
            let pass = Zeroizing::new(percent_decode(raw_pass, "RPC URL")?);
            let combined = Zeroizing::new(format!("{}:{}", *user, *pass));
            let encoded = Zeroizing::new(BASE64_STANDARD.encode(combined.as_bytes()));
            Some(Zeroizing::new(format!("Basic {}", *encoded)))
        }
        None => None,
    };

    Ok(ParsedRpcUrl {
        endpoint: format!("{scheme}://{hostport}{path}"),
        auth_header,
    })
}

/// Verbose block header info returned by Bitcoin Core's `getblockheader <hash> true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeaderInfo {
    pub hash: String,
    pub confirmations: i64,
    pub height: u32,
    pub version: i32,
    pub merkleroot: String,
    pub time: u32,
    pub mediantime: u32,
    pub nonce: u32,
    pub bits: String,
    pub chainwork: String,
    #[serde(default)]
    pub previousblockhash: Option<String>,
    #[serde(default)]
    pub nextblockhash: Option<String>,
}

/// Bitcoin Core JSON-RPC backend.
pub struct CoreRpcBackend {
    client: reqwest::Client,
    endpoint: String,
    auth_header: Option<Zeroizing<String>>,
    network: Network,
    profile: ChainProfile,
    next_id: AtomicU64,
}

impl fmt::Debug for CoreRpcBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreRpcBackend")
            .field("endpoint", &self.endpoint)
            .field("has_auth", &self.auth_header.is_some())
            .field("network", &self.network)
            .field("profile", &self.profile)
            .finish()
    }
}

#[derive(Deserialize)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<RpcErrorObj>,
}

#[derive(Deserialize)]
struct RpcErrorObj {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct RpcUnspent {
    txid: String,
    vout: u32,
    #[serde(rename = "scriptPubKey")]
    script_pub_key: String,
    amount: f64,
    confirmations: u32,
    #[serde(default)]
    spendable: Option<bool>,
}

#[derive(Deserialize)]
struct RpcTxOut {
    value: f64,
    #[serde(rename = "scriptPubKey")]
    script_pub_key: RpcScriptPubKey,
}

#[derive(Deserialize)]
struct RpcScriptPubKey {
    hex: String,
}

#[derive(Deserialize)]
struct RpcWalletProcessPsbt {
    psbt: String,
}

#[derive(Deserialize)]
struct RpcEstimateSmartFee {
    #[serde(default)]
    feerate: Option<f64>,
}

#[derive(Deserialize)]
struct RpcMempoolInfo {
    #[serde(default)]
    mempoolminfee: Option<f64>,
    #[serde(default)]
    minrelaytxfee: Option<f64>,
}

/// Convert a Bitcoin Core feerate in BTC/kvB into a conservative sat/vB estimate (always >= 1).
///
/// Returns `None` for non-positive, non-finite, or overflowing rates.
pub fn btc_per_kvb_to_sat_per_vb(rate: f64) -> Option<u64> {
    if !rate.is_finite() || rate <= 0.0 {
        return None;
    }
    let sat_per_kvb = Amount::from_btc(rate).ok()?.to_sat();
    Some(sat_per_kvb.div_ceil(1_000).max(1))
}

impl CoreRpcBackend {
    /// Construct a new Bitcoin Core RPC client.
    ///
    /// Accepts URLs such as `http://user:pass@127.0.0.1:18443` or
    /// `http://user:pass@127.0.0.1:18443/wallet/zerochange`.
    pub fn new(rpc_url: &str, network: Network, profile: ChainProfile) -> Result<Self, BtcError> {
        let parsed = parse_rpc_url(rpc_url)?;
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(sanitize_http_error)?;

        Ok(Self {
            client,
            endpoint: parsed.endpoint,
            auth_header: parsed.auth_header,
            network,
            profile,
            next_id: AtomicU64::new(1),
        })
    }

    /// Sanitized RPC endpoint URL (credentials stripped).
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Configured Licash chain profile.
    pub fn profile(&self) -> ChainProfile {
        self.profile
    }

    /// Perform a raw JSON-RPC call whose `result` must be non-null.
    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T, BtcError> {
        let opt = self.call_nullable::<T>(method, params).await?;
        opt.ok_or_else(|| {
            BtcError::Other(format!(
                "Bitcoin Core RPC `{method}` returned unexpected null result"
            ))
        })
    }

    /// Perform a raw JSON-RPC call whose `result` may legitimately be `null`.
    async fn call_nullable<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Option<T>, BtcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(method, id, endpoint = %self.endpoint, "sending Bitcoin Core JSON-RPC request");
        let body = json!({
            "jsonrpc": "1.0",
            "id": id,
            "method": method,
            "params": params,
        });

        let mut req = self.client.post(&self.endpoint).json(&body);
        if let Some(auth) = &self.auth_header {
            req = req.header(reqwest::header::AUTHORIZATION, auth.as_str());
        }

        let resp = req.send().await.map_err(sanitize_http_error)?;
        let status = resp.status();
        let bytes = read_capped_bytes(resp, MAX_RPC_RESPONSE_BYTES).await?;

        // Bitcoin Core returns HTTP 500 with a JSON-RPC error payload on RPC failures;
        // attempt to decode the JSON-RPC envelope before falling back to HTTP status.
        match serde_json::from_slice::<RpcResponse<T>>(&bytes) {
            Ok(envelope) => {
                if let Some(err) = envelope.error {
                    return Err(BtcError::Rpc {
                        code: err.code,
                        message: err.message,
                    });
                }
                if !status.is_success() {
                    return Err(BtcError::Other(format!(
                        "Bitcoin Core RPC `{method}` HTTP status {status}"
                    )));
                }
                Ok(envelope.result)
            }
            Err(json_err) => {
                if !status.is_success() {
                    let snippet = error_snippet(&bytes);
                    return Err(BtcError::Other(format!(
                        "Bitcoin Core RPC `{method}` failed with HTTP {status}: {snippet}"
                    )));
                }
                Err(BtcError::Json(json_err))
            }
        }
    }

    /// Call `getblockcount`.
    pub async fn get_block_count(&self) -> Result<u32, BtcError> {
        self.call("getblockcount", json!([])).await
    }

    /// Call `getblockhash`.
    pub async fn get_block_hash(&self, height: u32) -> Result<BlockHash, BtcError> {
        let hash_hex: String = self.call("getblockhash", json!([height])).await?;
        BlockHash::from_str(&hash_hex)
            .map_err(|e| BtcError::Other(format!("invalid block hash `{hash_hex}`: {e}")))
    }

    /// Call `getblockheader <hash> false` and decode the raw 80-byte block header,
    /// verifying `header.block_hash() == *hash`.
    pub async fn get_block_header(&self, hash: &BlockHash) -> Result<Header, BtcError> {
        let raw_hex: String = self
            .call("getblockheader", json!([hash.to_string(), false]))
            .await?;
        let raw = hex::decode(&raw_hex)?;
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
                "Bitcoin Core returned header with hash {computed}, expected {hash}"
            )));
        }
        Ok(header)
    }

    /// Call `getblock <hash> 0` and decode the raw Bitcoin [`Block`].
    pub async fn get_block(&self, hash: &BlockHash) -> Result<Block, BtcError> {
        let raw_hex: String = self.call("getblock", json!([hash.to_string(), 0])).await?;
        let raw = hex::decode(&raw_hex)?;
        consensus::deserialize(&raw).map_err(|e| BtcError::Consensus(e.to_string()))
    }

    /// Call `getblockheader <hash> true` for verbose header metadata including `chainwork`.
    pub async fn get_block_header_info(
        &self,
        hash: &BlockHash,
    ) -> Result<BlockHeaderInfo, BtcError> {
        self.call("getblockheader", json!([hash.to_string(), true]))
            .await
    }

    async fn tip_impl(&self) -> Result<ChainTip, BtcError> {
        let height = self.get_block_count().await?;
        let hash = self.get_block_hash(height).await?;
        Ok(ChainTip { height, hash })
    }

    async fn list_unspent_impl(&self, min_conf: u32) -> Result<Vec<WalletUtxo>, BtcError> {
        let entries: Vec<RpcUnspent> = self.call("listunspent", json!([min_conf])).await?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.spendable == Some(false) {
                continue;
            }
            let txid = Txid::from_str(&entry.txid)
                .map_err(|e| BtcError::Other(format!("invalid txid `{}`: {e}", entry.txid)))?;
            let amount = Amount::from_btc(entry.amount).map_err(|e| {
                BtcError::Other(format!("invalid BTC amount {}: {e}", entry.amount))
            })?;
            let script_bytes = hex::decode(&entry.script_pub_key)?;
            out.push(WalletUtxo {
                outpoint: OutPoint::new(txid, entry.vout),
                amount_sat: amount.to_sat(),
                script_pubkey: ScriptBuf::from_bytes(script_bytes),
                confirmations: entry.confirmations,
                pubkey: None,
            });
        }
        Ok(out)
    }

    async fn fresh_address_impl(&self) -> Result<Address, BtcError> {
        let addr_str: String = self.call("getnewaddress", json!(["", "bech32"])).await?;
        let unchecked = Address::from_str(&addr_str)
            .map_err(|e| BtcError::Address(format!("invalid address `{addr_str}`: {e}")))?;
        unchecked
            .require_network(self.network)
            .map_err(|e| BtcError::Address(e.to_string()))
    }

    async fn get_txout_with_mempool(
        &self,
        outpoint: OutPoint,
        include_mempool: bool,
    ) -> Result<Option<TxOut>, BtcError> {
        let res: Option<RpcTxOut> = self
            .call_nullable(
                "gettxout",
                json!([outpoint.txid.to_string(), outpoint.vout, include_mempool]),
            )
            .await?;
        match res {
            None => Ok(None),
            Some(txout) => {
                let value = Amount::from_btc(txout.value).map_err(|e| {
                    BtcError::Other(format!("invalid txout BTC value {}: {e}", txout.value))
                })?;
                let script_bytes = hex::decode(&txout.script_pub_key.hex)?;
                Ok(Some(TxOut {
                    value,
                    script_pubkey: ScriptBuf::from_bytes(script_bytes),
                }))
            }
        }
    }

    async fn sign_psbt_inputs_impl(
        &self,
        psbt: &Psbt,
        inputs_to_sign: &[OutPoint],
    ) -> Result<Psbt, BtcError> {
        if psbt.inputs.len() != psbt.unsigned_tx.input.len() {
            return Err(BtcError::Psbt("PSBT input metadata length mismatch".into()));
        }
        let allowed: HashSet<OutPoint> = inputs_to_sign.iter().copied().collect();
        for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
            if !allowed.contains(&txin.previous_output) {
                continue;
            }
            if let Some(ty) = psbt.inputs[idx].sighash_type {
                if ty != PsbtSighashType::from(EcdsaSighashType::All) {
                    return Err(BtcError::Signing(format!(
                        "refusing to sign input {idx} with non-SIGHASH_ALL sighash type {ty}"
                    )));
                }
            }
        }
        let psbt_b64 = BASE64_STANDARD.encode(psbt.serialize());
        // Pass finalize=false so partial_sigs remain intact for multi-party PSBTs.
        let processed: RpcWalletProcessPsbt = self
            .call(
                "walletprocesspsbt",
                json!([psbt_b64, true, "ALL", true, false]),
            )
            .await?;
        let raw = BASE64_STANDARD.decode(&processed.psbt)?;
        let signed = Psbt::deserialize(&raw).map_err(|e| BtcError::Psbt(e.to_string()))?;

        if signed.unsigned_tx != psbt.unsigned_tx || signed.inputs.len() != psbt.inputs.len() {
            return Err(BtcError::Psbt(
                "walletprocesspsbt returned a PSBT with mismatched unsigned transaction".into(),
            ));
        }

        // Defense-in-depth: refuse to return any PSBT where Bitcoin Core added a signature
        // (legacy, SegWit v0, or Taproot) to an input outside the explicit `inputs_to_sign` allowlist.
        for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
            if allowed.contains(&txin.previous_output) {
                continue;
            }
            let before = &psbt.inputs[idx];
            let after = &signed.inputs[idx];
            if after.partial_sigs != before.partial_sigs
                || after.final_script_witness != before.final_script_witness
                || after.final_script_sig != before.final_script_sig
                || after.tap_key_sig != before.tap_key_sig
                || after.tap_script_sigs != before.tap_script_sigs
            {
                return Err(BtcError::Signing(format!(
                    "refusing to return signature for unapproved wallet input {}",
                    txin.previous_output
                )));
            }
        }

        Ok(signed)
    }

    async fn broadcast_impl(&self, tx: &Transaction) -> Result<Txid, BtcError> {
        let tx_hex = consensus::encode::serialize_hex(tx);
        let expected_txid = tx.compute_txid();
        let txid_str: String = self.call("sendrawtransaction", json!([tx_hex])).await?;
        let returned = Txid::from_str(&txid_str)
            .map_err(|e| BtcError::Other(format!("invalid txid `{txid_str}`: {e}")))?;
        if returned != expected_txid {
            return Err(BtcError::Verification(format!(
                "Bitcoin Core broadcast returned txid {returned}, expected {expected_txid}"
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

        let anchor_hash = anchor_hash
            .ok_or_else(|| BtcError::Checkpoint("checkpoint height range was empty".into()))?;
        let info = self.get_block_header_info(&anchor_hash).await?;
        if info.height != height || info.confirmations < 1 {
            return Err(BtcError::Checkpoint(format!(
                "block {anchor_hash} is not active at height {height} (confirmations={})",
                info.confirmations
            )));
        }
        // Validate that chainwork hex returned by Bitcoin Core is well-formed.
        let _chainwork = hex::decode(&info.chainwork).map_err(|e| {
            BtcError::Checkpoint(format!("invalid chainwork hex `{}`: {e}", info.chainwork))
        })?;

        let period_start = match self.profile.retarget_interval() {
            Some(interval) => {
                let first_height = height - (height % interval);
                let first_hash = self.get_block_hash(first_height).await?;
                let first_header = self.get_block_header(&first_hash).await?;
                Some(first_header.time)
            }
            None => None,
        };

        build_checkpoint_from_headers(self.profile, height, &headers, period_start)
    }

    async fn estimate_feerate_sat_per_vb_impl(&self, conf_target: u32) -> Result<u64, BtcError> {
        let target = conf_target.clamp(1, 1008);
        let est: RpcEstimateSmartFee = self
            .call("estimatesmartfee", json!([target, "CONSERVATIVE"]))
            .await?;
        let smart_fee = est.feerate.and_then(btc_per_kvb_to_sat_per_vb);

        let mempool_floor = match self
            .call::<RpcMempoolInfo>("getmempoolinfo", json!([]))
            .await
        {
            Ok(mempool) => {
                let min_fee = mempool.mempoolminfee.and_then(btc_per_kvb_to_sat_per_vb);
                let relay_fee = mempool.minrelaytxfee.and_then(btc_per_kvb_to_sat_per_vb);
                match (min_fee, relay_fee) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) | (None, Some(a)) => Some(a),
                    (None, None) => None,
                }
            }
            Err(_) if smart_fee.is_some() => None,
            Err(err) => return Err(err),
        };

        Ok(match (smart_fee, mempool_floor) {
            (Some(s), Some(m)) => s.max(m).max(1),
            (Some(s), None) => s.max(1),
            (None, Some(m)) => m.max(1),
            (None, None) => 1,
        })
    }
}

impl ChainSource for CoreRpcBackend {
    fn network(&self) -> Network {
        self.network
    }

    fn tip(&self) -> BoxFuture<'_, Result<ChainTip, BtcError>> {
        Box::pin(self.tip_impl())
    }

    fn get_txout(&self, outpoint: OutPoint) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        Box::pin(self.get_txout_with_mempool(outpoint, true))
    }

    fn get_confirmed_txout(
        &self,
        outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<TxOut>, BtcError>> {
        Box::pin(self.get_txout_with_mempool(outpoint, false))
    }

    fn broadcast(&self, tx: &Transaction) -> BoxFuture<'_, Result<Txid, BtcError>> {
        let tx = tx.clone();
        Box::pin(async move { self.broadcast_impl(&tx).await })
    }

    fn checkpoint(&self, height: u32) -> BoxFuture<'_, Result<Checkpoint, BtcError>> {
        Box::pin(self.checkpoint_impl(height))
    }

    fn estimate_feerate_sat_per_vb(
        &self,
        conf_target: u32,
    ) -> BoxFuture<'_, Result<u64, BtcError>> {
        Box::pin(self.estimate_feerate_sat_per_vb_impl(conf_target))
    }
}

impl BitcoinWallet for CoreRpcBackend {
    fn list_unspent(&self, min_conf: u32) -> BoxFuture<'_, Result<Vec<WalletUtxo>, BtcError>> {
        Box::pin(self.list_unspent_impl(min_conf))
    }

    fn fresh_address(&self) -> BoxFuture<'_, Result<Address, BtcError>> {
        Box::pin(self.fresh_address_impl())
    }

    fn sign_psbt_inputs(
        &self,
        psbt: &Psbt,
        inputs_to_sign: &[OutPoint],
    ) -> BoxFuture<'_, Result<Psbt, BtcError>> {
        let psbt = psbt.clone();
        let allowed = inputs_to_sign.to_vec();
        Box::pin(async move { self.sign_psbt_inputs_impl(&psbt, &allowed).await })
    }

    fn secret_key_for_outpoint(
        &self,
        _outpoint: OutPoint,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<[u8; 32]>>, BtcError>> {
        Box::pin(async { Ok(None) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SimChain;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parse_rpc_url_with_auth_and_wallet_path() {
        let parsed = parse_rpc_url("http://user:pass@127.0.0.1:18443/wallet/zerochange").unwrap();
        assert_eq!(parsed.endpoint, "http://127.0.0.1:18443/wallet/zerochange");
        let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("user:pass"));
        assert_eq!(
            parsed.auth_header.as_deref().map(String::as_str),
            Some(expected_auth.as_str())
        );
    }

    #[test]
    fn parse_rpc_url_without_auth() {
        let parsed = parse_rpc_url("http://127.0.0.1:18443").unwrap();
        assert_eq!(parsed.endpoint, "http://127.0.0.1:18443");
        assert_eq!(parsed.auth_header, None);
    }

    #[test]
    fn parse_rpc_url_https_and_percent_encoded_credentials() {
        let parsed =
            parse_rpc_url("https://alice%3A1:p%40ss%2Fword@node.example.com:8332/wallet/main")
                .unwrap();
        assert_eq!(parsed.endpoint, "https://node.example.com:8332/wallet/main");
        let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("alice:1:p@ss/word"));
        assert_eq!(
            parsed.auth_header.as_deref().map(String::as_str),
            Some(expected_auth.as_str())
        );
    }

    #[test]
    fn parse_rpc_url_ipv6_and_user_without_password() {
        let parsed = parse_rpc_url("http://rpcuser@[::1]:18443/wallet/test").unwrap();
        assert_eq!(parsed.endpoint, "http://[::1]:18443/wallet/test");
        let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("rpcuser:"));
        assert_eq!(
            parsed.auth_header.as_deref().map(String::as_str),
            Some(expected_auth.as_str())
        );
    }

    #[test]
    fn parse_rpc_url_rejects_malformed_inputs() {
        for bad in [
            "",
            "ftp://127.0.0.1:18443",
            "127.0.0.1:18443",
            "http://",
            "http://user:pass@",
            "http://127.0.0.1:0",
            "http://127.0.0.1:notaport",
            "http://[::1:18443",
            "http://user:pass%2@127.0.0.1:18443",
        ] {
            assert!(
                matches!(parse_rpc_url(bad), Err(BtcError::InvalidUrl(_))),
                "expected InvalidUrl for `{bad}`"
            );
        }
    }

    #[test]
    fn core_rpc_backend_new_and_debug_redacts_credentials() {
        let backend = CoreRpcBackend::new(
            "http://alice:supersecret@127.0.0.1:18443/wallet/cj",
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();

        assert_eq!(backend.network(), Network::Regtest);
        assert_eq!(backend.profile(), ChainProfile::Core30DefaultRegtest);
        assert_eq!(backend.endpoint(), "http://127.0.0.1:18443/wallet/cj");

        let dbg = format!("{backend:?}");
        assert!(dbg.contains("127.0.0.1:18443/wallet/cj"));
        assert!(!dbg.contains("supersecret"));
        assert!(!dbg.contains("alice"));
    }

    /// Minimal HTTP/1.1 mock JSON-RPC responder to test `CoreRpcBackend` wire protocol.
    async fn spawn_mock_rpc_server<F>(handler: F) -> String
    where
        F: Fn(&str, &Value) -> (u16, Value) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = std::sync::Arc::new(handler);

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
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

                    let req_json: Value =
                        serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap();
                    let (status, resp_json) = handler(&headers_str, &req_json);
                    let resp_body = serde_json::to_vec(&resp_json).unwrap();
                    let status_text = if status == 200 {
                        "OK"
                    } else {
                        "Internal Server Error"
                    };
                    let http = format!(
                        "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                });
            }
        });

        format!("http://rpcuser:rpcpass@{addr}/wallet/test")
    }

    #[tokio::test]
    async fn core_rpc_backend_wire_roundtrip_and_checkpoint() {
        let sim = SimChain::new(ChainProfile::Core30DefaultRegtest);
        sim.mine(3);
        let blocks = sim.blocks_from(0);
        let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("rpcuser:rpcpass"));
        let sample_wallet = sim.new_wallet("sample");
        let sample_addr = sample_wallet.new_address();

        let blocks_clone = blocks.clone();
        let addr_clone = sample_addr.clone();
        let url = spawn_mock_rpc_server(move |headers, req| {
            assert!(
                headers
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case(&format!("authorization: {expected_auth}"))),
                "missing/wrong Basic auth header in: {headers}"
            );
            let method = req["method"].as_str().unwrap();
            let params = req["params"].as_array().unwrap();
            let id = req["id"].clone();

            match method {
                "getblockcount" => (200, json!({"result": 3, "error": null, "id": id})),
                "getblockhash" => {
                    let h = params[0].as_u64().unwrap() as usize;
                    let hash = blocks_clone[h].1.block_hash().to_string();
                    (200, json!({"result": hash, "error": null, "id": id}))
                }
                "getblockheader" => {
                    let hash_str = params[0].as_str().unwrap();
                    let verbose = params[1].as_bool().unwrap();
                    let (h, blk) = blocks_clone
                        .iter()
                        .find(|(_, b)| b.block_hash().to_string() == hash_str)
                        .unwrap();
                    if verbose {
                        (
                            200,
                            json!({
                                "result": {
                                    "hash": hash_str,
                                    "confirmations": (blocks_clone.len() as i64) - (*h as i64),
                                    "height": h,
                                    "version": blk.header.version.to_consensus(),
                                    "merkleroot": blk.header.merkle_root.to_string(),
                                    "time": blk.header.time,
                                    "mediantime": blk.header.time,
                                    "nonce": blk.header.nonce,
                                    "bits": format!("{:08x}", blk.header.bits.to_consensus()),
                                    "chainwork": "0000000000000000000000000000000000000000000000000000000000000008"
                                },
                                "error": null,
                                "id": id
                            }),
                        )
                    } else {
                        let raw_hex = hex::encode(consensus::serialize(&blk.header));
                        (200, json!({"result": raw_hex, "error": null, "id": id}))
                    }
                }
                "getnewaddress" => {
                    assert_eq!(params[1].as_str(), Some("bech32"));
                    (
                        200,
                        json!({"result": addr_clone.to_string(), "error": null, "id": id}),
                    )
                }
                "gettxout" => {
                    let vout = params[1].as_u64().unwrap();
                    let include_mempool = params[2].as_bool().unwrap();
                    if vout == 99 || (vout == 7 && include_mempool) {
                        (200, json!({"result": null, "error": null, "id": id}))
                    } else {
                        (
                            200,
                            json!({
                                "result": {
                                    "value": 0.001,
                                    "scriptPubKey": {
                                        "hex": hex::encode(addr_clone.script_pubkey().as_bytes())
                                    }
                                },
                                "error": null,
                                "id": id
                            }),
                        )
                    }
                }
                "listunspent" => {
                    assert_eq!(params[0].as_u64(), Some(1));
                    (
                        200,
                        json!({
                            "result": [
                                {
                                    "txid": "0000000000000000000000000000000000000000000000000000000000000001",
                                    "vout": 0,
                                    "scriptPubKey": hex::encode(addr_clone.script_pubkey().as_bytes()),
                                    "amount": 0.0025,
                                    "confirmations": 3,
                                    "spendable": true
                                },
                                {
                                    "txid": "0000000000000000000000000000000000000000000000000000000000000002",
                                    "vout": 1,
                                    "scriptPubKey": hex::encode(addr_clone.script_pubkey().as_bytes()),
                                    "amount": 0.5,
                                    "confirmations": 10,
                                    "spendable": false
                                }
                            ],
                            "error": null,
                            "id": id
                        }),
                    )
                }
                "walletprocesspsbt" => {
                    let psbt_b64 = params[0].as_str().unwrap();
                    assert_eq!(params[1].as_bool(), Some(true));
                    assert_eq!(params[2].as_str(), Some("ALL"));
                    (
                        200,
                        json!({
                            "result": {
                                "psbt": psbt_b64,
                                "complete": false
                            },
                            "error": null,
                            "id": id
                        }),
                    )
                }
                "sendrawtransaction" => (
                    500,
                    json!({
                        "result": null,
                        "error": {"code": -25, "message": "bad-txns-inputs-missingorspent"},
                        "id": id
                    }),
                ),
                other => panic!("unexpected RPC method: {other}"),
            }
        })
        .await;

        let rpc = CoreRpcBackend::new(&url, Network::Regtest, ChainProfile::Core30DefaultRegtest)
            .unwrap();

        let tip = rpc.tip().await.unwrap();
        assert_eq!(tip.height, 3);
        assert_eq!(tip.hash, blocks[3].1.block_hash());

        let addr = rpc.fresh_address().await.unwrap();
        assert_eq!(addr, sample_addr);

        let missing = rpc
            .get_txout(OutPoint::new(
                Txid::from_str("0000000000000000000000000000000000000000000000000000000000000001")
                    .unwrap(),
                99,
            ))
            .await
            .unwrap();
        assert!(missing.is_none());

        let present = rpc
            .get_txout(OutPoint::new(
                Txid::from_str("0000000000000000000000000000000000000000000000000000000000000001")
                    .unwrap(),
                0,
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(present.value, Amount::from_sat(100_000));
        assert_eq!(present.script_pubkey, sample_addr.script_pubkey());

        // vout 7 simulates a confirmed UTXO spent in mempool: get_txout(true) -> None,
        // get_confirmed_txout(false) -> Some.
        let mempool_spent_op = OutPoint::new(
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000001")
                .unwrap(),
            7,
        );
        assert!(rpc.get_txout(mempool_spent_op).await.unwrap().is_none());
        let confirmed_only = rpc
            .get_confirmed_txout(mempool_spent_op)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(confirmed_only.value, Amount::from_sat(100_000));

        let rpc_cp = rpc.checkpoint(3).await.unwrap();
        let sim_cp = sim.checkpoint(3).unwrap();
        assert_eq!(rpc_cp.commitment(), sim_cp.commitment());

        let unspent = rpc.list_unspent(1).await.unwrap();
        assert_eq!(unspent.len(), 1);
        assert_eq!(unspent[0].amount_sat, 250_000);
        assert_eq!(unspent[0].confirmations, 3);
        assert_eq!(unspent[0].script_pubkey, sample_addr.script_pubkey());

        let empty_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let psbt = Psbt::from_unsigned_tx(empty_tx.clone()).unwrap();
        let processed = rpc.sign_psbt_inputs(&psbt, &[]).await.unwrap();
        assert_eq!(processed.serialize(), psbt.serialize());

        // Verify JSON-RPC error decoding from HTTP 500 body.
        let err = rpc.broadcast(&empty_tx).await.unwrap_err();
        assert!(matches!(err, BtcError::Rpc { code: -25, .. }));

        assert_eq!(
            rpc.secret_key_for_outpoint(OutPoint::null()).await.unwrap(),
            None
        );
    }

    #[test]
    fn btc_per_kvb_conversion_cases() {
        assert_eq!(btc_per_kvb_to_sat_per_vb(0.00001), Some(1));
        assert_eq!(btc_per_kvb_to_sat_per_vb(0.000001), Some(1));
        assert_eq!(btc_per_kvb_to_sat_per_vb(0.00000001), Some(1));
        assert_eq!(btc_per_kvb_to_sat_per_vb(0.000015), Some(2));
        assert_eq!(btc_per_kvb_to_sat_per_vb(0.00025), Some(25));
        assert_eq!(btc_per_kvb_to_sat_per_vb(0.00051), Some(51));
        assert_eq!(btc_per_kvb_to_sat_per_vb(0.00102), Some(102));
        assert_eq!(btc_per_kvb_to_sat_per_vb(184_467_440_737_095.53), None);
        assert_eq!(btc_per_kvb_to_sat_per_vb(0.0), None);
        assert_eq!(btc_per_kvb_to_sat_per_vb(-0.00001), None);
        assert_eq!(btc_per_kvb_to_sat_per_vb(f64::NAN), None);
        assert_eq!(btc_per_kvb_to_sat_per_vb(f64::INFINITY), None);
        assert_eq!(btc_per_kvb_to_sat_per_vb(f64::NEG_INFINITY), None);
    }

    #[tokio::test]
    async fn core_rpc_sign_psbt_inputs_refuses_non_sighash_all_before_rpc() {
        // Server panics if any RPC call is made — rejection must happen client-side first.
        let url = spawn_mock_rpc_server(move |_headers, req| {
            panic!("unexpected RPC call: {}", req["method"]);
        })
        .await;
        let rpc = CoreRpcBackend::new(&url, Network::Regtest, ChainProfile::Core30DefaultRegtest)
            .unwrap();

        let op = OutPoint::new(
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000001")
                .unwrap(),
            0,
        );
        let unsigned = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: op,
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![],
        };

        for bad_ty in [
            EcdsaSighashType::NonePlusAnyoneCanPay,
            EcdsaSighashType::Single,
        ] {
            let mut psbt = Psbt::from_unsigned_tx(unsigned.clone()).unwrap();
            psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(bad_ty));
            let err = rpc.sign_psbt_inputs(&psbt, &[op]).await.unwrap_err();
            assert!(
                matches!(err, BtcError::Signing(_)),
                "expected Signing error for {bad_ty:?}, got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn core_rpc_estimate_feerate_smartfee_and_mempool_fallback() {
        // 1. estimatesmartfee returns a valid rate (clamping conf_target 0 -> 1); lower mempoolminfee does not reduce it.
        let url_smart = spawn_mock_rpc_server(move |_headers, req| {
            let method = req["method"].as_str().unwrap();
            let params = req["params"].as_array().unwrap();
            let id = req["id"].clone();
            match method {
                "estimatesmartfee" => {
                    assert_eq!(params[0].as_u64(), Some(1));
                    assert_eq!(params[1].as_str(), Some("CONSERVATIVE"));
                    (
                        200,
                        json!({"result": {"feerate": 0.000125, "blocks": 1}, "error": null, "id": id}),
                    )
                }
                "getmempoolinfo" => (
                    200,
                    json!({"result": {"mempoolminfee": 0.00001, "minrelaytxfee": 0.00001}, "error": null, "id": id}),
                ),
                other => panic!("unexpected RPC method: {other}"),
            }
        })
        .await;
        let rpc_smart = CoreRpcBackend::new(
            &url_smart,
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();
        assert_eq!(rpc_smart.estimate_feerate_sat_per_vb(0).await.unwrap(), 13);

        // 2. conf_target > 1008 clamps to 1008, and higher mempoolminfee overrides lower estimatesmartfee.
        let url_spike = spawn_mock_rpc_server(move |_headers, req| {
            let method = req["method"].as_str().unwrap();
            let params = req["params"].as_array().unwrap();
            let id = req["id"].clone();
            match method {
                "estimatesmartfee" => {
                    assert_eq!(params[0].as_u64(), Some(1008));
                    assert_eq!(params[1].as_str(), Some("CONSERVATIVE"));
                    (
                        200,
                        json!({"result": {"feerate": 0.00005, "blocks": 1008}, "error": null, "id": id}),
                    )
                }
                "getmempoolinfo" => (
                    200,
                    json!({"result": {"mempoolminfee": 0.00051, "minrelaytxfee": 0.00001}, "error": null, "id": id}),
                ),
                other => panic!("unexpected RPC method: {other}"),
            }
        })
        .await;
        let rpc_spike = CoreRpcBackend::new(
            &url_spike,
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();
        assert_eq!(
            rpc_spike.estimate_feerate_sat_per_vb(5000).await.unwrap(),
            51
        );

        // 3. getmempoolinfo RPC error is ignored when estimatesmartfee already succeeded.
        let url_best_effort = spawn_mock_rpc_server(move |_headers, req| {
            let method = req["method"].as_str().unwrap();
            let id = req["id"].clone();
            match method {
                "estimatesmartfee" => (
                    200,
                    json!({"result": {"feerate": 0.000125, "blocks": 2}, "error": null, "id": id}),
                ),
                "getmempoolinfo" => (
                    500,
                    json!({"result": null, "error": {"code": -1, "message": "mempool disabled"}, "id": id}),
                ),
                other => panic!("unexpected RPC method: {other}"),
            }
        })
        .await;
        let rpc_best_effort = CoreRpcBackend::new(
            &url_best_effort,
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();
        assert_eq!(
            rpc_best_effort
                .estimate_feerate_sat_per_vb(2)
                .await
                .unwrap(),
            13
        );

        // 4. estimatesmartfee omits feerate -> falls back to getmempoolinfo.
        let url_mempool = spawn_mock_rpc_server(move |_headers, req| {
            let method = req["method"].as_str().unwrap();
            let params = req["params"].as_array().unwrap();
            let id = req["id"].clone();
            match method {
                "estimatesmartfee" => {
                    assert_eq!(params[0].as_u64(), Some(6));
                    assert_eq!(params[1].as_str(), Some("CONSERVATIVE"));
                    (
                        200,
                        json!({"result": {"errors": ["Insufficient data"], "blocks": 6}, "error": null, "id": id}),
                    )
                }
                "getmempoolinfo" => (
                    200,
                    json!({"result": {"mempoolminfee": 0.000035, "minrelaytxfee": 0.00001}, "error": null, "id": id}),
                ),
                other => panic!("unexpected RPC method: {other}"),
            }
        })
        .await;
        let rpc_mempool = CoreRpcBackend::new(
            &url_mempool,
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();
        assert_eq!(rpc_mempool.estimate_feerate_sat_per_vb(6).await.unwrap(), 4);

        // 5. Both estimatesmartfee and getmempoolinfo lack positive fees -> floor at 1 sat/vB.
        let url_floor = spawn_mock_rpc_server(move |_headers, req| {
            let method = req["method"].as_str().unwrap();
            let id = req["id"].clone();
            match method {
                "estimatesmartfee" => (200, json!({"result": {}, "error": null, "id": id})),
                "getmempoolinfo" => (
                    200,
                    json!({"result": {"mempoolminfee": 0.0, "minrelaytxfee": 0.0}, "error": null, "id": id}),
                ),
                other => panic!("unexpected RPC method: {other}"),
            }
        })
        .await;
        let rpc_floor = CoreRpcBackend::new(
            &url_floor,
            Network::Regtest,
            ChainProfile::Core30DefaultRegtest,
        )
        .unwrap();
        assert_eq!(rpc_floor.estimate_feerate_sat_per_vb(3).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn core_rpc_sign_psbt_inputs_refuses_unapproved_taproot_key_sig() {
        let op_allowed = OutPoint::new(
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000011")
                .unwrap(),
            0,
        );
        let op_unapproved = OutPoint::new(
            Txid::from_str("0000000000000000000000000000000000000000000000000000000000000022")
                .unwrap(),
            1,
        );
        let unsigned = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                bitcoin::TxIn {
                    previous_output: op_allowed,
                    script_sig: ScriptBuf::new(),
                    sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: bitcoin::Witness::new(),
                },
                bitcoin::TxIn {
                    previous_output: op_unapproved,
                    script_sig: ScriptBuf::new(),
                    sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: bitcoin::Witness::new(),
                },
            ],
            output: vec![],
        };
        let psbt = Psbt::from_unsigned_tx(unsigned).unwrap();

        let url = spawn_mock_rpc_server(move |_headers, req| {
            let method = req["method"].as_str().unwrap();
            let id = req["id"].clone();
            assert_eq!(method, "walletprocesspsbt");
            let b64 = req["params"][0].as_str().unwrap();
            let mut returned = Psbt::deserialize(&BASE64_STANDARD.decode(b64).unwrap()).unwrap();
            // Simulate Bitcoin Core signing the unapproved Taproot input (index 1).
            let raw_schnorr =
                bitcoin::secp256k1::schnorr::Signature::from_slice(&[0x33u8; 64]).unwrap();
            returned.inputs[1].tap_key_sig = Some(bitcoin::taproot::Signature {
                signature: raw_schnorr,
                sighash_type: bitcoin::sighash::TapSighashType::Default,
            });
            let out_b64 = BASE64_STANDARD.encode(returned.serialize());
            (
                200,
                json!({"result": {"psbt": out_b64, "complete": false}, "error": null, "id": id}),
            )
        })
        .await;

        let rpc = CoreRpcBackend::new(&url, Network::Regtest, ChainProfile::Core30DefaultRegtest)
            .unwrap();
        let err = rpc
            .sign_psbt_inputs(&psbt, &[op_allowed])
            .await
            .unwrap_err();
        assert!(
            matches!(err, BtcError::Signing(ref msg) if msg.contains("unapproved wallet input")),
            "expected unapproved signing refusal for tap_key_sig, got: {err}"
        );
    }
}
