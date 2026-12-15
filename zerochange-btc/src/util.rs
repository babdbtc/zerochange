//! Shared internal helpers for URL validation, capped HTTP reads, checkpoint assembly,
//! file permissions, and P2WPKH PSBT signing.

use std::path::Path;
use std::sync::OnceLock;

use bitcoin::block::Header;
use bitcoin::consensus;
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::PsbtSighashType;
use bitcoin::secp256k1::{All, Message, Secp256k1, SecretKey, SignOnly};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{CompressedPublicKey, Psbt, PublicKey, Transaction, TxOut};
use licash::chain::Checkpoint;
use licash::spend::ChainProfile;

use crate::BtcError;

/// Maximum error body snippet included in diagnostic messages (bytes).
pub(crate) const MAX_ERROR_SNIPPET_BYTES: usize = 512;

/// Shared process-wide `Secp256k1<All>` context (avoids repeated ~100 KB precomp allocations).
pub(crate) fn shared_secp_all() -> &'static Secp256k1<All> {
    static SECP: OnceLock<Secp256k1<All>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::new)
}

/// Shared process-wide `Secp256k1<SignOnly>` context.
pub(crate) fn shared_secp_sign() -> &'static Secp256k1<SignOnly> {
    static SECP: OnceLock<Secp256k1<SignOnly>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::signing_only)
}

/// Strips the URL (which may include query secrets or credentials) from a `reqwest::Error`.
pub(crate) fn sanitize_http_error(err: reqwest::Error) -> BtcError {
    BtcError::Http(err.without_url())
}

/// Reads an HTTP response body in chunks up to `max_bytes`, failing closed instead of OOMing.
pub(crate) async fn read_capped_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BtcError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(BtcError::Other(format!(
                "HTTP response body ({len} bytes) exceeds limit ({max_bytes} bytes)"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(sanitize_http_error)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BtcError::Other(format!(
                "HTTP response body exceeded limit ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Reads an HTTP response body as UTF-8 text up to `max_bytes`.
pub(crate) async fn read_capped_text(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, BtcError> {
    let bytes = read_capped_bytes(resp, max_bytes).await?;
    String::from_utf8(bytes)
        .map_err(|e| BtcError::Other(format!("HTTP response is not valid UTF-8: {e}")))
}

/// Formats a bounded, trimmed UTF-8 snippet for error diagnostics.
pub(crate) fn error_snippet(bytes: &[u8]) -> String {
    let slice = &bytes[..bytes.len().min(MAX_ERROR_SNIPPET_BYTES)];
    String::from_utf8_lossy(slice).trim().to_string()
}

/// Validates a `host[:port]` or `[ipv6][:port]` authority suffix.
pub(crate) fn validate_hostport(hostport: &str, label: &str) -> Result<(), BtcError> {
    if hostport.is_empty() {
        return Err(BtcError::InvalidUrl(format!("missing host in {label}")));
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

pub(crate) fn parse_port(port_str: &str) -> Result<u16, BtcError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| BtcError::InvalidUrl(format!("invalid port: {port_str}")))?;
    if port == 0 {
        return Err(BtcError::InvalidUrl("port cannot be 0".into()));
    }
    Ok(port)
}

pub(crate) fn percent_decode(input: &str, label: &str) -> Result<String, BtcError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(BtcError::InvalidUrl(format!(
                    "truncated percent-encoding in {label}"
                )));
            }
            let hi = hex_nibble(bytes[i + 1], label)?;
            let lo = hex_nibble(bytes[i + 2], label)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| BtcError::InvalidUrl(format!("invalid UTF-8 in {label} credentials")))
}

fn hex_nibble(b: u8, label: &str) -> Result<u8, BtcError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(BtcError::InvalidUrl(format!(
            "invalid hex escape in {label} credentials"
        ))),
    }
}

/// Assembles a [`Checkpoint`] from a contiguous ascending window of block headers ending at `height`.
pub(crate) fn build_checkpoint_from_headers(
    profile: ChainProfile,
    height: u32,
    headers: &[Header],
    period_start: Option<u32>,
) -> Result<Checkpoint, BtcError> {
    let anchor = headers
        .last()
        .ok_or_else(|| BtcError::Checkpoint("header window is empty".into()))?;
    let header_bytes: [u8; 80] = consensus::serialize(anchor)
        .try_into()
        .map_err(|_| BtcError::Checkpoint("serialized header is not 80 bytes".into()))?;
    let times: Vec<u32> = headers.iter().map(|h| h.time).collect();

    Checkpoint::new(profile, height, header_bytes, times, period_start)
        .map_err(|e| BtcError::Checkpoint(format!("checkpoint at height {height}: {e}")))
}

/// Signs a single P2WPKH PSBT input using `SIGHASH_ALL`, verifying P2WPKH script and sighash policy.
pub(crate) fn sign_p2wpkh_psbt_input(
    signed: &mut Psbt,
    sighash_cache: &mut SighashCache<&Transaction>,
    idx: usize,
    prevout: TxOut,
    sk: &SecretKey,
    compressed_pk: CompressedPublicKey,
) -> Result<(), BtcError> {
    if !prevout.script_pubkey.is_p2wpkh() {
        return Err(BtcError::Signing(format!(
            "input {idx} owned script is not P2WPKH"
        )));
    }
    if let Some(ty) = signed.inputs[idx].sighash_type {
        if ty != PsbtSighashType::from(EcdsaSighashType::All) {
            return Err(BtcError::Signing(format!(
                "refusing to sign input {idx} with non-SIGHASH_ALL sighash type {ty}"
            )));
        }
    }
    let sighash_type = EcdsaSighashType::All;
    let sighash = sighash_cache
        .p2wpkh_signature_hash(idx, &prevout.script_pubkey, prevout.value, sighash_type)
        .map_err(|e| BtcError::Signing(format!("input {idx} sighash error: {e}")))?;
    let msg = Message::from_digest(sighash.to_byte_array());
    let sig = shared_secp_sign().sign_ecdsa(&msg, sk);
    let ecdsa_sig = bitcoin::ecdsa::Signature {
        signature: sig,
        sighash_type,
    };

    signed.inputs[idx]
        .partial_sigs
        .insert(PublicKey::from(compressed_pk), ecdsa_sig);
    if let Some(existing) = &signed.inputs[idx].witness_utxo {
        if existing != &prevout {
            return Err(BtcError::Signing(format!(
                "input {idx} PSBT witness_utxo does not match wallet UTXO"
            )));
        }
    } else {
        signed.inputs[idx].witness_utxo = Some(prevout);
    }
    Ok(())
}

/// Restricts a sensitive local file's permissions to owner read/write (`0o600`) on Unix.
pub(crate) fn restrict_file_permissions_0600(path: &Path) -> Result<(), BtcError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if path.exists() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| {
                    BtcError::Other(format!(
                        "failed to set 0600 permissions on '{}': {e}",
                        path.display()
                    ))
                },
            )?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
