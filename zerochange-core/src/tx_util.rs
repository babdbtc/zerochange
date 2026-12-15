//! Shared transaction decoding, broadcast-idempotency, and LiCash `tx-lock` lookup helpers.

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::{Transaction, Txid};
use licash_wallet::{Lock, Transport, Wallet};
use zerochange_btc::BtcError;

use crate::CoreError;

/// Looks up the most recent `tx-lock` in `wallet` whose target transaction ID matches `txid`.
pub(crate) fn find_tx_lock_in_wallet<T: Transport>(
    wallet: &Wallet<T>,
    txid: Txid,
) -> Result<Option<Lock>, CoreError> {
    let target = txid.to_byte_array();
    let locks = wallet.locks()?;
    Ok(locks.into_iter().rev().find(|l| l.tx && l.hash == target))
}

/// Decodes a hex-encoded serialized Bitcoin transaction persisted in local SQLite state.
pub(crate) fn decode_stored_tx(tx_hex: &str, label: &str) -> Result<Transaction, CoreError> {
    deserialize_hex(tx_hex).map_err(|e| {
        CoreError::Validation(format!(
            "failed to deserialize stored {label} transaction hex: {e}"
        ))
    })
}

/// Returns `true` if a broadcast error indicates the exact transaction is already known to the
/// node's mempool or already confirmed on-chain (making re-broadcast idempotent).
pub(crate) fn is_tx_already_known_error(err: &BtcError) -> bool {
    match err {
        BtcError::Rpc { code, message } => {
            if *code == -27 {
                return true;
            }
            let lower = message.to_ascii_lowercase();
            lower.contains("already in block chain")
                || lower.contains("already in utxo set")
                || lower.contains("txn-already-known")
                || lower.contains("txn-already-in-mempool")
                || lower.contains("already in mempool")
                || lower.contains("already known")
        }
        other => {
            let lower = other.to_string().to_ascii_lowercase();
            lower.contains("already in block chain")
                || lower.contains("already in utxo set")
                || lower.contains("txn-already-known")
                || lower.contains("txn-already-in-mempool")
                || lower.contains("already in mempool")
        }
    }
}
