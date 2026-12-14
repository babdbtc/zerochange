//! Wire messages, constants, and error types for the ZeroChange protocol.

use std::str::FromStr;

use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid};
use licash::address::Address as LicashAddress;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::podle::PodleProof;

/// Replaceable Nostr event kind for publishing [`MakerOffer`] advertisements.
pub const NOSTR_OFFER_KIND: u16 = 38340;

/// Standard Bitcoin P2WPKH dust threshold in satoshis.
pub const DUST_LIMIT_SAT: u64 = 546;

/// Errors returned by ZeroChange protocol validation, cryptography, and PSBT helpers.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("invalid hex encoding for {field}: {source}")]
    InvalidHex {
        field: &'static str,
        #[source]
        source: hex::FromHexError,
    },

    #[error("invalid length for {field}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("invalid txid '{value}': {reason}")]
    InvalidTxid { value: String, reason: String },

    #[error("invalid licash address: {0}")]
    InvalidLicashAddress(String),

    #[error("invalid PoDLE proof: {0}")]
    InvalidPodle(String),

    #[error("invalid round parameters: {0}")]
    InvalidRound(String),

    #[error("arithmetic overflow: {0}")]
    ArithmeticOverflow(&'static str),

    #[error("insufficient funds: available {available_sat} sat, required {required_sat} sat")]
    InsufficientFunds {
        available_sat: u64,
        required_sat: u64,
    },

    #[error("duplicate input outpoint: {0}")]
    DuplicateInput(OutPoint),

    #[error("invalid PSBT: {0}")]
    InvalidPsbt(String),

    #[error("missing signature for input {input_index}")]
    MissingSignature { input_index: usize },

    #[error("base64 decode error: {0}")]
    InvalidBase64(#[from] base64::DecodeError),

    #[error("licash transaction validation failed: {0}")]
    LicashTx(String),
}

/// Operating mode of a ZeroChange round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundMode {
    /// Collaborative multi-party CoinJoin with equal outputs and zero maker change.
    CoinJoin,
    /// Two-party changeless PayJoin where Taker pays a recipient and Maker absorbs excess via ecash.
    PayJoin,
}

fn default_true() -> bool {
    true
}

/// Maker advertisement published over HTTP (`/v1/offer`) or Nostr (`kind 38340`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakerOffer {
    pub network: String,
    pub hub: String,
    pub maker_id: String,
    pub min_equal_sat: u64,
    pub max_equal_sat: u64,
    pub max_ecash_change_sat: u64,
    pub fee_base_sat: u64,
    pub fee_ppm: u64,
    pub min_depth: u32,
    pub max_expiry_blocks: u32,
    pub min_confirmations: u32,
    pub modes: Vec<RoundMode>,
    #[serde(default = "default_true")]
    pub require_podle: bool,
}

impl MakerOffer {
    /// Computes the Maker's fee in satoshis for a round of denomination `equal_sat`:
    /// `fee_base_sat + ceil(equal_sat * fee_ppm / 1_000_000)`.
    pub fn fee_for(&self, equal_sat: u64) -> u64 {
        let proportional = u128::from(equal_sat)
            .saturating_mul(u128::from(self.fee_ppm))
            .div_ceil(1_000_000);
        let total = u128::from(self.fee_base_sat).saturating_add(proportional);
        u64::try_from(total).unwrap_or(u64::MAX)
    }

    /// Returns the Nostr event tags (`d`, `network`, `hub`, `t`) for a `kind 38340` offer event.
    pub fn nostr_tags(&self) -> Vec<Vec<String>> {
        vec![
            vec!["d".to_string(), self.hub.clone()],
            vec!["network".to_string(), self.network.clone()],
            vec!["hub".to_string(), self.hub.clone()],
            vec!["t".to_string(), "zerochange-maker".to_string()],
        ]
    }
}

/// Wire representation of an unspent Bitcoin transaction output.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UtxoRef {
    pub txid: String,
    pub vout: u32,
    pub amount_sat: u64,
    pub script_pubkey_hex: String,
}

impl UtxoRef {
    /// Parses `txid` and `vout` into a [`bitcoin::OutPoint`].
    pub fn to_outpoint(&self) -> Result<OutPoint, ProtoError> {
        let txid = Txid::from_str(&self.txid).map_err(|err| ProtoError::InvalidTxid {
            value: self.txid.clone(),
            reason: err.to_string(),
        })?;
        Ok(OutPoint {
            txid,
            vout: self.vout,
        })
    }

    /// Converts `amount_sat` and `script_pubkey_hex` into a [`bitcoin::TxOut`].
    pub fn to_txout(&self) -> Result<TxOut, ProtoError> {
        let script_bytes =
            hex::decode(&self.script_pubkey_hex).map_err(|source| ProtoError::InvalidHex {
                field: "script_pubkey_hex",
                source,
            })?;
        Ok(TxOut {
            value: Amount::from_sat(self.amount_sat),
            script_pubkey: ScriptBuf::from_bytes(script_bytes),
        })
    }
}

/// Step 1 request sent by a Taker to reserve Maker UTXOs for a round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillRequest {
    pub round_id: String,
    pub mode: RoundMode,
    pub hub: String,
    pub equal_sat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub podle: Option<PodleProof>,
}

/// Step 1 response from a Maker committing its inputs, equal output address, and LiCash payout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakerFillResponse {
    pub round_id: String,
    pub inputs: Vec<UtxoRef>,
    pub equal_address: String,
    pub licash_address_hex: String,
    pub excess_sat: u64,
    pub fee_sat: u64,
    /// Per-round capability token required to cancel this reservation via `POST /v1/abort`.
    pub abort_token: String,
}

impl MakerFillResponse {
    /// Returns the total off-chain LiCash `tx-lock` payout (`excess_sat + fee_sat`) in satoshis.
    pub fn total_payout_sat(&self) -> u64 {
        self.excess_sat.saturating_add(self.fee_sat)
    }

    /// Decodes the 99-byte hex-encoded LiCash recipient address.
    pub fn licash_address(&self) -> Result<LicashAddress, ProtoError> {
        let bytes =
            hex::decode(&self.licash_address_hex).map_err(|source| ProtoError::InvalidHex {
                field: "licash_address_hex",
                source,
            })?;
        LicashAddress::from_bytes(&bytes)
            .map_err(|err| ProtoError::InvalidLicashAddress(err.to_string()))
    }
}

/// Step 3 request carrying the unsigned CoinJoin PSBT and certified LiCash `TxHandover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequest {
    pub round_id: String,
    pub psbt_base64: String,
    pub tx_handover_hex: String,
    pub min_depth: u32,
    pub expiry: u32,
}

/// Step 3 response carrying the Maker's partially signed PSBT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignResponse {
    pub round_id: String,
    pub partial_psbt_base64: String,
}

/// Explicit round cancellation notice asking a Maker to release reserved UTXOs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortRequest {
    pub round_id: String,
    pub abort_token: String,
    pub reason: String,
}

/// Response acknowledging whether reserved UTXOs were released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortResponse {
    pub released: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use licash::address::OwnerKeys;

    #[test]
    fn maker_offer_fee_ceiling_and_overflow_safety() {
        let offer = MakerOffer {
            network: "mutinynet".into(),
            hub: "https://hub.example".into(),
            maker_id: "maker-1".into(),
            min_equal_sat: 10_000,
            max_equal_sat: 1_000_000,
            max_ecash_change_sat: 500_000,
            fee_base_sat: 100,
            fee_ppm: 1_000, // 0.1%
            min_depth: 2,
            max_expiry_blocks: 144,
            min_confirmations: 1,
            modes: vec![RoundMode::CoinJoin, RoundMode::PayJoin],
            require_podle: true,
        };

        // Exact division: 100 + ceil(100_000 * 1_000 / 1_000_000) = 200
        assert_eq!(offer.fee_for(100_000), 200);
        // Ceiling division: 100 + ceil(100_001 * 1_000 / 1_000_000) = 201
        assert_eq!(offer.fee_for(100_001), 201);
        // Zero equal_sat still charges base fee
        assert_eq!(offer.fee_for(0), 100);

        // Large values use u128 math and saturate rather than overflowing/panicking
        let huge = MakerOffer {
            fee_base_sat: 50,
            fee_ppm: 500_000,
            ..offer.clone()
        };
        assert_eq!(huge.fee_for(1_000_000_000_000), 500_000_000_050);
        assert_eq!(huge.fee_for(u64::MAX), 9_223_372_036_854_775_858);

        // Nostr tags match kind 38340 spec
        assert_eq!(NOSTR_OFFER_KIND, 38340);
        assert_eq!(
            offer.nostr_tags(),
            vec![
                vec!["d".to_string(), "https://hub.example".to_string()],
                vec!["network".to_string(), "mutinynet".to_string()],
                vec!["hub".to_string(), "https://hub.example".to_string()],
                vec!["t".to_string(), "zerochange-maker".to_string()],
            ]
        );
    }

    #[test]
    fn round_mode_serde_snake_case() {
        assert_eq!(serde_json::to_string(&RoundMode::CoinJoin).unwrap(), "\"coin_join\"");
        assert_eq!(serde_json::to_string(&RoundMode::PayJoin).unwrap(), "\"pay_join\"");
        assert_eq!(
            serde_json::from_str::<RoundMode>("\"coin_join\"").unwrap(),
            RoundMode::CoinJoin
        );
        assert_eq!(
            serde_json::from_str::<RoundMode>("\"pay_join\"").unwrap(),
            RoundMode::PayJoin
        );
    }

    #[test]
    fn utxo_ref_and_fill_response_helpers() {
        let txid = "1111111111111111111111111111111111111111111111111111111111111111";
        let spk_hex = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
        let utxo = UtxoRef {
            txid: txid.into(),
            vout: 2,
            amount_sat: 50_000,
            script_pubkey_hex: spk_hex.into(),
        };

        let outpoint = utxo.to_outpoint().unwrap();
        assert_eq!(outpoint.txid.to_string(), txid);
        assert_eq!(outpoint.vout, 2);

        let txout = utxo.to_txout().unwrap();
        assert_eq!(txout.value.to_sat(), 50_000);
        assert_eq!(hex::encode(txout.script_pubkey.as_bytes()), spk_hex);

        let owner = OwnerKeys::from_seed(&[7u8; 32]).unwrap();
        let addr = owner.address();
        let fill = MakerFillResponse {
            round_id: "round-1".into(),
            inputs: vec![utxo],
            equal_address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".into(),
            licash_address_hex: hex::encode(addr.to_bytes()),
            excess_sat: 12_345,
            fee_sat: 255,
            abort_token: "tok-1".into(),
        };
        assert_eq!(fill.total_payout_sat(), 12_600);
        assert_eq!(fill.licash_address().unwrap(), addr);
    }
}

