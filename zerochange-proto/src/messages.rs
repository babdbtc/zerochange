//! Wire messages, constants, and error types for the ZeroChange protocol.

use std::fmt;
use std::str::FromStr;

use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid};
use licash::address::Address as LicashAddress;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::podle::PodleProof;

/// Maximum Bitcoin consensus script size in bytes (`MAX_SCRIPT_SIZE`).
const MAX_SCRIPT_PUBKEY_BYTES: usize = 10_000;

/// Expected byte length of a serialized LiCash recipient address.
const LICASH_ADDRESS_BYTES: usize = 99;

/// Replaceable Nostr event kind for publishing [`MakerOffer`] advertisements.
pub const NOSTR_OFFER_KIND: u16 = 38340;

/// Conservative Bitcoin dust floor in satoshis (P2PKH threshold; above P2WPKH 294, P2TR 330, and P2SH 540 sat).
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
    /// Two-party changeless PayJoin where Taker pays a recipient and Maker absorbs excess (or tops up deficit) via ecash.
    PayJoin,
    /// Reverse two-party changeless PayJoin where Maker absorbs Taker's on-chain excess into its UTXO and pays Taker via ecash.
    ChangeSweep,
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
    /// Maximum outgoing LiCash ecash (in satoshis) the Maker can pay in [`RoundMode::ChangeSweep`].
    #[serde(default)]
    pub max_ecash_spend_sat: u64,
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
        self.fee_for_delta(equal_sat)
    }

    /// Computes the Maker's fee in satoshis for a bidirectional PayJoin delta `delta_sat`:
    /// `fee_base_sat + ceil(delta_sat * fee_ppm / 1_000_000)`.
    pub fn fee_for_delta(&self, delta_sat: u64) -> u64 {
        let proportional = u128::from(delta_sat)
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
            value: self.txid.chars().take(64).collect(),
            reason: err.to_string(),
        })?;
        Ok(OutPoint {
            txid,
            vout: self.vout,
        })
    }

    /// Converts `amount_sat` and `script_pubkey_hex` into a [`bitcoin::TxOut`].
    pub fn to_txout(&self) -> Result<TxOut, ProtoError> {
        if self.script_pubkey_hex.len() > MAX_SCRIPT_PUBKEY_BYTES * 2 {
            return Err(ProtoError::InvalidLength {
                field: "script_pubkey_hex",
                expected: MAX_SCRIPT_PUBKEY_BYTES,
                actual: self.script_pubkey_hex.len() / 2,
            });
        }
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

fn decode_licash_address_hex(
    hex_str: &str,
    field: &'static str,
) -> Result<LicashAddress, ProtoError> {
    if hex_str.len() > LICASH_ADDRESS_BYTES * 2 {
        return Err(ProtoError::InvalidLength {
            field,
            expected: LICASH_ADDRESS_BYTES,
            actual: hex_str.len() / 2,
        });
    }
    if hex_str.len() == LICASH_ADDRESS_BYTES * 2 {
        let mut bytes = [0u8; LICASH_ADDRESS_BYTES];
        hex::decode_to_slice(hex_str, &mut bytes)
            .map_err(|source| ProtoError::InvalidHex { field, source })?;
        return LicashAddress::from_bytes(&bytes)
            .map_err(|err| ProtoError::InvalidLicashAddress(err.to_string()));
    }
    // Short input (<= 198 chars): decode to distinguish invalid hex from wrong length.
    let bytes = hex::decode(hex_str).map_err(|source| ProtoError::InvalidHex { field, source })?;
    Err(ProtoError::InvalidLength {
        field,
        expected: LICASH_ADDRESS_BYTES,
        actual: bytes.len(),
    })
}

/// Step 1 request sent by a Taker to reserve Maker UTXOs for a round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillRequest {
    pub round_id: String,
    pub mode: RoundMode,
    pub hub: String,
    pub equal_sat: u64,
    /// Optional target on-chain delta in satoshis for bidirectional zero-change PayJoin:
    /// - `None` for `CoinJoin` or legacy `PayJoin`.
    /// - `Some(delta_sat)` in `PayJoin` (TopUp): exact on-chain deficit the Maker covers by shrinking its UTXO (`maker_output = sum(U_M) - delta_sat`).
    /// - `Some(delta_sat)` in `ChangeSweep`: exact Taker on-chain excess the Maker absorbs by growing its UTXO (`maker_output = sum(U_M) + delta_sat`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_delta_sat: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub podle: Option<PodleProof>,
}

/// Step 1 response from a Maker committing its inputs, equal output address, and LiCash payout.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakerFillResponse {
    pub round_id: String,
    pub inputs: Vec<UtxoRef>,
    pub equal_address: String,
    /// Explicit Maker on-chain output amount in satoshis; `None` falls back to `equal_sat` for backwards compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maker_output_sat: Option<u64>,
    pub licash_address_hex: String,
    pub excess_sat: u64,
    pub fee_sat: u64,
    /// Per-round capability token required to cancel this reservation via `POST /v1/abort`.
    pub abort_token: String,
}

impl fmt::Debug for MakerFillResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MakerFillResponse")
            .field("round_id", &self.round_id)
            .field("inputs", &self.inputs)
            .field("equal_address", &self.equal_address)
            .field("maker_output_sat", &self.maker_output_sat)
            .field("licash_address_hex", &self.licash_address_hex)
            .field("excess_sat", &self.excess_sat)
            .field("fee_sat", &self.fee_sat)
            .field("abort_token", &"<redacted>")
            .finish()
    }
}

impl MakerFillResponse {
    /// Returns the total off-chain LiCash `tx-lock` payout (`excess_sat + fee_sat`) in satoshis
    /// for incoming Taker-to-Maker modes ([`RoundMode::CoinJoin`] and TopUp [`RoundMode::PayJoin`]).
    ///
    /// Does **not** apply to [`RoundMode::ChangeSweep`], where the Maker pays the Taker
    /// `excess_sat - fee_sat` off-chain.
    pub fn total_payout_sat(&self) -> u64 {
        self.excess_sat.saturating_add(self.fee_sat)
    }

    /// Checked variant of [`Self::total_payout_sat`], returning `None` on `u64` overflow.
    pub fn checked_total_payout_sat(&self) -> Option<u64> {
        self.excess_sat.checked_add(self.fee_sat)
    }

    /// Decodes the 99-byte hex-encoded LiCash recipient address.
    pub fn licash_address(&self) -> Result<LicashAddress, ProtoError> {
        decode_licash_address_hex(&self.licash_address_hex, "licash_address_hex")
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortRequest {
    pub round_id: String,
    pub abort_token: String,
    pub reason: String,
}

impl fmt::Debug for AbortRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AbortRequest")
            .field("round_id", &self.round_id)
            .field("abort_token", &"<redacted>")
            .field("reason", &self.reason)
            .finish()
    }
}

/// Response acknowledging whether reserved UTXOs were released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortResponse {
    pub released: bool,
}

/// Change-Sweep step 2 request: Taker sends the unsigned 2-output PayJoin PSBT and its LiCash
/// recipient address so the Maker can lock ecash (`tx-lock`) paying the Taker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepLockRequest {
    pub round_id: String,
    pub psbt_base64: String,
    pub taker_licash_address_hex: String,
    pub min_depth: u32,
    pub expiry: u32,
}

impl SweepLockRequest {
    /// Decodes the 99-byte hex-encoded Taker LiCash recipient address.
    pub fn taker_licash_address(&self) -> Result<LicashAddress, ProtoError> {
        decode_licash_address_hex(&self.taker_licash_address_hex, "taker_licash_address_hex")
    }
}

/// Change-Sweep step 2 response: Maker returns the certified LiCash `TxHandover` paying the Taker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepLockResponse {
    pub round_id: String,
    pub tx_handover_hex: String,
    pub min_depth: u32,
    pub expiry: u32,
}

/// Change-Sweep step 3 request: after accepting the Maker's `tx-lock`, Taker signs its inputs
/// and sends the partially signed PSBT back to the Maker for finalization and broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepFinalizeRequest {
    pub round_id: String,
    pub partial_psbt_base64: String,
}

/// Change-Sweep step 3 response: Maker signs its inputs, merges, finalizes, broadcasts, and
/// returns the resulting transaction ID and hex-encoded final transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepFinalizeResponse {
    pub round_id: String,
    pub txid: String,
    pub tx_hex: String,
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
            max_ecash_spend_sat: 250_000,
            fee_base_sat: 100,
            fee_ppm: 1_000, // 0.1%
            min_depth: 2,
            max_expiry_blocks: 144,
            min_confirmations: 1,
            modes: vec![
                RoundMode::CoinJoin,
                RoundMode::PayJoin,
                RoundMode::ChangeSweep,
            ],
            require_podle: true,
        };

        // Exact division: 100 + ceil(100_000 * 1_000 / 1_000_000) = 200
        assert_eq!(offer.fee_for(100_000), 200);
        assert_eq!(offer.fee_for_delta(100_000), 200);
        // Ceiling division: 100 + ceil(100_001 * 1_000 / 1_000_000) = 201
        assert_eq!(offer.fee_for(100_001), 201);
        assert_eq!(offer.fee_for_delta(100_001), 201);
        // Zero equal_sat / delta_sat still charges base fee
        assert_eq!(offer.fee_for(0), 100);
        assert_eq!(offer.fee_for_delta(0), 100);

        // Large values use u128 math and saturate rather than overflowing/panicking
        let huge = MakerOffer {
            fee_base_sat: 50,
            fee_ppm: 500_000,
            ..offer.clone()
        };
        assert_eq!(huge.fee_for(1_000_000_000_000), 500_000_000_050);
        assert_eq!(huge.fee_for(u64::MAX), 9_223_372_036_854_775_858);
        assert_eq!(huge.fee_for_delta(u64::MAX), 9_223_372_036_854_775_858);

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
        assert_eq!(
            serde_json::to_string(&RoundMode::CoinJoin).unwrap(),
            "\"coin_join\""
        );
        assert_eq!(
            serde_json::to_string(&RoundMode::PayJoin).unwrap(),
            "\"pay_join\""
        );
        assert_eq!(
            serde_json::to_string(&RoundMode::ChangeSweep).unwrap(),
            "\"change_sweep\""
        );
        assert_eq!(
            serde_json::from_str::<RoundMode>("\"coin_join\"").unwrap(),
            RoundMode::CoinJoin
        );
        assert_eq!(
            serde_json::from_str::<RoundMode>("\"pay_join\"").unwrap(),
            RoundMode::PayJoin
        );
        assert_eq!(
            serde_json::from_str::<RoundMode>("\"change_sweep\"").unwrap(),
            RoundMode::ChangeSweep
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
            maker_output_sat: None,
            licash_address_hex: hex::encode(addr.to_bytes()),
            excess_sat: 12_345,
            fee_sat: 255,
            abort_token: "tok-1".into(),
        };
        assert_eq!(fill.total_payout_sat(), 12_600);
        assert_eq!(fill.licash_address().unwrap(), addr);
    }

    #[test]
    fn backwards_compatible_serde_and_sweep_wire_roundtrips() {
        // Legacy MakerOffer JSON without `max_ecash_spend_sat` or `require_podle` defaults cleanly.
        let legacy_offer_json = r#"{
            "network": "regtest",
            "hub": "https://hub.example",
            "maker_id": "maker-legacy",
            "min_equal_sat": 10000,
            "max_equal_sat": 1000000,
            "max_ecash_change_sat": 500000,
            "fee_base_sat": 100,
            "fee_ppm": 500,
            "min_depth": 2,
            "max_expiry_blocks": 144,
            "min_confirmations": 1,
            "modes": ["coin_join", "pay_join"]
        }"#;
        let parsed_offer: MakerOffer = serde_json::from_str(legacy_offer_json).unwrap();
        assert_eq!(parsed_offer.max_ecash_spend_sat, 0);
        assert!(parsed_offer.require_podle);

        // FillRequest omits `target_delta_sat` and `podle` when None; parses legacy JSON without them.
        let req_none = FillRequest {
            round_id: "r1".into(),
            mode: RoundMode::CoinJoin,
            hub: "https://hub.example".into(),
            equal_sat: 50_000,
            target_delta_sat: None,
            podle: None,
        };
        let req_none_json = serde_json::to_string(&req_none).unwrap();
        assert!(!req_none_json.contains("target_delta_sat"));
        assert!(!req_none_json.contains("podle"));
        assert_eq!(
            serde_json::from_str::<FillRequest>(&req_none_json).unwrap(),
            req_none
        );

        let req_sweep = FillRequest {
            round_id: "r2".into(),
            mode: RoundMode::ChangeSweep,
            hub: "https://hub.example".into(),
            equal_sat: 0,
            target_delta_sat: Some(42_000),
            podle: None,
        };
        let req_sweep_json = serde_json::to_string(&req_sweep).unwrap();
        assert!(req_sweep_json.contains("\"change_sweep\""));
        assert!(req_sweep_json.contains("\"target_delta_sat\":42000"));
        assert_eq!(
            serde_json::from_str::<FillRequest>(&req_sweep_json).unwrap(),
            req_sweep
        );

        // MakerFillResponse omits `maker_output_sat` when None and parses legacy JSON without it.
        let fill_none = MakerFillResponse {
            round_id: "r1".into(),
            inputs: vec![],
            equal_address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".into(),
            maker_output_sat: None,
            licash_address_hex: "00".into(),
            excess_sat: 1_000,
            fee_sat: 100,
            abort_token: "tok".into(),
        };
        let fill_none_json = serde_json::to_string(&fill_none).unwrap();
        assert!(!fill_none_json.contains("maker_output_sat"));
        assert_eq!(
            serde_json::from_str::<MakerFillResponse>(&fill_none_json).unwrap(),
            fill_none
        );

        let fill_some = MakerFillResponse {
            maker_output_sat: Some(142_000),
            ..fill_none
        };
        let fill_some_json = serde_json::to_string(&fill_some).unwrap();
        assert!(fill_some_json.contains("\"maker_output_sat\":142000"));
        assert_eq!(
            serde_json::from_str::<MakerFillResponse>(&fill_some_json).unwrap(),
            fill_some
        );

        // Sweep wire structs roundtrip + taker_licash_address helper.
        let owner = OwnerKeys::from_seed(&[19u8; 32]).unwrap();
        let addr = owner.address();
        let lock_req = SweepLockRequest {
            round_id: "r-sweep".into(),
            psbt_base64: "cHNidP8=".into(),
            taker_licash_address_hex: hex::encode(addr.to_bytes()),
            min_depth: 2,
            expiry: 144,
        };
        assert_eq!(lock_req.taker_licash_address().unwrap(), addr);
        let lock_req_rt: SweepLockRequest =
            serde_json::from_str(&serde_json::to_string(&lock_req).unwrap()).unwrap();
        assert_eq!(lock_req_rt, lock_req);

        let bad_lock_req = SweepLockRequest {
            taker_licash_address_hex: "not-hex!".into(),
            ..lock_req
        };
        assert!(matches!(
            bad_lock_req.taker_licash_address(),
            Err(ProtoError::InvalidHex {
                field: "taker_licash_address_hex",
                ..
            })
        ));

        let lock_resp = SweepLockResponse {
            round_id: "r-sweep".into(),
            tx_handover_hex: "deadbeef".into(),
            min_depth: 2,
            expiry: 144,
        };
        assert_eq!(
            serde_json::from_str::<SweepLockResponse>(&serde_json::to_string(&lock_resp).unwrap())
                .unwrap(),
            lock_resp
        );

        let fin_req = SweepFinalizeRequest {
            round_id: "r-sweep".into(),
            partial_psbt_base64: "cHNidP8=".into(),
        };
        assert_eq!(
            serde_json::from_str::<SweepFinalizeRequest>(&serde_json::to_string(&fin_req).unwrap())
                .unwrap(),
            fin_req
        );

        let fin_resp = SweepFinalizeResponse {
            round_id: "r-sweep".into(),
            txid: "11".repeat(32),
            tx_hex: "02000000".into(),
        };
        assert_eq!(
            serde_json::from_str::<SweepFinalizeResponse>(
                &serde_json::to_string(&fin_resp).unwrap()
            )
            .unwrap(),
            fin_resp
        );
    }

    #[test]
    fn debug_redacts_abort_token_and_hex_decoders_enforce_bounds() {
        let fill = MakerFillResponse {
            round_id: "r-redact".into(),
            inputs: vec![],
            equal_address: "bcrt1qexample".into(),
            maker_output_sat: None,
            licash_address_hex: "00".repeat(99),
            excess_sat: 1000,
            fee_sat: 10,
            abort_token: "super-secret-abort-token".into(),
        };
        let fill_dbg = format!("{fill:?}");
        assert!(!fill_dbg.contains("super-secret-abort-token"));
        assert!(fill_dbg.contains("<redacted>"));

        let abort = AbortRequest {
            round_id: "r-redact".into(),
            abort_token: "another-secret-token".into(),
            reason: "cancel".into(),
        };
        let abort_dbg = format!("{abort:?}");
        assert!(!abort_dbg.contains("another-secret-token"));
        assert!(abort_dbg.contains("<redacted>"));

        // Oversized script_pubkey_hex rejected before allocation
        let bad_utxo = UtxoRef {
            txid: "11".repeat(32),
            vout: 0,
            amount_sat: 1000,
            script_pubkey_hex: "00".repeat(10_001),
        };
        assert!(matches!(
            bad_utxo.to_txout(),
            Err(ProtoError::InvalidLength { .. })
        ));

        // Checked payout overflow returns None
        let overflow_fill = MakerFillResponse {
            excess_sat: u64::MAX,
            fee_sat: 1,
            ..fill
        };
        assert_eq!(overflow_fill.checked_total_payout_sat(), None);
        assert_eq!(overflow_fill.total_payout_sat(), u64::MAX);
    }
}
