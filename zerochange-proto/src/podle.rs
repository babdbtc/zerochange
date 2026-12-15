//! Anti-snooping Proof of Discrete Log Equivalence (PoDLE) over secp256k1.
//!
//! A Taker proves knowledge of the discrete log `x` of a P2WPKH UTXO's public key
//! `P = xG` simultaneously with `P2 = xJ`, where `J` is a deterministic NUMS
//! generator derived via hash-and-increment (`SHA256("zerochange/podle/J" || counter)`).
//! Makers track the commitment tag `SHA256("zerochange/podle/commit" || P2)` to
//! prevent free orderbook snooping across rounds.

use std::str::FromStr;
use std::sync::OnceLock;

use bitcoin::hashes::Hash;
use bitcoin::{CompressedPublicKey, OutPoint, ScriptBuf, Txid};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, EncodedPoint, FieldBytes, NonZeroScalar, ProjectivePoint, Scalar, U256};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::messages::ProtoError;

const PODLE_J_DOMAIN: &[u8] = b"zerochange/podle/J";
const PODLE_CHALLENGE_DOMAIN: &[u8] = b"zerochange/podle/challenge";
const PODLE_COMMIT_DOMAIN: &[u8] = b"zerochange/podle/commit";

/// Returns the deterministic NUMS alternate generator `J` on secp256k1.
///
/// Derived by hashing `SHA256("zerochange/podle/J" || counter_be32)` into the
/// x-coordinate of a compressed even-y point (`0x02 || hash`) until a valid
/// non-identity secp256k1 point distinct from `G` is found.
pub fn alternate_generator() -> ProjectivePoint {
    static GENERATOR_J: OnceLock<ProjectivePoint> = OnceLock::new();
    *GENERATOR_J.get_or_init(|| {
        for counter in 0u32.. {
            let mut hasher = Sha256::new();
            hasher.update(PODLE_J_DOMAIN);
            hasher.update(counter.to_be_bytes());
            let digest: [u8; 32] = hasher.finalize().into();

            let mut compressed = [0u8; 33];
            compressed[0] = 0x02;
            compressed[1..].copy_from_slice(&digest);

            if let Ok(encoded) = EncodedPoint::from_bytes(compressed) {
                let maybe_affine: Option<AffinePoint> =
                    AffinePoint::from_encoded_point(&encoded).into();
                if let Some(affine) = maybe_affine {
                    let point = ProjectivePoint::from(affine);
                    if point != ProjectivePoint::IDENTITY && point != ProjectivePoint::GENERATOR {
                        return point;
                    }
                }
            }
        }
        unreachable!("hash-and-increment on secp256k1 succeeds within a few iterations")
    })
}

/// Non-interactive Schnorr DLEQ proof binding a Taker's P2WPKH UTXO (`P = xG`)
/// to its replay-tracking commitment point (`P2 = xJ`) for a specific `round_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodleProof {
    pub outpoint_txid: String,
    pub outpoint_vout: u32,
    pub pubkey_hex: String,
    pub p2_hex: String,
    pub challenge_hex: String,
    pub response_hex: String,
}

impl PodleProof {
    /// Creates a PoDLE proof for `outpoint` using the UTXO's 32-byte secp256k1 secret key `x`.
    pub fn create(
        secret_key_bytes: &[u8; 32],
        outpoint: OutPoint,
        round_id: &str,
    ) -> Result<Self, ProtoError> {
        let x = decode_nonzero_secret(secret_key_bytes, "secret_key")?;
        let j = alternate_generator();

        let p_point = ProjectivePoint::GENERATOR * x.as_ref();
        let p2_point = j * x.as_ref();
        let p_bytes = compress_point(&p_point)?;
        let p2_bytes = compress_point(&p2_point)?;

        loop {
            let k = NonZeroScalar::random(&mut OsRng);
            let r1_point = ProjectivePoint::GENERATOR * k.as_ref();
            let r2_point = j * k.as_ref();

            let Ok(r1_bytes) = compress_point(&r1_point) else {
                continue;
            };
            let Ok(r2_bytes) = compress_point(&r2_point) else {
                continue;
            };

            let e = compute_challenge(
                round_id, &outpoint, &p_bytes, &p2_bytes, &r1_bytes, &r2_bytes,
            );
            if e == Scalar::ZERO {
                continue;
            }

            let s = *k.as_ref() + e * x.as_ref();
            let e_bytes: [u8; 32] = e.to_bytes().into();
            let s_bytes: [u8; 32] = s.to_bytes().into();

            return Ok(Self {
                outpoint_txid: outpoint.txid.to_string(),
                outpoint_vout: outpoint.vout,
                pubkey_hex: hex::encode(p_bytes),
                p2_hex: hex::encode(p2_bytes),
                challenge_hex: hex::encode(e_bytes),
                response_hex: hex::encode(s_bytes),
            });
        }
    }

    /// Verifies the DLEQ proof against `round_id` and returns the deterministic
    /// 32-byte commitment tag `SHA256("zerochange/podle/commit" || P2_bytes)`.
    pub fn verify(&self, round_id: &str) -> Result<[u8; 32], ProtoError> {
        let outpoint = self.outpoint()?;
        let (p_bytes, p_point) = decode_compressed_point(&self.pubkey_hex, "pubkey_hex")?;
        let (p2_bytes, p2_point) = decode_compressed_point(&self.p2_hex, "p2_hex")?;

        let e_raw = decode_fixed_hex::<32>(&self.challenge_hex, "challenge_hex")?;
        let e = decode_nonzero_scalar(&e_raw, "challenge_hex")?;

        let s_raw = decode_fixed_hex::<32>(&self.response_hex, "response_hex")?;
        let s = decode_scalar(&s_raw, "response_hex")?;

        let j = alternate_generator();
        let r1_point = ProjectivePoint::GENERATOR * s - p_point * e;
        let r2_point = j * s - p2_point * e;

        let r1_bytes = compress_point(&r1_point)
            .map_err(|_| ProtoError::InvalidPodle("degenerate R1 point".into()))?;
        let r2_bytes = compress_point(&r2_point)
            .map_err(|_| ProtoError::InvalidPodle("degenerate R2 point".into()))?;

        let expected_e = compute_challenge(
            round_id, &outpoint, &p_bytes, &p2_bytes, &r1_bytes, &r2_bytes,
        );

        if e != expected_e {
            return Err(ProtoError::InvalidPodle("DLEQ challenge mismatch".into()));
        }

        Ok(commitment_from_p2(&p2_bytes))
    }

    /// Computes the P2WPKH `scriptPubKey` corresponding to `pubkey_hex`, allowing
    /// Makers to verify that the claimed UTXO is locked to `P`.
    pub fn p2wpkh_script_pubkey(&self) -> Result<ScriptBuf, ProtoError> {
        let (p_bytes, _) = decode_compressed_point(&self.pubkey_hex, "pubkey_hex")?;
        let compressed = CompressedPublicKey::from_slice(&p_bytes).map_err(|err| {
            ProtoError::InvalidPodle(format!("invalid compressed bitcoin pubkey: {err}"))
        })?;
        Ok(ScriptBuf::new_p2wpkh(&compressed.wpubkey_hash()))
    }

    /// Parses `(outpoint_txid, outpoint_vout)` into a [`bitcoin::OutPoint`].
    pub fn outpoint(&self) -> Result<OutPoint, ProtoError> {
        let txid = Txid::from_str(&self.outpoint_txid).map_err(|err| ProtoError::InvalidTxid {
            value: self.outpoint_txid.chars().take(64).collect(),
            reason: err.to_string(),
        })?;
        Ok(OutPoint {
            txid,
            vout: self.outpoint_vout,
        })
    }

    /// Computes the 32-byte commitment tag from `p2_hex` without verifying the proof.
    pub fn commitment(&self) -> Result<[u8; 32], ProtoError> {
        let (p2_bytes, _) = decode_compressed_point(&self.p2_hex, "p2_hex")?;
        Ok(commitment_from_p2(&p2_bytes))
    }
}

fn commitment_from_p2(p2_bytes: &[u8; 33]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PODLE_COMMIT_DOMAIN);
    hasher.update(p2_bytes);
    hasher.finalize().into()
}

fn compute_challenge(
    round_id: &str,
    outpoint: &OutPoint,
    p_bytes: &[u8; 33],
    p2_bytes: &[u8; 33],
    r1_bytes: &[u8; 33],
    r2_bytes: &[u8; 33],
) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(PODLE_CHALLENGE_DOMAIN);
    hasher.update((round_id.len() as u64).to_be_bytes());
    hasher.update(round_id.as_bytes());
    hasher.update(outpoint.txid.as_raw_hash().to_byte_array());
    hasher.update(outpoint.vout.to_be_bytes());
    hasher.update(p_bytes);
    hasher.update(p2_bytes);
    hasher.update(r1_bytes);
    hasher.update(r2_bytes);
    let digest: [u8; 32] = hasher.finalize().into();
    <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(digest))
}

fn compress_point(point: &ProjectivePoint) -> Result<[u8; 33], ProtoError> {
    if *point == ProjectivePoint::IDENTITY {
        return Err(ProtoError::InvalidPodle("point is identity".into()));
    }
    let encoded = point.to_affine().to_encoded_point(true);
    let bytes = encoded.as_bytes();
    bytes.try_into().map_err(|_| {
        ProtoError::InvalidPodle(format!(
            "expected 33-byte compressed point, got {}",
            bytes.len()
        ))
    })
}

fn decode_fixed_hex<const N: usize>(
    value: &str,
    field: &'static str,
) -> Result<[u8; N], ProtoError> {
    if value.len() != N * 2 {
        return Err(ProtoError::InvalidLength {
            field,
            expected: N,
            actual: value.len() / 2,
        });
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(value, &mut out)
        .map_err(|source| ProtoError::InvalidHex { field, source })?;
    Ok(out)
}

fn decode_compressed_point(
    hex_str: &str,
    field: &'static str,
) -> Result<([u8; 33], ProjectivePoint), ProtoError> {
    let bytes = decode_fixed_hex::<33>(hex_str, field)?;
    if !matches!(bytes[0], 0x02 | 0x03) {
        return Err(ProtoError::InvalidPodle(format!(
            "{field} must use canonical compressed SEC1 encoding"
        )));
    }
    let encoded = EncodedPoint::from_bytes(bytes).map_err(|_| {
        ProtoError::InvalidPodle(format!("{field} is not a valid SEC1 encoded point"))
    })?;
    let affine: Option<AffinePoint> = AffinePoint::from_encoded_point(&encoded).into();
    let affine = affine.ok_or_else(|| {
        ProtoError::InvalidPodle(format!("{field} is not a valid secp256k1 curve point"))
    })?;
    let point = ProjectivePoint::from(affine);
    if point == ProjectivePoint::IDENTITY {
        return Err(ProtoError::InvalidPodle(format!("{field} is identity")));
    }
    Ok((bytes, point))
}

fn decode_nonzero_secret(
    bytes: &[u8; 32],
    field: &'static str,
) -> Result<NonZeroScalar, ProtoError> {
    let mut fb = FieldBytes::from(*bytes);
    let maybe: Option<NonZeroScalar> = NonZeroScalar::from_repr(fb).into();
    fb.zeroize();
    maybe.ok_or_else(|| {
        ProtoError::InvalidPodle(format!("{field} must be a canonical non-zero scalar"))
    })
}

fn decode_scalar(bytes: &[u8; 32], field: &'static str) -> Result<Scalar, ProtoError> {
    let maybe: Option<Scalar> = Scalar::from_repr(FieldBytes::from(*bytes)).into();
    maybe.ok_or_else(|| ProtoError::InvalidPodle(format!("{field} is not a canonical scalar")))
}

fn decode_nonzero_scalar(bytes: &[u8; 32], field: &'static str) -> Result<Scalar, ProtoError> {
    let scalar = decode_scalar(bytes, field)?;
    if scalar == Scalar::ZERO {
        return Err(ProtoError::InvalidPodle(format!(
            "{field} must be non-zero"
        )));
    }
    Ok(scalar)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Address, Network};

    fn sample_outpoint(byte: u8, vout: u32) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout,
        }
    }

    #[test]
    fn alternate_generator_is_valid_deterministic_and_distinct() {
        let j1 = alternate_generator();
        let j2 = alternate_generator();
        assert_eq!(j1, j2);
        assert_ne!(j1, ProjectivePoint::IDENTITY);
        assert_ne!(j1, ProjectivePoint::GENERATOR);
    }

    #[test]
    fn podle_create_verify_and_commitment_determinism() {
        let secret_a = [0x11u8; 32];
        let secret_b = [0x22u8; 32];
        let outpoint_1 = sample_outpoint(0xaa, 0);
        let outpoint_2 = sample_outpoint(0xbb, 1);

        let proof_1 = PodleProof::create(&secret_a, outpoint_1, "round-1").unwrap();
        let proof_2 = PodleProof::create(&secret_a, outpoint_1, "round-2").unwrap();
        let proof_3 = PodleProof::create(&secret_a, outpoint_2, "round-3").unwrap();
        let proof_b = PodleProof::create(&secret_b, outpoint_1, "round-1").unwrap();

        let commit_1 = proof_1.verify("round-1").unwrap();
        let commit_2 = proof_2.verify("round-2").unwrap();
        let commit_3 = proof_3.verify("round-3").unwrap();
        let commit_b = proof_b.verify("round-1").unwrap();

        // Same secret key => identical commitment tag across rounds and outpoints
        assert_eq!(commit_1, commit_2);
        assert_eq!(commit_1, commit_3);
        assert_eq!(commit_1, proof_1.commitment().unwrap());
        // Different secret key => different commitment tag
        assert_ne!(commit_1, commit_b);
        // Fresh random nonce per proof
        assert_ne!(proof_1.challenge_hex, proof_2.challenge_hex);
        assert_ne!(proof_1.response_hex, proof_2.response_hex);

        // JSON roundtrip preserves verification
        let json = serde_json::to_string(&proof_1).unwrap();
        let decoded: PodleProof = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.verify("round-1").unwrap(), commit_1);

        // Uppercase hex on p2_hex yields the exact same commitment bytes (no replay bypass)
        let mut upper = proof_1.clone();
        upper.p2_hex = upper.p2_hex.to_uppercase();
        assert_eq!(upper.verify("round-1").unwrap(), commit_1);
    }

    #[test]
    fn podle_rejects_wrong_round_and_tampered_fields() {
        let secret = [0x33u8; 32];
        let outpoint = sample_outpoint(0xcc, 3);
        let proof = PodleProof::create(&secret, outpoint, "round-alpha").unwrap();

        // Wrong round_id
        assert!(proof.verify("round-beta").is_err());

        // Tampered challenge
        let mut bad_e = proof.clone();
        let mut e_bytes = hex::decode(&bad_e.challenge_hex).unwrap();
        e_bytes[31] ^= 0x01;
        bad_e.challenge_hex = hex::encode(e_bytes);
        assert!(bad_e.verify("round-alpha").is_err());

        // Tampered response
        let mut bad_s = proof.clone();
        let mut s_bytes = hex::decode(&bad_s.response_hex).unwrap();
        s_bytes[31] ^= 0x01;
        bad_s.response_hex = hex::encode(s_bytes);
        assert!(bad_s.verify("round-alpha").is_err());

        // Tampered outpoint vout
        let mut bad_vout = proof.clone();
        bad_vout.outpoint_vout = 4;
        assert!(bad_vout.verify("round-alpha").is_err());

        // Swapped p2_hex from another key (breaks DLEQ relation)
        let other = PodleProof::create(&[0x44u8; 32], outpoint, "round-alpha").unwrap();
        let mut bad_p2 = proof.clone();
        bad_p2.p2_hex = other.p2_hex;
        assert!(bad_p2.verify("round-alpha").is_err());

        // Zero secret key rejected at creation
        assert!(PodleProof::create(&[0u8; 32], outpoint, "round-alpha").is_err());
    }

    #[test]
    fn podle_p2wpkh_script_pubkey_matches_bitcoin_address() {
        let secret = [0x55u8; 32];
        let outpoint = sample_outpoint(0xdd, 0);
        let proof = PodleProof::create(&secret, outpoint, "round-spk").unwrap();

        let pk_bytes = hex::decode(&proof.pubkey_hex).unwrap();
        let compressed = CompressedPublicKey::from_slice(&pk_bytes).unwrap();
        let expected_addr = Address::p2wpkh(&compressed, Network::Regtest);

        assert_eq!(
            proof.p2wpkh_script_pubkey().unwrap(),
            expected_addr.script_pubkey()
        );
        assert_eq!(proof.outpoint().unwrap(), outpoint);
    }

    #[test]
    fn podle_rejects_uncompressed_identity_noncanonical_and_zero_challenge() {
        let secret = [0x66u8; 32];
        let outpoint = sample_outpoint(0xee, 0);
        let proof = PodleProof::create(&secret, outpoint, "round-neg").unwrap();

        // Uncompressed SEC1 prefix (0x04...) rejected before curve decode
        let mut uncomp = proof.clone();
        let mut pk_bytes = hex::decode(&uncomp.pubkey_hex).unwrap();
        pk_bytes[0] = 0x04;
        uncomp.pubkey_hex = hex::encode(pk_bytes);
        assert!(uncomp.verify("round-neg").is_err());

        // Identity / zero point rejected
        let mut id = proof.clone();
        id.p2_hex = "00".repeat(33);
        assert!(id.verify("round-neg").is_err());

        // Oversized hex rejected cleanly without allocating
        let mut huge = proof.clone();
        huge.pubkey_hex = "aa".repeat(10_000);
        assert!(matches!(
            huge.verify("round-neg"),
            Err(ProtoError::InvalidLength { .. })
        ));

        // Zero challenge rejected
        let mut zero_e = proof.clone();
        zero_e.challenge_hex = "00".repeat(32);
        assert!(zero_e.verify("round-neg").is_err());

        // Non-canonical scalar (>= curve order n) rejected
        let mut non_canon = proof.clone();
        non_canon.response_hex = "ff".repeat(32);
        assert!(non_canon.verify("round-neg").is_err());
    }
}
