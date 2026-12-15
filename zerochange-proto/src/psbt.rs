//! Changeless CoinJoin PSBT construction, Maker verification, P2WPKH finalization,
//! conflict-transaction construction, and canonical `licash`-compatible serialization.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize as consensus_serialize;
use bitcoin::ecdsa::Signature as EcdsaSignature;
use bitcoin::hashes::Hash;
use bitcoin::psbt::PsbtSighashType;
use bitcoin::secp256k1::{Message, Secp256k1, VerifyOnly};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, OutPoint, Psbt, Script, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness,
};
use licash::address::Address as LicashAddress;
use licash::chain::Transaction as LicashTransaction;
use licash::Msat;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::messages::{ProtoError, RoundMode, UtxoRef, DUST_LIMIT_SAT};

/// Maximum number of Maker payees supported by a single LiCash `tx-lock`.
pub const MAX_MAKERS_PER_ROUND: usize = 63;

/// Maximum serialized byte size passed to [`licash::chain::Transaction::parse`].
pub const MAX_LICASH_TX_BYTES: usize = 4_000_000;

/// Maximum serialized PSBT size accepted by [`psbt_from_base64`] (1 MiB).
pub const MAX_PSBT_BYTES: usize = 1_024 * 1_024;

/// Maximum inputs accepted in an untrusted ZeroChange PSBT.
pub const MAX_PSBT_INPUTS: usize = 512;

/// Maximum outputs accepted in an untrusted ZeroChange PSBT.
pub const MAX_PSBT_OUTPUTS: usize = 512;

fn secp_verify() -> &'static Secp256k1<VerifyOnly> {
    static SECP: OnceLock<Secp256k1<VerifyOnly>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::verification_only)
}

/// Validated Maker inputs, Bitcoin equal output address, and off-chain LiCash payout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakerContribution {
    pub maker_id: String,
    pub inputs: Vec<UtxoRef>,
    pub equal_address: Address,
    pub licash_address: LicashAddress,
    pub excess_sat: u64,
    pub fee_sat: u64,
}

/// Taker inputs, equal (or PayJoin recipient) output address, optional arbitrary PayJoin
/// recipient amount, and residual change address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakerContribution {
    pub inputs: Vec<UtxoRef>,
    pub equal_address: Address,
    pub change_address: Address,
    /// Optional recipient output amount in satoshis for arbitrary-amount [`RoundMode::PayJoin`].
    /// When `None`, defaults to `equal_sat`. In [`RoundMode::CoinJoin`], must be `None` or
    /// `Some(equal_sat)`.
    pub payment_sat: Option<u64>,
}

/// Result of constructing a changeless CoinJoin (or PayJoin) PSBT ready for LiCash `tx-lock`.
#[derive(Debug, Clone)]
pub struct BuiltCoinJoin {
    /// Unsigned BIP-174 PSBT with `witness_utxo` populated on every input.
    pub psbt: Psbt,
    /// Canonical witness-stripped transaction bytes verified via `licash::chain::Transaction::parse`.
    pub unsigned_tx_bytes: Vec<u8>,
    /// Bitcoin transaction ID of the unsigned CoinJoin transaction.
    pub txid: Txid,
    /// Internal byte-order txid matching `licash::chain::Transaction::txid()`.
    pub txid_bytes: [u8; 32],
    /// Taker residual change output amount, or `None` if dust was absorbed into the miner fee.
    pub taker_change_sat: Option<u64>,
    /// Actual miner fee paid on-chain (`miner_fee_sat`, plus any absorbed sub-dust taker change).
    pub effective_miner_fee_sat: u64,
    /// Ordered LiCash `tx-lock` payees matching the `makers` slice order.
    pub payees: Vec<(LicashAddress, Msat)>,
}

/// Builds an unsigned changeless CoinJoin (or PayJoin) PSBT using `rand::thread_rng()`.
pub fn build_changeless_coinjoin(
    mode: RoundMode,
    equal_sat: u64,
    miner_fee_sat: u64,
    taker: &TakerContribution,
    makers: &[MakerContribution],
) -> Result<BuiltCoinJoin, ProtoError> {
    let mut rng = rand::thread_rng();
    build_changeless_coinjoin_with_rng(mode, equal_sat, miner_fee_sat, taker, makers, &mut rng)
}

/// Builds an unsigned changeless CoinJoin (or PayJoin) PSBT with an explicit RNG for
/// deterministic shuffling in tests.
pub fn build_changeless_coinjoin_with_rng<R: Rng + ?Sized>(
    mode: RoundMode,
    equal_sat: u64,
    miner_fee_sat: u64,
    taker: &TakerContribution,
    makers: &[MakerContribution],
    rng: &mut R,
) -> Result<BuiltCoinJoin, ProtoError> {
    if mode == RoundMode::ChangeSweep {
        return Err(ProtoError::InvalidRound(
            "use build_zero_change_payjoin for change_sweep mode".into(),
        ));
    }
    if equal_sat < DUST_LIMIT_SAT {
        return Err(ProtoError::InvalidRound(format!(
            "equal_sat ({equal_sat}) is below dust limit ({DUST_LIMIT_SAT})"
        )));
    }
    let taker_output_sat = match (mode, taker.payment_sat) {
        (RoundMode::CoinJoin, Some(p)) if p != equal_sat => {
            return Err(ProtoError::InvalidRound(format!(
                "payment_sat ({p}) must equal equal_sat ({equal_sat}) in coin_join mode"
            )));
        }
        (_, Some(p)) => p,
        (_, None) => equal_sat,
    };
    if taker_output_sat < DUST_LIMIT_SAT {
        return Err(ProtoError::InvalidRound(format!(
            "payment_sat ({taker_output_sat}) is below dust limit ({DUST_LIMIT_SAT})"
        )));
    }
    if makers.is_empty() || makers.len() > MAX_MAKERS_PER_ROUND {
        return Err(ProtoError::InvalidRound(format!(
            "maker count must be between 1 and {MAX_MAKERS_PER_ROUND}, got {}",
            makers.len()
        )));
    }
    if taker.inputs.is_empty() {
        return Err(ProtoError::InvalidRound(
            "taker must contribute at least one input".into(),
        ));
    }

    let mut seen_outpoints: HashSet<OutPoint> = HashSet::new();
    let mut input_pairs: Vec<(TxIn, TxOut)> = Vec::new();
    let mut outputs: Vec<TxOut> = Vec::with_capacity(makers.len() + 2);
    let mut payees: Vec<(LicashAddress, Msat)> = Vec::with_capacity(makers.len());

    // Collect and validate Taker inputs.
    let mut sum_taker_in: u64 = 0;
    for utxo in &taker.inputs {
        let outpoint = utxo.to_outpoint()?;
        if !seen_outpoints.insert(outpoint) {
            return Err(ProtoError::DuplicateInput(outpoint));
        }
        let txout = utxo.to_txout()?;
        if !txout.script_pubkey.is_p2wpkh() {
            return Err(ProtoError::InvalidRound(format!(
                "taker input {outpoint} scriptPubKey must be P2WPKH"
            )));
        }
        sum_taker_in = sum_taker_in
            .checked_add(utxo.amount_sat)
            .ok_or(ProtoError::ArithmeticOverflow("taker input sum"))?;
        input_pairs.push((
            TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            txout,
        ));
    }

    // Collect and validate Maker contributions (preserving `makers` order for `payees`).
    let mut sum_excess: u64 = 0;
    for maker in makers {
        if maker.inputs.is_empty() {
            return Err(ProtoError::InvalidRound(format!(
                "maker '{}' must contribute at least one input",
                maker.maker_id
            )));
        }

        let mut sum_maker_in: u64 = 0;
        for utxo in &maker.inputs {
            let outpoint = utxo.to_outpoint()?;
            if !seen_outpoints.insert(outpoint) {
                return Err(ProtoError::DuplicateInput(outpoint));
            }
            let txout = utxo.to_txout()?;
            if !txout.script_pubkey.is_p2wpkh() {
                return Err(ProtoError::InvalidRound(format!(
                    "maker '{}' input {outpoint} scriptPubKey must be P2WPKH",
                    maker.maker_id
                )));
            }
            sum_maker_in = sum_maker_in
                .checked_add(utxo.amount_sat)
                .ok_or(ProtoError::ArithmeticOverflow("maker input sum"))?;
            input_pairs.push((
                TxIn {
                    previous_output: outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                },
                txout,
            ));
        }

        if sum_maker_in < equal_sat {
            return Err(ProtoError::InvalidRound(format!(
                "maker '{}' input sum ({sum_maker_in} sat) is less than equal_sat ({equal_sat} sat)",
                maker.maker_id
            )));
        }

        let computed_excess = sum_maker_in - equal_sat;
        if maker.excess_sat != computed_excess {
            return Err(ProtoError::InvalidRound(format!(
                "maker '{}' excess_sat mismatch: declared {}, expected {computed_excess}",
                maker.maker_id, maker.excess_sat
            )));
        }

        let payout_sat = maker
            .excess_sat
            .checked_add(maker.fee_sat)
            .ok_or(ProtoError::ArithmeticOverflow("maker payout"))?;
        if payout_sat == 0 {
            return Err(ProtoError::InvalidRound(format!(
                "maker '{}' total tx-lock payout (excess + fee) must be > 0",
                maker.maker_id
            )));
        }

        let payout_msat = Msat::from_sat(payout_sat)
            .ok_or(ProtoError::ArithmeticOverflow("maker payout msat"))?;
        payees.push((maker.licash_address, payout_msat));

        sum_excess = sum_excess
            .checked_add(computed_excess)
            .ok_or(ProtoError::ArithmeticOverflow("total maker excess"))?;

        // Maker receives ONLY its equal output on-chain (ZERO maker change outputs).
        let maker_spk = maker.equal_address.script_pubkey();
        let equal_amount = Amount::from_sat(equal_sat);
        if equal_amount < maker_spk.minimal_non_dust() {
            return Err(ProtoError::InvalidRound(format!(
                "maker '{}' equal output ({equal_sat} sat) is below script dust threshold ({} sat)",
                maker.maker_id,
                maker_spk.minimal_non_dust().to_sat()
            )));
        }
        outputs.push(TxOut {
            value: equal_amount,
            script_pubkey: maker_spk,
        });
    }

    // Taker equal output (CoinJoin) or arbitrary-amount recipient output (PayJoin).
    let taker_spk = taker.equal_address.script_pubkey();
    let taker_amount = Amount::from_sat(taker_output_sat);
    if taker_amount < taker_spk.minimal_non_dust() {
        return Err(ProtoError::InvalidRound(format!(
            "recipient output ({taker_output_sat} sat) is below script dust threshold ({} sat)",
            taker_spk.minimal_non_dust().to_sat()
        )));
    }
    outputs.push(TxOut {
        value: taker_amount,
        script_pubkey: taker_spk,
    });

    // Taker residual change: C_T = (U_T + sum(Delta_i)) - P - M (where P == E in CoinJoin)
    let available_for_taker = sum_taker_in
        .checked_add(sum_excess)
        .ok_or(ProtoError::ArithmeticOverflow("taker available balance"))?;
    let required_for_taker =
        taker_output_sat
            .checked_add(miner_fee_sat)
            .ok_or(ProtoError::ArithmeticOverflow(
                "taker_output_sat + miner_fee_sat",
            ))?;

    if available_for_taker < required_for_taker {
        return Err(ProtoError::InsufficientFunds {
            available_sat: available_for_taker,
            required_sat: required_for_taker,
        });
    }

    let raw_taker_change = available_for_taker - required_for_taker;
    let change_spk = taker.change_address.script_pubkey();
    let min_change_sat = DUST_LIMIT_SAT.max(change_spk.minimal_non_dust().to_sat());
    let (taker_change_sat, effective_miner_fee_sat) = if raw_taker_change >= min_change_sat {
        outputs.push(TxOut {
            value: Amount::from_sat(raw_taker_change),
            script_pubkey: change_spk,
        });
        (Some(raw_taker_change), miner_fee_sat)
    } else {
        let absorbed_fee = miner_fee_sat
            .checked_add(raw_taker_change)
            .ok_or(ProtoError::ArithmeticOverflow("effective miner fee"))?;
        (None, absorbed_fee)
    };

    // Shuffle inputs (keeping each witness_utxo paired with its TxIn) and outputs.
    input_pairs.shuffle(rng);
    outputs.shuffle(rng);

    let (tx_inputs, witness_utxos): (Vec<TxIn>, Vec<TxOut>) = input_pairs.into_iter().unzip();

    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: tx_inputs,
        output: outputs,
    };

    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx)
        .map_err(|err| ProtoError::InvalidPsbt(err.to_string()))?;
    for (psbt_input, utxo) in psbt.inputs.iter_mut().zip(witness_utxos) {
        psbt_input.witness_utxo = Some(utxo);
    }

    let (txid, txid_bytes, unsigned_tx_bytes) = canonical_stripped_tx_with_txid(&psbt.unsigned_tx)?;

    Ok(BuiltCoinJoin {
        psbt,
        unsigned_tx_bytes,
        txid,
        txid_bytes,
        taker_change_sat,
        effective_miner_fee_sat,
        payees,
    })
}

fn validate_unsigned_psbt_invariants(psbt: &Psbt) -> Result<(), ProtoError> {
    if psbt.inputs.len() != psbt.unsigned_tx.input.len() {
        return Err(ProtoError::InvalidPsbt(
            "PSBT input metadata count does not match unsigned_tx input count".into(),
        ));
    }
    if psbt.outputs.len() != psbt.unsigned_tx.output.len() {
        return Err(ProtoError::InvalidPsbt(
            "PSBT output metadata count does not match unsigned_tx output count".into(),
        ));
    }
    if psbt.unsigned_tx.input.len() > MAX_PSBT_INPUTS {
        return Err(ProtoError::InvalidPsbt(format!(
            "PSBT input count ({}) exceeds maximum ({MAX_PSBT_INPUTS})",
            psbt.unsigned_tx.input.len()
        )));
    }
    if psbt.unsigned_tx.output.len() > MAX_PSBT_OUTPUTS {
        return Err(ProtoError::InvalidPsbt(format!(
            "PSBT output count ({}) exceeds maximum ({MAX_PSBT_OUTPUTS})",
            psbt.unsigned_tx.output.len()
        )));
    }
    if !psbt.xpub.is_empty() || !psbt.proprietary.is_empty() || !psbt.unknown.is_empty() {
        return Err(ProtoError::InvalidPsbt(
            "unsigned PSBT must not contain global xpub, proprietary, or unknown fields".into(),
        ));
    }
    if psbt.unsigned_tx.version != Version::TWO {
        return Err(ProtoError::InvalidPsbt(format!(
            "unsigned transaction version must be 2, got {}",
            psbt.unsigned_tx.version
        )));
    }
    if psbt.unsigned_tx.lock_time != LockTime::ZERO {
        return Err(ProtoError::InvalidPsbt(format!(
            "unsigned transaction lock_time must be 0, got {}",
            psbt.unsigned_tx.lock_time
        )));
    }

    for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
        if txin.sequence.is_relative_lock_time() {
            return Err(ProtoError::InvalidPsbt(format!(
                "input {idx} sets BIP-68 relative locktime sequence ({:?})",
                txin.sequence
            )));
        }
        if !txin.script_sig.is_empty() {
            return Err(ProtoError::InvalidPsbt(format!(
                "input {idx} has non-empty script_sig in unsigned transaction"
            )));
        }
    }

    let required_sighash = PsbtSighashType::from(EcdsaSighashType::All);
    let mut total_in_sat: u64 = 0;
    for (idx, psbt_in) in psbt.inputs.iter().enumerate() {
        if psbt_in
            .sighash_type
            .is_some_and(|ty| ty != required_sighash)
        {
            return Err(ProtoError::InvalidPsbt(format!(
                "input {idx} specifies non-SIGHASH_ALL sighash_type ({:?})",
                psbt_in.sighash_type
            )));
        }
        match &psbt_in.witness_utxo {
            Some(utxo) if utxo.script_pubkey.is_p2wpkh() => {
                total_in_sat = total_in_sat
                    .checked_add(utxo.value.to_sat())
                    .ok_or(ProtoError::ArithmeticOverflow("PSBT total input value"))?;
            }
            Some(_) => {
                return Err(ProtoError::InvalidPsbt(format!(
                    "input {idx} witness_utxo scriptPubKey must be P2WPKH"
                )));
            }
            None => {
                return Err(ProtoError::InvalidPsbt(format!(
                    "input {idx} missing witness_utxo"
                )));
            }
        }
        if !psbt_in.partial_sigs.is_empty() {
            return Err(ProtoError::InvalidPsbt(format!(
                "unsigned PSBT input {idx} must not contain partial_sigs"
            )));
        }
        if psbt_in.final_script_witness.is_some() {
            return Err(ProtoError::InvalidPsbt(format!(
                "unsigned PSBT input {idx} must not contain final_script_witness"
            )));
        }
        if psbt_in.final_script_sig.is_some() {
            return Err(ProtoError::InvalidPsbt(format!(
                "unsigned PSBT input {idx} must not contain final_script_sig"
            )));
        }
        if psbt_in.non_witness_utxo.is_some() {
            return Err(ProtoError::InvalidPsbt(format!(
                "unsigned PSBT input {idx} must not contain non_witness_utxo"
            )));
        }
        if psbt_in.redeem_script.is_some() {
            return Err(ProtoError::InvalidPsbt(format!(
                "unsigned PSBT input {idx} must not contain redeem_script"
            )));
        }
        if psbt_in.witness_script.is_some() {
            return Err(ProtoError::InvalidPsbt(format!(
                "unsigned PSBT input {idx} must not contain witness_script"
            )));
        }
        if !psbt_in.bip32_derivation.is_empty()
            || psbt_in.tap_key_sig.is_some()
            || !psbt_in.tap_script_sigs.is_empty()
            || !psbt_in.tap_scripts.is_empty()
            || !psbt_in.tap_key_origins.is_empty()
            || psbt_in.tap_internal_key.is_some()
            || psbt_in.tap_merkle_root.is_some()
            || !psbt_in.proprietary.is_empty()
            || !psbt_in.unknown.is_empty()
        {
            return Err(ProtoError::InvalidPsbt(format!(
                "unsigned PSBT input {idx} contains disallowed derivation, taproot, proprietary, or unknown metadata"
            )));
        }
    }

    for (idx, psbt_out) in psbt.outputs.iter().enumerate() {
        if psbt_out.redeem_script.is_some()
            || psbt_out.witness_script.is_some()
            || !psbt_out.bip32_derivation.is_empty()
            || psbt_out.tap_internal_key.is_some()
            || psbt_out.tap_tree.is_some()
            || !psbt_out.tap_key_origins.is_empty()
            || !psbt_out.proprietary.is_empty()
            || !psbt_out.unknown.is_empty()
        {
            return Err(ProtoError::InvalidPsbt(format!(
                "unsigned PSBT output {idx} contains disallowed script, derivation, taproot, proprietary, or unknown metadata"
            )));
        }
    }

    let max_money_sat = Amount::MAX_MONEY.to_sat();
    if total_in_sat > max_money_sat {
        return Err(ProtoError::InvalidPsbt(format!(
            "PSBT total input value ({total_in_sat} sat) exceeds MAX_MONEY ({max_money_sat} sat)"
        )));
    }

    let mut total_out_sat: u64 = 0;
    for (idx, out) in psbt.unsigned_tx.output.iter().enumerate() {
        if out.value < out.script_pubkey.minimal_non_dust() {
            return Err(ProtoError::InvalidPsbt(format!(
                "output {idx} ({} sat) is below script dust threshold ({} sat)",
                out.value.to_sat(),
                out.script_pubkey.minimal_non_dust().to_sat()
            )));
        }
        total_out_sat = total_out_sat
            .checked_add(out.value.to_sat())
            .ok_or(ProtoError::ArithmeticOverflow("PSBT total output value"))?;
    }
    if total_out_sat > max_money_sat {
        return Err(ProtoError::InvalidPsbt(format!(
            "PSBT total output value ({total_out_sat} sat) exceeds MAX_MONEY ({max_money_sat} sat)"
        )));
    }
    if total_out_sat > total_in_sat {
        return Err(ProtoError::InvalidPsbt(format!(
            "PSBT outputs ({total_out_sat} sat) exceed inputs ({total_in_sat} sat)"
        )));
    }

    Ok(())
}

fn verify_low_s_p2wpkh_ecdsa(
    input_idx: usize,
    sighash_cache: &mut SighashCache<&Transaction>,
    utxo: &TxOut,
    parsed_sig: &EcdsaSignature,
    compressed_pk: &CompressedPublicKey,
) -> Result<(), ProtoError> {
    let mut normalized = parsed_sig.signature;
    normalized.normalize_s();
    if normalized != parsed_sig.signature {
        return Err(ProtoError::InvalidPsbt(format!(
            "input {input_idx} ECDSA signature is non-standard high-S"
        )));
    }
    let sighash = sighash_cache
        .p2wpkh_signature_hash(
            input_idx,
            &utxo.script_pubkey,
            utxo.value,
            EcdsaSighashType::All,
        )
        .map_err(|err| {
            ProtoError::InvalidPsbt(format!(
                "input {input_idx} failed to compute P2WPKH sighash: {err}"
            ))
        })?;
    let msg = Message::from(sighash);
    secp_verify()
        .verify_ecdsa(&msg, &parsed_sig.signature, &compressed_pk.0)
        .map_err(|err| {
            ProtoError::InvalidPsbt(format!(
                "input {input_idx} ECDSA signature cryptographic verification failed: {err}"
            ))
        })
}

fn validate_p2wpkh_witness(
    input_idx: usize,
    sighash_cache: &mut SighashCache<&Transaction>,
    witness: &Witness,
    witness_utxo: Option<&TxOut>,
) -> Result<(), ProtoError> {
    let utxo = witness_utxo.ok_or_else(|| {
        ProtoError::InvalidPsbt(format!("input {input_idx} missing witness_utxo"))
    })?;
    if !utxo.script_pubkey.is_p2wpkh() {
        return Err(ProtoError::InvalidPsbt(format!(
            "input {input_idx} witness_utxo scriptPubKey is not P2WPKH"
        )));
    }
    if witness.len() != 2 {
        return Err(ProtoError::InvalidPsbt(format!(
            "input {input_idx} P2WPKH witness must have exactly 2 items, got {}",
            witness.len()
        )));
    }

    let sig_bytes = witness.nth(0).expect("checked witness len == 2");
    let pk_bytes = witness.nth(1).expect("checked witness len == 2");

    if sig_bytes.last().copied() != Some(EcdsaSighashType::All.to_u32() as u8) {
        return Err(ProtoError::InvalidPsbt(format!(
            "input {input_idx} witness signature must use SIGHASH_ALL (0x01)"
        )));
    }
    let parsed_sig = EcdsaSignature::from_slice(sig_bytes).map_err(|err| {
        ProtoError::InvalidPsbt(format!(
            "input {input_idx} has invalid ECDSA witness signature: {err}"
        ))
    })?;
    if parsed_sig.sighash_type != EcdsaSighashType::All {
        return Err(ProtoError::InvalidPsbt(format!(
            "input {input_idx} witness signature uses non-SIGHASH_ALL ({:?})",
            parsed_sig.sighash_type
        )));
    }

    if pk_bytes.len() != 33 {
        return Err(ProtoError::InvalidPsbt(format!(
            "input {input_idx} witness pubkey must be 33-byte compressed pubkey, got {} bytes",
            pk_bytes.len()
        )));
    }
    let compressed_pk = CompressedPublicKey::from_slice(pk_bytes).map_err(|err| {
        ProtoError::InvalidPsbt(format!(
            "input {input_idx} has invalid compressed witness pubkey: {err}"
        ))
    })?;
    let expected_spk = ScriptBuf::new_p2wpkh(&compressed_pk.wpubkey_hash());
    if utxo.script_pubkey != expected_spk {
        return Err(ProtoError::InvalidPsbt(format!(
            "input {input_idx} witness pubkey does not match P2WPKH witness_utxo scriptPubKey"
        )));
    }

    verify_low_s_p2wpkh_ecdsa(input_idx, sighash_cache, utxo, &parsed_sig, &compressed_pk)
}

fn verify_finalized_p2wpkh_tx_with_utxos(
    tx: &Transaction,
    expected_txid: Txid,
    witness_utxos: &[Option<&TxOut>],
) -> Result<(), ProtoError> {
    if tx.compute_txid() != expected_txid {
        return Err(ProtoError::InvalidPsbt(format!(
            "finalized transaction txid {} does not match expected PSBT txid {}",
            tx.compute_txid(),
            expected_txid
        )));
    }
    if tx.input.len() != witness_utxos.len() {
        return Err(ProtoError::InvalidPsbt(format!(
            "finalized transaction input count ({}) does not match expected PSBT input count ({})",
            tx.input.len(),
            witness_utxos.len()
        )));
    }

    let mut sighash_cache = SighashCache::new(tx);
    for (idx, (txin, utxo)) in tx.input.iter().zip(witness_utxos.iter()).enumerate() {
        if !txin.script_sig.is_empty() {
            return Err(ProtoError::InvalidPsbt(format!(
                "finalized transaction input {idx} has non-empty script_sig"
            )));
        }
        if txin.witness.is_empty() {
            return Err(ProtoError::MissingSignature { input_index: idx });
        }
        validate_p2wpkh_witness(idx, &mut sighash_cache, &txin.witness, *utxo)?;
    }

    Ok(())
}

/// Verifies that a finalized P2WPKH [`Transaction`] matches `expected_psbt`'s unsigned txid
/// and carries cryptographically valid low-S `SIGHASH_ALL` 2-item P2WPKH witnesses with empty
/// `script_sig`s on every input.
pub fn verify_finalized_p2wpkh_tx(
    tx: &Transaction,
    expected_psbt: &Psbt,
) -> Result<(), ProtoError> {
    if expected_psbt.inputs.len() != expected_psbt.unsigned_tx.input.len() {
        return Err(ProtoError::InvalidPsbt(
            "expected PSBT input metadata count does not match unsigned_tx input count".into(),
        ));
    }
    let witness_utxos: Vec<Option<&TxOut>> = expected_psbt
        .inputs
        .iter()
        .map(|i| i.witness_utxo.as_ref())
        .collect();
    verify_finalized_p2wpkh_tx_with_utxos(
        tx,
        expected_psbt.unsigned_tx.compute_txid(),
        &witness_utxos,
    )
}

fn verify_maker_inputs_and_podle(
    psbt: &Psbt,
    expected_maker_inputs: &[UtxoRef],
    required_taker_outpoint: Option<OutPoint>,
) -> Result<(), ProtoError> {
    // Index all transaction inputs and reject duplicates.
    let mut tx_input_index: HashMap<OutPoint, usize> =
        HashMap::with_capacity(psbt.unsigned_tx.input.len());
    for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
        if tx_input_index.insert(txin.previous_output, idx).is_some() {
            return Err(ProtoError::DuplicateInput(txin.previous_output));
        }
    }

    // Ensure every expected Maker input is present and its witness_utxo matches.
    let mut maker_outpoints: HashSet<OutPoint> =
        HashSet::with_capacity(expected_maker_inputs.len());
    for utxo in expected_maker_inputs {
        let outpoint = utxo.to_outpoint()?;
        if !maker_outpoints.insert(outpoint) {
            return Err(ProtoError::DuplicateInput(outpoint));
        }
        let expected_txout = utxo.to_txout()?;
        let Some(&idx) = tx_input_index.get(&outpoint) else {
            return Err(ProtoError::InvalidPsbt(format!(
                "missing expected maker input {outpoint}"
            )));
        };

        let Some(ref actual_txout) = psbt.inputs[idx].witness_utxo else {
            return Err(ProtoError::InvalidPsbt(format!(
                "missing witness_utxo for maker input {outpoint}"
            )));
        };
        if actual_txout != &expected_txout {
            return Err(ProtoError::InvalidPsbt(format!(
                "witness_utxo mismatch for maker input {outpoint}"
            )));
        }
    }

    if psbt.unsigned_tx.input.len() <= expected_maker_inputs.len() {
        return Err(ProtoError::InvalidPsbt(
            "transaction must include at least one non-maker (taker) input".into(),
        ));
    }

    if let Some(required_op) = required_taker_outpoint {
        if !tx_input_index.contains_key(&required_op) {
            return Err(ProtoError::InvalidPsbt(format!(
                "missing required PoDLE taker outpoint {required_op}"
            )));
        }
        if maker_outpoints.contains(&required_op) {
            return Err(ProtoError::InvalidPsbt(format!(
                "required PoDLE taker outpoint {required_op} cannot be a maker input"
            )));
        }
    }

    Ok(())
}

/// Verifies an unsigned CoinJoin (or PayJoin) PSBT from a Maker's perspective before signing,
/// enforcing structural/standardness invariants and optional round policy constraints.
///
/// Checks that:
/// 1. Unsigned PSBT invariants hold (v2, locktime 0, no BIP-68 relative locktimes, empty
///    `script_sig`, `SIGHASH_ALL`-only sighash types, clean unsigned PSBT input metadata,
///    P2WPKH `witness_utxo` on every input, and non-dust outputs).
/// 2. Every expected Maker input is present (with no duplicate outpoints) with exact `witness_utxo`,
///    and at least one non-Maker (Taker) input is present.
/// 3. If `required_taker_outpoint` is `Some(op)`, `op` is present and is not a Maker input.
/// 4. If `exact_output_count` is `Some(n)`, `psbt.unsigned_tx.output.len() == n`.
/// 5. The Maker's `expected_maker_equal_address` receives an output of exact value `equal_sat`,
///    and the transaction contains at least `expected_min_equal_outputs` (floored at 2 for
///    [`RoundMode::CoinJoin`] and 1 for [`RoundMode::PayJoin`]/[`RoundMode::ChangeSweep`])
///    equal outputs and at least 2 outputs total.
/// 6. Canonical witness-stripped bytes parse cleanly via `licash::chain::Transaction::parse`
///    with a matching `txid`.
///
/// Returns `(txid, canonical_stripped_tx_bytes)` on success.
#[allow(clippy::too_many_arguments)]
pub fn verify_maker_psbt_with_policy(
    psbt: &Psbt,
    mode: RoundMode,
    equal_sat: u64,
    expected_maker_inputs: &[UtxoRef],
    expected_maker_equal_address: &Address,
    expected_min_equal_outputs: usize,
    required_taker_outpoint: Option<OutPoint>,
    exact_output_count: Option<usize>,
) -> Result<(Txid, Vec<u8>), ProtoError> {
    if equal_sat < DUST_LIMIT_SAT {
        return Err(ProtoError::InvalidRound(format!(
            "equal_sat ({equal_sat}) is below dust limit ({DUST_LIMIT_SAT})"
        )));
    }
    if expected_maker_inputs.is_empty() {
        return Err(ProtoError::InvalidRound(
            "expected_maker_inputs must not be empty".into(),
        ));
    }

    validate_unsigned_psbt_invariants(psbt)?;
    verify_maker_inputs_and_podle(psbt, expected_maker_inputs, required_taker_outpoint)?;

    if let Some(exact_count) = exact_output_count {
        if psbt.unsigned_tx.output.len() != exact_count {
            return Err(ProtoError::InvalidPsbt(format!(
                "transaction must have exactly {exact_count} outputs for {mode:?}, found {}",
                psbt.unsigned_tx.output.len()
            )));
        }
    }

    // Verify Maker's equal output and minimum anonymity set.
    let equal_amount = Amount::from_sat(equal_sat);
    let expected_script = expected_maker_equal_address.script_pubkey();

    let mut maker_equal_found = false;
    let mut total_equal_outputs: usize = 0;

    for txout in &psbt.unsigned_tx.output {
        if txout.value == equal_amount {
            total_equal_outputs += 1;
            if txout.script_pubkey == expected_script {
                maker_equal_found = true;
            }
        }
    }

    if !maker_equal_found {
        return Err(ProtoError::InvalidPsbt(format!(
            "maker equal address {} does not receive expected {} sat output",
            expected_maker_equal_address, equal_sat
        )));
    }

    let mode_min_equal = match mode {
        RoundMode::CoinJoin => 2,
        RoundMode::PayJoin | RoundMode::ChangeSweep => 1,
    };
    let min_equal_outputs = expected_min_equal_outputs.max(mode_min_equal);
    if total_equal_outputs < min_equal_outputs {
        return Err(ProtoError::InvalidPsbt(format!(
            "insufficient equal outputs for {mode:?}: found {total_equal_outputs}, required at least {min_equal_outputs}"
        )));
    }
    if psbt.unsigned_tx.output.len() < 2 {
        return Err(ProtoError::InvalidPsbt(format!(
            "transaction must have at least 2 outputs for {mode:?}, found {}",
            psbt.unsigned_tx.output.len()
        )));
    }

    let (txid, _, stripped_bytes) = canonical_stripped_tx_with_txid(&psbt.unsigned_tx)?;
    Ok((txid, stripped_bytes))
}

/// Verifies an unsigned CoinJoin (or PayJoin) PSBT from a Maker's perspective before signing.
///
/// Delegates to [`verify_maker_psbt_with_policy`] with mode-default minimum equal outputs
/// (`2` for [`RoundMode::CoinJoin`], `1` for [`RoundMode::PayJoin`]/[`RoundMode::ChangeSweep`]),
/// `required_taker_outpoint = None`, and `exact_output_count = None`.
///
/// Returns `(txid, canonical_stripped_tx_bytes)` on success.
pub fn verify_maker_psbt(
    psbt: &Psbt,
    mode: RoundMode,
    equal_sat: u64,
    expected_maker_inputs: &[UtxoRef],
    expected_equal_address: &Address,
) -> Result<(Txid, Vec<u8>), ProtoError> {
    let min_equal_outputs = match mode {
        RoundMode::CoinJoin => 2,
        RoundMode::PayJoin | RoundMode::ChangeSweep => 1,
    };
    verify_maker_psbt_with_policy(
        psbt,
        mode,
        equal_sat,
        expected_maker_inputs,
        expected_equal_address,
        min_equal_outputs,
        None,
        None,
    )
}

fn compact_size_len(n: usize) -> u64 {
    match n as u64 {
        0..=252 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Estimates the virtual size in vbytes of a SegWit v0 P2WPKH transaction whose outputs are
/// all P2WPKH (31 bytes / 124 WU each), using exact CompactSize varint lengths.
pub fn estimate_p2wpkh_tx_vbytes(num_inputs: usize, num_outputs: usize) -> u64 {
    let header_wu = 4u64
        .saturating_mul(
            4u64.saturating_add(compact_size_len(num_inputs))
                .saturating_add(compact_size_len(num_outputs))
                .saturating_add(4),
        )
        .saturating_add(2);
    header_wu
        .saturating_add(272u64.saturating_mul(num_inputs as u64))
        .saturating_add(124u64.saturating_mul(num_outputs as u64))
        .div_ceil(4)
}

/// Estimates the virtual size in vbytes of a SegWit v0 transaction with `num_inputs` P2WPKH
/// inputs and exact output scriptPubKey sizes, using exact CompactSize varint lengths.
pub fn estimate_p2wpkh_tx_vbytes_for_outputs(num_inputs: usize, output_scripts: &[&Script]) -> u64 {
    let header_wu = 4u64
        .saturating_mul(
            4u64.saturating_add(compact_size_len(num_inputs))
                .saturating_add(compact_size_len(output_scripts.len()))
                .saturating_add(4),
        )
        .saturating_add(2);
    let inputs_wu = 272u64.saturating_mul(num_inputs as u64);
    let outputs_wu = output_scripts.iter().fold(0u64, |acc, spk| {
        let spk_len = spk.len();
        let out_bytes = 8u64
            .saturating_add(compact_size_len(spk_len))
            .saturating_add(spk_len as u64);
        acc.saturating_add(4u64.saturating_mul(out_bytes))
    });
    header_wu
        .saturating_add(inputs_wu)
        .saturating_add(outputs_wu)
        .div_ceil(4)
}

/// Estimates the virtual size in vbytes of a SegWit v0 P2WPKH-input [`Psbt`] using the exact
/// scriptPubKey lengths of its outputs.
pub fn estimate_p2wpkh_psbt_vbytes(psbt: &Psbt) -> u64 {
    let output_scripts: Vec<&Script> = psbt
        .unsigned_tx
        .output
        .iter()
        .map(|out| out.script_pubkey.as_script())
        .collect();
    estimate_p2wpkh_tx_vbytes_for_outputs(psbt.unsigned_tx.input.len(), &output_scripts)
}

/// Direction of off-chain value settlement in a Bidirectional Zero-Change PayJoin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayJoinDirection {
    /// Taker's on-chain input sum is smaller than `payment_sat + miner_fee_sat`;
    /// Maker shrinks its UTXO by `delta_sat` and receives `delta_sat + fee_sat` in ecash.
    TopUp,
    /// Taker's on-chain input sum exceeds `payment_sat + miner_fee_sat`;
    /// Maker absorbs `delta_sat` into its UTXO and pays Taker `delta_sat - fee_sat` in ecash.
    ChangeSweep,
}

/// Result of constructing a Bidirectional Zero-Change PayJoin PSBT (strictly 2 outputs:
/// recipient payment and Maker output, with zero change for both parties).
#[derive(Debug, Clone)]
pub struct BuiltZeroChangePayJoin {
    /// PayJoin direction (`TopUp` or `ChangeSweep`).
    pub direction: PayJoinDirection,
    /// Unsigned BIP-174 PSBT with `witness_utxo` populated on every input.
    pub psbt: Psbt,
    /// Canonical witness-stripped transaction bytes verified via `licash::chain::Transaction::parse`.
    pub unsigned_tx_bytes: Vec<u8>,
    /// Bitcoin transaction ID of the unsigned PayJoin transaction.
    pub txid: Txid,
    /// Internal byte-order txid matching `licash::chain::Transaction::txid()`.
    pub txid_bytes: [u8; 32],
    /// Exact on-chain delta in satoshis covered by (TopUp) or absorbed by (ChangeSweep) the Maker.
    pub delta_sat: u64,
    /// Maker's single on-chain output amount in satoshis.
    pub maker_output_sat: u64,
    /// Off-chain LiCash `tx-lock` payout in satoshis.
    pub payout_sat: u64,
    /// Single LiCash `tx-lock` payee `(payee_licash_address, Msat::from_sat(payout_sat))`.
    pub payee: (LicashAddress, Msat),
}

/// Builds an unsigned Bidirectional Zero-Change PayJoin PSBT using `rand::thread_rng()`.
#[allow(clippy::too_many_arguments)]
pub fn build_zero_change_payjoin(
    direction: PayJoinDirection,
    payment_sat: u64,
    miner_fee_sat: u64,
    taker_inputs: &[UtxoRef],
    recipient_address: &Address,
    maker_inputs: &[UtxoRef],
    maker_output_address: &Address,
    payee_licash_address: LicashAddress,
    fee_sat: u64,
) -> Result<BuiltZeroChangePayJoin, ProtoError> {
    let mut rng = rand::thread_rng();
    build_zero_change_payjoin_with_rng(
        direction,
        payment_sat,
        miner_fee_sat,
        taker_inputs,
        recipient_address,
        maker_inputs,
        maker_output_address,
        payee_licash_address,
        fee_sat,
        &mut rng,
    )
}

/// Builds an unsigned Bidirectional Zero-Change PayJoin PSBT with an explicit RNG for
/// deterministic input/output shuffling in tests.
#[allow(clippy::too_many_arguments)]
pub fn build_zero_change_payjoin_with_rng<R: Rng + ?Sized>(
    direction: PayJoinDirection,
    payment_sat: u64,
    miner_fee_sat: u64,
    taker_inputs: &[UtxoRef],
    recipient_address: &Address,
    maker_inputs: &[UtxoRef],
    maker_output_address: &Address,
    payee_licash_address: LicashAddress,
    fee_sat: u64,
    rng: &mut R,
) -> Result<BuiltZeroChangePayJoin, ProtoError> {
    if payment_sat < DUST_LIMIT_SAT {
        return Err(ProtoError::InvalidRound(format!(
            "payment_sat ({payment_sat}) is below dust limit ({DUST_LIMIT_SAT})"
        )));
    }
    if taker_inputs.is_empty() {
        return Err(ProtoError::InvalidRound(
            "taker must contribute at least one input".into(),
        ));
    }
    if maker_inputs.is_empty() {
        return Err(ProtoError::InvalidRound(
            "maker must contribute at least one input".into(),
        ));
    }

    let mut seen_outpoints: HashSet<OutPoint> =
        HashSet::with_capacity(taker_inputs.len().saturating_add(maker_inputs.len()));
    let mut input_pairs: Vec<(TxIn, TxOut)> =
        Vec::with_capacity(taker_inputs.len().saturating_add(maker_inputs.len()));

    let mut sum_taker_in: u64 = 0;
    for utxo in taker_inputs {
        let outpoint = utxo.to_outpoint()?;
        if !seen_outpoints.insert(outpoint) {
            return Err(ProtoError::DuplicateInput(outpoint));
        }
        let txout = utxo.to_txout()?;
        if !txout.script_pubkey.is_p2wpkh() {
            return Err(ProtoError::InvalidRound(format!(
                "taker input {outpoint} scriptPubKey must be P2WPKH"
            )));
        }
        sum_taker_in = sum_taker_in
            .checked_add(utxo.amount_sat)
            .ok_or(ProtoError::ArithmeticOverflow("taker input sum"))?;
        input_pairs.push((
            TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            txout,
        ));
    }

    let mut sum_maker_in: u64 = 0;
    for utxo in maker_inputs {
        let outpoint = utxo.to_outpoint()?;
        if !seen_outpoints.insert(outpoint) {
            return Err(ProtoError::DuplicateInput(outpoint));
        }
        let txout = utxo.to_txout()?;
        if !txout.script_pubkey.is_p2wpkh() {
            return Err(ProtoError::InvalidRound(format!(
                "maker input {outpoint} scriptPubKey must be P2WPKH"
            )));
        }
        sum_maker_in = sum_maker_in
            .checked_add(utxo.amount_sat)
            .ok_or(ProtoError::ArithmeticOverflow("maker input sum"))?;
        input_pairs.push((
            TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            txout,
        ));
    }

    let required_taker_spend =
        payment_sat
            .checked_add(miner_fee_sat)
            .ok_or(ProtoError::ArithmeticOverflow(
                "payment_sat + miner_fee_sat",
            ))?;

    let (delta_sat, maker_output_sat, payout_sat) = match direction {
        PayJoinDirection::TopUp => {
            if required_taker_spend <= sum_taker_in {
                return Err(ProtoError::InvalidRound(format!(
                    "top_up requires payment_sat + miner_fee_sat ({required_taker_spend}) > sum_taker_in ({sum_taker_in})"
                )));
            }
            let delta_sat = required_taker_spend - sum_taker_in;
            let min_maker_in = delta_sat
                .checked_add(DUST_LIMIT_SAT)
                .ok_or(ProtoError::ArithmeticOverflow("delta_sat + dust limit"))?;
            if sum_maker_in < min_maker_in {
                return Err(ProtoError::InsufficientFunds {
                    available_sat: sum_maker_in,
                    required_sat: min_maker_in,
                });
            }
            let maker_output_sat = sum_maker_in - delta_sat;
            let payout_sat = delta_sat
                .checked_add(fee_sat)
                .ok_or(ProtoError::ArithmeticOverflow("top_up payout"))?;
            (delta_sat, maker_output_sat, payout_sat)
        }
        PayJoinDirection::ChangeSweep => {
            if sum_taker_in <= required_taker_spend {
                return Err(ProtoError::InvalidRound(format!(
                    "change_sweep requires sum_taker_in ({sum_taker_in}) > payment_sat + miner_fee_sat ({required_taker_spend})"
                )));
            }
            let delta_sat = sum_taker_in - required_taker_spend;
            if delta_sat <= fee_sat {
                return Err(ProtoError::InvalidRound(format!(
                    "change_sweep delta_sat ({delta_sat}) must exceed fee_sat ({fee_sat})"
                )));
            }
            let payout_sat = delta_sat - fee_sat;
            let maker_output_sat = sum_maker_in
                .checked_add(delta_sat)
                .ok_or(ProtoError::ArithmeticOverflow("change_sweep maker output"))?;
            if maker_output_sat < DUST_LIMIT_SAT {
                return Err(ProtoError::InvalidRound(format!(
                    "maker_output_sat ({maker_output_sat}) is below dust limit ({DUST_LIMIT_SAT})"
                )));
            }
            (delta_sat, maker_output_sat, payout_sat)
        }
    };

    let payout_msat =
        Msat::from_sat(payout_sat).ok_or(ProtoError::ArithmeticOverflow("payjoin payout msat"))?;

    // Strictly two outputs: recipient payment + Maker output (zero change for both parties).
    let recipient_spk = recipient_address.script_pubkey();
    let payment_amount = Amount::from_sat(payment_sat);
    if payment_amount < recipient_spk.minimal_non_dust() {
        return Err(ProtoError::InvalidRound(format!(
            "recipient output ({payment_sat} sat) is below script dust threshold ({} sat)",
            recipient_spk.minimal_non_dust().to_sat()
        )));
    }
    let maker_spk = maker_output_address.script_pubkey();
    let maker_amount = Amount::from_sat(maker_output_sat);
    if maker_amount < maker_spk.minimal_non_dust() {
        return Err(ProtoError::InvalidRound(format!(
            "maker output ({maker_output_sat} sat) is below script dust threshold ({} sat)",
            maker_spk.minimal_non_dust().to_sat()
        )));
    }
    let mut outputs = vec![
        TxOut {
            value: payment_amount,
            script_pubkey: recipient_spk,
        },
        TxOut {
            value: maker_amount,
            script_pubkey: maker_spk,
        },
    ];

    input_pairs.shuffle(rng);
    outputs.shuffle(rng);

    let (tx_inputs, witness_utxos): (Vec<TxIn>, Vec<TxOut>) = input_pairs.into_iter().unzip();

    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: tx_inputs,
        output: outputs,
    };

    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx)
        .map_err(|err| ProtoError::InvalidPsbt(err.to_string()))?;
    for (psbt_input, utxo) in psbt.inputs.iter_mut().zip(witness_utxos) {
        psbt_input.witness_utxo = Some(utxo);
    }

    let (txid, txid_bytes, unsigned_tx_bytes) = canonical_stripped_tx_with_txid(&psbt.unsigned_tx)?;

    Ok(BuiltZeroChangePayJoin {
        direction,
        psbt,
        unsigned_tx_bytes,
        txid,
        txid_bytes,
        delta_sat,
        maker_output_sat,
        payout_sat,
        payee: (payee_licash_address, payout_msat),
    })
}

/// Verifies an unsigned Change-Sweep PayJoin PSBT from the Maker's perspective before creating
/// the outgoing LiCash `tx-lock` to the Taker.
///
/// Checks that:
/// 1. `expected_maker_output_sat >= DUST_LIMIT_SAT` and `expected_maker_inputs` is non-empty.
/// 2. `psbt.inputs.len() == psbt.unsigned_tx.input.len()` and there are no duplicate outpoints.
/// 3. Every expected Maker input is present with an exact matching `witness_utxo`.
/// 4. At least one non-Maker (Taker) input is present in `psbt.unsigned_tx.input`.
/// 5. If `required_taker_outpoint` is `Some(op)`, `op` is present as a non-Maker input (binding
///    the PoDLE UTXO to the real transaction).
/// 6. The transaction has strictly 2 outputs: `expected_maker_output_address` receives exact
///    `expected_maker_output_sat`, and the other output is `>= DUST_LIMIT_SAT`.
/// 7. Canonical witness-stripped bytes parse cleanly under `licash::chain::Transaction::parse`
///    and match `compute_txid()`.
///
/// Returns `(txid, canonical_stripped_tx_bytes)` on success.
pub fn verify_sweep_payjoin_psbt(
    psbt: &Psbt,
    expected_maker_inputs: &[UtxoRef],
    expected_maker_output_address: &Address,
    expected_maker_output_sat: u64,
    required_taker_outpoint: Option<OutPoint>,
) -> Result<(Txid, Vec<u8>), ProtoError> {
    if expected_maker_output_sat < DUST_LIMIT_SAT {
        return Err(ProtoError::InvalidRound(format!(
            "expected_maker_output_sat ({expected_maker_output_sat}) is below dust limit ({DUST_LIMIT_SAT})"
        )));
    }
    if expected_maker_inputs.is_empty() {
        return Err(ProtoError::InvalidRound(
            "expected_maker_inputs must not be empty".into(),
        ));
    }

    validate_unsigned_psbt_invariants(psbt)?;

    for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
        if txin.sequence != Sequence::ENABLE_RBF_NO_LOCKTIME {
            return Err(ProtoError::InvalidPsbt(format!(
                "sweep payjoin input {idx} must signal BIP-125 RBF (sequence {:?}), got {:?}",
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                txin.sequence
            )));
        }
    }

    verify_maker_inputs_and_podle(psbt, expected_maker_inputs, required_taker_outpoint)?;

    if psbt.unsigned_tx.output.len() != 2 {
        return Err(ProtoError::InvalidPsbt(format!(
            "sweep payjoin transaction must have strictly 2 outputs, found {}",
            psbt.unsigned_tx.output.len()
        )));
    }

    let expected_script = expected_maker_output_address.script_pubkey();
    let expected_amount = Amount::from_sat(expected_maker_output_sat);
    let maker_out_idx = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| o.script_pubkey == expected_script && o.value == expected_amount)
        .ok_or_else(|| {
            ProtoError::InvalidPsbt(format!(
                "maker output address {} does not receive expected {} sat output",
                expected_maker_output_address, expected_maker_output_sat
            ))
        })?;

    let other_out = &psbt.unsigned_tx.output[1 - maker_out_idx];
    let other_spk = &other_out.script_pubkey;
    if !(other_spk.is_p2wpkh()
        || other_spk.is_p2tr()
        || other_spk.is_p2wsh()
        || other_spk.is_p2sh()
        || other_spk.is_p2pkh())
    {
        return Err(ProtoError::InvalidPsbt(
            "recipient output scriptPubKey must be a standard spendable script (P2WPKH, P2TR, P2WSH, P2SH, or P2PKH)".into(),
        ));
    }
    if other_out.value.to_sat() < DUST_LIMIT_SAT {
        return Err(ProtoError::InvalidPsbt(format!(
            "recipient output ({} sat) is below dust limit ({DUST_LIMIT_SAT} sat)",
            other_out.value.to_sat()
        )));
    }

    let (txid, _, stripped_bytes) = canonical_stripped_tx_with_txid(&psbt.unsigned_tx)?;
    Ok((txid, stripped_bytes))
}

/// Merges partial PSBTs (both `partial_sigs` and pre-finalized `final_script_witness` entries)
/// into `base`, finalizes all P2WPKH inputs, extracts the final signed [`Transaction`], and
/// verifies every input carries a non-empty witness.
pub fn merge_and_finalize_p2wpkh_psbt(
    base: &Psbt,
    partials: &[Psbt],
) -> Result<Transaction, ProtoError> {
    if base.inputs.len() != base.unsigned_tx.input.len() {
        return Err(ProtoError::InvalidPsbt(
            "base PSBT input metadata count does not match unsigned_tx input count".into(),
        ));
    }

    let required_sighash = PsbtSighashType::from(EcdsaSighashType::All);
    for (input_idx, base_in) in base.inputs.iter().enumerate() {
        if base_in
            .sighash_type
            .is_some_and(|ty| ty != required_sighash)
        {
            return Err(ProtoError::InvalidPsbt(format!(
                "base PSBT input {input_idx} specifies non-SIGHASH_ALL sighash_type ({:?})",
                base_in.sighash_type
            )));
        }
        if base_in
            .final_script_sig
            .as_ref()
            .is_some_and(|s| !s.is_empty())
        {
            return Err(ProtoError::InvalidPsbt(format!(
                "base PSBT input {input_idx} contains non-empty final_script_sig"
            )));
        }
        for sig in base_in.partial_sigs.values() {
            if sig.sighash_type != EcdsaSighashType::All {
                return Err(ProtoError::InvalidPsbt(format!(
                    "base PSBT input {input_idx} partial signature uses non-SIGHASH_ALL ({:?})",
                    sig.sighash_type
                )));
            }
        }
    }

    let mut merged = base.clone();

    for (partial_idx, partial) in partials.iter().enumerate() {
        if partial.unsigned_tx != merged.unsigned_tx {
            return Err(ProtoError::InvalidPsbt(format!(
                "partial PSBT #{partial_idx} unsigned transaction does not match base"
            )));
        }
        if partial.inputs.len() != merged.inputs.len() {
            return Err(ProtoError::InvalidPsbt(format!(
                "partial PSBT #{partial_idx} input count mismatch"
            )));
        }

        for (input_idx, (dst, src)) in merged
            .inputs
            .iter_mut()
            .zip(partial.inputs.iter())
            .enumerate()
        {
            if src.sighash_type.is_some_and(|ty| ty != required_sighash) {
                return Err(ProtoError::InvalidPsbt(format!(
                    "partial PSBT #{partial_idx} input {input_idx} specifies non-SIGHASH_ALL sighash_type ({:?})",
                    src.sighash_type
                )));
            }
            if src.final_script_sig.as_ref().is_some_and(|s| !s.is_empty()) {
                return Err(ProtoError::InvalidPsbt(format!(
                    "partial PSBT #{partial_idx} input {input_idx} contains non-empty final_script_sig"
                )));
            }

            if let Some(ref src_utxo) = src.witness_utxo {
                match &dst.witness_utxo {
                    Some(dst_utxo) if dst_utxo != src_utxo => {
                        return Err(ProtoError::InvalidPsbt(format!(
                            "conflicting witness_utxo on input {input_idx}"
                        )));
                    }
                    None => dst.witness_utxo = Some(src_utxo.clone()),
                    Some(_) => {}
                }
            }

            for (pubkey, sig) in &src.partial_sigs {
                if sig.sighash_type != EcdsaSighashType::All {
                    return Err(ProtoError::InvalidPsbt(format!(
                        "partial PSBT #{partial_idx} input {input_idx} partial signature uses non-SIGHASH_ALL ({:?})",
                        sig.sighash_type
                    )));
                }
                if let Some(existing) = dst.partial_sigs.get(pubkey) {
                    if existing != sig {
                        return Err(ProtoError::InvalidPsbt(format!(
                            "conflicting partial signature on input {input_idx}"
                        )));
                    }
                } else {
                    dst.partial_sigs.insert(*pubkey, *sig);
                }
            }

            if let Some(ref src_witness) = src.final_script_witness {
                if !src_witness.is_empty() {
                    match &dst.final_script_witness {
                        Some(dst_witness)
                            if !dst_witness.is_empty() && dst_witness != src_witness =>
                        {
                            return Err(ProtoError::InvalidPsbt(format!(
                                "conflicting final_script_witness on input {input_idx}"
                            )));
                        }
                        _ => {
                            dst.final_script_witness = Some(src_witness.clone());
                        }
                    }
                }
            }
        }
    }

    // Finalize any P2WPKH inputs that have `partial_sigs` but no `final_script_witness` yet.
    let mut witness_utxos: Vec<Option<TxOut>> = Vec::with_capacity(merged.inputs.len());
    let mut sighash_cache = SighashCache::new(&merged.unsigned_tx);
    for (input_idx, input) in merged.inputs.iter_mut().enumerate() {
        if input
            .final_script_sig
            .as_ref()
            .is_some_and(|s| !s.is_empty())
        {
            return Err(ProtoError::InvalidPsbt(format!(
                "input {input_idx} contains non-empty final_script_sig"
            )));
        }

        if let Some(ref existing_witness) = input.final_script_witness {
            if !existing_witness.is_empty() {
                validate_p2wpkh_witness(
                    input_idx,
                    &mut sighash_cache,
                    existing_witness,
                    input.witness_utxo.as_ref(),
                )?;
                // Reject any partial_sigs that conflict with the finalized witness.
                for (&pubkey, &sig) in &input.partial_sigs {
                    let expected = Witness::p2wpkh(&sig, &pubkey.inner);
                    if &expected != existing_witness {
                        return Err(ProtoError::InvalidPsbt(format!(
                            "conflicting partial_sigs and final_script_witness on input {input_idx}"
                        )));
                    }
                }
                witness_utxos.push(input.witness_utxo.clone());
                input.partial_sigs.clear();
                input.sighash_type = None;
                input.bip32_derivation.clear();
                continue;
            }
        }

        if input.partial_sigs.is_empty() {
            return Err(ProtoError::MissingSignature {
                input_index: input_idx,
            });
        }
        if input.partial_sigs.len() > 1 {
            return Err(ProtoError::InvalidPsbt(format!(
                "input {input_idx} has {} partial signatures; expected 1 for P2WPKH",
                input.partial_sigs.len()
            )));
        }

        let (&pubkey, &sig) = input
            .partial_sigs
            .iter()
            .next()
            .expect("partial_sigs length checked == 1");
        if sig.sighash_type != EcdsaSighashType::All {
            return Err(ProtoError::InvalidPsbt(format!(
                "input {input_idx} partial signature uses non-SIGHASH_ALL ({:?})",
                sig.sighash_type
            )));
        }
        let wpubkey_hash = pubkey.wpubkey_hash().map_err(|_| {
            ProtoError::InvalidPsbt(format!(
                "input {input_idx} partial signature uses uncompressed pubkey (invalid for P2WPKH)"
            ))
        })?;

        let utxo = input.witness_utxo.as_ref().ok_or_else(|| {
            ProtoError::InvalidPsbt(format!("input {input_idx} missing witness_utxo"))
        })?;
        let expected_spk = ScriptBuf::new_p2wpkh(&wpubkey_hash);
        if utxo.script_pubkey != expected_spk {
            return Err(ProtoError::InvalidPsbt(format!(
                "input {input_idx} pubkey does not match P2WPKH witness_utxo scriptPubKey"
            )));
        }

        let witness = Witness::p2wpkh(&sig, &pubkey.inner);
        validate_p2wpkh_witness(input_idx, &mut sighash_cache, &witness, Some(utxo))?;
        witness_utxos.push(Some(utxo.clone()));
        input.final_script_witness = Some(witness);
        input.partial_sigs.clear();
        input.sighash_type = None;
        input.bip32_derivation.clear();
    }

    let expected_txid = base.unsigned_tx.compute_txid();
    let tx = merged
        .extract_tx()
        .map_err(|err| ProtoError::InvalidPsbt(format!("failed to extract transaction: {err}")))?;

    let utxo_refs: Vec<Option<&TxOut>> = witness_utxos.iter().map(|u| u.as_ref()).collect();
    verify_finalized_p2wpkh_tx_with_utxos(&tx, expected_txid, &utxo_refs)?;

    Ok(tx)
}

/// Builds a single-input, single-output conflict PSBT spending `taker_input` to
/// `refund_address` with value `taker_input.amount_sat - miner_fee_sat`, used to
/// cancel a CoinJoin and trigger a LiCash `tx-lock` refund.
pub fn build_conflict_tx(
    taker_input: &UtxoRef,
    refund_address: &Address,
    miner_fee_sat: u64,
) -> Result<Psbt, ProtoError> {
    let refund_spk = refund_address.script_pubkey();
    let min_refund_sat = DUST_LIMIT_SAT.max(refund_spk.minimal_non_dust().to_sat());
    let required = miner_fee_sat
        .checked_add(min_refund_sat)
        .ok_or(ProtoError::ArithmeticOverflow("conflict tx fee + dust"))?;
    if taker_input.amount_sat < required {
        return Err(ProtoError::InsufficientFunds {
            available_sat: taker_input.amount_sat,
            required_sat: required,
        });
    }

    let outpoint = taker_input.to_outpoint()?;
    let witness_utxo = taker_input.to_txout()?;
    if !witness_utxo.script_pubkey.is_p2wpkh() {
        return Err(ProtoError::InvalidPsbt(
            "conflict transaction input witness_utxo scriptPubKey must be P2WPKH".into(),
        ));
    }
    let refund_sat = taker_input.amount_sat - miner_fee_sat;

    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(refund_sat),
            script_pubkey: refund_spk,
        }],
    };

    let mut psbt =
        Psbt::from_unsigned_tx(tx).map_err(|err| ProtoError::InvalidPsbt(err.to_string()))?;
    psbt.inputs[0].witness_utxo = Some(witness_utxo);
    Ok(psbt)
}

/// Encodes a [`Psbt`] as standard base64.
pub fn psbt_to_base64(psbt: &Psbt) -> String {
    BASE64_STANDARD.encode(psbt.serialize())
}

/// Decodes a standard base64 string into a [`Psbt`].
pub fn psbt_from_base64(encoded: &str) -> Result<Psbt, ProtoError> {
    let trimmed = encoded.trim();
    let max_b64_len = (MAX_PSBT_BYTES / 3 + 1) * 4;
    if trimmed.len() > max_b64_len {
        return Err(ProtoError::InvalidPsbt(format!(
            "encoded PSBT length ({} bytes) exceeds maximum ({max_b64_len} bytes)",
            trimmed.len()
        )));
    }
    let bytes = BASE64_STANDARD.decode(trimmed)?;
    if bytes.len() > MAX_PSBT_BYTES {
        return Err(ProtoError::InvalidPsbt(format!(
            "decoded PSBT length ({} bytes) exceeds maximum ({MAX_PSBT_BYTES} bytes)",
            bytes.len()
        )));
    }
    Psbt::deserialize(&bytes).map_err(|err| ProtoError::InvalidPsbt(err.to_string()))
}

fn canonical_stripped_tx_with_txid(
    tx: &Transaction,
) -> Result<(Txid, [u8; 32], Vec<u8>), ProtoError> {
    for (idx, input) in tx.input.iter().enumerate() {
        if !input.script_sig.is_empty() {
            return Err(ProtoError::InvalidPsbt(format!(
                "input {idx} has non-empty script_sig (not a canonical witness-only transaction)"
            )));
        }
    }
    let mut stripped = tx.clone();
    for input in &mut stripped.input {
        input.witness.clear();
    }
    let bytes = consensus_serialize(&stripped);
    let parsed = LicashTransaction::parse(&bytes, MAX_LICASH_TX_BYTES)
        .map_err(|err| ProtoError::LicashTx(err.to_string()))?;
    let txid = tx.compute_txid();
    let txid_bytes = txid.to_byte_array();
    if parsed.txid() != txid_bytes {
        return Err(ProtoError::LicashTx(
            "licash parsed txid does not match bitcoin::Transaction::compute_txid".into(),
        ));
    }
    Ok((txid, txid_bytes, bytes))
}

/// Serializes `tx` into canonical non-witness bytes and validates them with
/// [`licash::chain::Transaction::parse`].
pub fn canonical_stripped_tx(tx: &Transaction) -> Result<Vec<u8>, ProtoError> {
    let (_, _, bytes) = canonical_stripped_tx_with_txid(tx)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::ecdsa::Signature as EcdsaSignature;
    use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bitcoin::{CompressedPublicKey, Network, PublicKey};
    use licash::address::OwnerKeys;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    struct TestKey {
        sk: SecretKey,
        pk: PublicKey,
        addr: Address,
    }

    fn test_key(seed: u8) -> TestKey {
        let secp = Secp256k1::new();
        let mut raw = [0u8; 32];
        raw[31] = seed.max(1);
        raw[0] = seed.wrapping_add(17);
        let sk = SecretKey::from_slice(&raw).unwrap();
        let secp_pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
        let compressed = CompressedPublicKey(secp_pk);
        let pk = PublicKey::new(secp_pk);
        let addr = Address::p2wpkh(&compressed, Network::Regtest);
        TestKey { sk, pk, addr }
    }

    fn make_utxo(txid_byte: u8, vout: u32, amount_sat: u64, addr: &Address) -> UtxoRef {
        UtxoRef {
            txid: Txid::from_byte_array([txid_byte; 32]).to_string(),
            vout,
            amount_sat,
            script_pubkey_hex: hex::encode(addr.script_pubkey().as_bytes()),
        }
    }

    fn licash_addr(seed: u8) -> LicashAddress {
        OwnerKeys::from_seed(&[seed; 32]).unwrap().address()
    }

    fn sign_p2wpkh_input(
        psbt: &Psbt,
        input_index: usize,
        key: &TestKey,
        finalize_directly: bool,
    ) -> Psbt {
        let secp = Secp256k1::new();
        let mut partial = psbt.clone();
        let utxo = partial.inputs[input_index]
            .witness_utxo
            .as_ref()
            .expect("witness_utxo populated");
        let mut cache = SighashCache::new(&partial.unsigned_tx);
        let sighash = cache
            .p2wpkh_signature_hash(
                input_index,
                &utxo.script_pubkey,
                utxo.value,
                EcdsaSighashType::All,
            )
            .unwrap();
        let msg = Message::from_digest(sighash.to_byte_array());
        let raw_sig = secp.sign_ecdsa(&msg, &key.sk);
        let sig = EcdsaSignature::sighash_all(raw_sig);

        if finalize_directly {
            partial.inputs[input_index].final_script_witness =
                Some(Witness::p2wpkh(&sig, &key.pk.inner));
        } else {
            partial.inputs[input_index].partial_sigs.insert(key.pk, sig);
        }
        partial
    }

    #[test]
    fn changeless_coinjoin_zero_maker_change_exact_payouts_and_licash_parse() {
        let taker_in_key = test_key(1);
        let taker_eq_key = test_key(2);
        let taker_chg_key = test_key(3);
        let m1_in_key = test_key(11);
        let m1_eq_key = test_key(12);
        let m2_in_key = test_key(21);
        let m2_eq_key = test_key(22);

        let equal_sat = 100_000;
        let miner_fee_sat = 1_500;

        let taker = TakerContribution {
            inputs: vec![make_utxo(0x01, 0, 120_000, &taker_in_key.addr)],
            equal_address: taker_eq_key.addr.clone(),
            change_address: taker_chg_key.addr.clone(),
            payment_sat: None,
        };

        let m1_licash = licash_addr(101);
        let m2_licash = licash_addr(102);

        let makers = vec![
            MakerContribution {
                maker_id: "maker-1".into(),
                inputs: vec![make_utxo(0x11, 0, 145_000, &m1_in_key.addr)],
                equal_address: m1_eq_key.addr.clone(),
                licash_address: m1_licash,
                excess_sat: 45_000,
                fee_sat: 250,
            },
            MakerContribution {
                maker_id: "maker-2".into(),
                inputs: vec![
                    make_utxo(0x21, 0, 60_000, &m2_in_key.addr),
                    make_utxo(0x22, 1, 55_000, &m2_in_key.addr),
                ],
                equal_address: m2_eq_key.addr.clone(),
                licash_address: m2_licash,
                excess_sat: 15_000,
                fee_sat: 300,
            },
        ];

        let mut rng = StdRng::seed_from_u64(42);
        let built = build_changeless_coinjoin_with_rng(
            RoundMode::CoinJoin,
            equal_sat,
            miner_fee_sat,
            &taker,
            &makers,
            &mut rng,
        )
        .unwrap();

        // Taker change = (120_000 + 45_000 + 15_000) - 100_000 - 1_500 = 78_500
        assert_eq!(built.taker_change_sat, Some(78_500));
        assert_eq!(built.effective_miner_fee_sat, 1_500);

        // Exactly N + 1 equal outputs + 1 taker change output (ZERO maker change outputs!)
        let outputs = &built.psbt.unsigned_tx.output;
        assert_eq!(outputs.len(), 4);
        assert_eq!(
            outputs
                .iter()
                .filter(|o| o.value.to_sat() == equal_sat)
                .count(),
            3
        );
        assert_eq!(
            outputs
                .iter()
                .filter(|o| o.script_pubkey == taker_chg_key.addr.script_pubkey())
                .map(|o| o.value.to_sat())
                .collect::<Vec<_>>(),
            vec![78_500]
        );

        // Exact tx-lock payouts matching makers order
        assert_eq!(
            built.payees,
            vec![
                (m1_licash, Msat::sats(45_250)),
                (m2_licash, Msat::sats(15_300)),
            ]
        );

        // Every PSBT input has witness_utxo populated
        assert_eq!(built.psbt.inputs.len(), 4);
        assert!(built.psbt.inputs.iter().all(|i| i.witness_utxo.is_some()));

        // Exact conservation: sum(inputs) == sum(outputs) + effective_miner_fee_sat
        let total_in: u64 = 120_000 + 145_000 + 60_000 + 55_000;
        let total_out: u64 = outputs.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(total_in, total_out + built.effective_miner_fee_sat);

        // licash::chain::Transaction::parse compatibility
        let parsed = LicashTransaction::parse(&built.unsigned_tx_bytes, MAX_LICASH_TX_BYTES)
            .expect("licash must accept canonical stripped bytes");
        assert_eq!(parsed.txid(), built.txid_bytes);
        assert_eq!(built.txid_bytes, built.txid.to_byte_array());

        // Maker verification passes for both makers
        let (m1_txid, m1_bytes) = verify_maker_psbt(
            &built.psbt,
            RoundMode::CoinJoin,
            equal_sat,
            &makers[0].inputs,
            &makers[0].equal_address,
        )
        .unwrap();
        assert_eq!(m1_txid, built.txid);
        assert_eq!(m1_bytes, built.unsigned_tx_bytes);

        let (m2_txid, m2_bytes) = verify_maker_psbt(
            &built.psbt,
            RoundMode::CoinJoin,
            equal_sat,
            &makers[1].inputs,
            &makers[1].equal_address,
        )
        .unwrap();
        assert_eq!(m2_txid, built.txid);
        assert_eq!(m2_bytes, built.unsigned_tx_bytes);

        // Base64 PSBT roundtrip
        let b64 = psbt_to_base64(&built.psbt);
        let decoded = psbt_from_base64(&b64).unwrap();
        assert_eq!(decoded, built.psbt);
    }

    #[test]
    fn dust_taker_change_is_absorbed_leaving_literally_zero_change_outputs() {
        let taker_in = test_key(31);
        let taker_eq = test_key(32);
        let taker_chg = test_key(33);
        let maker_in = test_key(34);
        let maker_eq = test_key(35);

        let equal_sat = 50_000;
        let miner_fee_sat = 1_000;

        // Taker puts 41_545 + Maker excess 10_000 = 51_545; minus 50_000 - 1_000 = 545 sat (< 546 dust!)
        let taker = TakerContribution {
            inputs: vec![make_utxo(0x31, 0, 41_545, &taker_in.addr)],
            equal_address: taker_eq.addr.clone(),
            change_address: taker_chg.addr.clone(),
            payment_sat: None,
        };
        let makers = vec![MakerContribution {
            maker_id: "m1".into(),
            inputs: vec![make_utxo(0x32, 0, 60_000, &maker_in.addr)],
            equal_address: maker_eq.addr.clone(),
            licash_address: licash_addr(35),
            excess_sat: 10_000,
            fee_sat: 100,
        }];

        let mut rng = StdRng::seed_from_u64(99);
        let built = build_changeless_coinjoin_with_rng(
            RoundMode::CoinJoin,
            equal_sat,
            miner_fee_sat,
            &taker,
            &makers,
            &mut rng,
        )
        .unwrap();

        assert_eq!(built.taker_change_sat, None);
        assert_eq!(built.effective_miner_fee_sat, 1_545);
        // Literally ZERO change outputs: only the 2 equal outputs exist!
        assert_eq!(built.psbt.unsigned_tx.output.len(), 2);
        assert!(built
            .psbt
            .unsigned_tx
            .output
            .iter()
            .all(|o| o.value.to_sat() == equal_sat));
    }

    #[test]
    fn verify_maker_psbt_rejects_tampered_outputs_inputs_and_low_anonymity_set() {
        let taker_in = test_key(41);
        let taker_eq = test_key(42);
        let taker_chg = test_key(43);
        let maker_in = test_key(44);
        let maker_eq = test_key(45);
        let wrong_eq = test_key(46);

        let equal_sat = 50_000;
        let taker = TakerContribution {
            inputs: vec![make_utxo(0x41, 0, 60_000, &taker_in.addr)],
            equal_address: taker_eq.addr.clone(),
            change_address: taker_chg.addr.clone(),
            payment_sat: None,
        };
        let maker = MakerContribution {
            maker_id: "m1".into(),
            inputs: vec![make_utxo(0x42, 0, 70_000, &maker_in.addr)],
            equal_address: maker_eq.addr.clone(),
            licash_address: licash_addr(45),
            excess_sat: 20_000,
            fee_sat: 200,
        };

        let mut rng = StdRng::seed_from_u64(7);
        let built = build_changeless_coinjoin_with_rng(
            RoundMode::CoinJoin,
            equal_sat,
            1_000,
            &taker,
            std::slice::from_ref(&maker),
            &mut rng,
        )
        .unwrap();

        // 1. Wrong expected equal address rejected
        assert!(verify_maker_psbt(
            &built.psbt,
            RoundMode::CoinJoin,
            equal_sat,
            &maker.inputs,
            &wrong_eq.addr,
        )
        .is_err());

        // 2. Altered maker equal output amount rejected
        let mut altered_maker_out = built.psbt.clone();
        for o in &mut altered_maker_out.unsigned_tx.output {
            if o.script_pubkey == maker.equal_address.script_pubkey() {
                o.value = Amount::from_sat(equal_sat - 1);
            }
        }
        assert!(verify_maker_psbt(
            &altered_maker_out,
            RoundMode::CoinJoin,
            equal_sat,
            &maker.inputs,
            &maker.equal_address,
        )
        .is_err());

        // 3. Altered peer equal output breaks anonymity set (< 2 equal outputs) in CoinJoin mode
        //    but is accepted in PayJoin mode (where Maker still receives its equal_sat output)
        let mut single_equal = built.psbt.clone();
        for o in &mut single_equal.unsigned_tx.output {
            if o.script_pubkey == taker.equal_address.script_pubkey() {
                o.value = Amount::from_sat(equal_sat - 500);
            }
        }
        assert!(verify_maker_psbt(
            &single_equal,
            RoundMode::CoinJoin,
            equal_sat,
            &maker.inputs,
            &maker.equal_address,
        )
        .is_err());
        assert!(verify_maker_psbt(
            &single_equal,
            RoundMode::PayJoin,
            equal_sat,
            &maker.inputs,
            &maker.equal_address,
        )
        .is_ok());

        // 4. Missing maker input rejected
        let missing_utxo = make_utxo(0x99, 0, 70_000, &maker_in.addr);
        assert!(verify_maker_psbt(
            &built.psbt,
            RoundMode::CoinJoin,
            equal_sat,
            &[missing_utxo],
            &maker.equal_address,
        )
        .is_err());

        // 5. Tampered witness_utxo on maker input rejected
        let mut bad_witness_utxo = built.psbt.clone();
        let maker_outpoint = maker.inputs[0].to_outpoint().unwrap();
        let maker_idx = bad_witness_utxo
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == maker_outpoint)
            .unwrap();
        bad_witness_utxo.inputs[maker_idx]
            .witness_utxo
            .as_mut()
            .unwrap()
            .value = Amount::from_sat(999_999);
        assert!(verify_maker_psbt(
            &bad_witness_utxo,
            RoundMode::CoinJoin,
            equal_sat,
            &maker.inputs,
            &maker.equal_address,
        )
        .is_err());
    }

    #[test]
    fn merge_and_finalize_p2wpkh_psbt_combines_partial_sigs_and_finalized_witnesses() {
        let taker_in = test_key(51);
        let taker_eq = test_key(52);
        let taker_chg = test_key(53);
        let m1_in = test_key(54);
        let m1_eq = test_key(55);
        let m2_in = test_key(56);
        let m2_eq = test_key(57);

        let equal_sat = 100_000;
        let taker = TakerContribution {
            inputs: vec![make_utxo(0x51, 0, 110_000, &taker_in.addr)],
            equal_address: taker_eq.addr.clone(),
            change_address: taker_chg.addr.clone(),
            payment_sat: None,
        };
        let makers = vec![
            MakerContribution {
                maker_id: "m1".into(),
                inputs: vec![make_utxo(0x52, 0, 120_000, &m1_in.addr)],
                equal_address: m1_eq.addr.clone(),
                licash_address: licash_addr(54),
                excess_sat: 20_000,
                fee_sat: 100,
            },
            MakerContribution {
                maker_id: "m2".into(),
                inputs: vec![make_utxo(0x53, 0, 130_000, &m2_in.addr)],
                equal_address: m2_eq.addr.clone(),
                licash_address: licash_addr(56),
                excess_sat: 30_000,
                fee_sat: 150,
            },
        ];

        let mut rng = StdRng::seed_from_u64(123);
        let built = build_changeless_coinjoin_with_rng(
            RoundMode::CoinJoin,
            equal_sat,
            1_000,
            &taker,
            &makers,
            &mut rng,
        )
        .unwrap();

        let find_idx = |u: &UtxoRef| {
            let op = u.to_outpoint().unwrap();
            built
                .psbt
                .unsigned_tx
                .input
                .iter()
                .position(|i| i.previous_output == op)
                .unwrap()
        };

        let taker_idx = find_idx(&taker.inputs[0]);
        let m1_idx = find_idx(&makers[0].inputs[0]);
        let m2_idx = find_idx(&makers[1].inputs[0]);

        // Taker and Maker 1 provide partial_sigs; Maker 2 simulates Bitcoin Core pre-finalizing witness
        let taker_partial = sign_p2wpkh_input(&built.psbt, taker_idx, &taker_in, false);
        let m1_partial = sign_p2wpkh_input(&built.psbt, m1_idx, &m1_in, false);
        let m2_partial = sign_p2wpkh_input(&built.psbt, m2_idx, &m2_in, true);

        // Missing Maker 2 signature must fail
        assert!(merge_and_finalize_p2wpkh_psbt(
            &built.psbt,
            &[taker_partial.clone(), m1_partial.clone()]
        )
        .is_err());

        // Merging all three succeeds and preserves exact txid & canonical stripped bytes
        let final_tx =
            merge_and_finalize_p2wpkh_psbt(&built.psbt, &[taker_partial, m1_partial, m2_partial])
                .unwrap();

        assert_eq!(final_tx.input.len(), 3);
        assert!(final_tx.input.iter().all(|i| !i.witness.is_empty()));
        assert_eq!(final_tx.compute_txid(), built.txid);
        assert_eq!(
            canonical_stripped_tx(&final_tx).unwrap(),
            built.unsigned_tx_bytes
        );
    }

    #[test]
    fn build_validation_bounds_and_conflict_tx() {
        let taker_in = test_key(61);
        let taker_eq = test_key(62);
        let taker_chg = test_key(63);
        let refund_key = test_key(64);

        let taker_utxo = make_utxo(0x61, 0, 50_000, &taker_in.addr);
        let taker = TakerContribution {
            inputs: vec![taker_utxo.clone()],
            equal_address: taker_eq.addr.clone(),
            change_address: taker_chg.addr.clone(),
            payment_sat: None,
        };

        // 0 makers rejected
        assert!(
            build_changeless_coinjoin(RoundMode::CoinJoin, 50_000, 1_000, &taker, &[]).is_err()
        );

        // 64 makers rejected (> MAX_MAKERS_PER_ROUND = 63)
        let too_many: Vec<MakerContribution> = (0u8..64)
            .map(|i| {
                let k = test_key(100 + i);
                MakerContribution {
                    maker_id: format!("m-{i}"),
                    inputs: vec![make_utxo(128 + i, 0, 55_000, &k.addr)],
                    equal_address: k.addr,
                    licash_address: licash_addr(100 + i),
                    excess_sat: 5_000,
                    fee_sat: 100,
                }
            })
            .collect();
        assert!(
            build_changeless_coinjoin(RoundMode::CoinJoin, 50_000, 1_000, &taker, &too_many)
                .is_err()
        );

        // 63 makers accepted
        let max_makers = &too_many[..MAX_MAKERS_PER_ROUND];
        let built_max =
            build_changeless_coinjoin(RoundMode::CoinJoin, 50_000, 5_000, &taker, max_makers)
                .unwrap();
        assert_eq!(built_max.payees.len(), MAX_MAKERS_PER_ROUND);
        assert_eq!(
            built_max.psbt.unsigned_tx.output.len(),
            MAX_MAKERS_PER_ROUND + 2
        );

        // Insufficient funds (negative taker change) rejected
        let poor_taker = TakerContribution {
            inputs: vec![make_utxo(0x70, 0, 40_000, &taker_in.addr)],
            equal_address: taker_eq.addr.clone(),
            change_address: taker_chg.addr.clone(),
            payment_sat: None,
        };
        let small_maker = MakerContribution {
            maker_id: "m".into(),
            inputs: vec![make_utxo(0x71, 0, 55_000, &refund_key.addr)],
            equal_address: refund_key.addr.clone(),
            licash_address: licash_addr(71),
            excess_sat: 5_000,
            fee_sat: 100,
        };
        assert!(matches!(
            build_changeless_coinjoin(
                RoundMode::CoinJoin,
                50_000,
                1_000,
                &poor_taker,
                &[small_maker],
            ),
            Err(ProtoError::InsufficientFunds { .. })
        ));

        // Conflict transaction builder
        let conflict = build_conflict_tx(&taker_utxo, &refund_key.addr, 1_000).unwrap();
        assert_eq!(conflict.unsigned_tx.input.len(), 1);
        assert_eq!(
            conflict.unsigned_tx.input[0].previous_output,
            taker_utxo.to_outpoint().unwrap()
        );
        assert_eq!(conflict.unsigned_tx.output.len(), 1);
        assert_eq!(conflict.unsigned_tx.output[0].value.to_sat(), 49_000);
        assert_eq!(
            conflict.unsigned_tx.output[0].script_pubkey,
            refund_key.addr.script_pubkey()
        );
        assert_eq!(
            conflict.inputs[0].witness_utxo.as_ref().unwrap(),
            &taker_utxo.to_txout().unwrap()
        );

        // Conflict tx rejects dust output
        assert!(build_conflict_tx(&taker_utxo, &refund_key.addr, 50_000 - 545).is_err());
    }

    #[test]
    fn arbitrary_amount_payjoin_has_no_equal_output_fingerprint_and_conserves_value() {
        let taker_in = test_key(81);
        let recipient = test_key(82);
        let taker_chg = test_key(83);
        let lp_in = test_key(84);
        let lp_eq = test_key(85);

        let lp_equal_sat = 500_000;
        let payment_sat = 372_500; // arbitrary merchant amount != lp_equal_sat
        let miner_fee_sat = 1_500;

        let taker = TakerContribution {
            inputs: vec![make_utxo(0x81, 0, 400_000, &taker_in.addr)],
            equal_address: recipient.addr.clone(),
            change_address: taker_chg.addr.clone(),
            payment_sat: Some(payment_sat),
        };
        let lp = MakerContribution {
            maker_id: "lp".into(),
            inputs: vec![make_utxo(0x84, 0, 565_000, &lp_in.addr)],
            equal_address: lp_eq.addr.clone(),
            licash_address: licash_addr(85),
            excess_sat: 65_000,
            fee_sat: 750,
        };

        // CoinJoin mode MUST reject mismatched payment_sat.
        assert!(build_changeless_coinjoin(
            RoundMode::CoinJoin,
            lp_equal_sat,
            miner_fee_sat,
            &taker,
            std::slice::from_ref(&lp),
        )
        .is_err());

        // PayJoin mode accepts arbitrary payment_sat != lp_equal_sat.
        let mut rng = StdRng::seed_from_u64(88);
        let built = build_changeless_coinjoin_with_rng(
            RoundMode::PayJoin,
            lp_equal_sat,
            miner_fee_sat,
            &taker,
            std::slice::from_ref(&lp),
            &mut rng,
        )
        .unwrap();

        // Taker change = (400_000 + 65_000) - 372_500 - 1_500 = 91_000
        assert_eq!(built.taker_change_sat, Some(91_000));
        assert_eq!(built.psbt.unsigned_tx.output.len(), 3);
        assert_eq!(
            built
                .psbt
                .unsigned_tx
                .output
                .iter()
                .filter(|o| o.value.to_sat() == payment_sat)
                .count(),
            1
        );
        assert_eq!(
            built
                .psbt
                .unsigned_tx
                .output
                .iter()
                .filter(|o| o.value.to_sat() == lp_equal_sat)
                .count(),
            1
        );
        assert_eq!(built.payees, vec![(lp.licash_address, Msat::sats(65_750))]);

        // Maker PSBT verifier accepts PayJoin with arbitrary recipient output.
        verify_maker_psbt(
            &built.psbt,
            RoundMode::PayJoin,
            lp_equal_sat,
            &lp.inputs,
            &lp.equal_address,
        )
        .unwrap();

        // Exact 2-in, 2-out changeless PayJoin when taker residual is sub-dust (< 546 sat).
        let exact_taker = TakerContribution {
            inputs: vec![make_utxo(0x82, 0, 309_200, &taker_in.addr)],
            equal_address: recipient.addr.clone(),
            change_address: taker_chg.addr.clone(),
            payment_sat: Some(payment_sat),
        };
        // Available = 309_200 + 65_000 = 374_200; minus 372_500 - 1_500 = 200 sat absorbed!
        let built_2in2out = build_changeless_coinjoin_with_rng(
            RoundMode::PayJoin,
            lp_equal_sat,
            miner_fee_sat,
            &exact_taker,
            std::slice::from_ref(&lp),
            &mut rng,
        )
        .unwrap();
        assert_eq!(built_2in2out.taker_change_sat, None);
        assert_eq!(built_2in2out.effective_miner_fee_sat, 1_700);
        assert_eq!(built_2in2out.psbt.unsigned_tx.output.len(), 2);
        verify_maker_psbt(
            &built_2in2out.psbt,
            RoundMode::PayJoin,
            lp_equal_sat,
            &lp.inputs,
            &lp.equal_address,
        )
        .unwrap();
    }

    #[test]
    fn estimate_p2wpkh_tx_vbytes_exact_weights() {
        // 1-in, 1-out: (42 + 272 + 124) = 438 WU -> ceil(438 / 4) = 110 vB
        assert_eq!(estimate_p2wpkh_tx_vbytes(1, 1), 110);
        // 2-in, 2-out: (42 + 544 + 248) = 834 WU -> ceil(834 / 4) = 209 vB
        assert_eq!(estimate_p2wpkh_tx_vbytes(2, 2), 209);
        // Saturates safely on extreme counts without panic
        assert_eq!(
            estimate_p2wpkh_tx_vbytes(usize::MAX, usize::MAX),
            u64::MAX.div_ceil(4)
        );
    }

    #[test]
    fn payjoin_direction_serde_snake_case() {
        assert_eq!(
            serde_json::to_string(&PayJoinDirection::TopUp).unwrap(),
            "\"top_up\""
        );
        assert_eq!(
            serde_json::to_string(&PayJoinDirection::ChangeSweep).unwrap(),
            "\"change_sweep\""
        );
        assert_eq!(
            serde_json::from_str::<PayJoinDirection>("\"top_up\"").unwrap(),
            PayJoinDirection::TopUp
        );
        assert_eq!(
            serde_json::from_str::<PayJoinDirection>("\"change_sweep\"").unwrap(),
            PayJoinDirection::ChangeSweep
        );
    }

    #[test]
    fn zero_change_payjoin_topup_and_verify_maker_psbt() {
        let taker_in = test_key(91);
        let recipient = test_key(92);
        let maker_in = test_key(93);
        let maker_out = test_key(94);
        let maker_licash = licash_addr(94);

        // Taker has 60_000 sat, wants to pay 80_000 + 1_000 miner fee = 81_000 -> deficit delta = 21_000.
        // Maker has 100_000 sat -> shrinks to 79_000 sat; receives 21_000 + 250 = 21_250 sat in ecash.
        let taker_inputs = vec![make_utxo(0x91, 0, 60_000, &taker_in.addr)];
        let maker_inputs = vec![make_utxo(0x93, 0, 100_000, &maker_in.addr)];
        let payment_sat = 80_000;
        let miner_fee_sat = 1_000;
        let fee_sat = 250;

        let mut rng = StdRng::seed_from_u64(2026);
        let built = build_zero_change_payjoin_with_rng(
            PayJoinDirection::TopUp,
            payment_sat,
            miner_fee_sat,
            &taker_inputs,
            &recipient.addr,
            &maker_inputs,
            &maker_out.addr,
            maker_licash,
            fee_sat,
            &mut rng,
        )
        .unwrap();

        assert_eq!(built.direction, PayJoinDirection::TopUp);
        assert_eq!(built.delta_sat, 21_000);
        assert_eq!(built.maker_output_sat, 79_000);
        assert_eq!(built.payout_sat, 21_250);
        assert_eq!(built.payee, (maker_licash, Msat::sats(21_250)));

        // Strictly 2 outputs (zero change for both parties) and exact value conservation
        let outputs = &built.psbt.unsigned_tx.output;
        assert_eq!(outputs.len(), 2);
        let total_in: u64 = 60_000 + 100_000;
        let total_out: u64 = outputs.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(total_in, total_out + miner_fee_sat);
        assert!(outputs
            .iter()
            .any(|o| o.script_pubkey == recipient.addr.script_pubkey()
                && o.value.to_sat() == payment_sat));
        assert!(outputs.iter().any(
            |o| o.script_pubkey == maker_out.addr.script_pubkey() && o.value.to_sat() == 79_000
        ));

        // LicashTransaction::parse compatibility
        let parsed = LicashTransaction::parse(&built.unsigned_tx_bytes, MAX_LICASH_TX_BYTES)
            .expect("licash must accept TopUp stripped bytes");
        assert_eq!(parsed.txid(), built.txid_bytes);
        assert_eq!(built.txid_bytes, built.txid.to_byte_array());

        // Existing verify_maker_psbt verifies TopUp PSBTs cleanly when passed maker_output_sat!
        let (v_txid, v_bytes) = verify_maker_psbt(
            &built.psbt,
            RoundMode::PayJoin,
            built.maker_output_sat,
            &maker_inputs,
            &maker_out.addr,
        )
        .unwrap();
        assert_eq!(v_txid, built.txid);
        assert_eq!(v_bytes, built.unsigned_tx_bytes);

        // Tampering with maker output amount fails verify_maker_psbt
        let mut tampered = built.psbt.clone();
        for o in &mut tampered.unsigned_tx.output {
            if o.script_pubkey == maker_out.addr.script_pubkey() {
                o.value = Amount::from_sat(78_999);
            }
        }
        assert!(verify_maker_psbt(
            &tampered,
            RoundMode::PayJoin,
            built.maker_output_sat,
            &maker_inputs,
            &maker_out.addr,
        )
        .is_err());
    }

    #[test]
    fn zero_change_payjoin_change_sweep_and_verifier() {
        let taker_in = test_key(101);
        let recipient = test_key(102);
        let maker_in = test_key(103);
        let maker_out = test_key(104);
        let wrong_addr = test_key(105);
        let taker_licash = licash_addr(101);

        // Taker has 150_000 sat, pays 90_000 + 1_000 miner fee = 91_000 -> excess delta = 59_000.
        // Maker has 80_000 sat -> grows to 139_000 sat; pays Taker 59_000 - 300 = 58_700 sat in ecash.
        let taker_utxo = make_utxo(0xa1, 0, 150_000, &taker_in.addr);
        let taker_op = taker_utxo.to_outpoint().unwrap();
        let taker_inputs = vec![taker_utxo];
        let maker_utxo = make_utxo(0xa3, 0, 80_000, &maker_in.addr);
        let maker_op = maker_utxo.to_outpoint().unwrap();
        let maker_inputs = vec![maker_utxo];
        let payment_sat = 90_000;
        let miner_fee_sat = 1_000;
        let fee_sat = 300;

        let mut rng = StdRng::seed_from_u64(3030);
        let built = build_zero_change_payjoin_with_rng(
            PayJoinDirection::ChangeSweep,
            payment_sat,
            miner_fee_sat,
            &taker_inputs,
            &recipient.addr,
            &maker_inputs,
            &maker_out.addr,
            taker_licash,
            fee_sat,
            &mut rng,
        )
        .unwrap();

        assert_eq!(built.direction, PayJoinDirection::ChangeSweep);
        assert_eq!(built.delta_sat, 59_000);
        assert_eq!(built.maker_output_sat, 139_000);
        assert_eq!(built.payout_sat, 58_700);
        assert_eq!(built.payee, (taker_licash, Msat::sats(58_700)));

        // Strictly 2 outputs and exact conservation
        let outputs = &built.psbt.unsigned_tx.output;
        assert_eq!(outputs.len(), 2);
        let total_in: u64 = 150_000 + 80_000;
        let total_out: u64 = outputs.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(total_in, total_out + miner_fee_sat);

        // LicashTransaction::parse compatibility
        let parsed = LicashTransaction::parse(&built.unsigned_tx_bytes, MAX_LICASH_TX_BYTES)
            .expect("licash must accept ChangeSweep stripped bytes");
        assert_eq!(parsed.txid(), built.txid_bytes);

        // Happy path verification with and without PoDLE outpoint binding
        let (v_txid, v_bytes) = verify_sweep_payjoin_psbt(
            &built.psbt,
            &maker_inputs,
            &maker_out.addr,
            built.maker_output_sat,
            Some(taker_op),
        )
        .unwrap();
        assert_eq!(v_txid, built.txid);
        assert_eq!(v_bytes, built.unsigned_tx_bytes);

        assert!(verify_sweep_payjoin_psbt(
            &built.psbt,
            &maker_inputs,
            &maker_out.addr,
            built.maker_output_sat,
            None,
        )
        .is_ok());

        // Reject wrong maker output amount
        assert!(verify_sweep_payjoin_psbt(
            &built.psbt,
            &maker_inputs,
            &maker_out.addr,
            built.maker_output_sat + 1,
            Some(taker_op),
        )
        .is_err());

        // Reject wrong maker output address
        assert!(verify_sweep_payjoin_psbt(
            &built.psbt,
            &maker_inputs,
            &wrong_addr.addr,
            built.maker_output_sat,
            Some(taker_op),
        )
        .is_err());

        // Reject wrong output count (3 outputs)
        let mut three_outs = built.psbt.clone();
        three_outs.unsigned_tx.output.push(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: wrong_addr.addr.script_pubkey(),
        });
        assert!(verify_sweep_payjoin_psbt(
            &three_outs,
            &maker_inputs,
            &maker_out.addr,
            built.maker_output_sat,
            Some(taker_op),
        )
        .is_err());

        // Reject dust recipient output
        let mut dust_recipient = built.psbt.clone();
        for o in &mut dust_recipient.unsigned_tx.output {
            if o.script_pubkey == recipient.addr.script_pubkey() {
                o.value = Amount::from_sat(DUST_LIMIT_SAT - 1);
            }
        }
        assert!(verify_sweep_payjoin_psbt(
            &dust_recipient,
            &maker_inputs,
            &maker_out.addr,
            built.maker_output_sat,
            Some(taker_op),
        )
        .is_err());

        // Reject missing PoDLE outpoint
        let missing_podle_op = OutPoint {
            txid: Txid::from_byte_array([0xee; 32]),
            vout: 0,
        };
        assert!(verify_sweep_payjoin_psbt(
            &built.psbt,
            &maker_inputs,
            &maker_out.addr,
            built.maker_output_sat,
            Some(missing_podle_op),
        )
        .is_err());

        // Reject PoDLE outpoint pointing to Maker's own input
        assert!(verify_sweep_payjoin_psbt(
            &built.psbt,
            &maker_inputs,
            &maker_out.addr,
            built.maker_output_sat,
            Some(maker_op),
        )
        .is_err());

        // Reject missing maker input
        let other_maker_utxo = make_utxo(0xa9, 0, 80_000, &maker_in.addr);
        assert!(verify_sweep_payjoin_psbt(
            &built.psbt,
            &[other_maker_utxo],
            &maker_out.addr,
            built.maker_output_sat,
            Some(taker_op),
        )
        .is_err());

        // Reject PSBT with no taker input (only maker inputs)
        let mut maker_only = built.psbt.clone();
        let taker_idx = maker_only
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == taker_op)
            .unwrap();
        maker_only.unsigned_tx.input.remove(taker_idx);
        maker_only.inputs.remove(taker_idx);
        assert!(verify_sweep_payjoin_psbt(
            &maker_only,
            &maker_inputs,
            &maker_out.addr,
            built.maker_output_sat,
            None,
        )
        .is_err());
    }

    #[test]
    fn zero_change_payjoin_validation_rejects_invalid_inputs_and_balances() {
        let taker_in = test_key(111);
        let recipient = test_key(112);
        let maker_in = test_key(113);
        let maker_out = test_key(114);
        let payee = licash_addr(114);

        let taker_utxo = make_utxo(0xb1, 0, 100_000, &taker_in.addr);
        let maker_utxo = make_utxo(0xb3, 0, 50_000, &maker_in.addr);

        // Dust payment rejected
        assert!(build_zero_change_payjoin(
            PayJoinDirection::ChangeSweep,
            DUST_LIMIT_SAT - 1,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            payee,
            100,
        )
        .is_err());

        // Empty taker or maker inputs rejected
        assert!(build_zero_change_payjoin(
            PayJoinDirection::ChangeSweep,
            50_000,
            1_000,
            &[],
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            payee,
            100,
        )
        .is_err());
        assert!(build_zero_change_payjoin(
            PayJoinDirection::ChangeSweep,
            50_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            &[],
            &maker_out.addr,
            payee,
            100,
        )
        .is_err());

        // Duplicate outpoint across taker & maker rejected
        assert!(matches!(
            build_zero_change_payjoin(
                PayJoinDirection::ChangeSweep,
                50_000,
                1_000,
                std::slice::from_ref(&taker_utxo),
                &recipient.addr,
                std::slice::from_ref(&taker_utxo),
                &maker_out.addr,
                payee,
                100,
            ),
            Err(ProtoError::DuplicateInput(_))
        ));

        // TopUp rejected when taker has no deficit (sum_taker_in >= payment + miner_fee)
        assert!(build_zero_change_payjoin(
            PayJoinDirection::TopUp,
            99_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            payee,
            100,
        )
        .is_err());

        // TopUp rejected when maker output would fall below dust (delta = 49_500, maker has 50_000 -> 500 < 546)
        assert!(matches!(
            build_zero_change_payjoin(
                PayJoinDirection::TopUp,
                148_500,
                1_000,
                std::slice::from_ref(&taker_utxo),
                &recipient.addr,
                std::slice::from_ref(&maker_utxo),
                &maker_out.addr,
                payee,
                100,
            ),
            Err(ProtoError::InsufficientFunds { .. })
        ));

        // ChangeSweep rejected when taker has no excess (sum_taker_in <= payment + miner_fee)
        assert!(build_zero_change_payjoin(
            PayJoinDirection::ChangeSweep,
            99_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            payee,
            100,
        )
        .is_err());

        // ChangeSweep rejected when delta <= fee_sat (payout would be 0)
        assert!(build_zero_change_payjoin(
            PayJoinDirection::ChangeSweep,
            98_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            payee,
            1_000,
        )
        .is_err());

        // Non-P2WPKH input UTXOs rejected by both builders
        let p2pkh_addr = Address::p2pkh(taker_in.pk, Network::Regtest);
        let p2pkh_utxo = make_utxo(0xb9, 0, 100_000, &p2pkh_addr);
        assert!(build_zero_change_payjoin(
            PayJoinDirection::ChangeSweep,
            50_000,
            1_000,
            std::slice::from_ref(&p2pkh_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            payee,
            100,
        )
        .is_err());
        assert!(build_zero_change_payjoin(
            PayJoinDirection::ChangeSweep,
            50_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&p2pkh_utxo),
            &maker_out.addr,
            payee,
            100,
        )
        .is_err());

        let taker_non_p2wpkh = TakerContribution {
            inputs: vec![p2pkh_utxo.clone()],
            equal_address: recipient.addr.clone(),
            change_address: taker_in.addr.clone(),
            payment_sat: None,
        };
        let valid_maker = MakerContribution {
            maker_id: "m".into(),
            inputs: vec![maker_utxo.clone()],
            equal_address: maker_out.addr.clone(),
            licash_address: payee,
            excess_sat: 0,
            fee_sat: 100,
        };
        assert!(build_changeless_coinjoin(
            RoundMode::CoinJoin,
            50_000,
            1_000,
            &taker_non_p2wpkh,
            std::slice::from_ref(&valid_maker),
        )
        .is_err());
    }

    fn sign_p2wpkh_input_with_sighash(
        psbt: &Psbt,
        input_index: usize,
        key: &TestKey,
        sighash_type: EcdsaSighashType,
        finalize_directly: bool,
    ) -> Psbt {
        let secp = Secp256k1::new();
        let mut partial = psbt.clone();
        let utxo = partial.inputs[input_index]
            .witness_utxo
            .as_ref()
            .expect("witness_utxo populated");
        let mut cache = SighashCache::new(&partial.unsigned_tx);
        let sighash = cache
            .p2wpkh_signature_hash(input_index, &utxo.script_pubkey, utxo.value, sighash_type)
            .unwrap();
        let msg = Message::from_digest(sighash.to_byte_array());
        let raw_sig = secp.sign_ecdsa(&msg, &key.sk);
        let sig = EcdsaSignature {
            signature: raw_sig,
            sighash_type,
        };

        if finalize_directly {
            partial.inputs[input_index].final_script_witness =
                Some(Witness::p2wpkh(&sig, &key.pk.inner));
        } else {
            partial.inputs[input_index].partial_sigs.insert(key.pk, sig);
        }
        partial
    }

    #[test]
    fn non_sighash_all_rejected_across_verifiers_and_finalizer() {
        let taker_in = test_key(121);
        let recipient = test_key(122);
        let maker_in = test_key(123);
        let maker_out = test_key(124);
        let taker_licash = licash_addr(121);
        let maker_licash = licash_addr(124);

        let taker_utxo = make_utxo(0xc1, 0, 150_000, &taker_in.addr);
        let maker_utxo = make_utxo(0xc3, 0, 80_000, &maker_in.addr);

        let mut rng = StdRng::seed_from_u64(4242);
        let built_sweep = build_zero_change_payjoin_with_rng(
            PayJoinDirection::ChangeSweep,
            90_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            taker_licash,
            300,
            &mut rng,
        )
        .unwrap();

        let bad_sighash = PsbtSighashType::from(EcdsaSighashType::NonePlusAnyoneCanPay);

        // 1. verify_sweep_payjoin_psbt rejects SIGHASH_NONE | ANYONECANPAY on any input
        let mut sweep_bad_sighash = built_sweep.psbt.clone();
        sweep_bad_sighash.inputs[0].sighash_type = Some(bad_sighash);
        assert!(verify_sweep_payjoin_psbt(
            &sweep_bad_sighash,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            built_sweep.maker_output_sat,
            Some(taker_utxo.to_outpoint().unwrap()),
        )
        .is_err());

        // 2. verify_maker_psbt rejects SIGHASH_NONE | ANYONECANPAY on any input
        let built_topup = build_zero_change_payjoin_with_rng(
            PayJoinDirection::TopUp,
            160_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            maker_licash,
            250,
            &mut rng,
        )
        .unwrap();
        let mut topup_bad_sighash = built_topup.psbt.clone();
        topup_bad_sighash.inputs[1].sighash_type = Some(bad_sighash);
        assert!(verify_maker_psbt(
            &topup_bad_sighash,
            RoundMode::PayJoin,
            built_topup.maker_output_sat,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
        )
        .is_err());

        // 3. merge_and_finalize_p2wpkh_psbt rejects SIGHASH_NONE | ANYONECANPAY in partial_sigs
        //    and in pre-finalized final_script_witness
        let taker_op = taker_utxo.to_outpoint().unwrap();
        let taker_idx = built_sweep
            .psbt
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == taker_op)
            .unwrap();
        let maker_idx = 1 - taker_idx;

        let maker_ok = sign_p2wpkh_input(&built_sweep.psbt, maker_idx, &maker_in, false);
        let taker_bad_partial = sign_p2wpkh_input_with_sighash(
            &built_sweep.psbt,
            taker_idx,
            &taker_in,
            EcdsaSighashType::NonePlusAnyoneCanPay,
            false,
        );
        assert!(merge_and_finalize_p2wpkh_psbt(
            &built_sweep.psbt,
            &[taker_bad_partial, maker_ok.clone()],
        )
        .is_err());

        let taker_bad_witness = sign_p2wpkh_input_with_sighash(
            &built_sweep.psbt,
            taker_idx,
            &taker_in,
            EcdsaSighashType::NonePlusAnyoneCanPay,
            true,
        );
        assert!(
            merge_and_finalize_p2wpkh_psbt(&built_sweep.psbt, &[taker_bad_witness, maker_ok],)
                .is_err()
        );
    }

    #[test]
    fn unsigned_psbt_invariants_and_final_script_sig_rejected() {
        let taker_in = test_key(131);
        let recipient = test_key(132);
        let maker_in = test_key(133);
        let maker_out = test_key(134);
        let taker_licash = licash_addr(131);

        let taker_utxo = make_utxo(0xd1, 0, 150_000, &taker_in.addr);
        let maker_utxo = make_utxo(0xd3, 0, 80_000, &maker_in.addr);
        let taker_op = taker_utxo.to_outpoint().unwrap();

        let mut rng = StdRng::seed_from_u64(5150);
        let built = build_zero_change_payjoin_with_rng(
            PayJoinDirection::ChangeSweep,
            90_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            taker_licash,
            300,
            &mut rng,
        )
        .unwrap();

        let check_rejected_both = |psbt: &Psbt| {
            assert!(verify_maker_psbt(
                psbt,
                RoundMode::PayJoin,
                built.maker_output_sat,
                std::slice::from_ref(&maker_utxo),
                &maker_out.addr,
            )
            .is_err());
            assert!(verify_sweep_payjoin_psbt(
                psbt,
                std::slice::from_ref(&maker_utxo),
                &maker_out.addr,
                built.maker_output_sat,
                Some(taker_op),
            )
            .is_err());
        };

        // Non-v2 version rejected
        let mut bad_ver = built.psbt.clone();
        bad_ver.unsigned_tx.version = Version::ONE;
        check_rejected_both(&bad_ver);

        // Non-zero locktime rejected
        let mut bad_lt = built.psbt.clone();
        bad_lt.unsigned_tx.lock_time = LockTime::from_height(100).unwrap();
        check_rejected_both(&bad_lt);

        // BIP-68 relative locktime sequence rejected
        let mut bad_seq = built.psbt.clone();
        bad_seq.unsigned_tx.input[0].sequence = Sequence::from_height(10);
        check_rejected_both(&bad_seq);

        // Sweep PayJoin also rejects non-RBF final sequence (0xffffffff)
        let mut non_rbf = built.psbt.clone();
        non_rbf.unsigned_tx.input[0].sequence = Sequence::MAX;
        assert!(verify_sweep_payjoin_psbt(
            &non_rbf,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            built.maker_output_sat,
            Some(taker_op),
        )
        .is_err());

        // Sweep PayJoin rejects non-standard OP_RETURN recipient output
        let mut op_return_recipient = built.psbt.clone();
        for out in &mut op_return_recipient.unsigned_tx.output {
            if out.script_pubkey == recipient.addr.script_pubkey() {
                out.script_pubkey = ScriptBuf::new_op_return(b"burn");
            }
        }
        assert!(verify_sweep_payjoin_psbt(
            &op_return_recipient,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            built.maker_output_sat,
            Some(taker_op),
        )
        .is_err());

        // Dirty PSBT input maps rejected (partial_sigs, final_script_witness, final_script_sig,
        // non_witness_utxo, redeem_script, witness_script)
        let dirty_partial = sign_p2wpkh_input(&built.psbt, 0, &taker_in, false);
        check_rejected_both(&dirty_partial);

        let dirty_final_wit = sign_p2wpkh_input(&built.psbt, 0, &taker_in, true);
        check_rejected_both(&dirty_final_wit);

        let mut dirty_final_ss = built.psbt.clone();
        dirty_final_ss.inputs[0].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
        check_rejected_both(&dirty_final_ss);

        let mut dirty_non_wit = built.psbt.clone();
        dirty_non_wit.inputs[0].non_witness_utxo = Some(built.psbt.unsigned_tx.clone());
        check_rejected_both(&dirty_non_wit);

        let mut dirty_redeem = built.psbt.clone();
        dirty_redeem.inputs[0].redeem_script = Some(ScriptBuf::from_bytes(vec![0x51]));
        check_rejected_both(&dirty_redeem);

        let mut dirty_wit_script = built.psbt.clone();
        dirty_wit_script.inputs[0].witness_script = Some(ScriptBuf::from_bytes(vec![0x51]));
        check_rejected_both(&dirty_wit_script);

        // Non-empty final_script_sig rejected by merge_and_finalize_p2wpkh_psbt
        let taker_idx = built
            .psbt
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == taker_op)
            .unwrap();
        let maker_idx = 1 - taker_idx;
        let mut taker_with_ss = sign_p2wpkh_input(&built.psbt, taker_idx, &taker_in, false);
        taker_with_ss.inputs[taker_idx].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
        let maker_ok = sign_p2wpkh_input(&built.psbt, maker_idx, &maker_in, false);
        assert!(merge_and_finalize_p2wpkh_psbt(&built.psbt, &[taker_with_ss, maker_ok],).is_err());

        // canonical_stripped_tx rejects non-empty script_sig
        let mut tx_with_ss = built.psbt.unsigned_tx.clone();
        tx_with_ss.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
        assert!(canonical_stripped_tx(&tx_with_ss).is_err());
    }

    #[test]
    fn verify_maker_psbt_with_policy_enforces_taker_input_podle_and_exact_outputs() {
        let taker_in = test_key(141);
        let recipient = test_key(142);
        let maker_in = test_key(143);
        let maker_out = test_key(144);
        let extra_out_addr = test_key(145);
        let maker_licash = licash_addr(144);

        let taker_utxo = make_utxo(0xe1, 0, 60_000, &taker_in.addr);
        let maker_utxo = make_utxo(0xe3, 0, 100_000, &maker_in.addr);
        let taker_op = taker_utxo.to_outpoint().unwrap();
        let maker_op = maker_utxo.to_outpoint().unwrap();

        let mut rng = StdRng::seed_from_u64(6060);
        let built = build_zero_change_payjoin_with_rng(
            PayJoinDirection::TopUp,
            80_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            maker_licash,
            250,
            &mut rng,
        )
        .unwrap();

        // Happy path: policy passes with required PoDLE outpoint and exact_output_count = Some(2)
        verify_maker_psbt_with_policy(
            &built.psbt,
            RoundMode::PayJoin,
            built.maker_output_sat,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            1,
            Some(taker_op),
            Some(2),
        )
        .unwrap();

        // 1. Rejects zero-taker-input tx (maker inputs only)
        let mut zero_taker = built.psbt.clone();
        let taker_idx = zero_taker
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == taker_op)
            .unwrap();
        zero_taker.unsigned_tx.input.remove(taker_idx);
        zero_taker.inputs.remove(taker_idx);
        assert!(verify_maker_psbt_with_policy(
            &zero_taker,
            RoundMode::PayJoin,
            built.maker_output_sat,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            1,
            None,
            Some(2),
        )
        .is_err());

        // 2. Rejects missing PoDLE outpoint (and PoDLE outpoint equal to a maker input)
        let missing_op = OutPoint {
            txid: Txid::from_byte_array([0xfe; 32]),
            vout: 0,
        };
        assert!(verify_maker_psbt_with_policy(
            &built.psbt,
            RoundMode::PayJoin,
            built.maker_output_sat,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            1,
            Some(missing_op),
            Some(2),
        )
        .is_err());
        assert!(verify_maker_psbt_with_policy(
            &built.psbt,
            RoundMode::PayJoin,
            built.maker_output_sat,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            1,
            Some(maker_op),
            Some(2),
        )
        .is_err());

        // 3. Rejects 3-output TopUp when exact_output_count = Some(2)
        let mut three_out = built.psbt.clone();
        three_out.unsigned_tx.output.push(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: extra_out_addr.addr.script_pubkey(),
        });
        assert!(verify_maker_psbt_with_policy(
            &three_out,
            RoundMode::PayJoin,
            built.maker_output_sat,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            1,
            Some(taker_op),
            Some(2),
        )
        .is_err());
    }

    #[test]
    fn verify_finalized_p2wpkh_tx_accepts_valid_and_rejects_unsigned_or_bad_sighash() {
        let taker_in = test_key(151);
        let recipient = test_key(152);
        let maker_in = test_key(153);
        let maker_out = test_key(154);
        let taker_licash = licash_addr(151);

        let taker_utxo = make_utxo(0xf1, 0, 150_000, &taker_in.addr);
        let maker_utxo = make_utxo(0xf3, 0, 80_000, &maker_in.addr);
        let taker_op = taker_utxo.to_outpoint().unwrap();

        let mut rng = StdRng::seed_from_u64(7070);
        let built = build_zero_change_payjoin_with_rng(
            PayJoinDirection::ChangeSweep,
            90_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            taker_licash,
            300,
            &mut rng,
        )
        .unwrap();

        let taker_idx = built
            .psbt
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == taker_op)
            .unwrap();
        let maker_idx = 1 - taker_idx;

        let taker_partial = sign_p2wpkh_input(&built.psbt, taker_idx, &taker_in, false);
        let maker_partial = sign_p2wpkh_input(&built.psbt, maker_idx, &maker_in, true);
        let final_tx =
            merge_and_finalize_p2wpkh_psbt(&built.psbt, &[taker_partial, maker_partial]).unwrap();

        // 1. Valid finalized tx passes
        verify_finalized_p2wpkh_tx(&final_tx, &built.psbt).unwrap();

        // 2. Unsigned tx has the IDENTICAL SegWit txid, yet MUST be rejected!
        let unsigned_tx = built.psbt.unsigned_tx.clone();
        assert_eq!(unsigned_tx.compute_txid(), final_tx.compute_txid());
        assert!(verify_finalized_p2wpkh_tx(&unsigned_tx, &built.psbt).is_err());

        // 3. Bad sighash byte in witness signature rejected
        let mut bad_sighash_tx = final_tx.clone();
        let bad_wit_psbt = sign_p2wpkh_input_with_sighash(
            &built.psbt,
            taker_idx,
            &taker_in,
            EcdsaSighashType::NonePlusAnyoneCanPay,
            true,
        );
        bad_sighash_tx.input[taker_idx].witness = bad_wit_psbt.inputs[taker_idx]
            .final_script_witness
            .clone()
            .unwrap();
        assert!(verify_finalized_p2wpkh_tx(&bad_sighash_tx, &built.psbt).is_err());

        // 4. Wrong pubkey in witness rejected
        let mut wrong_pk_tx = final_tx.clone();
        let wrong_wit_psbt = sign_p2wpkh_input(&built.psbt, taker_idx, &maker_in, true);
        wrong_pk_tx.input[taker_idx].witness = wrong_wit_psbt.inputs[taker_idx]
            .final_script_witness
            .clone()
            .unwrap();
        assert!(verify_finalized_p2wpkh_tx(&wrong_pk_tx, &built.psbt).is_err());
    }

    #[test]
    fn estimate_p2wpkh_tx_vbytes_for_outputs_and_large_varints() {
        let secp = Secp256k1::new();
        let k = test_key(161);
        let p2wpkh_spk = k.addr.script_pubkey(); // 22 bytes -> 31B output (124 WU)
        let (xonly, _parity) = k.pk.inner.x_only_public_key();
        let p2tr_addr = Address::p2tr(&secp, xonly, None, Network::Regtest);
        let p2tr_spk = p2tr_addr.script_pubkey(); // 34 bytes -> 43B output (172 WU)
        let p2wsh_spk = ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([0x11; 32])); // 34 bytes -> 43B output (172 WU)
        let p2pkh_spk = Address::p2pkh(k.pk, Network::Regtest).script_pubkey(); // 25 bytes -> 34B output (136 WU)
        let p2sh_spk = ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_byte_array([0x22; 20])); // 23 bytes -> 32B output (128 WU)

        // Verify raw script lengths
        assert_eq!(p2wpkh_spk.len(), 22);
        assert_eq!(p2tr_spk.len(), 34);
        assert_eq!(p2wsh_spk.len(), 34);
        assert_eq!(p2pkh_spk.len(), 25);
        assert_eq!(p2sh_spk.len(), 23);

        // 2-in, 1-P2WPKH + 1-P2TR: (42 + 544 + 124 + 172) = 882 WU -> ceil(882 / 4) = 221 vB
        assert_eq!(
            estimate_p2wpkh_tx_vbytes_for_outputs(
                2,
                &[p2wpkh_spk.as_script(), p2tr_spk.as_script()]
            ),
            221
        );
        // 2-in, 1-P2WPKH + 1-P2WSH: same 43-byte output -> 221 vB
        assert_eq!(
            estimate_p2wpkh_tx_vbytes_for_outputs(
                2,
                &[p2wpkh_spk.as_script(), p2wsh_spk.as_script()]
            ),
            221
        );
        // 2-in, 1-P2WPKH + 1-P2PKH: (42 + 544 + 124 + 136) = 846 WU -> ceil(846 / 4) = 212 vB
        assert_eq!(
            estimate_p2wpkh_tx_vbytes_for_outputs(
                2,
                &[p2wpkh_spk.as_script(), p2pkh_spk.as_script()]
            ),
            212
        );
        // 2-in, 1-P2WPKH + 1-P2SH: (42 + 544 + 124 + 128) = 838 WU -> ceil(838 / 4) = 210 vB
        assert_eq!(
            estimate_p2wpkh_tx_vbytes_for_outputs(
                2,
                &[p2wpkh_spk.as_script(), p2sh_spk.as_script()]
            ),
            210
        );

        // CompactSize boundary at 252 vs 253 inputs/outputs (+2 base bytes = +8 WU = +2 vB)
        // 252-in, 2-out: (42 + 272*252 + 124*2) = 68_834 WU -> ceil(68_834 / 4) = 17_209 vB
        assert_eq!(estimate_p2wpkh_tx_vbytes(252, 2), 17_209);
        // 253-in, 2-out: (4*(4+3+1+4)+2 + 272*253 + 124*2) = (50 + 68_816 + 248) = 69_114 WU -> 17_279 vB
        assert_eq!(estimate_p2wpkh_tx_vbytes(253, 2), 17_279);
        // 2-in, 253 P2WPKH outputs matches estimate_p2wpkh_tx_vbytes(2, 253)
        let many_outputs: Vec<&Script> = vec![p2wpkh_spk.as_script(); 253];
        assert_eq!(
            estimate_p2wpkh_tx_vbytes_for_outputs(2, &many_outputs),
            estimate_p2wpkh_tx_vbytes(2, 253)
        );
        // 2-in, 253-out: (50 + 544 + 31_372) = 31_966 WU -> ceil(31_966 / 4) = 7_992 vB
        assert_eq!(estimate_p2wpkh_tx_vbytes(2, 253), 7_992);

        // estimate_p2wpkh_psbt_vbytes matches estimate_p2wpkh_tx_vbytes_for_outputs on a real P2TR PayJoin PSBT
        let taker_in = test_key(162);
        let maker_in = test_key(163);
        let maker_out = test_key(164);
        let mut rng = StdRng::seed_from_u64(8080);
        let built = build_zero_change_payjoin_with_rng(
            PayJoinDirection::ChangeSweep,
            90_000,
            1_000,
            &[make_utxo(0xa5, 0, 150_000, &taker_in.addr)],
            &p2tr_addr,
            &[make_utxo(0xa6, 0, 80_000, &maker_in.addr)],
            &maker_out.addr,
            licash_addr(162),
            300,
            &mut rng,
        )
        .unwrap();
        assert_eq!(estimate_p2wpkh_psbt_vbytes(&built.psbt), 221);
    }

    #[test]
    fn rejects_invalid_ecdsa_high_s_conflicting_witness_negative_fee_and_oversized_psbt() {
        let taker_in = test_key(170);
        let maker_in = test_key(171);
        let maker_out = test_key(172);
        let recipient = test_key(173);
        let mut rng = StdRng::seed_from_u64(9090);

        let taker_utxo = make_utxo(0xb1, 0, 150_000, &taker_in.addr);
        let maker_utxo = make_utxo(0xb2, 0, 80_000, &maker_in.addr);
        let built = build_zero_change_payjoin_with_rng(
            PayJoinDirection::ChangeSweep,
            90_000,
            1_000,
            std::slice::from_ref(&taker_utxo),
            &recipient.addr,
            std::slice::from_ref(&maker_utxo),
            &maker_out.addr,
            licash_addr(170),
            300,
            &mut rng,
        )
        .unwrap();

        let taker_op = taker_utxo.to_outpoint().unwrap();
        let maker_op = maker_utxo.to_outpoint().unwrap();
        let taker_idx = built
            .psbt
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == taker_op)
            .unwrap();
        let maker_idx = built
            .psbt
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == maker_op)
            .unwrap();
        let taker_partial = sign_p2wpkh_input(&built.psbt, taker_idx, &taker_in, false);
        let maker_partial = sign_p2wpkh_input(&built.psbt, maker_idx, &maker_in, false);

        // 1. Cryptographically invalid signature (signed over wrong message) is rejected
        let secp = Secp256k1::new();
        let bogus_msg = Message::from_digest([0x42u8; 32]);
        let bogus_sig = EcdsaSignature::sighash_all(secp.sign_ecdsa(&bogus_msg, &maker_in.sk));
        let mut bad_maker_partial = built.psbt.clone();
        bad_maker_partial.inputs[maker_idx]
            .partial_sigs
            .insert(maker_in.pk, bogus_sig);
        let err = merge_and_finalize_p2wpkh_psbt(
            &built.psbt,
            &[taker_partial.clone(), bad_maker_partial],
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("cryptographic verification failed"),
            "expected crypto verify failure, got: {err}"
        );

        // 2. Conflicting partial_sigs vs final_script_witness is rejected
        let mut conflicting_final = built.psbt.clone();
        conflicting_final.inputs[maker_idx].final_script_witness =
            Some(Witness::p2wpkh(&bogus_sig, &maker_in.pk.inner));
        assert!(merge_and_finalize_p2wpkh_psbt(
            &built.psbt,
            &[
                taker_partial.clone(),
                maker_partial.clone(),
                conflicting_final
            ]
        )
        .is_err());

        // 3. Negative fee (outputs > inputs) rejected by unsigned PSBT validator
        let mut neg_fee = built.psbt.clone();
        neg_fee.unsigned_tx.output[0].value = Amount::from_sat(300_000);
        assert!(validate_unsigned_psbt_invariants(&neg_fee).is_err());

        // 4. Disallowed metadata (unknown global entry) rejected
        let mut with_unknown = built.psbt.clone();
        with_unknown.unknown.insert(
            bitcoin::psbt::raw::Key {
                type_value: 0xfe,
                key: vec![1, 2],
            },
            vec![3, 4],
        );
        assert!(validate_unsigned_psbt_invariants(&with_unknown).is_err());

        // 5. Oversized base64 rejected before decode
        let huge_b64 = "A".repeat((MAX_PSBT_BYTES / 3 + 2) * 4);
        assert!(psbt_from_base64(&huge_b64).is_err());
    }
}
