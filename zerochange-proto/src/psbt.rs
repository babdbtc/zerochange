//! Changeless CoinJoin PSBT construction, Maker verification, P2WPKH finalization,
//! conflict-transaction construction, and canonical `licash`-compatible serialization.

use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize as consensus_serialize;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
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
        outputs.push(TxOut {
            value: Amount::from_sat(equal_sat),
            script_pubkey: maker.equal_address.script_pubkey(),
        });
    }

    // Taker equal output (CoinJoin) or arbitrary-amount recipient output (PayJoin).
    outputs.push(TxOut {
        value: Amount::from_sat(taker_output_sat),
        script_pubkey: taker.equal_address.script_pubkey(),
    });

    // Taker residual change: C_T = (U_T + sum(Delta_i)) - P - M (where P == E in CoinJoin)
    let available_for_taker = sum_taker_in
        .checked_add(sum_excess)
        .ok_or(ProtoError::ArithmeticOverflow("taker available balance"))?;
    let required_for_taker = taker_output_sat
        .checked_add(miner_fee_sat)
        .ok_or(ProtoError::ArithmeticOverflow("taker_output_sat + miner_fee_sat"))?;

    if available_for_taker < required_for_taker {
        return Err(ProtoError::InsufficientFunds {
            available_sat: available_for_taker,
            required_sat: required_for_taker,
        });
    }

    let raw_taker_change = available_for_taker - required_for_taker;
    let (taker_change_sat, effective_miner_fee_sat) = if raw_taker_change >= DUST_LIMIT_SAT {
        outputs.push(TxOut {
            value: Amount::from_sat(raw_taker_change),
            script_pubkey: taker.change_address.script_pubkey(),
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

    let unsigned_tx_bytes = canonical_stripped_tx(&psbt.unsigned_tx)?;
    let parsed = LicashTransaction::parse(&unsigned_tx_bytes, MAX_LICASH_TX_BYTES)
        .map_err(|err| ProtoError::LicashTx(err.to_string()))?;

    let txid = psbt.unsigned_tx.compute_txid();
    let txid_bytes = txid.to_byte_array();
    if parsed.txid() != txid_bytes {
        return Err(ProtoError::LicashTx(
            "licash parsed txid does not match bitcoin::Transaction::compute_txid".into(),
        ));
    }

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

/// Verifies an unsigned CoinJoin (or PayJoin) PSBT from a Maker's perspective before signing.
///
/// Checks that:
/// 1. Every expected Maker input is present in `unsigned_tx` (with no duplicate outpoints),
///    and its PSBT `witness_utxo` matches the expected UTXO amount and `scriptPubKey`.
/// 2. The Maker's `expected_equal_address` receives an output of exact value `equal_sat`.
/// 3. The transaction contains at least 2 outputs of value `equal_sat` in [`RoundMode::CoinJoin`]
///    (or at least 1 in [`RoundMode::PayJoin`]).
/// 4. The canonical witness-stripped bytes parse cleanly via `licash::chain::Transaction::parse`
///    with a matching `txid`.
///
/// Returns `(txid, canonical_stripped_tx_bytes)` on success.
pub fn verify_maker_psbt(
    psbt: &Psbt,
    mode: RoundMode,
    equal_sat: u64,
    expected_maker_inputs: &[UtxoRef],
    expected_equal_address: &Address,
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
    if psbt.inputs.len() != psbt.unsigned_tx.input.len() {
        return Err(ProtoError::InvalidPsbt(
            "PSBT input metadata count does not match unsigned_tx input count".into(),
        ));
    }

    // Index all transaction inputs and reject duplicates.
    let mut tx_input_index: HashMap<OutPoint, usize> =
        HashMap::with_capacity(psbt.unsigned_tx.input.len());
    for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
        if tx_input_index.insert(txin.previous_output, idx).is_some() {
            return Err(ProtoError::DuplicateInput(txin.previous_output));
        }
    }

    // Ensure every expected Maker input is present and its witness_utxo matches.
    for utxo in expected_maker_inputs {
        let outpoint = utxo.to_outpoint()?;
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

    // Verify Maker's equal output and minimum anonymity set.
    let equal_amount = Amount::from_sat(equal_sat);
    let expected_script = expected_equal_address.script_pubkey();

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
            expected_equal_address, equal_sat
        )));
    }

    let min_equal_outputs = match mode {
        RoundMode::CoinJoin => 2,
        RoundMode::PayJoin | RoundMode::ChangeSweep => 1,
    };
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

    let stripped_bytes = canonical_stripped_tx(&psbt.unsigned_tx)?;
    let parsed = LicashTransaction::parse(&stripped_bytes, MAX_LICASH_TX_BYTES)
        .map_err(|err| ProtoError::LicashTx(err.to_string()))?;

    let txid = psbt.unsigned_tx.compute_txid();
    if parsed.txid() != txid.to_byte_array() {
        return Err(ProtoError::LicashTx(
            "licash parsed txid does not match bitcoin::Transaction::compute_txid".into(),
        ));
    }

    Ok((txid, stripped_bytes))
}

/// Estimates the virtual size in vbytes of a SegWit v0 P2WPKH transaction.
///
/// Uses the exact weight formula `(42 + 272 * num_inputs + 124 * num_outputs).div_ceil(4)`
/// with saturating arithmetic.
pub fn estimate_p2wpkh_tx_vbytes(num_inputs: usize, num_outputs: usize) -> u64 {
    42u64
        .saturating_add(272u64.saturating_mul(num_inputs as u64))
        .saturating_add(124u64.saturating_mul(num_outputs as u64))
        .div_ceil(4)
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

    let required_taker_spend = payment_sat
        .checked_add(miner_fee_sat)
        .ok_or(ProtoError::ArithmeticOverflow("payment_sat + miner_fee_sat"))?;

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

    let payout_msat = Msat::from_sat(payout_sat)
        .ok_or(ProtoError::ArithmeticOverflow("payjoin payout msat"))?;

    // Strictly two outputs: recipient payment + Maker output (zero change for both parties).
    let mut outputs = vec![
        TxOut {
            value: Amount::from_sat(payment_sat),
            script_pubkey: recipient_address.script_pubkey(),
        },
        TxOut {
            value: Amount::from_sat(maker_output_sat),
            script_pubkey: maker_output_address.script_pubkey(),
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

    let unsigned_tx_bytes = canonical_stripped_tx(&psbt.unsigned_tx)?;
    let parsed = LicashTransaction::parse(&unsigned_tx_bytes, MAX_LICASH_TX_BYTES)
        .map_err(|err| ProtoError::LicashTx(err.to_string()))?;

    let txid = psbt.unsigned_tx.compute_txid();
    let txid_bytes = txid.to_byte_array();
    if parsed.txid() != txid_bytes {
        return Err(ProtoError::LicashTx(
            "licash parsed txid does not match bitcoin::Transaction::compute_txid".into(),
        ));
    }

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
    if psbt.inputs.len() != psbt.unsigned_tx.input.len() {
        return Err(ProtoError::InvalidPsbt(
            "PSBT input metadata count does not match unsigned_tx input count".into(),
        ));
    }

    let mut tx_input_index: HashMap<OutPoint, usize> =
        HashMap::with_capacity(psbt.unsigned_tx.input.len());
    for (idx, txin) in psbt.unsigned_tx.input.iter().enumerate() {
        if tx_input_index.insert(txin.previous_output, idx).is_some() {
            return Err(ProtoError::DuplicateInput(txin.previous_output));
        }
    }

    let mut maker_outpoints: HashSet<OutPoint> =
        HashSet::with_capacity(expected_maker_inputs.len());
    for utxo in expected_maker_inputs {
        let outpoint = utxo.to_outpoint()?;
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
        maker_outpoints.insert(outpoint);
    }

    let has_taker_input = psbt
        .unsigned_tx
        .input
        .iter()
        .any(|txin| !maker_outpoints.contains(&txin.previous_output));
    if !has_taker_input {
        return Err(ProtoError::InvalidPsbt(
            "sweep payjoin PSBT must include at least one non-maker (taker) input".into(),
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
    if other_out.value.to_sat() < DUST_LIMIT_SAT {
        return Err(ProtoError::InvalidPsbt(format!(
            "recipient output ({} sat) is below dust limit ({DUST_LIMIT_SAT} sat)",
            other_out.value.to_sat()
        )));
    }

    let stripped_bytes = canonical_stripped_tx(&psbt.unsigned_tx)?;
    let parsed = LicashTransaction::parse(&stripped_bytes, MAX_LICASH_TX_BYTES)
        .map_err(|err| ProtoError::LicashTx(err.to_string()))?;

    let txid = psbt.unsigned_tx.compute_txid();
    if parsed.txid() != txid.to_byte_array() {
        return Err(ProtoError::LicashTx(
            "licash parsed txid does not match bitcoin::Transaction::compute_txid".into(),
        ));
    }

    Ok((txid, stripped_bytes))
}

/// Merges partial PSBTs (both `partial_sigs` and pre-finalized `final_script_witness` entries)
/// into `base`, finalizes all P2WPKH inputs, extracts the final signed [`Transaction`], and
/// verifies every input carries a non-empty witness.
pub fn merge_and_finalize_p2wpkh_psbt(
    base: &Psbt,
    partials: &[Psbt],
) -> Result<Transaction, ProtoError> {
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
                        Some(dst_witness) if !dst_witness.is_empty() && dst_witness != src_witness => {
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

            if let Some(ref src_script_sig) = src.final_script_sig {
                if !src_script_sig.is_empty() && dst.final_script_sig.is_none() {
                    dst.final_script_sig = Some(src_script_sig.clone());
                }
            }
        }
    }

    // Finalize any P2WPKH inputs that have `partial_sigs` but no `final_script_witness` yet.
    for (input_idx, input) in merged.inputs.iter_mut().enumerate() {
        let already_finalized = input
            .final_script_witness
            .as_ref()
            .is_some_and(|w| !w.is_empty());
        if already_finalized {
            input.partial_sigs.clear();
            continue;
        }

        if input.partial_sigs.is_empty() {
            return Err(ProtoError::MissingSignature { input_index: input_idx });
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
        let wpubkey_hash = pubkey.wpubkey_hash().map_err(|_| {
            ProtoError::InvalidPsbt(format!(
                "input {input_idx} partial signature uses uncompressed pubkey (invalid for P2WPKH)"
            ))
        })?;

        if let Some(ref utxo) = input.witness_utxo {
            let expected_spk = ScriptBuf::new_p2wpkh(&wpubkey_hash);
            if utxo.script_pubkey != expected_spk {
                return Err(ProtoError::InvalidPsbt(format!(
                    "input {input_idx} pubkey does not match P2WPKH witness_utxo scriptPubKey"
                )));
            }
        }

        input.final_script_witness = Some(Witness::p2wpkh(&sig, &pubkey.inner));
        input.partial_sigs.clear();
        input.sighash_type = None;
        input.bip32_derivation.clear();
    }

    let tx = merged
        .extract_tx()
        .map_err(|err| ProtoError::InvalidPsbt(format!("failed to extract transaction: {err}")))?;

    for (input_idx, txin) in tx.input.iter().enumerate() {
        if txin.witness.is_empty() {
            return Err(ProtoError::MissingSignature { input_index: input_idx });
        }
    }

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
    let required = miner_fee_sat
        .checked_add(DUST_LIMIT_SAT)
        .ok_or(ProtoError::ArithmeticOverflow("conflict tx fee + dust"))?;
    if taker_input.amount_sat < required {
        return Err(ProtoError::InsufficientFunds {
            available_sat: taker_input.amount_sat,
            required_sat: required,
        });
    }

    let outpoint = taker_input.to_outpoint()?;
    let witness_utxo = taker_input.to_txout()?;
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
            script_pubkey: refund_address.script_pubkey(),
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
    let bytes = BASE64_STANDARD.decode(encoded.trim())?;
    Psbt::deserialize(&bytes).map_err(|err| ProtoError::InvalidPsbt(err.to_string()))
}

/// Serializes `tx` into canonical non-witness bytes and validates them with
/// [`licash::chain::Transaction::parse`].
pub fn canonical_stripped_tx(tx: &Transaction) -> Result<Vec<u8>, ProtoError> {
    let mut stripped = tx.clone();
    for input in &mut stripped.input {
        input.witness.clear();
    }
    let bytes = consensus_serialize(&stripped);
    LicashTransaction::parse(&bytes, MAX_LICASH_TX_BYTES)
        .map_err(|err| ProtoError::LicashTx(err.to_string()))?;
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
            partial.inputs[input_index]
                .partial_sigs
                .insert(key.pk, sig);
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
        assert!(merge_and_finalize_p2wpkh_psbt(&built.psbt, &[taker_partial.clone(), m1_partial.clone()]).is_err());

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
        assert!(build_changeless_coinjoin(RoundMode::CoinJoin, 50_000, 1_000, &taker, &[]).is_err());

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
        assert!(build_changeless_coinjoin(RoundMode::CoinJoin, 50_000, 1_000, &taker, &too_many).is_err());

        // 63 makers accepted
        let max_makers = &too_many[..MAX_MAKERS_PER_ROUND];
        let built_max =
            build_changeless_coinjoin(RoundMode::CoinJoin, 50_000, 5_000, &taker, max_makers)
                .unwrap();
        assert_eq!(built_max.payees.len(), MAX_MAKERS_PER_ROUND);
        assert_eq!(built_max.psbt.unsigned_tx.output.len(), MAX_MAKERS_PER_ROUND + 2);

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
        assert_eq!(estimate_p2wpkh_tx_vbytes(usize::MAX, usize::MAX), u64::MAX.div_ceil(4));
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
            .any(|o| o.script_pubkey == recipient.addr.script_pubkey() && o.value.to_sat() == payment_sat));
        assert!(outputs
            .iter()
            .any(|o| o.script_pubkey == maker_out.addr.script_pubkey() && o.value.to_sat() == 79_000));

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
    }
}

