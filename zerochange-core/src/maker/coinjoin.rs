//! Maker CoinJoin / TopUp PayJoin Step 1 (`fill`), Step 3 (`sign`), and `abort` handlers.

use std::collections::HashSet;

use bitcoin::hashes::Hash as _;
use bitcoin::OutPoint;
use licash_wallet::{Msat, Transport, TxExpected};
use uuid::Uuid;
use zerochange_btc::BitcoinBackend;
use zerochange_proto::{
    estimate_p2wpkh_tx_vbytes, psbt_from_base64, psbt_to_base64, verify_maker_psbt_with_policy,
    AbortRequest, AbortResponse, FillRequest, MakerFillResponse, RoundMode, SignRequest,
    SignResponse, UtxoRef, DUST_LIMIT_SAT,
};

use super::state::{
    constant_time_eq, now_unix_secs, select_smallest_sweep_utxo, select_smallest_topup_utxo,
    select_smallest_utxo, verify_only_allowed_inputs_signed, ReservedRound, RoundStatus,
    SigningGuard,
};
use super::{MakerReject, MakerService, MAX_ROUND_ID_BYTES};

impl<T: Transport + 'static, B: BitcoinBackend + 'static> MakerService<T, B> {
    /// Handles a transport-agnostic Step 1 `fill` request, validating PoDLE, reserving
    /// a Maker UTXO, and persisting the reservation in SQLite.
    ///
    /// Supports:
    /// - [`RoundMode::CoinJoin`] and legacy [`RoundMode::PayJoin`] (`target_delta_sat: None`)
    /// - Zero-change TopUp [`RoundMode::PayJoin`] (`target_delta_sat: Some(delta)`)
    /// - Reverse Change-Sweep [`RoundMode::ChangeSweep`]
    pub async fn handle_fill_request(
        &self,
        req: FillRequest,
    ) -> Result<MakerFillResponse, MakerReject> {
        self.prune_expired();

        if req.round_id.trim().is_empty() || req.round_id.len() > MAX_ROUND_ID_BYTES {
            return Err(MakerReject::bad_request(format!(
                "round_id must be non-empty and at most {MAX_ROUND_ID_BYTES} bytes"
            )));
        }
        if req.hub.trim_end_matches('/') != self.config.hub_url.trim_end_matches('/') {
            return Err(MakerReject::bad_request(format!(
                "hub mismatch: expected '{}', got '{}'",
                self.config.hub_url, req.hub
            )));
        }
        if !self.config.modes.contains(&req.mode) {
            return Err(MakerReject::bad_request(format!(
                "mode {:?} is not enabled on this maker",
                req.mode
            )));
        }

        // Determine mode-specific fill strategy and validate request parameters up front.
        enum FillPlan {
            EqualDenom {
                equal_sat: u64,
                fee_sat: u64,
            },
            TopUp {
                delta_sat: u64,
                fee_sat: u64,
                payout_sat: u64,
            },
            ChangeSweep {
                delta_sat: u64,
                fee_sat: u64,
                payout_sat: u64,
                min_utxo_sat: u64,
            },
        }

        let plan = match (req.mode, req.target_delta_sat) {
            (RoundMode::ChangeSweep, opt_delta) => {
                let delta_sat = opt_delta.unwrap_or(req.equal_sat);
                if delta_sat == 0 {
                    return Err(MakerReject::bad_request(
                        "change_sweep target_delta_sat must be > 0",
                    ));
                }
                let fee_sat = self.config.fee_for_delta(delta_sat);
                if delta_sat <= fee_sat {
                    return Err(MakerReject::bad_request(format!(
                        "change_sweep delta_sat ({delta_sat}) must exceed maker fee ({fee_sat})"
                    )));
                }
                let payout_sat = delta_sat - fee_sat;
                let conflict_vbytes = estimate_p2wpkh_tx_vbytes(1, 1);
                let min_conflict_fee_with_buffer = match self.config.conflict_fee_sat {
                    Some(explicit) => {
                        if explicit < conflict_vbytes {
                            return Err(MakerReject::conflict(format!(
                                "configured conflict_fee_sat ({explicit} sat) is below minimum conflict fee ({conflict_vbytes} sat)"
                            )));
                        }
                        explicit
                    }
                    None => {
                        let conflict_feerate = self
                            .btc
                            .estimate_feerate_sat_per_vb(2)
                            .await
                            .unwrap_or(2)
                            .max(1);
                        let dynamic_conflict_fee = conflict_vbytes
                            .saturating_mul(conflict_feerate)
                            .max(conflict_vbytes);
                        // Include a 2-in/2-out PayJoin fee buffer so the selected UTXO can also
                        // afford RBF replacement of a stuck PayJoin tx near `lock_expiry`.
                        let rbf_payjoin_buffer =
                            estimate_p2wpkh_tx_vbytes(2, 2).saturating_mul(conflict_feerate);
                        dynamic_conflict_fee.saturating_add(rbf_payjoin_buffer)
                    }
                };
                let min_utxo_sat = DUST_LIMIT_SAT.saturating_add(min_conflict_fee_with_buffer);
                FillPlan::ChangeSweep {
                    delta_sat,
                    fee_sat,
                    payout_sat,
                    min_utxo_sat,
                }
            }
            (RoundMode::PayJoin, Some(delta_sat)) => {
                if delta_sat == 0 {
                    return Err(MakerReject::bad_request(
                        "pay_join target_delta_sat must be > 0",
                    ));
                }
                let fee_sat = self.config.fee_for_delta(delta_sat);
                let payout_sat = delta_sat
                    .checked_add(fee_sat)
                    .filter(|&p| p > 0)
                    .ok_or_else(|| {
                        MakerReject::bad_request("pay_join payout arithmetic overflow")
                    })?;
                FillPlan::TopUp {
                    delta_sat,
                    fee_sat,
                    payout_sat,
                }
            }
            (RoundMode::CoinJoin, Some(_)) => {
                return Err(MakerReject::bad_request(
                    "target_delta_sat is not supported in coin_join mode",
                ));
            }
            (RoundMode::CoinJoin | RoundMode::PayJoin, None) => {
                if req.equal_sat < DUST_LIMIT_SAT
                    || req.equal_sat < self.config.min_equal_sat
                    || req.equal_sat > self.config.max_equal_sat
                {
                    return Err(MakerReject::bad_request(format!(
                        "equal_sat ({}) outside allowed range [{}..={}]",
                        req.equal_sat, self.config.min_equal_sat, self.config.max_equal_sat
                    )));
                }
                let fee_sat = self.config.fee_for(req.equal_sat);
                FillPlan::EqualDenom {
                    equal_sat: req.equal_sat,
                    fee_sat,
                }
            }
        };

        let (podle_commitment, podle_outpoint) = if self.config.require_podle {
            let Some(podle) = req.podle.as_ref() else {
                return Err(MakerReject::bad_request("PoDLE proof required"));
            };

            let commitment = podle
                .verify(&req.round_id)
                .map_err(|e| MakerReject::bad_request(format!("invalid PoDLE proof: {e}")))?;

            {
                let state = self.lock_state_reject()?;
                if state.used_podle_commitments.contains(&commitment) {
                    return Err(MakerReject::conflict("PoDLE commitment already used"));
                }
            }

            let podle_outpoint = podle
                .outpoint()
                .map_err(|e| MakerReject::bad_request(format!("invalid PoDLE outpoint: {e}")))?;
            let expected_spk = podle
                .p2wpkh_script_pubkey()
                .map_err(|e| MakerReject::bad_request(format!("invalid PoDLE pubkey: {e}")))?;

            let txout =
                self.btc.get_txout(podle_outpoint).await.map_err(|e| {
                    MakerReject::internal(format!("failed to verify PoDLE UTXO: {e}"))
                })?;
            let Some(txout) = txout else {
                return Err(MakerReject::bad_request(format!(
                    "PoDLE UTXO {podle_outpoint} does not exist or is already spent"
                )));
            };
            if txout.script_pubkey != expected_spk {
                return Err(MakerReject::bad_request(
                    "PoDLE UTXO scriptPubKey does not match proof public key",
                ));
            }
            (Some(commitment), Some(podle_outpoint))
        } else {
            (None, None)
        };

        let utxos = self
            .btc
            .list_unspent(self.config.min_confirmations)
            .await
            .map_err(|e| MakerReject::internal(format!("failed to list unspent UTXOs: {e}")))?;

        // Fast pre-check before allocating a fresh Bitcoin address.
        // Read wallet balance inside `self.state.lock()` (synchronous local SQLite read,
        // never across `.await`) to avoid TOCTOU races with concurrent `lock_tx` transitions.
        {
            let mut state = self.lock_state_reject()?;
            state.prune_expired_locked(now_unix_secs());
            if state.reserved_rounds.contains_key(&req.round_id) {
                return Err(MakerReject::conflict(format!(
                    "round '{}' is already reserved",
                    req.round_id
                )));
            }
            if let Some(commit) = podle_commitment {
                if state.used_podle_commitments.contains(&commit) {
                    return Err(MakerReject::conflict("PoDLE commitment already used"));
                }
            }
            match plan {
                FillPlan::EqualDenom { equal_sat, fee_sat } => {
                    let hub_balance_sat = self.hub_balance_sat();
                    let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
                    if select_smallest_utxo(
                        &utxos,
                        &state.reserved_outpoints,
                        equal_sat,
                        fee_sat,
                        headroom,
                    )
                    .is_none()
                    {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible UTXO for equal_sat={equal_sat} within available headroom={headroom} sat"
                        )));
                    }
                }
                FillPlan::TopUp {
                    delta_sat,
                    payout_sat,
                    ..
                } => {
                    let hub_balance_sat = self.hub_balance_sat();
                    let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
                    if payout_sat > headroom {
                        return Err(MakerReject::unprocessable(format!(
                            "top_up payout={payout_sat} sat exceeds available headroom={headroom} sat"
                        )));
                    }
                    if select_smallest_topup_utxo(&utxos, &state.reserved_outpoints, delta_sat)
                        .is_none()
                    {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible P2WPKH UTXO >= delta_sat ({delta_sat}) + dust ({DUST_LIMIT_SAT})"
                        )));
                    }
                }
                FillPlan::ChangeSweep {
                    delta_sat,
                    payout_sat,
                    min_utxo_sat,
                    ..
                } => {
                    let hub_available_spend_sat = self.hub_available_spend_sat();
                    let spendable =
                        self.compute_ecash_spend_locked(&state, hub_available_spend_sat);
                    if payout_sat > spendable {
                        return Err(MakerReject::conflict(format!(
                            "insufficient spendable ecash for change_sweep payout={payout_sat} sat (available={spendable} sat)"
                        )));
                    }
                    if select_smallest_sweep_utxo(
                        &utxos,
                        &state.reserved_outpoints,
                        min_utxo_sat,
                        delta_sat,
                    )
                    .is_none()
                    {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible P2WPKH UTXO >= {min_utxo_sat} sat for change_sweep"
                        )));
                    }
                }
            }
        }

        let equal_address =
            self.btc.fresh_address().await.map_err(|e| {
                MakerReject::internal(format!("failed to allocate fresh address: {e}"))
            })?;
        let licash_address = self.wallet.address();
        let licash_address_hex = hex::encode(licash_address.to_bytes());
        let abort_token = Uuid::new_v4().to_string();

        // Atomic reservation under mutex + SQLite transaction.
        let (utxo_ref, maker_output_sat, excess_sat, fee_sat) = {
            let mut state = self.lock_state_reject()?;
            let now = now_unix_secs();
            state.prune_expired_locked(now);

            if state.reserved_rounds.contains_key(&req.round_id) {
                return Err(MakerReject::conflict(format!(
                    "round '{}' is already reserved",
                    req.round_id
                )));
            }
            if let Some(commit) = podle_commitment {
                if state.used_podle_commitments.contains(&commit) {
                    return Err(MakerReject::conflict("PoDLE commitment already used"));
                }
            }

            let (chosen, maker_output_sat, excess_sat, fee_sat, exact_output_count) = match plan {
                FillPlan::EqualDenom { equal_sat, fee_sat } => {
                    let hub_balance_sat = self.hub_balance_sat();
                    let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
                    let Some(chosen) = select_smallest_utxo(
                        &utxos,
                        &state.reserved_outpoints,
                        equal_sat,
                        fee_sat,
                        headroom,
                    ) else {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible UTXO for equal_sat={equal_sat} within available headroom={headroom} sat"
                        )));
                    };
                    let excess_sat = chosen.amount_sat - equal_sat;
                    (chosen, equal_sat, excess_sat, fee_sat, None)
                }
                FillPlan::TopUp {
                    delta_sat,
                    fee_sat,
                    payout_sat,
                } => {
                    let hub_balance_sat = self.hub_balance_sat();
                    let headroom = self.compute_headroom_locked(&state, hub_balance_sat);
                    if payout_sat > headroom {
                        return Err(MakerReject::unprocessable(format!(
                            "top_up payout={payout_sat} sat exceeds available headroom={headroom} sat"
                        )));
                    }
                    let Some(chosen) =
                        select_smallest_topup_utxo(&utxos, &state.reserved_outpoints, delta_sat)
                    else {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible P2WPKH UTXO >= delta_sat ({delta_sat}) + dust ({DUST_LIMIT_SAT})"
                        )));
                    };
                    let maker_output_sat = chosen.amount_sat - delta_sat;
                    (chosen, maker_output_sat, delta_sat, fee_sat, Some(2))
                }
                FillPlan::ChangeSweep {
                    delta_sat,
                    fee_sat,
                    payout_sat,
                    min_utxo_sat,
                } => {
                    let hub_available_spend_sat = self.hub_available_spend_sat();
                    let spendable =
                        self.compute_ecash_spend_locked(&state, hub_available_spend_sat);
                    if payout_sat > spendable {
                        return Err(MakerReject::conflict(format!(
                            "insufficient spendable ecash for change_sweep payout={payout_sat} sat (available={spendable} sat)"
                        )));
                    }
                    let Some(chosen) = select_smallest_sweep_utxo(
                        &utxos,
                        &state.reserved_outpoints,
                        min_utxo_sat,
                        delta_sat,
                    ) else {
                        return Err(MakerReject::unprocessable(format!(
                            "no eligible P2WPKH UTXO >= {min_utxo_sat} sat for change_sweep"
                        )));
                    };
                    let maker_output_sat =
                        chosen.amount_sat.checked_add(delta_sat).ok_or_else(|| {
                            MakerReject::bad_request("change_sweep maker_output_sat overflow")
                        })?;
                    (chosen, maker_output_sat, delta_sat, fee_sat, Some(2))
                }
            };

            let utxo_ref = UtxoRef {
                txid: chosen.outpoint.txid.to_string(),
                vout: chosen.outpoint.vout,
                amount_sat: chosen.amount_sat,
                script_pubkey_hex: hex::encode(chosen.script_pubkey.as_bytes()),
            };
            let inputs = vec![utxo_ref.clone()];
            let inputs_json = serde_json::to_string(&inputs).map_err(|e| {
                MakerReject::internal(format!("failed to serialize reserved inputs: {e}"))
            })?;
            let expires_at = now.saturating_add(self.config.reservation_ttl_secs);

            state
                .store
                .insert_reservation(
                    &req.round_id,
                    req.mode,
                    maker_output_sat,
                    &inputs_json,
                    &equal_address.to_string(),
                    &licash_address_hex,
                    excess_sat,
                    fee_sat,
                    &abort_token,
                    expires_at,
                    podle_commitment,
                    podle_outpoint,
                    exact_output_count,
                    now,
                )
                .map_err(|e| {
                    MakerReject::internal(format!("failed to persist reserved round: {e}"))
                })?;

            state.reserved_outpoints.insert(chosen.outpoint);
            if let Some(commit) = podle_commitment {
                state.used_podle_commitments.insert(commit);
            }
            state.reserved_rounds.insert(
                req.round_id.clone(),
                ReservedRound {
                    mode: req.mode,
                    equal_sat: maker_output_sat,
                    inputs,
                    outpoints: vec![chosen.outpoint],
                    equal_address: equal_address.clone(),
                    licash_address,
                    excess_sat,
                    fee_sat,
                    abort_token: abort_token.clone(),
                    expires_at,
                    podle_outpoint,
                    exact_output_count,
                    status: RoundStatus::Reserved,
                },
            );

            (utxo_ref, maker_output_sat, excess_sat, fee_sat)
        };

        tracing::info!(
            maker_id = %self.config.maker_id,
            round_id = %req.round_id,
            mode = ?req.mode,
            maker_output_sat,
            excess_sat,
            fee_sat,
            "Maker reserved UTXO for round"
        );

        Ok(MakerFillResponse {
            round_id: req.round_id,
            inputs: vec![utxo_ref],
            equal_address: equal_address.to_string(),
            maker_output_sat: Some(maker_output_sat),
            licash_address_hex,
            excess_sat,
            fee_sat,
            abort_token,
        })
    }

    /// Handles a transport-agnostic Step 3 `sign` request, verifying the CoinJoin or PayJoin PSBT
    /// (including rejecting any unoffered Maker-owned inputs), accepting the certified
    /// LiCash `TxHandover`, and returning the Maker's partial signature.
    pub async fn handle_sign_request(&self, req: SignRequest) -> Result<SignResponse, MakerReject> {
        // Atomically transition `Reserved -> Signing` under the lock so concurrent `sign` or
        // `abort` requests for the same `round_id` cannot race `accept_tx_lock` / signing.
        let (round, other_reserved_outpoints) = {
            let mut state = self.lock_state_reject()?;
            let now = now_unix_secs();
            state.prune_expired_locked(now);

            let Some(round) = state.reserved_rounds.get_mut(&req.round_id) else {
                return Err(MakerReject::not_found(format!(
                    "unknown round_id '{}'",
                    req.round_id
                )));
            };
            if round.mode == RoundMode::ChangeSweep {
                return Err(MakerReject::bad_request(
                    "change_sweep rounds must use /v1/sweep/lock and /v1/sweep/finalize",
                ));
            }
            match &round.status {
                RoundStatus::Signing => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' is already being signed",
                        req.round_id
                    )));
                }
                RoundStatus::Signed { .. }
                | RoundStatus::SweepLockingInFlight
                | RoundStatus::SweepLocking
                | RoundStatus::SweepLocked { .. }
                | RoundStatus::SweepFinalizing { .. }
                | RoundStatus::SweepFinalized { .. } => {
                    return Err(MakerReject::conflict(format!(
                        "round '{}' has already been signed",
                        req.round_id
                    )));
                }
                RoundStatus::Reserved => {
                    if now >= round.expires_at {
                        return Err(MakerReject::not_found(format!(
                            "round '{}' reservation has expired",
                            req.round_id
                        )));
                    }
                    round.status = RoundStatus::Signing;
                }
            }
            let cloned = round.clone();
            let offered: HashSet<OutPoint> = cloned.outpoints.iter().copied().collect();
            let other_reserved: HashSet<OutPoint> = state
                .reserved_outpoints
                .iter()
                .copied()
                .filter(|op| !offered.contains(op))
                .collect();
            (cloned, other_reserved)
        };

        // Reverts `Signing -> Reserved` if we fail or are cancelled before `accept_tx_lock`.
        let mut signing_guard = SigningGuard::new(&self.state, req.round_id.clone());

        let psbt = psbt_from_base64(&req.psbt_base64)
            .map_err(|e| MakerReject::bad_request(format!("invalid psbt_base64: {e}")))?;
        let handover_bytes = hex::decode(&req.tx_handover_hex)
            .map_err(|e| MakerReject::bad_request(format!("invalid tx_handover_hex: {e}")))?;

        let min_equal_outputs = match round.mode {
            RoundMode::CoinJoin => 2,
            RoundMode::PayJoin | RoundMode::ChangeSweep => 1,
        };
        let (txid, _stripped) = verify_maker_psbt_with_policy(
            &psbt,
            round.mode,
            round.equal_sat,
            &round.inputs,
            &round.equal_address,
            min_equal_outputs,
            round.podle_outpoint,
            round.exact_output_count,
        )
        .map_err(|e| MakerReject::bad_request(format!("PSBT verification failed: {e}")))?;

        // Layer 1 defense: reject BEFORE accepting the tx-lock if the PSBT spends any
        // unoffered UTXO owned by this Maker (either another reserved round's input or any
        // unspent UTXO in the wallet, including 0-conf).
        let offered_set: HashSet<OutPoint> = round.outpoints.iter().copied().collect();
        let wallet_utxos =
            self.btc.list_unspent(0).await.map_err(|e| {
                MakerReject::internal(format!("failed to verify wallet inputs: {e}"))
            })?;
        let wallet_outpoints: HashSet<OutPoint> = wallet_utxos.iter().map(|u| u.outpoint).collect();

        for txin in &psbt.unsigned_tx.input {
            let op = txin.previous_output;
            if offered_set.contains(&op) {
                continue;
            }
            if other_reserved_outpoints.contains(&op) || wallet_outpoints.contains(&op) {
                return Err(MakerReject::bad_request(format!(
                    "PSBT contains unoffered maker input {op}"
                )));
            }
        }

        let tip = self
            .btc
            .tip()
            .await
            .map_err(|e| MakerReject::internal(format!("failed to fetch chain tip: {e}")))?
            .height;
        let latest_expiry = tip.saturating_add(self.config.max_expiry_blocks);

        let payout_sat = round
            .excess_sat
            .checked_add(round.fee_sat)
            .ok_or_else(|| MakerReject::bad_request("maker payout arithmetic overflow"))?;
        let payout_msat = Msat::from_sat(payout_sat)
            .ok_or_else(|| MakerReject::bad_request("maker payout exceeds Msat range"))?;

        let expected = TxExpected {
            txid: txid.to_byte_array(),
            amount: payout_msat,
            min_depth: self.config.min_depth.max(req.min_depth),
            latest_expiry,
        };

        let owed = self
            .wallet
            .accept_tx_lock(&handover_bytes, &expected)
            .await
            .map_err(|e| MakerReject::bad_request(format!("tx-lock handover rejected: {e}")))?;

        // Once `accept_tx_lock` has recorded the owed lock in the LiCash wallet, we MUST NOT
        // roll the reservation back to `Reserved` (the UTXO must stay locked until settlement).
        signing_guard.disarm();

        // Persist `accepted_lock_id` to SQLite BEFORE signing the PSBT so the UTXO
        // stays locked across restarts and cannot be freed via `/v1/abort`.
        {
            let mut state = self.lock_state_reject()?;
            let persist_res = state.store.mark_signed(&req.round_id, &owed.id);
            state.pending_owed.insert(owed.id.clone(), payout_sat);
            if let Some(entry) = state.reserved_rounds.get_mut(&req.round_id) {
                entry.status = RoundStatus::Signed {
                    lock_id: owed.id.clone(),
                };
            }
            persist_res.map_err(|e| {
                MakerReject::internal(format!("failed to persist accepted_lock_id: {e}"))
            })?;
        }

        if self.config.refuse_signing_for_test {
            tracing::warn!(
                maker_id = %self.config.maker_id,
                round_id = %req.round_id,
                lock_id = %owed.id,
                "Maker refusing to sign PSBT (refuse_signing_for_test enabled)"
            );
            return Err(MakerReject::service_unavailable(
                "maker refusing to sign for test",
            ));
        }

        // Layer 2 defense: sign ONLY the explicitly offered Maker outpoints.
        let signed_psbt = self
            .btc
            .sign_psbt_inputs(&psbt, &round.outpoints)
            .await
            .map_err(|e| MakerReject::internal(format!("PSBT signing failed: {e}")))?;

        // Layer 3 defense: verify no signatures were added outside `offered_set`.
        verify_only_allowed_inputs_signed(&psbt, &signed_psbt, &offered_set).map_err(|msg| {
            MakerReject::internal(format!("PSBT post-sign safety check failed: {msg}"))
        })?;

        tracing::info!(
            maker_id = %self.config.maker_id,
            round_id = %req.round_id,
            %txid,
            lock_id = %owed.id,
            payout_sat,
            "Maker accepted tx-lock and signed PSBT"
        );

        Ok(SignResponse {
            round_id: req.round_id,
            partial_psbt_base64: psbt_to_base64(&signed_psbt),
        })
    }

    /// Handles a transport-agnostic `abort` request, releasing unsigned UTXO reservations
    /// when authenticated by the round's `abort_token`.
    pub fn handle_abort_request(&self, req: AbortRequest) -> Result<AbortResponse, MakerReject> {
        let mut state = self.lock_state_reject()?;
        let Some(round) = state.reserved_rounds.get(&req.round_id) else {
            return Ok(AbortResponse { released: false });
        };

        if !constant_time_eq(round.abort_token.as_bytes(), req.abort_token.as_bytes()) {
            return Err(MakerReject::forbidden("invalid abort_token"));
        }
        match &round.status {
            RoundStatus::Signing => {
                return Err(MakerReject::conflict(
                    "cannot abort round while signing or locking is in progress",
                ));
            }
            RoundStatus::Signed { .. } => {
                return Err(MakerReject::conflict(
                    "cannot abort round after tx-lock acceptance / signing",
                ));
            }
            RoundStatus::SweepLockingInFlight
            | RoundStatus::SweepLocking
            | RoundStatus::SweepLocked { .. }
            | RoundStatus::SweepFinalizing { .. }
            | RoundStatus::SweepFinalized { .. } => {
                return Err(MakerReject::conflict(
                    "cannot abort change_sweep round after outgoing tx-lock creation",
                ));
            }
            RoundStatus::Reserved => {}
        }

        state.store.delete_round(&req.round_id).map_err(|e| {
            tracing::error!(round_id = %req.round_id, %e, "failed to delete aborted round from state DB");
            MakerReject::internal("failed to delete aborted round")
        })?;

        if let Some(removed) = state.reserved_rounds.remove(&req.round_id) {
            for op in removed.outpoints {
                state.release_outpoint_if_unused(op);
            }
            tracing::info!(
                maker_id = %self.config.maker_id,
                round_id = %req.round_id,
                reason = %req.reason,
                "Maker released reserved round UTXOs"
            );
        }

        Ok(AbortResponse { released: true })
    }
}
