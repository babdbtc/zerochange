//! Taker CoinJoin / legacy PayJoin round execution and input/fee selection.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Address, OutPoint, Psbt, Script, ScriptBuf, Transaction};
use licash_wallet::{LockState, Transport, TxLockTerms};
use tokio::task::JoinSet;
use uuid::Uuid;
use zerochange_btc::{BitcoinBackend, WalletUtxo};
use zerochange_proto::{
    build_changeless_coinjoin, estimate_p2wpkh_tx_vbytes_for_outputs,
    merge_and_finalize_p2wpkh_psbt, psbt_from_base64, psbt_to_base64, FillRequest,
    MakerContribution, MakerFillResponse, MakerOffer, PodleProof, RoundMode, SignRequest,
    SignResponse, TakerContribution, UtxoRef, DUST_LIMIT_SAT, MAX_MAKERS_PER_ROUND,
};

use crate::transport::{MakerTransport, PeerOffer, RoundSession};
use crate::tx_util::find_tx_lock_in_wallet;
use crate::CoreError;

use super::store::NewTakerRound;
use super::{
    abort_makers, wallet_utxo_to_ref, CoinJoinOutcome, RoundConfig, TakerClient,
    MAX_MAKER_INPUTS_PER_FILL,
};

impl<T: Transport, B: BitcoinBackend> TakerClient<T, B> {
    /// Executes a complete ZeroChange round (CoinJoin or PayJoin) over any [`MakerTransport`]
    /// (HTTP or Nostr NIP-17): discovers Maker offers, generates PoDLE if supported, fills
    /// concurrently, pre-signs and persists a conflict transaction, funds the LiCash `tx-lock`,
    /// collects signatures concurrently, persists the finalized transaction, and broadcasts it
    /// (or broadcasts the pre-signed conflict refund transaction on post-lock failure).
    pub async fn run_round<MT: MakerTransport>(
        &self,
        transport: &MT,
        config: &RoundConfig,
    ) -> Result<CoinJoinOutcome, CoreError> {
        if config.equal_sat < DUST_LIMIT_SAT {
            return Err(CoreError::Validation(format!(
                "equal_sat ({}) is below dust limit ({DUST_LIMIT_SAT})",
                config.equal_sat
            )));
        }
        if config.mode == RoundMode::CoinJoin
            && config.payment_sat.is_some_and(|p| p != config.equal_sat)
        {
            return Err(CoreError::Validation(
                "payment_sat cannot differ from equal_sat in coin_join mode".into(),
            ));
        }
        let taker_output_sat = config.payment_sat.unwrap_or(config.equal_sat);
        if taker_output_sat < DUST_LIMIT_SAT {
            return Err(CoreError::Validation(format!(
                "payment_sat ({taker_output_sat}) is below dust limit ({DUST_LIMIT_SAT})"
            )));
        }
        if config.min_makers == 0 || config.min_makers > MAX_MAKERS_PER_ROUND {
            return Err(CoreError::Validation(format!(
                "min_makers must be in 1..={MAX_MAKERS_PER_ROUND}, got {}",
                config.min_makers
            )));
        }
        if config.lock_expiry_blocks < 2 {
            return Err(CoreError::Validation(format!(
                "lock_expiry_blocks ({}) must be >= 2 for a non-empty conflict-sighting window",
                config.lock_expiry_blocks
            )));
        }

        let round_id = Uuid::new_v4().to_string();
        let session = Arc::new(transport.start_session().await?);
        let outcome = self
            .run_round_with_session(transport, &session, config, &round_id)
            .await;
        session.close().await;
        outcome
    }

    async fn run_round_with_session<MT: MakerTransport>(
        &self,
        transport: &MT,
        session: &Arc<MT::Session>,
        config: &RoundConfig,
        round_id: &str,
    ) -> Result<CoinJoinOutcome, CoreError> {
        let target_hub = config.hub_url.trim_end_matches('/');
        let network_name = self.wallet.network().name();

        // 1. Discover and filter compatible Maker offers, sorted deterministically by fee ascending.
        let mut compatible: Vec<PeerOffer<MT::Peer>> = transport
            .discover_offers(Some(&config.hub_url), Some(network_name))
            .await?
            .into_iter()
            .filter(|entry| {
                entry.offer.hub.trim_end_matches('/') == target_hub
                    && entry.offer.network.eq_ignore_ascii_case(network_name)
                    && entry.offer.modes.contains(&config.mode)
                    && config.equal_sat >= entry.offer.min_equal_sat
                    && config.equal_sat <= entry.offer.max_equal_sat
                    && entry.offer.max_ecash_change_sat > 0
                    && entry.offer.max_expiry_blocks >= config.lock_expiry_blocks
            })
            .collect();

        compatible.sort_by(|a, b| {
            a.offer
                .fee_for(config.equal_sat)
                .cmp(&b.offer.fee_for(config.equal_sat))
                .then_with(|| a.offer.maker_id.cmp(&b.offer.maker_id))
                .then_with(|| a.peer.cmp(&b.peer))
        });

        if compatible.len() < config.min_makers {
            return Err(CoreError::InsufficientMakers {
                found: compatible.len(),
                required: config.min_makers,
            });
        }

        // 2. List Taker P2WPKH UTXOs (excluding conflict inputs pinned to active unrecovered rounds)
        //    and pick the primary UTXO for PoDLE + conflict capability.
        let active_conflict_inputs: HashSet<OutPoint> =
            self.lock_store()?.active_conflict_inputs()?;
        let mut utxos: Vec<WalletUtxo> = self
            .btc
            .list_unspent(config.min_confirmations)
            .await?
            .into_iter()
            .filter(|u| {
                u.script_pubkey.is_p2wpkh() && !active_conflict_inputs.contains(&u.outpoint)
            })
            .collect();
        utxos.sort_by(|a, b| {
            b.amount_sat
                .cmp(&a.amount_sat)
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });

        let min_conflict_utxo = config.conflict_fee_sat.saturating_add(DUST_LIMIT_SAT);
        let first_idx = utxos
            .iter()
            .position(|u| u.amount_sat > min_conflict_utxo)
            .ok_or_else(|| {
                CoreError::InsufficientLiquidity(format!(
                    "no taker P2WPKH UTXO > conflict_fee + dust ({min_conflict_utxo} sat)"
                ))
            })?;
        let first_utxo = utxos.remove(first_idx);

        // 3. Create anti-snooping PoDLE proof if the Bitcoin wallet can export the UTXO secret key;
        //    otherwise restrict compatible makers to those advertising `require_podle == false`.
        let podle = match self
            .btc
            .secret_key_for_outpoint(first_utxo.outpoint)
            .await?
        {
            Some(sk) => Some(PodleProof::create(&sk, first_utxo.outpoint, round_id)?),
            None => {
                compatible.retain(|entry| !entry.offer.require_podle);
                if compatible.len() < config.min_makers {
                    return Err(CoreError::Validation(format!(
                        "Bitcoin wallet cannot export secret keys for PoDLE (outpoint {}), and only {} of {} required compatible makers accept --no-podle",
                        first_utxo.outpoint,
                        compatible.len(),
                        config.min_makers
                    )));
                }
                None
            }
        };

        // 4. Send Fill requests concurrently to chosen Makers.
        let network = self.btc.network();
        let candidates: Vec<PeerOffer<MT::Peer>> =
            compatible.into_iter().take(MAX_MAKERS_PER_ROUND).collect();
        let fill_req = FillRequest {
            round_id: round_id.to_string(),
            mode: config.mode,
            hub: config.hub_url.clone(),
            equal_sat: config.equal_sat,
            target_delta_sat: None,
            podle,
        };

        let mut fill_join_set = JoinSet::new();
        for (idx, candidate) in candidates.iter().enumerate() {
            let session = Arc::clone(session);
            let peer = candidate.peer.clone();
            let req = fill_req.clone();
            fill_join_set.spawn(async move {
                let res = session.fill(&peer, &req).await;
                (idx, res)
            });
        }

        let taker_owned_outpoints: HashSet<OutPoint> = self
            .btc
            .list_unspent(0)
            .await?
            .into_iter()
            .map(|u| u.outpoint)
            .collect();

        let mut valid_fills: Vec<(usize, MT::Peer, MakerContribution, String)> = Vec::new();
        let mut extra_aborts: Vec<(MT::Peer, String)> = Vec::new();

        while let Some(joined) = fill_join_set.join_next().await {
            match joined {
                Ok((idx, Ok(resp))) => {
                    let candidate = &candidates[idx];
                    let peer_label = candidate.peer.to_string();
                    let abort_token = resp.abort_token.clone();
                    match validate_fill_response(
                        &peer_label,
                        round_id,
                        config.equal_sat,
                        &candidate.offer,
                        resp,
                        network,
                    ) {
                        Ok(contrib) => {
                            match self
                                .verify_maker_inputs_onchain(
                                    &peer_label,
                                    &contrib.inputs,
                                    &taker_owned_outpoints,
                                )
                                .await
                            {
                                Ok(()) => {
                                    valid_fills.push((
                                        idx,
                                        candidate.peer.clone(),
                                        contrib,
                                        abort_token,
                                    ));
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        maker = %peer_label,
                                        %err,
                                        "rejecting maker fill with unverified on-chain inputs"
                                    );
                                    extra_aborts.push((candidate.peer.clone(), abort_token));
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                maker = %peer_label,
                                %err,
                                "rejecting invalid maker fill response"
                            );
                            extra_aborts.push((candidate.peer.clone(), abort_token));
                        }
                    }
                }
                Ok((idx, Err(err))) => {
                    tracing::warn!(
                        maker = %candidates[idx].peer,
                        %err,
                        "maker fill request failed"
                    );
                }
                Err(join_err) => {
                    tracing::warn!(%join_err, "maker fill task failed");
                }
            }
        }

        if !extra_aborts.is_empty() {
            abort_makers(session, &extra_aborts, round_id, "invalid fill response").await;
        }

        // Restore deterministic fee-ascending order.
        valid_fills.sort_by_key(|(idx, _, _, _)| *idx);

        // Keep PayJoin strictly bounded to `min_makers`, aborting any surplus fills.
        if config.mode == RoundMode::PayJoin && valid_fills.len() > config.min_makers {
            let surplus: Vec<(MT::Peer, String)> = valid_fills
                .drain(config.min_makers..)
                .map(|(_, peer, _, tok)| (peer, tok))
                .collect();
            abort_makers(session, &surplus, round_id, "surplus payjoin fill").await;
        }

        let filled: Vec<(MT::Peer, MakerContribution, String)> = valid_fills
            .into_iter()
            .map(|(_, peer, contrib, tok)| (peer, contrib, tok))
            .collect();
        let filled_abort_targets: Vec<(MT::Peer, String)> = filled
            .iter()
            .map(|(peer, _, tok)| (peer.clone(), tok.clone()))
            .collect();

        if filled.len() < config.min_makers {
            abort_makers(
                session,
                &filled_abort_targets,
                round_id,
                "insufficient makers filled",
            )
            .await;
            return Err(CoreError::InsufficientMakers {
                found: filled.len(),
                required: config.min_makers,
            });
        }

        // 5. Determine Taker output addresses, compute exact dynamic miner fee if `miner_fee_sat == 0`,
        //    select Taker inputs, build changeless CoinJoin PSBT, and pre-sign conflict tx.
        let taker_equal_address = match &config.recipient_address {
            Some(addr) => addr.clone(),
            None => match self.btc.fresh_address().await {
                Ok(addr) => addr,
                Err(err) => {
                    abort_makers(
                        session,
                        &filled_abort_targets,
                        round_id,
                        "taker address error",
                    )
                    .await;
                    return Err(err.into());
                }
            },
        };
        let taker_change_address = match self.btc.fresh_address().await {
            Ok(addr) => addr,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "taker change address error",
                )
                .await;
                return Err(err.into());
            }
        };

        let sum_excess: u64 = filled
            .iter()
            .try_fold(0u64, |acc, (_, m, _)| acc.checked_add(m.excess_sat))
            .ok_or_else(|| CoreError::Validation("maker excess sum overflow".into()))?;
        let taker_output_sat = config.payment_sat.unwrap_or(config.equal_sat);
        let dynamic_feerate = if config.miner_fee_sat == 0 {
            match self.btc.estimate_feerate_sat_per_vb(3).await {
                Ok(rate) => Some(rate.max(1)),
                Err(err) => {
                    abort_makers(
                        session,
                        &filled_abort_targets,
                        round_id,
                        "feerate estimation error",
                    )
                    .await;
                    return Err(err.into());
                }
            }
        } else {
            None
        };

        let maker_input_count: usize = filled.iter().map(|(_, m, _)| m.inputs.len()).sum();
        let maker_output_spks: Vec<ScriptBuf> = filled
            .iter()
            .map(|(_, m, _)| m.equal_address.script_pubkey())
            .collect();
        let taker_equal_spk = taker_equal_address.script_pubkey();
        let taker_change_spk = taker_change_address.script_pubkey();

        let (selected_taker, effective_miner_fee_input) = match select_coinjoin_taker_inputs_and_fee(
            first_utxo,
            utxos,
            sum_excess,
            taker_output_sat,
            config.miner_fee_sat,
            dynamic_feerate,
            maker_input_count,
            &maker_output_spks,
            taker_equal_spk.as_script(),
            taker_change_spk.as_script(),
        ) {
            Ok(selected) => selected,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "insufficient taker liquidity",
                )
                .await;
                return Err(err);
            }
        };

        let taker_outpoints: Vec<OutPoint> = selected_taker.iter().map(|u| u.outpoint).collect();
        let taker_inputs: Vec<UtxoRef> = selected_taker.iter().map(wallet_utxo_to_ref).collect();
        let taker_contrib = TakerContribution {
            inputs: taker_inputs.clone(),
            equal_address: taker_equal_address,
            change_address: taker_change_address.clone(),
            payment_sat: config.payment_sat,
        };
        let maker_contribs: Vec<MakerContribution> =
            filled.iter().map(|(_, c, _)| c.clone()).collect();

        let built = match build_changeless_coinjoin(
            config.mode,
            config.equal_sat,
            effective_miner_fee_input,
            &taker_contrib,
            &maker_contribs,
        ) {
            Ok(b) => b,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "failed to build coinjoin PSBT",
                )
                .await;
                return Err(err.into());
            }
        };

        let conflict_tx = match self
            .build_and_sign_conflict_tx(
                &taker_inputs[0],
                &taker_change_address,
                config.conflict_fee_sat,
            )
            .await
        {
            Ok(tx) => tx,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "failed to pre-sign conflict tx",
                )
                .await;
                return Err(err);
            }
        };
        let conflict_txid = conflict_tx.compute_txid();
        let conflict_tx_hex = serialize_hex(&conflict_tx);

        // 6. Refresh hub info, persist pre-signed conflict tx BEFORE locking, and fund the tx-lock.
        let hub_info = match self.wallet.hub_info(&config.hub_url).await {
            Ok(info) => info,
            Err(err) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "hub info unavailable",
                )
                .await;
                return Err(err.into());
            }
        };
        let Some(locks) = hub_info.locks.as_ref() else {
            abort_makers(
                session,
                &filled_abort_targets,
                round_id,
                "hub does not support locks",
            )
            .await;
            return Err(CoreError::Validation(format!(
                "hub '{}' does not advertise chain lock terms",
                config.hub_url
            )));
        };

        let expiry = locks.height.saturating_add(config.lock_expiry_blocks);
        let depth = config.min_depth.max(locks.tx_depth());
        let latest_expiry = match locks.latest_expiry(depth) {
            Ok(max) => max,
            Err(p) => {
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "invalid hub lock terms",
                )
                .await;
                return Err(CoreError::Validation(format!(
                    "hub '{}' advertised invalid lock terms: {p}",
                    config.hub_url
                )));
            }
        };
        if expiry > latest_expiry {
            abort_makers(
                session,
                &filled_abort_targets,
                round_id,
                "lock expiry exceeds hub latest_expiry",
            )
            .await;
            return Err(CoreError::Validation(format!(
                "computed lock expiry ({expiry}) exceeds hub latest_expiry ({latest_expiry}) for depth {depth}"
            )));
        }
        let terms = TxLockTerms {
            start: None,
            expiry: Some(expiry),
            depth: Some(depth),
        };

        // Persist the round in `Locking` state with the finalized conflict transaction BEFORE
        // sending `lock_tx` to the hub, so even a crash mid-`lock_tx` is recoverable.
        let persist_res = self.lock_store()?.insert_locking_round(&NewTakerRound {
            round_id,
            hub_url: &config.hub_url,
            mode: config.mode,
            equal_sat: config.equal_sat,
            coinjoin_txid: built.txid,
            conflict_txid,
            conflict_input: taker_outpoints[0],
            spent_outpoints: &taker_outpoints,
            conflict_tx_hex: &conflict_tx_hex,
            lock_expiry: expiry,
            min_depth: depth,
        });
        if let Err(err) = persist_res {
            abort_makers(
                session,
                &filled_abort_targets,
                round_id,
                "failed to persist taker recovery state",
            )
            .await;
            return Err(err);
        }

        let (lock, handovers) = match self
            .wallet
            .lock_tx(
                &config.hub_url,
                &built.payees,
                &built.unsigned_tx_bytes,
                terms,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                // `Wallet::lock_tx` writes the lock to SQLite before contacting the hub; check
                // whether a live/pending lock was recorded before marking the round abandoned.
                let err_msg = err.to_string();
                match find_tx_lock_in_wallet(&self.wallet, built.txid) {
                    Ok(Some(existing)) => {
                        if let Ok(store) = self.lock_store() {
                            let _ = store.set_lock_info(round_id, &existing.id, existing.expiry);
                            if matches!(existing.state, LockState::Abandoned(_)) {
                                let _ = store.mark_abandoned(round_id, &err_msg);
                            } else {
                                let _ = store.record_error(round_id, &err_msg);
                                tracing::error!(
                                    %round_id,
                                    lock_id = %existing.id,
                                    state = ?existing.state,
                                    %err,
                                    "lock_tx returned error after recording lock in wallet; run `recover` to settle or conflict-refund"
                                );
                            }
                        }
                    }
                    Ok(None) => {
                        if let Ok(store) = self.lock_store() {
                            let _ = store.mark_abandoned(round_id, &err_msg);
                        }
                    }
                    Err(wallet_err) => {
                        // Do NOT abandon when wallet lock lookup failed transiently; preserve
                        // `Locking` so `recover` can inspect the wallet cleanly.
                        tracing::error!(
                            %round_id,
                            %err,
                            %wallet_err,
                            "lock_tx failed and wallet lock lookup failed; preserving Locking state for recovery"
                        );
                        if let Ok(store) = self.lock_store() {
                            let _ = store.record_error(round_id, &err_msg);
                        }
                    }
                }
                abort_makers(
                    session,
                    &filled_abort_targets,
                    round_id,
                    "failed to create licash tx-lock",
                )
                .await;
                return Err(err.into());
            }
        };

        self.lock_store()?
            .mark_locked(round_id, &lock.id, lock.expiry)?;

        if handovers.len() != filled.len() {
            let reason = format!(
                "hub returned {} handovers for {} makers",
                handovers.len(),
                filled.len()
            );
            return self
                .abort_with_presigned_conflict(
                    session,
                    &filled_abort_targets,
                    round_id,
                    &lock.id,
                    &conflict_tx,
                    reason,
                )
                .await;
        }

        // 7 & 8. Request signatures from all Makers concurrently, or abort with the pre-signed conflict tx.
        let psbt_b64 = psbt_to_base64(&built.psbt);
        let input_index_by_outpoint: HashMap<OutPoint, usize> = built
            .psbt
            .unsigned_tx
            .input
            .iter()
            .enumerate()
            .map(|(idx, txin)| (txin.previous_output, idx))
            .collect();

        let mut sign_join_set = JoinSet::new();
        for (idx, ((peer, _, _), handover)) in filled.iter().zip(&handovers).enumerate() {
            let session = Arc::clone(session);
            let peer = peer.clone();
            let sign_req = SignRequest {
                round_id: round_id.to_string(),
                psbt_base64: psbt_b64.clone(),
                tx_handover_hex: hex::encode(handover.to_bytes()),
                min_depth: depth,
                expiry: lock.expiry,
            };
            sign_join_set.spawn(async move {
                let res = session.sign(&peer, &sign_req).await;
                (idx, res)
            });
        }

        let mut maker_partials_indexed: Vec<Option<Psbt>> = vec![None; filled.len()];
        let mut first_sign_failure: Option<String> = None;

        while let Some(joined) = sign_join_set.join_next().await {
            match joined {
                Ok((idx, Ok(resp))) => {
                    let (peer, contrib, _) = &filled[idx];
                    let peer_label = peer.to_string();
                    match validate_sign_response(
                        &peer_label,
                        round_id,
                        &built.psbt,
                        &input_index_by_outpoint,
                        contrib,
                        resp,
                    ) {
                        Ok(partial) => {
                            maker_partials_indexed[idx] = Some(partial);
                        }
                        Err(err) => {
                            let reason = format!(
                                "maker '{}' ({peer_label}) returned invalid partial PSBT: {err}",
                                contrib.maker_id
                            );
                            first_sign_failure = Some(reason);
                            sign_join_set.abort_all();
                            break;
                        }
                    }
                }
                Ok((idx, Err(err))) => {
                    let (peer, contrib, _) = &filled[idx];
                    let reason = format!(
                        "maker '{}' ({peer}) failed to sign: {err}",
                        contrib.maker_id
                    );
                    first_sign_failure = Some(reason);
                    sign_join_set.abort_all();
                    break;
                }
                Err(join_err) => {
                    let reason = format!("maker signing task failed: {join_err}");
                    first_sign_failure = Some(reason);
                    sign_join_set.abort_all();
                    break;
                }
            }
        }

        if let Some(reason) = first_sign_failure {
            tracing::warn!(%round_id, %reason, "aborting round with pre-signed conflict tx");
            return self
                .abort_with_presigned_conflict(
                    session,
                    &filled_abort_targets,
                    round_id,
                    &lock.id,
                    &conflict_tx,
                    reason,
                )
                .await;
        }

        let maker_partials: Vec<Psbt> = maker_partials_indexed.into_iter().flatten().collect();

        // 9. Optional withholding test hook (for expiry default-pay and post-lock crash testing).
        if config.skip_broadcast_for_test {
            return Ok(CoinJoinOutcome::WithheldForTest {
                round_id: round_id.to_string(),
                txid: built.txid,
                lock_id: lock.id,
                expiry: lock.expiry,
                depth,
            });
        }

        // 10. Sign Taker inputs, merge + finalize all partial PSBTs, persist finalized tx, and broadcast.
        //     Any post-lock error MUST broadcast the pre-signed conflict tx so the tx-lock refunds.
        let taker_partial = match self
            .btc
            .sign_psbt_inputs(&built.psbt, &taker_outpoints)
            .await
        {
            Ok(partial) => partial,
            Err(err) => {
                let reason = format!("taker PSBT signing failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting round with pre-signed conflict tx");
                return self
                    .abort_with_presigned_conflict(
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &conflict_tx,
                        reason,
                    )
                    .await;
            }
        };

        let mut all_partials = Vec::with_capacity(1 + maker_partials.len());
        all_partials.push(taker_partial);
        all_partials.extend(maker_partials);

        let final_tx = match merge_and_finalize_p2wpkh_psbt(&built.psbt, &all_partials) {
            Ok(tx) => tx,
            Err(err) => {
                let reason = format!("PSBT finalization failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting round with pre-signed conflict tx");
                return self
                    .abort_with_presigned_conflict(
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &conflict_tx,
                        reason,
                    )
                    .await;
            }
        };

        // Persist the finalized CoinJoin transaction BEFORE calling broadcast so a crash
        // mid-broadcast can still complete the round cleanly on recovery.
        let final_tx_hex = serialize_hex(&final_tx);
        self.lock_store()?.mark_finalized(round_id, &final_tx_hex)?;

        let txid = match self.btc.broadcast(&final_tx).await {
            Ok(txid) => txid,
            Err(err) => {
                let reason = format!("coinjoin broadcast failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting round with pre-signed conflict tx");
                return self
                    .abort_with_presigned_conflict(
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &conflict_tx,
                        reason,
                    )
                    .await;
            }
        };

        self.lock_store()?.mark_broadcast(round_id)?;

        let makers_paid: Vec<(String, u64)> = filled
            .iter()
            .map(|(_, c, _)| (c.maker_id.clone(), c.excess_sat.saturating_add(c.fee_sat)))
            .collect();

        tracing::info!(
            %round_id,
            %txid,
            lock_id = %lock.id,
            makers = makers_paid.len(),
            taker_change_sat = ?built.taker_change_sat,
            effective_miner_fee_sat = built.effective_miner_fee_sat,
            "ZeroChange round broadcast"
        );

        Ok(CoinJoinOutcome::Broadcast {
            round_id: round_id.to_string(),
            txid,
            tx: final_tx,
            lock_id: lock.id,
            makers_paid,
            taker_change_sat: built.taker_change_sat,
            effective_miner_fee_sat: built.effective_miner_fee_sat,
        })
    }

    pub(super) async fn abort_with_presigned_conflict<S: RoundSession + 'static>(
        &self,
        session: &Arc<S>,
        makers: &[(S::Peer, String)],
        round_id: &str,
        lock_id: &str,
        conflict_tx: &Transaction,
        reason: String,
    ) -> Result<CoinJoinOutcome, CoreError> {
        abort_makers(session, makers, round_id, &reason).await;

        let conflict_txid = match self.btc.broadcast(conflict_tx).await {
            Ok(txid) => txid,
            Err(err) => {
                let err_msg = format!(
                    "conflict tx broadcast failed after '{reason}': {err} (run `recover` to retry)"
                );
                let _ = self.lock_store()?.record_error(round_id, &err_msg);
                return Err(err.into());
            }
        };

        self.lock_store()?
            .mark_conflict_broadcast(round_id, Some(&reason))?;

        Ok(CoinJoinOutcome::AbortedWithConflict {
            round_id: round_id.to_string(),
            lock_id: lock_id.to_string(),
            conflict_txid,
            reason,
        })
    }
}

fn validate_fill_response(
    url: &str,
    expected_round_id: &str,
    equal_sat: u64,
    offer: &MakerOffer,
    resp: MakerFillResponse,
    network: bitcoin::Network,
) -> Result<MakerContribution, CoreError> {
    if resp.round_id != expected_round_id {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "round_id mismatch: expected '{expected_round_id}', got '{}'",
                resp.round_id
            ),
        });
    }
    if resp.inputs.is_empty() {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: "maker returned zero inputs".into(),
        });
    }
    if resp.inputs.len() > MAX_MAKER_INPUTS_PER_FILL {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "maker returned {} inputs, exceeding maximum ({MAX_MAKER_INPUTS_PER_FILL})",
                resp.inputs.len()
            ),
        });
    }

    let sum_in: u64 = resp
        .inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.amount_sat))
        .ok_or_else(|| CoreError::Validation("maker input sum overflow".into()))?;
    if sum_in < equal_sat {
        return Err(CoreError::Validation(format!(
            "maker '{}' input sum ({sum_in}) < equal_sat ({equal_sat})",
            offer.maker_id
        )));
    }
    let expected_excess = sum_in - equal_sat;
    if resp.excess_sat != expected_excess {
        return Err(CoreError::Validation(format!(
            "maker '{}' excess mismatch: declared {}, expected {expected_excess}",
            offer.maker_id, resp.excess_sat
        )));
    }
    let advertised_fee = offer.fee_for(equal_sat);
    if resp.fee_sat > advertised_fee {
        return Err(CoreError::Validation(format!(
            "maker '{}' fee ({}) exceeds advertised fee ({advertised_fee})",
            offer.maker_id, resp.fee_sat
        )));
    }
    if resp.total_payout_sat() == 0 {
        return Err(CoreError::Validation(format!(
            "maker '{}' total payout must be > 0",
            offer.maker_id
        )));
    }

    let equal_address = Address::from_str(&resp.equal_address)
        .map_err(|e| CoreError::Address(format!("invalid maker equal_address: {e}")))?
        .require_network(network)
        .map_err(|e| CoreError::Address(format!("maker equal_address network mismatch: {e}")))?;
    let licash_address = resp.licash_address()?;

    Ok(MakerContribution {
        maker_id: offer.maker_id.clone(),
        inputs: resp.inputs,
        equal_address,
        licash_address,
        excess_sat: resp.excess_sat,
        fee_sat: resp.fee_sat,
    })
}

pub(super) fn validate_sign_response(
    url: &str,
    expected_round_id: &str,
    base_psbt: &Psbt,
    input_index_by_outpoint: &HashMap<OutPoint, usize>,
    contrib: &MakerContribution,
    resp: SignResponse,
) -> Result<Psbt, CoreError> {
    if resp.round_id != expected_round_id {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "sign response round_id mismatch: expected '{expected_round_id}', got '{}'",
                resp.round_id
            ),
        });
    }

    let partial = psbt_from_base64(&resp.partial_psbt_base64)?;
    if partial.unsigned_tx != base_psbt.unsigned_tx {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: "partial PSBT unsigned_tx does not match round transaction".into(),
        });
    }
    if partial.inputs.len() != base_psbt.inputs.len() {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: "partial PSBT input count mismatch".into(),
        });
    }

    for utxo in &contrib.inputs {
        let op = utxo.to_outpoint()?;
        let Some(&idx) = input_index_by_outpoint.get(&op) else {
            return Err(CoreError::Validation(format!(
                "maker input {op} not found in base PSBT"
            )));
        };
        let psbt_in = &partial.inputs[idx];
        let has_sig = !psbt_in.partial_sigs.is_empty()
            || psbt_in
                .final_script_witness
                .as_ref()
                .is_some_and(|w| !w.is_empty());
        if !has_sig {
            return Err(CoreError::MakerError {
                url: url.to_string(),
                status: None,
                message: format!("maker did not sign input {idx} ({op})"),
            });
        }
    }

    Ok(partial)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn select_coinjoin_taker_inputs_and_fee(
    first_utxo: WalletUtxo,
    remaining_utxos: Vec<WalletUtxo>,
    sum_excess: u64,
    taker_output_sat: u64,
    explicit_miner_fee_sat: u64,
    dynamic_feerate_sat_per_vb: Option<u64>,
    maker_input_count: usize,
    maker_output_spks: &[ScriptBuf],
    taker_equal_spk: &Script,
    taker_change_spk: &Script,
) -> Result<(Vec<WalletUtxo>, u64), CoreError> {
    let mut base_scripts: Vec<&Script> = Vec::with_capacity(maker_output_spks.len() + 1);
    base_scripts.extend(maker_output_spks.iter().map(ScriptBuf::as_script));
    base_scripts.push(taker_equal_spk);

    let mut with_change_scripts: Vec<&Script> = Vec::with_capacity(base_scripts.len() + 1);
    with_change_scripts.extend(base_scripts.iter().copied());
    with_change_scripts.push(taker_change_spk);

    let min_change_sat = DUST_LIMIT_SAT.max(taker_change_spk.minimal_non_dust().to_sat());

    let resolve_fee_for_state = |selected_len: usize,
                                 sum_taker_in: u64|
     -> Result<Option<u64>, CoreError> {
        let available = sum_taker_in.saturating_add(sum_excess);
        match dynamic_feerate_sat_per_vb {
            None => {
                let required = taker_output_sat
                    .checked_add(explicit_miner_fee_sat)
                    .ok_or_else(|| {
                        CoreError::Validation("taker_output_sat + miner_fee_sat overflow".into())
                    })?;
                if available >= required {
                    Ok(Some(explicit_miner_fee_sat))
                } else {
                    Ok(None)
                }
            }
            Some(feerate) => {
                let total_inputs = maker_input_count.saturating_add(selected_len);
                let fee_without_change = feerate.saturating_mul(
                    estimate_p2wpkh_tx_vbytes_for_outputs(total_inputs, &base_scripts),
                );
                let fee_with_change = feerate.saturating_mul(
                    estimate_p2wpkh_tx_vbytes_for_outputs(total_inputs, &with_change_scripts),
                );
                let req_with_change =
                    taker_output_sat
                        .checked_add(fee_with_change)
                        .ok_or_else(|| {
                            CoreError::Validation(
                                "taker_output_sat + dynamic miner_fee_sat overflow".into(),
                            )
                        })?;
                if available >= req_with_change {
                    // Either emits a change output at exact `fee_with_change` or absorbs
                    // sub-dust residual into a fee >= `fee_with_change` > `fee_without_change`.
                    return Ok(Some(fee_with_change));
                }
                let req_without_change = taker_output_sat
                    .checked_add(fee_without_change)
                    .ok_or_else(|| {
                        CoreError::Validation(
                            "taker_output_sat + dynamic miner_fee_sat overflow".into(),
                        )
                    })?;
                if available >= req_without_change
                    && available - req_without_change < min_change_sat
                {
                    // Residual is strictly below change dust, so no change output is emitted
                    // and `effective_miner_fee_sat >= fee_without_change`.
                    return Ok(Some(fee_without_change));
                }
                Ok(None)
            }
        }
    };

    let mut selected_taker = vec![first_utxo];
    let mut sum_taker_in = selected_taker[0].amount_sat;
    if let Some(fee) = resolve_fee_for_state(selected_taker.len(), sum_taker_in)? {
        return Ok((selected_taker, fee));
    }

    for utxo in remaining_utxos {
        sum_taker_in = sum_taker_in.saturating_add(utxo.amount_sat);
        selected_taker.push(utxo);
        if let Some(fee) = resolve_fee_for_state(selected_taker.len(), sum_taker_in)? {
            return Ok((selected_taker, fee));
        }
    }

    let final_min_fee = match dynamic_feerate_sat_per_vb {
        None => explicit_miner_fee_sat,
        Some(feerate) => {
            let total_inputs = maker_input_count.saturating_add(selected_taker.len());
            feerate.saturating_mul(estimate_p2wpkh_tx_vbytes_for_outputs(
                total_inputs,
                &with_change_scripts,
            ))
        }
    };
    let required_taker_side = taker_output_sat.saturating_add(final_min_fee);
    Err(CoreError::InsufficientLiquidity(format!(
        "taker inputs ({sum_taker_in} sat) + maker excess ({sum_excess} sat) < required ({required_taker_side} sat)"
    )))
}
