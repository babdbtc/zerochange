//! Transport-agnostic ZeroChange Taker CoinJoin / PayJoin orchestrator over LiCash `tx-lock`s.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

use bitcoin::{Address, OutPoint, Psbt, Transaction, Txid};
use licash_wallet::{Transport, TxLockTerms, Wallet};
use tokio::task::JoinSet;
use uuid::Uuid;
use zerochange_btc::{BitcoinBackend, WalletUtxo};
use zerochange_proto::{
    build_changeless_coinjoin, build_conflict_tx, merge_and_finalize_p2wpkh_psbt,
    psbt_from_base64, psbt_to_base64, AbortRequest, FillRequest, MakerContribution,
    MakerFillResponse, MakerOffer, PodleProof, RoundMode, SignRequest, SignResponse,
    TakerContribution, UtxoRef, DUST_LIMIT_SAT, MAX_MAKERS_PER_ROUND,
};

use crate::transport::{MakerTransport, PeerOffer, RoundSession};
use crate::CoreError;

/// Transport-agnostic configuration for executing a single ZeroChange round as Taker.
#[derive(Debug, Clone)]
pub struct RoundConfig {
    pub hub_url: String,
    pub mode: RoundMode,
    pub equal_sat: u64,
    /// Optional arbitrary recipient output amount in satoshis for [`RoundMode::PayJoin`].
    /// When `None`, defaults to `equal_sat`.
    pub payment_sat: Option<u64>,
    pub miner_fee_sat: u64,
    pub conflict_fee_sat: u64,
    pub min_makers: usize,
    pub lock_expiry_blocks: u32,
    pub min_depth: u32,
    pub min_confirmations: u32,
    pub recipient_address: Option<Address>,
    pub skip_broadcast_for_test: bool,
}

/// Terminal outcome of [`TakerClient::run_round`].
#[derive(Debug, Clone)]
pub enum CoinJoinOutcome {
    Broadcast {
        round_id: String,
        txid: Txid,
        tx: Transaction,
        lock_id: String,
        makers_paid: Vec<(String, u64)>,
        taker_change_sat: Option<u64>,
        effective_miner_fee_sat: u64,
    },
    WithheldForTest {
        round_id: String,
        txid: Txid,
        lock_id: String,
        expiry: u32,
        depth: u32,
    },
    AbortedWithConflict {
        round_id: String,
        lock_id: String,
        conflict_txid: Txid,
        reason: String,
    },
}

/// ZeroChange Taker orchestrator client.
pub struct TakerClient<T: Transport, B: BitcoinBackend> {
    wallet: Arc<Wallet<T>>,
    btc: Arc<B>,
}

impl<T: Transport, B: BitcoinBackend> TakerClient<T, B> {
    /// Creates a new [`TakerClient`] backed by a LiCash [`Wallet`] and [`BitcoinBackend`].
    pub fn new(wallet: Arc<Wallet<T>>, btc: Arc<B>) -> Self {
        Self { wallet, btc }
    }

    /// Executes a complete ZeroChange round (CoinJoin or PayJoin) over any [`MakerTransport`]
    /// (HTTP or Nostr NIP-17): discovers Maker offers, generates PoDLE if supported, fills
    /// concurrently, funds the LiCash `tx-lock`, collects signatures concurrently, and
    /// broadcasts the final transaction (or a conflict refund transaction on post-lock failure).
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

        // 2. List Taker P2WPKH UTXOs and pick the primary UTXO for PoDLE + conflict capability.
        let mut utxos: Vec<WalletUtxo> = self
            .btc
            .list_unspent(config.min_confirmations)
            .await?
            .into_iter()
            .filter(|u| u.script_pubkey.is_p2wpkh())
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
        let podle = match self.btc.secret_key_for_outpoint(first_utxo.outpoint).await? {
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
        let candidates: Vec<PeerOffer<MT::Peer>> = compatible
            .into_iter()
            .take(MAX_MAKERS_PER_ROUND)
            .collect();
        let fill_req = FillRequest {
            round_id: round_id.to_string(),
            mode: config.mode,
            hub: config.hub_url.clone(),
            equal_sat: config.equal_sat,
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
                            valid_fills.push((idx, candidate.peer.clone(), contrib, abort_token));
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

        // Finish selecting Taker inputs now that Makers' excess is known.
        let sum_excess: u64 = filled
            .iter()
            .try_fold(0u64, |acc, (_, m, _)| acc.checked_add(m.excess_sat))
            .ok_or_else(|| CoreError::Validation("maker excess sum overflow".into()))?;
        let taker_output_sat = config.payment_sat.unwrap_or(config.equal_sat);
        let required_taker_side = taker_output_sat
            .checked_add(config.miner_fee_sat)
            .ok_or_else(|| CoreError::Validation("taker_output_sat + miner_fee_sat overflow".into()))?;

        let mut selected_taker = vec![first_utxo];
        let mut sum_taker_in = selected_taker[0].amount_sat;
        for utxo in utxos {
            if sum_taker_in.saturating_add(sum_excess) >= required_taker_side {
                break;
            }
            sum_taker_in = sum_taker_in.saturating_add(utxo.amount_sat);
            selected_taker.push(utxo);
        }

        if sum_taker_in.saturating_add(sum_excess) < required_taker_side {
            abort_makers(
                session,
                &filled_abort_targets,
                round_id,
                "insufficient taker liquidity",
            )
            .await;
            return Err(CoreError::InsufficientLiquidity(format!(
                "taker inputs ({sum_taker_in} sat) + maker excess ({sum_excess} sat) < required ({required_taker_side} sat)"
            )));
        }

        // 5. Build changeless CoinJoin PSBT.
        let taker_equal_address = match &config.recipient_address {
            Some(addr) => addr.clone(),
            None => match self.btc.fresh_address().await {
                Ok(addr) => addr,
                Err(err) => {
                    abort_makers(session, &filled_abort_targets, round_id, "taker address error")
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
            config.miner_fee_sat,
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

        // 6. Refresh hub info and fund the LiCash tx-lock for all Makers atomically.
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
        let terms = TxLockTerms {
            start: None,
            expiry: Some(expiry),
            depth: Some(config.min_depth),
        };

        let (lock, handovers) = match self
            .wallet
            .lock_tx(&config.hub_url, &built.payees, &built.unsigned_tx_bytes, terms)
            .await
        {
            Ok(res) => res,
            Err(err) => {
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

        if handovers.len() != filled.len() {
            let reason = format!(
                "hub returned {} handovers for {} makers",
                handovers.len(),
                filled.len()
            );
            return self
                .abort_with_conflict(
                    session,
                    &filled_abort_targets,
                    round_id,
                    &lock.id,
                    &taker_inputs[0],
                    &taker_change_address,
                    config.conflict_fee_sat,
                    reason,
                )
                .await;
        }

        // 7 & 8. Request signatures from all Makers concurrently, or abort with an on-chain conflict tx.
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
                            if first_sign_failure.is_none() {
                                first_sign_failure = Some(reason);
                            }
                        }
                    }
                }
                Ok((idx, Err(err))) => {
                    let (peer, contrib, _) = &filled[idx];
                    let reason = format!(
                        "maker '{}' ({peer}) failed to sign: {err}",
                        contrib.maker_id
                    );
                    if first_sign_failure.is_none() {
                        first_sign_failure = Some(reason);
                    }
                }
                Err(join_err) => {
                    let reason = format!("maker signing task failed: {join_err}");
                    if first_sign_failure.is_none() {
                        first_sign_failure = Some(reason);
                    }
                }
            }
        }

        if let Some(reason) = first_sign_failure {
            tracing::warn!(%round_id, %reason, "aborting round with conflict tx");
            return self
                .abort_with_conflict(
                    session,
                    &filled_abort_targets,
                    round_id,
                    &lock.id,
                    &taker_inputs[0],
                    &taker_change_address,
                    config.conflict_fee_sat,
                    reason,
                )
                .await;
        }

        let maker_partials: Vec<Psbt> = maker_partials_indexed.into_iter().flatten().collect();

        // 9. Optional withholding test hook (for expiry default-pay testing).
        if config.skip_broadcast_for_test {
            return Ok(CoinJoinOutcome::WithheldForTest {
                round_id: round_id.to_string(),
                txid: built.txid,
                lock_id: lock.id,
                expiry: lock.expiry,
                depth,
            });
        }

        // 10. Sign Taker inputs, merge + finalize all partial PSBTs, and broadcast final tx.
        //     Any post-lock error MUST broadcast the conflict tx so the tx-lock refunds.
        let taker_partial = match self
            .btc
            .sign_psbt_inputs(&built.psbt, &taker_outpoints)
            .await
        {
            Ok(partial) => partial,
            Err(err) => {
                let reason = format!("taker PSBT signing failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting round with conflict tx");
                return self
                    .abort_with_conflict(
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &taker_inputs[0],
                        &taker_change_address,
                        config.conflict_fee_sat,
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
                tracing::warn!(%round_id, %reason, "aborting round with conflict tx");
                return self
                    .abort_with_conflict(
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &taker_inputs[0],
                        &taker_change_address,
                        config.conflict_fee_sat,
                        reason,
                    )
                    .await;
            }
        };

        let txid = match self.btc.broadcast(&final_tx).await {
            Ok(txid) => txid,
            Err(err) => {
                let reason = format!("coinjoin broadcast failed: {err}");
                tracing::warn!(%round_id, %reason, "aborting round with conflict tx");
                return self
                    .abort_with_conflict(
                        session,
                        &filled_abort_targets,
                        round_id,
                        &lock.id,
                        &taker_inputs[0],
                        &taker_change_address,
                        config.conflict_fee_sat,
                        reason,
                    )
                    .await;
            }
        };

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

    async fn broadcast_conflict_tx(
        &self,
        conflict_input: &UtxoRef,
        refund_address: &Address,
        conflict_fee_sat: u64,
    ) -> Result<Txid, CoreError> {
        let conflict_outpoint = conflict_input.to_outpoint()?;
        let conflict_psbt = build_conflict_tx(conflict_input, refund_address, conflict_fee_sat)?;
        let signed_conflict = self
            .btc
            .sign_psbt_inputs(&conflict_psbt, &[conflict_outpoint])
            .await?;
        let conflict_tx = merge_and_finalize_p2wpkh_psbt(&conflict_psbt, &[signed_conflict])?;
        Ok(self.btc.broadcast(&conflict_tx).await?)
    }

    #[allow(clippy::too_many_arguments)]
    async fn abort_with_conflict<S: RoundSession + 'static>(
        &self,
        session: &Arc<S>,
        makers: &[(S::Peer, String)],
        round_id: &str,
        lock_id: &str,
        conflict_input: &UtxoRef,
        refund_address: &Address,
        conflict_fee_sat: u64,
        reason: String,
    ) -> Result<CoinJoinOutcome, CoreError> {
        abort_makers(session, makers, round_id, &reason).await;

        let conflict_txid = self
            .broadcast_conflict_tx(conflict_input, refund_address, conflict_fee_sat)
            .await?;

        Ok(CoinJoinOutcome::AbortedWithConflict {
            round_id: round_id.to_string(),
            lock_id: lock_id.to_string(),
            conflict_txid,
            reason,
        })
    }
}

async fn abort_makers<S: RoundSession + 'static>(
    session: &Arc<S>,
    makers: &[(S::Peer, String)],
    round_id: &str,
    reason: &str,
) {
    let mut join_set = JoinSet::new();
    for (peer, abort_token) in makers {
        let session = Arc::clone(session);
        let peer = peer.clone();
        let req = AbortRequest {
            round_id: round_id.to_string(),
            abort_token: abort_token.clone(),
            reason: reason.to_string(),
        };
        join_set.spawn(async move {
            if let Err(err) = session.abort(&peer, &req).await {
                tracing::debug!(maker = %peer, round_id = %req.round_id, %err, "best-effort abort request failed");
            }
        });
    }
    while join_set.join_next().await.is_some() {}
}

fn wallet_utxo_to_ref(utxo: &WalletUtxo) -> UtxoRef {
    UtxoRef {
        txid: utxo.outpoint.txid.to_string(),
        vout: utxo.outpoint.vout,
        amount_sat: utxo.amount_sat,
        script_pubkey_hex: hex::encode(utxo.script_pubkey.as_bytes()),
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

fn validate_sign_response(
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
