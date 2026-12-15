//! Taker Bidirectional Zero-Change PayJoin (`ChangeSweep` and `TopUp`) orchestration and selection.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{Address, OutPoint, Script, ScriptBuf, Transaction};
use licash_wallet::{LockState, Msat, Transport, TxExpected, TxHandover, TxLockTerms};
use uuid::Uuid;
use zerochange_btc::{BitcoinBackend, BtcError, WalletUtxo};
use zerochange_proto::{
    build_zero_change_payjoin, estimate_p2wpkh_tx_vbytes, estimate_p2wpkh_tx_vbytes_for_outputs,
    merge_and_finalize_p2wpkh_psbt, psbt_to_base64, verify_finalized_p2wpkh_tx, FillRequest,
    MakerContribution, MakerFillResponse, MakerOffer, PayJoinDirection, PodleProof, RoundMode,
    SignRequest, SweepFinalizeRequest, SweepLockRequest, UtxoRef, DUST_LIMIT_SAT,
};

use crate::transport::{MakerTransport, PeerOffer, RoundSession};
use crate::tx_util::{find_tx_lock_in_wallet, is_tx_already_known_error};
use crate::CoreError;

use super::coinjoin::validate_sign_response;
use super::store::{NewIncomingSweep, NewTakerRound};
use super::{
    abort_makers, wallet_utxo_to_ref, CoinJoinOutcome, PayJoinConfig, PayJoinDirectionPreference,
    PayJoinOutcome, TakerClient,
};

impl<T: Transport, B: BitcoinBackend> TakerClient<T, B> {
    /// Executes a Bidirectional Zero-Change PayJoin (`Auto`, `ChangeSweep`, or `TopUp`) over any
    /// [`MakerTransport`] (HTTP or Nostr NIP-17) with strictly 2 outputs (recipient payment +
    /// Maker output) and zero on-chain change for both parties.
    pub async fn run_payjoin<MT: MakerTransport>(
        &self,
        transport: &MT,
        config: &PayJoinConfig,
    ) -> Result<PayJoinOutcome, CoreError> {
        if config.payment_sat < DUST_LIMIT_SAT {
            return Err(CoreError::Validation(format!(
                "payment_sat ({}) is below dust limit ({DUST_LIMIT_SAT})",
                config.payment_sat
            )));
        }
        if config.lock_expiry_blocks < 2 {
            return Err(CoreError::Validation(format!(
                "lock_expiry_blocks ({}) must be >= 2 for a non-empty conflict-sighting window",
                config.lock_expiry_blocks
            )));
        }
        let network = self.btc.network();
        if !config
            .recipient_address
            .as_unchecked()
            .is_valid_for_network(network)
        {
            return Err(CoreError::Address(format!(
                "recipient_address '{}' is not valid for network {network}",
                config.recipient_address
            )));
        }
        let recipient_spk = config.recipient_address.script_pubkey();
        if let Some(explicit_miner_fee) = config.miner_fee_sat {
            let min_miner_fee = payjoin_tx_vbytes(1, recipient_spk.as_script());
            if explicit_miner_fee < min_miner_fee {
                return Err(CoreError::Validation(format!(
                    "miner_fee_sat ({explicit_miner_fee}) is below 1 sat/vB minimum ({min_miner_fee} sat)"
                )));
            }
        }
        if let Some(explicit_conflict_fee) = config.conflict_fee_sat {
            let min_conflict_fee = estimate_p2wpkh_tx_vbytes(1, 1);
            if explicit_conflict_fee < min_conflict_fee {
                return Err(CoreError::Validation(format!(
                    "conflict_fee_sat ({explicit_conflict_fee}) is below 1 sat/vB minimum ({min_conflict_fee} sat)"
                )));
            }
        }

        let session = Arc::new(transport.start_session().await?);
        let outcome = self
            .run_payjoin_with_session(transport, &session, config)
            .await;
        session.close().await;
        outcome
    }

    async fn run_payjoin_with_session<MT: MakerTransport>(
        &self,
        transport: &MT,
        session: &Arc<MT::Session>,
        config: &PayJoinConfig,
    ) -> Result<PayJoinOutcome, CoreError> {
        let target_hub = config.hub_url.trim_end_matches('/');
        let network_name = self.wallet.network().name();
        let recipient_spk = config.recipient_address.script_pubkey();

        // 1. Discover Maker offers matching normalized hub URL and Bitcoin network.
        let offers: Vec<PeerOffer<MT::Peer>> = transport
            .discover_offers(Some(&config.hub_url), Some(network_name))
            .await?
            .into_iter()
            .filter(|entry| {
                entry.offer.hub.trim_end_matches('/') == target_hub
                    && entry.offer.network.eq_ignore_ascii_case(network_name)
            })
            .collect();

        // 2. List spendable Taker P2WPKH UTXOs (excluding conflict inputs pinned to active rounds).
        let active_conflict_inputs: HashSet<OutPoint> =
            self.lock_store()?.active_conflict_inputs()?;
        let utxos: Vec<WalletUtxo> = self
            .btc
            .list_unspent(config.min_confirmations)
            .await?
            .into_iter()
            .filter(|u| {
                u.script_pubkey.is_p2wpkh() && !active_conflict_inputs.contains(&u.outpoint)
            })
            .collect();
        if utxos.is_empty() {
            return Err(CoreError::InsufficientLiquidity(
                "no spendable taker P2WPKH UTXOs available".into(),
            ));
        }

        // 3. Query dynamic feerates when miner_fee_sat or conflict_fee_sat is omitted.
        let payjoin_feerate = match config.miner_fee_sat {
            Some(_) => 0,
            None => self.btc.estimate_feerate_sat_per_vb(3).await?.max(1),
        };
        let conflict_fee_sat = match config.conflict_fee_sat {
            Some(fee) => fee,
            None => {
                let conflict_feerate = self.btc.estimate_feerate_sat_per_vb(2).await?.max(1);
                conflict_feerate.saturating_mul(estimate_p2wpkh_tx_vbytes(1, 1))
            }
        };

        // 4. Select UTXOs and resolve PayJoin direction + compatible Makers.
        let available_ecash_sat = self.available_hub_ecash_sat(target_hub);
        let plan = select_payjoin_plan(
            config.direction,
            config.payment_sat,
            config.miner_fee_sat,
            payjoin_feerate,
            conflict_fee_sat,
            available_ecash_sat,
            recipient_spk.as_script(),
            config.lock_expiry_blocks,
            config.min_depth,
            &utxos,
            &offers,
        )?;

        match plan {
            SelectedPayJoinPlan::ChangeSweep(candidate) => {
                validate_explicit_payjoin_miner_fee(
                    config.miner_fee_sat,
                    candidate.taker_utxos.len(),
                    recipient_spk.as_script(),
                )?;
                match self.execute_change_sweep(session, config, candidate).await {
                    Ok(outcome) => Ok(outcome),
                    Err(ChangeSweepError::AfterSigning(err)) => Err(err),
                    Err(ChangeSweepError::BeforeSigning(sweep_err)) => {
                        if config.direction == PayJoinDirectionPreference::Auto {
                            if let Some(selection) = select_top_up_candidate(
                                config.payment_sat,
                                config.miner_fee_sat,
                                payjoin_feerate,
                                conflict_fee_sat,
                                available_ecash_sat,
                                recipient_spk.as_script(),
                                config.lock_expiry_blocks,
                                &utxos,
                                &offers,
                            )
                            .filter(|s| !s.candidate.makers.is_empty())
                            {
                                validate_explicit_payjoin_miner_fee(
                                    config.miner_fee_sat,
                                    selection.candidate.taker_utxos.len(),
                                    recipient_spk.as_script(),
                                )?;
                                tracing::warn!(
                                    %sweep_err,
                                    "change_sweep failed before signing in Auto mode; falling back to top_up"
                                );
                                return self
                                    .execute_top_up(
                                        session,
                                        config,
                                        conflict_fee_sat,
                                        selection.candidate,
                                    )
                                    .await;
                            }
                        }
                        Err(sweep_err)
                    }
                }
            }
            SelectedPayJoinPlan::TopUp(candidate) => {
                validate_explicit_payjoin_miner_fee(
                    config.miner_fee_sat,
                    candidate.taker_utxos.len(),
                    recipient_spk.as_script(),
                )?;
                self.execute_top_up(session, config, conflict_fee_sat, candidate)
                    .await
            }
        }
    }

    fn available_hub_ecash_sat(&self, target_hub: &str) -> u64 {
        match self.wallet.balance() {
            Ok(balances) => balances
                .into_iter()
                .filter(|entry| entry.hub.trim_end_matches('/') == target_hub)
                .fold(0u64, |acc, entry| {
                    acc.saturating_add(entry.available.sat_floor())
                }),
            Err(err) => {
                tracing::warn!(
                    %err,
                    "failed to query taker LiCash wallet balance for TopUp selection"
                );
                0
            }
        }
    }

    async fn execute_change_sweep<S: RoundSession + 'static>(
        &self,
        session: &Arc<S>,
        config: &PayJoinConfig,
        mut candidate: PayJoinCandidate<S::Peer>,
    ) -> Result<PayJoinOutcome, ChangeSweepError> {
        let primary_outpoint = candidate.taker_utxos[0].outpoint;
        // Pre-generate per-maker (round_id, PoDLE) pairs and immediately drop the zeroizing
        // secret key so it never lives in the async state machine across `.await` points.
        let maker_attempts: Vec<(PeerOffer<S::Peer>, String, Option<PodleProof>)> = {
            let sk_opt = self
                .btc
                .secret_key_for_outpoint(primary_outpoint)
                .await
                .map_err(|e| ChangeSweepError::BeforeSigning(e.into()))?;
            if sk_opt.is_none() {
                candidate.makers.retain(|entry| !entry.offer.require_podle);
                if candidate.makers.is_empty() {
                    return Err(ChangeSweepError::BeforeSigning(CoreError::Validation(format!(
                        "Bitcoin wallet cannot export secret keys for PoDLE (outpoint {primary_outpoint}), and no compatible change_sweep makers accept --no-podle"
                    ))));
                }
            }
            let mut attempts = Vec::with_capacity(candidate.makers.len());
            for maker in candidate.makers {
                let round_id = Uuid::new_v4().to_string();
                let podle = sk_opt
                    .as_ref()
                    .map(|sk| PodleProof::create(sk, primary_outpoint, &round_id))
                    .transpose()
                    .map_err(|e| ChangeSweepError::BeforeSigning(e.into()))?;
                attempts.push((maker, round_id, podle));
            }
            attempts
        };

        let taker_outpoints: Vec<OutPoint> =
            candidate.taker_utxos.iter().map(|u| u.outpoint).collect();
        let mut taker_owned_outpoints: HashSet<OutPoint> = self
            .btc
            .list_unspent(0)
            .await
            .map_err(|e| ChangeSweepError::BeforeSigning(e.into()))?
            .into_iter()
            .map(|u| u.outpoint)
            .collect();
        taker_owned_outpoints.extend(taker_outpoints.iter().copied());

        let taker_refs: Vec<UtxoRef> = candidate
            .taker_utxos
            .iter()
            .map(wallet_utxo_to_ref)
            .collect();
        let taker_licash_addr = self.wallet.address();
        let taker_licash_address_hex = hex::encode(taker_licash_addr.to_bytes());
        let network = self.btc.network();
        let target_hub = config.hub_url.trim_end_matches('/');

        let mut last_err: Option<CoreError> = None;

        for (maker, round_id, podle) in maker_attempts {
            let peer = maker.peer;
            let peer_label = peer.to_string();
            let offer = maker.offer;

            let fill_req = FillRequest {
                round_id: round_id.clone(),
                mode: RoundMode::ChangeSweep,
                hub: config.hub_url.clone(),
                equal_sat: candidate.delta_sat,
                target_delta_sat: Some(candidate.delta_sat),
                podle,
            };

            let fill = match session.fill(&peer, &fill_req).await {
                Ok(resp) => resp,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "change_sweep fill request failed; trying next maker"
                    );
                    last_err = Some(err);
                    continue;
                }
            };
            let abort_token = fill.abort_token.clone();
            let abort_target = [(peer.clone(), abort_token)];

            let maker_out_addr = match validate_sweep_fill_response(
                &peer_label,
                &round_id,
                candidate.delta_sat,
                &offer,
                &fill,
                network,
            ) {
                Ok(addr) => addr,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "rejecting invalid change_sweep fill response"
                    );
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "invalid sweep fill response",
                    )
                    .await;
                    last_err = Some(err);
                    continue;
                }
            };

            if let Err(err) = self
                .verify_maker_inputs_onchain(&peer_label, &fill.inputs, &taker_owned_outpoints)
                .await
            {
                tracing::warn!(
                    maker = %peer_label,
                    %round_id,
                    %err,
                    "rejecting change_sweep fill with unverified on-chain maker inputs"
                );
                abort_makers(session, &abort_target, &round_id, "unverified maker inputs").await;
                last_err = Some(err);
                continue;
            }

            let built = match build_zero_change_payjoin(
                PayJoinDirection::ChangeSweep,
                config.payment_sat,
                candidate.miner_fee_sat,
                &taker_refs,
                &config.recipient_address,
                &fill.inputs,
                &maker_out_addr,
                taker_licash_addr,
                fill.fee_sat,
            ) {
                Ok(b) => b,
                Err(err) => {
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "failed to build sweep PSBT",
                    )
                    .await;
                    last_err = Some(err.into());
                    continue;
                }
            };

            let hub_info = match self.wallet.hub_info(&config.hub_url).await {
                Ok(info) => info,
                Err(err) => {
                    abort_makers(session, &abort_target, &round_id, "hub info unavailable").await;
                    return Err(ChangeSweepError::BeforeSigning(err.into()));
                }
            };
            let Some(locks) = hub_info.locks.as_ref() else {
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "hub does not support locks",
                )
                .await;
                return Err(ChangeSweepError::BeforeSigning(CoreError::Validation(
                    format!(
                        "hub '{}' does not advertise chain lock terms",
                        config.hub_url
                    ),
                )));
            };

            let depth = config.min_depth.max(offer.min_depth).max(locks.tx_depth());
            let requested_expiry = locks
                .height
                .saturating_add(config.lock_expiry_blocks.min(offer.max_expiry_blocks));
            let latest_expiry = match locks.latest_expiry(depth) {
                Ok(max) => max,
                Err(p) => {
                    abort_makers(session, &abort_target, &round_id, "invalid hub lock terms").await;
                    return Err(ChangeSweepError::BeforeSigning(CoreError::Validation(
                        format!(
                            "hub '{}' advertised invalid lock terms: {p}",
                            config.hub_url
                        ),
                    )));
                }
            };
            let expiry = requested_expiry.min(latest_expiry);
            if expiry < locks.height.saturating_add(2) {
                let err = CoreError::Validation(format!(
                    "change_sweep expiry ({expiry}) leaves < 2 blocks above hub height ({}) for depth {depth}",
                    locks.height
                ));
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "insufficient lock window",
                )
                .await;
                last_err = Some(err);
                continue;
            }

            let lock_req = SweepLockRequest {
                round_id: round_id.clone(),
                psbt_base64: psbt_to_base64(&built.psbt),
                taker_licash_address_hex: taker_licash_address_hex.clone(),
                min_depth: depth,
                expiry,
            };

            let lock_resp = match session.sweep_lock(&peer, &lock_req).await {
                Ok(resp) => resp,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "change_sweep sweep_lock failed; trying next maker"
                    );
                    abort_makers(session, &abort_target, &round_id, "sweep_lock failed").await;
                    last_err = Some(err);
                    continue;
                }
            };

            if lock_resp.round_id != round_id {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "sweep_lock round_id mismatch: expected '{round_id}', got '{}'",
                        lock_resp.round_id
                    ),
                };
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "invalid sweep_lock round_id",
                )
                .await;
                last_err = Some(err);
                continue;
            }
            if lock_resp.min_depth != depth {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "sweep_lock min_depth ({}) != requested ({depth})",
                        lock_resp.min_depth
                    ),
                };
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "invalid sweep_lock min_depth",
                )
                .await;
                last_err = Some(err);
                continue;
            }
            if lock_resp.expiry > expiry {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "sweep_lock expiry ({}) > requested ({expiry})",
                        lock_resp.expiry
                    ),
                };
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "invalid sweep_lock expiry",
                )
                .await;
                last_err = Some(err);
                continue;
            }
            let handover_bytes = match hex::decode(&lock_resp.tx_handover_hex) {
                Ok(bytes) => bytes,
                Err(err) => {
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "invalid sweep_lock tx_handover_hex",
                    )
                    .await;
                    last_err = Some(err.into());
                    continue;
                }
            };

            // Prevent cross-hub TxHandover substitution BEFORE calling `accept_tx_lock`.
            let handed = match TxHandover::from_bytes(&handover_bytes) {
                Ok(h) => h,
                Err(err) => {
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "invalid sweep_lock tx_handover",
                    )
                    .await;
                    last_err = Some(CoreError::MakerError {
                        url: peer_label.clone(),
                        status: None,
                        message: format!("invalid sweep_lock TxHandover bytes: {err}"),
                    });
                    continue;
                }
            };
            if handed.hub.trim_end_matches('/') != target_hub {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "sweep_lock handover hub mismatch: expected '{target_hub}', got '{}'",
                        handed.hub.trim_end_matches('/')
                    ),
                };
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "sweep_lock handover hub mismatch",
                )
                .await;
                last_err = Some(err);
                continue;
            }

            let payout_msat = Msat::from_sat(built.payout_sat).ok_or_else(|| {
                ChangeSweepError::BeforeSigning(CoreError::Validation(
                    "change_sweep payout exceeds Msat range".into(),
                ))
            })?;
            let expected = TxExpected {
                txid: built.txid_bytes,
                amount: payout_msat,
                min_depth: depth,
                latest_expiry: lock_resp.expiry,
            };

            let owed = match self.wallet.accept_tx_lock(&handover_bytes, &expected).await {
                Ok(owed) => owed,
                Err(err) => {
                    let is_local = is_local_accept_tx_lock_error(&err);
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        is_local_error = is_local,
                        %err,
                        "taker rejected Maker's change_sweep tx-lock handover"
                    );
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "tx-lock handover rejected",
                    )
                    .await;
                    if is_local {
                        // Local wallet / contract / hub error will fail for every Maker on this
                        // hub; stop immediately instead of griefing remaining Makers.
                        return Err(ChangeSweepError::BeforeSigning(err.into()));
                    }
                    last_err = Some(err.into());
                    continue;
                }
            };

            if owed.hub.trim_end_matches('/') != target_hub {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "accepted tx-lock hub mismatch: expected '{target_hub}', got '{}'",
                        owed.hub.trim_end_matches('/')
                    ),
                };
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "accepted tx-lock hub mismatch",
                )
                .await;
                last_err = Some(err);
                continue;
            }
            if owed.depth != depth {
                let err = CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!(
                        "accepted tx-lock depth mismatch: expected {depth}, got {}",
                        owed.depth
                    ),
                };
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "accepted tx-lock depth mismatch",
                )
                .await;
                last_err = Some(err);
                continue;
            }

            if self.skip_sweep_finalize_for_test.load(Ordering::SeqCst) {
                return Err(ChangeSweepError::AfterSigning(CoreError::Other(
                    "sweep finalize skipped for test".into(),
                )));
            }

            let taker_partial = self
                .btc
                .sign_psbt_inputs(&built.psbt, &taker_outpoints)
                .await
                .map_err(|e| ChangeSweepError::BeforeSigning(e.into()))?;

            // Persist the incoming sweep in `signing` state BEFORE transmitting our partial
            // signatures to the Maker so a crash/timeout mid-`sweep_finalize` keeps these UTXOs
            // reserved until the owed tx-lock settles.
            self.lock_store()
                .map_err(ChangeSweepError::AfterSigning)?
                .insert_incoming_sweep(&NewIncomingSweep {
                    round_id: &round_id,
                    hub_url: &config.hub_url,
                    txid: built.txid,
                    lock_id: &owed.id,
                    spent_outpoints: &taker_outpoints,
                })
                .map_err(ChangeSweepError::BeforeSigning)?;

            let fin_req = SweepFinalizeRequest {
                round_id: round_id.clone(),
                partial_psbt_base64: psbt_to_base64(&taker_partial),
            };
            let fin_resp = session
                .sweep_finalize(&peer, &fin_req)
                .await
                .map_err(ChangeSweepError::AfterSigning)?;

            if fin_resp.round_id != round_id {
                return Err(ChangeSweepError::AfterSigning(CoreError::MakerError {
                    url: peer_label,
                    status: None,
                    message: format!(
                        "sweep_finalize round_id mismatch: expected '{round_id}', got '{}'",
                        fin_resp.round_id
                    ),
                }));
            }
            let final_tx: Transaction = deserialize_hex(&fin_resp.tx_hex).map_err(|e| {
                ChangeSweepError::AfterSigning(CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!("invalid sweep_finalize tx_hex: {e}"),
                })
            })?;
            let actual_txid = final_tx.compute_txid();
            if actual_txid != built.txid || fin_resp.txid != built.txid.to_string() {
                return Err(ChangeSweepError::AfterSigning(CoreError::MakerError {
                    url: peer_label,
                    status: None,
                    message: format!(
                        "sweep_finalize txid mismatch: expected {}, got response '{}' / tx '{}'",
                        built.txid, fin_resp.txid, actual_txid
                    ),
                }));
            }
            verify_finalized_p2wpkh_tx(&final_tx, &built.psbt).map_err(|e| {
                ChangeSweepError::AfterSigning(CoreError::MakerError {
                    url: peer_label.clone(),
                    status: None,
                    message: format!("invalid finalized sweep transaction: {e}"),
                })
            })?;

            // Best-effort local broadcast so Taker never relies solely on Maker propagation, while
            // still rejecting consensus/signature failures.
            match self.btc.broadcast(&final_tx).await {
                Ok(_) => {}
                Err(err) => {
                    let already_broadcast = if is_tx_already_known_error(&err) {
                        true
                    } else if matches!(&err, BtcError::DoubleSpend(_)) {
                        self.btc
                            .get_txout(taker_outpoints[0])
                            .await
                            .map_err(|e| ChangeSweepError::AfterSigning(e.into()))?
                            .is_none()
                    } else {
                        false
                    };
                    if already_broadcast {
                        tracing::debug!(
                            %round_id,
                            txid = %built.txid,
                            %err,
                            "change_sweep final_tx already present in mempool or chain"
                        );
                    } else {
                        return Err(ChangeSweepError::AfterSigning(err.into()));
                    }
                }
            }

            self.lock_store()
                .map_err(ChangeSweepError::AfterSigning)?
                .mark_incoming_sweep_broadcast(&round_id)
                .map_err(ChangeSweepError::AfterSigning)?;

            tracing::info!(
                %round_id,
                txid = %built.txid,
                lock_id = %owed.id,
                maker_id = %offer.maker_id,
                payment_sat = config.payment_sat,
                delta_sat = candidate.delta_sat,
                offchain_payout_sat = built.payout_sat,
                miner_fee_sat = candidate.miner_fee_sat,
                "ZeroChange ChangeSweep PayJoin broadcast"
            );

            return Ok(PayJoinOutcome {
                round_id,
                direction: PayJoinDirection::ChangeSweep,
                txid: built.txid,
                tx_hex: fin_resp.tx_hex,
                lock_id: owed.id,
                lock_expiry: lock_resp.expiry,
                payment_sat: config.payment_sat,
                delta_sat: candidate.delta_sat,
                maker_fee_sat: fill.fee_sat,
                offchain_payout_sat: built.payout_sat,
                miner_fee_sat: candidate.miner_fee_sat,
                maker_id: offer.maker_id,
                maker_output_sat: built.maker_output_sat,
            });
        }

        Err(ChangeSweepError::BeforeSigning(last_err.unwrap_or(
            CoreError::InsufficientMakers {
                found: 0,
                required: 1,
            },
        )))
    }

    async fn execute_top_up<S: RoundSession + 'static>(
        &self,
        session: &Arc<S>,
        config: &PayJoinConfig,
        conflict_fee_sat: u64,
        mut candidate: PayJoinCandidate<S::Peer>,
    ) -> Result<PayJoinOutcome, CoreError> {
        let primary_outpoint = candidate.taker_utxos[0].outpoint;
        // Pre-generate per-maker (round_id, PoDLE) pairs and immediately drop the zeroizing
        // secret key so it never lives in the async state machine across `.await` points.
        let maker_attempts: Vec<(PeerOffer<S::Peer>, String, Option<PodleProof>)> = {
            let sk_opt = self.btc.secret_key_for_outpoint(primary_outpoint).await?;
            if sk_opt.is_none() {
                candidate.makers.retain(|entry| !entry.offer.require_podle);
                if candidate.makers.is_empty() {
                    return Err(CoreError::Validation(format!(
                        "Bitcoin wallet cannot export secret keys for PoDLE (outpoint {primary_outpoint}), and no compatible pay_join makers accept --no-podle"
                    )));
                }
            }
            let mut attempts = Vec::with_capacity(candidate.makers.len());
            for maker in candidate.makers {
                let round_id = Uuid::new_v4().to_string();
                let podle = sk_opt
                    .as_ref()
                    .map(|sk| PodleProof::create(sk, primary_outpoint, &round_id))
                    .transpose()?;
                attempts.push((maker, round_id, podle));
            }
            attempts
        };

        let taker_outpoints: Vec<OutPoint> =
            candidate.taker_utxos.iter().map(|u| u.outpoint).collect();
        let mut taker_owned_outpoints: HashSet<OutPoint> = self
            .btc
            .list_unspent(0)
            .await?
            .into_iter()
            .map(|u| u.outpoint)
            .collect();
        taker_owned_outpoints.extend(taker_outpoints.iter().copied());

        let taker_refs: Vec<UtxoRef> = candidate
            .taker_utxos
            .iter()
            .map(wallet_utxo_to_ref)
            .collect();
        let network = self.btc.network();

        let mut last_err: Option<CoreError> = None;
        let mut cached_conflict_refund_addr: Option<Address> = None;

        for (maker, round_id, podle) in maker_attempts {
            let peer = maker.peer;
            let peer_label = peer.to_string();
            let offer = maker.offer;

            let fill_req = FillRequest {
                round_id: round_id.clone(),
                mode: RoundMode::PayJoin,
                hub: config.hub_url.clone(),
                equal_sat: candidate.delta_sat,
                target_delta_sat: Some(candidate.delta_sat),
                podle,
            };

            let fill = match session.fill(&peer, &fill_req).await {
                Ok(resp) => resp,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "top_up fill request failed; trying next maker"
                    );
                    last_err = Some(err);
                    continue;
                }
            };
            let abort_token = fill.abort_token.clone();
            let abort_target = [(peer.clone(), abort_token.clone())];

            let contrib = match validate_topup_fill_response(
                &peer_label,
                &round_id,
                candidate.delta_sat,
                &offer,
                fill,
                network,
            ) {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!(
                        maker = %peer_label,
                        %round_id,
                        %err,
                        "rejecting invalid top_up fill response"
                    );
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "invalid top_up fill response",
                    )
                    .await;
                    last_err = Some(err);
                    continue;
                }
            };

            if let Err(err) = self
                .verify_maker_inputs_onchain(&peer_label, &contrib.inputs, &taker_owned_outpoints)
                .await
            {
                tracing::warn!(
                    maker = %peer_label,
                    %round_id,
                    %err,
                    "rejecting top_up fill with unverified on-chain maker inputs"
                );
                abort_makers(session, &abort_target, &round_id, "unverified maker inputs").await;
                last_err = Some(err);
                continue;
            }

            let built = match build_zero_change_payjoin(
                PayJoinDirection::TopUp,
                config.payment_sat,
                candidate.miner_fee_sat,
                &taker_refs,
                &config.recipient_address,
                &contrib.inputs,
                &contrib.equal_address,
                contrib.licash_address,
                contrib.fee_sat,
            ) {
                Ok(b) => b,
                Err(err) => {
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "failed to build top_up PSBT",
                    )
                    .await;
                    last_err = Some(err.into());
                    continue;
                }
            };

            let conflict_refund_addr = match cached_conflict_refund_addr.clone() {
                Some(addr) => addr,
                None => match self.btc.fresh_address().await {
                    Ok(addr) => {
                        cached_conflict_refund_addr = Some(addr.clone());
                        addr
                    }
                    Err(err) => {
                        abort_makers(
                            session,
                            &abort_target,
                            &round_id,
                            "taker conflict refund address error",
                        )
                        .await;
                        return Err(err.into());
                    }
                },
            };
            let conflict_tx = match self
                .build_and_sign_conflict_tx(&taker_refs[0], &conflict_refund_addr, conflict_fee_sat)
                .await
            {
                Ok(tx) => tx,
                Err(err) => {
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "failed to pre-sign conflict tx",
                    )
                    .await;
                    return Err(err);
                }
            };
            let conflict_txid = conflict_tx.compute_txid();
            let conflict_tx_hex = serialize_hex(&conflict_tx);

            let hub_info = match self.wallet.hub_info(&config.hub_url).await {
                Ok(info) => info,
                Err(err) => {
                    abort_makers(session, &abort_target, &round_id, "hub info unavailable").await;
                    return Err(err.into());
                }
            };
            let Some(locks) = hub_info.locks.as_ref() else {
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "hub does not support locks",
                )
                .await;
                return Err(CoreError::Validation(format!(
                    "hub '{}' does not advertise chain lock terms",
                    config.hub_url
                )));
            };

            let depth = config.min_depth.max(offer.min_depth).max(locks.tx_depth());
            // Never allow an untrusted Maker to shrink Taker's conflict-sighting window below
            // `config.lock_expiry_blocks`.
            let expiry = locks.height.saturating_add(config.lock_expiry_blocks);
            let latest_expiry = match locks.latest_expiry(depth) {
                Ok(max) => max,
                Err(p) => {
                    abort_makers(session, &abort_target, &round_id, "invalid hub lock terms").await;
                    return Err(CoreError::Validation(format!(
                        "hub '{}' advertised invalid lock terms: {p}",
                        config.hub_url
                    )));
                }
            };
            if expiry > latest_expiry {
                let err = CoreError::Validation(format!(
                    "computed top_up lock expiry ({expiry}) exceeds hub latest_expiry ({latest_expiry}) for depth {depth}"
                ));
                abort_makers(
                    session,
                    &abort_target,
                    &round_id,
                    "lock expiry exceeds hub latest_expiry",
                )
                .await;
                last_err = Some(err);
                continue;
            }
            let terms = TxLockTerms {
                start: None,
                expiry: Some(expiry),
                depth: Some(depth),
            };

            // Persist the round in `Locking` state with the pre-signed conflict tx BEFORE calling
            // `Wallet::lock_tx` so even a crash mid-`lock_tx` is recoverable without keys.
            let persist_res = self.lock_store()?.insert_locking_round(&NewTakerRound {
                round_id: &round_id,
                hub_url: &config.hub_url,
                mode: RoundMode::PayJoin,
                equal_sat: built.maker_output_sat,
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
                    &abort_target,
                    &round_id,
                    "failed to persist taker recovery state",
                )
                .await;
                return Err(err);
            }

            let (lock, handovers) = match self
                .wallet
                .lock_tx(
                    &config.hub_url,
                    &[built.payee],
                    &built.unsigned_tx_bytes,
                    terms,
                )
                .await
            {
                Ok(res) => res,
                Err(err) => {
                    let err_msg = err.to_string();
                    match find_tx_lock_in_wallet(&self.wallet, built.txid) {
                        Ok(Some(existing)) => {
                            if let Ok(store) = self.lock_store() {
                                let _ =
                                    store.set_lock_info(&round_id, &existing.id, existing.expiry);
                                if matches!(existing.state, LockState::Abandoned(_)) {
                                    let _ = store.mark_abandoned(&round_id, &err_msg);
                                } else {
                                    let _ = store.record_error(&round_id, &err_msg);
                                    tracing::error!(
                                        %round_id,
                                        lock_id = %existing.id,
                                        state = ?existing.state,
                                        %err,
                                        "top_up lock_tx returned error after recording lock in wallet; run `recover` to settle or conflict-refund"
                                    );
                                }
                            }
                        }
                        Ok(None) => {
                            if let Ok(store) = self.lock_store() {
                                let _ = store.mark_abandoned(&round_id, &err_msg);
                            }
                        }
                        Err(wallet_err) => {
                            tracing::error!(
                                %round_id,
                                %err,
                                %wallet_err,
                                "top_up lock_tx failed and wallet lock lookup failed; preserving Locking state for recovery"
                            );
                            if let Ok(store) = self.lock_store() {
                                let _ = store.record_error(&round_id, &err_msg);
                            }
                        }
                    }
                    abort_makers(
                        session,
                        &abort_target,
                        &round_id,
                        "failed to create licash tx-lock",
                    )
                    .await;
                    return Err(err.into());
                }
            };

            // Immediately persist `lock_id` and transition to `Locked`.
            self.lock_store()?
                .mark_locked(&round_id, &lock.id, lock.expiry)?;

            // From here on, ANY failure MUST broadcast the pre-signed conflict transaction so
            // the certified LiCash `tx-lock` refunds cleanly.
            if handovers.len() != 1 {
                let reason = format!(
                    "hub returned {} handovers for single top_up maker",
                    handovers.len()
                );
                return Err(self
                    .abort_payjoin_with_conflict(
                        session,
                        &abort_target[0],
                        &round_id,
                        &lock.id,
                        &conflict_tx,
                        reason,
                    )
                    .await);
            }

            let sign_req = SignRequest {
                round_id: round_id.clone(),
                psbt_base64: psbt_to_base64(&built.psbt),
                tx_handover_hex: hex::encode(handovers[0].to_bytes()),
                min_depth: depth,
                expiry: lock.expiry,
            };

            let sign_resp = match session.sign(&peer, &sign_req).await {
                Ok(resp) => resp,
                Err(err) => {
                    let reason = format!(
                        "maker '{}' ({peer_label}) failed to sign: {err}",
                        contrib.maker_id
                    );
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
            };

            let input_index_by_outpoint: HashMap<OutPoint, usize> = built
                .psbt
                .unsigned_tx
                .input
                .iter()
                .enumerate()
                .map(|(idx, txin)| (txin.previous_output, idx))
                .collect();

            let maker_partial = match validate_sign_response(
                &peer_label,
                &round_id,
                &built.psbt,
                &input_index_by_outpoint,
                &contrib,
                sign_resp,
            ) {
                Ok(partial) => partial,
                Err(err) => {
                    let reason = format!(
                        "maker '{}' ({peer_label}) returned invalid partial PSBT: {err}",
                        contrib.maker_id
                    );
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
            };

            let taker_partial = match self
                .btc
                .sign_psbt_inputs(&built.psbt, &taker_outpoints)
                .await
            {
                Ok(partial) => partial,
                Err(err) => {
                    let reason = format!("taker PSBT signing failed: {err}");
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
            };

            let final_tx = match merge_and_finalize_p2wpkh_psbt(
                &built.psbt,
                &[taker_partial, maker_partial],
            ) {
                Ok(tx) if tx.compute_txid() == built.txid => tx,
                Ok(tx) => {
                    let reason = format!(
                        "finalized top_up txid mismatch: expected {}, got {}",
                        built.txid,
                        tx.compute_txid()
                    );
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
                Err(err) => {
                    let reason = format!("PSBT finalization failed: {err}");
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
            };

            // Persist the finalized PayJoin transaction BEFORE calling broadcast.
            let final_tx_hex = serialize_hex(&final_tx);
            self.lock_store()?
                .mark_finalized(&round_id, &final_tx_hex)?;

            let txid = match self.btc.broadcast(&final_tx).await {
                Ok(txid) => txid,
                Err(err) => {
                    let reason = format!("top_up payjoin broadcast failed: {err}");
                    tracing::warn!(%round_id, %reason, "aborting top_up payjoin with pre-signed conflict tx");
                    return Err(self
                        .abort_payjoin_with_conflict(
                            session,
                            &abort_target[0],
                            &round_id,
                            &lock.id,
                            &conflict_tx,
                            reason,
                        )
                        .await);
                }
            };

            self.lock_store()?.mark_broadcast(&round_id)?;

            tracing::info!(
                %round_id,
                %txid,
                lock_id = %lock.id,
                maker_id = %offer.maker_id,
                payment_sat = config.payment_sat,
                delta_sat = candidate.delta_sat,
                offchain_payout_sat = built.payout_sat,
                miner_fee_sat = candidate.miner_fee_sat,
                "ZeroChange TopUp PayJoin broadcast"
            );

            return Ok(PayJoinOutcome {
                round_id,
                direction: PayJoinDirection::TopUp,
                txid,
                tx_hex: final_tx_hex,
                lock_id: lock.id,
                lock_expiry: lock.expiry,
                payment_sat: config.payment_sat,
                delta_sat: candidate.delta_sat,
                maker_fee_sat: contrib.fee_sat,
                offchain_payout_sat: built.payout_sat,
                miner_fee_sat: candidate.miner_fee_sat,
                maker_id: offer.maker_id,
                maker_output_sat: built.maker_output_sat,
            });
        }

        Err(last_err.unwrap_or(CoreError::InsufficientMakers {
            found: 0,
            required: 1,
        }))
    }

    async fn abort_payjoin_with_conflict<S: RoundSession + 'static>(
        &self,
        session: &Arc<S>,
        maker: &(S::Peer, String),
        round_id: &str,
        lock_id: &str,
        conflict_tx: &Transaction,
        reason: String,
    ) -> CoreError {
        match self
            .abort_with_presigned_conflict(
                session,
                std::slice::from_ref(maker),
                round_id,
                lock_id,
                conflict_tx,
                reason,
            )
            .await
        {
            Ok(CoinJoinOutcome::AbortedWithConflict {
                conflict_txid,
                reason,
                ..
            }) => CoreError::Other(format!(
                "top_up payjoin aborted with pre-signed conflict tx {conflict_txid} (lock {lock_id}): {reason}"
            )),
            Ok(_) => CoreError::Other(format!(
                "top_up payjoin aborted with pre-signed conflict tx (lock {lock_id})"
            )),
            Err(err) => err,
        }
    }
}

#[derive(Debug)]
enum ChangeSweepError {
    /// Failed before Taker released any signature (safe to fall back to TopUp in `Auto` mode).
    BeforeSigning(CoreError),
    /// Failed after Taker signed or persisted an incoming sweep (must NOT fall back to TopUp).
    AfterSigning(CoreError),
}

pub(super) fn is_local_accept_tx_lock_error(err: &licash_wallet::Error) -> bool {
    match err {
        licash_wallet::Error::Setup(_)
        | licash_wallet::Error::Storage(_)
        | licash_wallet::Error::Unavailable { .. }
        | licash_wallet::Error::UnknownHub(_)
        | licash_wallet::Error::Chain(_)
        | licash_wallet::Error::Disputed { .. }
        | licash_wallet::Error::ContractEndsSoon { .. }
        | licash_wallet::Error::Unprotected { .. } => true,
        licash_wallet::Error::Invalid(msg) => {
            let lower = msg.to_ascii_lowercase();
            (lower.contains("is unprotected at") && !lower.contains("is not of the chain"))
                || lower.contains("knows no contract")
                || lower.contains("no contract of graph")
        }
        _ => false,
    }
}

fn max_acceptable_sweep_depth(config_min_depth: u32) -> u32 {
    config_min_depth.max(6).saturating_add(12)
}

fn dummy_p2wpkh_script() -> ScriptBuf {
    let mut bytes = [0u8; 22];
    bytes[0] = 0x00;
    bytes[1] = 0x14;
    ScriptBuf::from_bytes(bytes.to_vec())
}

pub(super) fn payjoin_tx_vbytes(num_taker_inputs: usize, recipient_script: &Script) -> u64 {
    let maker_p2wpkh = dummy_p2wpkh_script();
    estimate_p2wpkh_tx_vbytes_for_outputs(
        num_taker_inputs.saturating_add(1),
        &[recipient_script, maker_p2wpkh.as_script()],
    )
}

pub(super) fn validate_explicit_payjoin_miner_fee(
    explicit_miner_fee_sat: Option<u64>,
    num_taker_inputs: usize,
    recipient_script: &Script,
) -> Result<(), CoreError> {
    if let Some(fee) = explicit_miner_fee_sat {
        let min_fee = payjoin_tx_vbytes(num_taker_inputs, recipient_script);
        if fee < min_fee {
            return Err(CoreError::Validation(format!(
                "miner_fee_sat ({fee}) is below 1 sat/vB minimum ({min_fee} sat) for {}-input PayJoin",
                num_taker_inputs.saturating_add(1)
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(super) struct PayJoinCandidate<P> {
    pub(super) taker_utxos: Vec<WalletUtxo>,
    pub(super) miner_fee_sat: u64,
    pub(super) delta_sat: u64,
    pub(super) makers: Vec<PeerOffer<P>>,
}

#[derive(Debug, Clone)]
pub(super) struct TopUpSelection<P> {
    pub(super) candidate: PayJoinCandidate<P>,
    pub(super) any_maker_capable_without_taker_balance: bool,
}

#[derive(Debug, Clone)]
pub(super) enum SelectedPayJoinPlan<P> {
    ChangeSweep(PayJoinCandidate<P>),
    TopUp(PayJoinCandidate<P>),
}

fn payjoin_miner_fee_sat(
    explicit_miner_fee_sat: Option<u64>,
    payjoin_feerate_sat_per_vb: u64,
    num_taker_inputs: usize,
    recipient_script: &Script,
) -> u64 {
    explicit_miner_fee_sat.unwrap_or_else(|| {
        payjoin_feerate_sat_per_vb
            .saturating_mul(payjoin_tx_vbytes(num_taker_inputs, recipient_script))
    })
}

pub(super) fn compatible_change_sweep_makers<P: Clone + Ord>(
    offers: &[PeerOffer<P>],
    delta_sat: u64,
    config_min_depth: u32,
) -> Vec<PeerOffer<P>> {
    let max_depth = max_acceptable_sweep_depth(config_min_depth);
    let mut compatible: Vec<PeerOffer<P>> = offers
        .iter()
        .filter(|entry| {
            if !entry.offer.modes.contains(&RoundMode::ChangeSweep) {
                return false;
            }
            if entry.offer.min_depth > max_depth || entry.offer.max_expiry_blocks < 2 {
                return false;
            }
            let fee = entry.offer.fee_for_delta(delta_sat);
            delta_sat > fee && entry.offer.max_ecash_spend_sat >= delta_sat - fee
        })
        .cloned()
        .collect();

    compatible.sort_by(|a, b| {
        a.offer
            .fee_for_delta(delta_sat)
            .cmp(&b.offer.fee_for_delta(delta_sat))
            .then_with(|| a.offer.maker_id.cmp(&b.offer.maker_id))
            .then_with(|| a.peer.cmp(&b.peer))
    });
    compatible
}

pub(super) fn compatible_topup_makers<P: Clone + Ord>(
    offers: &[PeerOffer<P>],
    delta_sat: u64,
    available_ecash_sat: u64,
    lock_expiry_blocks: u32,
) -> (Vec<PeerOffer<P>>, bool) {
    let mut compatible = Vec::new();
    let mut any_maker_capable = false;

    for entry in offers {
        if !entry.offer.modes.contains(&RoundMode::PayJoin)
            || entry.offer.max_ecash_change_sat == 0
            || entry.offer.max_expiry_blocks < lock_expiry_blocks
        {
            continue;
        }
        let fee = entry.offer.fee_for_delta(delta_sat);
        let Some(total_payout) = delta_sat.checked_add(fee) else {
            continue;
        };
        if entry.offer.max_ecash_change_sat < total_payout {
            continue;
        }
        any_maker_capable = true;
        if available_ecash_sat >= total_payout {
            compatible.push(entry.clone());
        }
    }

    compatible.sort_by(|a, b| {
        a.offer
            .fee_for_delta(delta_sat)
            .cmp(&b.offer.fee_for_delta(delta_sat))
            .then_with(|| a.offer.maker_id.cmp(&b.offer.maker_id))
            .then_with(|| a.peer.cmp(&b.peer))
    });
    (compatible, any_maker_capable)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn select_change_sweep_candidate<P: Clone + Ord>(
    payment_sat: u64,
    explicit_miner_fee_sat: Option<u64>,
    payjoin_feerate_sat_per_vb: u64,
    recipient_script: &Script,
    config_min_depth: u32,
    utxos: &[WalletUtxo],
    offers: &[PeerOffer<P>],
) -> Option<PayJoinCandidate<P>> {
    let m1 = payjoin_miner_fee_sat(
        explicit_miner_fee_sat,
        payjoin_feerate_sat_per_vb,
        1,
        recipient_script,
    );
    let mut fallback: Option<PayJoinCandidate<P>> = None;
    let req1_opt = payment_sat.checked_add(m1);

    if let Some(req1) = req1_opt {
        let mut singles: Vec<&WalletUtxo> = utxos.iter().filter(|u| u.amount_sat > req1).collect();
        singles.sort_by(|a, b| {
            a.amount_sat
                .cmp(&b.amount_sat)
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });

        for utxo in singles {
            let delta_sat = utxo.amount_sat - req1;
            let makers = compatible_change_sweep_makers(offers, delta_sat, config_min_depth);
            let candidate = PayJoinCandidate {
                taker_utxos: vec![utxo.clone()],
                miner_fee_sat: m1,
                delta_sat,
                makers,
            };
            if !candidate.makers.is_empty() {
                return Some(candidate);
            }
            if fallback.is_none() {
                fallback = Some(candidate);
            }
        }
    }

    // No single UTXO yielded a compatible ChangeSweep maker; try multi-input accumulation
    // (largest UTXOs first), excluding UTXOs that individually already exceeded `req1` (their
    // delta_sat already exceeded all Makers' `max_ecash_spend_sat`, and adding inputs only grows
    // delta_sat) so smaller UTXOs can combine cleanly.
    let mut desc: Vec<&WalletUtxo> = match req1_opt {
        Some(req1) => utxos.iter().filter(|u| u.amount_sat <= req1).collect(),
        None => utxos.iter().collect(),
    };
    desc.sort_by(|a, b| {
        b.amount_sat
            .cmp(&a.amount_sat)
            .then_with(|| a.outpoint.cmp(&b.outpoint))
    });

    let mut selected: Vec<WalletUtxo> = Vec::with_capacity(desc.len());
    let mut sum: u64 = 0;
    for utxo in desc {
        sum = sum.saturating_add(utxo.amount_sat);
        selected.push(utxo.clone());
        if selected.len() < 2 {
            continue;
        }
        let m_k = payjoin_miner_fee_sat(
            explicit_miner_fee_sat,
            payjoin_feerate_sat_per_vb,
            selected.len(),
            recipient_script,
        );
        let Some(req_k) = payment_sat.checked_add(m_k) else {
            continue;
        };
        if sum > req_k {
            let delta_sat = sum - req_k;
            let makers = compatible_change_sweep_makers(offers, delta_sat, config_min_depth);
            let candidate = PayJoinCandidate {
                taker_utxos: selected.clone(),
                miner_fee_sat: m_k,
                delta_sat,
                makers,
            };
            if !candidate.makers.is_empty() {
                return Some(candidate);
            }
            if fallback.is_none() {
                fallback = Some(candidate);
            }
        }
    }

    fallback
}

#[allow(clippy::too_many_arguments)]
pub(super) fn select_top_up_candidate<P: Clone + Ord>(
    payment_sat: u64,
    explicit_miner_fee_sat: Option<u64>,
    payjoin_feerate_sat_per_vb: u64,
    conflict_fee_sat: u64,
    available_ecash_sat: u64,
    recipient_script: &Script,
    lock_expiry_blocks: u32,
    utxos: &[WalletUtxo],
    offers: &[PeerOffer<P>],
) -> Option<TopUpSelection<P>> {
    let min_conflict_utxo = conflict_fee_sat.saturating_add(DUST_LIMIT_SAT);
    let m1 = payjoin_miner_fee_sat(
        explicit_miner_fee_sat,
        payjoin_feerate_sat_per_vb,
        1,
        recipient_script,
    );
    let req1 = payment_sat.checked_add(m1)?;

    // Prefer the largest single UTXO with `conflict_fee + dust < amount < payment + m1`
    // to minimize off-chain ecash delta while keeping `taker_inputs[0]` conflict-capable.
    let mut primary_candidates: Vec<&WalletUtxo> = utxos
        .iter()
        .filter(|u| u.amount_sat > min_conflict_utxo && u.amount_sat < req1)
        .collect();
    primary_candidates.sort_by(|a, b| {
        b.amount_sat
            .cmp(&a.amount_sat)
            .then_with(|| a.outpoint.cmp(&b.outpoint))
    });
    let first = (*primary_candidates.first()?).clone();

    let mut selected = vec![first.clone()];
    let mut sum = first.amount_sat;
    let mut miner_fee_sat = m1;
    let mut delta_sat = req1 - sum;

    let (mut makers, mut any_maker_capable) =
        compatible_topup_makers(offers, delta_sat, available_ecash_sat, lock_expiry_blocks);

    if makers.is_empty() {
        // Greedily add additional UTXOs (largest first) while staying strictly below
        // `payment_sat + m_next` and strictly reducing `delta_sat`.
        let mut remaining: Vec<&WalletUtxo> = utxos
            .iter()
            .filter(|u| u.outpoint != first.outpoint)
            .collect();
        remaining.sort_by(|a, b| {
            b.amount_sat
                .cmp(&a.amount_sat)
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });

        for utxo in remaining {
            let next_k = selected.len().saturating_add(1);
            let m_next = payjoin_miner_fee_sat(
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                next_k,
                recipient_script,
            );
            let Some(req_next) = payment_sat.checked_add(m_next) else {
                continue;
            };
            let Some(new_sum) = sum.checked_add(utxo.amount_sat) else {
                continue;
            };
            if new_sum < req_next {
                let new_delta = req_next - new_sum;
                if new_delta < delta_sat {
                    selected.push(utxo.clone());
                    sum = new_sum;
                    miner_fee_sat = m_next;
                    delta_sat = new_delta;
                    let (next_makers, next_capable) = compatible_topup_makers(
                        offers,
                        delta_sat,
                        available_ecash_sat,
                        lock_expiry_blocks,
                    );
                    makers = next_makers;
                    any_maker_capable = any_maker_capable || next_capable;
                    if !makers.is_empty() {
                        break;
                    }
                }
            }
        }
    }

    Some(TopUpSelection {
        candidate: PayJoinCandidate {
            taker_utxos: selected,
            miner_fee_sat,
            delta_sat,
            makers,
        },
        any_maker_capable_without_taker_balance: any_maker_capable,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn select_payjoin_plan<P: Clone + Ord>(
    preference: PayJoinDirectionPreference,
    payment_sat: u64,
    explicit_miner_fee_sat: Option<u64>,
    payjoin_feerate_sat_per_vb: u64,
    conflict_fee_sat: u64,
    available_ecash_sat: u64,
    recipient_script: &Script,
    lock_expiry_blocks: u32,
    config_min_depth: u32,
    utxos: &[WalletUtxo],
    offers: &[PeerOffer<P>],
) -> Result<SelectedPayJoinPlan<P>, CoreError> {
    match preference {
        PayJoinDirectionPreference::ChangeSweep => {
            let Some(candidate) = select_change_sweep_candidate(
                payment_sat,
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                recipient_script,
                config_min_depth,
                utxos,
                offers,
            ) else {
                return Err(CoreError::InsufficientLiquidity(format!(
                    "taker UTXOs cannot exceed payment_sat ({payment_sat}) + miner fee for change_sweep"
                )));
            };
            if candidate.makers.is_empty() {
                return Err(CoreError::InsufficientMakers {
                    found: 0,
                    required: 1,
                });
            }
            Ok(SelectedPayJoinPlan::ChangeSweep(candidate))
        }
        PayJoinDirectionPreference::TopUp => {
            let Some(selection) = select_top_up_candidate(
                payment_sat,
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                conflict_fee_sat,
                available_ecash_sat,
                recipient_script,
                lock_expiry_blocks,
                utxos,
                offers,
            ) else {
                return Err(CoreError::InsufficientLiquidity(format!(
                    "no eligible taker P2WPKH UTXO between conflict_fee + dust ({} sat) and payment_sat ({payment_sat}) + miner fee for top_up",
                    conflict_fee_sat.saturating_add(DUST_LIMIT_SAT)
                )));
            };
            if selection.candidate.makers.is_empty() {
                if selection.any_maker_capable_without_taker_balance {
                    return Err(CoreError::InsufficientLiquidity(format!(
                        "insufficient taker LiCash balance ({available_ecash_sat} sat) to cover top_up delta ({} sat) + maker fee",
                        selection.candidate.delta_sat
                    )));
                }
                return Err(CoreError::InsufficientMakers {
                    found: 0,
                    required: 1,
                });
            }
            Ok(SelectedPayJoinPlan::TopUp(selection.candidate))
        }
        PayJoinDirectionPreference::Auto => {
            let sweep = select_change_sweep_candidate(
                payment_sat,
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                recipient_script,
                config_min_depth,
                utxos,
                offers,
            );
            if let Some(candidate) = sweep.as_ref().filter(|c| !c.makers.is_empty()) {
                return Ok(SelectedPayJoinPlan::ChangeSweep(candidate.clone()));
            }

            let topup = select_top_up_candidate(
                payment_sat,
                explicit_miner_fee_sat,
                payjoin_feerate_sat_per_vb,
                conflict_fee_sat,
                available_ecash_sat,
                recipient_script,
                lock_expiry_blocks,
                utxos,
                offers,
            );
            if let Some(selection) = topup.as_ref().filter(|s| !s.candidate.makers.is_empty()) {
                return Ok(SelectedPayJoinPlan::TopUp(selection.candidate.clone()));
            }

            if let Some(selection) = topup {
                if selection.any_maker_capable_without_taker_balance {
                    return Err(CoreError::InsufficientLiquidity(format!(
                        "no compatible change_sweep maker found, and taker LiCash balance ({available_ecash_sat} sat) is insufficient for top_up delta ({} sat) + maker fee",
                        selection.candidate.delta_sat
                    )));
                }
                return Err(CoreError::InsufficientMakers {
                    found: 0,
                    required: 1,
                });
            }
            if sweep.is_some() {
                return Err(CoreError::InsufficientMakers {
                    found: 0,
                    required: 1,
                });
            }
            Err(CoreError::InsufficientLiquidity(format!(
                "taker UTXOs cannot execute either change_sweep or top_up for payment_sat ({payment_sat})"
            )))
        }
    }
}

pub(super) fn validate_sweep_fill_response(
    url: &str,
    expected_round_id: &str,
    delta_sat: u64,
    offer: &MakerOffer,
    resp: &MakerFillResponse,
    network: bitcoin::Network,
) -> Result<Address, CoreError> {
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
    if resp.inputs.len() != 1 {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "maker must return exactly 1 input for change_sweep, got {}",
                resp.inputs.len()
            ),
        });
    }

    let sum_maker_in: u64 = resp
        .inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.amount_sat))
        .ok_or_else(|| CoreError::Validation("maker input sum overflow".into()))?;

    if resp.excess_sat != delta_sat {
        return Err(CoreError::Validation(format!(
            "maker '{}' change_sweep delta mismatch: declared {}, expected {delta_sat}",
            offer.maker_id, resp.excess_sat
        )));
    }
    let advertised_fee = offer.fee_for_delta(delta_sat);
    if resp.fee_sat > advertised_fee {
        return Err(CoreError::Validation(format!(
            "maker '{}' fee ({}) exceeds advertised fee ({advertised_fee})",
            offer.maker_id, resp.fee_sat
        )));
    }
    if delta_sat <= resp.fee_sat {
        return Err(CoreError::Validation(format!(
            "maker '{}' change_sweep fee ({}) must be < delta_sat ({delta_sat})",
            offer.maker_id, resp.fee_sat
        )));
    }

    let expected_maker_out = sum_maker_in
        .checked_add(delta_sat)
        .ok_or_else(|| CoreError::Validation("maker output sum overflow".into()))?;
    if let Some(declared_out) = resp.maker_output_sat {
        if declared_out != expected_maker_out {
            return Err(CoreError::Validation(format!(
                "maker '{}' maker_output_sat mismatch: declared {declared_out}, expected {expected_maker_out}",
                offer.maker_id
            )));
        }
    }

    Address::from_str(&resp.equal_address)
        .map_err(|e| CoreError::Address(format!("invalid maker equal_address: {e}")))?
        .require_network(network)
        .map_err(|e| CoreError::Address(format!("maker equal_address network mismatch: {e}")))
}

pub(super) fn validate_topup_fill_response(
    url: &str,
    expected_round_id: &str,
    delta_sat: u64,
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
    if resp.inputs.len() != 1 {
        return Err(CoreError::MakerError {
            url: url.to_string(),
            status: None,
            message: format!(
                "maker must return exactly 1 input for top_up, got {}",
                resp.inputs.len()
            ),
        });
    }

    let sum_maker_in: u64 = resp
        .inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.amount_sat))
        .ok_or_else(|| CoreError::Validation("maker input sum overflow".into()))?;
    let min_maker_in = delta_sat
        .checked_add(DUST_LIMIT_SAT)
        .ok_or_else(|| CoreError::Validation("delta_sat + dust overflow".into()))?;
    if sum_maker_in < min_maker_in {
        return Err(CoreError::Validation(format!(
            "maker '{}' input sum ({sum_maker_in}) < delta_sat + dust ({min_maker_in})",
            offer.maker_id
        )));
    }
    if resp.excess_sat != delta_sat {
        return Err(CoreError::Validation(format!(
            "maker '{}' top_up delta mismatch: declared {}, expected {delta_sat}",
            offer.maker_id, resp.excess_sat
        )));
    }
    let advertised_fee = offer.fee_for_delta(delta_sat);
    if resp.fee_sat > advertised_fee {
        return Err(CoreError::Validation(format!(
            "maker '{}' fee ({}) exceeds advertised fee ({advertised_fee})",
            offer.maker_id, resp.fee_sat
        )));
    }

    let expected_maker_out = sum_maker_in - delta_sat;
    if let Some(declared_out) = resp.maker_output_sat {
        if declared_out != expected_maker_out {
            return Err(CoreError::Validation(format!(
                "maker '{}' maker_output_sat mismatch: declared {declared_out}, expected {expected_maker_out}",
                offer.maker_id
            )));
        }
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
