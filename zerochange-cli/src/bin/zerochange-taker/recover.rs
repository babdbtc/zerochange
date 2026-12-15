//! `zerochange-taker recover` subcommand implementation (strictly keyless).

use std::sync::Arc;

use anyhow::{bail, Context};
use bitcoin::hashes::Hash as _;
use bitcoin::Txid;
use zerochange_btc::SplitBackend;
use zerochange_cli::{
    open_chain_source, open_licash_wallet, open_licash_wallet_offline, parse_network, truncate_id,
    wire_chain_checkpoints, NoSigningWallet,
};
use zerochange_core::{RecoveryAction, TakerClient};

use crate::cli::RecoverArgs;
use crate::dto::{format_settled, OwedTxLockJson, RecoverJson};
use crate::resolved_taker_state_db;

pub(crate) async fn run_recover(mut args: RecoverArgs) -> anyhow::Result<()> {
    let (btc_network, chain_profile) = parse_network(&args.network)?;
    args.validate()?;
    let wallet = match args.hub.as_deref() {
        Some(hub) => open_licash_wallet(&args.wallet, hub, args.proxy.as_deref()).await?,
        None => open_licash_wallet_offline(&args.wallet, args.proxy.as_deref())?,
    };
    if wallet.network() != chain_profile {
        bail!(
            "LiCash wallet network '{}' does not match --network '{}'",
            wallet.network(),
            chain_profile
        );
    }

    // Recovery only needs a ChainSource (get_txout + broadcast + checkpoints); no wallet keys needed.
    let chain = open_chain_source(
        args.chain.rpc_url.as_deref(),
        args.chain.esplora_url.as_deref(),
        args.proxy.as_deref(),
        btc_network,
        chain_profile,
    )?;
    args.chain.zeroize_secrets();

    let tip = wire_chain_checkpoints(&wallet, Arc::clone(&chain)).await?;
    let btc = Arc::new(SplitBackend::new((*chain).clone(), NoSigningWallet));
    let state_db = resolved_taker_state_db(&args.wallet, args.state_db.as_ref());

    let taker = TakerClient::open(wallet, btc, Some(&state_db)).with_context(|| {
        format!(
            "failed to open Taker recovery state DB at '{}'",
            state_db.display()
        )
    })?;

    tracing::info!(
        network = %chain_profile.name(),
        tip_height = tip.height,
        state_db = %state_db.display(),
        "checking persisted Taker rounds for crash recovery"
    );
    let recovered = taker
        .recover_rounds()
        .await
        .context("failed to recover persisted Taker rounds")?;
    let settled_owed = taker
        .poll_owed_locks()
        .await
        .context("failed to poll incoming owed tx-locks")?;

    if args.json {
        let dto = RecoverJson {
            recovered_rounds: recovered,
            settled_owed_locks: settled_owed.iter().map(OwedTxLockJson::from).collect(),
        };
        println!("{}", serde_json::to_string_pretty(&dto)?);
        return Ok(());
    }

    if recovered.is_empty() && settled_owed.is_empty() {
        println!("No active Taker rounds to recover and no newly settled incoming tx-locks.");
        return Ok(());
    }

    if !recovered.is_empty() {
        println!("Recovered Taker Rounds ({}):", recovered.len());
        for r in &recovered {
            let detail = match &r.action {
                RecoveryAction::SettledPaid { lock_id, txid } => {
                    format!(
                        "settled_paid (lock={}, txid={txid})",
                        truncate_id(lock_id, 16)
                    )
                }
                RecoveryAction::SettledRefunded { lock_id } => {
                    format!("settled_refunded (lock={})", truncate_id(lock_id, 16))
                }
                RecoveryAction::Abandoned { reason } => format!("abandoned ({reason})"),
                RecoveryAction::BroadcastCoinJoin { lock_id, txid } => {
                    format!(
                        "broadcast_coinjoin (lock={}, txid={txid})",
                        truncate_id(lock_id, 16)
                    )
                }
                RecoveryAction::BroadcastConflict {
                    lock_id,
                    conflict_txid,
                } => format!(
                    "broadcast_conflict (lock={}, conflict_txid={conflict_txid})",
                    truncate_id(lock_id, 16)
                ),
                RecoveryAction::AwaitingSettlement { lock_id, state } => format!(
                    "awaiting_settlement (lock={}, state={state})",
                    truncate_id(lock_id, 16)
                ),
            };
            println!(
                "  {} [{} -> {}] {}",
                r.round_id, r.previous_state, r.current_state, detail
            );
        }
    }

    if !settled_owed.is_empty() {
        if !recovered.is_empty() {
            println!();
        }
        println!("Settled Incoming Tx-Locks ({}):", settled_owed.len());
        for o in &settled_owed {
            let txid = Txid::from_byte_array(o.txid);
            let branch = o
                .settled
                .map(format_settled)
                .unwrap_or_else(|| "pending".to_string());
            println!(
                "  {} hub={} txid={} amount={} branch={}",
                truncate_id(&o.id, 16),
                o.hub,
                txid,
                o.amount,
                branch
            );
        }
    }

    Ok(())
}
