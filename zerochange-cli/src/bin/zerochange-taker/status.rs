//! `zerochange-taker status` subcommand implementation.

use anyhow::Context;
use bitcoin::hashes::Hash as _;
use bitcoin::Txid;
use zerochange_cli::{open_licash_wallet, open_licash_wallet_offline, truncate_id};
use zerochange_core::TakerStore;

use crate::cli::StatusArgs;
use crate::dto::{
    format_lock_state, format_settled, BalanceJson, LockJson, OwedTxLockJson, StatusJson,
    TakerRoundJson,
};
use crate::resolved_taker_state_db;

pub(crate) async fn run_status(args: StatusArgs) -> anyhow::Result<()> {
    let wallet = match args.hub.as_deref() {
        Some(hub) => open_licash_wallet(&args.wallet, hub, args.proxy.as_deref()).await?,
        None => open_licash_wallet_offline(&args.wallet, args.proxy.as_deref())?,
    };

    let address_hex = hex::encode(wallet.address().to_bytes());
    let network = wallet.network().name().to_string();
    let balances = wallet
        .balance()
        .context("failed to query wallet balances")?;
    let locks = wallet.locks().context("failed to query wallet locks")?;
    let owed_tx_locks = wallet
        .owed_tx_locks()
        .context("failed to query owed tx-locks")?;
    let state_db = resolved_taker_state_db(&args.wallet, args.state_db.as_ref());
    let taker_rounds = if state_db.exists() {
        TakerStore::open(Some(&state_db))
            .with_context(|| {
                format!(
                    "failed to open Taker recovery state DB at '{}'",
                    state_db.display()
                )
            })?
            .list_rounds()
            .context("failed to read persisted Taker rounds")?
    } else {
        Vec::new()
    };

    if args.json {
        let dto = StatusJson {
            address_hex,
            network,
            balances: balances
                .iter()
                .map(|b| BalanceJson {
                    hub: b.hub.clone(),
                    available_msat: b.available.msat(),
                    pending_msat: b.pending.msat(),
                })
                .collect(),
            locks: locks
                .iter()
                .map(|l| LockJson {
                    id: l.id.clone(),
                    hub: l.hub.clone(),
                    tx_lock: l.tx,
                    amount_msat: l.amount.msat(),
                    fee_msat: l.fee.msat(),
                    expiry: l.expiry,
                    state: format_lock_state(&l.state),
                })
                .collect(),
            owed_tx_locks: owed_tx_locks.iter().map(OwedTxLockJson::from).collect(),
            taker_rounds: taker_rounds.iter().map(TakerRoundJson::from).collect(),
        };
        println!("{}", serde_json::to_string_pretty(&dto)?);
        return Ok(());
    }

    println!("LiCash Wallet Status");
    println!("  network: {network}");
    println!("  address: {address_hex}");

    println!("\nHub Balances ({}):", balances.len());
    if balances.is_empty() {
        println!("  (no trusted hubs)");
    } else {
        for b in &balances {
            println!(
                "  {:<40} available: {:>12} ({} sat)   pending: {:>12} ({} sat)",
                b.hub,
                b.available,
                b.available.sat_floor(),
                b.pending,
                b.pending.sat_floor()
            );
        }
    }

    println!("\nActive / Recorded Outgoing Locks ({}):", locks.len());
    if locks.is_empty() {
        println!("  (none)");
    } else {
        for l in &locks {
            let kind = if l.tx { "tx-lock" } else { "lock" };
            println!(
                "  {} [{}] hub={} amount={} fee={} expiry={} state={}",
                truncate_id(&l.id, 16),
                kind,
                l.hub,
                l.amount,
                l.fee,
                l.expiry,
                format_lock_state(&l.state)
            );
        }
    }

    println!("\nOwed Incoming Tx-Locks ({}):", owed_tx_locks.len());
    if owed_tx_locks.is_empty() {
        println!("  (none)");
    } else {
        for o in &owed_tx_locks {
            let txid = Txid::from_byte_array(o.txid);
            let settled = o
                .settled
                .map(format_settled)
                .unwrap_or_else(|| "pending".to_string());
            println!(
                "  {} hub={} txid={} amount={} window={}..{} depth={} status={}",
                truncate_id(&o.id, 16),
                o.hub,
                txid,
                o.amount,
                o.start,
                o.expiry,
                o.depth,
                settled
            );
        }
    }

    println!("\nPersisted Taker Rounds ({}):", taker_rounds.len());
    if taker_rounds.is_empty() {
        println!("  (none)");
    } else {
        for r in &taker_rounds {
            let lock_prefix = r
                .lock_id
                .as_deref()
                .map(|id| truncate_id(id, 16))
                .unwrap_or_else(|| "none".to_string());
            println!(
                "  {} [{}] hub={} equal_sat={} lock={} expiry={} txid={}",
                r.round_id,
                r.state,
                r.hub_url,
                r.equal_sat,
                lock_prefix,
                r.lock_expiry,
                r.coinjoin_txid
            );
        }
    }

    Ok(())
}
