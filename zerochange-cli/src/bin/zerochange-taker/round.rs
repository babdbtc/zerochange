//! Shared round setup and `coinjoin` / `pay` subcommand execution.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use bitcoin::Address;
use licash::spend::ChainProfile;
use licash_transport::Http;
use zerochange_btc::{ChainSource, ChainTip};
use zerochange_cli::{
    configure_reveal_guard, open_bitcoin_backend, open_licash_wallet, parse_network,
    parse_socks5_addr, wire_chain_checkpoints, BitcoinBackendArgs, BitcoinBackendConfig,
    CliBitcoinBackend,
};
use zerochange_core::{
    build_nostr_client, CoinJoinOutcome, HttpTransport, NostrTransport, PayJoinConfig, RoundConfig,
    TakerClient,
};
use zerochange_proto::{estimate_p2wpkh_tx_vbytes, PayJoinDirection};

use crate::cli::{CoinjoinArgs, CoinjoinTransport, PayArgs};
use crate::dto::OutcomeJson;
use crate::resolved_taker_state_db;

pub(crate) fn parse_recipient_address(
    raw: &str,
    btc_network: bitcoin::Network,
) -> anyhow::Result<Address> {
    let trimmed = raw.trim();
    Address::from_str(trimmed)
        .with_context(|| format!("invalid --recipient Bitcoin address '{trimmed}'"))?
        .require_network(btc_network)
        .with_context(|| {
            format!("--recipient address '{trimmed}' does not match network '{btc_network}'")
        })
}

fn resolve_nostr_proxy(
    transport: &CoinjoinTransport,
    proxy: Option<&str>,
) -> anyhow::Result<Option<SocketAddr>> {
    match transport {
        CoinjoinTransport::Nostr { .. } => proxy
            .map(parse_socks5_addr)
            .transpose()
            .context(
                "Nostr mode requires --proxy to be a SOCKS5 socket address (e.g. socks5h://127.0.0.1:9050)",
            ),
        CoinjoinTransport::Http { .. } => Ok(None),
    }
}

struct PreparedRound {
    chain_profile: ChainProfile,
    tip: ChainTip,
    btc: Arc<CliBitcoinBackend>,
    taker: TakerClient<Http, CliBitcoinBackend>,
}

struct PrepareRoundParams<'a> {
    wallet_path: &'a Path,
    hub: &'a str,
    proxy: Option<&'a str>,
    btc_network: bitcoin::Network,
    chain_profile: ChainProfile,
    btc_args: &'a mut BitcoinBackendArgs,
    state_db: Option<&'a PathBuf>,
    reveal_guard_allow_unprotected_dev: Option<bool>,
    action_label: &'static str,
}

async fn prepare_round(params: PrepareRoundParams<'_>) -> anyhow::Result<PreparedRound> {
    let wallet = open_licash_wallet(params.wallet_path, params.hub, params.proxy).await?;
    if wallet.network() != params.chain_profile {
        bail!(
            "LiCash wallet network '{}' does not match --network '{}'",
            wallet.network(),
            params.chain_profile
        );
    }

    if let Some(allow_unprotected_dev) = params.reveal_guard_allow_unprotected_dev {
        configure_reveal_guard(
            &wallet,
            params.wallet_path,
            params.chain_profile,
            allow_unprotected_dev,
        )?;
    }

    let btc = open_bitcoin_backend(BitcoinBackendConfig {
        rpc_url: params.btc_args.rpc_url.as_deref(),
        esplora_url: params.btc_args.esplora_url.as_deref(),
        proxy: params.proxy,
        network: params.btc_network,
        profile: params.chain_profile,
        wallet_path: params.wallet_path,
        bdk_descriptor: params.btc_args.bdk_descriptor.as_deref(),
        bdk_change_descriptor: params.btc_args.bdk_change_descriptor.as_deref(),
        bdk_db: params.btc_args.bdk_db.as_deref(),
        bdk_birthday: params.btc_args.bdk_birthday,
    })?;
    params.btc_args.zeroize_secrets();

    btc.sync().await?;
    let tip = wire_chain_checkpoints(&wallet, Arc::clone(&btc)).await?;

    let state_db = resolved_taker_state_db(params.wallet_path, params.state_db);
    let taker =
        TakerClient::open(wallet, Arc::clone(&btc), Some(&state_db)).with_context(|| {
            format!(
                "failed to open Taker recovery state DB at '{}'",
                state_db.display()
            )
        })?;
    let interrupted = taker
        .interrupted_rounds()
        .context("failed to query interrupted Taker rounds")?;
    if !interrupted.is_empty() {
        bail!(
            "found {} interrupted Taker round(s) in '{}' (first round_id={}, state={}); run `zerochange-taker recover` before starting a new {}",
            interrupted.len(),
            state_db.display(),
            interrupted[0].round_id,
            interrupted[0].state,
            params.action_label,
        );
    }

    Ok(PreparedRound {
        chain_profile: params.chain_profile,
        tip,
        btc,
        taker,
    })
}

pub(crate) async fn run_coinjoin(mut args: CoinjoinArgs) -> anyhow::Result<()> {
    let (btc_network, chain_profile) = parse_network(&args.network)?;
    args.validate()?;
    let transport = args.resolve_transport()?;

    let recipient_address = args
        .recipient
        .as_deref()
        .map(|raw| parse_recipient_address(raw, btc_network))
        .transpose()?;

    let nostr_socks5_proxy = resolve_nostr_proxy(&transport, args.proxy.as_deref())?;

    let prepared = prepare_round(PrepareRoundParams {
        wallet_path: &args.wallet,
        hub: &args.hub,
        proxy: args.proxy.as_deref(),
        btc_network,
        chain_profile,
        btc_args: &mut args.btc,
        state_db: args.state_db.as_ref(),
        reveal_guard_allow_unprotected_dev: None,
        action_label: "round",
    })
    .await?;

    // Pass `0` when `--miner-fee-sat` is omitted so `TakerClient::run_round` computes exact
    // post-fill dynamic vbytes across all joined Makers and Taker inputs.
    let miner_fee_sat = args.miner_fee_sat.unwrap_or(0);
    let conflict_fee_sat = match args.conflict_fee_sat {
        Some(fee) => fee,
        None => {
            let feerate = prepared
                .btc
                .estimate_feerate_sat_per_vb(2)
                .await
                .context("failed to estimate confirmation feerate for conflict tx fee")?;
            let vbytes = estimate_p2wpkh_tx_vbytes(1, 1);
            feerate.saturating_mul(vbytes)
        }
    };

    let round_cfg = RoundConfig {
        hub_url: args.hub.clone(),
        mode: args.mode.into(),
        equal_sat: args.equal_sat,
        payment_sat: args.payment_sat,
        miner_fee_sat,
        conflict_fee_sat,
        min_makers: args.min_makers,
        lock_expiry_blocks: args.lock_expiry_blocks,
        min_depth: args.min_depth,
        min_confirmations: args.min_confirmations,
        recipient_address,
        skip_broadcast_for_test: false,
    };

    let rpc_timeout = Duration::from_secs(args.rpc_timeout_secs);
    let outcome = match transport {
        CoinjoinTransport::Http { maker_urls } => {
            tracing::info!(
                network = %prepared.chain_profile.name(),
                tip_height = prepared.tip.height,
                hub = %args.hub,
                transport = "http",
                makers = maker_urls.len(),
                equal_sat = args.equal_sat,
                "starting ZeroChange round"
            );
            let http_transport = HttpTransport::new(maker_urls, args.proxy.as_deref(), rpc_timeout)
                .context("failed to initialize HTTP Maker transport")?;
            prepared
                .taker
                .run_round(&http_transport, &round_cfg)
                .await?
        }
        CoinjoinTransport::Nostr {
            relays,
            maker_pubkeys,
        } => {
            tracing::info!(
                network = %prepared.chain_profile.name(),
                tip_height = prepared.tip.height,
                hub = %args.hub,
                transport = "nostr",
                relays = ?relays,
                maker_pubkeys = maker_pubkeys.len(),
                equal_sat = args.equal_sat,
                "starting ZeroChange round over Nostr NIP-17"
            );
            let client =
                build_nostr_client(None, &relays, nostr_socks5_proxy, Duration::from_secs(10))
                    .await
                    .context("failed to connect to Nostr relays")?;
            let nostr_transport = NostrTransport::new(
                client.clone(),
                maker_pubkeys,
                Duration::from_secs(args.discovery_timeout_secs),
                rpc_timeout,
            );
            let outcome_res = prepared.taker.run_round(&nostr_transport, &round_cfg).await;
            client.shutdown().await;
            outcome_res?
        }
    };

    if args.json {
        let dto = OutcomeJson::from(&outcome);
        println!("{}", serde_json::to_string_pretty(&dto)?);
        return Ok(());
    }

    match &outcome {
        CoinJoinOutcome::Broadcast {
            round_id,
            txid,
            lock_id,
            makers_paid,
            taker_change_sat,
            effective_miner_fee_sat,
            ..
        } => {
            println!("Round broadcast successfully!");
            println!("  round_id:                {round_id}");
            println!("  txid:                    {txid}");
            println!("  licash_lock_id:          {lock_id}");
            println!("  effective_miner_fee_sat: {effective_miner_fee_sat}");
            match taker_change_sat {
                Some(change) => println!("  taker_change_sat:        {change}"),
                None => println!("  taker_change_sat:        0 (changeless)"),
            }
            println!("  makers_paid ({}):", makers_paid.len());
            for (maker_id, payout_sat) in makers_paid {
                println!("    - {maker_id}: {payout_sat} sat (via LiCash tx-lock)");
            }
        }
        CoinJoinOutcome::WithheldForTest {
            round_id,
            txid,
            lock_id,
            expiry,
            depth,
        } => {
            println!("Round withheld for test:");
            println!("  round_id:       {round_id}");
            println!("  txid:           {txid}");
            println!("  licash_lock_id: {lock_id}");
            println!("  expiry:         {expiry}");
            println!("  depth:          {depth}");
        }
        CoinJoinOutcome::AbortedWithConflict {
            round_id,
            lock_id,
            conflict_txid,
            reason,
        } => {
            println!("Round aborted with conflict refund transaction:");
            println!("  round_id:       {round_id}");
            println!("  licash_lock_id: {lock_id}");
            println!("  conflict_txid:  {conflict_txid}");
            println!("  reason:         {reason}");
        }
    }

    Ok(())
}

pub(crate) async fn run_pay(mut args: PayArgs) -> anyhow::Result<()> {
    let (btc_network, chain_profile) = parse_network(&args.network)?;
    args.validate()?;
    let transport = args.resolve_transport()?;

    let recipient_address = parse_recipient_address(&args.recipient, btc_network)?;
    let nostr_socks5_proxy = resolve_nostr_proxy(&transport, args.proxy.as_deref())?;

    let prepared = prepare_round(PrepareRoundParams {
        wallet_path: &args.wallet,
        hub: &args.hub,
        proxy: args.proxy.as_deref(),
        btc_network,
        chain_profile,
        btc_args: &mut args.btc,
        state_db: args.state_db.as_ref(),
        reveal_guard_allow_unprotected_dev: Some(args.allow_unprotected_dev),
        action_label: "payment",
    })
    .await?;

    let payjoin_cfg = PayJoinConfig {
        hub_url: args.hub.clone(),
        recipient_address,
        payment_sat: args.amount_sat,
        direction: args.direction.into(),
        miner_fee_sat: args.miner_fee_sat,
        conflict_fee_sat: args.conflict_fee_sat,
        lock_expiry_blocks: args.lock_expiry_blocks,
        min_depth: args.min_depth,
        min_confirmations: args.min_confirmations,
    };

    let rpc_timeout = Duration::from_secs(args.rpc_timeout_secs);
    let outcome = match transport {
        CoinjoinTransport::Http { maker_urls } => {
            tracing::info!(
                network = %prepared.chain_profile.name(),
                tip_height = prepared.tip.height,
                hub = %args.hub,
                transport = "http",
                makers = maker_urls.len(),
                amount_sat = args.amount_sat,
                direction = ?payjoin_cfg.direction,
                "starting Bidirectional Zero-Change PayJoin"
            );
            let http_transport = HttpTransport::new(maker_urls, args.proxy.as_deref(), rpc_timeout)
                .context("failed to initialize HTTP Maker transport")?;
            prepared
                .taker
                .run_payjoin(&http_transport, &payjoin_cfg)
                .await?
        }
        CoinjoinTransport::Nostr {
            relays,
            maker_pubkeys,
        } => {
            tracing::info!(
                network = %prepared.chain_profile.name(),
                tip_height = prepared.tip.height,
                hub = %args.hub,
                transport = "nostr",
                relays = ?relays,
                maker_pubkeys = maker_pubkeys.len(),
                amount_sat = args.amount_sat,
                direction = ?payjoin_cfg.direction,
                "starting Bidirectional Zero-Change PayJoin over Nostr NIP-17"
            );
            let client =
                build_nostr_client(None, &relays, nostr_socks5_proxy, Duration::from_secs(10))
                    .await
                    .context("failed to connect to Nostr relays")?;
            let nostr_transport = NostrTransport::new(
                client.clone(),
                maker_pubkeys,
                Duration::from_secs(args.discovery_timeout_secs),
                rpc_timeout,
            );
            let outcome_res = prepared
                .taker
                .run_payjoin(&nostr_transport, &payjoin_cfg)
                .await;
            client.shutdown().await;
            outcome_res?
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        return Ok(());
    }

    let direction_label = match outcome.direction {
        PayJoinDirection::ChangeSweep => "change_sweep (maker absorbs excess, pays taker ecash)",
        PayJoinDirection::TopUp => "top_up (maker covers deficit, receives taker ecash)",
    };
    println!("Zero-Change PayJoin broadcast successfully!");
    println!("  round_id:            {}", outcome.round_id);
    println!("  direction:           {direction_label}");
    println!("  txid:                {}", outcome.txid);
    println!("  payment_sat:         {}", outcome.payment_sat);
    println!("  delta_sat:           {}", outcome.delta_sat);
    println!("  maker_id:            {}", outcome.maker_id);
    println!("  maker_fee_sat:       {}", outcome.maker_fee_sat);
    println!("  offchain_payout_sat: {}", outcome.offchain_payout_sat);
    println!("  miner_fee_sat:       {}", outcome.miner_fee_sat);
    println!("  maker_output_sat:    {}", outcome.maker_output_sat);
    println!("  licash_lock_id:      {}", outcome.lock_id);
    println!("  lock_expiry:         {}", outcome.lock_expiry);

    Ok(())
}
