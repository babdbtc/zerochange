//! `zerochange-taker offers` subcommand implementation.

use std::time::Duration;

use anyhow::Context;
use nostr::prelude::ToBech32;
use zerochange_cli::parse_socks5_addr;
use zerochange_core::{
    build_nostr_client, HttpTransport, MakerTransport, NostrTransport, DEFAULT_HTTP_TIMEOUT,
};

use crate::cli::OffersArgs;
use crate::dto::{format_modes, OfferEntry};

pub(crate) async fn run_offers(args: OffersArgs) -> anyhow::Result<()> {
    let (makers, relays) = args.validate()?;

    let mut http_fetched = Vec::new();
    if !makers.is_empty() {
        let http_transport =
            HttpTransport::new(makers, args.proxy.as_deref(), DEFAULT_HTTP_TIMEOUT)
                .context("failed to initialize HTTP Maker transport")?;
        let discovered = http_transport
            .discover_offers(args.hub.as_deref(), args.network.as_deref())
            .await
            .context("failed to fetch HTTP Maker offers")?;
        for entry in discovered {
            http_fetched.push(OfferEntry {
                url: Some(entry.peer),
                npub: None,
                pubkey: None,
                created_at: entry.created_at,
                offer: entry.offer,
            });
        }
    }

    let mut nostr_fetched = Vec::new();
    if !relays.is_empty() {
        let socks5_proxy = args
            .proxy
            .as_deref()
            .map(parse_socks5_addr)
            .transpose()
            .context(
                "Nostr discovery requires --proxy to be a SOCKS5 socket address (e.g. socks5h://127.0.0.1:9050)",
            )?;

        let client = build_nostr_client(None, &relays, socks5_proxy, Duration::from_secs(10))
            .await
            .context("failed to connect to Nostr relays")?;
        let nostr_transport = NostrTransport::new(
            client.clone(),
            Vec::new(),
            Duration::from_secs(args.discovery_timeout_secs),
            DEFAULT_HTTP_TIMEOUT,
        );
        let discovered_res = nostr_transport
            .discover_offers(args.hub.as_deref(), args.network.as_deref())
            .await;
        client.shutdown().await;
        let discovered = discovered_res.context("failed to discover Makers over Nostr")?;

        for m in discovered {
            let pubkey_hex = m.peer.to_hex();
            let npub = m.peer.to_bech32().unwrap_or_else(|_| pubkey_hex.clone());
            nostr_fetched.push(OfferEntry {
                url: None,
                npub: Some(npub),
                pubkey: Some(pubkey_hex),
                created_at: m.created_at,
                offer: m.offer,
            });
        }
    }

    if args.json {
        let mut combined = Vec::with_capacity(http_fetched.len() + nostr_fetched.len());
        combined.extend(http_fetched);
        combined.extend(nostr_fetched);
        println!("{}", serde_json::to_string_pretty(&combined)?);
        return Ok(());
    }

    if http_fetched.is_empty() && nostr_fetched.is_empty() {
        println!("No valid Maker offers returned.");
        return Ok(());
    }

    if !http_fetched.is_empty() {
        println!(
            "{:<28} {:<18} {:<10} {:<21} {:<12} {:<12} {:<15} {:<5} {:<30} HUB",
            "URL",
            "MAKER ID",
            "NETWORK",
            "EQUAL RANGE (SAT)",
            "HEADROOM",
            "ECASH SPEND",
            "FEE (BASE+PPM)",
            "DEPTH",
            "MODES"
        );
        println!("{}", "-".repeat(172));
        for entry in &http_fetched {
            let o = &entry.offer;
            let range = format!("{}..{}", o.min_equal_sat, o.max_equal_sat);
            let fee = format!("{}+{}ppm", o.fee_base_sat, o.fee_ppm);
            let modes = format_modes(&o.modes);
            println!(
                "{:<28} {:<18} {:<10} {:<21} {:<12} {:<12} {:<15} {:<5} {:<30} {}",
                entry.url.as_deref().unwrap_or(""),
                o.maker_id,
                o.network,
                range,
                o.max_ecash_change_sat,
                o.max_ecash_spend_sat,
                fee,
                o.min_depth,
                modes,
                o.hub
            );
        }
    }

    if !nostr_fetched.is_empty() {
        if !http_fetched.is_empty() {
            println!();
        }
        println!(
            "{:<64} {:<64} {:<18} {:<10} {:<21} {:<12} {:<12} {:<15} {:<5} {:<30} HUB",
            "NPUB",
            "PUBKEY",
            "MAKER ID",
            "NETWORK",
            "EQUAL RANGE (SAT)",
            "HEADROOM",
            "ECASH SPEND",
            "FEE (BASE+PPM)",
            "DEPTH",
            "MODES"
        );
        println!("{}", "-".repeat(278));
        for entry in &nostr_fetched {
            let o = &entry.offer;
            let range = format!("{}..{}", o.min_equal_sat, o.max_equal_sat);
            let fee = format!("{}+{}ppm", o.fee_base_sat, o.fee_ppm);
            let modes = format_modes(&o.modes);
            println!(
                "{:<64} {:<64} {:<18} {:<10} {:<21} {:<12} {:<12} {:<15} {:<5} {:<30} {}",
                entry.npub.as_deref().unwrap_or(""),
                entry.pubkey.as_deref().unwrap_or(""),
                o.maker_id,
                o.network,
                range,
                o.max_ecash_change_sat,
                o.max_ecash_spend_sat,
                fee,
                o.min_depth,
                modes,
                o.hub
            );
        }
    }

    Ok(())
}
