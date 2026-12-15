//! `zerochange-taker` CLI for discovering Maker offers, executing changeless CoinJoins/PayJoins,
//! and inspecting LiCash wallet balances and tx-locks.

mod cli;
mod dto;
mod offers;
mod recover;
mod round;
mod status;

use std::path::{Path, PathBuf};

use clap::Parser;
use zerochange_cli::init_tracing;

use crate::cli::{TakerCli, TakerCommand};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = TakerCli::parse();
    init_tracing(cli.json_log);

    match cli.command {
        TakerCommand::Offers(args) => offers::run_offers(args).await,
        TakerCommand::Coinjoin(args) => round::run_coinjoin(*args).await,
        TakerCommand::Pay(args) => round::run_pay(*args).await,
        TakerCommand::Recover(args) => recover::run_recover(args).await,
        TakerCommand::Status(args) => status::run_status(args).await,
    }
}

pub(crate) fn resolved_taker_state_db(wallet: &Path, explicit: Option<&PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path.clone();
    }
    let mut os = wallet.as_os_str().to_os_string();
    os.push(".zerochange-taker.sqlite");
    PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{
        CliPayJoinDirection, CliRoundMode, CoinjoinArgs, CoinjoinTransport, PayArgs, TakerCli,
        TakerCommand,
    };
    use crate::round::parse_recipient_address;
    use nostr::prelude::ToBech32;
    use zerochange_cli::truncate_id;
    use zerochange_core::PayJoinDirectionPreference;
    use zerochange_proto::{estimate_p2wpkh_tx_vbytes, RoundMode};

    #[test]
    fn parse_taker_offers_subcommand() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "offers",
            "--makers",
            "http://127.0.0.1:9101,http://127.0.0.1:9102",
            "--json",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Offers(args) => {
                assert_eq!(
                    args.makers,
                    vec![
                        "http://127.0.0.1:9101".to_string(),
                        "http://127.0.0.1:9102".to_string()
                    ]
                );
                assert!(args.json);
                assert!(args.proxy.is_none());
            }
            other => panic!("expected Offers subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_coinjoin_subcommand_defaults_and_overrides() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://user:pass@127.0.0.1:18443/wallet/taker",
            "--equal-sat",
            "250000",
            "--payment-sat",
            "175000",
            "--makers",
            "http://127.0.0.1:9101,http://127.0.0.1:9102",
            "--mode",
            "payjoin",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--json",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Coinjoin(args) => {
                assert_eq!(args.wallet, PathBuf::from("/tmp/taker.sqlite"));
                assert_eq!(args.hub, "https://hub.example");
                assert_eq!(args.network, "mutinynet");
                assert_eq!(args.equal_sat, 250_000);
                assert_eq!(args.payment_sat, Some(175_000));
                assert_eq!(args.miner_fee_sat, None);
                assert_eq!(args.conflict_fee_sat, None);
                assert_eq!(args.min_makers, 1);
                assert_eq!(args.lock_expiry_blocks, 40);
                assert_eq!(args.min_depth, 6);
                assert_eq!(args.min_confirmations, 1);
                assert_eq!(args.mode, CliRoundMode::Payjoin);
                assert_eq!(RoundMode::from(args.mode), RoundMode::PayJoin);
                assert_eq!(
                    args.recipient.as_deref(),
                    Some("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
                );
                assert!(args.json);
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_status_subcommand() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "status",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "http://127.0.0.1:8080",
            "--proxy",
            "socks5h://127.0.0.1:9050",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Status(args) => {
                assert_eq!(args.wallet, PathBuf::from("/tmp/taker.sqlite"));
                assert_eq!(args.hub.as_deref(), Some("http://127.0.0.1:8080"));
                assert_eq!(args.proxy.as_deref(), Some("socks5h://127.0.0.1:9050"));
                assert!(!args.json);
            }
            other => panic!("expected Status subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_offers_nostr_relays_and_validation() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "offers",
            "--relays",
            "wss://relay1.example,wss://relay2.example",
            "--hub",
            "https://hub.example",
            "--network",
            "mutinynet",
            "--discovery-timeout-secs",
            "12",
            "--json",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Offers(args) => {
                let (makers, relays) = args.validate().unwrap();
                assert!(makers.is_empty());
                assert_eq!(
                    relays,
                    vec![
                        "wss://relay1.example".to_string(),
                        "wss://relay2.example".to_string()
                    ]
                );
                assert_eq!(args.hub.as_deref(), Some("https://hub.example"));
                assert_eq!(args.network.as_deref(), Some("mutinynet"));
                assert_eq!(args.discovery_timeout_secs, 12);
                assert!(args.json);
            }
            other => panic!("expected Offers subcommand, got {other:?}"),
        }

        // Neither --makers nor --relays fails validation.
        let cli_empty = TakerCli::try_parse_from(["zerochange-taker", "offers"]).unwrap();
        match cli_empty.command {
            TakerCommand::Offers(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("--makers or --relays"));
            }
            other => panic!("expected Offers subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_coinjoin_nostr_relays_and_maker_pubkeys() {
        let k1 = nostr::prelude::Keys::generate();
        let k2 = nostr::prelude::Keys::generate();
        let pk1_npub = k1.public_key().to_bech32().unwrap();
        let pk2_hex = k2.public_key().to_hex();
        let pubkeys_arg = format!("{pk1_npub},{pk2_hex}");

        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--equal-sat",
            "500000",
            "--relays",
            "wss://relay1.example,wss://relay2.example",
            "--maker-pubkeys",
            &pubkeys_arg,
            "--discovery-timeout-secs",
            "8",
            "--rpc-timeout-secs",
            "45",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Coinjoin(args) => {
                assert_eq!(args.discovery_timeout_secs, 8);
                assert_eq!(args.rpc_timeout_secs, 45);
                match args.resolve_transport().unwrap() {
                    CoinjoinTransport::Nostr {
                        relays,
                        maker_pubkeys,
                    } => {
                        assert_eq!(
                            relays,
                            vec![
                                "wss://relay1.example".to_string(),
                                "wss://relay2.example".to_string()
                            ]
                        );
                        assert_eq!(maker_pubkeys, vec![k1.public_key(), k2.public_key()]);
                    }
                    other => panic!("expected Nostr transport, got {other:?}"),
                }
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        // Specifying both --makers and --relays is rejected.
        let cli_both = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--equal-sat",
            "500000",
            "--makers",
            "http://127.0.0.1:9101",
            "--relays",
            "wss://relay.example",
        ])
        .unwrap();
        match cli_both.command {
            TakerCommand::Coinjoin(args) => {
                let err = args.resolve_transport().unwrap_err();
                assert!(err.to_string().contains("mutually exclusive"));
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        // Specifying neither --makers nor --relays is rejected.
        let cli_neither = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--equal-sat",
            "500000",
        ])
        .unwrap();
        match cli_neither.command {
            TakerCommand::Coinjoin(args) => {
                let err = args.resolve_transport().unwrap_err();
                assert!(err.to_string().contains("exactly one"));
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_recover_subcommand_and_state_db_resolution() {
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "recover",
            "--wallet",
            "/tmp/taker.sqlite",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--network",
            "regtest",
            "--state-db",
            "/tmp/custom-taker-state.sqlite",
            "--json",
        ])
        .unwrap();

        match cli.command {
            TakerCommand::Recover(args) => {
                assert_eq!(args.wallet, PathBuf::from("/tmp/taker.sqlite"));
                assert_eq!(
                    args.chain.rpc_url.as_deref(),
                    Some("http://127.0.0.1:18443")
                );
                assert!(args.chain.esplora_url.is_none());
                assert!(args.validate().is_ok());
                assert_eq!(args.network, "regtest");
                assert!(args.hub.is_none());
                assert!(args.json);
                assert_eq!(
                    resolved_taker_state_db(&args.wallet, args.state_db.as_ref()),
                    PathBuf::from("/tmp/custom-taker-state.sqlite")
                );
                assert_eq!(
                    resolved_taker_state_db(&args.wallet, None),
                    PathBuf::from("/tmp/taker.sqlite.zerochange-taker.sqlite")
                );
            }
            other => panic!("expected Recover subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_taker_pay_subcommand_directions_fees_and_transports() {
        // Defaults: --direction auto, dynamic fees (None), --allow-unprotected-dev false, HTTP transport.
        let cli_auto = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();

        match cli_auto.command {
            TakerCommand::Pay(args) => {
                assert_eq!(args.network, "mutinynet");
                assert_eq!(args.recipient, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
                assert_eq!(args.amount_sat, 150_000);
                assert_eq!(args.direction, CliPayJoinDirection::Auto);
                assert_eq!(
                    PayJoinDirectionPreference::from(args.direction),
                    PayJoinDirectionPreference::Auto
                );
                assert_eq!(args.miner_fee_sat, None);
                assert_eq!(args.conflict_fee_sat, None);
                assert_eq!(args.lock_expiry_blocks, 40);
                assert_eq!(args.min_depth, 6);
                assert_eq!(args.min_confirmations, 1);
                assert!(!args.allow_unprotected_dev);
                assert!(!args.json);
                match args.resolve_transport().unwrap() {
                    CoinjoinTransport::Http { maker_urls } => {
                        assert_eq!(maker_urls, vec!["http://127.0.0.1:9101".to_string()]);
                    }
                    other => panic!("expected Http transport, got {other:?}"),
                }
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // Explicit --direction sweep, fee overrides, --allow-unprotected-dev, and Nostr transport.
        let maker_key = nostr::prelude::Keys::generate();
        let maker_npub = maker_key.public_key().to_bech32().unwrap();
        let cli_sweep = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "120000",
            "--direction",
            "sweep",
            "--miner-fee-sat",
            "1200",
            "--conflict-fee-sat",
            "800",
            "--allow-unprotected-dev",
            "--relays",
            "wss://relay.example",
            "--maker-pubkeys",
            &maker_npub,
            "--json",
        ])
        .unwrap();

        match cli_sweep.command {
            TakerCommand::Pay(args) => {
                assert_eq!(args.direction, CliPayJoinDirection::Sweep);
                assert_eq!(
                    PayJoinDirectionPreference::from(args.direction),
                    PayJoinDirectionPreference::ChangeSweep
                );
                assert_eq!(args.miner_fee_sat, Some(1_200));
                assert_eq!(args.conflict_fee_sat, Some(800));
                assert!(args.allow_unprotected_dev);
                assert!(args.json);
                match args.resolve_transport().unwrap() {
                    CoinjoinTransport::Nostr {
                        relays,
                        maker_pubkeys,
                    } => {
                        assert_eq!(relays, vec!["wss://relay.example".to_string()]);
                        assert_eq!(maker_pubkeys, vec![maker_key.public_key()]);
                    }
                    other => panic!("expected Nostr transport, got {other:?}"),
                }
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // Explicit --direction topup.
        let cli_topup = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "300000",
            "--direction",
            "topup",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();

        match cli_topup.command {
            TakerCommand::Pay(args) => {
                assert_eq!(args.direction, CliPayJoinDirection::Topup);
                assert_eq!(
                    PayJoinDirectionPreference::from(args.direction),
                    PayJoinDirectionPreference::TopUp
                );
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // Mutually exclusive --makers and --relays rejected.
        let cli_both = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
            "--makers",
            "http://127.0.0.1:9101",
            "--relays",
            "wss://relay.example",
        ])
        .unwrap();
        match cli_both.command {
            TakerCommand::Pay(args) => {
                let err = args.resolve_transport().unwrap_err();
                assert!(err.to_string().contains("mutually exclusive"));
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // Missing both --makers and --relays rejected.
        let cli_neither = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
        ])
        .unwrap();
        match cli_neither.command {
            TakerCommand::Pay(args) => {
                let err = args.resolve_transport().unwrap_err();
                assert!(err.to_string().contains("exactly one"));
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }
    }

    #[test]
    fn validate_coinjoin_and_pay_lock_expiry_and_fee_args() {
        let min_conflict_fee = estimate_p2wpkh_tx_vbytes(1, 1);
        assert_eq!(min_conflict_fee, 110);

        let parse_coinjoin = |extra: &[&str]| -> Box<CoinjoinArgs> {
            let mut argv = vec![
                "zerochange-taker",
                "coinjoin",
                "--wallet",
                "/tmp/taker.sqlite",
                "--hub",
                "https://hub.example",
                "--rpc-url",
                "http://127.0.0.1:18443",
                "--equal-sat",
                "250000",
                "--makers",
                "http://127.0.0.1:9101",
            ];
            argv.extend_from_slice(extra);
            match TakerCli::try_parse_from(argv).unwrap().command {
                TakerCommand::Coinjoin(args) => args,
                other => panic!("expected Coinjoin subcommand, got {other:?}"),
            }
        };

        let parse_pay = |extra: &[&str]| -> Box<PayArgs> {
            let mut argv = vec![
                "zerochange-taker",
                "pay",
                "--wallet",
                "/tmp/taker.sqlite",
                "--hub",
                "https://hub.example",
                "--rpc-url",
                "http://127.0.0.1:18443",
                "--recipient",
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
                "--amount-sat",
                "150000",
                "--makers",
                "http://127.0.0.1:9101",
            ];
            argv.extend_from_slice(extra);
            match TakerCli::try_parse_from(argv).unwrap().command {
                TakerCommand::Pay(args) => args,
                other => panic!("expected Pay subcommand, got {other:?}"),
            }
        };

        // Defaults and exact minimum boundary values pass validation.
        assert!(parse_coinjoin(&[]).validate().is_ok());
        assert!(parse_pay(&[]).validate().is_ok());
        assert!(parse_coinjoin(&[
            "--lock-expiry-blocks",
            "2",
            "--conflict-fee-sat",
            "110",
            "--miner-fee-sat",
            "1",
        ])
        .validate()
        .is_ok());
        assert!(parse_pay(&[
            "--lock-expiry-blocks",
            "2",
            "--conflict-fee-sat",
            "110",
            "--miner-fee-sat",
            "1",
        ])
        .validate()
        .is_ok());

        // --lock-expiry-blocks < 2 is rejected on both coinjoin and pay.
        for bad_expiry in ["0", "1"] {
            let cj_err = parse_coinjoin(&["--lock-expiry-blocks", bad_expiry])
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                cj_err.contains("--lock-expiry-blocks") && cj_err.contains("(start, expiry)"),
                "unexpected coinjoin expiry error: {cj_err}"
            );

            let pay_err = parse_pay(&["--lock-expiry-blocks", bad_expiry])
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                pay_err.contains("--lock-expiry-blocks") && pay_err.contains("(start, expiry)"),
                "unexpected pay expiry error: {pay_err}"
            );
        }

        // --conflict-fee-sat < 110 is rejected on both coinjoin and pay.
        for bad_conflict_fee in ["0", "109"] {
            let cj_err = parse_coinjoin(&["--conflict-fee-sat", bad_conflict_fee])
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                cj_err.contains("conflict fee must be at least 1 sat/vB"),
                "unexpected coinjoin conflict fee error: {cj_err}"
            );

            let pay_err = parse_pay(&["--conflict-fee-sat", bad_conflict_fee])
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                pay_err.contains("conflict fee must be at least 1 sat/vB"),
                "unexpected pay conflict fee error: {pay_err}"
            );
        }

        // --miner-fee-sat 0 is rejected on both coinjoin and pay.
        let cj_err = parse_coinjoin(&["--miner-fee-sat", "0"])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            cj_err.contains("--miner-fee-sat"),
            "unexpected coinjoin miner fee error: {cj_err}"
        );

        let pay_err = parse_pay(&["--miner-fee-sat", "0"])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            pay_err.contains("--miner-fee-sat"),
            "unexpected pay miner fee error: {pay_err}"
        );

        // --rpc-timeout-secs 0 is rejected in HTTP mode too (not silently clamped).
        let cj_timeout_err = parse_coinjoin(&["--rpc-timeout-secs", "0"])
            .resolve_transport()
            .unwrap_err()
            .to_string();
        assert!(cj_timeout_err.contains("--rpc-timeout-secs"));
        let pay_timeout_err = parse_pay(&["--rpc-timeout-secs", "0"])
            .resolve_transport()
            .unwrap_err()
            .to_string();
        assert!(pay_timeout_err.contains("--rpc-timeout-secs"));

        // Zero --min-makers / --equal-sat / --amount-sat are rejected.
        let min_makers_err = parse_coinjoin(&["--min-makers", "0"])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(min_makers_err.contains("--min-makers"));
        let zero_equal = match TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--equal-sat",
            "0",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap()
        .command
        {
            TakerCommand::Coinjoin(args) => args,
            other => panic!("expected Coinjoin, got {other:?}"),
        };
        assert!(zero_equal
            .validate()
            .unwrap_err()
            .to_string()
            .contains("--equal-sat"));

        let zero_amount = match TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "0",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap()
        .command
        {
            TakerCommand::Pay(args) => args,
            other => panic!("expected Pay, got {other:?}"),
        };
        assert!(zero_amount
            .validate()
            .unwrap_err()
            .to_string()
            .contains("--amount-sat"));
    }

    #[test]
    fn parse_and_validate_taker_esplora_flags() {
        let (ext, _) =
            zerochange_btc::BdkWallet::generate_descriptors(bitcoin::Network::Signet).unwrap();

        // `pay --esplora-url ... --bdk-descriptor ...` parses and validates cleanly.
        let cli_pay_ok = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--bdk-descriptor",
            &ext,
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_pay_ok.command {
            TakerCommand::Pay(args) => {
                assert!(args.btc.rpc_url.is_none());
                assert_eq!(
                    args.btc.esplora_url.as_deref(),
                    Some("https://mutinynet.com/api")
                );
                assert!(args.validate().is_ok());
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // `pay --esplora-url ...` without `--bdk-descriptor` fails validation.
        let cli_pay_no_bdk = TakerCli::try_parse_from([
            "zerochange-taker",
            "pay",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--recipient",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--amount-sat",
            "150000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_pay_no_bdk.command {
            TakerCommand::Pay(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("--bdk-descriptor"));
            }
            other => panic!("expected Pay subcommand, got {other:?}"),
        }

        // `coinjoin --rpc-url ... --esplora-url ...` fails validation.
        let cli_cj_both = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--bdk-descriptor",
            &ext,
            "--equal-sat",
            "250000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_cj_both.command {
            TakerCommand::Coinjoin(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("mutually exclusive"));
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        // `coinjoin --esplora-url ... --bdk-descriptor ...` passes validation,
        // and `--esplora-url` without `--bdk-descriptor` fails.
        let cli_cj_ok = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--bdk-descriptor",
            &ext,
            "--equal-sat",
            "250000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_cj_ok.command {
            TakerCommand::Coinjoin(args) => {
                assert!(args.validate().is_ok());
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        let cli_cj_no_bdk = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--esplora-url",
            "https://mutinynet.com/api",
            "--equal-sat",
            "250000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        match cli_cj_no_bdk.command {
            TakerCommand::Coinjoin(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("--bdk-descriptor"));
            }
            other => panic!("expected Coinjoin subcommand, got {other:?}"),
        }

        // `recover --esplora-url https://mutinynet.com/api` parses & validates cleanly WITHOUT --bdk-descriptor.
        let cli_recover_esplora = TakerCli::try_parse_from([
            "zerochange-taker",
            "recover",
            "--wallet",
            "/tmp/taker.sqlite",
            "--esplora-url",
            "https://mutinynet.com/api",
        ])
        .unwrap();
        match cli_recover_esplora.command {
            TakerCommand::Recover(args) => {
                assert!(args.chain.rpc_url.is_none());
                assert_eq!(
                    args.chain.esplora_url.as_deref(),
                    Some("https://mutinynet.com/api")
                );
                assert!(args.validate().is_ok());
            }
            other => panic!("expected Recover subcommand, got {other:?}"),
        }

        // `recover` with both --rpc-url and --esplora-url fails validation.
        let cli_recover_both = TakerCli::try_parse_from([
            "zerochange-taker",
            "recover",
            "--wallet",
            "/tmp/taker.sqlite",
            "--rpc-url",
            "http://127.0.0.1:18443",
            "--esplora-url",
            "https://mutinynet.com/api",
        ])
        .unwrap();
        match cli_recover_both.command {
            TakerCommand::Recover(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("mutually exclusive"));
            }
            other => panic!("expected Recover subcommand, got {other:?}"),
        }

        // `recover` with neither --rpc-url nor --esplora-url fails validation.
        let cli_recover_neither = TakerCli::try_parse_from([
            "zerochange-taker",
            "recover",
            "--wallet",
            "/tmp/taker.sqlite",
        ])
        .unwrap();
        match cli_recover_neither.command {
            TakerCommand::Recover(args) => {
                let err = args.validate().unwrap_err();
                assert!(err.to_string().contains("--rpc-url"));
                assert!(err.to_string().contains("--esplora-url"));
            }
            other => panic!("expected Recover subcommand, got {other:?}"),
        }
    }

    #[test]
    fn taker_cli_debug_redacts_secrets_and_helpers_handle_utf8_and_whitespace() {
        let (ext, _) =
            zerochange_btc::BdkWallet::generate_descriptors(bitcoin::Network::Signet).unwrap();
        let cli = TakerCli::try_parse_from([
            "zerochange-taker",
            "coinjoin",
            "--wallet",
            "/tmp/taker.sqlite",
            "--hub",
            "https://hub.example",
            "--rpc-url",
            "http://alice:supersecretpass@127.0.0.1:18443",
            "--bdk-descriptor",
            &ext,
            "--proxy",
            "socks5h://proxyuser:proxypass@127.0.0.1:9050",
            "--equal-sat",
            "250000",
            "--makers",
            "http://127.0.0.1:9101",
        ])
        .unwrap();
        let dbg = format!("{cli:?}");
        assert!(!dbg.contains("supersecretpass"));
        assert!(!dbg.contains(&ext));
        assert!(!dbg.contains("proxypass"));

        // Trimming whitespace around --recipient succeeds.
        let addr = parse_recipient_address(
            "  tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx \n",
            bitcoin::Network::Signet,
        )
        .unwrap();
        assert_eq!(
            addr.to_string(),
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        );

        // Multi-byte UTF-8 truncation never panics.
        let multi = "🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐";
        assert_eq!(truncate_id(multi, 16).chars().count(), 16);
    }
}
