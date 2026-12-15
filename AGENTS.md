# AGENTS.md

Guide for AI coding agents and contributors working in `zerochange`.

## Overview

`zerochange` is a Rust workspace implementing peer-to-peer changeless Bitcoin CoinJoin and arbitrary-amount 2-party PayJoin over [Licash](https://github.com/lichenbtc-org/licash) blind-value ecash `tx-lock`s.

See [docs/protocol.md](docs/protocol.md) for accounting rules, PoDLE DLEQ proofs, round messages, and the Nostr `kind 38340` / NIP-17 transport schema. Where docs and code differ, the code is authoritative.

## Workspace Layout

- `zerochange-proto` — Wire types (`MakerOffer`, `FillRequest`, `SignRequest`, `AbortRequest`), PoDLE (secp256k1 DLEQ) proofs, changeless CoinJoin & arbitrary-amount PayJoin PSBT builder/verifier, P2WPKH witness finalization, and canonical witness-stripped transaction serialization.
- `zerochange-btc` — `ChainSource`, `BitcoinWallet`, `BitcoinBackend`, and `SplitBackend` traits; `CoreRpcBackend` (Bitcoin Core JSON-RPC), `EsploraBackend` (Esplora REST with SOCKS5/Tor proxy support), `BdkWallet` (local P2WPKH descriptor wallet with SQLite/file persistence, RPC/Esplora sync, and PoDLE key export), and `SimChain`/`SimWallet` (in-memory P2WPKH regtest simulator).
- `zerochange-core` — Transport-agnostic `MakerService` + SQLite `MakerStore` + `HeadroomProvider` (`src/maker/`), `TakerClient` + SQLite `TakerStore` crash recovery (`src/taker/`), unified `MakerTransport`/`RoundSession` over HTTP and Nostr NIP-17 (`src/transport/`), and full cryptographic E2E tests (`tests/`).
- `zerochange-cli` — `zerochange-maker` and `zerochange-taker` binaries plus shared CLI helpers (`src/lib.rs`), including `licash-contracts` unilateral-exit guard / `ContractHeadroom` and BDK wallet wiring.

## Build, Test, and Lint

Requires Rust 1.85+ (tested on 1.100). No `bitcoind` or Docker is required for the test suite:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Always run both commands before finishing code changes.

If developing against a local checkout of `licash`, use `.cargo/config.toml` with a `[patch."https://github.com/lichenbtc-org/licash"]` section (do not commit local path patches).

## Critical Protocol & Safety Invariants

Do not weaken or bypass any of these invariants when making changes:

1. **Allowlisted PSBT signing**: `BitcoinWallet::sign_psbt_inputs` MUST refuse (`BtcError::Signing`) if the PSBT contains any wallet-owned input outside `inputs_to_sign`. Never silently sign unapproved inputs.
2. **Maker signing order & state machine**: `MakerService` transitions reservations through `Reserved -> Signing -> Signed` to prevent sign/abort/prune races. Before signing any PSBT input, the Maker MUST verify the PSBT, succeed on `Wallet::accept_tx_lock`, and persist `accepted_lock_id` to SQLite (`MakerStore`). Never release UTXOs on `/v1/abort` once `accepted_lock_id` is recorded.
3. **Taker crash-recovery atomicity**: Before calling `Wallet::lock_tx`, `TakerClient` MUST pre-sign and finalize its conflict transaction and persist it (`TakerRoundState::Locking`) to `TakerStore`. Immediately after `lock_tx` returns, persist `lock_id` (`Locked`). Immediately after finalizing the CoinJoin PSBT and **before** `broadcast`, persist `final_tx_hex` (`Finalized`). `TakerClient::recover_rounds()` MUST stay keyless (using only `ChainSource` + `Wallet`, never `BitcoinWallet` signing keys).
4. **Lichen graph-20+ contract guard**: `zerochange-maker` wires `licash-contracts` unilateral-exit reveal guarding and `ContractHeadroom` by default. `--allow-unprotected-dev` MUST remain forbidden on `ChainProfile::Core30Mainnet`.
5. **Crate boundary**: Keep `zerochange-core` decoupled from `licash-contracts` / Groth16 dependencies via the `HeadroomProvider` trait (wired in `zerochange-cli`).
6. **Arithmetic & canonical tx bytes**: Release builds enable `overflow-checks = true`; use checked/saturating arithmetic for satoshi accounting. Witness-stripped transaction bytes (`empty witnesses` + `empty script_sig`s) must parse under `licash::chain::Transaction::parse` and match `bitcoin::Transaction::compute_txid()`.
7. **Async locking & CLI output hygiene**: Never hold a `std::sync::MutexGuard` across `.await` points. Redact RPC credentials and secrets from `Debug` impls and logs. Tracing logs go to `stderr` so `stdout` stays clean for `--json` output.
8. **Dependency pinning**: `bitcoin = "=0.32.102"` is pinned to match `licash`'s `bitcoin` version; do not bump it independently without verifying compatibility across all `licash*` crates.

## Testing Guidelines

- Add focused unit tests in the owning module (`zerochange-proto`, `zerochange-btc`, `zerochange-core::taker::store`, `zerochange-cli`).
- Add cryptographic end-to-end tests in `zerochange-core/tests/e2e_coinjoin.rs` (HTTP / BDK / crash recovery) and `zerochange-core/tests/e2e_nostr_coinjoin.rs` (Nostr `kind 38340` + NIP-17 over in-process `MockRelay`), reusing `zerochange-core/tests/common/mod.rs`.
- Update `README.md` and `docs/protocol.md` whenever CLI flags, protocol steps, or roadmap status change.

## Commit Convention

Use [Conventional Commits](https://www.conventionalcommits.org/): `type: summary` or `type(scope): summary` (lowercase imperative subject, e.g. `feat(taker): add SQLite crash-recovery persistence`, `fix(maker): guard sign/abort race`, `docs: add AGENTS.md and SECURITY.md`). Common types: `feat`, `fix`, `refactor`, `test`, `docs`, `chore`, `perf`, `ci`.
