# zerochange

Peer-to-peer Bitcoin CoinJoin where makers create no change outputs onchain.

In a normal CoinJoin, each maker brings an arbitrary UTXO, receives an equal
output, and leaves behind a unique change output that leaks input-output links
and adds transaction weight. `zerochange` moves each maker's change and maker
fee offchain into [Licash](https://github.com/lichenbtc-org/licash) blind-value
ecash notes, locked atomically to the CoinJoin transaction with Licash's
`tx-lock` primitive.

## How it works

A round has one taker and one or more makers sharing a Licash hub that advertises
`tx-locks` (graph 20+):

1. Each maker contributes an input $U_i \ge E$ and receives a single onchain
   output of size $E$ (no maker change output).
2. The excess $U_i - E$ stays onchain in the taker's residual output (or is
   absorbed into the miner fee if below dust).
3. Before any maker signs the CoinJoin PSBT `X`, the taker creates a single
   Licash `tx-lock` paying each maker $(U_i - E) + F_i$ in blind-value notes
   and hands each maker its `TxHandover` (`LCTL`).
4. Each maker verifies the PSBT and calls `Wallet::accept_tx_lock`, which checks
   the hub certificate, exact payout, and that a live Lichen contract covers the
   claim onchain. Only then does the maker sign its input.
5. Once `X` confirms at depth, the hub pays each maker. If a maker flakes or
   signing/broadcast fails after locking, the taker broadcasts a conflict
   transaction spending one of its own inputs and the lock refunds. If the taker
   withholds `X` without broadcasting a conflict, the lock pays the makers by
   default once `expiry + depth` passes.

Because Licash uses blind-value notes, the hub sees `X` to decide inclusion but
does not learn individual payout amounts and cannot link subsequent ecash spends
back to the CoinJoin.

See [docs/protocol.md](docs/protocol.md) for the exact accounting, PoDLE
anti-snooping proof, wire format, and Nostr `kind 38340` offer schema.

## Status

Early working prototype (regtest / test networks). Do not use with mainnet funds.

What works today:
- Changeless CoinJoin and arbitrary-amount 2-party PayJoin PSBT construction,
  maker verification, and P2WPKH finalization (`zerochange-proto`)
- PoDLE (secp256k1 DLEQ) anti-snooping proofs with SQLite replay persistence
- Split `ChainSource` + `BitcoinWallet` traits (`zerochange-btc`) with Bitcoin
  Core JSON-RPC, local BDK P2WPKH descriptor wallet (`BdkWallet`, enabling full
  Taker PoDLE proofs without `--no-podle`), and in-memory `SimChain` simulator
- Unified `MakerTransport` / `RoundSession` across Nostr orderbook (`kind 38340`)
  + NIP-17 (NIP-44 + NIP-59 gift-wrapped) P2P sessions and direct HTTP, with
  ephemeral per-round taker keys and SOCKS5/Tor proxy support
- Maker daemon (`zerochange-maker`) serving Nostr NIP-17, HTTP, or both, with
  SQLite-persisted reservations, unsigned reservation TTLs, token-authenticated
  pre-sign abort, allowlisted PSBT input signing, `licash-contracts` graph-20+
  unilateral-exit reveal guard + live `ContractHeadroom` (with `--allow-unprotected-dev`
  override on test networks), and background `tx-lock` settlement polling
- Taker CLI (`zerochange-taker`) with Nostr and HTTP offer discovery, concurrent
  maker fills/signing, SQLite crash-recovery persistence (pre-signed conflict
  transactions persisted before `lock_tx`, finalized CoinJoin persisted before
  broadcast, `zerochange-taker recover` keyless recovery subcommand), automatic
  conflict-tx abort on post-lock failures, and arbitrary-amount 2-party PayJoin
  mode (`--mode payjoin --payment-sat`)
- Full cryptographic integration tests against an in-process `licash-hub`,
  in-process Nostr `MockRelay`, `BdkWallet`, and P2WPKH simulator (`SimChain`),
  covering HTTP, Nostr-only, BDK + PoDLE, and arbitrary-amount PayJoin happy
  paths, flaky-maker conflict refunds, taker withholding expiry pay,
  broadcast-failure conflict refunds, keyless taker crash recovery (post-lock
  conflict refund, post-finalization CoinJoin completion, and rejected-CoinJoin
  conflict fallback), unoffered-input attack rejection, concurrent sign/abort
  race protection, PoDLE replay, TTL expiry, and restart persistence

What is not built yet:
- Esplora / Electrum `ChainSource` implementation (currently BDK syncs via
  Bitcoin Core JSON-RPC)
- Multi-UTXO Maker coin selection and dynamic feerate estimation

## Workspace

- `zerochange-proto` — wire types, PoDLE DLEQ proofs, changeless CoinJoin &
  arbitrary-amount PayJoin PSBT builder/verifier, canonical witness-stripped tx
  serialization
- `zerochange-btc` — `ChainSource` + `BitcoinWallet` + `SplitBackend` traits,
  Bitcoin Core JSON-RPC client, BDK P2WPKH descriptor wallet (`BdkWallet`), and
  in-memory P2WPKH regtest simulator (`SimChain`)
- `zerochange-core` — transport-agnostic `MakerService` + SQLite `MakerStore` +
  `HeadroomProvider`, unified `MakerTransport` (HTTP + Nostr NIP-17),
  `TakerClient`, and end-to-end tests
- `zerochange-cli` — `zerochange-maker` and `zerochange-taker` binaries with
  `licash-contracts` guard/headroom and BDK descriptor wallet wiring

## Build and test

Requires Rust 1.85+ (tested on 1.100). No `bitcoind` or Docker needed for the
test suite:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

If you are hacking against a local checkout of `licash`, add a `[patch]` section
in `.cargo/config.toml` pointing `https://github.com/lichenbtc-org/licash` to
your local path.

## CLI usage (regtest / Mutinynet)

Initialize and fund a Licash wallet first using `licash-wallet`, then run a
maker over Nostr (no open inbound port required, optionally over Tor SOCKS5):

```sh
cargo run --bin zerochange-maker -- \
  --wallet ./maker.sqlite \
  --hub http://127.0.0.1:38338 \
  --rpc-url http://licash:licash@127.0.0.1:18443/wallet/maker1 \
  --network regtest \
  --relays wss://relay.example \
  --no-http \
  --max-ecash-change 500000 \
  --no-podle \
  --allow-unprotected-dev
```

Discover makers on Nostr and run a round over NIP-17 gift-wrapped DMs:

```sh
cargo run --bin zerochange-taker -- offers \
  --relays wss://relay.example \
  --hub http://127.0.0.1:38338

cargo run --bin zerochange-taker -- coinjoin \
  --wallet ./taker.sqlite \
  --hub http://127.0.0.1:38338 \
  --rpc-url http://licash:licash@127.0.0.1:18443/wallet/taker \
  --network regtest \
  --equal-sat 5000000 \
  --min-depth 1 \
  --relays wss://relay.example
```

Direct HTTP mode is also supported via `--listen` (maker) and `--makers`
(taker) for local testing. Pass `--proxy socks5h://127.0.0.1:9050` to route
Licash hub HTTP, direct HTTP makers, and Nostr relay traffic through Tor.

Pass `--bdk-descriptor 'wpkh(tprv.../84h/1h/0h/0/*)'` (with optional
`--bdk-change-descriptor`, `--bdk-db`, and `--bdk-birthday`) on either binary
to use a local BDK P2WPKH descriptor wallet with full Taker PoDLE support.

For an arbitrary-amount 2-party changeless PayJoin (no equal-output
fingerprint), pass `--mode payjoin --payment-sat <amount> --recipient <addr>`
with `--equal-sat` set to the Maker's onchain output denomination.

If a taker process is interrupted mid-round, recover in-flight `tx-lock`s
(re-broadcasting the persisted finalized CoinJoin or pre-signed conflict
transaction and polling hub settlement, without requiring Bitcoin signing keys):

```sh
cargo run --bin zerochange-taker -- recover \
  --wallet ./taker.sqlite \
  --rpc-url http://licash:licash@127.0.0.1:18443 \
  --network regtest
```

## License

MIT, see [LICENSE](LICENSE).
