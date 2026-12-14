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
- Changeless CoinJoin PSBT construction, maker verification, and P2WPKH
  finalization (`zerochange-proto`)
- PoDLE (secp256k1 DLEQ) anti-snooping proofs with SQLite replay persistence
- Nostr orderbook (`kind 38340`) publishing/discovery and NIP-17 (NIP-44 +
  NIP-59 gift-wrapped) P2P round sessions with ephemeral per-round taker keys
  and optional SOCKS5/Tor proxy support
- Maker daemon (`zerochange-maker`) serving Nostr NIP-17, HTTP, or both, with
  SQLite-persisted reservations, unsigned reservation TTLs, token-authenticated
  pre-sign abort, balance-aware headroom tracking, and background `tx-lock`
  settlement polling
- Taker CLI (`zerochange-taker`) with Nostr and HTTP offer discovery, concurrent
  maker signing, automatic conflict-tx abort on post-lock failures, and 2-party
  PayJoin mode
- Full cryptographic integration tests against an in-process `licash-hub`,
  in-process Nostr `MockRelay`, and P2WPKH simulator (`SimChain`), covering
  HTTP and Nostr-only happy paths, flaky-maker conflict refunds, taker
  withholding expiry pay, broadcast-failure conflict refunds, PoDLE replay, TTL
  expiry, and restart persistence

What is not built yet:
- Direct `licash-contracts` wiring in `zerochange-maker` for live graph-20+
  contract headroom and unilateral-exit guard (currently requires
  `--allow-unprotected-dev` on test networks)
- BDK wallet backend (Bitcoin Core descriptor RPC does not export raw keys for
  taker PoDLE proofs, so Core RPC currently requires `--no-podle` makers)
- Arbitrary-amount 2-party PayJoin (current PayJoin mode still uses equal
  outputs)

## Workspace

- `zerochange-proto` — wire types, PoDLE DLEQ proofs, changeless PSBT
  builder/verifier, canonical witness-stripped tx serialization
- `zerochange-btc` — `BitcoinBackend` trait, Bitcoin Core JSON-RPC
  client, and in-memory P2WPKH regtest simulator (`SimChain`)
- `zerochange-core` — `MakerService`, `TakerClient`, and end-to-end tests
- `zerochange-cli` — `zerochange-maker` and `zerochange-taker` binaries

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
both Licash hub HTTP and Nostr relay traffic through Tor.

## License

MIT, see [LICENSE](LICENSE).
