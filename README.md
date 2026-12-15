# zerochange

Peer-to-peer Bitcoin **Bidirectional Zero-Change PayJoin** and changeless CoinJoin over [Licash](https://github.com/lichenbtc-org/licash) blind-value ecash `tx-lock`s.

In an ordinary Bitcoin payment or CoinJoin, leftover change outputs leak input-output links (via subset-sum / Common Input Ownership Heuristics) and waste blockspace. `zerochange` moves residual change and maker fees offchain into Licash blind-value ecash notes locked atomically to the Bitcoin transaction via Licash's `tx-lock` primitive—producing strictly **2-output zero-change PayJoin transactions** (indistinguishable from ordinary spends, requiring no merchant PayJoin server) as well as changeless multi-maker CoinJoins.

## How it works

### 1. Bidirectional Zero-Change PayJoin (`zerochange-taker pay`)

A taker paying any static Bitcoin address $P$ pairs with a single maker sharing a Licash hub (`tx-locks`, graph 20+), automatically picking the direction from the taker's UTXOs and Licash balance (`--direction auto|sweep|topup`):

- **Change-Sweep (`change_sweep` — Taker has excess onchain BTC, $U_T > P + M$):**
  1. No pre-existing Licash balance is required for the taker.
  2. The maker contributes an unreserved P2WPKH UTXO $U_M$ large enough to fund an emergency conflict transaction ($U_M \ge 546 + \text{conflict\_fee\_buffer}$) and receives a single output $U_M + \Delta_T$ (where $\Delta_T = U_T - P - M$).
  3. The maker pre-signs a conflict transaction and creates a reverse Licash `tx-lock` paying the taker $\Delta_T - F_M$ in blind-value ecash.
  4. The taker verifies the `tx-lock` (`Wallet::accept_tx_lock`) and signs its input; the maker signs, finalizes, and broadcasts the **2-output, zero-change** transaction.
  5. Result: the recipient gets $P$, the taker's toxic change disappears into private Licash ecash, and the maker consolidates onchain BTC while earning $F_M$.

- **Top-Up (`pay_join` with `target_delta_sat` — Taker spends Licash + L1, $U_T < P + M$):**
  1. The maker shrinks its UTXO to a single output $U_M - \Delta_{\text{topup}}$ (where $\Delta_{\text{topup}} = P + M - U_T$).
  2. The taker pre-signs a conflict transaction and creates a Licash `tx-lock` paying the maker $\Delta_{\text{topup}} + F_M$.
  3. The maker verifies the PSBT and `tx-lock` (`Wallet::accept_tx_lock`), signs its input, and the taker finalizes and broadcasts the **2-output, zero-change** transaction.
  4. Result: makers self-rebalance across both directions—spending ecash in Change-Sweep rounds and refilling ecash in Top-Up rounds while earning fees in both.

### 2. Changeless Multi-Maker CoinJoin (`zerochange-taker coinjoin`)

A round has one taker and one or more makers sharing a Licash hub (`tx-locks`, graph 20+):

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
- Bidirectional Zero-Change 2-party PayJoin (`ChangeSweep` reverse `tx-lock` +
  `TopUp` exact-delta `tx-lock`, strictly 2-output zero-change txs with `Auto`
  direction selection and self-rebalancing makers), changeless multi-maker
  CoinJoin, and P2WPKH finalization (`zerochange-proto`)
- Dynamic feerate estimation (`ChainSource::estimate_feerate_sat_per_vb` via
  Bitcoin Core `estimatesmartfee` / `getmempoolinfo`, Esplora `/fee-estimates`,
  and configurable `SimChain` feerate) with exact script-aware SegWit vbyte sizing
- PoDLE (secp256k1 DLEQ) anti-snooping proofs with SQLite replay persistence
- Split `ChainSource` + `BitcoinWallet` traits (`zerochange-btc`) with Bitcoin
  Core JSON-RPC, Esplora REST (`EsploraBackend`, with SOCKS5/Tor proxy support
  and fast BDK Esplora sync so no local `bitcoind` is required), local BDK P2WPKH
  descriptor wallet (`BdkWallet`, enabling full Taker PoDLE proofs without
  `--no-podle`), and in-memory `SimChain` simulator
- Unified `MakerTransport` / `RoundSession` across Nostr orderbook (`kind 38340`)
  + NIP-17 (NIP-44 + NIP-59 gift-wrapped) P2P sessions and direct HTTP (including
  `/v1/sweep/lock` and `/v1/sweep/finalize`), with ephemeral per-round taker keys
  and SOCKS5/Tor proxy support
- Maker daemon (`zerochange-maker`) serving Nostr NIP-17, HTTP, or both, with
  SQLite-persisted reservations and outgoing `ChangeSweep` crash recovery
  (`outgoing_sweeps` pre-signed conflict tx before `lock_tx`, finalized tx before
  broadcast, automatic flaky-taker conflict refunds), dynamic `max_ecash_spend_sat`
  advertising (`--max-ecash-spend`, `--sweep-sign-timeout-secs`), allowlisted
  PSBT input signing, `licash-contracts` graph-20+ unilateral-exit reveal guard +
  live `ContractHeadroom` (with `--allow-unprotected-dev` override on test
  networks), and background settlement/recovery polling
- Taker CLI (`zerochange-taker`) with first-class `pay` (`--direction auto|sweep|topup`)
  and `coinjoin` subcommands, dynamic feerates, Nostr and HTTP offer discovery,
  `licash-contracts` reveal guard for incoming `ChangeSweep` `tx-lock`s,
  SQLite crash-recovery persistence (`zerochange-taker recover` keyless recovery +
  owed `ChangeSweep` lock settlement), and automatic conflict-tx abort on
  post-lock failures
- Full cryptographic integration tests against an in-process `licash-hub`,
  in-process Nostr `MockRelay`, `BdkWallet`, and P2WPKH simulator (`SimChain`),
  covering HTTP and Nostr bidirectional Zero-Change PayJoin (`ChangeSweep` from
  zero ecash, `TopUp`, `Auto` maker self-rebalancing, flaky-taker conflict
  refunds, Maker SQLite crash recovery), HTTP/Nostr/BDK CoinJoin happy paths,
  flaky-maker conflict refunds, taker withholding expiry pay, keyless taker crash
  recovery, unoffered-input rejection, concurrent sign/abort race protection,
  PoDLE replay, TTL expiry, and restart persistence

What is not built yet:
- Multi-UTXO Maker coin selection and post-lock fee-ladder / CPFP fee-bumping for
  stuck conflict transactions

## Workspace

- `zerochange-proto` — wire types, PoDLE DLEQ proofs, changeless CoinJoin &
  arbitrary-amount PayJoin PSBT builder/verifier, canonical witness-stripped tx
  serialization
- `zerochange-btc` — `ChainSource` + `BitcoinWallet` + `SplitBackend` traits,
  Bitcoin Core JSON-RPC client, Esplora REST backend (`EsploraBackend`), BDK
  P2WPKH descriptor wallet (`BdkWallet` with RPC & Esplora sync), and in-memory
  P2WPKH regtest simulator (`SimChain`)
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

Discover makers on Nostr and send a **Zero-Change PayJoin** payment (automatically sweeping onchain change into Licash or topping up from Licash):

```sh
cargo run --bin zerochange-taker -- offers \
  --relays wss://relay.example \
  --hub http://127.0.0.1:38338

cargo run --bin zerochange-taker -- pay \
  --wallet ./taker.sqlite \
  --hub http://127.0.0.1:38338 \
  --rpc-url http://licash:licash@127.0.0.1:18443/wallet/taker \
  --network regtest \
  --recipient bcrt1q... \
  --amount-sat 80000 \
  --direction auto \
  --min-depth 1 \
  --relays wss://relay.example \
  --allow-unprotected-dev
```

Or run a multi-maker changeless CoinJoin round:

```sh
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
Licash hub HTTP, Esplora HTTP, direct HTTP makers, and Nostr relay traffic
through Tor. Miner and conflict fees are estimated dynamically from
`estimatesmartfee` or Esplora `/fee-estimates` unless overridden via
`--miner-fee-sat` / `--conflict-fee-sat`.

Pass `--bdk-descriptor 'wpkh(tprv.../84h/1h/0h/0/*)'` (with optional
`--bdk-change-descriptor`, `--bdk-db`, and `--bdk-birthday`) on either binary
to use a local BDK P2WPKH descriptor wallet with full Taker PoDLE support. To
run **without a local `bitcoind`**, replace `--rpc-url` with `--esplora-url`
(paired with `--bdk-descriptor` for signing commands, or keyless for `recover`):

```sh
cargo run --bin zerochange-taker -- pay \
  --wallet ./taker.sqlite \
  --hub https://hub.example \
  --esplora-url https://mutinynet.com/api \
  --bdk-descriptor 'wpkh(tprv.../84h/1h/0h/0/*)' \
  --network mutinynet \
  --recipient tb1q... \
  --amount-sat 80000 \
  --direction auto \
  --relays wss://relay.example
```

If a taker process is interrupted mid-round (or has pending incoming
`ChangeSweep` `tx-lock`s to settle), run (with either `--rpc-url` or
`--esplora-url`, no Bitcoin signing keys required):

```sh
cargo run --bin zerochange-taker -- recover \
  --wallet ./taker.sqlite \
  --esplora-url https://mutinynet.com/api \
  --network mutinynet
```

## License

MIT, see [LICENSE](LICENSE).
