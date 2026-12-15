# Protocol

This document describes the `zerochange` round protocol, accounting rules,
anti-snooping proofs, and wire messages. Where this document and the code
differ, the code is authoritative.

## Accounting

### Bidirectional Zero-Change 2-Party PayJoin (`change_sweep` and `pay_join` Top-Up)

A taker paying recipient amount $P \ge 546$ sat with taker input total $U_T$ and
miner fee $M$ pairs with a single maker bringing input total $U_M$:

- **Change-Sweep (`mode = "change_sweep"`, Maker → Taker `tx-lock`)**:
  Used when $U_T > P + M$. Let taker excess $\Delta_T = U_T - P - M > F_M$,
  where $F_M = \text{fee\_base} + \lceil \Delta_T \cdot \text{fee\_ppm} / 10^6 \rceil$.
  - Onchain outputs (strictly 2 outputs, **zero change for either party**):
    - Recipient receives $P$
    - Maker receives $E_M = U_M + \Delta_T$
  - Offchain `tx-lock` (funded by **Maker** to **Taker**): $P_{\text{offchain}} = \Delta_T - F_M > 0$.

- **Top-Up (`mode = "pay_join"` with `target_delta_sat = Some(Δ)`, Taker → Maker `tx-lock`)**:
  Used when $U_T < P + M$. Let deficit $\Delta = (P + M) - U_T > 0$ with
  $U_M - \Delta \ge 546$ sat and $F_M = \text{fee\_base} + \lceil \Delta \cdot \text{fee\_ppm} / 10^6 \rceil$.
  - Onchain outputs (strictly 2 outputs, **zero change for either party**):
    - Recipient receives $P$
    - Maker receives $E_M = U_M - \Delta$
  - Offchain `tx-lock` (funded by **Taker** to **Maker**): $P_{\text{offchain}} = \Delta + F_M > 0$.

### Changeless Multi-Maker CoinJoin (`mode = "coin_join"`)

A round has equal output denomination $E \ge 546$ sat, target miner fee $M$,
taker input total $U_T$, and $N \in [1, 63]$ makers.

For each maker $i$:
- Input total $U_i \ge E$
- Fee $F_i = \text{fee\_base}_i + \lceil E \cdot \text{fee\_ppm}_i / 10^6 \rceil$
- Onchain excess $\Delta_i = U_i - E \ge 0$
- Offchain Licash `tx-lock` payout $P_i = \Delta_i + F_i > 0$

Outputs of the CoinJoin transaction `X`:
- $N$ outputs of value $E$ to each maker's fresh `equal_address`
- $1$ output of value $P$ to the taker's `equal_address` (where $P = E$ in
  `coin_join` mode, or an arbitrary recipient amount $P \ge 546$ sat in
  2-party `pay_join` mode)
- At most $1$ taker residual output of value:

$$C_T = \left(U_T + \sum_{i=1}^{N} \Delta_i\right) - P - M$$

If $C_T \ge 546$ sat, a single output of $C_T$ is added to `taker.change_address`.
If $0 \le C_T < 546$ sat, $C_T$ is absorbed into the miner fee and `X` has zero
change outputs of any kind. If $C_T < 0$, construction fails before any lock is
created.

Inputs and outputs are shuffled prior to computing the canonical witness-stripped
transaction bytes (`bitcoin::consensus::encode::serialize` with empty witnesses
and empty `script_sig`s), which must parse cleanly under
`licash::chain::Transaction::parse` and match `X.compute_txid()`.

## PoDLE anti-snooping

To limit free orderbook UTXO probing, makers with `require_podle: true` require
a Proof of Discrete Log Equivalence (PoDLE) in `POST /v1/fill` bound to one of
the taker's unspent P2WPKH UTXOs (`outpoint`, compressed pubkey $P = xG$):

- Alternate generator $J$ derived deterministically via hash-and-increment on
  `SHA256("zerochange/podle/J" || counter_be32)`
- Commitment point $P_2 = xJ$ and commitment tag
  $C = \text{SHA256}(\texttt{"zerochange/podle/commit"} \Vert P_2)$
- Non-interactive Schnorr DLEQ proof $\mathrm{PK}\{x : P = xG \land P_2 = xJ\}$
  with Fiat-Shamir challenge hashed over
  `(round_id, outpoint, P, P_2, R_1, R_2)`

A maker accepts a fill only if:
1. The DLEQ proof verifies for `round_id`.
2. $C$ is not already recorded in the maker's persistent `used_podle` table.
3. `outpoint` is unspent on Bitcoin and its `scriptPubKey` equals the P2WPKH
   script for $P$.

Makers running with `--no-podle` advertise `require_podle: false` in
`MakerOffer` and accept `podle: null` in `FillRequest` (for Core RPC wallets
that do not expose raw private keys).

## Round flow

### 1. Offer (`GET /v1/offer`)

Returns `MakerOffer`:

```json
{
  "network": "mutinynet",
  "hub": "https://hub.example",
  "maker_id": "maker-1",
  "min_equal_sat": 100000,
  "max_equal_sat": 10000000,
  "max_ecash_change_sat": 500000,
  "max_ecash_spend_sat": 250000,
  "fee_base_sat": 500,
  "fee_ppm": 1000,
  "min_depth": 6,
  "max_expiry_blocks": 144,
  "min_confirmations": 1,
  "modes": ["coin_join", "pay_join", "change_sweep"],
  "require_podle": true
}
```

`max_ecash_change_sat` (incoming ecash capacity) is computed dynamically as:

`configured_cap - hub_wallet_balance - reserved_unsigned_incoming_payouts - pending_owed_tx_locks` (further bounded by live `licash-contracts` coverage when enabled).

`max_ecash_spend_sat` (outgoing `change_sweep` ecash capacity) is computed dynamically as:

`min(optional_spend_cap, hub_available_balance - reserved_unsigned_outgoing_payouts)`.

### 2. Fill (`POST /v1/fill`)

Taker sends `FillRequest { round_id, mode, hub, equal_sat, target_delta_sat?, podle? }`.

Maker prunes expired unsigned reservations, validates parameters and PoDLE,
selects the smallest eligible unreserved P2WPKH UTXO:
- `coin_join` / legacy `pay_join`: $U_i \ge E$ and $(U_i - E) + F_i \le \text{headroom}$ (`maker_output_sat = E`).
- Zero-change `pay_join` Top-Up (`target_delta_sat = Some(Δ)`): $U_i \ge \Delta + 546$ and $\Delta + F_i \le \text{headroom}$ (`maker_output_sat = U_i - Δ`).
- `change_sweep` (`target_delta_sat = Some(Δ_T)`): $U_i \ge 546 + \text{conflict\_fee\_buffer}$, $\Delta_T > F_i$, and $\Delta_T - F_i \le \text{available\_ecash\_spend}$ (`maker_output_sat = U_i + Δ_T`).

Maker atomically persists the reservation (with `expires_at = now + reservation_ttl_secs`,
optional `podle_outpoint`, and `used_podle` commitment) to SQLite, and replies with:

`MakerFillResponse { round_id, inputs, equal_address, licash_address_hex, excess_sat, fee_sat, maker_output_sat?, abort_token }`.

### 3. Lock and sign (`POST /v1/sign`)

Before calling `Wallet::lock_tx`, the taker pre-signs and finalizes its conflict
transaction spending its first input back to `taker.change_address` and persists
it to SQLite (`TakerStore`, state `locking`). Taker then calls
`Wallet::lock_tx(hub, payees, stripped_tx, terms)` once for all makers, records
`lock_id` (`locked`), and sends
`SignRequest { round_id, psbt_base64, tx_handover_hex, min_depth, expiry }`
to all makers concurrently.

Before signing, each maker checks:
1. The round reservation exists, has not expired, and has not already been signed.
2. Every offered maker input appears in `X` (and no unoffered inputs belonging
   to the maker are spent).
3. `equal_address` receives `equal_sat` and `X` has at least two outputs of
   value `equal_sat` (in `coin_join` mode).
4. `Wallet::accept_tx_lock(handover, TxExpected { txid, amount: excess + fee, min_depth, latest_expiry })`
   succeeds.

The maker persists `accepted_lock_id` to SQLite before signing its PSBT inputs
and returning `SignResponse { round_id, partial_psbt_base64 }`.

### 3b. Reverse lock and finalize for `change_sweep` (`POST /v1/sweep/lock`, `POST /v1/sweep/finalize`)

1. Taker builds the strictly 2-output zero-change PayJoin PSBT `X` (without
   signing yet) and sends
   `SweepLockRequest { round_id, psbt_base64, taker_licash_address_hex, min_depth, expiry }`.
2. Maker validates `X` (`verify_sweep_payjoin_psbt`: `Version::TWO`, `LockTime::ZERO`,
   BIP-125 RBF sequence, `SIGHASH_ALL` only, exact `maker_output_sat = U_M + Δ_T`,
   strictly 2 outputs with standard non-dust recipient, PoDLE outpoint present when
   PoDLE was used, no unoffered Maker inputs, all inputs currently unspent P2WPKH on
   Bitcoin with matching `witness_utxo`, miner fee $\ge$ live confirmation feerate,
   and bounded `min_depth` / `expiry` with non-empty conflict window), pre-signs and
   finalizes Maker's RBF-capable conflict transaction spending $U_M$, persists
   `OutgoingSweepState::Locking` to `MakerStore` (`outgoing_sweeps`), calls
   `Wallet::lock_tx` paying Taker $\Delta_T - F_M$, persists `lock_id` (`Locked`), and
   returns `SweepLockResponse { round_id, tx_handover_hex, min_depth, expiry }`.
3. Taker verifies the handover hub URL matches the target hub, calls
   `Wallet::accept_tx_lock` (guarded by `licash-contracts` by default on all networks;
   `--allow-unprotected-dev` is forbidden on mainnet), persists the in-flight sweep
   inputs in `TakerStore`, signs Taker's input(s) via allowlisted `SIGHASH_ALL` signing,
   and sends `SweepFinalizeRequest { round_id, partial_psbt_base64 }`.
4. Maker checks `sign_deadline` and expiry proximity, verifies Taker's signatures, signs
   Maker's input(s) (allowlisted), merges and finalizes `X`, persists `final_tx_hex`
   (`Finalized`) before broadcast, broadcasts `X` (`Broadcast`), and returns
   `SweepFinalizeResponse { round_id, txid, tx_hex }`. Taker verifies all finalized
   P2WPKH witnesses (`verify_finalized_p2wpkh_tx`) and submits `X` locally.
5. If Taker flakes past `sweep_sign_timeout_secs`, broadcast fails, `X` remains
   unconfirmed in the mempool near `lock_expiry`, or Maker restarts mid-round, Maker's
   background `poll_outgoing_sweeps` / `poll_settlements` loop automatically broadcasts
   the persisted pre-signed conflict transaction so the outgoing `tx-lock` settles
   `Refund`.

### 4. Abort (`POST /v1/abort`)

Pre-sign cancellation takes `AbortRequest { round_id, abort_token, reason }`:
- Invalid `abort_token` returns `403 Forbidden`.
- Calling abort after `accepted_lock_id` is recorded (or once an outgoing
  `change_sweep` lock enters `SweepLocking` / `SweepLocked` / `SweepFinalizing` /
  `SweepFinalized`) returns `409 Conflict` (UTXOs are never released until the
  `tx-lock` settles onchain).
- Otherwise the reservation and UTXOs are freed immediately.

### 5. Broadcast, conflict refund, and crash recovery

- Happy path: taker signs its inputs, merges and finalizes all P2WPKH witnesses,
  persists the finalized `X` to `TakerStore` (`finalized`), and broadcasts `X`
  (`broadcast`). Once buried at `depth`, makers settle via
  `Wallet::follow_owed_tx_lock` (`Settled::Pay`) and the taker settles via
  `Wallet::follow_lock` (`LockState::Paid`).
- Post-lock failure: if any maker fails to sign, returns an invalid partial PSBT,
  or if taker signing, finalization, or broadcast fails after `lock_tx`, the
  taker broadcasts its pre-signed conflict transaction (`conflict_broadcast`).
  Once buried at `depth`, the hub settles the `tx-lock` as `Settled::Refund`.
- Crash recovery (`zerochange-taker recover` / `TakerClient::recover_rounds`):
  on restart after an interruption, the taker resolves any missing `lock_id` from
  `Wallet::locks()`, polls `Wallet::follow_lock`, broadcasts the persisted
  finalized `X` (falling back to the pre-signed conflict tx if rejected) for
  `finalized` rounds, or broadcasts the pre-signed conflict tx for `locking` /
  `locked` rounds—without requiring Bitcoin wallet signing keys.
- Withholding: if neither `X` nor a conflict confirms by `expiry + depth`,
  Licash's `tx-lock` rules settle `Settled::Pay` by default so the taker cannot
  hold maker signatures for free.

## Nostr orderbook and NIP-17 transport

`MakerOffer` serializes directly as the `content` string of a replaceable Nostr
event (`kind: 38340`, next to Licash's `kind: 38338` discovery events) with
tags:

- `["d", "<hub_url>"]`
- `["network", "<bitcoin|mutinynet|signet|regtest>"]`
- `["hub", "<hub_url>"]`
- `["t", "zerochange-maker"]`
- `["expiration", "<unix_timestamp>"]` (NIP-40)

Round messages (`Fill`, `Sign`, `Abort`, `SweepLock`, `SweepFinalize`) and their
responses (`Fill`, `Sign`, `Abort`, `SweepLock`, `SweepFinalize`, `Error`) are
JSON-encoded as `NostrRpcRequest` / `NostrRpcResponse` inside
`Kind::PrivateDirectMessage` rumors and delivered as NIP-59 gift wraps
(NIP-44 encrypted, randomized outer timestamps, ephemeral outer signing keys).
Takers generate a fresh ephemeral Nostr keypair per round so relays and makers
cannot correlate a taker across rounds by pubkey.
