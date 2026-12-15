# Security Policy

## Project Status

**`zerochange` is an early working prototype intended only for `regtest`, `signet`, and `mutinynet`.**

- Do **not** use `zerochange` with mainnet Bitcoin or real funds.
- This codebase has **not** undergone an independent cryptographic or security audit.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or discussions.

Report vulnerabilities privately via GitHub Security Advisories:

- https://github.com/babdbtc/zerochange/security/advisories/new

Please include as much of the following as possible:

- Affected crate, binary, or commit hash
- Clear description of the vulnerability and security impact (fund loss, privacy leak, griefing/DoS, etc.)
- Minimal reproduction steps or proof-of-concept test

If the vulnerability lies upstream in Licash (`licash`, `licash-wallet`, `licash-hub`, or `licash-contracts`), please report it directly to the [lichenbtc-org/licash](https://github.com/lichenbtc-org/licash) maintainers according to their security policy.

## Security Model & Mitigations

### What `zerochange` protects against

- **Unoffered Maker input theft**: Makers enforce strict allowlisted signing (`BitcoinWallet::sign_psbt_inputs` refuses any PSBT containing wallet-owned inputs outside the round's offered inputs) and verify all expected inputs/outputs before signing.
- **Unpaid Maker signing & abort races**: Makers serialize round transitions (`Reserved -> Signing -> Signed`), verify `Wallet::accept_tx_lock` (hub certificate, exact `(excess + fee)` payout, depth/expiry bounds, and Lichen contract coverage), and persist `accepted_lock_id` to SQLite before signing. Pre-sign `/v1/abort` requires a per-round `abort_token` and is rejected (`409 Conflict`) once signed.
- **Taker lock stranding & flaky Makers**: Before calling `Wallet::lock_tx`, the Taker pre-signs and persists a conflict transaction spending its first input (`TakerStore`). Post-lock Maker failures or broadcast errors automatically broadcast the conflict transaction so the `tx-lock` settles `Refund`. If the Taker process crashes mid-round, `zerochange-taker recover` completes or conflict-refunds interrupted rounds without needing Bitcoin signing keys.
- **Free signature withholding**: Under Licash `tx-lock` rules, if neither the CoinJoin `X` nor a conflict transaction confirms by `expiry + depth`, the lock settles `Pay` by default so a Taker cannot hold Maker signatures at zero cost.
- **Orderbook UTXO snooping**: Makers default to requiring secp256k1 PoDLE DLEQ proofs bound to an unspent Taker P2WPKH UTXO and `round_id`, with SQLite replay persistence (`used_podle`).
- **Hub payout linkage**: Licash blind-value ecash notes hide individual Maker payout amounts from the hub and unlink subsequent ecash spends from the CoinJoin transaction.
- **Cross-round Nostr correlation**: Takers generate a fresh ephemeral Nostr keypair per round and communicate over NIP-17 (NIP-44 encrypted, NIP-59 gift-wrapped) DMs.

### Trust Assumptions & Known Limitations

- **Licash hub & Lichen unilateral exit**: Maker ecash safety relies on a live `licash-contracts` graph-20+ contract covering the Maker's headroom. Passing `--allow-unprotected-dev` disables this guard and is strictly forbidden on mainnet (`ChainProfile::Core30Mainnet`).
- **Taker recovery liveness**: If a Taker crashes after creating a `tx-lock`, the operator **must** preserve the Taker SQLite recovery database (`<wallet>.zerochange-taker.sqlite`) and run `zerochange-taker recover` well before `lock_expiry`—otherwise the lock pays Makers by default.
- **Static feerates**: Dynamic feerate estimation is not yet implemented. Setting `--miner-fee-sat` or `--conflict-fee-sat` too low during fee spikes risks non-confirmation before `lock_expiry`.
- **Bitcoin Core RPC & `--no-podle`**: Bitcoin Core descriptor wallets do not export raw private keys for PoDLE proofs; running Makers with `--no-podle` weakens anti-snooping protection. Use `--bdk-descriptor` for full PoDLE support.
- **Local secrets at rest**: BDK private descriptors, Nostr secret keys (`<wallet>.nostr.key`), LiCash wallet SQLite files, and pre-signed transactions in Taker recovery DBs are stored unencrypted on local disk. Restrict filesystem permissions and secure the host environment.
- **Network metadata**: Without `--proxy socks5h://...` (Tor), your IP address is exposed to the Licash hub, direct HTTP peers, and Nostr relays.
