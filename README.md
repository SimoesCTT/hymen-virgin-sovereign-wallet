# HYMEN Virgin Sovereign Wallet

![HYMEN Virgin Sovereign Wallet](docs/cover.png)

**Unbroken. Untouched. Sovereign. Virgin: untouched by any network; sovereign: your keys, your device.**

An offline, encrypted vault for the secrets you already hold - seed phrases,
private keys, passwords and recovery notes. Android app (Kotlin + Rust core)
and a Linux CLI from the same Rust vault engine.

- **No cloud. No account. No network.** The Android app does not even hold
  the internet permission. The CLI contains no network code at all.
- **No trading.** This is a custody vault, not an exchange wallet. It does
  not send, receive, price, swap or move any asset, and it makes no
  investment claims of any kind.
- **Encrypted at rest:** PBKDF2-HMAC-SHA256 (210,000 iterations) key
  derivation, ChaCha20 encryption, HMAC-SHA256 encrypt-then-MAC integrity.
  The Rust core is std-only with zero dependencies, so the entire crypto
  path is auditable in `core/src/lib.rs`.
- **Same vault format** on phone and Linux: back up the encrypted `.hvsw`
  file anywhere; it still needs your password.

## Custody warning - read this

Self-custody means exactly that. **Lose the password and the vault is gone
forever. Nobody can recover it, including us.** Keep a paper backup of
anything irreplaceable, stored separately from your phone. Never type a
seed phrase into a website. Never share a seed phrase or private key with
anyone - no support agent will ever ask for it. If someone asks, it is a
scam, full stop.

## Free and Pro

- **Free:** 10 entries, full encryption, backup export.
- **Pro US$9/month:** unlimited entries. [Subscribe via Stripe](https://buy.stripe.com/8x214gaqPd0l6VHee7bbG0J); your monthly unlock code arrives by email and is checked offline. No account is created.

## Linux CLI

```sh
cargo build --release
./target/release/hymen-wallet init
printf 'alpha bravo charlie ...' | ./target/release/hymen-wallet add "Cold seed" seed-phrase
./target/release/hymen-wallet list
./target/release/hymen-wallet show "Cold seed"
./target/release/hymen-wallet backup ~/vault-backup.hvsw
./target/release/hymen-wallet unlock HVSWyyyymm-XXXX-XXXX-XXXX
```

Password via prompt or `HVSW_PASSWORD`; vault path via `--vault` or
`HVSW_VAULT` (default `~/.hymen-virgin-sovereign-wallet/vault.hvsw`, mode 0600).

## Android

Download the signed APK from
[Releases](https://github.com/SimoesCTT/hymen-virgin-sovereign-wallet/releases).
The app locks itself when you leave it, and `allowBackup` is off so Android
cloud backup cannot copy your vault.

## Tests

```sh
cargo test --release
cargo test --release --manifest-path core/Cargo.toml
```

SHA-256 and ChaCha20 are checked against published test vectors; vault
round-trip, wrong-password, tamper-detection and free-limit behaviour are
covered.

## Licence

Source-Available Licence 1.0 - see [LICENSE](LICENSE). Individuals may use
it freely; Linux distributions may not package or redistribute it without
written permission.

Support: amexsimoes@gmail.com
