# Repository Instructions (`plugin-source-http`)

## Scope
Official public Suyori `PLUGIN_CATEGORY_SOURCE` plugin (`AGPL-3.0-or-later`) for protocol-generic HTTP/HTTPS direct URLs (`RELEASE_PROTOCOL_HTTP_DIRECT`).

## Architectural Rules
- Thin mediator only: translate HTTP `HEAD` probing, host allowlist validation, and stream descriptors into `suyori.plugin.v1.SourcePluginService`. Core owns ranking and playback negotiation.
- Keep `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` on `src/lib.rs`, with zero `.unwrap()` or `.expect()` in production paths.
- Load authentication secrets strictly from `file://` paths via `suyori_plugin_sdk::read_secret_file` and `SecretString`; never log or expose secret values.
- Use `rustls` (via `reqwest` `rustls-tls-webpki-roots`); never add OpenSSL dependencies.
- Remain strictly protocol-generic; never reference private repositories, unofficial scrapers, or commercial debrid providers.

## Validation
Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, and `cargo-deny check`. Sign commits with `git commit -S`.
