# Third-Party Notices

`suyori-project/plugin-source-http` is licensed under `AGPL-3.0-or-later`.

Key upstream dependencies (audited via `deny.toml` and `cargo-deny` in CI):
- `suyori-contracts`, `suyori-plugin-sdk` (`MIT OR Apache-2.0`) — Suyori ConnectRPC v1 contracts and plugin runtime SDK
- `reqwest` (`MIT OR Apache-2.0`) — Async HTTP/HTTPS client using `rustls` and `webpki-roots`
- `tokio`, `tracing`, `tracing-subscriber` (`MIT`) — Async runtime and structured logging
- `base64`, `thiserror`, `url`, `uuid` (`MIT OR Apache-2.0`) — Header encoding, typed errors, URL parsing, and session IDs
