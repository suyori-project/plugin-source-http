# Suyori HTTP Direct Source Plugin

Protocol-generic HTTP/HTTPS direct media source plugin for [Suyori](https://github.com/suyori-project), licensed under `AGPL-3.0-or-later`.

`suyori-plugin-source-http` implements `suyori.plugin.v1.PluginService` and `suyori.plugin.v1.SourcePluginService` for `RELEASE_PROTOCOL_HTTP_DIRECT` URLs. It probes remote HTTP endpoints via `HEAD` requests to check status, content length, and byte-range support, enforces an optional host allowlist, resolves direct redirect or direct stream descriptors with container/codec hints, and tracks playback sessions for explicit release.

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `SUYORI_LISTEN_ADDR` | No | `0.0.0.0:8081` | ConnectRPC listen address |
| `SUYORI_HTTP_ALLOWED_HOSTS` | No | *(unrestricted)* | Comma-separated host allowlist (exact hosts or `*.domain` wildcards) |
| `SUYORI_HTTP_ALLOW_HTTP` | No | `true` | Allow plaintext `http://` URLs (`false` requires `https://`) |
| `SUYORI_HTTP_BEARER_TOKEN_FILE` | No | — | `file://` path to a bearer token secret |
| `SUYORI_HTTP_BASIC_USERNAME` | No | — | Username for HTTP Basic authentication |
| `SUYORI_HTTP_BASIC_USER_FILE` | No | — | `file://` path to HTTP Basic username |
| `SUYORI_HTTP_BASIC_PASSWORD_FILE` | No | — | `file://` path to HTTP Basic password secret |
| `SUYORI_HTTP_TIMEOUT_SECS` | No | `15` | Upstream HTTP `HEAD` timeout in seconds |
| `SUYORI_HTTP_SESSION_TTL_SECS` | No | `3600` | Resolved stream descriptor lifetime in seconds |
| `SUYORI_HTTP_USER_AGENT` | No | `suyori-plugin-source-http/0.1.0` | HTTP `User-Agent` header |

## Related Documentation

- Operator setup and plugin architecture: [`suyori-project/docs`](https://github.com/suyori-project/docs)
- Plugin wire contracts (`source.proto`, `plugin.proto`): [`suyori-project/contracts`](https://github.com/suyori-project/contracts)
- Contribution guidelines: [`CONTRIBUTING.md`](https://github.com/suyori-project/.github/blob/main/CONTRIBUTING.md)

## Building and Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```
