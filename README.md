# Suyori HTTP Direct Source Plugin

Protocol-generic HTTP/HTTPS direct media source plugin for [Suyori](https://github.com/suyori-project), licensed under `AGPL-3.0-or-later`.

`suyori-plugin-source-http` implements `suyori.plugin.v1.PluginService` and `suyori.plugin.v1.SourcePluginService` for `RELEASE_PROTOCOL_HTTP_DIRECT` URLs, plus an HTTP `GET /healthz` probe. It probes remote HTTP endpoints via `HEAD` (falling back to `GET` with `Range: bytes=0-0` when `HEAD` returns `403`, `405`, or `501` such as on presigned object-storage URLs), enforces SSRF IP validation and optional host allowlisting on both initial URLs and every redirect hop, normalizes container hints (`mkv`, `mp4`, `webm`), keeps upstream auth secrets strictly server-side, and tracks playback sessions for explicit release.

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `SUYORI_LISTEN_ADDR` | No | `0.0.0.0:8081` | Axum + ConnectRPC listen address |
| `SUYORI_HTTP_ALLOWED_HOSTS` / `HTTP_SOURCE_ALLOWED_HOSTS` | No | *(all public hosts)* | Comma-separated host allowlist (exact hosts or `*.domain` wildcards) |
| `SUYORI_HTTP_ALLOW_HTTP` | No | `true` | Allow plaintext `http://` URLs (`false` requires `https://`) |
| `SUYORI_HTTP_ALLOW_PRIVATE_HOSTS` / `HTTP_SOURCE_ALLOW_PRIVATE_HOSTS` | No | `false` | Permit loopback/RFC1918/CGNAT/ULA hosts for controlled LAN/Compose deployments (link-local metadata remains blocked) |
| `SUYORI_HTTP_BEARER_TOKEN_FILE` | No | — | `file://` path to a bearer token secret (used only for server-side probing) |
| `SUYORI_HTTP_BASIC_USERNAME` | No | — | Username for HTTP Basic authentication |
| `SUYORI_HTTP_BASIC_USER_FILE` | No | — | `file://` path to HTTP Basic username |
| `SUYORI_HTTP_BASIC_PASSWORD_FILE` | No | — | `file://` path to HTTP Basic password secret (used only for server-side probing) |
| `SUYORI_HTTP_TIMEOUT_SECS` | No | `15` | Upstream HTTP probe timeout in seconds |
| `SUYORI_HTTP_SESSION_TTL_SECS` | No | `3600` | Resolved stream descriptor lifetime in seconds |
| `SUYORI_HTTP_USER_AGENT` | No | `suyori-plugin-source-http/0.1.0` | HTTP `User-Agent` header for server-side probes |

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
