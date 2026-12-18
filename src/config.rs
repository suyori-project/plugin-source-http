//! Configuration and file-backed authentication helpers for `suyori-plugin-source-http`.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use suyori_plugin_sdk::{SdkError, SecretString, read_secret_file};
use thiserror::Error;

/// Plugin manifest identifier registered with Suyori core.
pub const PLUGIN_ID: &str = "source_http";

/// Default upstream HTTP probe timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;

/// Default stream session lifetime in seconds.
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3600;

/// Errors returned while loading configuration or initializing the HTTP source plugin.
#[derive(Debug, Error)]
pub enum HttpSourceError {
    /// Failed reading a `file://` authentication secret.
    #[error("secret load error: {0}")]
    Secret(#[from] SdkError),

    /// Invalid configuration parameter.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// Failed building the underlying `reqwest` HTTP client.
    #[error("failed to initialize HTTP client: {0}")]
    HttpClient(String),
}

/// Optional HTTP authentication credentials loaded from `file://` secrets.
///
/// Upstream credentials are used strictly for server-side availability probing and are never
/// forwarded to media playback clients in `MediaStreamDescriptor.required_headers`.
#[derive(Debug, Clone)]
pub enum HttpAuth {
    /// HTTP `Authorization: Bearer <token>` header for server-side probes.
    Bearer(SecretString),
    /// HTTP `Authorization: Basic <base64(username:password)>` header for server-side probes.
    Basic {
        /// Plaintext username.
        username: String,
        /// Password loaded from a secret file.
        password: SecretString,
    },
}

impl HttpAuth {
    /// Load Bearer authentication credentials from a `file://` secret path.
    pub fn bearer_from_file(uri_or_path: &str) -> Result<Self, HttpSourceError> {
        let token = read_secret_file(uri_or_path)?;
        Ok(Self::Bearer(token))
    }

    /// Load Basic authentication credentials with a password from a `file://` secret path.
    pub fn basic_from_password_file(
        username: impl Into<String>,
        password_uri_or_path: &str,
    ) -> Result<Self, HttpSourceError> {
        let username = username.into();
        if username.trim().is_empty() {
            return Err(HttpSourceError::Config(
                "HTTP Basic username must not be empty".into(),
            ));
        }
        let password = read_secret_file(password_uri_or_path)?;
        Ok(Self::Basic { username, password })
    }

    /// Load both Basic authentication username and password from `file://` secret paths.
    pub fn basic_from_files(
        username_uri_or_path: &str,
        password_uri_or_path: &str,
    ) -> Result<Self, HttpSourceError> {
        let username = read_secret_file(username_uri_or_path)?;
        let password = read_secret_file(password_uri_or_path)?;
        Ok(Self::Basic {
            username: username.expose().to_owned(),
            password,
        })
    }

    pub(crate) fn authorization_header_value(&self) -> String {
        match self {
            Self::Bearer(token) => format!("Bearer {}", token.expose()),
            Self::Basic { username, password } => {
                let encoded =
                    BASE64_STANDARD.encode(format!("{username}:{}", password.expose()).as_bytes());
                format!("Basic {encoded}")
            }
        }
    }
}

/// Runtime configuration for [`crate::HttpSourcePlugin`].
#[derive(Debug, Clone)]
pub struct HttpSourceConfig {
    /// Optional host allowlist (case-insensitive exact hostname or `*.domain` wildcard).
    /// When empty, any public HTTP/HTTPS host permitted by SSRF policy is allowed.
    pub allowed_hosts: Vec<String>,
    /// Whether plaintext `http://` URLs are allowed in addition to `https://`.
    pub allow_http: bool,
    /// Whether loopback and private RFC1918/CGNAT/ULA hosts are permitted.
    ///
    /// Defaults to `false` to prevent SSRF against local and internal services. Enable only in
    /// controlled LAN or container-network deployments (`HTTP_SOURCE_ALLOW_PRIVATE_HOSTS=true`).
    pub allow_private_hosts: bool,
    /// Optional server-side authentication sent exclusively on upstream probes.
    pub auth: Option<HttpAuth>,
    /// Upstream HTTP probe request timeout.
    pub request_timeout: Duration,
    /// Lifetime of resolved stream sessions and descriptors.
    pub session_ttl: Duration,
    /// HTTP `User-Agent` header value sent on server-side probes.
    pub user_agent: String,
}

impl Default for HttpSourceConfig {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            allow_http: true,
            allow_private_hosts: false,
            auth: None,
            request_timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            session_ttl: Duration::from_secs(DEFAULT_SESSION_TTL_SECS),
            user_agent: format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
        }
    }
}

impl HttpSourceConfig {
    /// Load configuration from standard `SUYORI_HTTP_*` and `HTTP_SOURCE_*` environment variables.
    ///
    /// Authentication secrets are read exclusively from `file://` paths via
    /// [`suyori_plugin_sdk::read_secret_file`].
    pub fn from_env() -> Result<Self, HttpSourceError> {
        let mut config = Self::default();

        if let Some((_, raw_hosts)) =
            env_var_any(&["SUYORI_HTTP_ALLOWED_HOSTS", "HTTP_SOURCE_ALLOWED_HOSTS"])
        {
            config.allowed_hosts = raw_hosts
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .collect();
        }

        if let Ok(raw_allow_http) = std::env::var("SUYORI_HTTP_ALLOW_HTTP") {
            config.allow_http = parse_env_bool("SUYORI_HTTP_ALLOW_HTTP", &raw_allow_http)?;
        }

        if let Some((var_name, raw_allow_private)) = env_var_any(&[
            "SUYORI_HTTP_ALLOW_PRIVATE_HOSTS",
            "HTTP_SOURCE_ALLOW_PRIVATE_HOSTS",
        ]) {
            config.allow_private_hosts = parse_env_bool(var_name, &raw_allow_private)?;
        }

        if let Ok(raw_timeout) = std::env::var("SUYORI_HTTP_TIMEOUT_SECS") {
            let secs: u64 = raw_timeout.trim().parse().map_err(|_| {
                HttpSourceError::Config(
                    "SUYORI_HTTP_TIMEOUT_SECS must be a positive integer".into(),
                )
            })?;
            if secs == 0 {
                return Err(HttpSourceError::Config(
                    "SUYORI_HTTP_TIMEOUT_SECS must be greater than zero".into(),
                ));
            }
            config.request_timeout = Duration::from_secs(secs);
        }

        if let Ok(raw_ttl) = std::env::var("SUYORI_HTTP_SESSION_TTL_SECS") {
            let secs: u64 = raw_ttl.trim().parse().map_err(|_| {
                HttpSourceError::Config(
                    "SUYORI_HTTP_SESSION_TTL_SECS must be a positive integer".into(),
                )
            })?;
            if secs == 0 {
                return Err(HttpSourceError::Config(
                    "SUYORI_HTTP_SESSION_TTL_SECS must be greater than zero".into(),
                ));
            }
            config.session_ttl = Duration::from_secs(secs);
        }

        if let Ok(ua) = std::env::var("SUYORI_HTTP_USER_AGENT") {
            let trimmed = ua.trim();
            if !trimmed.is_empty() {
                config.user_agent = trimmed.to_owned();
            }
        }

        let bearer_file = std::env::var("SUYORI_HTTP_BEARER_TOKEN_FILE").ok();
        let basic_pass_file = std::env::var("SUYORI_HTTP_BASIC_PASSWORD_FILE").ok();

        if bearer_file.is_some() && basic_pass_file.is_some() {
            return Err(HttpSourceError::Config(
                "configure either SUYORI_HTTP_BEARER_TOKEN_FILE or SUYORI_HTTP_BASIC_PASSWORD_FILE, not both"
                    .into(),
            ));
        }

        if let Some(uri) = bearer_file {
            ensure_file_uri("SUYORI_HTTP_BEARER_TOKEN_FILE", &uri)?;
            config.auth = Some(HttpAuth::bearer_from_file(&uri)?);
        } else if let Some(pass_uri) = basic_pass_file {
            ensure_file_uri("SUYORI_HTTP_BASIC_PASSWORD_FILE", &pass_uri)?;
            if let Ok(user_uri) = std::env::var("SUYORI_HTTP_BASIC_USER_FILE") {
                ensure_file_uri("SUYORI_HTTP_BASIC_USER_FILE", &user_uri)?;
                config.auth = Some(HttpAuth::basic_from_files(&user_uri, &pass_uri)?);
            } else if let Ok(username) = std::env::var("SUYORI_HTTP_BASIC_USERNAME") {
                config.auth = Some(HttpAuth::basic_from_password_file(username, &pass_uri)?);
            } else {
                return Err(HttpSourceError::Config(
                    "SUYORI_HTTP_BASIC_PASSWORD_FILE requires SUYORI_HTTP_BASIC_USERNAME or SUYORI_HTTP_BASIC_USER_FILE"
                        .into(),
                ));
            }
        }

        Ok(config)
    }

    /// Check whether a normalized hostname is permitted by `allowed_hosts`.
    pub fn is_host_allowed(&self, host: &str) -> bool {
        if self.allowed_hosts.is_empty() {
            return true;
        }
        let candidate = normalize_host(host);
        self.allowed_hosts.iter().any(|entry| {
            let pattern = normalize_host(entry);
            if let Some(suffix) = pattern.strip_prefix("*.") {
                candidate.len() > suffix.len()
                    && candidate.ends_with(suffix)
                    && candidate.as_bytes()[candidate.len() - suffix.len() - 1] == b'.'
            } else {
                candidate == pattern
            }
        })
    }
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.to_ascii_lowercase()
}

fn env_var_any(names: &[&'static str]) -> Option<(&'static str, String)> {
    for &name in names {
        if let Ok(val) = std::env::var(name) {
            return Some((name, val));
        }
    }
    None
}

fn parse_env_bool(name: &str, raw: &str) -> Result<bool, HttpSourceError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(HttpSourceError::Config(format!(
            "{name} must be a boolean (`true` or `false`)"
        ))),
    }
}

fn ensure_file_uri(name: &str, uri: &str) -> Result<(), HttpSourceError> {
    if !uri.starts_with("file://") {
        return Err(HttpSourceError::Config(format!(
            "{name} must start with `file://`"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_supports_exact_and_wildcard_hosts() {
        let cfg = HttpSourceConfig {
            allowed_hosts: vec![
                "cdn.example.invalid".into(),
                "*.media.example.invalid".into(),
            ],
            ..Default::default()
        };
        assert!(cfg.is_host_allowed("cdn.example.invalid"));
        assert!(cfg.is_host_allowed("CDN.EXAMPLE.INVALID"));
        assert!(cfg.is_host_allowed("edge1.media.example.invalid"));
        assert!(!cfg.is_host_allowed("media.example.invalid"));
        assert!(!cfg.is_host_allowed("evilcdn.example.invalid"));
        assert!(!cfg.is_host_allowed("other.example.invalid"));
    }

    #[test]
    fn defaults_disable_private_hosts() {
        let cfg = HttpSourceConfig::default();
        assert!(!cfg.allow_private_hosts);
        assert!(cfg.allow_http);
    }
}
