//! Protocol-generic HTTP/HTTPS direct media source plugin for Suyori.
//!
//! Translates `RELEASE_PROTOCOL_HTTP_DIRECT` candidates into `suyori.plugin.v1.SourcePluginService`
//! availability checks and stream descriptors, with optional host allowlisting and file-backed
//! Bearer or Basic authentication.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use reqwest::header::{
    ACCEPT_RANGES, AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    USER_AGENT,
};
use reqwest::{Client, StatusCode};
use suyori_contracts::CONTRACT_VERSION;
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::buffa_types::google::protobuf::{Struct, Timestamp, value};
use suyori_contracts::connectrpc::{
    ConnectError, Encodable, RequestContext, Response, Router, ServiceRequest, ServiceResult,
};
use suyori_contracts::suyori::common::v1::{DeliveryMode, HdrProfile, MediaDomain};
use suyori_contracts::suyori::plugin::v1::{
    AvailabilityState, CandidateAvailability, CheckAvailabilityRequest, CheckAvailabilityResponse,
    GetSourceCapabilitiesRequest, GetSourceCapabilitiesResponse, MediaStreamDescriptor,
    PluginCategory, PluginManifest, ReleaseCandidate, ReleaseProtocol, ReleaseSourceSessionRequest,
    ReleaseSourceSessionResponse, ResolveStreamRequest, ResolveStreamResponse, SourceCapabilities,
    SourcePluginService, SourcePluginServiceExt,
};
use suyori_plugin_sdk::{
    ConfigValidation, HealthReport, ManifestBuilder, PluginLifecycle, PluginServer, SdkError,
    SecretString, read_secret_file,
};
use thiserror::Error;
use tokio::sync::RwLock;
use url::Url;
use uuid::Uuid;

/// Plugin manifest identifier registered with Suyori core.
pub const PLUGIN_ID: &str = "source_http";

/// Default upstream HTTP `HEAD` timeout in seconds.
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
#[derive(Debug, Clone)]
pub enum HttpAuth {
    /// HTTP `Authorization: Bearer <token>` header.
    Bearer(SecretString),
    /// HTTP `Authorization: Basic <base64(username:password)>` header.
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

    fn authorization_header_value(&self) -> String {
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

/// Runtime configuration for [`HttpSourcePlugin`].
#[derive(Debug, Clone)]
pub struct HttpSourceConfig {
    /// Optional host allowlist (case-insensitive exact hostname or `*.domain` wildcard).
    /// When empty, any valid HTTP/HTTPS host is permitted.
    pub allowed_hosts: Vec<String>,
    /// Whether plaintext `http://` URLs are allowed in addition to `https://`.
    pub allow_http: bool,
    /// Optional authentication sent on upstream probes and stream descriptors.
    pub auth: Option<HttpAuth>,
    /// Upstream HTTP `HEAD` request timeout.
    pub request_timeout: Duration,
    /// Lifetime of resolved stream sessions and descriptors.
    pub session_ttl: Duration,
    /// HTTP `User-Agent` header value sent on probes.
    pub user_agent: String,
}

impl Default for HttpSourceConfig {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            allow_http: true,
            auth: None,
            request_timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            session_ttl: Duration::from_secs(DEFAULT_SESSION_TTL_SECS),
            user_agent: format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
        }
    }
}

impl HttpSourceConfig {
    /// Load configuration from standard `SUYORI_HTTP_*` environment variables.
    ///
    /// Authentication secrets are read exclusively from `file://` paths via
    /// [`suyori_plugin_sdk::read_secret_file`].
    pub fn from_env() -> Result<Self, HttpSourceError> {
        let mut config = Self::default();

        if let Ok(raw_hosts) = std::env::var("SUYORI_HTTP_ALLOWED_HOSTS") {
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
        let candidate = host.trim().to_ascii_lowercase();
        self.allowed_hosts.iter().any(|entry| {
            let pattern = entry.trim().to_ascii_lowercase();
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

#[derive(Debug, Clone)]
struct ActiveSession {
    candidate_id: String,
    host: String,
    expires_at_unix: i64,
}

#[derive(Debug)]
struct Inner {
    config: HttpSourceConfig,
    manifest: PluginManifest,
    client: Result<Client, String>,
    sessions: RwLock<HashMap<String, ActiveSession>>,
}

/// Suyori `PLUGIN_CATEGORY_SOURCE` plugin handler for HTTP/HTTPS direct URLs.
#[derive(Debug, Clone)]
pub struct HttpSourcePlugin {
    inner: Arc<Inner>,
}

impl HttpSourcePlugin {
    /// Construct an [`HttpSourcePlugin`], returning an error if HTTP client initialization fails.
    pub fn try_new(config: HttpSourceConfig) -> Result<Self, HttpSourceError> {
        let client = build_http_client(&config).map_err(HttpSourceError::HttpClient)?;
        let manifest = build_manifest(&config);
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                manifest,
                client: Ok(client),
                sessions: RwLock::new(HashMap::new()),
            }),
        })
    }

    /// Construct an [`HttpSourcePlugin`] infallibly for mounting onto a ConnectRPC router.
    ///
    /// If HTTP client initialization fails, health checks report `UNHEALTHY` and RPC calls return
    /// a structured `Internal` error rather than panicking.
    pub fn new(config: HttpSourceConfig) -> Self {
        let client = build_http_client(&config);
        let manifest = build_manifest(&config);
        Self {
            inner: Arc::new(Inner {
                config,
                manifest,
                client,
                sessions: RwLock::new(HashMap::new()),
            }),
        }
    }

    /// Return the current count of tracked active stream sessions.
    pub async fn active_session_count(&self) -> usize {
        self.inner.sessions.read().await.len()
    }

    fn validate_url(&self, raw: &str) -> Result<Url, UrlValidationError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(UrlValidationError::Invalid("payload_uri is empty".into()));
        }
        let parsed = Url::parse(trimmed)
            .map_err(|err| UrlValidationError::Invalid(format!("invalid URL: {err}")))?;

        match parsed.scheme() {
            "https" => {}
            "http" if self.inner.config.allow_http => {}
            scheme => {
                return Err(UrlValidationError::Disallowed(format!(
                    "URL scheme `{scheme}` is not permitted"
                )));
            }
        }

        let host = parsed
            .host_str()
            .ok_or_else(|| UrlValidationError::Invalid("URL is missing a host".into()))?;
        if !self.inner.config.is_host_allowed(host) {
            return Err(UrlValidationError::Disallowed(format!(
                "host `{host}` is not in the configured allowlist"
            )));
        }

        Ok(parsed)
    }

    async fn probe_head(&self, url: &Url) -> Result<HeadProbe, ProbeError> {
        let client = self
            .inner
            .client
            .as_ref()
            .map_err(|err| ProbeError::ClientUnavailable(err.clone()))?;

        let mut req = client.head(url.as_str());
        if let Some(auth) = &self.inner.config.auth {
            req = req.header(AUTHORIZATION, auth.authorization_header_value());
        }

        let resp = req
            .send()
            .await
            .map_err(|err| ProbeError::Transport(err.to_string()))?;

        let status = resp.status();
        let headers = resp.headers();

        let content_length = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .or_else(|| {
                headers
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range_total)
            });

        let accept_ranges_bytes = status == StatusCode::PARTIAL_CONTENT
            || headers
                .get(ACCEPT_RANGES)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("bytes"))
                });

        let content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let filename = headers
            .get(CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_disposition_filename)
            .or_else(|| extract_url_filename(url));

        Ok(HeadProbe {
            status,
            content_length,
            accept_ranges_bytes,
            content_type,
            filename,
        })
    }

    async fn prune_expired_sessions(&self, now_unix: i64) {
        let mut sessions = self.inner.sessions.write().await;
        sessions.retain(|_, session| session.expires_at_unix > now_unix);
    }
}

#[derive(Debug)]
enum UrlValidationError {
    Invalid(String),
    Disallowed(String),
}

#[derive(Debug)]
enum ProbeError {
    ClientUnavailable(String),
    Transport(String),
}

#[derive(Debug)]
struct HeadProbe {
    status: StatusCode,
    content_length: Option<u64>,
    accept_ranges_bytes: bool,
    content_type: Option<String>,
    filename: Option<String>,
}

/// Assemble a [`PluginServer`] pre-registered with `PluginService` and `SourcePluginService`.
pub fn build_server(config: HttpSourceConfig) -> PluginServer {
    let plugin = HttpSourcePlugin::new(config);
    build_server_from_plugin(plugin)
}

/// Assemble a [`PluginServer`] from an existing [`HttpSourcePlugin`] handle.
pub fn build_server_from_plugin(plugin: HttpSourcePlugin) -> PluginServer {
    PluginServer::with_lifecycle(plugin.clone())
        .register(move |router| Arc::new(plugin).register(router))
}

/// Build an in-memory ConnectRPC [`Router`] exposing both `PluginService` and `SourcePluginService`.
pub fn build_router(config: HttpSourceConfig) -> Router {
    build_server(config).into_router()
}

/// Build the validated [`PluginManifest`] for `source_http`.
pub fn build_manifest(config: &HttpSourceConfig) -> PluginManifest {
    let mut builder = ManifestBuilder::new(
        PLUGIN_ID,
        "HTTP Direct Source",
        env!("CARGO_PKG_VERSION"),
        "AGPL-3.0-or-later",
    )
    .category(PluginCategory::PLUGIN_CATEGORY_SOURCE)
    .domain(MediaDomain::MEDIA_DOMAIN_ANIME)
    .domain(MediaDomain::MEDIA_DOMAIN_SHOW)
    .domain(MediaDomain::MEDIA_DOMAIN_MOVIE)
    .supports_batching(true);

    for host in &config.allowed_hosts {
        builder = builder.egress_host(host.clone());
    }

    builder.build().unwrap_or_else(|_| PluginManifest {
        id: PLUGIN_ID.to_owned(),
        name: "HTTP Direct Source".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        contract_version: CONTRACT_VERSION.to_owned(),
        license_spdx: "AGPL-3.0-or-later".to_owned(),
        categories: vec![EnumValue::from(PluginCategory::PLUGIN_CATEGORY_SOURCE)],
        supported_domains: vec![
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_ANIME),
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_SHOW),
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_MOVIE),
        ],
        egress_hosts_hint: config.allowed_hosts.clone(),
        supports_batching: true,
        ..Default::default()
    })
}

impl PluginLifecycle for HttpSourcePlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.inner.manifest
    }

    async fn health_check(&self) -> HealthReport {
        let active_sessions = self.inner.sessions.read().await.len();
        match &self.inner.client {
            Ok(_) => HealthReport::healthy("http direct source ready")
                .with_detail("active_sessions", active_sessions.to_string())
                .with_detail(
                    "allowed_hosts_count",
                    self.inner.config.allowed_hosts.len().to_string(),
                )
                .with_detail(
                    "auth_configured",
                    self.inner.config.auth.is_some().to_string(),
                ),
            Err(err) => HealthReport::unhealthy(format!("http client unavailable: {err}")),
        }
    }

    async fn validate_config(&self, config: Option<&Struct>) -> ConfigValidation {
        let mut validation = ConfigValidation::ok();
        let Some(cfg) = config else {
            if self.inner.config.allowed_hosts.is_empty() {
                validation = validation.with_warning(
                    "allowed_hosts is empty; configure an explicit host allowlist for production",
                );
            }
            return validation;
        };

        if let Some(hosts_val) = cfg.fields.get("allowed_hosts") {
            match &hosts_val.kind {
                Some(value::Kind::ListValue(list)) => {
                    if list.values.is_empty() {
                        validation = validation.with_warning(
                            "allowed_hosts is empty; configure an explicit host allowlist for production",
                        );
                    }
                    for entry in &list.values {
                        match &entry.kind {
                            Some(value::Kind::StringValue(host)) if !host.trim().is_empty() => {}
                            _ => {
                                validation = validation.with_error(
                                    "allowed_hosts entries must be non-empty host strings",
                                );
                            }
                        }
                    }
                }
                _ => {
                    validation =
                        validation.with_error("allowed_hosts must be a list of host strings");
                }
            }
        } else {
            validation = validation.with_warning(
                "allowed_hosts is not set; configure an explicit host allowlist for production",
            );
        }

        for secret_field in [
            "bearer_token_file",
            "basic_user_file",
            "basic_password_file",
        ] {
            if let Some(val) = cfg.fields.get(secret_field) {
                match &val.kind {
                    Some(value::Kind::StringValue(uri)) if uri.starts_with("file://") => {}
                    _ => {
                        validation = validation.with_error(format!(
                            "`{secret_field}` must be a file:// secret reference"
                        ));
                    }
                }
            }
        }

        if let Some(timeout_val) = cfg.fields.get("timeout_secs") {
            match &timeout_val.kind {
                Some(value::Kind::NumberValue(n)) if *n > 0.0 && n.is_finite() => {}
                _ => {
                    validation = validation.with_error("timeout_secs must be a positive number");
                }
            }
        }

        validation
    }
}

impl SourcePluginService for HttpSourcePlugin {
    async fn get_source_capabilities<'a>(
        &'a self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, GetSourceCapabilitiesRequest>,
    ) -> ServiceResult<impl Encodable<GetSourceCapabilitiesResponse> + Send + use<'a>> {
        Ok(Response::new(GetSourceCapabilitiesResponse {
            capabilities: MessageField::some(SourceCapabilities {
                supported_protocols: vec![EnumValue::from(
                    ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT,
                )],
                supports_instant_cache_check: true,
                supports_direct_redirect: true,
                supports_byte_range_stream: true,
                supports_uncached_acquisition: false,
                supports_prewarm: false,
                ..Default::default()
            }),
            ..Default::default()
        }))
    }

    async fn check_availability<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, CheckAvailabilityRequest>,
    ) -> ServiceResult<impl Encodable<CheckAvailabilityResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let mut items = Vec::with_capacity(req.candidates.len());

        for candidate in req.candidates {
            let availability = self.check_single_candidate(&candidate).await;
            items.push(availability);
        }

        Ok(Response::new(CheckAvailabilityResponse {
            items,
            ..Default::default()
        }))
    }

    async fn resolve_stream<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ResolveStreamRequest>,
    ) -> ServiceResult<impl Encodable<ResolveStreamResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let candidate = req
            .candidate
            .into_option()
            .ok_or_else(|| ConnectError::invalid_argument("candidate is required"))?;

        if candidate.protocol != EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT) {
            return Err(ConnectError::invalid_argument(
                "only RELEASE_PROTOCOL_HTTP_DIRECT candidates are supported",
            ));
        }

        let url = self
            .validate_url(&candidate.payload_uri)
            .map_err(|err| match err {
                UrlValidationError::Invalid(msg) => ConnectError::invalid_argument(msg),
                UrlValidationError::Disallowed(msg) => ConnectError::permission_denied(msg),
            })?;

        let probe = self.probe_head(&url).await.map_err(|err| match err {
            ProbeError::ClientUnavailable(msg) => ConnectError::internal(msg),
            ProbeError::Transport(msg) => {
                ConnectError::unavailable(format!("upstream HTTP HEAD failed: {msg}"))
            }
        })?;

        match probe.status {
            StatusCode::OK | StatusCode::PARTIAL_CONTENT => {}
            StatusCode::NOT_FOUND | StatusCode::GONE => {
                return Err(ConnectError::not_found(format!(
                    "remote HTTP media not found (status {})",
                    probe.status.as_u16()
                )));
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(ConnectError::permission_denied(format!(
                    "remote HTTP media rejected authorization (status {})",
                    probe.status.as_u16()
                )));
            }
            other => {
                return Err(ConnectError::unavailable(format!(
                    "remote HTTP endpoint returned status {}",
                    other.as_u16()
                )));
            }
        }

        let hints = infer_media_hints(
            &url,
            probe.content_type.as_deref(),
            probe.filename.as_deref(),
            &candidate,
        );

        let now_unix = current_unix_seconds();
        self.prune_expired_sessions(now_unix).await;

        let ttl_secs = i64::try_from(self.inner.config.session_ttl.as_secs()).unwrap_or(3600);
        let expires_at_unix = now_unix.saturating_add(ttl_secs);
        let session_id = Uuid::now_v7().to_string();
        let host = url.host_str().unwrap_or_default().to_owned();

        {
            let mut sessions = self.inner.sessions.write().await;
            sessions.insert(
                session_id.clone(),
                ActiveSession {
                    candidate_id: candidate.candidate_id.clone(),
                    host: host.clone(),
                    expires_at_unix,
                },
            );
        }

        let delivery_mode = if req.prefer_direct_redirect {
            DeliveryMode::DELIVERY_MODE_DIRECT_REDIRECT
        } else {
            DeliveryMode::DELIVERY_MODE_DIRECT_STREAM
        };

        let mut required_headers = HashMap::new();
        if let Some(auth) = &self.inner.config.auth {
            required_headers.insert(
                "Authorization".to_owned(),
                auth.authorization_header_value(),
            );
        }
        if !self.inner.config.user_agent.is_empty() {
            required_headers.insert(
                "User-Agent".to_owned(),
                self.inner.config.user_agent.clone(),
            );
        }

        let size_bytes = probe.content_length.unwrap_or(candidate.size_bytes);

        tracing::info!(
            session_id = %session_id,
            candidate_id = %candidate.candidate_id,
            host = %host,
            container = %hints.container,
            supports_byte_range = probe.accept_ranges_bytes,
            "resolved HTTP direct media stream"
        );

        let descriptor = MediaStreamDescriptor {
            session_id,
            delivery_mode: EnumValue::from(delivery_mode),
            stream_url: url.to_string(),
            required_headers: required_headers.into_iter().collect(),
            container: hints.container,
            video_codec: hints.video_codec,
            audio_codec: hints.audio_codec,
            hdr_profile: EnumValue::from(hints.hdr_profile),
            width: hints.width,
            height: hints.height,
            size_bytes,
            supports_byte_range: probe.accept_ranges_bytes,
            expires_at: MessageField::some(Timestamp {
                seconds: expires_at_unix,
                nanos: 0,
                ..Default::default()
            }),
            ..Default::default()
        };

        Ok(Response::new(ResolveStreamResponse {
            stream: MessageField::some(descriptor),
            ..Default::default()
        }))
    }

    async fn release_source_session<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ReleaseSourceSessionRequest>,
    ) -> ServiceResult<impl Encodable<ReleaseSourceSessionResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(ConnectError::invalid_argument("session_id is required"));
        }

        let removed = self.inner.sessions.write().await.remove(session_id);
        if let Some(session) = removed {
            tracing::info!(
                session_id = %session_id,
                candidate_id = %session.candidate_id,
                host = %session.host,
                "released HTTP source session"
            );
        }

        Ok(Response::new(ReleaseSourceSessionResponse::default()))
    }
}

impl HttpSourcePlugin {
    async fn check_single_candidate(&self, candidate: &ReleaseCandidate) -> CandidateAvailability {
        if candidate.protocol != EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT) {
            return unavailable_candidate(&candidate.candidate_id);
        }

        let Ok(url) = self.validate_url(&candidate.payload_uri) else {
            return unavailable_candidate(&candidate.candidate_id);
        };

        let Ok(probe) = self.probe_head(&url).await else {
            return unavailable_candidate(&candidate.candidate_id);
        };

        let state = match probe.status {
            StatusCode::OK | StatusCode::PARTIAL_CONTENT => {
                if probe.accept_ranges_bytes && probe.content_length.is_some() {
                    AvailabilityState::AVAILABILITY_STATE_INSTANT_CACHED
                } else {
                    AvailabilityState::AVAILABILITY_STATE_ON_DEMAND_STREAMABLE
                }
            }
            _ => AvailabilityState::AVAILABILITY_STATE_UNAVAILABLE,
        };

        let matched_file_names = if state != AvailabilityState::AVAILABILITY_STATE_UNAVAILABLE {
            probe.filename.into_iter().collect()
        } else {
            Vec::new()
        };

        let matched_file_size_bytes = if state != AvailabilityState::AVAILABILITY_STATE_UNAVAILABLE
        {
            probe.content_length
        } else {
            None
        };

        CandidateAvailability {
            candidate_id: candidate.candidate_id.clone(),
            state: EnumValue::from(state),
            matched_file_names,
            matched_file_size_bytes,
            ..Default::default()
        }
    }
}

fn unavailable_candidate(candidate_id: &str) -> CandidateAvailability {
    CandidateAvailability {
        candidate_id: candidate_id.to_owned(),
        state: EnumValue::from(AvailabilityState::AVAILABILITY_STATE_UNAVAILABLE),
        ..Default::default()
    }
}

fn build_http_client(config: &HttpSourceConfig) -> Result<Client, String> {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Ok(ua) = reqwest::header::HeaderValue::from_str(&config.user_agent) {
        headers.insert(USER_AGENT, ua);
    }
    Client::builder()
        .default_headers(headers)
        .timeout(config.request_timeout)
        .build()
        .map_err(|err| err.to_string())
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

fn current_unix_seconds() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_secs()).unwrap_or(i64::MAX)
}

fn parse_content_range_total(header: &str) -> Option<u64> {
    let (_, total) = header.rsplit_once('/')?;
    let trimmed = total.trim();
    if trimmed == "*" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

fn parse_content_disposition_filename(header: &str) -> Option<String> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some(raw) = trimmed
            .strip_prefix("filename=")
            .or_else(|| trimmed.strip_prefix("FILENAME="))
        {
            let cleaned = raw.trim().trim_matches('"').trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

fn extract_url_filename(url: &Url) -> Option<String> {
    url.path_segments()?
        .rev()
        .find(|seg| !seg.is_empty())
        .map(str::to_owned)
}

#[derive(Debug, Default)]
struct MediaHints {
    container: String,
    video_codec: String,
    audio_codec: String,
    hdr_profile: HdrProfile,
    width: u32,
    height: u32,
}

fn infer_media_hints(
    url: &Url,
    content_type: Option<&str>,
    filename: Option<&str>,
    candidate: &ReleaseCandidate,
) -> MediaHints {
    let mut hints = MediaHints::default();

    let name_for_ext = filename
        .map(str::to_owned)
        .or_else(|| extract_url_filename(url))
        .unwrap_or_default();

    hints.container = candidate
        .attributes
        .get("container")
        .cloned()
        .or_else(|| container_from_filename(&name_for_ext).map(str::to_owned))
        .or_else(|| {
            content_type
                .and_then(container_from_content_type)
                .map(str::to_owned)
        })
        .unwrap_or_default();

    let (ct_video, ct_audio) = content_type
        .map(codecs_from_content_type)
        .unwrap_or((None, None));

    let combined_text = format!("{} {}", candidate.title, name_for_ext).to_ascii_lowercase();

    hints.video_codec = candidate
        .attributes
        .get("video_codec")
        .cloned()
        .or(ct_video)
        .or_else(|| infer_video_codec(&combined_text).map(str::to_owned))
        .unwrap_or_default();

    hints.audio_codec = candidate
        .attributes
        .get("audio_codec")
        .cloned()
        .or(ct_audio)
        .or_else(|| infer_audio_codec(&combined_text).map(str::to_owned))
        .unwrap_or_default();

    hints.hdr_profile = candidate
        .attributes
        .get("hdr_profile")
        .and_then(|v| parse_hdr_profile(v))
        .unwrap_or_else(|| infer_hdr_profile(&combined_text));

    let (inferred_w, inferred_h) = infer_resolution(&combined_text);
    hints.width = candidate
        .attributes
        .get("width")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(inferred_w);
    hints.height = candidate
        .attributes
        .get("height")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(inferred_h);

    hints
}

fn container_from_filename(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "mkv" | "mka" | "mks" => Some("matroska"),
        "mp4" | "m4v" => Some("mp4"),
        "webm" => Some("webm"),
        "ts" | "m2ts" | "mts" => Some("mpegts"),
        "mov" => Some("mov"),
        "avi" => Some("avi"),
        "m3u8" => Some("hls"),
        "mpd" => Some("dash"),
        _ => None,
    }
}

fn container_from_content_type(content_type: &str) -> Option<&'static str> {
    let mime = content_type
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or_default()
        .to_ascii_lowercase();
    match mime.as_str() {
        "video/x-matroska" | "audio/x-matroska" => Some("matroska"),
        "video/mp4" | "application/mp4" => Some("mp4"),
        "video/webm" => Some("webm"),
        "video/mp2t" => Some("mpegts"),
        "video/quicktime" => Some("mov"),
        "video/x-msvideo" => Some("avi"),
        "application/vnd.apple.mpegurl" | "application/x-mpegurl" => Some("hls"),
        "application/dash+xml" => Some("dash"),
        _ => None,
    }
}

fn codecs_from_content_type(content_type: &str) -> (Option<String>, Option<String>) {
    let mut video = None;
    let mut audio = None;
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        let Some(raw) = trimmed
            .strip_prefix("codecs=")
            .or_else(|| trimmed.strip_prefix("CODECS="))
        else {
            continue;
        };
        let list = raw.trim().trim_matches('"');
        for codec in list.split(',').map(|c| c.trim().to_ascii_lowercase()) {
            if video.is_none() {
                if codec.starts_with("hev1") || codec.starts_with("hvc1") || codec == "hevc" {
                    video = Some("hevc".to_owned());
                    continue;
                }
                if codec.starts_with("avc1") || codec == "h264" {
                    video = Some("h264".to_owned());
                    continue;
                }
                if codec.starts_with("av01") || codec == "av1" {
                    video = Some("av1".to_owned());
                    continue;
                }
                if codec.starts_with("vp09") || codec == "vp9" {
                    video = Some("vp9".to_owned());
                    continue;
                }
            }
            if audio.is_none() {
                if codec.starts_with("mp4a") || codec == "aac" {
                    audio = Some("aac".to_owned());
                } else if codec == "opus" {
                    audio = Some("opus".to_owned());
                } else if codec == "flac" {
                    audio = Some("flac".to_owned());
                } else if codec == "ec-3" || codec == "eac3" {
                    audio = Some("eac3".to_owned());
                } else if codec == "ac-3" || codec == "ac3" {
                    audio = Some("ac3".to_owned());
                }
            }
        }
    }
    (video, audio)
}

fn infer_video_codec(text: &str) -> Option<&'static str> {
    if text.contains("av1") {
        Some("av1")
    } else if text.contains("hevc")
        || text.contains("h265")
        || text.contains("h.265")
        || text.contains("x265")
    {
        Some("hevc")
    } else if text.contains("vp9") {
        Some("vp9")
    } else if text.contains("h264")
        || text.contains("h.264")
        || text.contains("x264")
        || text.contains("avc")
    {
        Some("h264")
    } else {
        None
    }
}

fn infer_audio_codec(text: &str) -> Option<&'static str> {
    if text.contains("flac") {
        Some("flac")
    } else if text.contains("opus") {
        Some("opus")
    } else if text.contains("eac3") || text.contains("ddp") || text.contains("dd+") {
        Some("eac3")
    } else if text.contains("ac3") || text.contains("dd5.1") {
        Some("ac3")
    } else if text.contains("dts") {
        Some("dts")
    } else if text.contains("aac") {
        Some("aac")
    } else {
        None
    }
}

fn parse_hdr_profile(raw: &str) -> Option<HdrProfile> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sdr" => Some(HdrProfile::HDR_PROFILE_SDR),
        "hdr10" => Some(HdrProfile::HDR_PROFILE_HDR10),
        "hdr10+" | "hdr10_plus" | "hdr10plus" => Some(HdrProfile::HDR_PROFILE_HDR10_PLUS),
        "dv" | "dovi" | "dolby_vision" | "dolbyvision" => {
            Some(HdrProfile::HDR_PROFILE_DOLBY_VISION)
        }
        "hlg" => Some(HdrProfile::HDR_PROFILE_HLG),
        _ => None,
    }
}

fn infer_hdr_profile(text: &str) -> HdrProfile {
    if text.contains("dovi") || text.contains("dolby.vision") || text.contains("dolby vision") {
        HdrProfile::HDR_PROFILE_DOLBY_VISION
    } else if text.contains("hdr10+") || text.contains("hdr10plus") {
        HdrProfile::HDR_PROFILE_HDR10_PLUS
    } else if text.contains("hdr10") || text.contains("hdr") {
        HdrProfile::HDR_PROFILE_HDR10
    } else if text.contains("hlg") {
        HdrProfile::HDR_PROFILE_HLG
    } else {
        HdrProfile::HDR_PROFILE_UNSPECIFIED
    }
}

fn infer_resolution(text: &str) -> (u32, u32) {
    if text.contains("2160p") || text.contains("4k") || text.contains("uhd") {
        (3840, 2160)
    } else if text.contains("1080p") {
        (1920, 1080)
    } else if text.contains("720p") {
        (1280, 720)
    } else if text.contains("480p") {
        (854, 480)
    } else {
        (0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_builder_succeeds() {
        let cfg = HttpSourceConfig {
            allowed_hosts: vec!["media.example.invalid".into()],
            ..Default::default()
        };
        let manifest = ManifestBuilder::new(
            PLUGIN_ID,
            "HTTP Direct Source",
            env!("CARGO_PKG_VERSION"),
            "AGPL-3.0-or-later",
        )
        .category(PluginCategory::PLUGIN_CATEGORY_SOURCE)
        .domain(MediaDomain::MEDIA_DOMAIN_ANIME)
        .domain(MediaDomain::MEDIA_DOMAIN_SHOW)
        .domain(MediaDomain::MEDIA_DOMAIN_MOVIE)
        .egress_host("media.example.invalid")
        .supports_batching(true)
        .build()
        .expect("manifest must build");

        assert_eq!(manifest, build_manifest(&cfg));
    }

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
    fn media_hints_infer_container_and_codecs() {
        let url = Url::parse("https://cdn.example.invalid/files/Show.S01E01.1080p.HEVC.FLAC.mkv")
            .expect("valid url");
        let candidate = ReleaseCandidate {
            candidate_id: "c1".into(),
            title: "Show S01E01 1080p HEVC FLAC".into(),
            ..Default::default()
        };
        let hints = infer_media_hints(&url, Some("video/x-matroska"), None, &candidate);
        assert_eq!(hints.container, "matroska");
        assert_eq!(hints.video_codec, "hevc");
        assert_eq!(hints.audio_codec, "flac");
        assert_eq!(hints.width, 1920);
        assert_eq!(hints.height, 1080);

        let mp4_url = Url::parse("https://cdn.example.invalid/stream/video").expect("valid url");
        let empty_candidate = ReleaseCandidate::default();
        let mp4_hints = infer_media_hints(
            &mp4_url,
            Some("video/mp4; codecs=\"avc1.640028, mp4a.40.2\""),
            None,
            &empty_candidate,
        );
        assert_eq!(mp4_hints.container, "mp4");
        assert_eq!(mp4_hints.video_codec, "h264");
        assert_eq!(mp4_hints.audio_codec, "aac");
    }
}
