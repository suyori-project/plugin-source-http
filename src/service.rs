//! ConnectRPC `SourcePluginService` implementation for `source_http`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::{Client, StatusCode};
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::buffa_types::google::protobuf::Timestamp;
use suyori_contracts::connectrpc::{
    ConnectError, Encodable, RequestContext, Response, ServiceRequest, ServiceResult,
};
use suyori_contracts::suyori::common::v1::DeliveryMode;
use suyori_contracts::suyori::plugin::v1::{
    AvailabilityState, CandidateAvailability, CheckAvailabilityRequest, CheckAvailabilityResponse,
    GetSourceCapabilitiesRequest, GetSourceCapabilitiesResponse, MediaStreamDescriptor,
    PluginManifest, PrewarmCandidateRequest, PrewarmCandidateResponse, ReleaseCandidate,
    ReleaseProtocol, ReleaseSourceSessionRequest, ReleaseSourceSessionResponse,
    ResolveStreamRequest, ResolveStreamResponse, SourceCapabilities, SourcePluginService,
};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::config::{HttpSourceConfig, HttpSourceError};
use crate::hints::infer_media_hints;
use crate::lifecycle::build_manifest;
use crate::probe::{ProbeError, build_http_client, probe_media_url};
use crate::ssrf::{UrlValidationError, parse_and_validate_url};

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
];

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

    pub(crate) fn config(&self) -> &HttpSourceConfig {
        &self.inner.config
    }

    pub(crate) fn manifest_ref(&self) -> &PluginManifest {
        &self.inner.manifest
    }

    pub(crate) fn client_status(&self) -> Result<(), &str> {
        self.inner
            .client
            .as_ref()
            .map(|_| ())
            .map_err(String::as_str)
    }

    async fn prune_expired_sessions(&self, now_unix: i64) {
        let mut sessions = self.inner.sessions.write().await;
        sessions.retain(|_, session| session.expires_at_unix > now_unix);
    }

    async fn check_single_candidate(&self, candidate: &ReleaseCandidate) -> CandidateAvailability {
        if candidate.protocol != EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT) {
            return unavailable_candidate(&candidate.candidate_id);
        }

        let Ok(url) = parse_and_validate_url(&self.inner.config, &candidate.payload_uri) else {
            return unavailable_candidate(&candidate.candidate_id);
        };

        let Ok(client) = self.inner.client.as_ref() else {
            return unavailable_candidate(&candidate.candidate_id);
        };

        let Ok(probe) = probe_media_url(client, &self.inner.config, &url).await else {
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

        let (matched_file_names, matched_file_size_bytes) =
            if state == AvailabilityState::AVAILABILITY_STATE_UNAVAILABLE {
                (Vec::new(), None)
            } else {
                (probe.filename.into_iter().collect(), probe.content_length)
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

/// Remove sensitive credential/session headers so upstream secrets are never leaked to clients.
pub fn sanitize_client_headers(headers: HashMap<String, String>) -> HashMap<String, String> {
    headers
        .into_iter()
        .filter(|(k, _)| {
            let lower = k.trim().to_ascii_lowercase();
            !SENSITIVE_HEADERS.contains(&lower.as_str())
        })
        .collect()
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
            items.push(self.check_single_candidate(&candidate).await);
        }

        Ok(Response::new(CheckAvailabilityResponse {
            items,
            ..Default::default()
        }))
    }

    async fn prewarm_candidate<'a>(
        &'a self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, PrewarmCandidateRequest>,
    ) -> ServiceResult<impl Encodable<PrewarmCandidateResponse> + Send + use<'a>> {
        // Probing a signed URL can consume it. The HTTP source never advertises prewarm.
        Err::<Response<PrewarmCandidateResponse>, _>(ConnectError::unimplemented(
            "HTTP direct sources do not support prewarming",
        ))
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

        let url =
            parse_and_validate_url(&self.inner.config, &candidate.payload_uri).map_err(|err| {
                match err {
                    UrlValidationError::Invalid(msg) => ConnectError::invalid_argument(msg),
                    UrlValidationError::Disallowed(msg) => ConnectError::permission_denied(msg),
                }
            })?;

        let client = self
            .inner
            .client
            .as_ref()
            .map_err(|msg| ConnectError::internal(msg.clone()))?;

        let probe = probe_media_url(client, &self.inner.config, &url)
            .await
            .map_err(map_probe_error)?;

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
            &probe.final_url,
            probe.content_type.as_deref(),
            probe.filename.as_deref(),
            &candidate,
        );

        let now_unix = current_unix_seconds();
        self.prune_expired_sessions(now_unix).await;

        let ttl_secs = i64::try_from(self.inner.config.session_ttl.as_secs()).unwrap_or(3600);
        let expires_at_unix = now_unix.saturating_add(ttl_secs);
        let session_id = Uuid::now_v7().to_string();
        let host = probe.final_url.host_str().unwrap_or_default().to_owned();

        self.inner.sessions.write().await.insert(
            session_id.clone(),
            ActiveSession {
                candidate_id: candidate.candidate_id.clone(),
                host: host.clone(),
                expires_at_unix,
            },
        );

        let delivery_mode = if req.prefer_direct_redirect {
            DeliveryMode::DELIVERY_MODE_DIRECT_REDIRECT
        } else {
            DeliveryMode::DELIVERY_MODE_DIRECT_STREAM
        };

        // Never forward upstream authentication secrets (Authorization, Cookie, Proxy-Authorization)
        // to clients; auth credentials are strictly for server-side probing.
        let required_headers = sanitize_client_headers(HashMap::new());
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
            stream_url: probe.final_url.to_string(),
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

        if let Some(session) = self.inner.sessions.write().await.remove(session_id) {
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

fn unavailable_candidate(candidate_id: &str) -> CandidateAvailability {
    CandidateAvailability {
        candidate_id: candidate_id.to_owned(),
        state: EnumValue::from(AvailabilityState::AVAILABILITY_STATE_UNAVAILABLE),
        ..Default::default()
    }
}

fn map_probe_error(err: ProbeError) -> ConnectError {
    match err {
        ProbeError::Disallowed(msg) => ConnectError::permission_denied(msg),
        ProbeError::Invalid(msg) => ConnectError::invalid_argument(msg),
        ProbeError::Transport(msg) => {
            ConnectError::unavailable(format!("upstream HTTP probe failed: {msg}"))
        }
    }
}

fn current_unix_seconds() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_secs()).unwrap_or(i64::MAX)
}
