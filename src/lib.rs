//! Protocol-generic HTTP/HTTPS direct media source plugin for Suyori.
//!
//! Translates `RELEASE_PROTOCOL_HTTP_DIRECT` candidates into `suyori.plugin.v1.SourcePluginService`
//! availability checks and stream descriptors with SSRF protection on every redirect hop,
//! presigned-URL `GET Range: bytes=0-0` fallback probing, and server-side-only file-backed
//! authentication.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
mod hints;
mod lifecycle;
pub mod probe;
pub mod service;
pub mod ssrf;

use std::sync::Arc;

use suyori_contracts::connectrpc::Router;
use suyori_contracts::suyori::plugin::v1::SourcePluginServiceExt;
use suyori_plugin_sdk::PluginServer;
use suyori_plugin_sdk::axum;

pub use crate::config::{
    DEFAULT_SESSION_TTL_SECS, DEFAULT_TIMEOUT_SECS, HttpAuth, HttpSourceConfig, HttpSourceError,
    PLUGIN_ID,
};
pub use crate::hints::normalize_container;
pub use crate::lifecycle::build_manifest;
pub use crate::probe::MAX_REDIRECTS;
pub use crate::service::{HttpSourcePlugin, sanitize_client_headers};
pub use crate::ssrf::{UrlValidationError, is_forbidden_ip};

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

/// Build an Axum router serving `GET /healthz` and all ConnectRPC `PluginService` /
/// `SourcePluginService` procedures.
pub fn build_axum_router(config: HttpSourceConfig) -> axum::Router {
    build_server(config).into_axum_router()
}

/// Fallibly initialize the plugin HTTP client and build an Axum router serving `GET /healthz`
/// and all ConnectRPC procedures.
pub fn try_build_axum_router(config: HttpSourceConfig) -> Result<axum::Router, HttpSourceError> {
    let plugin = HttpSourcePlugin::try_new(config)?;
    Ok(build_server_from_plugin(plugin).into_axum_router())
}

#[cfg(test)]
mod tests {
    use suyori_contracts::suyori::common::v1::MediaDomain;
    use suyori_contracts::suyori::plugin::v1::PluginCategory;
    use suyori_plugin_sdk::ManifestBuilder;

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
    fn sanitize_headers_strips_all_secret_headers() {
        let mut raw = std::collections::HashMap::new();
        raw.insert("Authorization".into(), "Bearer top-secret".into());
        raw.insert("authorization".into(), "Basic abc".into());
        raw.insert("Cookie".into(), "session=123".into());
        raw.insert("Proxy-Authorization".into(), "Basic xyz".into());
        raw.insert("Accept".into(), "*/*".into());

        let clean = sanitize_client_headers(raw);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean.get("Accept").map(String::as_str), Some("*/*"));
    }
}
