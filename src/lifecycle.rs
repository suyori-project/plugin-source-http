//! `PluginLifecycle` and manifest assembly for `source_http`.

use suyori_contracts::CONTRACT_VERSION;
use suyori_contracts::buffa::EnumValue;
use suyori_contracts::buffa_types::google::protobuf::{Struct, value};
use suyori_contracts::suyori::common::v1::MediaDomain;
use suyori_contracts::suyori::plugin::v1::{PluginCategory, PluginManifest};
use suyori_plugin_sdk::{ConfigValidation, HealthReport, ManifestBuilder, PluginLifecycle};

use crate::config::{HttpSourceConfig, PLUGIN_ID};
use crate::service::HttpSourcePlugin;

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
        self.manifest_ref()
    }

    async fn health_check(&self) -> HealthReport {
        let active_sessions = self.active_session_count().await;
        let cfg = self.config();
        match self.client_status() {
            Ok(()) => HealthReport::healthy("http direct source ready")
                .with_detail("active_sessions", active_sessions.to_string())
                .with_detail("allowed_hosts_count", cfg.allowed_hosts.len().to_string())
                .with_detail("allow_private_hosts", cfg.allow_private_hosts.to_string())
                .with_detail("auth_configured", cfg.auth.is_some().to_string()),
            Err(err) => HealthReport::unhealthy(format!("http client unavailable: {err}")),
        }
    }

    async fn validate_config(&self, config: Option<&Struct>) -> ConfigValidation {
        let mut validation = ConfigValidation::ok();
        let Some(cfg) = config else {
            if self.config().allowed_hosts.is_empty() {
                validation = validation.with_warning(
                    "allowed_hosts is empty; configure an explicit host allowlist for production",
                );
            }
            if self.config().allow_private_hosts {
                validation = validation.with_warning(
                    "allow_private_hosts is enabled; restrict this to controlled LAN deployments",
                );
            }
            return validation;
        };

        validate_allowed_hosts_field(cfg, &mut validation);
        validate_private_hosts_field(cfg, &mut validation);
        validate_secret_fields(cfg, &mut validation);
        validate_timeout_field(cfg, &mut validation);
        validation
    }
}

fn validate_allowed_hosts_field(cfg: &Struct, validation: &mut ConfigValidation) {
    let Some(hosts_val) = cfg.fields.get("allowed_hosts") else {
        *validation = validation.clone().with_warning(
            "allowed_hosts is not set; configure an explicit host allowlist for production",
        );
        return;
    };
    match &hosts_val.kind {
        Some(value::Kind::ListValue(list)) => {
            if list.values.is_empty() {
                *validation = validation.clone().with_warning(
                    "allowed_hosts is empty; configure an explicit host allowlist for production",
                );
            }
            for entry in &list.values {
                match &entry.kind {
                    Some(value::Kind::StringValue(host)) if !host.trim().is_empty() => {}
                    _ => {
                        *validation = validation
                            .clone()
                            .with_error("allowed_hosts entries must be non-empty host strings");
                    }
                }
            }
        }
        _ => {
            *validation = validation
                .clone()
                .with_error("allowed_hosts must be a list of host strings");
        }
    }
}

fn validate_private_hosts_field(cfg: &Struct, validation: &mut ConfigValidation) {
    let Some(priv_val) = cfg.fields.get("allow_private_hosts") else {
        return;
    };
    match &priv_val.kind {
        Some(value::Kind::BoolValue(true)) => {
            *validation = validation.clone().with_warning(
                "allow_private_hosts is enabled; restrict this to controlled LAN deployments",
            );
        }
        Some(value::Kind::BoolValue(false)) => {}
        _ => {
            *validation = validation
                .clone()
                .with_error("allow_private_hosts must be a boolean value");
        }
    }
}

fn validate_secret_fields(cfg: &Struct, validation: &mut ConfigValidation) {
    for secret_field in [
        "bearer_token_file",
        "basic_user_file",
        "basic_password_file",
    ] {
        if let Some(val) = cfg.fields.get(secret_field) {
            match &val.kind {
                Some(value::Kind::StringValue(uri)) if uri.starts_with("file://") => {}
                _ => {
                    *validation = validation.clone().with_error(format!(
                        "`{secret_field}` must be a file:// secret reference"
                    ));
                }
            }
        }
    }
}

fn validate_timeout_field(cfg: &Struct, validation: &mut ConfigValidation) {
    if let Some(timeout_val) = cfg.fields.get("timeout_secs") {
        match &timeout_val.kind {
            Some(value::Kind::NumberValue(n)) if *n > 0.0 && n.is_finite() => {}
            _ => {
                *validation = validation
                    .clone()
                    .with_error("timeout_secs must be a positive number");
            }
        }
    }
}
