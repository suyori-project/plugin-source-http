//! Safe HTTP probing with manual SSRF-validated redirect hops and `GET Range: bytes=0-0` fallback.

use std::sync::Arc;

use reqwest::header::{
    ACCEPT_RANGES, AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    LOCATION, RANGE, USER_AGENT,
};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, StatusCode};
use url::Url;

use crate::config::HttpSourceConfig;
use crate::hints::{
    extract_url_filename, parse_content_disposition_filename, parse_content_range_total,
};
use crate::ssrf::{SsrfDnsResolver, UrlValidationError, validate_url_with_dns};

/// Maximum number of validated HTTP redirects followed during a probe.
pub const MAX_REDIRECTS: usize = 5;

/// Errors returned while probing an upstream HTTP media endpoint.
#[derive(Debug)]
pub(crate) enum ProbeError {
    Disallowed(String),
    Invalid(String),
    Transport(String),
}

/// Metadata collected from a `HEAD` or `GET Range: bytes=0-0` probe.
#[derive(Debug)]
pub(crate) struct MediaProbe {
    pub(crate) final_url: Url,
    pub(crate) status: StatusCode,
    pub(crate) content_length: Option<u64>,
    pub(crate) accept_ranges_bytes: bool,
    pub(crate) content_type: Option<String>,
    pub(crate) filename: Option<String>,
}

/// Construct a `reqwest` HTTP client with automatic redirects disabled and SSRF-filtering DNS.
pub(crate) fn build_http_client(config: &HttpSourceConfig) -> Result<Client, String> {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Ok(ua) = reqwest::header::HeaderValue::from_str(&config.user_agent) {
        headers.insert(USER_AGENT, ua);
    }
    Client::builder()
        .default_headers(headers)
        .timeout(config.request_timeout)
        .redirect(Policy::none())
        .dns_resolver(Arc::new(SsrfDnsResolver::new(config.allow_private_hosts)))
        .build()
        .map_err(|err| err.to_string())
}

/// Probe `initial_url` using `HEAD`, falling back to `GET` with `Range: bytes=0-0` when upstream
/// responds with `403`, `405`, or `501` (such as presigned S3/R2 GET URLs).
pub(crate) async fn probe_media_url(
    client: &Client,
    config: &HttpSourceConfig,
    initial_url: &Url,
) -> Result<MediaProbe, ProbeError> {
    let head = probe_with_redirects(client, config, initial_url, Method::HEAD, false).await?;
    if matches!(
        head.status,
        StatusCode::FORBIDDEN | StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
    ) {
        return probe_with_redirects(client, config, initial_url, Method::GET, true).await;
    }
    Ok(head)
}

async fn probe_with_redirects(
    client: &Client,
    config: &HttpSourceConfig,
    initial_url: &Url,
    method: Method,
    range_first_byte: bool,
) -> Result<MediaProbe, ProbeError> {
    let mut current_url = initial_url.clone();

    for hop in 0..=MAX_REDIRECTS {
        validate_url_with_dns(config, &current_url)
            .await
            .map_err(map_validation_err)?;

        let mut req = client.request(method.clone(), current_url.as_str());
        if range_first_byte {
            req = req.header(RANGE, "bytes=0-0");
        }
        if let Some(auth) = &config.auth
            && same_origin(initial_url, &current_url)
        {
            req = req.header(AUTHORIZATION, auth.authorization_header_value());
        }

        let resp = req
            .send()
            .await
            .map_err(|err| ProbeError::Transport(err.to_string()))?;
        let status = resp.status();

        if is_redirect_status(status) {
            if hop == MAX_REDIRECTS {
                return Err(ProbeError::Transport(format!(
                    "upstream exceeded maximum of {MAX_REDIRECTS} redirects"
                )));
            }
            let location = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    ProbeError::Invalid(format!(
                        "redirect response ({}) is missing a valid Location header",
                        status.as_u16()
                    ))
                })?;

            current_url = current_url.join(location).map_err(|err| {
                ProbeError::Invalid(format!("invalid redirect Location `{location}`: {err}"))
            })?;
            drop(resp);
            continue;
        }

        return Ok(extract_probe(resp, initial_url, current_url));
    }

    Err(ProbeError::Transport(format!(
        "upstream exceeded maximum of {MAX_REDIRECTS} redirects"
    )))
}

fn extract_probe(resp: reqwest::Response, initial_url: &Url, final_url: Url) -> MediaProbe {
    let status = resp.status();
    let headers = resp.headers();

    let content_range_total = headers
        .get(CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_range_total);

    let header_content_length = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    // For 206 Partial Content (e.g. GET Range: bytes=0-0), Content-Length is only the slice
    // length (1 byte); total object size comes from Content-Range.
    let content_length = if status == StatusCode::PARTIAL_CONTENT {
        content_range_total
    } else {
        header_content_length.or(content_range_total)
    };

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
        .or_else(|| extract_url_filename(&final_url))
        .or_else(|| extract_url_filename(initial_url));

    // Drop immediately without reading any response body.
    drop(resp);

    MediaProbe {
        final_url,
        status,
        content_length,
        accept_ranges_bytes,
        content_type,
        filename,
    }
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && a.port_or_known_default() == b.port_or_known_default()
}

fn map_validation_err(err: UrlValidationError) -> ProbeError {
    match err {
        UrlValidationError::Invalid(msg) => ProbeError::Invalid(msg),
        UrlValidationError::Disallowed(msg) => ProbeError::Disallowed(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssrf::validate_url_static;

    #[test]
    fn redirect_target_to_loopback_or_imds_is_rejected_by_default() {
        let cfg = HttpSourceConfig::default();
        let imds = Url::parse("http://169.254.169.254/latest/meta-data/").expect("url");
        let loopback = Url::parse("http://127.0.0.1:8080/internal.mkv").expect("url");
        assert!(matches!(
            validate_url_static(&cfg, &imds),
            Err(UrlValidationError::Disallowed(_))
        ));
        assert!(matches!(
            validate_url_static(&cfg, &loopback),
            Err(UrlValidationError::Disallowed(_))
        ));
    }

    #[test]
    fn same_origin_checks_scheme_host_and_port() {
        let a = Url::parse("https://cdn.example.invalid/a.mkv").expect("url");
        let b = Url::parse("https://CDN.EXAMPLE.INVALID:443/b.mkv").expect("url");
        let c = Url::parse("https://other.example.invalid/b.mkv").expect("url");
        assert!(same_origin(&a, &b));
        assert!(!same_origin(&a, &c));
    }
}
