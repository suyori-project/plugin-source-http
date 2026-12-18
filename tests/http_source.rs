//! Integration tests for `suyori-plugin-source-http` covering SDK conformance, `/healthz`,
//! `HEAD` + `GET Range: bytes=0-0` presigned-URL fallback, MKV container normalization,
//! auth secret non-leakage, and SSRF + redirect hop enforcement.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use http::Uri;
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::connectrpc::client::{ClientConfig, ServiceTransport};
use suyori_contracts::connectrpc::{ConnectRpcService, ErrorCode, Protocol};
use suyori_contracts::suyori::common::v1::DeliveryMode;
use suyori_contracts::suyori::plugin::v1::{
    AvailabilityState, CheckAvailabilityRequest, GetSourceCapabilitiesRequest,
    PrewarmCandidateRequest, ReleaseCandidate, ReleaseProtocol, ReleaseSourceSessionRequest,
    ResolveStreamRequest, SourcePluginServiceClient,
};
use suyori_plugin_sdk::bind_axum;
use suyori_plugin_sdk::conformance::{assert_plugin_conformance, assert_plugin_conformance_tcp};
use suyori_plugin_source_http::{
    HttpAuth, HttpSourceConfig, HttpSourcePlugin, build_axum_router, build_router,
    build_server_from_plugin,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockResponse {
    status_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockResponse {
    fn new(status_line: &str, headers: &[(&str, &str)], body: &[u8]) -> Self {
        Self {
            status_line: status_line.to_owned(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body: body.to_vec(),
        }
    }
}

#[derive(Clone)]
struct ObservedRequest {
    method: String,
    path: String,
    range: Option<String>,
    authorization: Option<String>,
}

async fn spawn_mock_http_server(
    routes: HashMap<(String, String), MockResponse>,
    expected_auth: Option<String>,
) -> (SocketAddr, Arc<Mutex<Vec<ObservedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock HTTP server");
    let addr = listener.local_addr().expect("mock server local_addr");
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let routes = routes.clone();
            let expected_auth = expected_auth.clone();
            let observed = Arc::clone(&observed_clone);

            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_owned();
                let path = parts.next().unwrap_or_default().to_owned();

                let mut auth_header = None;
                let mut range_header = None;
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).await.unwrap_or(0);
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim();
                        let val = v.trim().to_owned();
                        if key.eq_ignore_ascii_case("authorization") {
                            auth_header = Some(val);
                        } else if key.eq_ignore_ascii_case("range") {
                            range_header = Some(val);
                        }
                    }
                }

                observed.lock().expect("lock").push(ObservedRequest {
                    method: method.clone(),
                    path: path.clone(),
                    range: range_header,
                    authorization: auth_header.clone(),
                });

                let mut stream = reader.into_inner();
                if let Some(expected) = expected_auth
                    && auth_header.as_deref() != Some(expected.as_str())
                {
                    let _ = stream
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }

                if let Some(route) = routes.get(&(method.clone(), path.clone())) {
                    let mut resp = format!("HTTP/1.1 {}\r\n", route.status_line);
                    for (k, v) in &route.headers {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str("Connection: close\r\n\r\n");
                    let _ = stream.write_all(resp.as_bytes()).await;
                    if method != "HEAD" && !route.body.is_empty() {
                        let _ = stream.write_all(&route.body).await;
                    }
                } else {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            });
        }
    });

    (addr, observed)
}

fn make_client(
    router: suyori_contracts::connectrpc::Router,
) -> SourcePluginServiceClient<
    ServiceTransport<ConnectRpcService<suyori_contracts::connectrpc::Router>>,
> {
    let transport = ServiceTransport::new(ConnectRpcService::new(router));
    let base_uri: Uri = "http://localhost".parse().expect("valid synthetic URI");
    let config = ClientConfig::new(base_uri).with_protocol(Protocol::Connect);
    SourcePluginServiceClient::new(transport, config)
}

#[tokio::test]
async fn plugin_conformance_and_axum_healthz_pass() {
    let router = build_router(HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_hosts: true,
        ..Default::default()
    });
    assert_plugin_conformance(router)
        .await
        .expect("in-memory plugin conformance must pass");

    let axum_router = build_axum_router(HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_hosts: true,
        ..Default::default()
    });
    let bound = bind_axum("127.0.0.1:0".parse().expect("addr"), axum_router)
        .await
        .expect("bind axum server");
    let addr = bound.local_addr();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = bound
            .serve_until(async move {
                let _ = rx.await;
            })
            .await;
    });

    assert_plugin_conformance_tcp(addr)
        .await
        .expect("TCP conformance must pass");

    let health_resp = reqwest::Client::new()
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .expect("GET /healthz");
    assert_eq!(health_resp.status(), reqwest::StatusCode::OK);
    let body = health_resp.text().await.expect("healthz body");
    assert!(body.contains("\"healthy\""), "unexpected healthz: {body}");

    let _ = tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn capabilities_report_http_direct_support() {
    let client = make_client(build_router(HttpSourceConfig::default()));
    let resp = client
        .get_source_capabilities(GetSourceCapabilitiesRequest::default())
        .await
        .expect("GetSourceCapabilities RPC")
        .into_view()
        .to_owned_message();
    let caps = resp.capabilities.into_option().expect("capabilities set");
    assert_eq!(
        caps.supported_protocols,
        vec![EnumValue::from(
            ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT
        )]
    );
    assert!(caps.supports_instant_cache_check);
    assert!(caps.supports_direct_redirect);
    assert!(caps.supports_byte_range_stream);
    assert!(!caps.supports_prewarm);
    let error = client
        .prewarm_candidate(PrewarmCandidateRequest::default())
        .await
        .expect_err("unsupported hint must fail closed");
    assert_eq!(error.code, ErrorCode::Unimplemented);
}

#[tokio::test]
async fn head_availability_probing_and_allowlist_enforcement() {
    let mut routes = HashMap::new();
    routes.insert(
        ("HEAD".into(), "/cached/Episode.01.1080p.HEVC.mkv".into()),
        MockResponse::new(
            "200 OK",
            &[
                ("Content-Length", "104857600"),
                ("Accept-Ranges", "bytes"),
                ("Content-Type", "video/x-matroska"),
            ],
            &[],
        ),
    );
    routes.insert(
        ("HEAD".into(), "/partial/Movie.2160p.mp4".into()),
        MockResponse::new(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-0/209715200"),
                ("Content-Type", "video/mp4"),
            ],
            &[],
        ),
    );
    routes.insert(
        ("HEAD".into(), "/stream/live.ts".into()),
        MockResponse::new("200 OK", &[("Content-Type", "video/mp2t")], &[]),
    );

    let secret_dir =
        std::env::temp_dir().join(format!("suyori-http-auth-test-{}", std::process::id()));
    std::fs::create_dir_all(&secret_dir).expect("mkdir");
    let token_path = secret_dir.join("bearer.txt");
    std::fs::write(&token_path, "test-bearer-token\n").expect("write secret");
    let token_uri = format!("file://{}", token_path.display());

    let (addr, observed) =
        spawn_mock_http_server(routes, Some("Bearer test-bearer-token".to_owned())).await;

    let auth = HttpAuth::bearer_from_file(&token_uri).expect("load bearer secret");
    let config = HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_hosts: true,
        auth: Some(auth),
        ..Default::default()
    };
    let client = make_client(build_router(config));

    let req = CheckAvailabilityRequest {
        candidates: vec![
            ReleaseCandidate {
                candidate_id: "c_cached".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/cached/Episode.01.1080p.HEVC.mkv"),
                ..Default::default()
            },
            ReleaseCandidate {
                candidate_id: "c_partial".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/partial/Movie.2160p.mp4"),
                ..Default::default()
            },
            ReleaseCandidate {
                candidate_id: "c_ondemand".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/stream/live.ts"),
                ..Default::default()
            },
            ReleaseCandidate {
                candidate_id: "c_missing".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/does-not-exist.mkv"),
                ..Default::default()
            },
            ReleaseCandidate {
                candidate_id: "c_disallowed".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: "https://blocked.example.invalid/video.mkv".into(),
                ..Default::default()
            },
            ReleaseCandidate {
                candidate_id: "c_wrong_proto".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_USENET_NZB),
                payload_uri: format!("http://{addr}/cached/Episode.01.1080p.HEVC.mkv"),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let resp = client
        .check_availability(req)
        .await
        .expect("CheckAvailability RPC")
        .into_view()
        .to_owned_message();

    let by_id: HashMap<String, _> = resp
        .items
        .into_iter()
        .map(|i| (i.candidate_id.clone(), i))
        .collect();

    assert_eq!(
        by_id["c_cached"].state,
        EnumValue::from(AvailabilityState::AVAILABILITY_STATE_INSTANT_CACHED)
    );
    assert_eq!(by_id["c_cached"].matched_file_size_bytes, Some(104_857_600));
    assert_eq!(
        by_id["c_cached"].matched_file_names,
        vec!["Episode.01.1080p.HEVC.mkv"]
    );

    assert_eq!(
        by_id["c_partial"].state,
        EnumValue::from(AvailabilityState::AVAILABILITY_STATE_INSTANT_CACHED)
    );
    assert_eq!(
        by_id["c_partial"].matched_file_size_bytes,
        Some(209_715_200)
    );

    assert_eq!(
        by_id["c_ondemand"].state,
        EnumValue::from(AvailabilityState::AVAILABILITY_STATE_ON_DEMAND_STREAMABLE)
    );
    assert_eq!(
        by_id["c_missing"].state,
        EnumValue::from(AvailabilityState::AVAILABILITY_STATE_UNAVAILABLE)
    );
    assert_eq!(
        by_id["c_disallowed"].state,
        EnumValue::from(AvailabilityState::AVAILABILITY_STATE_UNAVAILABLE)
    );
    assert_eq!(
        by_id["c_wrong_proto"].state,
        EnumValue::from(AvailabilityState::AVAILABILITY_STATE_UNAVAILABLE)
    );

    let reqs = observed.lock().expect("lock").clone();
    assert!(reqs.iter().all(|r| r.method == "HEAD"));
    assert_eq!(reqs.len(), 4);

    let _ = std::fs::remove_dir_all(&secret_dir);
}

#[tokio::test]
async fn resolve_stream_normalizes_mkv_and_manages_sessions() {
    let mut routes = HashMap::new();
    routes.insert(
        ("HEAD".into(), "/media/Anime.01.1080p.HEVC.FLAC.mkv".into()),
        MockResponse::new(
            "200 OK",
            &[
                ("Content-Length", "524288000"),
                ("Accept-Ranges", "bytes"),
                ("Content-Type", "video/x-matroska"),
            ],
            &[],
        ),
    );

    let (addr, _observed) = spawn_mock_http_server(routes, None).await;
    let plugin = HttpSourcePlugin::try_new(HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_hosts: true,
        ..Default::default()
    })
    .expect("init plugin");

    let client = make_client(build_server_from_plugin(plugin.clone()).into_router());

    // 1. Disallowed host rejected with PermissionDenied.
    let err = client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "bad_host".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: "https://forbidden.example.invalid/video.mkv".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect_err("disallowed host must fail");
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    // 2. Allowed host returns normalized container `"mkv"` (never `"matroska"`).
    let redirect_resp = client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "c_redirect".into(),
                title: "Anime 01 1080p HEVC FLAC".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/media/Anime.01.1080p.HEVC.FLAC.mkv"),
                ..Default::default()
            }),
            prefer_direct_redirect: true,
            ..Default::default()
        })
        .await
        .expect("ResolveStream redirect")
        .into_view()
        .to_owned_message();

    let stream = redirect_resp.stream.into_option().expect("stream set");
    assert!(!stream.session_id.is_empty());
    assert_eq!(
        stream.delivery_mode,
        EnumValue::from(DeliveryMode::DELIVERY_MODE_DIRECT_REDIRECT)
    );
    assert_eq!(stream.container, "mkv");
    assert_eq!(stream.video_codec, "hevc");
    assert_eq!(stream.audio_codec, "flac");
    assert_eq!(stream.width, 1920);
    assert_eq!(stream.height, 1080);
    assert_eq!(stream.size_bytes, 524_288_000);
    assert!(stream.supports_byte_range);
    assert!(stream.expires_at.is_set());
    assert_eq!(plugin.active_session_count().await, 1);

    // 3. ReleaseSourceSession cleans up tracked sessions.
    client
        .release_source_session(ReleaseSourceSessionRequest {
            session_id: stream.session_id,
            ..Default::default()
        })
        .await
        .expect("release session");
    assert_eq!(plugin.active_session_count().await, 0);
}

#[tokio::test]
async fn resolve_stream_never_leaks_upstream_auth_secrets_to_clients() {
    let mut routes = HashMap::new();
    routes.insert(
        ("HEAD".into(), "/protected/film.mp4".into()),
        MockResponse::new(
            "200 OK",
            &[
                ("Content-Length", "4096"),
                ("Accept-Ranges", "bytes"),
                ("Content-Type", "video/mp4"),
            ],
            &[],
        ),
    );

    // base64("reader:test-basic-pass") == "cmVhZGVyOnRlc3QtYmFzaWMtcGFzcw=="
    let (addr, observed) = spawn_mock_http_server(
        routes,
        Some("Basic cmVhZGVyOnRlc3QtYmFzaWMtcGFzcw==".to_owned()),
    )
    .await;

    let secret_dir =
        std::env::temp_dir().join(format!("suyori-http-basic-test-{}", std::process::id()));
    std::fs::create_dir_all(&secret_dir).expect("mkdir");
    let pass_path = secret_dir.join("basic-pass.txt");
    std::fs::write(&pass_path, "test-basic-pass\n").expect("write basic pass");

    let auth =
        HttpAuth::basic_from_password_file("reader", &format!("file://{}", pass_path.display()))
            .expect("load basic auth");
    let client = make_client(build_router(HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_hosts: true,
        auth: Some(auth),
        ..Default::default()
    }));

    let resp = client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "c_basic".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/protected/film.mp4"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("ResolveStream with Basic auth")
        .into_view()
        .to_owned_message();

    let stream = resp.stream.into_option().expect("stream");
    assert_eq!(stream.container, "mp4");
    assert_eq!(stream.size_bytes, 4096);

    // Upstream server MUST have received Authorization during server-side probe...
    let reqs = observed.lock().expect("lock").clone();
    assert_eq!(reqs.len(), 1);
    assert_eq!(
        reqs[0].authorization.as_deref(),
        Some("Basic cmVhZGVyOnRlc3QtYmFzaWMtcGFzcw==")
    );

    // ...and ResolvedStream.required_headers MUST NEVER contain Authorization or secret material!
    for (k, v) in &stream.required_headers {
        let lower = k.to_ascii_lowercase();
        assert_ne!(lower, "authorization");
        assert_ne!(lower, "proxy-authorization");
        assert_ne!(lower, "cookie");
        assert!(!v.contains("cmVhZGVy"), "secret leaked in header {k}");
        assert!(
            !v.contains("test-basic-pass"),
            "secret leaked in header {k}"
        );
    }

    let _ = std::fs::remove_dir_all(&secret_dir);
}

#[tokio::test]
async fn presigned_url_head_403_falls_back_to_range_get_206() {
    let mut routes = HashMap::new();
    // S3/R2 presigned GET URLs reject HEAD with 403 and answer GET Range: bytes=0-0 with 206.
    routes.insert(
        ("HEAD".into(), "/presigned/Episode.01.mkv?sig=abc".into()),
        MockResponse::new("403 Forbidden", &[("Content-Length", "0")], &[]),
    );
    routes.insert(
        ("GET".into(), "/presigned/Episode.01.mkv?sig=abc".into()),
        MockResponse::new(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-0/1024"),
                ("Content-Length", "1"),
                ("Content-Type", "video/x-matroska"),
            ],
            b"X",
        ),
    );

    let (addr, observed) = spawn_mock_http_server(routes, None).await;
    let client = make_client(build_router(HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_hosts: true,
        ..Default::default()
    }));

    let uri = format!("http://{addr}/presigned/Episode.01.mkv?sig=abc");

    let avail = client
        .check_availability(CheckAvailabilityRequest {
            candidates: vec![ReleaseCandidate {
                candidate_id: "c_presigned".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: uri.clone(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .expect("CheckAvailability")
        .into_view()
        .to_owned_message();
    assert_eq!(avail.items.len(), 1);
    assert_eq!(
        avail.items[0].state,
        EnumValue::from(AvailabilityState::AVAILABILITY_STATE_INSTANT_CACHED)
    );
    assert_eq!(avail.items[0].matched_file_size_bytes, Some(1024));

    let resolved = client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "c_presigned".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: uri,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("ResolveStream presigned fallback")
        .into_view()
        .to_owned_message();

    let stream = resolved.stream.into_option().expect("stream");
    assert_eq!(stream.size_bytes, 1024);
    assert!(stream.supports_byte_range);
    assert_eq!(stream.container, "mkv");

    let reqs = observed.lock().expect("lock").clone();
    assert!(
        reqs.iter()
            .any(|r| r.method == "HEAD" && r.path == "/presigned/Episode.01.mkv?sig=abc")
    );
    assert!(
        reqs.iter().any(|r| r.method == "GET"
            && r.path == "/presigned/Episode.01.mkv?sig=abc"
            && r.range.as_deref() == Some("bytes=0-0")),
        "expected GET Range: bytes=0-0 fallback probe"
    );
}

#[tokio::test]
async fn ssrf_blocks_loopback_metadata_and_unsafe_redirects() {
    let mut routes = HashMap::new();
    routes.insert(
        ("HEAD".into(), "/ok.mkv".into()),
        MockResponse::new(
            "200 OK",
            &[
                ("Content-Length", "2048"),
                ("Accept-Ranges", "bytes"),
                ("Content-Type", "video/x-matroska"),
            ],
            &[],
        ),
    );
    routes.insert(
        ("HEAD".into(), "/redirect-to-imds".into()),
        MockResponse::new(
            "302 Found",
            &[("Location", "http://169.254.169.254/latest/meta-data/")],
            &[],
        ),
    );
    routes.insert(
        ("HEAD".into(), "/redirect-to-loopback-other".into()),
        MockResponse::new(
            "302 Found",
            &[("Location", "http://127.0.0.2/internal.mkv")],
            &[],
        ),
    );
    routes.insert(
        ("HEAD".into(), "/redirect-ok".into()),
        MockResponse::new("302 Found", &[("Location", "/ok.mkv")], &[]),
    );

    let (addr, observed) = spawn_mock_http_server(routes, None).await;

    // 1. Default config (allow_private_hosts = false) blocks 127.0.0.1 and 169.254.169.254.
    let default_client = make_client(build_router(HttpSourceConfig::default()));

    for target in [
        format!("http://{addr}/ok.mkv"),
        "http://169.254.169.254/latest/meta-data/".to_owned(),
        "http://[::ffff:127.0.0.1]/secret.mkv".to_owned(),
        "http://localhost/secret.mkv".to_owned(),
    ] {
        let err = default_client
            .resolve_stream(ResolveStreamRequest {
                candidate: MessageField::some(ReleaseCandidate {
                    candidate_id: "ssrf_test".into(),
                    protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                    payload_uri: target.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .expect_err(&format!("SSRF target {target} must be rejected"));
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }

    // Confirm zero HTTP traffic reached the loopback server under default config!
    assert!(
        observed.lock().expect("lock").is_empty(),
        "SSRF-blocked requests must never reach local server"
    );

    // 2. With allow_private_hosts = true + explicit allowlist:
    //    - Loopback server is reachable cleanly.
    //    - Redirect to 169.254.169.254 is BLOCKED with PermissionDenied!
    //    - Redirect to non-allowlisted 127.0.0.2 is BLOCKED with PermissionDenied!
    //    - Redirect to allowed /ok.mkv succeeds!
    let lan_client = make_client(build_router(HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_hosts: true,
        ..Default::default()
    }));

    let imds_redir_err = lan_client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "redir_imds".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/redirect-to-imds"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect_err("redirect to IMDS 169.254.169.254 must be blocked");
    assert_eq!(imds_redir_err.code, ErrorCode::PermissionDenied);

    let other_loopback_err = lan_client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "redir_other".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/redirect-to-loopback-other"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect_err("redirect to non-allowlisted host must be blocked");
    assert_eq!(other_loopback_err.code, ErrorCode::PermissionDenied);

    let ok_redir = lan_client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "redir_ok".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/redirect-ok"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("allowed redirect must succeed")
        .into_view()
        .to_owned_message();
    let stream = ok_redir.stream.into_option().expect("stream");
    assert_eq!(stream.stream_url, format!("http://{addr}/ok.mkv"));
    assert_eq!(stream.container, "mkv");
    assert_eq!(stream.size_bytes, 2048);

    // 3. Even WITHOUT an allowlist (allow_private_hosts = true), redirect to 169.254.169.254
    //    remains blocked because link-local metadata space is always forbidden!
    let open_lan_client = make_client(build_router(HttpSourceConfig {
        allow_private_hosts: true,
        ..Default::default()
    }));
    let imds_open_err = open_lan_client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "redir_imds_open".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/redirect-to-imds"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect_err("IMDS redirect must stay blocked even without allowlist");
    assert_eq!(imds_open_err.code, ErrorCode::PermissionDenied);
}

#[tokio::test]
async fn head_405_and_501_fallback_and_redirect_limit_enforced() {
    let mut routes = HashMap::new();
    routes.insert(
        ("HEAD".into(), "/m405/video.webm".into()),
        MockResponse::new("405 Method Not Allowed", &[("Content-Length", "0")], &[]),
    );
    routes.insert(
        ("GET".into(), "/m405/video.webm".into()),
        MockResponse::new(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-0/8192"),
                ("Content-Length", "1"),
                ("Content-Type", "video/webm"),
            ],
            b"W",
        ),
    );
    routes.insert(
        ("HEAD".into(), "/m501/clip.mp4".into()),
        MockResponse::new("501 Not Implemented", &[("Content-Length", "0")], &[]),
    );
    routes.insert(
        ("GET".into(), "/m501/clip.mp4".into()),
        MockResponse::new(
            "200 OK",
            &[("Content-Length", "4096"), ("Content-Type", "video/mp4")],
            &[],
        ),
    );
    routes.insert(
        ("HEAD".into(), "/loop".into()),
        MockResponse::new("302 Found", &[("Location", "/loop")], &[]),
    );

    let (addr, _observed) = spawn_mock_http_server(routes, None).await;
    let client = make_client(build_router(HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_hosts: true,
        ..Default::default()
    }));

    let r405 = client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "c_405".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/m405/video.webm"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("405 fallback")
        .into_view()
        .to_owned_message()
        .stream
        .into_option()
        .expect("stream");
    assert_eq!(r405.size_bytes, 8192);
    assert!(r405.supports_byte_range);
    assert_eq!(r405.container, "webm");

    let r501 = client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "c_501".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/m501/clip.mp4"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("501 fallback")
        .into_view()
        .to_owned_message()
        .stream
        .into_option()
        .expect("stream");
    assert_eq!(r501.size_bytes, 4096);
    assert!(!r501.supports_byte_range);
    assert_eq!(r501.container, "mp4");

    let loop_err = client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "c_loop".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/loop"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect_err("redirect loop exceeding 5 hops must fail");
    assert_eq!(loop_err.code, ErrorCode::Unavailable);
}
