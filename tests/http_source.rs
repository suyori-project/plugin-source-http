//! Integration tests for `suyori-plugin-source-http` covering SDK conformance and loopback HTTP probing.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use http::Uri;
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::connectrpc::client::{ClientConfig, ServiceTransport};
use suyori_contracts::connectrpc::{ConnectRpcService, ErrorCode, Protocol};
use suyori_contracts::suyori::common::v1::DeliveryMode;
use suyori_contracts::suyori::plugin::v1::{
    AvailabilityState, CheckAvailabilityRequest, GetSourceCapabilitiesRequest, ReleaseCandidate,
    ReleaseProtocol, ReleaseSourceSessionRequest, ResolveStreamRequest, SourcePluginServiceClient,
};
use suyori_plugin_sdk::conformance::assert_plugin_conformance;
use suyori_plugin_source_http::{
    HttpAuth, HttpSourceConfig, HttpSourcePlugin, build_router, build_server_from_plugin,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockHttpRoute {
    status_line: &'static str,
    headers: Vec<(&'static str, &'static str)>,
}

async fn spawn_mock_http_server(
    routes: HashMap<String, MockHttpRoute>,
    expected_auth: Option<String>,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock HTTP server");
    let addr = listener.local_addr().expect("mock server local_addr");
    let observed_methods = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed_methods);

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
                observed
                    .lock()
                    .expect("lock")
                    .push(format!("{method} {path}"));

                let mut auth_header = None;
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).await.unwrap_or(0);
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("authorization")
                    {
                        auth_header = Some(v.trim().to_owned());
                    }
                }

                let mut stream = reader.into_inner();
                if let Some(expected) = expected_auth
                    && auth_header.as_deref() != Some(expected.as_str())
                {
                    let _ = stream
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }

                if method != "HEAD" {
                    let _ = stream
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }

                if let Some(route) = routes.get(&path) {
                    let mut resp = format!("HTTP/1.1 {}\r\n", route.status_line);
                    for (k, v) in &route.headers {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str("Connection: close\r\n\r\n");
                    let _ = stream.write_all(resp.as_bytes()).await;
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

    (addr, observed_methods)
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
async fn plugin_conformance_passes() {
    let router = build_router(HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        ..Default::default()
    });
    assert_plugin_conformance(router)
        .await
        .expect("base plugin conformance must pass");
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
}

#[tokio::test]
async fn head_availability_probing_and_allowlist_enforcement() {
    let mut routes = HashMap::new();
    routes.insert(
        "/cached/Episode.01.1080p.HEVC.mkv".to_owned(),
        MockHttpRoute {
            status_line: "200 OK",
            headers: vec![
                ("Content-Length", "104857600"),
                ("Accept-Ranges", "bytes"),
                ("Content-Type", "video/x-matroska"),
            ],
        },
    );
    routes.insert(
        "/partial/Movie.2160p.mp4".to_owned(),
        MockHttpRoute {
            status_line: "206 Partial Content",
            headers: vec![
                ("Content-Range", "bytes 0-0/209715200"),
                ("Content-Type", "video/mp4"),
            ],
        },
    );
    routes.insert(
        "/stream/live.ts".to_owned(),
        MockHttpRoute {
            status_line: "200 OK",
            headers: vec![("Content-Type", "video/mp2t")],
        },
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

    let methods = observed.lock().expect("lock").clone();
    assert!(methods.iter().all(|m| m.starts_with("HEAD ")));
    assert_eq!(methods.len(), 4);

    let _ = std::fs::remove_dir_all(&secret_dir);
}

#[tokio::test]
async fn resolve_stream_session_lifecycle_and_allowlist_rejection() {
    let mut routes = HashMap::new();
    routes.insert(
        "/media/Anime.01.1080p.HEVC.FLAC.mkv".to_owned(),
        MockHttpRoute {
            status_line: "200 OK",
            headers: vec![
                ("Content-Length", "524288000"),
                ("Accept-Ranges", "bytes"),
                ("Content-Type", "video/x-matroska"),
            ],
        },
    );

    let (addr, _observed) = spawn_mock_http_server(routes, None).await;
    let plugin = HttpSourcePlugin::try_new(HttpSourceConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        ..Default::default()
    })
    .expect("init plugin");

    let router = build_server_from_plugin(plugin.clone()).into_router();
    let client = make_client(router);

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

    // 2. Allowed host with prefer_direct_redirect = true.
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
    assert_eq!(stream.container, "matroska");
    assert_eq!(stream.video_codec, "hevc");
    assert_eq!(stream.audio_codec, "flac");
    assert_eq!(stream.width, 1920);
    assert_eq!(stream.height, 1080);
    assert_eq!(stream.size_bytes, 524_288_000);
    assert!(stream.supports_byte_range);
    assert!(stream.expires_at.is_set());
    assert_eq!(plugin.active_session_count().await, 1);

    // 3. Allowed host with prefer_direct_redirect = false -> DIRECT_STREAM.
    let direct_resp = client
        .resolve_stream(ResolveStreamRequest {
            candidate: MessageField::some(ReleaseCandidate {
                candidate_id: "c_direct".into(),
                protocol: EnumValue::from(ReleaseProtocol::RELEASE_PROTOCOL_HTTP_DIRECT),
                payload_uri: format!("http://{addr}/media/Anime.01.1080p.HEVC.FLAC.mkv"),
                ..Default::default()
            }),
            prefer_direct_redirect: false,
            ..Default::default()
        })
        .await
        .expect("ResolveStream direct")
        .into_view()
        .to_owned_message();
    let direct_stream = direct_resp.stream.into_option().expect("stream set");
    assert_eq!(
        direct_stream.delivery_mode,
        EnumValue::from(DeliveryMode::DELIVERY_MODE_DIRECT_STREAM)
    );
    assert_eq!(plugin.active_session_count().await, 2);

    // 4. ReleaseSourceSession cleans up tracked sessions.
    client
        .release_source_session(ReleaseSourceSessionRequest {
            session_id: stream.session_id,
            ..Default::default()
        })
        .await
        .expect("release first session");
    assert_eq!(plugin.active_session_count().await, 1);

    client
        .release_source_session(ReleaseSourceSessionRequest {
            session_id: direct_stream.session_id,
            ..Default::default()
        })
        .await
        .expect("release second session");
    assert_eq!(plugin.active_session_count().await, 0);
}

#[tokio::test]
async fn basic_auth_from_secret_file_authenticates_head_and_resolve() {
    let mut routes = HashMap::new();
    routes.insert(
        "/protected/film.mp4".to_owned(),
        MockHttpRoute {
            status_line: "200 OK",
            headers: vec![
                ("Content-Length", "4096"),
                ("Accept-Ranges", "bytes"),
                ("Content-Type", "video/mp4"),
            ],
        },
    );

    // base64("reader:test-basic-pass") == "cmVhZGVyOnRlc3QtYmFzaWMtcGFzcw=="
    let (addr, _observed) = spawn_mock_http_server(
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
    assert_eq!(
        stream
            .required_headers
            .get("Authorization")
            .map(String::as_str),
        Some("Basic cmVhZGVyOnRlc3QtYmFzaWMtcGFzcw==")
    );

    let _ = std::fs::remove_dir_all(&secret_dir);
}
