use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use common::{ClusterId, ConfigVersion, PolicyId, SignedConfigEnvelope, StoredClusterKeys};
use crypto::{
    seal_and_sign_bundle, ClusterEncryptionKeypair, ClusterIdentityKeypair,
    ControlPlaneSigningKeypair,
};
use http_body_util::BodyExt;
use policy::{
    CanonicalPolicy, FilterKind, FilterSpec, FilterStage, GlobalLimitsSpec, ListenerProtocol,
    ListenerSpec, LocalRateLimitSpec, PolicyMetadata, PolicySpec, RateLimitKeyBy, RateLimitsSpec,
    RouteAction, RouteMatch, RouteSpec, UpstreamSpec, CURRENT_SCHEMA_VERSION,
};
use proxy::admin::{build_admin_router, AdminState};
use proxy::generation::{prepare_generation, GenerationManager};
use proxy::pipeline::serve_request;
use proxy::supervisor::parse_inherited_fd_specs;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tower::ServiceExt;

fn make_cluster_keys() -> (StoredClusterKeys, [u8; 32]) {
    let id_kp = ClusterIdentityKeypair::generate();
    let enc_kp = ClusterEncryptionKeypair::generate();
    let keys = StoredClusterKeys {
        cluster_id: ClusterId::new(),
        identity_secret_bytes: id_kp.secret_bytes(),
        encryption_secret_bytes: enc_kp.secret_bytes(),
    };
    (keys, enc_kp.public_key_bytes())
}

fn make_policy(
    policy_id: &str,
    bind_addr: &str,
    upstream_url: &str,
    routes: Vec<RouteSpec>,
    local_scopes: BTreeMap<String, LocalRateLimitSpec>,
) -> CanonicalPolicy {
    let mut upstreams = BTreeMap::new();
    upstreams.insert(
        "backend".to_string(),
        UpstreamSpec {
            base_url: upstream_url.to_string(),
            timeout_ms: Some(5000),
            max_connections: Some(64),
        },
    );

    let spec = PolicySpec {
        schema_version: CURRENT_SCHEMA_VERSION,
        metadata: PolicyMetadata {
            policy_id: PolicyId::from(policy_id),
            description: Some("test policy".to_string()),
            validity_ttl_secs: 3600,
        },
        listeners: vec![ListenerSpec {
            name: "http".to_string(),
            bind_addr: bind_addr.to_string(),
            protocol: ListenerProtocol::Http,
        }],
        upstreams,
        routes,
        rate_limits: RateLimitsSpec {
            local_scopes,
            global_scopes: BTreeMap::new(),
        },
        limits: GlobalLimitsSpec {
            request_timeout_ms: 5000,
            max_body_bytes: 1024 * 1024,
            max_connections: 128,
        },
    };
    CanonicalPolicy::new(spec)
}

fn seal_policy(
    cp_key: &ControlPlaneSigningKeypair,
    cluster_id: ClusterId,
    enc_pubkey: &[u8; 32],
    version: u64,
    policy: &CanonicalPolicy,
    ttl_secs: i64,
) -> SignedConfigEnvelope {
    let now = Utc::now();
    seal_and_sign_bundle(
        cp_key,
        cluster_id,
        policy.spec().metadata.policy_id.clone(),
        ConfigVersion(version),
        now,
        now + ChronoDuration::seconds(ttl_secs),
        enc_pubkey,
        &policy.canonical_json(),
    )
    .expect("seal_and_sign_bundle")
}

#[tokio::test]
async fn prepare_generation_rejects_invalid_envelopes_and_preserves_active() {
    let cp_key = ControlPlaneSigningKeypair::generate();
    let other_cp_key = ControlPlaneSigningKeypair::generate();
    let (cluster_keys, enc_pub) = make_cluster_keys();

    let policy_v1 = make_policy(
        "pol-1",
        "127.0.0.1:0",
        "http://127.0.0.1:9999",
        vec![RouteSpec {
            id: "r1".to_string(),
            listener: "http".to_string(),
            match_rule: RouteMatch {
                path_prefix: Some("/".to_string()),
                ..Default::default()
            },
            action: RouteAction::Reject {
                status: 403,
                message: "v1".to_string(),
            },
            filters: vec![],
            local_rate_limit: None,
            global_rate_limit: None,
        }],
        BTreeMap::new(),
    );

    let env_v1 = seal_policy(&cp_key, cluster_keys.cluster_id, &enc_pub, 1, &policy_v1, 600);
    let gen_v1 = prepare_generation(
        &env_v1,
        &cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion::ZERO,
        Utc::now(),
        None,
    )
    .expect("valid v1 envelope");

    let manager = GenerationManager::new(Duration::from_secs(2));
    manager.swap_generation(gen_v1);
    assert_eq!(manager.active().unwrap().config_version, ConfigVersion(1));

    // 1. Tampered ciphertext
    let mut tampered_ct = seal_policy(&cp_key, cluster_keys.cluster_id, &enc_pub, 2, &policy_v1, 600);
    tampered_ct.encrypted_bundle.ciphertext[0] ^= 0xff;
    assert!(prepare_generation(
        &tampered_ct,
        &cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion(1),
        Utc::now(),
        None,
    )
    .is_err());

    // 2. Tampered / unsigned signature
    let mut tampered_sig = seal_policy(&cp_key, cluster_keys.cluster_id, &enc_pub, 2, &policy_v1, 600);
    tampered_sig.signature[0] ^= 0xaa;
    assert!(prepare_generation(
        &tampered_sig,
        &cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion(1),
        Utc::now(),
        None,
    )
    .is_err());

    // 3. Wrong control-plane verifying key
    let env_v2 = seal_policy(&cp_key, cluster_keys.cluster_id, &enc_pub, 2, &policy_v1, 600);
    assert!(prepare_generation(
        &env_v2,
        &other_cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion(1),
        Utc::now(),
        None,
    )
    .is_err());

    // 4. Expired envelope
    let expired_env = seal_policy(&cp_key, cluster_keys.cluster_id, &enc_pub, 2, &policy_v1, -10);
    assert!(prepare_generation(
        &expired_env,
        &cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion(1),
        Utc::now(),
        None,
    )
    .is_err());

    // 5. Wrong cluster ID
    let wrong_cluster_env = seal_policy(&cp_key, ClusterId::new(), &enc_pub, 2, &policy_v1, 600);
    assert!(prepare_generation(
        &wrong_cluster_env,
        &cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion(1),
        Utc::now(),
        None,
    )
    .is_err());

    // 6. Rollback / stale version (version 1 <= min_version_exclusive 1)
    assert!(prepare_generation(
        &env_v1,
        &cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion(1),
        Utc::now(),
        None,
    )
    .is_err());

    // Active generation must remain untouched at version 1.
    assert_eq!(manager.active().unwrap().config_version, ConfigVersion(1));
}

#[tokio::test]
async fn hot_generation_swap_drains_slow_stream_while_routing_new_requests_to_v2() {
    let cp_key = ControlPlaneSigningKeypair::generate();
    let (cluster_keys, enc_pub) = make_cluster_keys();

    // Start a mock upstream server with a slow streaming endpoint.
    let first_chunk_sent = Arc::new(Notify::new());
    let release_second_chunk = Arc::new(Notify::new());

    let upstream_router = Router::new()
        .route(
            "/slow",
            get({
                let first_sent = Arc::clone(&first_chunk_sent);
                let release = Arc::clone(&release_second_chunk);
                move || async move {
                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                    tokio::spawn(async move {
                        let _ = tx.send(Ok(Bytes::from_static(b"chunk1-"))).await;
                        first_sent.notify_one();
                        release.notified().await;
                        let _ = tx.send(Ok(Bytes::from_static(b"chunk2"))).await;
                    });
                    axum::response::Response::builder()
                        .status(StatusCode::OK)
                        .body(channel_body_from_rx(rx))
                        .unwrap()
                }
            }),
        )
        .route("/fast", get(|| async { "upstream-fast-v2" }));

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_router).await.unwrap();
    });

    // Reserve an ephemeral port for the proxy listener so v1 and v2 reuse the exact same bind_addr.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let policy_v1 = make_policy(
        "pol-stream",
        &proxy_addr.to_string(),
        &format!("http://{upstream_addr}"),
        vec![RouteSpec {
            id: "slow-route".to_string(),
            listener: "http".to_string(),
            match_rule: RouteMatch {
                path_exact: Some("/slow".to_string()),
                ..Default::default()
            },
            action: RouteAction::Forward {
                upstream: "backend".to_string(),
                strip_prefix: None,
            },
            filters: vec![FilterSpec {
                stage: FilterStage::Response,
                kind: FilterKind::AddHeader {
                    name: "x-gen".to_string(),
                    value: "v1".to_string(),
                },
            }],
            local_rate_limit: None,
            global_rate_limit: None,
        }],
        BTreeMap::new(),
    );

    let policy_v2 = make_policy(
        "pol-stream",
        &proxy_addr.to_string(),
        &format!("http://{upstream_addr}"),
        vec![RouteSpec {
            id: "fast-route".to_string(),
            listener: "http".to_string(),
            match_rule: RouteMatch {
                path_exact: Some("/fast".to_string()),
                ..Default::default()
            },
            action: RouteAction::Forward {
                upstream: "backend".to_string(),
                strip_prefix: None,
            },
            filters: vec![FilterSpec {
                stage: FilterStage::Response,
                kind: FilterKind::AddHeader {
                    name: "x-gen".to_string(),
                    value: "v2".to_string(),
                },
            }],
            local_rate_limit: None,
            global_rate_limit: None,
        }],
        BTreeMap::new(),
    );

    let manager = Arc::new(GenerationManager::new(Duration::from_secs(5)));

    let env_v1 = seal_policy(&cp_key, cluster_keys.cluster_id, &enc_pub, 1, &policy_v1, 600);
    let gen_v1 = prepare_generation(
        &env_v1,
        &cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion::ZERO,
        Utc::now(),
        None,
    )
    .unwrap();
    let v1_in_flight = Arc::clone(&gen_v1.in_flight);
    manager.activate_generation(gen_v1).await.unwrap();

    // Start slow streaming request on v1.
    let client = reqwest::Client::new();
    let slow_url = format!("http://{proxy_addr}/slow");
    let slow_fut = tokio::spawn({
        let client = client.clone();
        async move {
            let resp = client.get(&slow_url).send().await.unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                resp.headers().get("x-gen").and_then(|v| v.to_str().ok()),
                Some("v1")
            );
            resp.text().await.unwrap()
        }
    });

    // Wait until upstream has sent chunk 1, confirming v1 is actively streaming.
    first_chunk_sent.notified().await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(v1_in_flight.load(Ordering::Acquire), 1);

    // Hot-swap to v2 while v1 stream is still open.
    let env_v2 = seal_policy(&cp_key, cluster_keys.cluster_id, &enc_pub, 2, &policy_v2, 600);
    let gen_v2 = prepare_generation(
        &env_v2,
        &cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion(1),
        Utc::now(),
        None,
    )
    .unwrap();
    manager.activate_generation(gen_v2).await.unwrap();

    assert_eq!(manager.draining_count(), 1);

    // New requests route to v2 immediately.
    let fast_resp = client
        .get(format!("http://{proxy_addr}/fast"))
        .send()
        .await
        .unwrap();
    assert_eq!(fast_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        fast_resp.headers().get("x-gen").and_then(|v| v.to_str().ok()),
        Some("v2")
    );
    assert_eq!(fast_resp.text().await.unwrap(), "upstream-fast-v2");

    // Release chunk 2 of the v1 stream and verify it completes with zero dropped data.
    release_second_chunk.notify_one();
    let slow_body = slow_fut.await.unwrap();
    assert_eq!(slow_body, "chunk1-chunk2");

    // Wait briefly for the drain task to observe in_flight == 0.
    tokio::time::timeout(Duration::from_secs(2), async {
        while manager.draining_count() > 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("v1 generation should finish draining");

    manager.shutdown_listeners().await;
}

#[tokio::test]
async fn admin_endpoints_and_metrics_behave_correctly_without_leaking_secrets() {
    let cp_key = ControlPlaneSigningKeypair::generate();
    let (cluster_keys, enc_pub) = make_cluster_keys();

    let manager = Arc::new(GenerationManager::new(Duration::from_secs(2)));
    let admin_state = AdminState::new(Arc::clone(&manager));
    admin_state.raft_is_leader.store(true, Ordering::Relaxed);
    let app = build_admin_router(admin_state);

    // /healthz -> 200 OK even before config
    let health_resp = app
        .clone()
        .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    // /readyz -> 503 before config
    let ready_before = app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ready_before.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Load generation with header-keyed local rate limit.
    let mut local_scopes = BTreeMap::new();
    local_scopes.insert(
        "per-key".to_string(),
        LocalRateLimitSpec {
            requests_per_sec: 10,
            burst: 1,
            key_by: RateLimitKeyBy::Header("x-api-key".to_string()),
            max_entries: 64,
        },
    );
    let policy = make_policy(
        "pol-admin",
        "127.0.0.1:0",
        "http://127.0.0.1:9999",
        vec![RouteSpec {
            id: "r1".to_string(),
            listener: "http".to_string(),
            match_rule: RouteMatch {
                path_prefix: Some("/api".to_string()),
                ..Default::default()
            },
            action: RouteAction::Reject {
                status: 403,
                message: "forbidden".to_string(),
            },
            filters: vec![],
            local_rate_limit: Some("per-key".to_string()),
            global_rate_limit: None,
        }],
        local_scopes,
    );

    let env = seal_policy(&cp_key, cluster_keys.cluster_id, &enc_pub, 3, &policy, 600);
    let gen = prepare_generation(
        &env,
        &cp_key.verifying_key_bytes(),
        &cluster_keys,
        ConfigVersion::ZERO,
        Utc::now(),
        None,
    )
    .unwrap();
    let active_gen = manager.swap_generation(gen);

    // Send 2 requests with a secret API key: 1 allowed, 1 denied (429).
    let secret_api_key = "sk-live-super-secret-token-98765";
    let r1 = serve_request(
        Arc::clone(&active_gen),
        "http",
        None,
        Request::builder()
            .uri("/api/test")
            .header("x-api-key", secret_api_key)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r1.status(), StatusCode::FORBIDDEN);

    let r2 = serve_request(
        Arc::clone(&active_gen),
        "http",
        None,
        Request::builder()
            .uri("/api/test")
            .header("x-api-key", secret_api_key)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);

    // /readyz -> 200 after config
    let ready_after = app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ready_after.status(), StatusCode::OK);

    // /metrics -> Prometheus text format with all required metrics and no leaked API key.
    let metrics_resp = app
        .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let body_bytes = metrics_resp.into_body().collect().await.unwrap().to_bytes();
    let metrics_text = std::str::from_utf8(&body_bytes).unwrap();

    for expected in [
        "proxy_raft_is_leader 1",
        "proxy_config_version 3",
        "proxy_activation_failures_total 0",
        "proxy_draining_generations 0",
        "proxy_rate_limit_local_allowed_total 1",
        "proxy_rate_limit_local_denied_total 1",
        "proxy_rate_limit_global_allowed_total 0",
        "proxy_rate_limit_global_denied_total 0",
        "proxy_rate_limit_global_degraded_total 0",
        "proxy_rate_limit_lease_renewals_total 0",
    ] {
        assert!(
            metrics_text.contains(expected),
            "missing expected metric '{expected}' in:\n{metrics_text}"
        );
    }

    assert!(
        !metrics_text.contains(secret_api_key),
        "metrics leaked secret API key!"
    );
}

#[test]
fn supervisor_parses_inherited_fd_specs() {
    let specs = parse_inherited_fd_specs(&[
        "127.0.0.1:8080=4".to_string(),
        "0.0.0.0:8443=5".to_string(),
    ])
    .unwrap();
    assert_eq!(specs.len(), 2);
    assert_eq!(specs[0].bind_addr, "127.0.0.1:8080");
    assert_eq!(specs[0].fd, 4);
    assert!(parse_inherited_fd_specs(&["127.0.0.1:8080=2".to_string()]).is_err());
    assert!(parse_inherited_fd_specs(&["bad-spec".to_string()]).is_err());
}

fn channel_body_from_rx(
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
) -> Body {
    struct RxBody(tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>);
    impl hyper::body::Body for RxBody {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            self.0
                .poll_recv(cx)
                .map(|opt| opt.map(|res| res.map(hyper::body::Frame::data)))
        }
    }
    Body::new(RxBody(rx))
}
