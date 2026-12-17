use common::{
    ApproveRegistrationRequest, AuditEvent, ClusterId, ConfigVersion, PolicyId, PushPolicyRequest,
    RegistrationState, SecretStore, StoredClusterKeys,
};
use control_plane::store::SqliteControlPlaneStore;
use control_plane::{build_router, AppState, DynamicUpstreamRegistry};
use crypto::{ClusterEncryptionKeypair, ClusterIdentityKeypair, ControlPlaneSigningKeypair, FileSecretStore};
use proxy::{ProxyNode, ProxyNodeConfig};
use reqwest::StatusCode;
use std::collections::HashMap;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn free_addr() -> String {
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

fn build_policy_yaml(
    policy_id: &str,
    proxy_bind: &str,
    cp_upstream_base: &str,
    header_tag: &str,
) -> String {
    format!(
        r#"
schema_version: 1
metadata:
  policy_id: "{policy_id}"
  description: "E2E test policy {header_tag}"
  validity_ttl_secs: 3600
listeners:
  - name: "http-edge"
    bind_addr: "{proxy_bind}"
    protocol: http
upstreams:
  cp-test-upstream:
    base_url: "{cp_upstream_base}"
    timeout_ms: 3000
    max_connections: 32
routes:
  - id: "test-route"
    listener: "http-edge"
    match_rule:
      path_prefix: "/app"
      methods: ["GET"]
    action:
      type: forward
      upstream: "cp-test-upstream"
      strip_prefix: "/app"
    filters:
      - stage: response
        kind:
          type: add_header
          name: "x-proxy-tag"
          value: "{header_tag}"
    local_rate_limit: "edge-local"
rate_limits:
  local_scopes:
    edge-local:
      requests_per_sec: 100
      burst: 100
      key_by: route
      max_entries: 1000
  global_scopes: {{}}
limits:
  request_timeout_ms: 5000
  max_body_bytes: 1048576
  max_connections: 128
"#
    )
}

async fn wait_for_status(
    client: &reqwest::Client,
    url: &str,
    expected: StatusCode,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(resp) = client.get(url).send().await {
            if resp.status() == expected {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {url} to return {expected}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_cluster_registration_approval_raft_proxy_and_restart() {
    let temp = TempDir::new().unwrap();
    let cp_db_path = temp.path().join("cp.db");
    let store = Arc::new(SqliteControlPlaneStore::open(&cp_db_path).unwrap());
    let cp_signing_key = Arc::new(ControlPlaneSigningKeypair::generate());
    let operator_token = "e2e-operator-secret-token".to_string();

    let cp_addr = free_addr();
    let cp_base_url = format!("http://{cp_addr}");
    let app_state = AppState {
        store: store.clone(),
        cp_signing_key: cp_signing_key.clone(),
        operator_token: operator_token.clone(),
        public_base_url: cp_base_url.clone(),
        upstream_registry: Arc::new(DynamicUpstreamRegistry::new()),
        max_pending_registrations: 100,
    };

    let cp_listener = tokio::net::TcpListener::bind(&cp_addr).await.unwrap();
    let (cp_shutdown_tx, cp_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let cp_router = build_router(app_state);
    let cp_handle = tokio::spawn(async move {
        axum::serve(cp_listener, cp_router)
            .with_graceful_shutdown(async move {
                let _ = cp_shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    // Shared cluster identity & encryption keys across the 3 ephemeral proxy nodes.
    let cluster_id = ClusterId::new();
    let identity_kp = ClusterIdentityKeypair::generate();
    let encryption_kp = ClusterEncryptionKeypair::generate();
    let shared_keys = StoredClusterKeys {
        cluster_id,
        identity_secret_bytes: identity_kp.secret_bytes(),
        encryption_secret_bytes: encryption_kp.secret_bytes(),
    };

    let raft_addrs = [free_addr(), free_addr(), free_addr()];
    let admin_addrs = [free_addr(), free_addr(), free_addr()];
    let peers = vec![
        (1u64, raft_addrs[0].clone()),
        (2u64, raft_addrs[1].clone()),
        (3u64, raft_addrs[2].clone()),
    ];

    let mut nodes = Vec::new();
    for idx in 0..3 {
        let node_id = (idx + 1) as u64;
        let data_dir = temp.path().join(format!("node-{node_id}"));
        let secret_store = FileSecretStore::new(data_dir.join("secrets"));
        secret_store.save_cluster_keys(&shared_keys).await.unwrap();

        let node = ProxyNode::start(
            ProxyNodeConfig {
                node_id,
                raft_addr: raft_addrs[idx].clone(),
                admin_addr: admin_addrs[idx].clone(),
                data_dir,
                control_plane_url: cp_base_url.clone(),
                ca_cert_pem: None,
                peers: peers.clone(),
                bootstrap: node_id == 1,
                poll_interval: Duration::from_millis(200),
                drain_timeout: Duration::from_secs(2),
            },
            HashMap::new(),
        )
        .await
        .unwrap();
        nodes.push(node);
    }

    let http = reqwest::Client::new();

    // 1. Wait for pending registration to appear on control plane; /readyz must be 503.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let regs: Vec<common::RegistrationRecord> = http
            .get(format!("{cp_base_url}/api/v1/registrations?state=pending"))
            .bearer_auth(&operator_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if regs.iter().any(|r| r.cluster_id == cluster_id && r.state == RegistrationState::Pending) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "registration did not appear");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let ready_resp = http
        .get(format!("http://{}/readyz", admin_addrs[0]))
        .send()
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 2. Operator approves the cluster registration.
    let approve_resp = http
        .post(format!("{cp_base_url}/api/v1/registrations/{cluster_id}/approve"))
        .bearer_auth(&operator_token)
        .json(&ApproveRegistrationRequest {
            policy_id: Some(PolicyId::from("e2e-policy")),
            idempotency_key: Some("approve-1".to_string()),
            operator_id: "e2e-admin".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);

    // 3. Push policy v1 pointing to the control plane's dynamic /_upstream/{cluster_id} endpoint.
    let proxy_bind = "127.0.0.1:0";
    let cp_upstream_base = format!("{cp_base_url}/_upstream/{cluster_id}");
    let yaml_v1 = build_policy_yaml("e2e-policy", proxy_bind, &cp_upstream_base, "v1");

    let push_v1: common::PushPolicyResponse = http
        .put(format!("{cp_base_url}/api/v1/clusters/{cluster_id}/policy"))
        .bearer_auth(&operator_token)
        .json(&PushPolicyRequest {
            policy_yaml: yaml_v1,
            idempotency_key: Some("push-v1".to_string()),
            operator_id: "e2e-admin".to_string(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push_v1.config_version, ConfigVersion(1));

    // 4. All 3 nodes become ready and proxy traffic to the control-plane dynamic upstream.
    for addr in &admin_addrs {
        wait_for_status(&http, &format!("http://{addr}/readyz"), StatusCode::OK, Duration::from_secs(15)).await;
    }

    // Verify all 3 nodes serve proxied traffic for v1.
    for node in &nodes {
        let addrs = node.generation_manager.listener_addrs().await;
        let node_proxy_addr = addrs["http-edge"];
        let proxy_resp = http
            .get(format!("http://{node_proxy_addr}/app/hello"))
            .send()
            .await
            .unwrap();
        assert_eq!(proxy_resp.status(), StatusCode::OK);
        assert_eq!(proxy_resp.headers().get("x-proxy-tag").unwrap(), "v1");
        let body: serde_json::Value = proxy_resp.json().await.unwrap();
        assert_eq!(body["cluster_id"], cluster_id.to_string());
        assert_eq!(body["config_version"], 1);
        assert_eq!(body["path"], "/hello");
    }

    // 5. Push policy v2 -> hot reload without restart -> new requests hit v2 on all nodes.
    let yaml_v2 = build_policy_yaml("e2e-policy", proxy_bind, &cp_upstream_base, "v2");
    let push_v2: common::PushPolicyResponse = http
        .put(format!("{cp_base_url}/api/v1/clusters/{cluster_id}/policy"))
        .bearer_auth(&operator_token)
        .json(&PushPolicyRequest {
            policy_yaml: yaml_v2,
            idempotency_key: Some("push-v2".to_string()),
            operator_id: "e2e-admin".to_string(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push_v2.config_version, ConfigVersion(2));

    let node1_proxy_addr = nodes[0].generation_manager.listener_addrs().await["http-edge"];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(resp) = http.get(format!("http://{node1_proxy_addr}/app/world")).send().await {
            if resp.headers().get("x-proxy-tag").and_then(|v| v.to_str().ok()) == Some("v2") {
                let body: serde_json::Value = resp.json().await.unwrap();
                assert_eq!(body["config_version"], 2);
                assert_eq!(body["path"], "/world");
                break;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "did not observe v2 hot reload");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 6. Verify audit log contains approval & policy pushes, and zero private keys.
    let audits: Vec<AuditEvent> = http
        .get(format!("{cp_base_url}/api/v1/audit"))
        .bearer_auth(&operator_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(audits.iter().any(|a| a.action == "approve_registration"));
    assert!(audits.iter().any(|a| a.action == "push_policy"));
    assert!(audits.iter().any(|a| a.action == "retrieve_policy"));
    let audits_json = serde_json::to_string(&audits).unwrap();
    let to_hex = |bytes: &[u8]| -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    };
    assert!(!audits_json.contains(&to_hex(&shared_keys.identity_secret_bytes)));
    assert!(!audits_json.contains(&to_hex(&shared_keys.encryption_secret_bytes)));

    // 7. Shut down control plane AND node 1, then restart node 1 from cached redb state while CP is down.
    let _ = cp_shutdown_tx.send(());
    let _ = cp_handle.await;

    let node1_cfg = nodes[0].config.clone();
    let node1 = nodes.remove(0);
    let _ = node1.shutdown().await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let restarted_node1 = ProxyNode::start(node1_cfg, HashMap::new()).await.unwrap();
    wait_for_status(
        &http,
        &format!("http://{}/readyz", admin_addrs[0]),
        StatusCode::OK,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        restarted_node1.generation_manager.active().map(|g| g.config_version),
        Some(ConfigVersion(2))
    );

    let _ = restarted_node1.shutdown().await;
    for node in nodes {
        let _ = node.shutdown().await;
    }
}
