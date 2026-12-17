use chrono::Utc;
use common::{
    ApiErrorBody, ApiErrorCode, ApproveRegistrationRequest, ApproveRegistrationResponse,
    AuditEvent, ClusterId,
    ClusterStatusReport, ClusterSummary, ConfigVersion, NodeId, PolicyId, PushPolicyRequest,
    PushPolicyResponse, RegisterClusterRequest, RegisterClusterResponse, RegistrationRecord,
    RegistrationState, RejectRegistrationRequest, RotateEncryptionKeyRequest,
    RotateEncryptionKeyResponse, SignedConfigEnvelope, ValidatePolicyRequest,
    ValidatePolicyResponse,
};
use control_plane::auth::{
    cluster_auth_message, encode_hex, HEADER_CLUSTER_SIGNATURE, HEADER_CLUSTER_TIMESTAMP,
    HEADER_OPERATOR_ID,
};
use control_plane::routes::{build_router, AppState};
use control_plane::store::SqliteControlPlaneStore;
use control_plane::test_upstream::{
    DynamicUpstreamRegistry, TestUpstreamEchoResponse, HEADER_TEST_UPSTREAM_CLUSTER,
    HEADER_TEST_UPSTREAM_VERSION,
};
use control_plane::tls::TlsListener;
use crypto::{
    verify_and_decrypt_bundle, ClusterEncryptionKeypair, ClusterIdentityKeypair,
    ControlPlaneSigningKeypair,
};
use reqwest::StatusCode;
use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;

const OPERATOR_TOKEN: &str = "test-operator-secret-token";

fn sample_policy_yaml(policy_id: &str, upstream_url: &str) -> String {
    format!(
        r#"
schema_version: 1
metadata:
  policy_id: "{policy_id}"
  description: "integration test policy"
  validity_ttl_secs: 3600
listeners:
  - name: http_edge
    bind_addr: "127.0.0.1:8080"
    protocol: http
upstreams:
  backend:
    base_url: "{upstream_url}"
    timeout_ms: 2000
    max_connections: 32
routes:
  - id: api_route
    listener: http_edge
    match_rule:
      path_prefix: "/api"
      methods: ["get", "post"]
    action:
      type: forward
      upstream: backend
limits:
  max_body_bytes: 1048576
  request_timeout_ms: 5000
  max_connections: 1000
"#
    )
}

struct TestServer {
    base_url: String,
    cp_signing_key: Arc<ControlPlaneSigningKeypair>,
    client: reqwest::Client,
}

async fn spawn_test_server(max_pending_registrations: usize) -> TestServer {
    let store = Arc::new(SqliteControlPlaneStore::open_in_memory().unwrap());
    let cp_signing_key = Arc::new(ControlPlaneSigningKeypair::generate());
    let upstream_registry = Arc::new(DynamicUpstreamRegistry::new());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let state = AppState {
        store,
        cp_signing_key: Arc::clone(&cp_signing_key),
        operator_token: OPERATOR_TOKEN.to_string(),
        public_base_url: base_url.clone(),
        upstream_registry,
        max_pending_registrations,
    };

    let router = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    TestServer {
        base_url,
        cp_signing_key,
        client: reqwest::Client::new(),
    }
}

fn make_register_request(
    cluster_id: ClusterId,
    id_kp: &ClusterIdentityKeypair,
    enc_kp: &ClusterEncryptionKeypair,
) -> RegisterClusterRequest {
    let timestamp = Utc::now();
    let id_pub = id_kp.verifying_key_bytes();
    let enc_pub = enc_kp.public_key_bytes();
    let msg = RegisterClusterRequest::canonical_signing_bytes(cluster_id, &id_pub, &enc_pub, timestamp);
    let signature = id_kp.sign(&msg);
    RegisterClusterRequest {
        cluster_id,
        identity_public_key: id_pub,
        encryption_public_key: enc_pub,
        metadata: BTreeMap::from([("env".to_string(), "test".to_string())]),
        timestamp,
        signature,
    }
}

fn cluster_auth_headers(
    cluster_id: ClusterId,
    id_kp: &ClusterIdentityKeypair,
    ts: &str,
) -> [(String, String); 2] {
    let msg = cluster_auth_message(cluster_id, ts);
    let sig = id_kp.sign(&msg);
    [
        (HEADER_CLUSTER_TIMESTAMP.to_string(), ts.to_string()),
        (HEADER_CLUSTER_SIGNATURE.to_string(), encode_hex(&sig)),
    ]
}

#[tokio::test]
async fn registration_pending_denial_and_approval_flow() {
    let srv = spawn_test_server(1000).await;
    let cluster_id = ClusterId::new();
    let id_kp = ClusterIdentityKeypair::generate();
    let enc_kp = ClusterEncryptionKeypair::generate();

    // Bad registration signature is rejected
    let mut bad_req = make_register_request(cluster_id, &id_kp, &enc_kp);
    bad_req.signature[0] ^= 0xff;
    let res = srv
        .client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&bad_req)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Valid registration succeeds in pending state without CP key
    let req = make_register_request(cluster_id, &id_kp, &enc_kp);
    let res = srv
        .client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&req)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let reg_resp: RegisterClusterResponse = res.json().await.unwrap();
    assert_eq!(reg_resp.cluster_id, cluster_id);
    assert_eq!(reg_resp.state, RegistrationState::Pending);
    assert!(reg_resp.control_plane_verifying_key.is_none());

    // Pending cluster is denied config retrieval (403 Forbidden)
    let ts = Utc::now().to_rfc3339();
    let auth = cluster_auth_headers(cluster_id, &id_kp, &ts);
    let res = srv
        .client
        .get(format!("{}/api/v1/clusters/{cluster_id}/config", srv.base_url))
        .header(&auth[0].0, &auth[0].1)
        .header(&auth[1].0, &auth[1].1)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let err_body: ApiErrorBody = res.json().await.unwrap();
    assert_eq!(err_body.code, ApiErrorCode::Forbidden);

    // Unauthenticated operator cannot approve
    let approve_req = ApproveRegistrationRequest {
        policy_id: Some(PolicyId::from("default-edge")),
        idempotency_key: Some("approve-1".to_string()),
        operator_id: "alice".to_string(),
    };
    let res = srv
        .client
        .post(format!(
            "{}/api/v1/registrations/{cluster_id}/approve",
            srv.base_url
        ))
        .json(&approve_req)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Authenticated operator approves and receives CP verifying key
    let res = srv
        .client
        .post(format!(
            "{}/api/v1/registrations/{cluster_id}/approve",
            srv.base_url
        ))
        .bearer_auth(OPERATOR_TOKEN)
        .header(HEADER_OPERATOR_ID, "alice-cli")
        .json(&approve_req)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let approve_resp: ApproveRegistrationResponse = res.json().await.unwrap();
    assert_eq!(approve_resp.state, RegistrationState::Authorized);
    assert_eq!(
        approve_resp.control_plane_verifying_key,
        srv.cp_signing_key.verifying_key_bytes()
    );
    assert_eq!(
        approve_resp.assigned_policy_id,
        Some(PolicyId::from("default-edge"))
    );

    // Re-registering same cluster with same keys returns Authorized + CP key
    let res = srv
        .client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&req)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let reg_resp2: RegisterClusterResponse = res.json().await.unwrap();
    assert_eq!(reg_resp2.state, RegistrationState::Authorized);
    assert_eq!(
        reg_resp2.control_plane_verifying_key,
        Some(srv.cp_signing_key.verifying_key_bytes())
    );
}

#[tokio::test]
async fn duplicate_key_rejection_and_rate_limiting() {
    let srv = spawn_test_server(2).await;

    let cid1 = ClusterId::new();
    let id1 = ClusterIdentityKeypair::generate();
    let enc1 = ClusterEncryptionKeypair::generate();
    let req1 = make_register_request(cid1, &id1, &enc1);

    let res = srv
        .client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&req1)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Same cluster_id with different keys -> DuplicateClusterKey (409)
    let id_other = ClusterIdentityKeypair::generate();
    let req1_diff = make_register_request(cid1, &id_other, &enc1);
    let res = srv
        .client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&req1_diff)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let err: ApiErrorBody = res.json().await.unwrap();
    assert_eq!(err.code, ApiErrorCode::DuplicateClusterKey);

    // Second pending cluster succeeds (limit is 2)
    let cid2 = ClusterId::new();
    let req2 = make_register_request(
        cid2,
        &ClusterIdentityKeypair::generate(),
        &ClusterEncryptionKeypair::generate(),
    );
    let res = srv
        .client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&req2)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Third pending cluster exceeds quota -> RateLimited (429)
    let cid3 = ClusterId::new();
    let req3 = make_register_request(
        cid3,
        &ClusterIdentityKeypair::generate(),
        &ClusterEncryptionKeypair::generate(),
    );
    let res = srv
        .client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&req3)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let err: ApiErrorBody = res.json().await.unwrap();
    assert_eq!(err.code, ApiErrorCode::RateLimited);
}

#[tokio::test]
async fn policy_validation_push_upstream_and_sealed_config_retrieval() {
    let srv = spawn_test_server(1000).await;
    let cluster_id = ClusterId::new();
    let id_kp = ClusterIdentityKeypair::generate();
    let enc_kp = ClusterEncryptionKeypair::generate();

    // Register & approve
    let reg = make_register_request(cluster_id, &id_kp, &enc_kp);
    srv.client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&reg)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let approve = ApproveRegistrationRequest {
        policy_id: None,
        idempotency_key: None,
        operator_id: "op1".to_string(),
    };
    let approve_resp: ApproveRegistrationResponse = srv
        .client
        .post(format!(
            "{}/api/v1/registrations/{cluster_id}/approve",
            srv.base_url
        ))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&approve)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Upstream returns 404 before any policy is pushed
    let res = srv
        .client
        .get(format!("{}/_upstream/{cluster_id}/api/hello", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // Validate invalid policy
    let invalid_val: ValidatePolicyResponse = srv
        .client
        .post(format!("{}/api/v1/policies/validate", srv.base_url))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&ValidatePolicyRequest {
            policy_yaml: "schema_version: 99\n".to_string(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!invalid_val.valid);
    assert!(!invalid_val.errors.is_empty());

    // Validate valid policy
    let yaml_v1 = sample_policy_yaml("prod-edge", "http://127.0.0.1:9000");
    let valid_val: ValidatePolicyResponse = srv
        .client
        .post(format!("{}/api/v1/policies/validate", srv.base_url))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&ValidatePolicyRequest {
            policy_yaml: yaml_v1.clone(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(valid_val.valid);
    assert_eq!(valid_val.policy_id, Some(PolicyId::from("prod-edge")));
    assert!(valid_val.policy_digest.is_some());

    // Push invalid policy fails with InvalidPolicy (400)
    let res = srv
        .client
        .put(format!("{}/api/v1/clusters/{cluster_id}/policy", srv.base_url))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&PushPolicyRequest {
            policy_yaml: "not: valid: yaml: [".to_string(),
            idempotency_key: None,
            operator_id: "op1".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let err: ApiErrorBody = res.json().await.unwrap();
    assert_eq!(err.code, ApiErrorCode::InvalidPolicy);

    // Push valid policy v1
    let push_v1: PushPolicyResponse = srv
        .client
        .put(format!("{}/api/v1/clusters/{cluster_id}/policy", srv.base_url))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&PushPolicyRequest {
            policy_yaml: yaml_v1,
            idempotency_key: Some("push-v1".to_string()),
            operator_id: "op1".to_string(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push_v1.config_version, ConfigVersion(1));
    assert_eq!(
        push_v1.test_upstream_base_url,
        format!("{}/_upstream/{cluster_id}", srv.base_url)
    );

    // Dynamic test upstream now responds 200 OK with v1 metadata
    let up_res = srv
        .client
        .post(format!("{}/_upstream/{cluster_id}/v1/items", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(up_res.status(), StatusCode::OK);
    assert_eq!(
        up_res
            .headers()
            .get(HEADER_TEST_UPSTREAM_CLUSTER)
            .unwrap()
            .to_str()
            .unwrap(),
        cluster_id.to_string()
    );
    assert_eq!(
        up_res
            .headers()
            .get(HEADER_TEST_UPSTREAM_VERSION)
            .unwrap()
            .to_str()
            .unwrap(),
        "1"
    );
    let echo: TestUpstreamEchoResponse = up_res.json().await.unwrap();
    assert_eq!(echo.method, "POST");
    assert_eq!(echo.path, "/v1/items");
    assert_eq!(echo.config_version, ConfigVersion(1));
    assert_eq!(echo.policy_digest, push_v1.policy_digest);

    // Cluster fetches signed & encrypted config envelope
    let ts = Utc::now().to_rfc3339();
    let auth = cluster_auth_headers(cluster_id, &id_kp, &ts);
    let envelope: SignedConfigEnvelope = srv
        .client
        .get(format!("{}/api/v1/clusters/{cluster_id}/config", srv.base_url))
        .header(&auth[0].0, &auth[0].1)
        .header(&auth[1].0, &auth[1].1)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let decrypted = verify_and_decrypt_bundle(
        &approve_resp.control_plane_verifying_key,
        &enc_kp.secret_bytes(),
        &envelope,
        cluster_id,
        ConfigVersion::ZERO,
        Utc::now(),
    )
    .unwrap();
    let decoded_spec: policy::PolicySpec = serde_json::from_slice(&decrypted).unwrap();
    assert_eq!(decoded_spec.metadata.policy_id, PolicyId::from("prod-edge"));

    // Cluster reports status
    let status_report = ClusterStatusReport {
        node_id: NodeId(1),
        applied_version: ConfigVersion(1),
        config_digest: Some(push_v1.policy_digest.clone()),
        healthy: true,
        raft_leader: true,
        reported_at: Utc::now(),
    };
    let ts2 = Utc::now().to_rfc3339();
    let auth2 = cluster_auth_headers(cluster_id, &id_kp, &ts2);
    srv.client
        .post(format!("{}/api/v1/clusters/{cluster_id}/status", srv.base_url))
        .header(&auth2[0].0, &auth2[0].1)
        .header(&auth2[1].0, &auth2[1].1)
        .json(&status_report)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let summary: ClusterSummary = srv
        .client
        .get(format!("{}/api/v1/clusters/{cluster_id}", srv.base_url))
        .bearer_auth(OPERATOR_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(summary.desired_version, ConfigVersion(1));
    assert_eq!(summary.applied_version, ConfigVersion(1));
    assert!(summary.last_status.is_some());
}

#[tokio::test]
async fn key_rotation_idempotency_rejection_and_audit_log() {
    let srv = spawn_test_server(1000).await;
    let cluster_id = ClusterId::new();
    let id_kp = ClusterIdentityKeypair::generate();
    let old_enc_kp = ClusterEncryptionKeypair::generate();
    let new_enc_kp = ClusterEncryptionKeypair::generate();

    // Register
    let reg = make_register_request(cluster_id, &id_kp, &old_enc_kp);
    srv.client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&reg)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Idempotent approve
    let approve_req = ApproveRegistrationRequest {
        policy_id: Some(PolicyId::from("p1")),
        idempotency_key: Some("idem-approve".to_string()),
        operator_id: "op-alice".to_string(),
    };
    let a1: ApproveRegistrationResponse = srv
        .client
        .post(format!(
            "{}/api/v1/registrations/{cluster_id}/approve",
            srv.base_url
        ))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&approve_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a2: ApproveRegistrationResponse = srv
        .client
        .post(format!(
            "{}/api/v1/registrations/{cluster_id}/approve",
            srv.base_url
        ))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&approve_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(a1.identity_fingerprint, a2.identity_fingerprint);

    // Idempotent push_policy
    let yaml = sample_policy_yaml("p1", "http://127.0.0.1:9999");
    let push_req = PushPolicyRequest {
        policy_yaml: yaml,
        idempotency_key: Some("idem-push".to_string()),
        operator_id: "op-alice".to_string(),
    };
    let p1: PushPolicyResponse = srv
        .client
        .put(format!("{}/api/v1/clusters/{cluster_id}/policy", srv.base_url))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&push_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let p2: PushPolicyResponse = srv
        .client
        .put(format!("{}/api/v1/clusters/{cluster_id}/policy", srv.base_url))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&push_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p1.config_version, ConfigVersion(1));
    assert_eq!(p2.config_version, ConfigVersion(1));

    // Rotate encryption key
    let rot_resp: RotateEncryptionKeyResponse = srv
        .client
        .post(format!(
            "{}/api/v1/clusters/{cluster_id}/rotate-encryption-key",
            srv.base_url
        ))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&RotateEncryptionKeyRequest {
            new_encryption_public_key: new_enc_kp.public_key_bytes(),
            operator_id: "op-bob".to_string(),
            idempotency_key: Some("idem-rot".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rot_resp.old_fingerprint, old_enc_kp.fingerprint());
    assert_eq!(rot_resp.new_fingerprint, new_enc_kp.fingerprint());

    // Fetch config: old encryption key fails, new encryption key succeeds
    let ts = Utc::now().to_rfc3339();
    let auth = cluster_auth_headers(cluster_id, &id_kp, &ts);
    let envelope: SignedConfigEnvelope = srv
        .client
        .get(format!("{}/api/v1/clusters/{cluster_id}/config", srv.base_url))
        .header(&auth[0].0, &auth[0].1)
        .header(&auth[1].0, &auth[1].1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(verify_and_decrypt_bundle(
        &srv.cp_signing_key.verifying_key_bytes(),
        &old_enc_kp.secret_bytes(),
        &envelope,
        cluster_id,
        ConfigVersion::ZERO,
        Utc::now(),
    )
    .is_err());

    verify_and_decrypt_bundle(
        &srv.cp_signing_key.verifying_key_bytes(),
        &new_enc_kp.secret_bytes(),
        &envelope,
        cluster_id,
        ConfigVersion::ZERO,
        Utc::now(),
    )
    .unwrap();

    // Reject a second cluster
    let cid_rej = ClusterId::new();
    let id_rej = ClusterIdentityKeypair::generate();
    let enc_rej = ClusterEncryptionKeypair::generate();
    let reg_rej = make_register_request(cid_rej, &id_rej, &enc_rej);
    srv.client
        .post(format!("{}/api/v1/registrations", srv.base_url))
        .json(&reg_rej)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let rej_rec: RegistrationRecord = srv
        .client
        .post(format!(
            "{}/api/v1/registrations/{cid_rej}/reject",
            srv.base_url
        ))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&RejectRegistrationRequest {
            reason: "unrecognized cluster".to_string(),
            operator_id: "op-bob".to_string(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rej_rec.state, RegistrationState::Rejected);

    // Audit log verification & no private key leakage
    let events: Vec<AuditEvent> = srv
        .client
        .get(format!("{}/api/v1/audit?limit=50", srv.base_url))
        .bearer_auth(OPERATOR_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"register_cluster"));
    assert!(actions.contains(&"approve_registration"));
    assert!(actions.contains(&"push_policy"));
    assert!(actions.contains(&"rotate_encryption_key"));
    assert!(actions.contains(&"reject_registration"));

    let audit_json = serde_json::to_string(&events).unwrap();
    let forbidden_secrets = [
        encode_hex(&srv.cp_signing_key.secret_bytes()),
        encode_hex(&id_kp.secret_bytes()),
        encode_hex(&old_enc_kp.secret_bytes()),
        encode_hex(&new_enc_kp.secret_bytes()),
    ];
    for secret_hex in forbidden_secrets {
        assert!(!audit_json.contains(&secret_hex));
    }
}

#[tokio::test]
async fn tls13_listener_serves_https_requests() {
    let tmp = TempDir::new().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();

    let cert_path = tmp.path().join("server.crt");
    let key_path = tmp.path().join("server.key");
    std::fs::write(&cert_path, cert_pem.as_bytes()).unwrap();
    std::fs::write(&key_path, key_pem.as_bytes()).unwrap();

    let store = Arc::new(SqliteControlPlaneStore::open_in_memory().unwrap());
    let cp_signing_key = Arc::new(ControlPlaneSigningKeypair::generate());
    let upstream_registry = Arc::new(DynamicUpstreamRegistry::new());

    let listener = TlsListener::bind("127.0.0.1:0".parse().unwrap(), &cert_path, &key_path)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("https://localhost:{}", addr.port());

    let state = AppState {
        store,
        cp_signing_key,
        operator_token: OPERATOR_TOKEN.to_string(),
        public_base_url: base_url.clone(),
        upstream_registry,
        max_pending_registrations: 100,
    };

    let router = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let root_cert = reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .add_root_certificate(root_cert)
        .resolve("localhost", addr)
        .build()
        .unwrap();

    let res = client
        .get(format!("{base_url}/api/v1/clusters"))
        .bearer_auth(OPERATOR_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let clusters: Vec<ClusterSummary> = res.json().await.unwrap();
    assert!(clusters.is_empty());
}
