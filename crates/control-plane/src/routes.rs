use crate::auth::{
    authenticate_cluster, authenticate_operator, verify_registration_signature, HEADER_OPERATOR_ID,
};
use crate::error::ControlPlaneError;
use crate::store::{extract_route_ids, ControlPlaneStore, SealedPolicyInput};
use crate::test_upstream::{
    upstream_path_handler, upstream_root_handler, ClusterUpstreamInfo, DynamicUpstreamRegistry,
};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use common::{
    ApproveRegistrationRequest, ApproveRegistrationResponse, AuditEvent, ClusterId,
    ClusterStatusReport, ClusterSummary, PushPolicyRequest, PushPolicyResponse,
    RegisterClusterRequest, RegisterClusterResponse, RegistrationRecord, RegistrationState,
    RejectRegistrationRequest, RotateEncryptionKeyRequest, RotateEncryptionKeyResponse,
    SignedConfigEnvelope, ValidatePolicyRequest, ValidatePolicyResponse,
};
use crypto::{seal_and_sign_bundle, ControlPlaneSigningKeypair};
use policy::parse_and_validate_yaml;
use serde::Deserialize;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn ControlPlaneStore>,
    pub cp_signing_key: Arc<ControlPlaneSigningKeypair>,
    pub operator_token: String,
    pub public_base_url: String,
    pub upstream_registry: Arc<DynamicUpstreamRegistry>,
    pub max_pending_registrations: usize,
}

impl AppState {
    pub async fn hydrate_upstream_registry(&self) -> Result<(), ControlPlaneError> {
        let active = self.store.list_active_cluster_policies().await?;
        for item in active {
            let routes = serde_json::from_slice::<policy::PolicySpec>(&item.canonical_json)
                .map(|spec| spec.routes.into_iter().map(|r| r.id).collect())
                .unwrap_or_default();
            self.upstream_registry.upsert(
                item.cluster_id,
                ClusterUpstreamInfo {
                    policy_id: item.policy_id,
                    config_version: item.config_version,
                    policy_digest: item.policy_digest,
                    routes,
                },
            );
        }
        Ok(())
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route(
            "/api/v1/registrations",
            post(register_cluster).get(list_registrations),
        )
        .route(
            "/api/v1/registrations/{cluster_id}/approve",
            post(approve_registration),
        )
        .route(
            "/api/v1/registrations/{cluster_id}/reject",
            post(reject_registration),
        )
        .route("/api/v1/clusters", get(list_clusters))
        .route("/api/v1/clusters/{cluster_id}", get(get_cluster))
        .route("/api/v1/policies/validate", post(validate_policy))
        .route("/api/v1/clusters/{cluster_id}/policy", put(push_policy))
        .route(
            "/api/v1/clusters/{cluster_id}/rotate-encryption-key",
            post(rotate_encryption_key),
        )
        .route(
            "/api/v1/clusters/{cluster_id}/config",
            get(get_cluster_config),
        )
        .route(
            "/api/v1/clusters/{cluster_id}/status",
            post(report_cluster_status),
        )
        .route("/api/v1/audit", get(list_audit_events))
        .route("/_upstream/{cluster_id}", any(upstream_root_handler))
        .route("/_upstream/{cluster_id}/", any(upstream_root_handler))
        .route("/_upstream/{cluster_id}/{*path}", any(upstream_path_handler))
        .with_state(state)
}

fn resolve_operator_id(headers: &HeaderMap, header_op: &str, body_op: &str) -> String {
    if headers.contains_key(HEADER_OPERATOR_ID) {
        header_op.to_string()
    } else if !body_op.trim().is_empty() {
        body_op.trim().to_string()
    } else {
        header_op.to_string()
    }
}

async fn register_cluster(
    State(state): State<AppState>,
    Json(req): Json<RegisterClusterRequest>,
) -> Result<Json<RegisterClusterResponse>, ControlPlaneError> {
    verify_registration_signature(&req)?;

    let (record, assigned_policy_id) = state
        .store
        .register_cluster(req, state.max_pending_registrations)
        .await?;

    let control_plane_verifying_key = if record.state == RegistrationState::Authorized {
        Some(state.cp_signing_key.verifying_key_bytes())
    } else {
        None
    };

    Ok(Json(RegisterClusterResponse {
        cluster_id: record.cluster_id,
        state: record.state,
        identity_fingerprint: record.identity_fingerprint,
        encryption_fingerprint: record.encryption_fingerprint,
        control_plane_verifying_key,
        assigned_policy_id,
    }))
}

#[derive(Debug, Deserialize)]
struct ListRegistrationsQuery {
    state: Option<RegistrationState>,
}

async fn list_registrations(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListRegistrationsQuery>,
) -> Result<Json<Vec<RegistrationRecord>>, ControlPlaneError> {
    authenticate_operator(&headers, &state.operator_token)?;
    let records = state.store.list_registrations(query.state).await?;
    Ok(Json(records))
}

async fn approve_registration(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(cluster_id): Path<ClusterId>,
    Json(mut req): Json<ApproveRegistrationRequest>,
) -> Result<Json<ApproveRegistrationResponse>, ControlPlaneError> {
    let op = authenticate_operator(&headers, &state.operator_token)?;
    req.operator_id = resolve_operator_id(&headers, &op.operator_id, &req.operator_id);

    let resp = state
        .store
        .approve_registration(
            cluster_id,
            req,
            state.cp_signing_key.verifying_key_bytes(),
        )
        .await?;
    Ok(Json(resp))
}

async fn reject_registration(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(cluster_id): Path<ClusterId>,
    Json(mut req): Json<RejectRegistrationRequest>,
) -> Result<Json<RegistrationRecord>, ControlPlaneError> {
    let op = authenticate_operator(&headers, &state.operator_token)?;
    req.operator_id = resolve_operator_id(&headers, &op.operator_id, &req.operator_id);

    let record = state.store.reject_registration(cluster_id, req).await?;
    Ok(Json(record))
}

async fn list_clusters(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ClusterSummary>>, ControlPlaneError> {
    authenticate_operator(&headers, &state.operator_token)?;
    let clusters = state.store.list_clusters().await?;
    Ok(Json(clusters))
}

async fn get_cluster(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(cluster_id): Path<ClusterId>,
) -> Result<Json<ClusterSummary>, ControlPlaneError> {
    authenticate_operator(&headers, &state.operator_token)?;
    let cluster = state.store.get_cluster(cluster_id).await?;
    Ok(Json(cluster))
}

async fn validate_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ValidatePolicyRequest>,
) -> Result<Json<ValidatePolicyResponse>, ControlPlaneError> {
    authenticate_operator(&headers, &state.operator_token)?;

    match parse_and_validate_yaml(&req.policy_yaml) {
        Ok(canonical) => Ok(Json(ValidatePolicyResponse {
            valid: true,
            policy_id: Some(canonical.spec().metadata.policy_id.clone()),
            policy_digest: Some(canonical.digest_hex()),
            errors: Vec::new(),
        })),
        Err(policy::PolicyError::ParseError(err)) => Ok(Json(ValidatePolicyResponse {
            valid: false,
            policy_id: None,
            policy_digest: None,
            errors: vec![err.to_string()],
        })),
        Err(policy::PolicyError::ValidationError(errors)) => Ok(Json(ValidatePolicyResponse {
            valid: false,
            policy_id: None,
            policy_digest: None,
            errors,
        })),
    }
}

async fn push_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(cluster_id): Path<ClusterId>,
    Json(req): Json<PushPolicyRequest>,
) -> Result<Json<PushPolicyResponse>, ControlPlaneError> {
    let op = authenticate_operator(&headers, &state.operator_token)?;
    let operator_id = resolve_operator_id(&headers, &op.operator_id, &req.operator_id);

    let canonical = parse_and_validate_yaml(&req.policy_yaml)?;
    let policy_id = canonical.spec().metadata.policy_id.clone();
    let validity_ttl_secs = canonical.spec().metadata.validity_ttl_secs;
    let canonical_json = canonical.canonical_json();
    let policy_digest = canonical.digest_hex();
    let routes = extract_route_ids(&canonical);

    let test_upstream_base_url = format!(
        "{}/_upstream/{}",
        state.public_base_url.trim_end_matches('/'),
        cluster_id
    );

    let resp = state
        .store
        .push_policy(SealedPolicyInput {
            cluster_id,
            policy_id,
            canonical_json,
            policy_digest,
            validity_ttl_secs,
            idempotency_key: req.idempotency_key,
            operator_id,
            test_upstream_base_url,
        })
        .await?;

    state.upstream_registry.upsert(
        cluster_id,
        ClusterUpstreamInfo {
            policy_id: resp.policy_id.clone(),
            config_version: resp.config_version,
            policy_digest: resp.policy_digest.clone(),
            routes,
        },
    );

    Ok(Json(resp))
}

async fn rotate_encryption_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(cluster_id): Path<ClusterId>,
    Json(mut req): Json<RotateEncryptionKeyRequest>,
) -> Result<Json<RotateEncryptionKeyResponse>, ControlPlaneError> {
    let op = authenticate_operator(&headers, &state.operator_token)?;
    req.operator_id = resolve_operator_id(&headers, &op.operator_id, &req.operator_id);

    if req.new_encryption_public_key == [0u8; 32] {
        return Err(ControlPlaneError::BadRequest(
            "new_encryption_public_key must not be all zeros".to_string(),
        ));
    }

    let resp = state.store.rotate_encryption_key(cluster_id, req).await?;
    Ok(Json(resp))
}

async fn get_cluster_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(cluster_id): Path<ClusterId>,
) -> Result<Json<SignedConfigEnvelope>, ControlPlaneError> {
    authenticate_cluster(&headers, cluster_id, state.store.as_ref()).await?;

    let payload = state
        .store
        .get_latest_policy_for_cluster(cluster_id)
        .await?;

    let now = Utc::now();
    let expires_at = now + Duration::seconds(payload.validity_ttl_secs as i64);

    let enc_fingerprint = common::KeyFingerprint::from_public_bytes(&payload.encryption_public_key);
    let policy_id = payload.policy_id.clone();
    let config_version = payload.config_version;

    let envelope = seal_and_sign_bundle(
        &state.cp_signing_key,
        cluster_id,
        payload.policy_id,
        config_version,
        now,
        expires_at,
        &payload.encryption_public_key,
        &payload.canonical_json,
    )?;

    let node_id = headers
        .get("x-node-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let actor = match &node_id {
        Some(id) => format!("node-{id}"),
        None => format!("cluster:{cluster_id}"),
    };
    let details = match &node_id {
        Some(id) => format!("node_id={id}, policy_id={}", policy_id.0),
        None => format!("policy_id={}", policy_id.0),
    };

    state
        .store
        .record_audit_event(AuditEvent {
            timestamp: now,
            actor,
            action: "retrieve_policy".to_string(),
            cluster_id: Some(cluster_id),
            key_fingerprint: Some(enc_fingerprint),
            policy_version: Some(config_version),
            outcome: "success".to_string(),
            details: Some(details),
        })
        .await?;

    Ok(Json(envelope))
}

async fn report_cluster_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(cluster_id): Path<ClusterId>,
    Json(report): Json<ClusterStatusReport>,
) -> Result<Json<serde_json::Value>, ControlPlaneError> {
    authenticate_cluster(&headers, cluster_id, state.store.as_ref()).await?;
    state.store.record_cluster_status(cluster_id, report).await?;
    Ok(Json(serde_json::json!({ "status": "ok" })))
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    cluster_id: Option<ClusterId>,
    limit: Option<usize>,
}

async fn list_audit_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Vec<AuditEvent>>, ControlPlaneError> {
    authenticate_operator(&headers, &state.operator_token)?;
    let events = state
        .store
        .list_audit_events(query.cluster_id, query.limit.unwrap_or(100))
        .await?;
    Ok(Json(events))
}
