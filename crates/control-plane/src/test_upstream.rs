use crate::error::ControlPlaneError;
use crate::routes::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use common::{ClusterId, ConfigVersion, PolicyId};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

pub const HEADER_TEST_UPSTREAM_CLUSTER: &str = "x-test-upstream-cluster";
pub const HEADER_TEST_UPSTREAM_VERSION: &str = "x-test-upstream-version";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterUpstreamInfo {
    pub policy_id: PolicyId,
    pub config_version: ConfigVersion,
    pub policy_digest: String,
    pub routes: Vec<String>,
}

#[derive(Debug, Default)]
pub struct DynamicUpstreamRegistry {
    entries: DashMap<ClusterId, ClusterUpstreamInfo>,
}

impl DynamicUpstreamRegistry {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    pub fn upsert(&self, cluster_id: ClusterId, info: ClusterUpstreamInfo) {
        self.entries.insert(cluster_id, info);
    }

    pub fn get(&self, cluster_id: &ClusterId) -> Option<ClusterUpstreamInfo> {
        self.entries.get(cluster_id).map(|entry| entry.clone())
    }

    pub fn remove(&self, cluster_id: &ClusterId) -> Option<ClusterUpstreamInfo> {
        self.entries.remove(cluster_id).map(|(_, v)| v)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestUpstreamEchoResponse {
    pub cluster_id: ClusterId,
    pub policy_id: PolicyId,
    pub config_version: ConfigVersion,
    pub policy_digest: String,
    pub method: String,
    pub path: String,
}

pub async fn upstream_root_handler(
    State(state): State<AppState>,
    method: Method,
    Path(cluster_id): Path<ClusterId>,
) -> Result<Response, ControlPlaneError> {
    build_upstream_response(&state, method, cluster_id, "/".to_string())
}

pub async fn upstream_path_handler(
    State(state): State<AppState>,
    method: Method,
    Path((cluster_id, rest)): Path<(ClusterId, String)>,
) -> Result<Response, ControlPlaneError> {
    let normalized = if rest.starts_with('/') {
        rest
    } else {
        format!("/{rest}")
    };
    build_upstream_response(&state, method, cluster_id, normalized)
}

fn build_upstream_response(
    state: &AppState,
    method: Method,
    cluster_id: ClusterId,
    path: String,
) -> Result<Response, ControlPlaneError> {
    let info = state
        .upstream_registry
        .get(&cluster_id)
        .ok_or_else(|| {
            ControlPlaneError::NotFound(format!(
                "no active upstream policy registered for cluster {cluster_id}"
            ))
        })?;

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&cluster_id.to_string()) {
        headers.insert(HEADER_TEST_UPSTREAM_CLUSTER, val);
    }
    if let Ok(val) = HeaderValue::from_str(&info.config_version.to_string()) {
        headers.insert(HEADER_TEST_UPSTREAM_VERSION, val);
    }

    let body = TestUpstreamEchoResponse {
        cluster_id,
        policy_id: info.policy_id,
        config_version: info.config_version,
        policy_digest: info.policy_digest,
        method: method.as_str().to_string(),
        path,
    };

    Ok((StatusCode::OK, headers, Json(body)).into_response())
}
