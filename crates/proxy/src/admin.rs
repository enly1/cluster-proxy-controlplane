use crate::generation::GenerationManager;
use axum::extract::State;
use axum::http::{header::CONTENT_TYPE, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rate_limit::RateLimitMetrics;
use serde_json::json;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Clone)]
pub struct AdminState {
    pub generation_manager: Arc<GenerationManager>,
    pub raft_is_leader: Arc<AtomicBool>,
}

impl AdminState {
    pub fn new(generation_manager: Arc<GenerationManager>) -> Self {
        Self {
            generation_manager,
            raft_is_leader: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_leader_flag(
        generation_manager: Arc<GenerationManager>,
        raft_is_leader: Arc<AtomicBool>,
    ) -> Self {
        Self {
            generation_manager,
            raft_is_leader,
        }
    }
}

/// Builds the isolated admin/observability router (`/healthz`, `/readyz`, `/metrics`).
pub fn build_admin_router(state: AdminState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "live" })))
}

async fn readyz(State(state): State<AdminState>) -> impl IntoResponse {
    match state.generation_manager.active() {
        Some(gen) => (
            StatusCode::OK,
            Json(json!({
                "status": "ready",
                "config_version": gen.config_version.0,
                "policy_id": gen.policy_id.0,
            })),
        ),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "not_ready",
            })),
        ),
    }
}

async fn metrics(State(state): State<AdminState>) -> Response {
    let is_leader: u64 = u64::from(state.raft_is_leader.load(Ordering::Relaxed));
    let active = state.generation_manager.active();
    let config_version = active.as_ref().map(|g| g.config_version.0).unwrap_or(0);
    let activation_failures = state.generation_manager.activation_failures();
    let draining_generations = state.generation_manager.draining_count();

    let rl: RateLimitMetrics = active
        .as_ref()
        .map(|g| g.rate_limiter.metrics())
        .unwrap_or_default();

    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "# HELP proxy_raft_is_leader Whether this proxy node is currently the Raft leader (1 = leader, 0 = follower)."
    );
    let _ = writeln!(out, "# TYPE proxy_raft_is_leader gauge");
    let _ = writeln!(out, "proxy_raft_is_leader {is_leader}");

    let _ = writeln!(
        out,
        "# HELP proxy_config_version Active configuration generation version."
    );
    let _ = writeln!(out, "# TYPE proxy_config_version gauge");
    let _ = writeln!(out, "proxy_config_version {config_version}");

    let _ = writeln!(
        out,
        "# HELP proxy_activation_failures_total Total failed configuration generation activations."
    );
    let _ = writeln!(out, "# TYPE proxy_activation_failures_total counter");
    let _ = writeln!(out, "proxy_activation_failures_total {activation_failures}");

    let _ = writeln!(
        out,
        "# HELP proxy_draining_generations Number of old configuration generations currently draining."
    );
    let _ = writeln!(out, "# TYPE proxy_draining_generations gauge");
    let _ = writeln!(out, "proxy_draining_generations {draining_generations}");

    let _ = writeln!(
        out,
        "# HELP proxy_rate_limit_local_allowed_total Total requests allowed by local rate limiters."
    );
    let _ = writeln!(out, "# TYPE proxy_rate_limit_local_allowed_total counter");
    let _ = writeln!(
        out,
        "proxy_rate_limit_local_allowed_total {}",
        rl.local_allowed
    );

    let _ = writeln!(
        out,
        "# HELP proxy_rate_limit_local_denied_total Total requests denied by local rate limiters."
    );
    let _ = writeln!(out, "# TYPE proxy_rate_limit_local_denied_total counter");
    let _ = writeln!(
        out,
        "proxy_rate_limit_local_denied_total {}",
        rl.local_denied
    );

    let _ = writeln!(
        out,
        "# HELP proxy_rate_limit_global_allowed_total Total requests allowed by global quota leases."
    );
    let _ = writeln!(out, "# TYPE proxy_rate_limit_global_allowed_total counter");
    let _ = writeln!(
        out,
        "proxy_rate_limit_global_allowed_total {}",
        rl.global_allowed
    );

    let _ = writeln!(
        out,
        "# HELP proxy_rate_limit_global_denied_total Total requests denied by global quota leases."
    );
    let _ = writeln!(out, "# TYPE proxy_rate_limit_global_denied_total counter");
    let _ = writeln!(
        out,
        "proxy_rate_limit_global_denied_total {}",
        rl.global_denied
    );

    let _ = writeln!(
        out,
        "# HELP proxy_rate_limit_global_degraded_total Total requests allowed under degraded global fail-open mode."
    );
    let _ = writeln!(out, "# TYPE proxy_rate_limit_global_degraded_total counter");
    let _ = writeln!(
        out,
        "proxy_rate_limit_global_degraded_total {}",
        rl.global_degraded_allowed
    );

    let _ = writeln!(
        out,
        "# HELP proxy_rate_limit_lease_renewals_total Total global quota lease renewals applied."
    );
    let _ = writeln!(out, "# TYPE proxy_rate_limit_lease_renewals_total counter");
    let _ = writeln!(
        out,
        "proxy_rate_limit_lease_renewals_total {}",
        rl.lease_renewals
    );

    (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        out,
    )
        .into_response()
}
