use common::PolicyId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Current supported policy schema version.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Top-level declarative proxy policy specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    pub schema_version: u32,
    pub metadata: PolicyMetadata,
    pub listeners: Vec<ListenerSpec>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamSpec>,
    #[serde(default)]
    pub routes: Vec<RouteSpec>,
    #[serde(default)]
    pub rate_limits: RateLimitsSpec,
    pub limits: GlobalLimitsSpec,
}

/// Policy metadata and validity settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyMetadata {
    pub policy_id: PolicyId,
    #[serde(default)]
    pub description: Option<String>,
    pub validity_ttl_secs: u64,
}

/// Network listener specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerSpec {
    pub name: String,
    pub bind_addr: String,
    pub protocol: ListenerProtocol,
}

/// Listener transport/application protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerProtocol {
    Http,
    Https,
}

/// Upstream backend target specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamSpec {
    pub base_url: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_connections: Option<u32>,
}

/// Routing rule associating a listener, match criteria, action, filters, and rate limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    pub id: String,
    pub listener: String,
    #[serde(default)]
    pub match_rule: RouteMatch,
    pub action: RouteAction,
    #[serde(default)]
    pub filters: Vec<FilterSpec>,
    #[serde(default)]
    pub local_rate_limit: Option<String>,
    #[serde(default)]
    pub global_rate_limit: Option<String>,
}

/// Request matching criteria for a route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteMatch {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub path_exact: Option<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// Action taken when a route matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RouteAction {
    Forward {
        upstream: String,
        #[serde(default)]
        strip_prefix: Option<String>,
    },
    Redirect {
        status: u16,
        location: String,
    },
    Reject {
        status: u16,
        message: String,
    },
}

/// Request/response filter attached to a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterSpec {
    pub stage: FilterStage,
    pub kind: FilterKind,
}

/// Pipeline stage at which a filter executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterStage {
    PreRoute,
    PreUpstream,
    Response,
}

/// Filter operation kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FilterKind {
    AddHeader {
        name: String,
        value: String,
    },
    RemoveHeader {
        name: String,
    },
    RequireHeader {
        name: String,
        #[serde(default)]
        value: Option<String>,
    },
}

/// Local and global rate-limit scope definitions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitsSpec {
    #[serde(default)]
    pub local_scopes: BTreeMap<String, LocalRateLimitSpec>,
    #[serde(default)]
    pub global_scopes: BTreeMap<String, GlobalRateLimitSpec>,
}

/// Per-node token-bucket rate limit configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRateLimitSpec {
    pub requests_per_sec: u64,
    pub burst: u64,
    pub key_by: RateLimitKeyBy,
    pub max_entries: usize,
}

/// Key extraction strategy for local rate limiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKeyBy {
    SourceIp,
    Header(String),
    Route,
}

/// Cluster-wide lease-based rate limit configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalRateLimitSpec {
    pub requests_per_sec: u64,
    pub lease_size: u64,
    pub lease_ttl_secs: u64,
    pub low_watermark: u64,
    pub failure_mode: GlobalFailureMode,
}

/// Behavior when global rate-limit leases cannot be renewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalFailureMode {
    FailClosed,
    FailOpenBounded { emergency_allowance: u64 },
}

/// Global proxy resource and timeout limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalLimitsSpec {
    pub request_timeout_ms: u64,
    pub max_body_bytes: usize,
    pub max_connections: u32,
}
