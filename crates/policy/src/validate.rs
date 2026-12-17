use crate::canonical::CanonicalPolicy;
use crate::error::PolicyError;
use crate::schema::{
    CURRENT_SCHEMA_VERSION, FilterKind, PolicySpec, RateLimitKeyBy, RouteAction,
};
use std::collections::HashSet;
use std::net::SocketAddr;

/// Parses a YAML policy document and validates all schema and semantic invariants.
pub fn parse_and_validate_yaml(yaml: &str) -> Result<CanonicalPolicy, PolicyError> {
    let spec: PolicySpec = serde_yaml::from_str(yaml)?;
    validate_spec(&spec)?;
    Ok(CanonicalPolicy::new(spec))
}

/// Validates a deserialized `PolicySpec` against all semantic rules.
pub fn validate_spec(spec: &PolicySpec) -> Result<(), PolicyError> {
    let mut errors = Vec::new();

    if spec.schema_version != CURRENT_SCHEMA_VERSION {
        errors.push(format!(
            "unsupported schema_version {}: expected {}",
            spec.schema_version, CURRENT_SCHEMA_VERSION
        ));
    }

    if spec.metadata.policy_id.0.trim().is_empty() {
        errors.push("metadata.policy_id must not be empty".to_string());
    }

    if spec.metadata.validity_ttl_secs == 0 {
        errors.push("metadata.validity_ttl_secs must be greater than 0".to_string());
    }

    let listener_names = validate_listeners(spec, &mut errors);
    validate_upstreams(spec, &mut errors);
    validate_rate_limits(spec, &mut errors);
    validate_global_limits(spec, &mut errors);
    validate_routes(spec, &listener_names, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(PolicyError::ValidationError(errors))
    }
}

fn validate_listeners<'a>(spec: &'a PolicySpec, errors: &mut Vec<String>) -> HashSet<&'a str> {
    let mut names = HashSet::new();
    let mut addrs = HashSet::new();

    if spec.listeners.is_empty() {
        errors.push("at least one listener must be defined".to_string());
        return names;
    }

    for (idx, listener) in spec.listeners.iter().enumerate() {
        if listener.name.trim().is_empty() {
            errors.push(format!("listeners[{idx}].name must not be empty"));
        } else if !names.insert(listener.name.as_str()) {
            errors.push(format!("duplicate listener name '{}'", listener.name));
        }

        match listener.bind_addr.parse::<SocketAddr>() {
            Ok(addr) => {
                if !addrs.insert(addr) {
                    errors.push(format!(
                        "duplicate listener bind_addr '{}' (conflicts with another listener)",
                        listener.bind_addr
                    ));
                }
            }
            Err(err) => {
                errors.push(format!(
                    "listeners[{idx}].bind_addr '{}' is not a valid SocketAddr: {err}",
                    listener.bind_addr
                ));
            }
        }
    }

    names
}

fn validate_upstreams(spec: &PolicySpec, errors: &mut Vec<String>) {
    for (name, upstream) in &spec.upstreams {
        if name.trim().is_empty() {
            errors.push("upstream name must not be empty".to_string());
        }

        if !is_valid_http_base_url(&upstream.base_url) {
            errors.push(format!(
                "upstream '{name}' base_url '{}' must start with http:// or https:// and include a host",
                upstream.base_url
            ));
        }

        if upstream.timeout_ms == Some(0) {
            errors.push(format!("upstream '{name}' timeout_ms must be greater than 0"));
        }

        if upstream.max_connections == Some(0) {
            errors.push(format!(
                "upstream '{name}' max_connections must be greater than 0"
            ));
        }
    }
}

fn is_valid_http_base_url(url: &str) -> bool {
    if url.chars().any(char::is_whitespace) {
        return false;
    }
    let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    else {
        return false;
    };
    !rest.is_empty() && !rest.starts_with('/')
}

fn validate_rate_limits(spec: &PolicySpec, errors: &mut Vec<String>) {
    for (name, local) in &spec.rate_limits.local_scopes {
        if name.trim().is_empty() {
            errors.push("local rate limit scope name must not be empty".to_string());
        }
        if local.requests_per_sec == 0 {
            errors.push(format!(
                "local rate limit '{name}' requests_per_sec must be greater than 0"
            ));
        }
        if local.burst == 0 {
            errors.push(format!(
                "local rate limit '{name}' burst must be greater than 0"
            ));
        }
        if local.max_entries == 0 {
            errors.push(format!(
                "local rate limit '{name}' max_entries must be greater than 0"
            ));
        }
        if let RateLimitKeyBy::Header(header) = &local.key_by {
            if header.trim().is_empty() {
                errors.push(format!(
                    "local rate limit '{name}' key_by header name must not be empty"
                ));
            }
        }
    }

    for (name, global) in &spec.rate_limits.global_scopes {
        if name.trim().is_empty() {
            errors.push("global rate limit scope name must not be empty".to_string());
        }
        if global.requests_per_sec == 0 {
            errors.push(format!(
                "global rate limit '{name}' requests_per_sec must be greater than 0"
            ));
        }
        if global.lease_size == 0 {
            errors.push(format!(
                "global rate limit '{name}' lease_size must be greater than 0"
            ));
        }
        if global.lease_ttl_secs == 0 {
            errors.push(format!(
                "global rate limit '{name}' lease_ttl_secs must be greater than 0"
            ));
        }
        if global.lease_size > 0 && global.low_watermark >= global.lease_size {
            errors.push(format!(
                "global rate limit '{name}' low_watermark ({}) must be less than lease_size ({})",
                global.low_watermark, global.lease_size
            ));
        }
    }
}

fn validate_global_limits(spec: &PolicySpec, errors: &mut Vec<String>) {
    if spec.limits.request_timeout_ms == 0 {
        errors.push("limits.request_timeout_ms must be greater than 0".to_string());
    }
    if spec.limits.max_body_bytes == 0 {
        errors.push("limits.max_body_bytes must be greater than 0".to_string());
    }
    if spec.limits.max_connections == 0 {
        errors.push("limits.max_connections must be greater than 0".to_string());
    }
}

fn validate_routes(spec: &PolicySpec, listener_names: &HashSet<&str>, errors: &mut Vec<String>) {
    let mut route_ids = HashSet::new();

    for (idx, route) in spec.routes.iter().enumerate() {
        if route.id.trim().is_empty() {
            errors.push(format!("routes[{idx}].id must not be empty"));
        } else if !route_ids.insert(route.id.as_str()) {
            errors.push(format!("duplicate route id '{}'", route.id));
        }

        if !listener_names.contains(route.listener.as_str()) {
            errors.push(format!(
                "route '{}' references unknown listener '{}'",
                route.id, route.listener
            ));
        }

        if let Some(prefix) = &route.match_rule.path_prefix {
            if !prefix.starts_with('/') {
                errors.push(format!(
                    "route '{}' match_rule.path_prefix '{}' must start with '/'",
                    route.id, prefix
                ));
            }
        }

        if let Some(exact) = &route.match_rule.path_exact {
            if !exact.starts_with('/') {
                errors.push(format!(
                    "route '{}' match_rule.path_exact '{}' must start with '/'",
                    route.id, exact
                ));
            }
        }

        for method in &route.match_rule.methods {
            if method.trim().is_empty() || method.chars().any(char::is_whitespace) {
                errors.push(format!(
                    "route '{}' contains invalid HTTP method '{}'",
                    route.id, method
                ));
            }
        }

        match &route.action {
            RouteAction::Forward {
                upstream,
                strip_prefix,
            } => {
                if !spec.upstreams.contains_key(upstream) {
                    errors.push(format!(
                        "route '{}' references unknown upstream '{}'",
                        route.id, upstream
                    ));
                }
                if let Some(prefix) = strip_prefix {
                    if !prefix.starts_with('/') {
                        errors.push(format!(
                            "route '{}' action.strip_prefix '{}' must start with '/'",
                            route.id, prefix
                        ));
                    }
                }
            }
            RouteAction::Redirect { status, location } => {
                if !(300..=399).contains(status) {
                    errors.push(format!(
                        "route '{}' redirect status {} must be in 300..=399",
                        route.id, status
                    ));
                }
                if location.trim().is_empty() {
                    errors.push(format!(
                        "route '{}' redirect location must not be empty",
                        route.id
                    ));
                }
            }
            RouteAction::Reject { status, .. } => {
                if !(400..=599).contains(status) {
                    errors.push(format!(
                        "route '{}' reject status {} must be in 400..=599",
                        route.id, status
                    ));
                }
            }
        }

        for (fidx, filter) in route.filters.iter().enumerate() {
            let header_name = match &filter.kind {
                FilterKind::AddHeader { name, .. }
                | FilterKind::RemoveHeader { name }
                | FilterKind::RequireHeader { name, .. } => name,
            };
            if header_name.trim().is_empty() {
                errors.push(format!(
                    "route '{}' filters[{fidx}] header name must not be empty",
                    route.id
                ));
            }
        }

        if let Some(local_scope) = &route.local_rate_limit {
            if !spec.rate_limits.local_scopes.contains_key(local_scope) {
                errors.push(format!(
                    "route '{}' references unknown local_rate_limit scope '{}'",
                    route.id, local_scope
                ));
            }
        }

        if let Some(global_scope) = &route.global_rate_limit {
            if !spec.rate_limits.global_scopes.contains_key(global_scope) {
                errors.push(format!(
                    "route '{}' references unknown global_rate_limit scope '{}'",
                    route.id, global_scope
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_yaml() -> &'static str {
        r#"
schema_version: 1
metadata:
  policy_id: "default-policy"
  description: "Main edge policy"
  validity_ttl_secs: 300
listeners:
  - name: public_http
    bind_addr: "0.0.0.0:8080"
    protocol: http
  - name: public_https
    bind_addr: "0.0.0.0:8443"
    protocol: https
upstreams:
  api_backend:
    base_url: "https://api.internal:8443"
    timeout_ms: 5000
    max_connections: 128
routes:
  - id: api-v1
    listener: public_https
    match_rule:
      host: "api.example.com"
      path_prefix: "/v1"
      methods: ["get", "Post"]
      headers:
        x-env: prod
        x-region: us-east
    action:
      type: forward
      upstream: api_backend
      strip_prefix: "/v1"
    filters:
      - stage: pre_upstream
        kind:
          type: add_header
          name: x-forwarded-by
          value: cluster-proxy
      - stage: response
        kind:
          type: remove_header
          name: server
      - stage: pre_route
        kind:
          type: require_header
          name: authorization
    local_rate_limit: per_ip
    global_rate_limit: cluster_api
  - id: legacy-redirect
    listener: public_http
    match_rule:
      path_exact: "/old"
    action:
      type: redirect
      status: 301
      location: "https://api.example.com/v1"
  - id: blocked-admin
    listener: public_http
    match_rule:
      path_prefix: "/admin"
    action:
      type: reject
      status: 403
      message: "forbidden"
rate_limits:
  local_scopes:
    per_ip:
      requests_per_sec: 50
      burst: 100
      key_by: source_ip
      max_entries: 10000
    per_key:
      requests_per_sec: 20
      burst: 40
      key_by: !header x-api-key
      max_entries: 5000
  global_scopes:
    cluster_api:
      requests_per_sec: 1000
      lease_size: 100
      lease_ttl_secs: 10
      low_watermark: 20
      failure_mode: !fail_open_bounded
        emergency_allowance: 25
limits:
  request_timeout_ms: 15000
  max_body_bytes: 1048576
  max_connections: 4096
"#
    }

    #[test]
    fn valid_policy_parses_normalizes_and_hashes_deterministically() {
        let canonical = parse_and_validate_yaml(valid_yaml()).expect("valid policy should pass");
        assert_eq!(canonical.spec().routes[0].match_rule.methods, vec!["GET", "POST"]);
        let digest = canonical.digest_hex();
        assert_eq!(digest.len(), 64);

        // Same policy with reordered map keys and different method casing should yield same digest.
        let reordered_yaml = r#"
schema_version: 1
metadata:
  policy_id: "default-policy"
  description: "Main edge policy"
  validity_ttl_secs: 300
listeners:
  - name: public_http
    bind_addr: "0.0.0.0:8080"
    protocol: http
  - name: public_https
    bind_addr: "0.0.0.0:8443"
    protocol: https
upstreams:
  api_backend:
    base_url: "https://api.internal:8443"
    timeout_ms: 5000
    max_connections: 128
routes:
  - id: api-v1
    listener: public_https
    match_rule:
      host: "api.example.com"
      path_prefix: "/v1"
      methods: ["GET", "post"]
      headers:
        x-region: us-east
        x-env: prod
    action:
      type: forward
      upstream: api_backend
      strip_prefix: "/v1"
    filters:
      - stage: pre_upstream
        kind:
          type: add_header
          name: x-forwarded-by
          value: cluster-proxy
      - stage: response
        kind:
          type: remove_header
          name: server
      - stage: pre_route
        kind:
          type: require_header
          name: authorization
    local_rate_limit: per_ip
    global_rate_limit: cluster_api
  - id: legacy-redirect
    listener: public_http
    match_rule:
      path_exact: "/old"
    action:
      type: redirect
      status: 301
      location: "https://api.example.com/v1"
  - id: blocked-admin
    listener: public_http
    match_rule:
      path_prefix: "/admin"
    action:
      type: reject
      status: 403
      message: "forbidden"
rate_limits:
  global_scopes:
    cluster_api:
      requests_per_sec: 1000
      lease_size: 100
      lease_ttl_secs: 10
      low_watermark: 20
      failure_mode: !fail_open_bounded
        emergency_allowance: 25
  local_scopes:
    per_key:
      requests_per_sec: 20
      burst: 40
      key_by: !header x-api-key
      max_entries: 5000
    per_ip:
      requests_per_sec: 50
      burst: 100
      key_by: source_ip
      max_entries: 10000
limits:
  request_timeout_ms: 15000
  max_body_bytes: 1048576
  max_connections: 4096
"#;
        let canonical2 = parse_and_validate_yaml(reordered_yaml).expect("reordered policy should pass");
        assert_eq!(canonical.canonical_json(), canonical2.canonical_json());
        assert_eq!(canonical.digest_hex(), canonical2.digest_hex());
    }

    #[test]
    fn rejects_unknown_fields() {
        let yaml = format!("{}\nextra_unknown_field: 123\n", valid_yaml());
        let err = parse_and_validate_yaml(&yaml).unwrap_err();
        assert!(matches!(err, PolicyError::ParseError(_)));
    }

    #[test]
    fn rejects_invalid_schema_version_and_metadata() {
        let yaml = r#"
schema_version: 2
metadata:
  policy_id: "   "
  validity_ttl_secs: 0
listeners: []
limits:
  request_timeout_ms: 0
  max_body_bytes: 0
  max_connections: 0
"#;
        let err = parse_and_validate_yaml(yaml).unwrap_err();
        match err {
            PolicyError::ValidationError(errs) => {
                assert!(errs.iter().any(|e| e.contains("schema_version")));
                assert!(errs.iter().any(|e| e.contains("policy_id")));
                assert!(errs.iter().any(|e| e.contains("validity_ttl_secs")));
                assert!(errs.iter().any(|e| e.contains("at least one listener")));
                assert!(errs.iter().any(|e| e.contains("request_timeout_ms")));
                assert!(errs.iter().any(|e| e.contains("max_body_bytes")));
                assert!(errs.iter().any(|e| e.contains("max_connections")));
            }
            other => panic!("expected ValidationError, got {other:?}"),
        }
    }

    #[test]
    fn rejects_listener_and_upstream_and_route_errors() {
        let yaml = r#"
schema_version: 1
metadata:
  policy_id: "bad-refs"
  validity_ttl_secs: 60
listeners:
  - name: dup
    bind_addr: "127.0.0.1:8080"
    protocol: http
  - name: dup
    bind_addr: "127.0.0.1:8080"
    protocol: https
  - name: bad_addr
    bind_addr: "not-a-socket-addr"
    protocol: http
upstreams:
  bad_url:
    base_url: "ftp://example.com"
routes:
  - id: r1
    listener: missing_listener
    match_rule:
      path_prefix: "no-leading-slash"
      path_exact: "also-no-slash"
    action:
      type: forward
      upstream: missing_upstream
    local_rate_limit: missing_local
    global_rate_limit: missing_global
  - id: r2
    listener: dup
    action:
      type: redirect
      status: 200
      location: "/ok"
  - id: r3
    listener: dup
    action:
      type: reject
      status: 302
      message: "bad status"
rate_limits:
  local_scopes:
    l1:
      requests_per_sec: 10
      burst: 0
      key_by: route
      max_entries: 100
  global_scopes:
    g1:
      requests_per_sec: 100
      lease_size: 10
      lease_ttl_secs: 5
      low_watermark: 10
      failure_mode: fail_closed
limits:
  request_timeout_ms: 1000
  max_body_bytes: 1024
  max_connections: 100
"#;
        let err = parse_and_validate_yaml(yaml).unwrap_err();
        match err {
            PolicyError::ValidationError(errs) => {
                assert!(errs.iter().any(|e| e.contains("duplicate listener name")));
                assert!(errs.iter().any(|e| e.contains("duplicate listener bind_addr")));
                assert!(errs.iter().any(|e| e.contains("not a valid SocketAddr")));
                assert!(errs.iter().any(|e| e.contains("http:// or https://")));
                assert!(errs.iter().any(|e| e.contains("unknown listener")));
                assert!(errs.iter().any(|e| e.contains("unknown upstream")));
                assert!(errs.iter().any(|e| e.contains("unknown local_rate_limit")));
                assert!(errs.iter().any(|e| e.contains("unknown global_rate_limit")));
                assert!(errs.iter().any(|e| e.contains("path_prefix")));
                assert!(errs.iter().any(|e| e.contains("path_exact")));
                assert!(errs.iter().any(|e| e.contains("redirect status")));
                assert!(errs.iter().any(|e| e.contains("reject status")));
                assert!(errs.iter().any(|e| e.contains("burst must be greater than 0")));
                assert!(errs.iter().any(|e| e.contains("low_watermark")));
            }
            other => panic!("expected ValidationError, got {other:?}"),
        }
    }
}

