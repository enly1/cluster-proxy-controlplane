use crate::generation::{ActiveGeneration, InFlightGuard};
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use chrono::Utc;
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame};
use hyper::header::{HeaderName, HeaderValue, CONTENT_LENGTH, HOST, LOCATION, RETRY_AFTER};
use hyper::{HeaderMap, Request, StatusCode};
use policy::{FilterKind, FilterSpec, FilterStage, RateLimitKeyBy, RouteAction, RouteSpec};
use rate_limit::{CombinedRateLimitDecision, RateLimitDecision};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

/// Serves a single HTTP request against a pinned [`ActiveGeneration`].
///
/// The `InFlightGuard` is acquired at entry and kept alive until the response
/// (including any streaming upstream body) finishes.
pub async fn serve_request<B>(
    generation: Arc<ActiveGeneration>,
    listener_name: &str,
    peer_addr: Option<SocketAddr>,
    req: Request<B>,
) -> Response<Body>
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let guard = generation.enter_request();
    let spec = generation.canonical_policy.spec();

    let (mut parts, body) = req.into_parts();

    // Enforce Content-Length limit early if provided.
    if let Some(cl_val) = parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl_val > spec.limits.max_body_bytes {
            return simple_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
    }

    let path = parts.uri.path().to_string();
    let query = parts.uri.query().map(|q| q.to_string());
    let method_upper = parts.method.as_str().to_ascii_uppercase();
    let host = parts
        .headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Match route.
    let Some(route) = spec.routes.iter().find(|r| {
        route_matches(
            r,
            listener_name,
            host.as_deref(),
            &path,
            &method_upper,
            &parts.headers,
        )
    }) else {
        return simple_response(StatusCode::NOT_FOUND, "no matching route");
    };

    // Execute PreRoute filters.
    if let Err(resp) = apply_request_filters(&route.filters, FilterStage::PreRoute, &mut parts.headers) {
        return resp;
    }

    // Enforce two-stage rate limiting.
    let local_spec = route
        .local_rate_limit
        .as_deref()
        .and_then(|name| spec.rate_limits.local_scopes.get(name));
    let global_spec = route
        .global_rate_limit
        .as_deref()
        .and_then(|name| spec.rate_limits.global_scopes.get(name));

    let local_key: Option<String> = local_spec.map(|ls| extract_rate_limit_key(&ls.key_by, peer_addr, &parts.headers, &route.id));
    let local_arg = match (route.local_rate_limit.as_deref(), local_key.as_deref(), local_spec) {
        (Some(scope), Some(key), Some(ls)) => Some((scope, key, ls)),
        _ => None,
    };
    let global_arg = match (route.global_rate_limit.as_deref(), global_spec) {
        (Some(scope), Some(gs)) => Some((scope, gs)),
        _ => None,
    };

    let rl_decision = generation
        .rate_limiter
        .check_request(local_arg, global_arg, Utc::now());

    if !rl_decision.is_allowed() {
        let mut resp = simple_response(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
        if let CombinedRateLimitDecision::DeniedLocal(RateLimitDecision::Denied { retry_after_ms }) =
            rl_decision
        {
            let secs = (retry_after_ms.div_ceil(1000)).max(1);
            if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
        }
        return resp;
    }

    // Execute PreUpstream filters.
    if let Err(resp) =
        apply_request_filters(&route.filters, FilterStage::PreUpstream, &mut parts.headers)
    {
        return resp;
    }

    // Execute RouteAction.
    let mut response = match &route.action {
        RouteAction::Redirect { status, location } => {
            let code = StatusCode::from_u16(*status).unwrap_or(StatusCode::FOUND);
            let mut resp = Response::builder()
                .status(code)
                .body(Body::empty())
                .unwrap_or_else(|_| simple_response(StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect"));
            if let Ok(val) = HeaderValue::from_str(location) {
                resp.headers_mut().insert(LOCATION, val);
            }
            resp
        }
        RouteAction::Reject { status, message } => {
            let code = StatusCode::from_u16(*status).unwrap_or(StatusCode::FORBIDDEN);
            simple_response(code, message)
        }
        RouteAction::Forward {
            upstream,
            strip_prefix,
        } => {
            let Some(upstream_spec) = spec.upstreams.get(upstream) else {
                return simple_response(StatusCode::BAD_GATEWAY, "unknown upstream");
            };

            let collected = match body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => {
                    return simple_response(StatusCode::BAD_REQUEST, "failed to read request body");
                }
            };
            if collected.len() > spec.limits.max_body_bytes {
                return simple_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            }

            let target_url = build_upstream_url(
                &upstream_spec.base_url,
                &path,
                query.as_deref(),
                strip_prefix.as_deref(),
            );

            let req_method = match reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) {
                Ok(m) => m,
                Err(_) => return simple_response(StatusCode::BAD_REQUEST, "invalid HTTP method"),
            };

            let mut req_builder = generation.http_client.request(req_method, &target_url);
            if let Some(timeout_ms) = upstream_spec.timeout_ms {
                req_builder = req_builder.timeout(Duration::from_millis(timeout_ms.max(1)));
            }

            for (name, value) in &parts.headers {
                if is_hop_by_hop_header(name.as_str()) || name == HOST {
                    continue;
                }
                if let (Ok(rn), Ok(rv)) = (
                    reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()),
                    reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
                ) {
                    req_builder = req_builder.header(rn, rv);
                }
            }

            if !collected.is_empty() {
                req_builder = req_builder.body(collected);
            }

            match req_builder.send().await {
                Ok(upstream_resp) => {
                    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
                        .unwrap_or(StatusCode::BAD_GATEWAY);
                    let mut resp_builder = Response::builder().status(status);
                    for (name, value) in upstream_resp.headers() {
                        if is_hop_by_hop_header(name.as_str()) {
                            continue;
                        }
                        if let (Ok(hn), Ok(hv)) = (
                            HeaderName::from_bytes(name.as_str().as_bytes()),
                            HeaderValue::from_bytes(value.as_bytes()),
                        ) {
                            resp_builder = resp_builder.header(hn, hv);
                        }
                    }

                    let body = stream_reqwest_response(upstream_resp, guard);
                    resp_builder
                        .body(body)
                        .unwrap_or_else(|_| simple_response(StatusCode::BAD_GATEWAY, "invalid upstream response"))
                }
                Err(err) => {
                    let status = if err.is_timeout() {
                        StatusCode::GATEWAY_TIMEOUT
                    } else {
                        StatusCode::BAD_GATEWAY
                    };
                    simple_response(status, &format!("upstream error: {err}"))
                }
            }
        }
    };

    // Execute Response filters.
    let _ = apply_response_filters(&route.filters, response.headers_mut());
    response
}

fn route_matches(
    route: &RouteSpec,
    listener_name: &str,
    host: Option<&str>,
    path: &str,
    method_upper: &str,
    headers: &HeaderMap,
) -> bool {
    if route.listener != listener_name {
        return false;
    }

    let rule = &route.match_rule;

    if let Some(expected_host) = &rule.host {
        let Some(actual_host) = host else {
            return false;
        };
        let actual_trimmed = if expected_host.contains(':') {
            actual_host
        } else {
            actual_host.split(':').next().unwrap_or(actual_host)
        };
        if !actual_trimmed.eq_ignore_ascii_case(expected_host) {
            return false;
        }
    }

    if let Some(exact) = &rule.path_exact {
        if path != exact {
            return false;
        }
    }

    if let Some(prefix) = &rule.path_prefix {
        if !path.starts_with(prefix) {
            return false;
        }
    }

    if !rule.methods.is_empty() && !rule.methods.iter().any(|m| m == method_upper) {
        return false;
    }

    for (k, expected_v) in &rule.headers {
        let actual_v = headers.get(k.as_str()).and_then(|v| v.to_str().ok());
        if actual_v != Some(expected_v.as_str()) {
            return false;
        }
    }

    true
}

fn apply_request_filters(
    filters: &[FilterSpec],
    stage: FilterStage,
    headers: &mut HeaderMap,
) -> Result<(), Response<Body>> {
    for filter in filters.iter().filter(|f| f.stage == stage) {
        match &filter.kind {
            FilterKind::AddHeader { name, value } => {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_str(value),
                ) {
                    headers.insert(hn, hv);
                }
            }
            FilterKind::RemoveHeader { name } => {
                if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                    headers.remove(&hn);
                }
            }
            FilterKind::RequireHeader { name, value } => {
                let actual = headers
                    .get(name.as_str())
                    .and_then(|v| v.to_str().ok());
                match (actual, value) {
                    (None, _) => {
                        return Err(simple_response(
                            StatusCode::BAD_REQUEST,
                            &format!("missing required header: {name}"),
                        ));
                    }
                    (Some(actual_val), Some(expected_val)) if actual_val != expected_val => {
                        return Err(simple_response(
                            StatusCode::FORBIDDEN,
                            &format!("invalid header value for: {name}"),
                        ));
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn apply_response_filters(filters: &[FilterSpec], headers: &mut HeaderMap) {
    for filter in filters.iter().filter(|f| f.stage == FilterStage::Response) {
        match &filter.kind {
            FilterKind::AddHeader { name, value } => {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_str(value),
                ) {
                    headers.insert(hn, hv);
                }
            }
            FilterKind::RemoveHeader { name } => {
                if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                    headers.remove(&hn);
                }
            }
            FilterKind::RequireHeader { .. } => {}
        }
    }
}

fn extract_rate_limit_key(
    key_by: &RateLimitKeyBy,
    peer_addr: Option<SocketAddr>,
    headers: &HeaderMap,
    route_id: &str,
) -> String {
    match key_by {
        RateLimitKeyBy::SourceIp => peer_addr
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        RateLimitKeyBy::Header(name) => headers
            .get(name.as_str())
            .and_then(|v| v.to_str().ok())
            .unwrap_or("missing")
            .to_string(),
        RateLimitKeyBy::Route => route_id.to_string(),
    }
}

fn build_upstream_url(
    base_url: &str,
    path: &str,
    query: Option<&str>,
    strip_prefix: Option<&str>,
) -> String {
    let adjusted_path = match strip_prefix {
        Some(prefix) if path.starts_with(prefix) => {
            let stripped = &path[prefix.len()..];
            if stripped.is_empty() {
                "/"
            } else if stripped.starts_with('/') {
                stripped
            } else {
                // Ensure leading slash when prefix didn't end with slash or stripped doesn't start with slash.
                return format_url(base_url, &format!("/{stripped}"), query);
            }
        }
        _ => path,
    };
    format_url(base_url, adjusted_path, query)
}

fn format_url(base_url: &str, path: &str, query: Option<&str>) -> String {
    let base = base_url.trim_end_matches('/');
    let mut url = if path == "/" {
        format!("{base}/")
    } else if path.starts_with('/') {
        format!("{base}{path}")
    } else {
        format!("{base}/{path}")
    };
    if let Some(q) = query {
        url.push('?');
        url.push_str(q);
    }
    url
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn simple_response(status: StatusCode, msg: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(Body::from(msg.to_string()))
        .expect("valid simple response")
}

/// Streams a `reqwest::Response` chunk-by-chunk while holding `InFlightGuard` until EOF.
fn stream_reqwest_response(mut resp: reqwest::Response, guard: InFlightGuard) -> Body {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
    tokio::spawn(async move {
        let _guard = guard;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let _ = tx
                        .send(Err(std::io::Error::new(std::io::ErrorKind::Other, err)))
                        .await;
                    break;
                }
            }
        }
    });
    Body::new(ChannelBody { rx })
}

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
}

impl HttpBody for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}
