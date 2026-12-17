use crate::error::ControlPlaneError;
use crate::store::ControlPlaneStore;
use axum::http::header::AUTHORIZATION;
use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use common::{ClusterId, RegisterClusterRequest, RegistrationState};
use crypto::ClusterIdentityKeypair;

pub const HEADER_OPERATOR_ID: &str = "x-operator-id";
pub const HEADER_CLUSTER_TIMESTAMP: &str = "x-cluster-timestamp";
pub const HEADER_CLUSTER_SIGNATURE: &str = "x-cluster-signature";
pub const CLUSTER_AUTH_WINDOW_SECS: i64 = 300;

/// Constant-time byte-slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let x = *a.get(i).unwrap_or(&0);
        let y = *b.get(i).unwrap_or(&0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

#[derive(Debug, Clone)]
pub struct AuthenticatedOperator {
    pub operator_id: String,
}

/// Validates `Authorization: Bearer <token>` in constant time and extracts `operator_id`.
pub fn authenticate_operator(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<AuthenticatedOperator, ControlPlaneError> {
    let auth_header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ControlPlaneError::Unauthorized("missing Authorization header".into()))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| ControlPlaneError::Unauthorized("expected Bearer token".into()))?;

    if expected_token.is_empty() || !constant_time_eq(token.as_bytes(), expected_token.as_bytes())
    {
        return Err(ControlPlaneError::Unauthorized(
            "invalid operator token".into(),
        ));
    }

    let operator_id = headers
        .get(HEADER_OPERATOR_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cli-operator")
        .to_string();

    Ok(AuthenticatedOperator { operator_id })
}

/// Verifies the Ed25519 self-signature on a `RegisterClusterRequest`.
pub fn verify_registration_signature(req: &RegisterClusterRequest) -> Result<(), ControlPlaneError> {
    let msg = RegisterClusterRequest::canonical_signing_bytes(
        req.cluster_id,
        &req.identity_public_key,
        &req.encryption_public_key,
        req.timestamp,
    );
    ClusterIdentityKeypair::verify_signature(&req.identity_public_key, &msg, &req.signature)
        .map_err(|e| ControlPlaneError::Unauthorized(format!("invalid registration signature: {e}")))
}

/// Computes the canonical message signed by a cluster for authenticated API requests.
pub fn cluster_auth_message(cluster_id: ClusterId, timestamp: &str) -> Vec<u8> {
    format!("cluster-auth-v1:{cluster_id}:{timestamp}").into_bytes()
}

/// Verifies `X-Cluster-Timestamp` (RFC3339, +/- 5 min) and `X-Cluster-Signature`
/// (hex-encoded Ed25519 signature over `"cluster-auth-v1:{cluster_id}:{timestamp}"`),
/// and requires `state == Authorized`.
pub async fn authenticate_cluster(
    headers: &HeaderMap,
    cluster_id: ClusterId,
    store: &dyn ControlPlaneStore,
) -> Result<(), ControlPlaneError> {
    let ts_raw = headers
        .get(HEADER_CLUSTER_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ControlPlaneError::Unauthorized("missing X-Cluster-Timestamp header".into())
        })?;

    let ts = DateTime::parse_from_rfc3339(ts_raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| {
            ControlPlaneError::Unauthorized("invalid X-Cluster-Timestamp RFC3339 format".into())
        })?;

    let skew = (Utc::now() - ts).num_seconds().abs();
    if skew > CLUSTER_AUTH_WINDOW_SECS {
        return Err(ControlPlaneError::Unauthorized(
            "X-Cluster-Timestamp outside allowed +/- 5 minute window".into(),
        ));
    }

    let sig_hex = headers
        .get(HEADER_CLUSTER_SIGNATURE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ControlPlaneError::Unauthorized("missing X-Cluster-Signature header".into())
        })?;

    let sig_bytes = decode_hex(sig_hex).map_err(|_| {
        ControlPlaneError::Unauthorized("invalid hex in X-Cluster-Signature".into())
    })?;

    let reg = store.get_registration(cluster_id).await?;
    let msg = cluster_auth_message(cluster_id, ts_raw);

    ClusterIdentityKeypair::verify_signature(&reg.identity_public_key, &msg, &sig_bytes).map_err(
        |_| ControlPlaneError::Unauthorized("invalid cluster request signature".into()),
    )?;

    if reg.state != RegistrationState::Authorized {
        return Err(ControlPlaneError::Forbidden(format!(
            "cluster {cluster_id} is not authorized"
        )));
    }

    Ok(())
}

pub fn decode_hex(input: &str) -> Result<Vec<u8>, ()> {
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}
