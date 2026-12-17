use crate::error::ProxyError;
use crate::generation::build_upstream_http_client;
use chrono::Utc;
use common::{
    ClusterId, ClusterStatusReport, RegisterClusterRequest, RegisterClusterResponse,
    SignedConfigEnvelope,
};
use crypto::ClusterIdentityKeypair;
use reqwest::StatusCode;
use std::collections::BTreeMap;

const HEADER_CLUSTER_TIMESTAMP: &str = "x-cluster-timestamp";
const HEADER_CLUSTER_SIGNATURE: &str = "x-cluster-signature";

/// HTTP client for proxy-to-control-plane communication with Ed25519 request signing.
#[derive(Clone)]
pub struct ControlPlaneProxyClient {
    base_url: String,
    http: reqwest::Client,
}

impl ControlPlaneProxyClient {
    pub fn new(base_url: impl Into<String>, ca_pem: Option<&[u8]>) -> Result<Self, ProxyError> {
        let http = build_upstream_http_client(10_000, ca_pem)?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn register_cluster(
        &self,
        cluster_id: ClusterId,
        identity: &ClusterIdentityKeypair,
        encryption_public_key: [u8; 32],
        metadata: BTreeMap<String, String>,
    ) -> Result<RegisterClusterResponse, ProxyError> {
        let timestamp = Utc::now();
        let identity_public_key = identity.verifying_key_bytes();
        let signing_bytes = RegisterClusterRequest::canonical_signing_bytes(
            cluster_id,
            &identity_public_key,
            &encryption_public_key,
            timestamp,
        );
        let signature = identity.sign(&signing_bytes);

        let body = RegisterClusterRequest {
            cluster_id,
            identity_public_key,
            encryption_public_key,
            metadata,
            timestamp,
            signature,
        };

        let url = format!("{}/api/v1/registrations", self.base_url);
        let resp = self.http.post(&url).json(&body).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let message = resp.text().await.unwrap_or_default();
            return Err(ProxyError::ControlPlane {
                status: status.as_u16(),
                message,
            });
        }
        Ok(resp.json::<RegisterClusterResponse>().await?)
    }

    pub async fn get_cluster_config(
        &self,
        cluster_id: ClusterId,
        node_id: u64,
        identity: &ClusterIdentityKeypair,
    ) -> Result<Option<SignedConfigEnvelope>, ProxyError> {
        let url = format!("{}/api/v1/clusters/{}/config", self.base_url, cluster_id);
        let (ts, sig_hex) = sign_cluster_auth(cluster_id, identity);

        let resp = self
            .http
            .get(&url)
            .header(HEADER_CLUSTER_TIMESTAMP, &ts)
            .header(HEADER_CLUSTER_SIGNATURE, &sig_hex)
            .header("X-Node-Id", node_id.to_string())
            .send()
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let message = resp.text().await.unwrap_or_default();
            return Err(ProxyError::ControlPlane {
                status: status.as_u16(),
                message,
            });
        }

        let envelope = resp.json::<SignedConfigEnvelope>().await?;
        Ok(Some(envelope))
    }

    pub async fn report_status(
        &self,
        cluster_id: ClusterId,
        identity: &ClusterIdentityKeypair,
        report: &ClusterStatusReport,
    ) -> Result<(), ProxyError> {
        let url = format!("{}/api/v1/clusters/{}/status", self.base_url, cluster_id);
        let (ts, sig_hex) = sign_cluster_auth(cluster_id, identity);

        let resp = self
            .http
            .post(&url)
            .header(HEADER_CLUSTER_TIMESTAMP, &ts)
            .header(HEADER_CLUSTER_SIGNATURE, &sig_hex)
            .json(report)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let message = resp.text().await.unwrap_or_default();
            return Err(ProxyError::ControlPlane {
                status: status.as_u16(),
                message,
            });
        }

        Ok(())
    }
}

fn sign_cluster_auth(cluster_id: ClusterId, identity: &ClusterIdentityKeypair) -> (String, String) {
    let ts = Utc::now().to_rfc3339();
    let msg = format!("cluster-auth-v1:{cluster_id}:{ts}");
    let sig = identity.sign(msg.as_bytes());
    (ts, encode_hex(&sig))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
