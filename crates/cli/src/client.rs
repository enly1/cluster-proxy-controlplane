use common::{
    ApiErrorBody, ApiErrorCode, ApproveRegistrationRequest, ApproveRegistrationResponse, AuditEvent,
    ClusterId, ClusterSummary, PolicyId, PushPolicyRequest, PushPolicyResponse,
    RegistrationRecord, RegistrationState, RejectRegistrationRequest, RotateEncryptionKeyRequest,
    RotateEncryptionKeyResponse, ValidatePolicyRequest, ValidatePolicyResponse,
};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use serde::de::DeserializeOwned;
use std::fmt;
use std::path::Path;

#[derive(Debug)]
pub enum ClientError {
    Api { status: u16, body: ApiErrorBody },
    Http { status: u16, body: String },
    Transport(reqwest::Error),
    InvalidConfig(String),
    NotFound(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api { status, body } => {
                write!(
                    f,
                    "API error (HTTP {status}) [{}]: {}",
                    format_error_code(body.code),
                    body.message
                )?;
                if !body.details.is_empty() {
                    write!(f, " ({})", body.details.join("; "))?;
                }
                Ok(())
            }
            Self::Http { status, body } => {
                if body.trim().is_empty() {
                    write!(f, "HTTP error {status}")
                } else {
                    write!(f, "HTTP error {status}: {body}")
                }
            }
            Self::Transport(err) => write!(f, "request failed: {err}"),
            Self::InvalidConfig(msg) => write!(f, "invalid client configuration: {msg}"),
            Self::NotFound(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(err) => Some(err),
            _ => None,
        }
    }
}

impl From<reqwest::Error> for ClientError {
    fn from(err: reqwest::Error) -> Self {
        Self::Transport(err)
    }
}

fn format_error_code(code: ApiErrorCode) -> &'static str {
    match code {
        ApiErrorCode::Unauthorized => "unauthorized",
        ApiErrorCode::Forbidden => "forbidden",
        ApiErrorCode::NotFound => "not_found",
        ApiErrorCode::InvalidPolicy => "invalid_policy",
        ApiErrorCode::StaleVersion => "stale_version",
        ApiErrorCode::DuplicateClusterKey => "duplicate_cluster_key",
        ApiErrorCode::Conflict => "conflict",
        ApiErrorCode::RateLimited => "rate_limited",
        ApiErrorCode::Unavailable => "unavailable",
        ApiErrorCode::BadRequest => "bad_request",
        ApiErrorCode::Internal => "internal",
    }
}

#[derive(Debug, Clone)]
pub struct ControlPlaneClient {
    base_url: String,
    client: reqwest::Client,
}

impl ControlPlaneClient {
    pub fn new(
        base_url: impl Into<String>,
        token: Option<&str>,
        ca_cert_path: Option<&Path>,
        operator_id: &str,
    ) -> Result<Self, ClientError> {
        let mut headers = HeaderMap::new();
        let op_val = HeaderValue::from_str(operator_id)
            .map_err(|e| ClientError::InvalidConfig(format!("invalid operator_id header: {e}")))?;
        headers.insert(HeaderName::from_static("x-operator-id"), op_val);

        if let Some(tok) = token {
            let auth_val = HeaderValue::from_str(&format!("Bearer {tok}")).map_err(|e| {
                ClientError::InvalidConfig(format!("invalid authorization token header: {e}"))
            })?;
            headers.insert(AUTHORIZATION, auth_val);
        }

        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .default_headers(headers);

        if let Some(path) = ca_cert_path {
            let pem = std::fs::read(path).map_err(|e| {
                ClientError::InvalidConfig(format!(
                    "failed to read CA certificate '{}': {e}",
                    path.display()
                ))
            })?;
            let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| {
                ClientError::InvalidConfig(format!(
                    "failed to parse PEM CA certificate '{}': {e}",
                    path.display()
                ))
            })?;
            builder = builder.add_root_certificate(cert);
        }

        let client = builder.build()?;
        let base_url = base_url.into().trim_end_matches('/').to_string();

        Ok(Self { base_url, client })
    }

    async fn parse_json_response<T: DeserializeOwned>(
        &self,
        resp: reqwest::Response,
    ) -> Result<T, ClientError> {
        let status = resp.status();
        let text = resp.text().await?;
        if status.is_success() {
            serde_json::from_str(&text).map_err(|e| ClientError::Http {
                status: status.as_u16(),
                body: format!("failed to decode response JSON: {e}: {text}"),
            })
        } else {
            Err(Self::parse_error(status.as_u16(), text))
        }
    }

    async fn parse_empty_response(&self, resp: reqwest::Response) -> Result<(), ClientError> {
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            let text = resp.text().await?;
            Err(Self::parse_error(status.as_u16(), text))
        }
    }

    fn parse_error(status: u16, text: String) -> ClientError {
        if let Ok(body) = serde_json::from_str::<ApiErrorBody>(&text) {
            ClientError::Api { status, body }
        } else {
            ClientError::Http { status, body: text }
        }
    }

    pub async fn list_registrations(
        &self,
        state: Option<RegistrationState>,
    ) -> Result<Vec<RegistrationRecord>, ClientError> {
        let url = format!("{}/api/v1/registrations", self.base_url);
        let mut req = self.client.get(&url);
        if let Some(s) = state {
            let state_str = match s {
                RegistrationState::Pending => "pending",
                RegistrationState::Authorized => "authorized",
                RegistrationState::Rejected => "rejected",
            };
            req = req.query(&[("state", state_str)]);
        }
        let resp = req.send().await?;
        self.parse_json_response(resp).await
    }

    pub async fn get_registration(
        &self,
        cluster_id: ClusterId,
    ) -> Result<RegistrationRecord, ClientError> {
        let records = self.list_registrations(None).await?;
        records
            .into_iter()
            .find(|r| r.cluster_id == cluster_id)
            .ok_or_else(|| ClientError::NotFound(format!("registration not found for cluster {cluster_id}")))
    }

    pub async fn approve_registration(
        &self,
        cluster_id: ClusterId,
        policy_id: Option<PolicyId>,
        idempotency_key: Option<String>,
        operator_id: String,
    ) -> Result<ApproveRegistrationResponse, ClientError> {
        let url = format!(
            "{}/api/v1/registrations/{}/approve",
            self.base_url, cluster_id
        );
        let body = ApproveRegistrationRequest {
            policy_id,
            idempotency_key,
            operator_id,
        };
        let resp = self.client.post(&url).json(&body).send().await?;
        self.parse_json_response(resp).await
    }

    pub async fn reject_registration(
        &self,
        cluster_id: ClusterId,
        reason: String,
        operator_id: String,
    ) -> Result<(), ClientError> {
        let url = format!(
            "{}/api/v1/registrations/{}/reject",
            self.base_url, cluster_id
        );
        let body = RejectRegistrationRequest {
            reason,
            operator_id,
        };
        let resp = self.client.post(&url).json(&body).send().await?;
        self.parse_empty_response(resp).await
    }

    pub async fn list_clusters(&self) -> Result<Vec<ClusterSummary>, ClientError> {
        let url = format!("{}/api/v1/clusters", self.base_url);
        let resp = self.client.get(&url).send().await?;
        self.parse_json_response(resp).await
    }

    pub async fn get_cluster(&self, cluster_id: ClusterId) -> Result<ClusterSummary, ClientError> {
        let url = format!("{}/api/v1/clusters/{}", self.base_url, cluster_id);
        let resp = self.client.get(&url).send().await?;
        self.parse_json_response(resp).await
    }

    pub async fn validate_policy_remote(
        &self,
        yaml: &str,
    ) -> Result<ValidatePolicyResponse, ClientError> {
        let url = format!("{}/api/v1/policies/validate", self.base_url);
        let body = ValidatePolicyRequest {
            policy_yaml: yaml.to_string(),
        };
        let resp = self.client.post(&url).json(&body).send().await?;
        self.parse_json_response(resp).await
    }

    pub async fn push_policy(
        &self,
        cluster_id: ClusterId,
        yaml: &str,
        idempotency_key: Option<String>,
        operator_id: String,
    ) -> Result<PushPolicyResponse, ClientError> {
        let url = format!("{}/api/v1/clusters/{}/policy", self.base_url, cluster_id);
        let body = PushPolicyRequest {
            policy_yaml: yaml.to_string(),
            idempotency_key,
            operator_id,
        };
        let resp = self.client.put(&url).json(&body).send().await?;
        self.parse_json_response(resp).await
    }

    pub async fn rotate_encryption_key(
        &self,
        cluster_id: ClusterId,
        new_pubkey: [u8; 32],
        idempotency_key: Option<String>,
        operator_id: String,
    ) -> Result<RotateEncryptionKeyResponse, ClientError> {
        let url = format!(
            "{}/api/v1/clusters/{}/rotate-encryption-key",
            self.base_url, cluster_id
        );
        let body = RotateEncryptionKeyRequest {
            new_encryption_public_key: new_pubkey,
            operator_id,
            idempotency_key,
        };
        let resp = self.client.post(&url).json(&body).send().await?;
        self.parse_json_response(resp).await
    }

    pub async fn list_audit_events(&self) -> Result<Vec<AuditEvent>, ClientError> {
        let url = format!("{}/api/v1/audit", self.base_url);
        let resp = self.client.get(&url).send().await?;
        self.parse_json_response(resp).await
    }
}
