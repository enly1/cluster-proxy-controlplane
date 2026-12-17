use crate::ids::{ClusterId, ConfigVersion, KeyFingerprint, NodeId, PolicyId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationState {
    Pending,
    Authorized,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterClusterRequest {
    pub cluster_id: ClusterId,
    /// Ed25519 verifying key (32 bytes).
    pub identity_public_key: [u8; 32],
    /// X25519 public key (32 bytes).
    pub encryption_public_key: [u8; 32],
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    pub timestamp: DateTime<Utc>,
    /// Ed25519 signature over canonical registration payload proving possession of identity key.
    pub signature: Vec<u8>,
}

impl RegisterClusterRequest {
    pub fn canonical_signing_bytes(
        cluster_id: ClusterId,
        identity_public_key: &[u8; 32],
        encryption_public_key: &[u8; 32],
        timestamp: DateTime<Utc>,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(b"cp-register-v1:");
        out.extend_from_slice(cluster_id.0.as_bytes());
        out.extend_from_slice(identity_public_key);
        out.extend_from_slice(encryption_public_key);
        out.extend_from_slice(&timestamp.timestamp_nanos_opt().unwrap_or(0).to_be_bytes());
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterClusterResponse {
    pub cluster_id: ClusterId,
    pub state: RegistrationState,
    pub identity_fingerprint: KeyFingerprint,
    pub encryption_fingerprint: KeyFingerprint,
    /// Populated once the cluster is authorized so nodes can pin the control-plane key.
    pub control_plane_verifying_key: Option<[u8; 32]>,
    pub assigned_policy_id: Option<PolicyId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationRecord {
    pub cluster_id: ClusterId,
    pub state: RegistrationState,
    pub identity_public_key: [u8; 32],
    pub encryption_public_key: [u8; 32],
    pub identity_fingerprint: KeyFingerprint,
    pub encryption_fingerprint: KeyFingerprint,
    pub metadata: BTreeMap<String, String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub rejection_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveRegistrationRequest {
    pub policy_id: Option<PolicyId>,
    pub idempotency_key: Option<String>,
    pub operator_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveRegistrationResponse {
    pub cluster_id: ClusterId,
    pub state: RegistrationState,
    pub identity_fingerprint: KeyFingerprint,
    pub encryption_fingerprint: KeyFingerprint,
    pub control_plane_verifying_key: [u8; 32],
    pub assigned_policy_id: Option<PolicyId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectRegistrationRequest {
    pub reason: String,
    pub operator_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushPolicyRequest {
    pub policy_yaml: String,
    pub idempotency_key: Option<String>,
    pub operator_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushPolicyResponse {
    pub cluster_id: ClusterId,
    pub policy_id: PolicyId,
    pub config_version: ConfigVersion,
    pub policy_digest: String,
    pub test_upstream_base_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatePolicyRequest {
    pub policy_yaml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatePolicyResponse {
    pub valid: bool,
    pub policy_id: Option<PolicyId>,
    pub policy_digest: Option<String>,
    #[serde(default)]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateEncryptionKeyRequest {
    pub new_encryption_public_key: [u8; 32],
    pub operator_id: String,
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateEncryptionKeyResponse {
    pub cluster_id: ClusterId,
    pub old_fingerprint: KeyFingerprint,
    pub new_fingerprint: KeyFingerprint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatusReport {
    pub node_id: NodeId,
    pub applied_version: ConfigVersion,
    pub config_digest: Option<String>,
    pub healthy: bool,
    pub raft_leader: bool,
    pub reported_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSummary {
    pub cluster_id: ClusterId,
    pub state: RegistrationState,
    pub identity_fingerprint: KeyFingerprint,
    pub encryption_fingerprint: KeyFingerprint,
    pub assigned_policy_id: Option<PolicyId>,
    pub desired_version: ConfigVersion,
    pub applied_version: ConfigVersion,
    pub policy_digest: Option<String>,
    pub last_status: Option<ClusterStatusReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub cluster_id: Option<ClusterId>,
    pub key_fingerprint: Option<KeyFingerprint>,
    pub policy_version: Option<ConfigVersion>,
    pub outcome: String,
    pub details: Option<String>,
}
