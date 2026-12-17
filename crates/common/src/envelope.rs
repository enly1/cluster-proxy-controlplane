use crate::ids::{ClusterId, ConfigVersion, PolicyId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ENVELOPE_SCHEMA_VERSION: u32 = 1;
pub const AAD_VERSION: u32 = 1;

/// Hybrid-encrypted payload produced for a specific cluster's X25519 public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBundle {
    pub ephemeral_pubkey: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub aad_version: u32,
}

impl EncryptedBundle {
    pub fn ciphertext_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.aad_version.to_be_bytes());
        hasher.update(self.ephemeral_pubkey);
        hasher.update(self.nonce);
        hasher.update(&(self.ciphertext.len() as u64).to_be_bytes());
        hasher.update(&self.ciphertext);
        hasher.finalize().into()
    }
}

/// Authenticated metadata covered by the control-plane Ed25519 signature and AEAD AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedConfigMetadata {
    pub schema_version: u32,
    pub cluster_id: ClusterId,
    pub policy_id: PolicyId,
    pub config_version: ConfigVersion,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub ciphertext_digest: [u8; 32],
}

impl SignedConfigMetadata {
    /// Deterministic canonical byte encoding for signing and AEAD AAD binding.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(b"cp-config-envelope-v1:");
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        out.extend_from_slice(self.cluster_id.0.as_bytes());
        let policy_bytes = self.policy_id.0.as_bytes();
        out.extend_from_slice(&(policy_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(policy_bytes);
        out.extend_from_slice(&self.config_version.0.to_be_bytes());
        out.extend_from_slice(&self.issued_at.timestamp_nanos_opt().unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&self.expires_at.timestamp_nanos_opt().unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&self.ciphertext_digest);
        out
    }
}

/// Complete signed and encrypted configuration envelope distributed via Raft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedConfigEnvelope {
    pub metadata: SignedConfigMetadata,
    pub encrypted_bundle: EncryptedBundle,
    pub signature: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn canonical_bytes_are_deterministic() {
        let now = Utc::now();
        let bundle = EncryptedBundle {
            ephemeral_pubkey: [1u8; 32],
            nonce: [2u8; 12],
            ciphertext: vec![3, 4, 5],
            aad_version: AAD_VERSION,
        };
        let meta = SignedConfigMetadata {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            cluster_id: ClusterId::new(),
            policy_id: PolicyId::from("prod-edge"),
            config_version: ConfigVersion(7),
            issued_at: now,
            expires_at: now + Duration::hours(1),
            ciphertext_digest: bundle.ciphertext_digest(),
        };
        assert_eq!(meta.canonical_bytes(), meta.canonical_bytes());

        let mut meta2 = meta.clone();
        meta2.config_version = ConfigVersion(8);
        assert_ne!(meta.canonical_bytes(), meta2.canonical_bytes());
    }

    #[test]
    fn envelope_json_roundtrip() {
        let now = Utc::now();
        let bundle = EncryptedBundle {
            ephemeral_pubkey: [9u8; 32],
            nonce: [8u8; 12],
            ciphertext: vec![10, 20, 30, 40],
            aad_version: AAD_VERSION,
        };
        let env = SignedConfigEnvelope {
            metadata: SignedConfigMetadata {
                schema_version: ENVELOPE_SCHEMA_VERSION,
                cluster_id: ClusterId::new(),
                policy_id: PolicyId::from("default"),
                config_version: ConfigVersion(1),
                issued_at: now,
                expires_at: now + Duration::minutes(30),
                ciphertext_digest: bundle.ciphertext_digest(),
            },
            encrypted_bundle: bundle,
            signature: vec![0xaa; 64],
        };
        let json = serde_json::to_string(&env).unwrap();
        let decoded: SignedConfigEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(env, decoded);
    }
}
