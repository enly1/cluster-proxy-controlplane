use chrono::{DateTime, Utc};
use common::{ClusterId, ConfigVersion, FencingEpoch, GrantId, NodeId, SignedConfigEnvelope};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClusterCommand {
    CommitConfigEnvelope(SignedConfigEnvelope),
    MarkConfigApplied {
        node_id: NodeId,
        version: ConfigVersion,
    },
    IssueQuotaGrant {
        scope: String,
        node_id: NodeId,
        amount: u64,
        grant_id: GrantId,
        epoch: FencingEpoch,
        expires_at: DateTime<Utc>,
        config_version: ConfigVersion,
    },
    ExpireQuotaGrants {
        now: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaGrant {
    pub grant_id: GrantId,
    pub scope: String,
    pub node_id: NodeId,
    pub amount: u64,
    pub epoch: FencingEpoch,
    pub expires_at: DateTime<Utc>,
    pub config_version: ConfigVersion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClusterResponse {
    Ok,
    ConfigCommitted(ConfigVersion),
    ConfigRejected(String),
    QuotaGranted(QuotaGrant),
    QuotaDenied(String),
}

/// Replicated Raft state persisted in snapshots. Never contains private keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedState {
    pub cluster_id: Option<ClusterId>,
    pub membership_epoch: u64,
    pub latest_envelope: Option<SignedConfigEnvelope>,
    pub highest_accepted_version: ConfigVersion,
    pub highest_applied_version: BTreeMap<NodeId, ConfigVersion>,
    pub active_grants: BTreeMap<GrantId, QuotaGrant>,
    pub issued_grant_ids: BTreeSet<GrantId>,
}

impl Default for ReplicatedState {
    fn default() -> Self {
        Self {
            cluster_id: None,
            membership_epoch: 0,
            latest_envelope: None,
            highest_accepted_version: ConfigVersion::ZERO,
            highest_applied_version: BTreeMap::new(),
            active_grants: BTreeMap::new(),
            issued_grant_ids: BTreeSet::new(),
        }
    }
}

impl ReplicatedState {
    /// Apply a committed [`ClusterCommand`] deterministically to the replicated state.
    pub fn apply(&mut self, cmd: ClusterCommand) -> ClusterResponse {
        match cmd {
            ClusterCommand::CommitConfigEnvelope(envelope) => {
                let version = envelope.metadata.config_version;
                if version <= self.highest_accepted_version {
                    return ClusterResponse::ConfigRejected(format!(
                        "stale config version {}: highest accepted is {}",
                        version, self.highest_accepted_version
                    ));
                }
                if self.cluster_id.is_none() {
                    self.cluster_id = Some(envelope.metadata.cluster_id);
                }
                self.highest_accepted_version = version;
                self.latest_envelope = Some(envelope);
                ClusterResponse::ConfigCommitted(version)
            }
            ClusterCommand::MarkConfigApplied { node_id, version } => {
                self.highest_applied_version
                    .entry(node_id)
                    .and_modify(|existing| {
                        if version > *existing {
                            *existing = version;
                        }
                    })
                    .or_insert(version);
                ClusterResponse::Ok
            }
            ClusterCommand::IssueQuotaGrant {
                scope,
                node_id,
                amount,
                grant_id,
                epoch,
                expires_at,
                config_version,
            } => {
                if self.issued_grant_ids.contains(&grant_id) {
                    return ClusterResponse::QuotaDenied(format!(
                        "duplicate grant_id {}",
                        grant_id
                    ));
                }
                if config_version < self.highest_accepted_version {
                    return ClusterResponse::QuotaDenied(format!(
                        "stale config_version {}: highest accepted is {}",
                        config_version, self.highest_accepted_version
                    ));
                }

                let grant = QuotaGrant {
                    grant_id,
                    scope,
                    node_id,
                    amount,
                    epoch,
                    expires_at,
                    config_version,
                };
                self.issued_grant_ids.insert(grant_id);
                self.active_grants.insert(grant_id, grant.clone());
                ClusterResponse::QuotaGranted(grant)
            }
            ClusterCommand::ExpireQuotaGrants { now } => {
                self.active_grants.retain(|_, grant| grant.expires_at > now);
                ClusterResponse::Ok
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use common::{EncryptedBundle, PolicyId, SignedConfigMetadata, AAD_VERSION, ENVELOPE_SCHEMA_VERSION};

    fn test_envelope(cluster_id: ClusterId, version: u64) -> SignedConfigEnvelope {
        let now = Utc::now();
        let bundle = EncryptedBundle {
            ephemeral_pubkey: [1u8; 32],
            nonce: [2u8; 12],
            ciphertext: vec![1, 2, 3, 4],
            aad_version: AAD_VERSION,
        };
        SignedConfigEnvelope {
            metadata: SignedConfigMetadata {
                schema_version: ENVELOPE_SCHEMA_VERSION,
                cluster_id,
                policy_id: PolicyId::from("default"),
                config_version: ConfigVersion(version),
                issued_at: now,
                expires_at: now + Duration::hours(1),
                ciphertext_digest: bundle.ciphertext_digest(),
            },
            encrypted_bundle: bundle,
            signature: vec![0xaa; 64],
        }
    }

    #[test]
    fn commit_config_enforces_monotonic_versions() {
        let mut state = ReplicatedState::default();
        let cluster_id = ClusterId::new();

        let resp1 = state.apply(ClusterCommand::CommitConfigEnvelope(test_envelope(cluster_id, 1)));
        assert_eq!(resp1, ClusterResponse::ConfigCommitted(ConfigVersion(1)));
        assert_eq!(state.highest_accepted_version, ConfigVersion(1));
        assert_eq!(state.cluster_id, Some(cluster_id));

        // Equal version must be rejected
        let resp_dup = state.apply(ClusterCommand::CommitConfigEnvelope(test_envelope(cluster_id, 1)));
        assert!(matches!(resp_dup, ClusterResponse::ConfigRejected(_)));

        // Lower version must be rejected
        let resp_zero = state.apply(ClusterCommand::CommitConfigEnvelope(test_envelope(cluster_id, 0)));
        assert!(matches!(resp_zero, ClusterResponse::ConfigRejected(_)));

        // Higher version succeeds
        let resp2 = state.apply(ClusterCommand::CommitConfigEnvelope(test_envelope(cluster_id, 5)));
        assert_eq!(resp2, ClusterResponse::ConfigCommitted(ConfigVersion(5)));
        assert_eq!(state.highest_accepted_version, ConfigVersion(5));
    }

    #[test]
    fn quota_grant_prevents_double_issue_and_stale_config_and_expires() {
        let mut state = ReplicatedState::default();
        let cluster_id = ClusterId::new();
        state.apply(ClusterCommand::CommitConfigEnvelope(test_envelope(cluster_id, 2)));

        let grant_id = GrantId::new();
        let now = Utc::now();

        // Stale config_version (< 2) rejected
        let stale = state.apply(ClusterCommand::IssueQuotaGrant {
            scope: "api".to_string(),
            node_id: NodeId(1),
            amount: 100,
            grant_id,
            epoch: FencingEpoch(1),
            expires_at: now + Duration::seconds(60),
            config_version: ConfigVersion(1),
        });
        assert!(matches!(stale, ClusterResponse::QuotaDenied(_)));

        // Valid grant succeeds
        let ok = state.apply(ClusterCommand::IssueQuotaGrant {
            scope: "api".to_string(),
            node_id: NodeId(1),
            amount: 100,
            grant_id,
            epoch: FencingEpoch(1),
            expires_at: now + Duration::seconds(60),
            config_version: ConfigVersion(2),
        });
        assert!(matches!(ok, ClusterResponse::QuotaGranted(_)));
        assert!(state.active_grants.contains_key(&grant_id));

        // Double-issue with same GrantId rejected
        let dup = state.apply(ClusterCommand::IssueQuotaGrant {
            scope: "api".to_string(),
            node_id: NodeId(1),
            amount: 100,
            grant_id,
            epoch: FencingEpoch(1),
            expires_at: now + Duration::seconds(60),
            config_version: ConfigVersion(2),
        });
        assert!(matches!(dup, ClusterResponse::QuotaDenied(_)));

        // Expire at now + 60s removes the grant (expires_at <= now)
        let exp = state.apply(ClusterCommand::ExpireQuotaGrants {
            now: now + Duration::seconds(60),
        });
        assert_eq!(exp, ClusterResponse::Ok);
        assert!(state.active_grants.is_empty());
        // GrantId remains in issued_grant_ids so it still cannot be re-issued
        assert!(state.issued_grant_ids.contains(&grant_id));
    }
}
