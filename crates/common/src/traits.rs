use crate::error::CommonError;
use crate::ids::{ClusterId, NodeId};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEndpoint {
    pub node_id: NodeId,
    pub raft_addr: String,
    pub cluster_id: ClusterId,
}

#[async_trait]
pub trait PeerDiscovery: Send + Sync {
    async fn discover_peers(&self) -> Result<Vec<PeerEndpoint>, CommonError>;
}

#[derive(Debug, Clone)]
pub struct StaticPeerDiscovery {
    peers: Vec<PeerEndpoint>,
}

impl StaticPeerDiscovery {
    pub fn new(peers: Vec<PeerEndpoint>) -> Self {
        Self { peers }
    }
}

#[async_trait]
impl PeerDiscovery for StaticPeerDiscovery {
    async fn discover_peers(&self) -> Result<Vec<PeerEndpoint>, CommonError> {
        Ok(self.peers.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredClusterKeys {
    pub cluster_id: ClusterId,
    pub identity_secret_bytes: [u8; 32],
    pub encryption_secret_bytes: [u8; 32],
}

#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn load_cluster_keys(&self) -> Result<Option<StoredClusterKeys>, CommonError>;
    async fn save_cluster_keys(&self, keys: &StoredClusterKeys) -> Result<(), CommonError>;
    async fn load_control_plane_verifying_key(&self) -> Result<Option<[u8; 32]>, CommonError>;
    async fn save_control_plane_verifying_key(&self, key: &[u8; 32]) -> Result<(), CommonError>;
}
