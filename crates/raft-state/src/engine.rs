use crate::error::RaftStateError;
use crate::network::{
    spawn_rpc_server, KnownMemberVerifier, PeerVerifier, TcpRaftNetworkFactory,
};
use crate::state_machine::{ClusterCommand, ClusterResponse, QuotaGrant, ReplicatedState};
use crate::storage::{RedbRaftStorage, TypeConfig};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use common::{ConfigVersion, FencingEpoch, GrantId, NodeId, SignedConfigEnvelope};
use openraft::error::{ClientWriteError, RaftError};
use openraft::storage::Adaptor;
use openraft::{BasicNode, Config, Raft, ServerState};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use tokio::net::TcpListener;

#[async_trait]
pub trait ConsensusEngine: Send + Sync {
    fn is_leader(&self) -> bool;
    fn current_leader(&self) -> Option<NodeId>;
    async fn propose_config(
        &self,
        envelope: SignedConfigEnvelope,
    ) -> Result<ConfigVersion, RaftStateError>;
    async fn mark_applied(&self, version: ConfigVersion) -> Result<(), RaftStateError>;
    async fn request_quota_grant(
        &self,
        scope: String,
        amount: u64,
        ttl_secs: u64,
        config_version: ConfigVersion,
    ) -> Result<QuotaGrant, RaftStateError>;
    async fn reclaim_expired_grants(&self) -> Result<(), RaftStateError>;
    fn state_snapshot(&self) -> ReplicatedState;
    async fn initialize_cluster(
        &self,
        members: BTreeMap<u64, BasicNode>,
    ) -> Result<(), RaftStateError>;
    async fn add_learner(&self, node_id: u64, addr: String) -> Result<(), RaftStateError>;
    async fn change_membership(&self, members: BTreeSet<u64>) -> Result<(), RaftStateError>;
}

/// Returns an `openraft::Config` tuned for container/LAN deployments, avoiding
/// spurious 50ms heartbeat timeouts under VM or disk-fsync jitter.
pub fn default_raft_config() -> Config {
    Config {
        heartbeat_interval: 250,
        election_timeout_min: 1000,
        election_timeout_max: 2000,
        ..Default::default()
    }
}

pub struct OpenRaftEngine {
    node_id: NodeId,
    raft: Raft<TypeConfig>,
    shared_state: Arc<RwLock<ReplicatedState>>,
    listen_addr: SocketAddr,
    rpc_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl OpenRaftEngine {
    /// Start an `OpenRaftEngine` with the default [`KnownMemberVerifier`].
    pub async fn start(
        node_id: u64,
        listen_addr: &str,
        db_path: impl AsRef<Path>,
        config: Config,
    ) -> Result<Self, RaftStateError> {
        Self::start_with_verifier(
            node_id,
            listen_addr,
            db_path,
            config,
            Arc::new(KnownMemberVerifier),
        )
        .await
    }

    /// Start an `OpenRaftEngine` with a custom [`PeerVerifier`] hook.
    pub async fn start_with_verifier(
        node_id: u64,
        listen_addr: &str,
        db_path: impl AsRef<Path>,
        config: Config,
        verifier: Arc<dyn PeerVerifier>,
    ) -> Result<Self, RaftStateError> {
        let validated_config = Arc::new(
            config
                .validate()
                .map_err(|e| RaftStateError::Raft(e.to_string()))?,
        );
        let storage = RedbRaftStorage::open(db_path)?;
        let shared_state = storage.shared_state();
        let (log_store, state_machine) = Adaptor::new(storage);
        let network = TcpRaftNetworkFactory::new(node_id);

        let raft = Raft::new(node_id, validated_config, network, log_store, state_machine)
            .await
            .map_err(|e| RaftStateError::Raft(e.to_string()))?;

        let listener = TcpListener::bind(listen_addr).await?;
        let bound_addr = listener.local_addr()?;
        let rpc_task = spawn_rpc_server(listener, raft.clone(), verifier);

        Ok(Self {
            node_id: NodeId(node_id),
            raft,
            shared_state,
            listen_addr: bound_addr,
            rpc_task: Mutex::new(Some(rpc_task)),
        })
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn raft(&self) -> &Raft<TypeConfig> {
        &self.raft
    }

    pub async fn shutdown(&self) -> Result<(), RaftStateError> {
        if let Some(handle) = self.rpc_task.lock().expect("rpc_task lock poisoned").take() {
            handle.abort();
        }
        self.raft
            .shutdown()
            .await
            .map_err(|e| RaftStateError::Raft(e.to_string()))?;
        Ok(())
    }

    async fn client_write(&self, cmd: ClusterCommand) -> Result<ClusterResponse, RaftStateError> {
        match self.raft.client_write(cmd).await {
            Ok(resp) => Ok(resp.data),
            Err(RaftError::APIError(ClientWriteError::ForwardToLeader(fwd))) => {
                Err(RaftStateError::NotLeader(fwd.leader_id))
            }
            Err(err) => Err(RaftStateError::Raft(err.to_string())),
        }
    }
}

impl Drop for OpenRaftEngine {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.rpc_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

#[async_trait]
impl ConsensusEngine for OpenRaftEngine {
    fn is_leader(&self) -> bool {
        let metrics = self.raft.metrics().borrow().clone();
        metrics.state == ServerState::Leader && metrics.current_leader == Some(self.node_id.0)
    }

    fn current_leader(&self) -> Option<NodeId> {
        self.raft.metrics().borrow().current_leader.map(NodeId)
    }

    async fn propose_config(
        &self,
        envelope: SignedConfigEnvelope,
    ) -> Result<ConfigVersion, RaftStateError> {
        match self
            .client_write(ClusterCommand::CommitConfigEnvelope(envelope))
            .await?
        {
            ClusterResponse::ConfigCommitted(version) => Ok(version),
            ClusterResponse::ConfigRejected(reason) => Err(RaftStateError::ConfigRejected(reason)),
            other => Err(RaftStateError::UnexpectedResponse(format!("{:?}", other))),
        }
    }

    async fn mark_applied(&self, version: ConfigVersion) -> Result<(), RaftStateError> {
        match self
            .client_write(ClusterCommand::MarkConfigApplied {
                node_id: self.node_id,
                version,
            })
            .await?
        {
            ClusterResponse::Ok => Ok(()),
            other => Err(RaftStateError::UnexpectedResponse(format!("{:?}", other))),
        }
    }

    async fn request_quota_grant(
        &self,
        scope: String,
        amount: u64,
        ttl_secs: u64,
        config_version: ConfigVersion,
    ) -> Result<QuotaGrant, RaftStateError> {
        let term = self.raft.metrics().borrow().current_term;
        let expires_at = Utc::now() + Duration::seconds(ttl_secs as i64);
        let cmd = ClusterCommand::IssueQuotaGrant {
            scope,
            node_id: self.node_id,
            amount,
            grant_id: GrantId::new(),
            epoch: FencingEpoch(term),
            expires_at,
            config_version,
        };

        match self.client_write(cmd).await? {
            ClusterResponse::QuotaGranted(grant) => Ok(grant),
            ClusterResponse::QuotaDenied(reason) => Err(RaftStateError::QuotaDenied(reason)),
            other => Err(RaftStateError::UnexpectedResponse(format!("{:?}", other))),
        }
    }

    async fn reclaim_expired_grants(&self) -> Result<(), RaftStateError> {
        match self
            .client_write(ClusterCommand::ExpireQuotaGrants { now: Utc::now() })
            .await?
        {
            ClusterResponse::Ok => Ok(()),
            other => Err(RaftStateError::UnexpectedResponse(format!("{:?}", other))),
        }
    }

    fn state_snapshot(&self) -> ReplicatedState {
        self.shared_state
            .read()
            .expect("replicated_state lock poisoned")
            .clone()
    }

    async fn initialize_cluster(
        &self,
        members: BTreeMap<u64, BasicNode>,
    ) -> Result<(), RaftStateError> {
        self.raft
            .initialize(members)
            .await
            .map_err(|e| RaftStateError::Raft(e.to_string()))
    }

    async fn add_learner(&self, node_id: u64, addr: String) -> Result<(), RaftStateError> {
        self.raft
            .add_learner(node_id, BasicNode { addr }, true)
            .await
            .map_err(|e| RaftStateError::Raft(e.to_string()))?;
        Ok(())
    }

    async fn change_membership(&self, members: BTreeSet<u64>) -> Result<(), RaftStateError> {
        self.raft
            .change_membership(members, false)
            .await
            .map_err(|e| RaftStateError::Raft(e.to_string()))?;
        Ok(())
    }
}
