use crate::error::RaftStateError;
use crate::storage::TypeConfig;
use openraft::error::{
    InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError, Unreachable,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{BasicNode, Raft};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RaftRpcEnvelope {
    pub sender_id: u64,
    pub request: RaftRpcRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RaftRpcRequest {
    AppendEntries(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<u64>),
    InstallSnapshot(InstallSnapshotRequest<TypeConfig>),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum RaftRpcResponse {
    AppendEntries(Result<AppendEntriesResponse<u64>, RaftError<u64>>),
    Vote(Result<VoteResponse<u64>, RaftError<u64>>),
    InstallSnapshot(
        Result<InstallSnapshotResponse<u64>, RaftError<u64, InstallSnapshotError>>,
    ),
    Rejected(String),
}

/// Hook for verifying whether an incoming Raft RPC sender is authorized to participate.
pub trait PeerVerifier: Send + Sync + 'static {
    fn is_peer_allowed(&self, sender_id: u64, raft: &Raft<TypeConfig>) -> bool;
}

/// Default verifier allowing committed/known members (voters or learners) once membership exists.
#[derive(Debug, Default, Clone, Copy)]
pub struct KnownMemberVerifier;

impl PeerVerifier for KnownMemberVerifier {
    fn is_peer_allowed(&self, sender_id: u64, raft: &Raft<TypeConfig>) -> bool {
        let metrics = raft.metrics().borrow().clone();
        let membership = metrics.membership_config.membership();
        // Allow initial bootstrap/learner join before any membership has been installed.
        if membership.nodes().next().is_none() {
            return true;
        }
        membership.get_node(&sender_id).is_some()
    }
}

async fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let len = payload.len() as u32;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame size {} exceeds maximum {}", len, MAX_FRAME_BYTES),
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Handle a single incoming RPC envelope against `raft` with peer-ID verification.
pub async fn handle_rpc_envelope(
    raft: &Raft<TypeConfig>,
    verifier: &dyn PeerVerifier,
    envelope: RaftRpcEnvelope,
) -> RaftRpcResponse {
    if !verifier.is_peer_allowed(envelope.sender_id, raft) {
        tracing::warn!(
            sender_id = envelope.sender_id,
            "rejected Raft RPC from unknown/uncommitted peer"
        );
        return RaftRpcResponse::Rejected(format!("unauthorized peer {}", envelope.sender_id));
    }

    match envelope.request {
        RaftRpcRequest::AppendEntries(req) => {
            RaftRpcResponse::AppendEntries(raft.append_entries(req).await)
        }
        RaftRpcRequest::Vote(req) => RaftRpcResponse::Vote(raft.vote(req).await),
        RaftRpcRequest::InstallSnapshot(req) => {
            RaftRpcResponse::InstallSnapshot(raft.install_snapshot(req).await)
        }
    }
}

/// Spawn a TCP server task that accepts Raft RPCs and dispatches them to `raft`.
pub fn spawn_rpc_server(
    listener: TcpListener,
    raft: Raft<TypeConfig>,
    verifier: Arc<dyn PeerVerifier>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let (mut stream, _peer_addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::debug!(error = %err, "Raft RPC listener accept error");
                    break;
                }
            };

            let raft = raft.clone();
            let verifier = Arc::clone(&verifier);
            tokio::spawn(async move {
                loop {
                    let frame = match read_frame(&mut stream).await {
                        Ok(f) => f,
                        Err(_) => break,
                    };

                    let response = match serde_json::from_slice::<RaftRpcEnvelope>(&frame) {
                        Ok(envelope) => handle_rpc_envelope(&raft, verifier.as_ref(), envelope).await,
                        Err(err) => {
                            RaftRpcResponse::Rejected(format!("malformed RPC envelope: {}", err))
                        }
                    };

                    let Ok(resp_bytes) = serde_json::to_vec(&response) else {
                        break;
                    };
                    if write_frame(&mut stream, &resp_bytes).await.is_err() {
                        break;
                    }
                }
            });
        }
    })
}

#[derive(Debug, Clone)]
pub struct TcpRaftNetworkFactory {
    self_node_id: u64,
}

impl TcpRaftNetworkFactory {
    pub fn new(self_node_id: u64) -> Self {
        Self { self_node_id }
    }
}

impl RaftNetworkFactory<TypeConfig> for TcpRaftNetworkFactory {
    type Network = TcpRaftNetwork;

    async fn new_client(&mut self, target: u64, node: &BasicNode) -> Self::Network {
        TcpRaftNetwork {
            self_node_id: self.self_node_id,
            target,
            addr: node.addr.clone(),
        }
    }
}

pub struct TcpRaftNetwork {
    self_node_id: u64,
    target: u64,
    addr: String,
}

impl TcpRaftNetwork {
    async fn send_rpc<E>(
        &self,
        request: RaftRpcRequest,
    ) -> Result<RaftRpcResponse, RPCError<u64, BasicNode, E>>
    where
        E: std::error::Error,
    {
        let mut stream = TcpStream::connect(&self.addr)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;

        let envelope = RaftRpcEnvelope {
            sender_id: self.self_node_id,
            request,
        };
        let bytes = serde_json::to_vec(&envelope)
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))?;
        write_frame(&mut stream, &bytes)
            .await
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))?;

        let resp_bytes = read_frame(&mut stream)
            .await
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))?;
        let resp: RaftRpcResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))?;

        Ok(resp)
    }
}

impl RaftNetwork<TypeConfig> for TcpRaftNetwork {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        match self.send_rpc(RaftRpcRequest::AppendEntries(rpc)).await? {
            RaftRpcResponse::AppendEntries(res) => {
                res.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
            }
            RaftRpcResponse::Rejected(msg) => {
                let err = RaftStateError::UnauthorizedPeer(self.target);
                tracing::warn!(target = self.target, reason = %msg, "AppendEntries rejected");
                Err(RPCError::Network(NetworkError::new(&err)))
            }
            _ => {
                let err = RaftStateError::Network("unexpected RPC response variant".to_string());
                Err(RPCError::Network(NetworkError::new(&err)))
            }
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, BasicNode, RaftError<u64, InstallSnapshotError>>,
    > {
        match self.send_rpc(RaftRpcRequest::InstallSnapshot(rpc)).await? {
            RaftRpcResponse::InstallSnapshot(res) => {
                res.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
            }
            RaftRpcResponse::Rejected(msg) => {
                let err = RaftStateError::UnauthorizedPeer(self.target);
                tracing::warn!(target = self.target, reason = %msg, "InstallSnapshot rejected");
                Err(RPCError::Network(NetworkError::new(&err)))
            }
            _ => {
                let err = RaftStateError::Network("unexpected RPC response variant".to_string());
                Err(RPCError::Network(NetworkError::new(&err)))
            }
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        match self.send_rpc(RaftRpcRequest::Vote(rpc)).await? {
            RaftRpcResponse::Vote(res) => {
                res.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
            }
            RaftRpcResponse::Rejected(msg) => {
                let err = RaftStateError::UnauthorizedPeer(self.target);
                tracing::warn!(target = self.target, reason = %msg, "Vote rejected");
                Err(RPCError::Network(NetworkError::new(&err)))
            }
            _ => {
                let err = RaftStateError::Network("unexpected RPC response variant".to_string());
                Err(RPCError::Network(NetworkError::new(&err)))
            }
        }
    }
}
