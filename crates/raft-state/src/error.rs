use thiserror::Error;

#[derive(Debug, Error)]
pub enum RaftStateError {
    #[error("storage error: {0}")]
    Storage(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("not leader; current leader: {0:?}")]
    NotLeader(Option<u64>),

    #[error("config envelope rejected: {0}")]
    ConfigRejected(String),

    #[error("quota grant denied: {0}")]
    QuotaDenied(String),

    #[error("unexpected state machine response: {0}")]
    UnexpectedResponse(String),

    #[error("raft error: {0}")]
    Raft(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("unauthorized peer: {0}")]
    UnauthorizedPeer(u64),
}

impl From<redb::Error> for RaftStateError {
    fn from(err: redb::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<redb::DatabaseError> for RaftStateError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<redb::TransactionError> for RaftStateError {
    fn from(err: redb::TransactionError) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<redb::TableError> for RaftStateError {
    fn from(err: redb::TableError) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<redb::StorageError> for RaftStateError {
    fn from(err: redb::StorageError) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<redb::CommitError> for RaftStateError {
    fn from(err: redb::CommitError) -> Self {
        Self::Storage(err.to_string())
    }
}
