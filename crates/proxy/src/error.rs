use common::ConfigVersion;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::CryptoError),

    #[error("policy error: {0}")]
    Policy(#[from] policy::PolicyError),

    #[error("common error: {0}")]
    Common(#[from] common::CommonError),

    #[error("raft state error: {0}")]
    Raft(#[from] raft_state::RaftStateError),

    #[error("rate limit error: {0}")]
    RateLimit(#[from] rate_limit::RateLimitError),

    #[error("http client error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("listener bind failed on {addr}: {source}")]
    ListenerBind {
        addr: String,
        #[source]
        source: std::io::Error,
    },

    #[error("policy id mismatch: envelope={envelope}, spec={spec}")]
    PolicyIdMismatch { envelope: String, spec: String },

    #[error("stale config version {actual}: active is {active}")]
    StaleVersion {
        active: ConfigVersion,
        actual: ConfigVersion,
    },

    #[error("control plane error ({status}): {message}")]
    ControlPlane { status: u16, message: String },

    #[error("cluster registration rejected")]
    RegistrationRejected,

    #[error("tls configuration error: {0}")]
    Tls(String),
}
