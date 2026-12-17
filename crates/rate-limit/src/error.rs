use common::{FencingEpoch, GrantId};
use thiserror::Error;

/// Errors produced by rate-limit configuration or quota management.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RateLimitError {
    #[error("unknown rate-limit scope: {0}")]
    UnknownScope(String),

    #[error("invalid rate-limit specification: {0}")]
    InvalidSpec(String),

    #[error("stale fencing epoch for scope {scope}: received {received}, current {current}")]
    StaleEpoch {
        scope: String,
        received: FencingEpoch,
        current: FencingEpoch,
    },

    #[error("duplicate quota grant {grant_id} for scope {scope}")]
    DuplicateGrant { scope: String, grant_id: GrantId },
}
