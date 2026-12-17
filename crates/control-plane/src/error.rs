use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use common::{ApiErrorBody, ApiErrorCode};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ControlPlaneError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid policy: {message}")]
    InvalidPolicy {
        message: String,
        details: Vec<String>,
    },

    #[error("stale version: {0}")]
    StaleVersion(String),

    #[error("duplicate cluster key: {0}")]
    DuplicateClusterKey(String),

    #[error("rate limited: {0}")]
    RateLimited(String),

    #[error("service unavailable: {0}")]
    Unavailable(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl ControlPlaneError {
    pub fn code(&self) -> ApiErrorCode {
        match self {
            Self::Unauthorized(_) => ApiErrorCode::Unauthorized,
            Self::Forbidden(_) => ApiErrorCode::Forbidden,
            Self::NotFound(_) => ApiErrorCode::NotFound,
            Self::InvalidPolicy { .. } => ApiErrorCode::InvalidPolicy,
            Self::StaleVersion(_) => ApiErrorCode::StaleVersion,
            Self::DuplicateClusterKey(_) => ApiErrorCode::DuplicateClusterKey,
            Self::RateLimited(_) => ApiErrorCode::RateLimited,
            Self::Unavailable(_) => ApiErrorCode::Unavailable,
            Self::BadRequest(_) => ApiErrorCode::BadRequest,
            Self::Internal(_) => ApiErrorCode::Internal,
        }
    }

    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::InvalidPolicy { .. } => StatusCode::BAD_REQUEST,
            Self::StaleVersion(_) => StatusCode::CONFLICT,
            Self::DuplicateClusterKey(_) => StatusCode::CONFLICT,
            Self::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for ControlPlaneError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let code = self.code();
        let (message, details) = match self {
            Self::InvalidPolicy { message, details } => (message, details),
            other => (other.to_string(), Vec::new()),
        };

        let body = ApiErrorBody {
            code,
            message,
            details,
        };

        (status, Json(body)).into_response()
    }
}

impl From<rusqlite::Error> for ControlPlaneError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Internal(format!("database error: {err}"))
    }
}

impl From<serde_json::Error> for ControlPlaneError {
    fn from(err: serde_json::Error) -> Self {
        Self::Internal(format!("serialization error: {err}"))
    }
}

impl From<crypto::CryptoError> for ControlPlaneError {
    fn from(err: crypto::CryptoError) -> Self {
        Self::Internal(format!("cryptographic error: {err}"))
    }
}

impl From<policy::PolicyError> for ControlPlaneError {
    fn from(err: policy::PolicyError) -> Self {
        match err {
            policy::PolicyError::ParseError(e) => Self::InvalidPolicy {
                message: format!("failed to parse policy YAML: {e}"),
                details: Vec::new(),
            },
            policy::PolicyError::ValidationError(details) => Self::InvalidPolicy {
                message: "policy validation failed".to_string(),
                details,
            },
        }
    }
}
