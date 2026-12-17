use thiserror::Error;

/// Errors returned when parsing or validating a declarative policy specification.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Failed to deserialize the YAML input into a policy specification.
    #[error("failed to parse policy YAML: {0}")]
    ParseError(#[from] serde_yaml::Error),

    /// One or more semantic validation checks failed.
    #[error("policy validation failed: {}", .0.join("; "))]
    ValidationError(Vec<String>),
}
