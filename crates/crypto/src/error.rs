use chrono::{DateTime, Utc};
use common::{ClusterId, ConfigVersion};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("signature verification failed")]
    InvalidSignature,

    #[error("encryption failed")]
    EncryptionFailed,

    #[error("decryption failed")]
    DecryptionFailed,

    #[error("key derivation failed")]
    KeyDerivationFailed,

    #[error("unsupported envelope schema version: expected {expected}, got {actual}")]
    UnsupportedSchemaVersion { expected: u32, actual: u32 },

    #[error("unsupported AAD version: expected {expected}, got {actual}")]
    UnsupportedAadVersion { expected: u32, actual: u32 },

    #[error("cluster id mismatch: expected {expected}, got {actual}")]
    ClusterIdMismatch {
        expected: ClusterId,
        actual: ClusterId,
    },

    #[error("config envelope expired at {expires_at} (now: {now})")]
    EnvelopeExpired {
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    },

    #[error("stale config version: {actual} <= {min_exclusive}")]
    StaleConfigVersion {
        min_exclusive: ConfigVersion,
        actual: ConfigVersion,
    },

    #[error("ciphertext digest mismatch")]
    CiphertextDigestMismatch,
}
