use crate::schema::PolicySpec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A validated, normalized policy specification with deterministic serialization and digesting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalPolicy {
    spec: PolicySpec,
}

impl CanonicalPolicy {
    /// Normalizes a validated `PolicySpec` into its canonical representation.
    pub fn new(mut spec: PolicySpec) -> Self {
        for route in &mut spec.routes {
            for method in &mut route.match_rule.methods {
                *method = method.trim().to_ascii_uppercase();
            }
        }
        Self { spec }
    }

    /// Returns a reference to the underlying normalized `PolicySpec`.
    pub fn spec(&self) -> &PolicySpec {
        &self.spec
    }

    /// Consumes the wrapper and returns the underlying normalized `PolicySpec`.
    pub fn into_spec(self) -> PolicySpec {
        self.spec
    }

    /// Serializes the canonical policy to deterministic compact JSON bytes.
    pub fn canonical_json(&self) -> Vec<u8> {
        serde_json::to_vec(&self.spec).expect("PolicySpec serialization to JSON is infallible")
    }

    /// Computes the lowercase SHA-256 hex digest of `canonical_json()`.
    pub fn digest_hex(&self) -> String {
        let json = self.canonical_json();
        let digest = Sha256::digest(&json);
        hex::encode(digest)
    }
}
