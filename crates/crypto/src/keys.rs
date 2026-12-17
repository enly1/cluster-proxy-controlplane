use crate::error::CryptoError;
use common::KeyFingerprint;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use std::fmt;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::ZeroizeOnDrop;

fn verify_ed25519(pubkey: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
    let verifying_key = VerifyingKey::from_bytes(pubkey)
        .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed25519 public key: {e}")))?;
    let signature = Signature::from_slice(sig).map_err(|_| CryptoError::InvalidSignature)?;
    verifying_key
        .verify_strict(msg, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

#[derive(ZeroizeOnDrop)]
pub struct ClusterIdentityKeypair {
    signing_key: SigningKey,
}

impl ClusterIdentityKeypair {
    pub fn generate() -> Self {
        Self {
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn fingerprint(&self) -> KeyFingerprint {
        KeyFingerprint::from_public_bytes(&self.verifying_key_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key.sign(msg).to_bytes().to_vec()
    }

    pub fn verify_signature(pubkey: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        verify_ed25519(pubkey, msg, sig)
    }
}

impl fmt::Debug for ClusterIdentityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterIdentityKeypair")
            .field("fingerprint", &self.fingerprint())
            .field("secret_bytes", &"<redacted>")
            .finish()
    }
}

#[derive(ZeroizeOnDrop)]
pub struct ClusterEncryptionKeypair {
    secret: StaticSecret,
}

impl ClusterEncryptionKeypair {
    pub fn generate() -> Self {
        Self {
            secret: StaticSecret::random_from_rng(OsRng),
        }
    }

    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self {
            secret: StaticSecret::from(*secret),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.secret).to_bytes()
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    pub fn fingerprint(&self) -> KeyFingerprint {
        KeyFingerprint::from_public_bytes(&self.public_key_bytes())
    }
}

impl fmt::Debug for ClusterEncryptionKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterEncryptionKeypair")
            .field("fingerprint", &self.fingerprint())
            .field("secret_bytes", &"<redacted>")
            .finish()
    }
}

#[derive(ZeroizeOnDrop)]
pub struct ControlPlaneSigningKeypair {
    signing_key: SigningKey,
}

impl ControlPlaneSigningKeypair {
    pub fn generate() -> Self {
        Self {
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn fingerprint(&self) -> KeyFingerprint {
        KeyFingerprint::from_public_bytes(&self.verifying_key_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key.sign(msg).to_bytes().to_vec()
    }

    pub fn verify_signature(pubkey: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        verify_ed25519(pubkey, msg, sig)
    }
}

impl fmt::Debug for ControlPlaneSigningKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneSigningKeypair")
            .field("fingerprint", &self.fingerprint())
            .field("secret_bytes", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_identity_keypair_roundtrip_and_signing() {
        let kp = ClusterIdentityKeypair::generate();
        let restored = ClusterIdentityKeypair::from_bytes(&kp.secret_bytes());
        assert_eq!(kp.verifying_key_bytes(), restored.verifying_key_bytes());
        assert_eq!(kp.fingerprint(), restored.fingerprint());
        assert!(kp.fingerprint().0.starts_with("sha256:"));

        let msg = b"cluster-identity-challenge";
        let sig = kp.sign(msg);
        ClusterIdentityKeypair::verify_signature(&kp.verifying_key_bytes(), msg, &sig).unwrap();

        assert!(matches!(
            ClusterIdentityKeypair::verify_signature(&kp.verifying_key_bytes(), b"wrong", &sig),
            Err(CryptoError::InvalidSignature)
        ));

        let other = ClusterIdentityKeypair::generate();
        assert!(matches!(
            ClusterIdentityKeypair::verify_signature(&other.verifying_key_bytes(), msg, &sig),
            Err(CryptoError::InvalidSignature)
        ));
        assert!(matches!(
            ClusterIdentityKeypair::verify_signature(&kp.verifying_key_bytes(), msg, &[0u8; 10]),
            Err(CryptoError::InvalidSignature)
        ));

        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn cluster_encryption_keypair_roundtrip_and_debug() {
        let kp = ClusterEncryptionKeypair::generate();
        let restored = ClusterEncryptionKeypair::from_bytes(&kp.secret_bytes());
        assert_eq!(kp.public_key_bytes(), restored.public_key_bytes());
        assert_eq!(kp.fingerprint(), restored.fingerprint());
        assert!(kp.fingerprint().0.starts_with("sha256:"));

        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn control_plane_signing_keypair_roundtrip_and_signing() {
        let kp = ControlPlaneSigningKeypair::generate();
        let restored = ControlPlaneSigningKeypair::from_bytes(&kp.secret_bytes());
        assert_eq!(kp.verifying_key_bytes(), restored.verifying_key_bytes());

        let msg = b"envelope-metadata";
        let sig = kp.sign(msg);
        ControlPlaneSigningKeypair::verify_signature(&kp.verifying_key_bytes(), msg, &sig).unwrap();

        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<redacted>"));
    }
}
