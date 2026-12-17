use crate::error::CryptoError;
use crate::keys::ControlPlaneSigningKeypair;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Utc};
use common::{
    AAD_VERSION, ClusterId, ConfigVersion, ENVELOPE_SCHEMA_VERSION, EncryptedBundle, PolicyId,
    SignedConfigEnvelope, SignedConfigMetadata,
};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

const HKDF_INFO: &[u8] = b"cp-config-envelope-v1-aead-key";

fn derive_aead_key(
    ephemeral_pubkey: &[u8; 32],
    shared_secret: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(ephemeral_pubkey), shared_secret);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO, key.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(key)
}

fn envelope_aead_aad(
    schema_version: u32,
    cluster_id: ClusterId,
    policy_id: &PolicyId,
    config_version: ConfigVersion,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"cp-config-aad-v1:");
    out.extend_from_slice(&schema_version.to_be_bytes());
    out.extend_from_slice(cluster_id.0.as_bytes());
    let policy_bytes = policy_id.0.as_bytes();
    out.extend_from_slice(&(policy_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(policy_bytes);
    out.extend_from_slice(&config_version.0.to_be_bytes());
    out.extend_from_slice(&issued_at.timestamp_nanos_opt().unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&expires_at.timestamp_nanos_opt().unwrap_or(0).to_be_bytes());
    out
}

pub fn encrypt_for_cluster(
    cluster_enc_pubkey: &[u8; 32],
    metadata_aad: &[u8],
    plaintext: &[u8],
) -> Result<EncryptedBundle, CryptoError> {
    let recipient_pub = X25519PublicKey::from(*cluster_enc_pubkey);
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret);
    let ephemeral_pubkey_bytes = ephemeral_pub.to_bytes();

    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_pub);
    if !shared_secret.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory X25519 public key".to_string(),
        ));
    }

    let aead_key = derive_aead_key(&ephemeral_pubkey_bytes, shared_secret.as_bytes())?;
    let cipher =
        ChaCha20Poly1305::new_from_slice(aead_key.as_ref()).map_err(|_| CryptoError::EncryptionFailed)?;

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: metadata_aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedBundle {
        ephemeral_pubkey: ephemeral_pubkey_bytes,
        nonce,
        ciphertext,
        aad_version: AAD_VERSION,
    })
}

pub fn decrypt_for_cluster(
    cluster_enc_secret: &[u8; 32],
    metadata_aad: &[u8],
    bundle: &EncryptedBundle,
) -> Result<Vec<u8>, CryptoError> {
    if bundle.aad_version != AAD_VERSION {
        return Err(CryptoError::UnsupportedAadVersion {
            expected: AAD_VERSION,
            actual: bundle.aad_version,
        });
    }

    let secret = StaticSecret::from(*cluster_enc_secret);
    let ephemeral_pub = X25519PublicKey::from(bundle.ephemeral_pubkey);
    let shared_secret = secret.diffie_hellman(&ephemeral_pub);
    if !shared_secret.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory ephemeral X25519 public key".to_string(),
        ));
    }

    let aead_key = derive_aead_key(&bundle.ephemeral_pubkey, shared_secret.as_bytes())?;
    let cipher =
        ChaCha20Poly1305::new_from_slice(aead_key.as_ref()).map_err(|_| CryptoError::DecryptionFailed)?;

    cipher
        .decrypt(
            Nonce::from_slice(&bundle.nonce),
            Payload {
                msg: &bundle.ciphertext,
                aad: metadata_aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

#[allow(clippy::too_many_arguments)]
pub fn seal_and_sign_bundle(
    cp_signing_key: &ControlPlaneSigningKeypair,
    cluster_id: ClusterId,
    policy_id: PolicyId,
    config_version: ConfigVersion,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    cluster_enc_pubkey: &[u8; 32],
    plaintext: &[u8],
) -> Result<SignedConfigEnvelope, CryptoError> {
    let aad = envelope_aead_aad(
        ENVELOPE_SCHEMA_VERSION,
        cluster_id,
        &policy_id,
        config_version,
        issued_at,
        expires_at,
    );
    let encrypted_bundle = encrypt_for_cluster(cluster_enc_pubkey, &aad, plaintext)?;
    let metadata = SignedConfigMetadata {
        schema_version: ENVELOPE_SCHEMA_VERSION,
        cluster_id,
        policy_id,
        config_version,
        issued_at,
        expires_at,
        ciphertext_digest: encrypted_bundle.ciphertext_digest(),
    };
    let signature = cp_signing_key.sign(&metadata.canonical_bytes());

    Ok(SignedConfigEnvelope {
        metadata,
        encrypted_bundle,
        signature,
    })
}

pub fn verify_bundle_envelope(
    cp_verifying_key: &[u8; 32],
    envelope: &SignedConfigEnvelope,
    expected_cluster_id: ClusterId,
    min_version_exclusive: ConfigVersion,
    now: DateTime<Utc>,
) -> Result<(), CryptoError> {
    let meta = &envelope.metadata;

    if meta.schema_version != ENVELOPE_SCHEMA_VERSION {
        return Err(CryptoError::UnsupportedSchemaVersion {
            expected: ENVELOPE_SCHEMA_VERSION,
            actual: meta.schema_version,
        });
    }

    if meta.cluster_id != expected_cluster_id {
        return Err(CryptoError::ClusterIdMismatch {
            expected: expected_cluster_id,
            actual: meta.cluster_id,
        });
    }

    if now >= meta.expires_at {
        return Err(CryptoError::EnvelopeExpired {
            expires_at: meta.expires_at,
            now,
        });
    }

    if meta.config_version <= min_version_exclusive {
        return Err(CryptoError::StaleConfigVersion {
            min_exclusive: min_version_exclusive,
            actual: meta.config_version,
        });
    }

    if meta.ciphertext_digest != envelope.encrypted_bundle.ciphertext_digest() {
        return Err(CryptoError::CiphertextDigestMismatch);
    }

    ControlPlaneSigningKeypair::verify_signature(
        cp_verifying_key,
        &meta.canonical_bytes(),
        &envelope.signature,
    )
}

pub fn verify_and_decrypt_bundle(
    cp_verifying_key: &[u8; 32],
    cluster_enc_secret: &[u8; 32],
    envelope: &SignedConfigEnvelope,
    expected_cluster_id: ClusterId,
    min_version_exclusive: ConfigVersion,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, CryptoError> {
    verify_bundle_envelope(
        cp_verifying_key,
        envelope,
        expected_cluster_id,
        min_version_exclusive,
        now,
    )?;

    let meta = &envelope.metadata;
    let aad = envelope_aead_aad(
        meta.schema_version,
        meta.cluster_id,
        &meta.policy_id,
        meta.config_version,
        meta.issued_at,
        meta.expires_at,
    );

    decrypt_for_cluster(cluster_enc_secret, &aad, &envelope.encrypted_bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ClusterEncryptionKeypair;
    use chrono::Duration;

    #[test]
    fn encrypt_decrypt_for_cluster_roundtrip_and_failures() {
        let cluster_enc = ClusterEncryptionKeypair::generate();
        let wrong_enc = ClusterEncryptionKeypair::generate();
        let aad = b"test-aad-v1";
        let plaintext = b"secret policy configuration payload";

        let bundle =
            encrypt_for_cluster(&cluster_enc.public_key_bytes(), aad, plaintext).unwrap();
        let decrypted =
            decrypt_for_cluster(&cluster_enc.secret_bytes(), aad, &bundle).unwrap();
        assert_eq!(decrypted, plaintext);

        assert!(matches!(
            decrypt_for_cluster(&wrong_enc.secret_bytes(), aad, &bundle),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            decrypt_for_cluster(&cluster_enc.secret_bytes(), b"wrong-aad", &bundle),
            Err(CryptoError::DecryptionFailed)
        ));

        let mut tampered = bundle.clone();
        tampered.ciphertext[0] ^= 0xff;
        assert!(matches!(
            decrypt_for_cluster(&cluster_enc.secret_bytes(), aad, &tampered),
            Err(CryptoError::DecryptionFailed)
        ));

        let mut bad_aad_ver = bundle;
        bad_aad_ver.aad_version = 99;
        assert!(matches!(
            decrypt_for_cluster(&cluster_enc.secret_bytes(), aad, &bad_aad_ver),
            Err(CryptoError::UnsupportedAadVersion {
                expected: AAD_VERSION,
                actual: 99
            })
        ));
    }

    #[test]
    fn seal_verify_and_decrypt_bundle_roundtrip_and_checks() {
        let cp_signing = ControlPlaneSigningKeypair::generate();
        let cluster_enc = ClusterEncryptionKeypair::generate();
        let cluster_id = ClusterId::new();
        let policy_id = PolicyId::from("prod-edge");
        let version = ConfigVersion(5);
        let now = Utc::now();
        let expires_at = now + Duration::hours(1);
        let plaintext = br#"{"routes":[{"host":"api.example.com"}]}"#;

        let envelope = seal_and_sign_bundle(
            &cp_signing,
            cluster_id,
            policy_id,
            version,
            now,
            expires_at,
            &cluster_enc.public_key_bytes(),
            plaintext,
        )
        .unwrap();

        let decrypted = verify_and_decrypt_bundle(
            &cp_signing.verifying_key_bytes(),
            &cluster_enc.secret_bytes(),
            &envelope,
            cluster_id,
            ConfigVersion(4),
            now,
        )
        .unwrap();
        assert_eq!(decrypted, plaintext);

        // Wrong schema version
        let mut bad_schema = envelope.clone();
        bad_schema.metadata.schema_version = 2;
        assert!(matches!(
            verify_bundle_envelope(
                &cp_signing.verifying_key_bytes(),
                &bad_schema,
                cluster_id,
                ConfigVersion(4),
                now,
            ),
            Err(CryptoError::UnsupportedSchemaVersion {
                expected: ENVELOPE_SCHEMA_VERSION,
                actual: 2
            })
        ));

        // Wrong cluster id
        let other_cluster = ClusterId::new();
        assert!(matches!(
            verify_bundle_envelope(
                &cp_signing.verifying_key_bytes(),
                &envelope,
                other_cluster,
                ConfigVersion(4),
                now,
            ),
            Err(CryptoError::ClusterIdMismatch { .. })
        ));

        // Expired
        assert!(matches!(
            verify_bundle_envelope(
                &cp_signing.verifying_key_bytes(),
                &envelope,
                cluster_id,
                ConfigVersion(4),
                expires_at,
            ),
            Err(CryptoError::EnvelopeExpired { .. })
        ));

        // Stale version
        assert!(matches!(
            verify_bundle_envelope(
                &cp_signing.verifying_key_bytes(),
                &envelope,
                cluster_id,
                ConfigVersion(5),
                now,
            ),
            Err(CryptoError::StaleConfigVersion { .. })
        ));

        // Tampered ciphertext
        let mut bad_ct = envelope.clone();
        bad_ct.encrypted_bundle.ciphertext[0] ^= 1;
        assert!(matches!(
            verify_bundle_envelope(
                &cp_signing.verifying_key_bytes(),
                &bad_ct,
                cluster_id,
                ConfigVersion(4),
                now,
            ),
            Err(CryptoError::CiphertextDigestMismatch)
        ));

        // Wrong verifying key
        let wrong_cp = ControlPlaneSigningKeypair::generate();
        assert!(matches!(
            verify_bundle_envelope(
                &wrong_cp.verifying_key_bytes(),
                &envelope,
                cluster_id,
                ConfigVersion(4),
                now,
            ),
            Err(CryptoError::InvalidSignature)
        ));
    }
}
