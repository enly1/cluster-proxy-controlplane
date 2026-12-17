# `crypto`

Cryptographic primitives, bundle sealing/verification, and secure key storage for the Rust Proxy Cluster System.

## Cryptographic Guarantees

1. **Control-Plane Provenance (Ed25519)**: Every configuration envelope is signed by `ControlPlaneSigningKeypair` over `SignedConfigMetadata::canonical_bytes()`. Nodes verify the signature against the pinned control-plane verifying key before decryption or activation.
2. **Cluster Confidentiality (Hybrid Envelope Encryption)**: Payloads are encrypted to the cluster's X25519 public key using ephemeral X25519 ECDH + HKDF-SHA256 + `ChaCha20Poly1305` AEAD, bound to the envelope metadata via AAD.

## Modules

- `keys.rs`: `ClusterIdentityKeypair` (Ed25519), `ClusterEncryptionKeypair` (X25519), and `ControlPlaneSigningKeypair` (Ed25519). All secret types derive `ZeroizeOnDrop` and redact secrets in `Debug`.
- `envelope.rs`: `encrypt_for_cluster`, `decrypt_for_cluster`, `seal_and_sign_bundle`, `verify_bundle_envelope`, and `verify_and_decrypt_bundle` (enforces schema version, `cluster_id` binding, expiry `now < expires_at`, monotonic `config_version > min_version_exclusive`, `ciphertext_digest`, and Ed25519 signature).
- `store.rs`: `FileSecretStore` (atomic temp-file + `sync_all` + `rename` with `0o600` Unix permissions) and `InMemorySecretStore` for tests.
- `error.rs`: `CryptoError`.

## Testing

```bash
cargo test -p crypto
```
