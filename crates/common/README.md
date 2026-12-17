# `common`

Shared foundation crate for the Rust Proxy Cluster System. Defines strongly-typed identifiers, versioned wire envelopes, control-plane API DTOs, structured errors, and cross-cutting trait boundaries so all downstream crates can be developed and tested independently.

## Modules

- `ids.rs`: Newtypes `ClusterId(Uuid)`, `NodeId(u64)`, `PolicyId(String)`, `GrantId(Uuid)`, `ConfigVersion(u64)`, `FencingEpoch(u64)`, and `KeyFingerprint(String)` (`sha256:<hex>`).
- `envelope.rs`: Versioned configuration delivery structures:
  - `EncryptedBundle` (`ephemeral_pubkey`, `nonce`, `ciphertext`, `aad_version`) + `ciphertext_digest()`.
  - `SignedConfigMetadata` + `canonical_bytes()` (deterministic byte layout for Ed25519 signing and AEAD AAD binding).
  - `SignedConfigEnvelope` (metadata + encrypted bundle + signature).
- `api.rs`: `/api/v1` request/response DTOs for registration (`RegisterClusterRequest` with `canonical_signing_bytes`), approval/rejection, policy validation/push, encryption key rotation, cluster status/summary, and `AuditEvent`.
- `error.rs`: `ApiErrorCode`, `ApiErrorBody`, and `CommonError`.
- `traits.rs`: `SecretStore` (async trait for cluster keys and pinned control-plane verifying key) and `PeerDiscovery` / `StaticPeerDiscovery`.

## Testing

```bash
cargo test -p common
```
