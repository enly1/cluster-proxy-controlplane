# System Architecture

## Overview

The **Rust Proxy Cluster System** separates **control-plane authority**, **cluster consensus**, and **data-plane request handling** across three executable roles:

```text
                    Operator
                       |
                       v
                  proxyctl (CLI)
                  /            \
      approve / status       validate & push YAML
                \                /
                 v              v
              control-plane (Headless API + SQLite + Dynamic Test Upstream)
                 |                                      ^
   GET /config (TLS + Ed25519 + X25519)                 | HTTP proxy traffic
                 |                                      | (/_upstream/{cluster_id}/...)
                 v                                      |
      +----------+----------+---------------------------+
      |                     |                           |
   proxy-1  <--- Raft ---> proxy-2  <--- Raft --->   proxy-3
   (Leader)               (Follower)                (Follower)
```

- **Control Plane (`control-plane`)**: Headless HTTP/TLS server backed by SQLite (`rusqlite` WAL mode). Manages cluster registrations, operator approvals, monotonic policy versions, Ed25519 signing, X25519 hybrid encryption, audit logs, and dynamic per-cluster test-upstream endpoints (`/_upstream/{cluster_id}/...`). Not on the proxy request path (except when a policy explicitly targets its `/_upstream/{cluster_id}` test endpoint).
- **Proxy Nodes (`proxy`)**: Ephemeral data-plane instances forming a Raft group (`openraft` + `redb`). Only the Raft leader polls the control plane for new configuration bundles; all nodes verify, decrypt, validate, and hot-swap generations independently.
- **Operator CLI (`proxyctl`)**: Authoritative operator interface over TLS with bearer-token authentication, key-fingerprint confirmation prompts, and local policy pre-validation.

---

## Trust Boundaries & Cryptography

### Shared Cluster Identity Model
A cluster generates a `ClusterId` (UUIDv4), an **Ed25519 identity keypair**, and an **X25519 encryption keypair** stored via `FileSecretStore` (`0o600` permissions, atomic temp-file writes). Private keys are never placed in policies, Raft logs/snapshots, CLI output, or structured logs.

### Registration & Approval Boundary
1. Proxy nodes submit a self-signed `POST /api/v1/registrations` request proving possession of the cluster identity key.
2. The control plane records the cluster as `pending` (throttled and bounded by `max_pending_registrations`). Pending clusters cannot fetch configuration (`403 Forbidden`).
3. An operator inspects the `cluster_id` and key fingerprints via `proxyctl registration list` and explicitly approves (`proxyctl registration approve`).
4. Once `authorized`, nodes receive and pin the control plane's Ed25519 verifying key.

### Two Independent Bundle Guarantees
Every configuration bundle (`SignedConfigEnvelope`) delivered from the control plane carries:
1. **Control-Plane Signature (Ed25519)**: Covers `SignedConfigMetadata::canonical_bytes()` (`schema_version`, `cluster_id`, `policy_id`, `config_version`, `issued_at`, `expires_at`, `ciphertext_digest`). A compromised Raft leader cannot forge or alter a policy.
2. **Cluster Hybrid Encryption (X25519 + HKDF-SHA256 + ChaCha20-Poly1305)**: Encrypted to the cluster's X25519 public key with `SignedConfigMetadata` AAD binding, protecting policy contents in transit and inside Raft snapshots.

### Replay & Rollback Protection
Every node rejects envelopes that fail signature verification, have an unknown `schema_version`, match a different `cluster_id`, are expired (`now >= expires_at`), or have `config_version <= highest_accepted_version`.

---

## Raft Consensus & Two-Stage Rate Limiting

- **Replicated State (`crates/raft-state`)**: Stores `latest_envelope`, `highest_accepted_version`, per-node `highest_applied_version`, and `active_grants` (`QuotaGrant`).
- **Local Stage (`crates/rate-limit`)**: Per-node `DashMap` token buckets with bounded cardinality (`max_entries`). Evicts oldest idle/full buckets first and never resets active throttled penalties.
- **Global Stage (`crates/rate-limit`)**: Lock-free `AtomicU64` consumption of Raft-issued `QuotaGrant` leases (`grant_id`, `fencing_epoch`, `expires_at`). Background async replenishment triggers at `low_watermark`. Supports `fail_closed` and `fail_open_bounded` per scope.

---

## Zero-Drop Hot Configuration Swap

When a new `SignedConfigEnvelope` is committed to Raft:
1. `prepare_generation` verifies, decrypts, parses, and validates the policy, compiling routes, filters, rate limiters, and HTTP client pools **without** mutating active state.
2. `GenerationManager::activate_generation` pre-binds any new/changed listener addresses while reusing unchanged sockets.
3. The new `ActiveGeneration` is atomically published via `ArcSwapOption`.
4. In-flight requests and streaming responses hold an `InFlightGuard` on the generation they started with; keep-alive connections pick up the new generation on the next request.
5. Old generations drain gracefully up to `drain_timeout_ms`.
6. Only after activation succeeds does the node report `applied_version` to Raft and `POST /api/v1/clusters/{id}/status`.

For binary upgrades, `crates/proxy/src/supervisor.rs` provides Unix inherited-FD support (`--inherited-fds <bind_addr>=<fd>`).
