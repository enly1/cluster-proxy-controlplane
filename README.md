# Rust Proxy Cluster System

**A centrally governed, cryptographically verified HTTP proxy cluster built for secure DMZ deployments.**

---

## Elevator Pitch

Modern edge and DMZ environments need to scale ephemeral proxy nodes without weakening central governance or exposing internal control infrastructure. **Rust Proxy Cluster System** separates a **headless internal Control Plane** (`control-plane` + `proxyctl` CLI) from an **autonomous, Raft-coordinated DMZ Proxy Cluster** (`proxy`).

Proxy clusters generate their own cryptographic identity, register as *pending*, and receive **nothing** until an operator explicitly verifies key fingerprints and approves them. Once approved, every policy update is authored locally in YAML, **signed by the control plane (Ed25519)**, **encrypted for the cluster (X25519 + ChaCha20-Poly1305)**, and distributed across the DMZ nodes via **Raft** with **zero-drop hot reloads** and **two-stage rate limiting**.

---

## Why It Fits a Secure DMZ & Central Control Architecture

- **No Inbound Control Access into the DMZ**: DMZ proxy nodes poll outbound to the internal control plane. The control plane is never on the request path and never requires inbound firewall openings into the DMZ.
- **Explicit Approval Boundary**: Ephemeral nodes can autoscale and submit signed `pending` registrations without a central CA issuing certs on the fly—yet no node can fetch policy or join an authorized cluster until an operator approves it via `proxyctl`.
- **Two Independent Cryptographic Guarantees**:
  - **Control-Plane Signature (Ed25519)** prevents a compromised DMZ node or Raft leader from forging or tampering with routing/security policies.
  - **Cluster Envelope Encryption (X25519 + HKDF-SHA256 + ChaCha20-Poly1305)** ensures policy payloads are readable only by the target cluster, even in Raft logs and snapshots.
  - **Replay & Rollback Protection** rejects expired, wrongly bound, or lower-versioned bundles.
- **Autonomous During Control-Plane Outages**: Once a valid policy is active, proxy nodes continue serving traffic, electing Raft leaders, enforcing local + Raft-leased global rate limits, and even restarting from cached `redb` state if the control plane is offline.
- **Zero-Drop Hot Configuration Swaps**: New policies are decrypted, validated, and pre-bound before atomically swapping active routing (`ArcSwap`), letting in-flight requests drain cleanly without dropping connections.
- **Full Auditability Without Secret Leakage**: Registration approvals, policy pushes, key rotations, and cluster policy retrievals are recorded in SQLite (`audit_log`), while private keys remain isolated in `0o600` storage.

---

## About the Demo

To make the full lifecycle tangible without setting up external upstreams or TLS PKI, this repository includes a **scripted 4-container Docker Compose demo** ([deploy/docker-compose/demo.sh](deploy/docker-compose/demo.sh)):

- **1 Control Plane** (`control-plane`) + **3 Raft Proxy Nodes** (`proxy-1`, `proxy-2`, `proxy-3`).
- **Dynamic Test Upstreams**: Whenever a policy is pushed for a cluster, the control plane dynamically mounts `/_upstream/<cluster_id>/...` endpoints that echo the `cluster_id`, `policy_id`, `config_version`, and matched path—so the DMZ proxies perform real HTTP forwarding end-to-end.
- **What the Demo Walks Through**:
  1. Bootstraps the 3-node Raft cluster and generates shared cluster keys.
  2. Discovers the `pending` registration and approves it via `proxyctl`.
  3. Pushes `policy-v1.yaml` over the HTTP API (no files copied into the control-plane server) and verifies proxied traffic across all 3 nodes.
  4. Pushes `policy-v2.yaml` to demonstrate zero-drop hot reload via Raft.
  5. Provides `./demo.sh update-policy /app2` to live-migrate routes from `/app` to `/app2`, `./demo.sh proxyctl ...` to run arbitrary CLI commands, and `./demo.sh down` to tear down.

See the [Docker Compose Demo Guide](deploy/docker-compose/README.md) to run it.

---

## Documentation

- [System Architecture](docs/architecture.md)
- [Policy Specification (`schema_version: 1`)](docs/policy-spec.md)
- [Operating Instructions](docs/operations.md)
- [Docker Compose Demo Guide](deploy/docker-compose/README.md) ([demo.sh](deploy/docker-compose/demo.sh))

## Workspace Crates

| Crate | Description | Docs |
|---|---|---|
| `common` | Shared IDs, versioned envelopes, `/api/v1` DTOs, traits | [crates/common/README.md](crates/common/README.md) |
| `crypto` | Ed25519 signing, X25519+ChaCha20-Poly1305 encryption, `SecretStore` | [crates/crypto/README.md](crates/crypto/README.md) |
| `policy` | YAML policy schema, semantic validator, canonical JSON | [crates/policy/README.md](crates/policy/README.md) |
| `raft-state` | `openraft` + `redb` replicated state machine & peer RPC | [crates/raft-state/README.md](crates/raft-state/README.md) |
| `rate-limit` | Local token buckets + Raft-leased global quota budgets | [crates/rate-limit/README.md](crates/rate-limit/README.md) |
| `control-plane` | Headless API, `rusqlite` store, dynamic `/_upstream` test endpoints | [crates/control-plane/README.md](crates/control-plane/README.md) |
| `cli` | `proxyctl` operator CLI | [crates/cli/README.md](crates/cli/README.md) |
| `proxy` | Data-plane proxy, hot generation swap, Raft node, supervisor | [crates/proxy/README.md](crates/proxy/README.md) |

## Quick Verification

```bash
cargo test --workspace
```
