# `control-plane`

Headless control-plane server managing cluster registrations, policy versioning, bundle signing/encryption, dynamic per-cluster test upstreams, and audit logging.

## Modules

- `store.rs`: `ControlPlaneStore` trait and `SqliteControlPlaneStore` (`rusqlite` with `bundled` SQLite in WAL mode) persisting `registrations`, `clusters`, `policies`, `idempotency_keys`, and append-only `audit_log`.
- `auth.rs`: Constant-time operator bearer-token authentication (`Authorization: Bearer <token>`, `X-Operator-Id`) and Ed25519 cluster signature verification (`RegisterClusterRequest` and `X-Cluster-Timestamp` / `X-Cluster-Signature`).
- `test_upstream.rs`: `DynamicUpstreamRegistry` and Axum handlers for `ANY /_upstream/{cluster_id}` and `ANY /_upstream/{cluster_id}/{*path}` returning JSON + `X-Test-Upstream-Cluster` / `X-Test-Upstream-Version` headers for active cluster policies.
- `routes.rs`: `AppState` and `build_router` exposing `/api/v1/...` and `/_upstream/...`.
- `tls.rs`: TLS 1.3 `serve_tls` helper using `tokio-rustls` + `rustls::ServerConfig`.
- `main.rs`: Standalone binary (`--listen`, `--db-path`, `--tls-cert`, `--tls-key`, `--signing-key-path`, `--operator-token`, `--public-base-url`, `--max-pending-registrations`).

## Testing

```bash
cargo test -p control-plane
```
