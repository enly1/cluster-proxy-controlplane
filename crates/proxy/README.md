# `proxy`

Data-plane proxy node and Raft cluster participant with zero-drop hot configuration generation swaps.

## Modules

- `generation.rs`: `ActiveGeneration`, `InFlightGuard` (RAII counter for graceful draining), `prepare_generation` (verifies & decrypts via `crypto`, validates via `policy`, builds `RateLimiter` and `reqwest::Client` without mutating active state), and `GenerationManager` (`ArcSwapOption`, listener socket reuse/pre-binding before swap, background drain up to `drain_timeout`).
- `pipeline.rs`: `serve_request` executing route matching (`listener`, `host`, `path_exact`/`path_prefix`, `methods`, `headers`), `PreRoute` / `PreUpstream` / `Response` filters, two-stage rate limiting (`429` on denial), and `Forward` / `Redirect` / `Reject` actions.
- `admin.rs`: Isolated admin router (`GET /healthz`, `GET /readyz`, `GET /metrics` in Prometheus text format).
- `cp_client.rs`: Ed25519-signed control-plane client for registration, config polling, and status reporting.
- `node.rs`: `ProxyNode` orchestrating `FileSecretStore`, `OpenRaftEngine`, cached config hydration on boot, registration/key-pinning loop, leader config polling, all-node apply loop, and global quota replenishment.
- `supervisor.rs`: Unix (`#[cfg(unix)]`) inherited-FD socket supervisor (`--inherited-fds`) for zero-drop binary upgrades.
- `main.rs`: `proxy` binary entrypoint.

## Testing

```bash
cargo test -p proxy
```
