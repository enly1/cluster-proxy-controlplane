# `cli` (`proxyctl`)

Operator CLI for inspecting control-plane state, approving/rejecting cluster registrations, validating and pushing YAML policies, rotating cluster encryption keys, and viewing audit logs.

## Modules

- `client.rs`: `ControlPlaneClient` wrapping `reqwest::Client` (`rustls-tls`, optional `--ca-cert` PEM root CA, `Authorization: Bearer <token>`, `X-Operator-Id`) with structured `ApiErrorBody` error formatting.
- `commands.rs`: `clap` command definitions and handlers (`registration list|approve|reject`, `cluster list|show|status|rotate-encryption-key`, `policy validate|push`, `audit list`), interactive `y/N` confirmation (bypassable with `--yes`), key fingerprint display, and `--output table|json`.
- `main.rs`: Async CLI entrypoint (`proxyctl`).

## Testing

```bash
cargo test -p cli
```
