# `policy`

Declarative YAML policy schema, semantic validator, and canonical JSON serializer.

## Modules

- `schema.rs`: Versioned `PolicySpec` (`schema_version: 1`) with `#[serde(deny_unknown_fields)]` on all structs and tagged enums:
  - `listeners` (`Http` / `Https`), `upstreams` (`base_url`, `timeout_ms`, `max_connections`)
  - `routes` (`match_rule`, `action`: `Forward` / `Redirect` / `Reject`, ordered `filters` across `PreRoute` / `PreUpstream` / `Response`)
  - `rate_limits` (`local_scopes` and `global_scopes` with `FailClosed` or `FailOpenBounded`)
  - `limits` (`request_timeout_ms`, `max_body_bytes`, `max_connections`)
- `validate.rs`: `parse_and_validate_yaml` and `validate_spec` enforcing non-empty `policy_id`, valid `SocketAddr`s, no listener name or `bind_addr` collisions, valid `http://`/`https://` upstream URLs, valid route references, valid HTTP status codes, and positive/bounded limits.
- `canonical.rs`: `CanonicalPolicy` normalizing HTTP methods to uppercase with deterministic `BTreeMap` ordering, `canonical_json()`, and `digest_hex()` (SHA-256).
- `error.rs`: `PolicyError`.

## Testing

```bash
cargo test -p policy
```
