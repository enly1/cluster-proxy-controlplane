# Policy Specification (`schema_version: 1`)

Policies are authored locally in YAML and validated both client-side (`proxyctl policy validate`) and server-side (`POST /api/v1/policies/validate` / `PUT /api/v1/clusters/{id}/policy`).

All structs use `#[serde(deny_unknown_fields)]`: **unknown fields are rejected by default**.

---

## Top-Level Structure

```yaml
schema_version: 1
metadata:
  policy_id: "edge-demo"
  description: "Example edge policy"
  validity_ttl_secs: 3600

listeners:
  - name: "http-edge"
    bind_addr: "0.0.0.0:8080"
    protocol: http          # http | https

upstreams:
  cp-upstream:
    base_url: "http://control-plane:8080/_upstream/<cluster-id>"
    timeout_ms: 3000        # optional, > 0
    max_connections: 64     # optional, > 0

routes:
  - id: "app-route"
    listener: "http-edge"
    match_rule:
      host: "api.example.com"       # optional
      path_prefix: "/app"           # optional, must start with '/'
      path_exact: null              # optional, must start with '/'
      methods: ["GET", "POST"]      # optional, empty = any method
      headers:                      # optional exact header matches
        x-env: "prod"
    action:
      type: forward                 # forward | redirect | reject
      upstream: "cp-upstream"
      strip_prefix: "/app"          # optional, must start with '/'
    filters:
      - stage: pre_route            # pre_route | pre_upstream | response
        kind:
          type: require_header      # add_header | remove_header | require_header
          name: "x-api-key"
          value: null               # optional exact value
      - stage: response
        kind:
          type: add_header
          name: "x-proxy-gen"
          value: "v1"
    local_rate_limit: "edge-local"  # optional key in rate_limits.local_scopes
    global_rate_limit: null         # optional key in rate_limits.global_scopes

rate_limits:
  local_scopes:
    edge-local:
      requests_per_sec: 100
      burst: 50
      key_by: source_ip             # source_ip | route | !header "x-api-key" (YAML tag)
      max_entries: 10000
  global_scopes:
    edge-global:
      requests_per_sec: 1000
      lease_size: 200
      lease_ttl_secs: 10
      low_watermark: 50             # must be < lease_size
      failure_mode:
        type: fail_closed           # fail_closed | fail_open_bounded

limits:
  request_timeout_ms: 5000          # > 0
  max_body_bytes: 1048576           # > 0
  max_connections: 1024             # > 0
```

---

## Field Reference & Validation Rules

### `metadata`
- `policy_id` (`String`, required, non-empty): Logical policy name.
- `description` (`Option<String>`): Human-readable description.
- `validity_ttl_secs` (`u64`, `> 0`): Lifetime of signed/encrypted `SignedConfigEnvelope`s generated from this policy.

### `listeners`
- Must contain at least 1 listener.
- `name`: Unique non-empty identifier referenced by routes.
- `bind_addr`: Valid `SocketAddr` (`IP:PORT`), unique across all listeners (no port collisions).
- `protocol`: `http` or `https`.

### `upstreams`
- Map of `upstream_name -> UpstreamSpec`.
- `base_url`: Must start with `http://` or `https://` and have a non-empty host.
- `timeout_ms`, `max_connections`: Optional positive integers.

### `routes`
- `id`: Non-empty route identifier.
- `listener`: Must reference a defined listener `name`.
- `match_rule`:
  - `path_prefix` / `path_exact`: Must start with `/` if specified.
  - `methods`: Normalized to uppercase in canonical form (`GET`, `POST`, etc.).
  - `headers`: `BTreeMap<String, String>` exact header matches.
- `action` (tagged by `type`):
  - `forward`: Requires `upstream` (must exist in `upstreams`) and optional `strip_prefix` (must start with `/`).
  - `redirect`: `status` in `300..=399`, non-empty `location`.
  - `reject`: `status` in `400..=599`, non-empty `message`.
- `filters`: Ordered list of `{ stage, kind }`:
  - `stage`: `pre_route`, `pre_upstream`, `response`.
  - `kind`:
    - `add_header`: `{ name, value }`
    - `remove_header`: `{ name }`
    - `require_header`: `{ name, value? }`

### `rate_limits`
- `local_scopes`:
  - `requests_per_sec > 0`, `burst > 0`, `max_entries > 0`.
  - `key_by`: `source_ip`, `route`, or `{ header: "<header-name>" }`.
- `global_scopes`:
  - `requests_per_sec > 0`, `lease_size > 0`, `lease_ttl_secs > 0`, `low_watermark < lease_size`.
  - `failure_mode`: `{ type: fail_closed }` or `{ type: fail_open_bounded, emergency_allowance: <u64> }`.

### `limits`
- `request_timeout_ms > 0`, `max_body_bytes > 0`, `max_connections > 0`.
