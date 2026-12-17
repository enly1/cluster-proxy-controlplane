# Operating Instructions

This guide walks through building the binaries, starting the control plane and a 3-node proxy cluster locally, registering and approving the cluster, pushing a policy that proxies to the control plane's dynamic test upstream, and verifying hot reloads.

---

## 1. Build the Workspace

```bash
cargo build --release --workspace
```

Binaries are produced in `target/release/`:
- `target/release/control-plane`
- `target/release/proxy`
- `target/release/proxyctl`

---

## 2. Start the Control Plane

For local testing over HTTP (omit `--tls-cert` / `--tls-key` for plain HTTP, or provide PEM files for TLS 1.3):

```bash
export CP_OPERATOR_TOKEN="dev-operator-token"

./target/release/control-plane \
  --listen 127.0.0.1:8443 \
  --db-path ./cp-data/control-plane.db \
  --signing-key-path ./cp-data/cp-signing.key \
  --public-base-url http://127.0.0.1:8443
```

---

## 3. Start a 3-Node Proxy Cluster

All nodes in the same cluster share the `secrets/` directory (containing `cluster_keys.json` and the pinned control-plane verifying key) while each node maintains its own Raft `redb` store.

Start **Node 1** (with `--bootstrap` to initialize the 3-node Raft group and generate `cluster_keys.json`):

```bash
mkdir -p ./node1-data ./node2-data ./node3-data ./shared-secrets
ln -sfn "$(pwd)/shared-secrets" ./node1-data/secrets
ln -sfn "$(pwd)/shared-secrets" ./node2-data/secrets
ln -sfn "$(pwd)/shared-secrets" ./node3-data/secrets

./target/release/proxy \
  --node-id 1 \
  --raft-addr 127.0.0.1:7001 \
  --admin-addr 127.0.0.1:9091 \
  --data-dir ./node1-data \
  --control-plane-url http://127.0.0.1:8443 \
  --peers "1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003" \
  --bootstrap
```

Start **Node 2** and **Node 3** in separate terminals:

```bash
./target/release/proxy \
  --node-id 2 \
  --raft-addr 127.0.0.1:7002 \
  --admin-addr 127.0.0.1:9092 \
  --data-dir ./node2-data \
  --control-plane-url http://127.0.0.1:8443 \
  --peers "1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003"

./target/release/proxy \
  --node-id 3 \
  --raft-addr 127.0.0.1:7003 \
  --admin-addr 127.0.0.1:9093 \
  --data-dir ./node3-data \
  --control-plane-url http://127.0.0.1:8443 \
  --peers "1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003"
```

Verify readiness (should be `503 Service Unavailable` until approved and configured):

```bash
curl -i http://127.0.0.1:9091/readyz
```

---

## 4. Register & Approve the Cluster (`proxyctl`)

Set `proxyctl` environment variables:

```bash
export PROXYCTL_URL="http://127.0.0.1:8443"
export PROXYCTL_TOKEN="dev-operator-token"
```

List pending registrations:

```bash
./target/release/proxyctl registration list --state pending
```

Copy the `<cluster-id>` from the output and approve it (displays `cluster_id` and both key fingerprints before confirming):

```bash
./target/release/proxyctl registration approve <cluster-id> --policy edge-demo
```

---

## 5. Author, Validate, and Push a Policy

Create `policy-v1.yaml` pointing to the control plane's dynamic test-upstream endpoint (`/_upstream/<cluster-id>`):

```yaml
schema_version: 1
metadata:
  policy_id: "edge-demo"
  description: "Local test policy v1"
  validity_ttl_secs: 3600
listeners:
  - name: "http-edge"
    bind_addr: "127.0.0.1:0"   # Use a fixed port like 0.0.0.0:8080 on separate hosts/containers
    protocol: http
upstreams:
  cp-upstream:
    base_url: "http://127.0.0.1:8443/_upstream/<cluster-id>"
    timeout_ms: 3000
    max_connections: 32
routes:
  - id: "app-route"
    listener: "http-edge"
    match_rule:
      path_prefix: "/app"
      methods: ["GET"]
    action:
      type: forward
      upstream: "cp-upstream"
      strip_prefix: "/app"
    filters:
      - stage: response
        kind:
          type: add_header
          name: "x-proxy-gen"
          value: "v1"
rate_limits:
  local_scopes: {}
  global_scopes: {}
limits:
  request_timeout_ms: 5000
  max_body_bytes: 1048576
  max_connections: 256
```

Validate locally and push to the cluster:

```bash
./target/release/proxyctl policy validate ./policy-v1.yaml
./target/release/proxyctl policy push <cluster-id> ./policy-v1.yaml
```

---

## 6. Test Proxying, Hot Reload, Metrics, and Audit

1. **Readiness**: `/readyz` on all 3 nodes returns `200 OK`:
   ```bash
   curl -i http://127.0.0.1:9091/readyz
   ```
2. **Proxy Request**: Send a request to the proxy listener (if using a fixed port like `8080`):
   ```bash
   curl -i http://127.0.0.1:8080/app/hello
   ```
   The response comes from the control plane's dynamic `/_upstream/<cluster-id>/hello` endpoint with `"config_version": 1` and header `x-proxy-gen: v1`.
3. **Hot Reload**: Change `value: "v1"` to `value: "v2"` in `policy-v1.yaml` and run `proxyctl policy push <cluster-id> ./policy-v1.yaml`. Subsequent requests immediately return `"config_version": 2` and `x-proxy-gen: v2` with zero dropped connections.
4. **Metrics & Audit**:
   ```bash
   curl http://127.0.0.1:9091/metrics
   ./target/release/proxyctl audit list
   ```
