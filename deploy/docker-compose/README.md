# Docker Compose Demo Guide

This directory contains a scripted 4-container demo (`control-plane` + 3-node Raft proxy cluster `proxy-1`, `proxy-2`, `proxy-3`).

## 1. Running the Demo

From the repository root or `deploy/docker-compose`:

```bash
cd deploy/docker-compose
./demo.sh
```

What `demo.sh` does automatically:
1. Builds the multi-stage Docker image (`control-plane`, `proxy`, `proxyctl`) and starts `control-plane` + `proxy-1` (`--bootstrap`).
2. Waits for `proxy-1` to generate `/data/node/secrets/cluster_keys.json` on the shared `cluster_secrets` volume, then starts `proxy-2` and `proxy-3`.
3. Polls `proxyctl registration list --state pending` to discover the generated `cluster_id`, then approves it (`proxyctl registration approve`).
4. Generates and pushes `policy-v1.yaml` (mapping `/app*` to `http://control-plane:8443/_upstream/<cluster_id>` with `strip_prefix: /app`).
5. Waits for `/readyz` (`200 OK`) on all 3 proxy nodes, tests proxied requests across all 3 nodes, pushes `policy-v2.yaml` for zero-drop hot reload, and prints `/metrics` + `proxyctl audit list`.

To tear down containers and volumes when finished:

```bash
./demo.sh --down
```

---

## 2. Exposed URLs & Ports

| Service | Host URL | Purpose |
|---|---|---|
| **Control Plane API** | `http://localhost:8443` | Operator API (`/api/v1/...`) & dynamic test upstream (`/_upstream/<cluster_id>/...`) |
| **Proxy Node 1** | `http://localhost:8081` | Data-plane HTTP proxy listener |
| **Proxy Node 2** | `http://localhost:8082` | Data-plane HTTP proxy listener |
| **Proxy Node 3** | `http://localhost:8083` | Data-plane HTTP proxy listener |
| **Node 1 Admin** | `http://localhost:9091` | `/healthz`, `/readyz`, `/metrics` |
| **Node 2 Admin** | `http://localhost:9092` | `/healthz`, `/readyz`, `/metrics` |
| **Node 3 Admin** | `http://localhost:9093` | `/healthz`, `/readyz`, `/metrics` |

---

## 3. Testable Endpoints & Paths

Once `demo.sh` completes, the active policy routes **`GET /app...`** on ports `8081`, `8082`, and `8083`:

- **Root of the `/app` route**:
  ```bash
  curl -i http://localhost:8081/app
  curl -i http://localhost:8081/app/
  ```
- **Any subpath under `/app/`**:
  ```bash
  curl -i http://localhost:8081/app/hello
  curl -i http://localhost:8082/app/users/42
  curl -i http://localhost:8083/app/status
  ```
  Each request is forwarded to `http://control-plane:8443/_upstream/<cluster_id>/...` and returns `200 OK` JSON identifying `cluster_id`, `policy_id`, `config_version`, `policy_digest`, `method`, and `path`, along with the response filter header `x-proxy-gen: v2` (or `v1` before hot reload).

- **Unmatched paths** (anything not starting with `/app`, e.g., `http://localhost:8081/` or `http://localhost:8081/other`) intentionally return `404 no matching route`.

- **Health, Readiness & Metrics**:
  ```bash
  curl -i http://localhost:9091/healthz
  curl -i http://localhost:9091/readyz
  curl -s http://localhost:9091/metrics
  ```

- **Running `proxyctl` Commands** (with `PROXYCTL_URL` and `PROXYCTL_TOKEN` automatically injected):
  ```bash
  ./demo.sh proxyctl cluster list
  ./demo.sh proxyctl registration list
  ./demo.sh proxyctl audit list
  ./demo.sh proxyctl policy push <cluster-id> /tmp/my-policy.yaml
  ```
- **Moving the Route from `/app` to `/app2`** (pushes a new policy version for the proxy cluster to retrieve and distribute via Raft):
  ```bash
  ./demo.sh update-policy /app2
  # Wait up to 30s for the next poll, then test:
  curl -i http://localhost:8081/app2/hello
  ```
