#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

export DOCKER_BUILDKIT=1
export COMPOSE_DOCKER_CLI_BUILD=1
export CP_OPERATOR_TOKEN="${CP_OPERATOR_TOKEN:-demo-operator-token}"
HOST_CP_URL="http://127.0.0.1:8443"
CONTAINER_CP_URL="http://control-plane:8443"
BUILD_FLAG="--build"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

find_host_proxyctl() {
  if command -v proxyctl >/dev/null 2>&1; then
    command -v proxyctl
  elif [[ -x "$REPO_ROOT/target/release/proxyctl" ]]; then
    echo "$REPO_ROOT/target/release/proxyctl"
  elif [[ -x "$REPO_ROOT/target/debug/proxyctl" ]]; then
    echo "$REPO_ROOT/target/debug/proxyctl"
  fi
}

proxyctl_exec() {
  local host_bin
  host_bin="$(find_host_proxyctl || true)"
  if [[ -n "$host_bin" ]]; then
    PROXYCTL_URL="$HOST_CP_URL" PROXYCTL_TOKEN="$CP_OPERATOR_TOKEN" "$host_bin" "$@"
    return $?
  fi

  # Fallback: run proxyctl in an ephemeral client container (never copying files onto the control-plane server).
  local tty_flag=()
  if [[ ! -t 0 ]]; then
    tty_flag=(-T)
  fi
  docker compose run --rm --no-deps "${tty_flag[@]}" \
    -v /tmp:/tmp:ro \
    -v "$PWD:$PWD:ro" \
    -w "$PWD" \
    -e PROXYCTL_URL="$CONTAINER_CP_URL" \
    -e PROXYCTL_TOKEN="$CP_OPERATOR_TOKEN" \
    control-plane proxyctl "$@"
}

case "${1:-}" in
  --down|down)
    docker compose down -v
    exit 0
    ;;
  proxyctl)
    shift
    proxyctl_exec "$@"
    exit $?
    ;;
  update-policy|move-route)
    shift
    NEW_PREFIX="${1:-/app2}"
    if [[ "$NEW_PREFIX" != /* ]]; then
      NEW_PREFIX="/$NEW_PREFIX"
    fi
    CLUSTERS_JSON="$(proxyctl_exec --output json cluster list)"
    CLUSTER_ID="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d[0]["cluster_id"] if d else "")' "$CLUSTERS_JSON")"
    if [[ -z "$CLUSTER_ID" ]]; then
      echo "ERROR: No active cluster found. Run './demo.sh' first."
      exit 1
    fi
    cat <<EOF > /tmp/demo-policy-updated.yaml
schema_version: 1
metadata:
  policy_id: "demo-edge"
  description: "Updated policy routing $NEW_PREFIX"
  validity_ttl_secs: 3600
listeners:
  - name: "http-edge"
    bind_addr: "0.0.0.0:8080"
    protocol: http
upstreams:
  cp-upstream:
    base_url: "http://control-plane:8443/_upstream/$CLUSTER_ID"
    timeout_ms: 3000
    max_connections: 32
routes:
  - id: "app-route"
    listener: "http-edge"
    match_rule:
      path_prefix: "$NEW_PREFIX"
      methods: ["GET"]
    action:
      type: forward
      upstream: "cp-upstream"
      strip_prefix: "$NEW_PREFIX"
    filters:
      - stage: response
        kind:
          type: add_header
          name: "x-proxy-gen"
          value: "route-$NEW_PREFIX"
    local_rate_limit: "edge-local"
rate_limits:
  local_scopes:
    edge-local:
      requests_per_sec: 50
      burst: 50
      key_by: route
      max_entries: 1000
  global_scopes: {}
limits:
  request_timeout_ms: 5000
  max_body_bytes: 1048576
  max_connections: 256
EOF
    proxyctl_exec policy validate /tmp/demo-policy-updated.yaml
    PUSH_JSON="$(proxyctl_exec --output json policy push "$CLUSTER_ID" /tmp/demo-policy-updated.yaml)"
    echo "$PUSH_JSON"
    NEW_VER="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["config_version"])' "$PUSH_JSON")"
    echo "Waiting for all 3 proxy nodes to apply config_version=$NEW_VER (poll interval is 30s)..."
    for port in 9091 9092 9093; do
      for _ in $(seq 1 40); do
        if curl -sf "http://127.0.0.1:${port}/readyz" | grep -q "\"config_version\":${NEW_VER}"; then
          echo "  Node on :${port} activated config_version=$NEW_VER"
          break
        fi
        sleep 1
      done
    done
    echo "Testing new route http://localhost:8081${NEW_PREFIX}/hello:"
    curl -i -s "http://localhost:8081${NEW_PREFIX}/hello"
    echo ""
    exit 0
    ;;
  --no-build)
    BUILD_FLAG=""
    ;;
  --help|-h)
    cat <<USAGE
Usage: $(basename "$0") [COMMAND]

Commands:
  (no args)               Build (cached) and run the full 3-node Raft + control-plane demo
  --no-build              Run the demo using existing images without invoking build
  proxyctl <args...>      Run proxyctl inside control-plane with PROXYCTL_URL & PROXYCTL_TOKEN injected
  update-policy [prefix]  Update and push policy moving route to [prefix] (default: /app2)
  move-route [prefix]     Alias for update-policy
  down, --down            Stop and remove containers and volumes
  --help, -h              Show this help message
USAGE
    exit 0
    ;;
esac

echo "==> 1. Starting control-plane + proxy-1 (bootstrap)..."
docker compose down -v >/dev/null 2>&1 || true
if [[ -n "$BUILD_FLAG" ]]; then
  docker compose build control-plane proxy-1 proxy-2 proxy-3
fi
docker compose up -d control-plane proxy-1

echo "==> 2. Waiting for proxy-1 to generate shared cluster_keys.json..."
for _ in $(seq 1 30); do
  if docker compose exec -T proxy-1 test -f /data/node/secrets/cluster_keys.json; then
    break
  fi
  sleep 1
done

echo "==> 3. Starting proxy-2 and proxy-3 with the shared cluster identity..."
docker compose up -d proxy-2 proxy-3

echo "==> 4. Waiting for pending cluster registration..."
CLUSTER_ID=""
for _ in $(seq 1 30); do
  REG_JSON="$(proxyctl_exec --output json registration list --state pending || true)"
  CLUSTER_ID="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d[0]["cluster_id"] if d else "")' "$REG_JSON" 2>/dev/null || true)"
  if [[ -n "$CLUSTER_ID" ]]; then
    break
  fi
  sleep 1
done

if [[ -z "$CLUSTER_ID" ]]; then
  echo "ERROR: Timed out waiting for pending cluster registration"
  exit 1
fi
echo "    Discovered pending cluster_id: $CLUSTER_ID"
proxyctl_exec registration list --state pending

echo "==> 5. Approving cluster registration..."
proxyctl_exec registration approve "$CLUSTER_ID" --policy demo-edge --yes

echo "==> 6. Writing and pushing policy v1 (proxying to control-plane /_upstream/$CLUSTER_ID)..."
cat <<EOF > /tmp/demo-policy.yaml
schema_version: 1
metadata:
  policy_id: "demo-edge"
  description: "Docker Compose demo policy v1"
  validity_ttl_secs: 3600
listeners:
  - name: "http-edge"
    bind_addr: "0.0.0.0:8080"
    protocol: http
upstreams:
  cp-upstream:
    base_url: "http://control-plane:8443/_upstream/$CLUSTER_ID"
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
    local_rate_limit: "edge-local"
rate_limits:
  local_scopes:
    edge-local:
      requests_per_sec: 50
      burst: 50
      key_by: route
      max_entries: 1000
  global_scopes: {}
limits:
  request_timeout_ms: 5000
  max_body_bytes: 1048576
  max_connections: 256
EOF

proxyctl_exec policy validate /tmp/demo-policy.yaml
proxyctl_exec policy push "$CLUSTER_ID" /tmp/demo-policy.yaml

echo "==> 7. Waiting for /readyz (200 OK) on all 3 proxy nodes..."
for port in 9091 9092 9093; do
  for _ in $(seq 1 30); do
    if curl -sf "http://127.0.0.1:${port}/readyz" >/dev/null; then
      echo "    Node on :${port} is READY"
      break
    fi
    sleep 1
  done
done

echo "==> 8. Testing proxied requests across all 3 nodes (expecting config_version=1, x-proxy-gen=v1)..."
for port in 8081 8082 8083; do
  echo "--- GET http://127.0.0.1:${port}/app/hello ---"
  curl -i -s "http://127.0.0.1:${port}/app/hello"
  echo ""
done

echo "==> 9. Pushing policy v2 for zero-drop hot reload..."
sed 's/value: "v1"/value: "v2"/g; s/demo policy v1/demo policy v2/g' /tmp/demo-policy.yaml > /tmp/demo-policy-v2.yaml
proxyctl_exec policy push "$CLUSTER_ID" /tmp/demo-policy-v2.yaml

echo "==> 10. Waiting for v2 activation and testing hot-reloaded traffic..."
for _ in $(seq 1 40); do
  if curl -sD - "http://127.0.0.1:8081/app/hot-reload" | grep -q "x-proxy-gen: v2"; then
    break
  fi
  sleep 1
done
curl -i -s "http://127.0.0.1:8081/app/hot-reload"
echo ""

echo "==> 11. Inspecting node-1 metrics and control-plane audit log..."
curl -s "http://127.0.0.1:9091/metrics" | head -n 20
proxyctl_exec audit list

echo ""
echo "Demo complete! Run './demo.sh --down' to tear down containers and volumes."
