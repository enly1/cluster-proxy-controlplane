# Rust Proxy Cluster System Specification

## 1. Purpose

Build a Rust system for operating a cluster of ephemeral proxy instances. The system has three executable roles:

1. **Proxy node** — serves configured routes, enforces filters and rate limits, and participates in a Raft cluster.
2. **Control plane** — a headless server that manages cluster registrations and policy/configuration bundles. It has no web UI and does not author policy files.
3. **CLI** — an operator tool that inspects the control plane, approves cluster registrations, associates clusters with policies, validates and uploads local policy files, and reports cluster state.

The proxy nodes are the only members of the Raft group. The control plane is the trusted source of policy and configuration, but it is not on the request path. The CLI is the operator interface to the control plane.

This document is an implementation specification, not a claim that any component already exists.

## 2. Goals and non-goals

### Goals

- Implement all components in Rust.
- Keep proxy request handling independent of control-plane availability after a valid configuration has been loaded.
- Use Raft among proxy nodes to agree on membership metadata, committed configuration envelopes, and global rate-limit quota grants.
- Allow a cluster to create its own cryptographic identity and submit a pending registration without the control plane issuing certificates during autoscaling.
- Require explicit operator approval before a registration is authorized or policy is attached.
- Keep policy authoring local: operators push policy files with the CLI; the control plane is headless.
- Encrypt configuration for the cluster and independently sign it at the control plane.
- Validate a new proxy configuration before activation and replace active routing without dropping existing connections.
- Apply rate limits with a fast local stage and a coordinated global-quota stage.

### Non-goals for the initial version

- A general-purpose web UI.
- A distributed global counter updated synchronously for every request.
- Byzantine fault tolerance. Raft assumes non-malicious members; cryptographic checks protect configuration provenance, but do not make a compromised proxy node trustworthy.
- Multi-region consensus across high-latency links. A Raft cluster should initially be deployed in one low-latency failure domain.
- Arbitrary user-supplied code in filters or policies.

## 3. System overview

```text
                    operator
                       |
                       v
                 Rust CLI
                 /      \
       registration      upload signed/encrypted policy
       approval/status             |
                 \                  v
                  +--------> Control plane
                             - pending registrations
                             - cluster authorization/policy mapping
                             - policy validation and versioning
                             - signs and encrypts config bundles
                                      |
                         leader fetches bundle over TLS
                                      |
           +--------------------------+-------------------------+
           |                          |                         |
      Proxy node A  <---- Raft ----> Proxy node B <---- Raft --> Proxy node C
      local filters                local filters               local filters
      local buckets                local buckets               local buckets
           +---------------------- proxy traffic ----------------+
```

The cluster leader fetches the desired configuration from the control plane, proposes the signed/encrypted envelope to Raft, and all nodes apply the same committed configuration generation. Followers may also fetch status or recover from the control plane, but only the Raft leader proposes new cluster-wide config by default.

## 4. Components

### 4.1 Proxy node

Responsibilities:

- Load cluster identity and private key from configured secure storage.
- Establish authenticated, encrypted peer connections.
- Participate in Raft elections, log replication, snapshots, and membership changes.
- Submit a pending registration if the cluster has not yet been registered.
- On leadership, poll/fetch authorized configuration from the control plane.
- Verify control-plane signatures, cluster binding, version, and validity period before proposing config.
- Decrypt the configuration with the cluster private encryption key.
- Validate routes, filters, rate-limit policy, and listener changes before activation.
- Serve proxy traffic with hot configuration generations and graceful draining.
- Enforce local rate-limit buckets and consume cluster quota grants.
- Expose health/readiness and diagnostics endpoints, separately from configured proxy routes.

### 4.2 Control plane

Responsibilities:

- Expose a small authenticated API for registration, authorization, policy upload, config retrieval, and status.
- Persist registration state, cluster-to-policy mappings, policy versions, and audit events.
- Store the control-plane signing private key in protected storage; never return it from an API.
- Return the control-plane verification public key to a cluster only through a TLS-authenticated response after successful registration/authorization.
- Validate uploaded policy files, bind them to an authorized cluster, sign their canonical representation, and encrypt the resulting bundle to the cluster public encryption key.
- Provide configuration to the authenticated cluster leader, not to arbitrary pending registrations.
- Operate without a UI and without local policy authoring. Policy content enters through the CLI API.

The control plane is not part of proxy request processing and is not a Raft member.

### 4.3 CLI

Responsibilities:

- List pending registration requests and authorized clusters.
- Approve or reject pending registrations.
- Associate an approved cluster identity with a policy/configuration scope.
- Validate and push a local policy file to the control plane.
- Inspect policy versions, active/desired config generation, and cluster health reported by nodes.
- Print auditable results, including cluster ID, public-key fingerprint, policy version, and config digest.

CLI authentication to the control plane must use an operator identity (for example, mTLS or an OAuth/OIDC access token) with role-based permissions. Cluster registration approval and policy upload should be separately permissionable actions.

## 5. Identity, trust, and cryptography

### 5.1 Cluster identity

At initial cluster setup, generate:

- A stable random `cluster_id` (UUID or similarly collision-resistant identifier).
- A cluster identity key pair used to authenticate the cluster to the control plane and peers.
- A cluster encryption key pair used to decrypt configuration bundles.

The cluster private keys are stored in secure storage accessible to cluster members. They are not placed in the policy file, Raft log, CLI output, or ordinary logs. Separate identity and encryption keys so that the keys can have distinct rotation and usage rules. If the implementation intentionally uses one key pair for both, document the cryptographic limitations and use a vetted library that explicitly supports the chosen dual use.

The initial model uses a shared cluster identity across ephemeral nodes. This simplifies autoscaling and makes node replacement independent of registration. It also means a compromised node with access to shared private material can impersonate the cluster and decrypt cluster configuration. Key rotation is the recovery mechanism for that model.

### 5.2 Registration flow

1. A new cluster generates its `cluster_id` and public keys, then sends a registration request over TLS to the control plane.
2. The control plane records a `pending` registration containing the public keys, key fingerprints, creation time, and any operator-supplied metadata. Pending registrations receive no configuration and cannot join an authorized cluster.
3. The CLI lists pending registrations. An operator verifies the request and approves it, optionally associating an initial policy.
4. Approval changes the cluster to `authorized` and records the selected policy mapping. The control plane returns its policy-signing verification key and authorized cluster metadata over the authenticated TLS connection.
5. The leader obtains the signed/encrypted configuration and proposes it to Raft.

Generating a key pair and submitting its public key proves possession only if the request is signed by the corresponding private key; it does not establish authorization. Explicit approval is the authorization boundary. Apply request throttling and pending-record quotas to limit registration spam.

The control plane must reject duplicate active cluster IDs with different public keys unless an explicit key-rotation operation is underway. Approval and key changes must be auditable.

### 5.3 Two independent cryptographic guarantees

Every delivered configuration bundle must have both:

- **Control-plane signature:** The control plane signs a canonical bundle using its private signing key. Each node verifies with the registered control-plane public verification key. This proves authorization and integrity; a compromised leader cannot invent a valid policy.
- **Cluster encryption:** The control plane encrypts the bundle to the cluster public encryption key. Only holders of the matching cluster private key can decrypt it. Use standard hybrid public-key encryption (envelope encryption) from a maintained Rust cryptography library; do not invent a cipher or encrypt large payloads directly with a raw public-key primitive.

The signature covers at least `cluster_id`, `policy_id`, `config_version`, `issued_at`, `expires_at`, schema version, and the encrypted payload digest. Nodes verify the signature and bindings before decryption or activation. The encrypted payload contains the canonical policy/configuration document.

TLS remains required for transport. Encryption at the application bundle layer protects configuration when relayed or persisted in Raft snapshots; TLS protects the live connection. The control-plane verification key must be bootstrapped from the authenticated registration response and pinned/persisted by the cluster. Key rotation must be signed by the current key or performed through an explicit operator-approved trust reset.

### 5.4 Replay and rollback protection

- Reject bundles for a different `cluster_id`.
- Reject invalid signatures, unknown schema versions, expired bundles, or versions lower than the highest accepted version.
- Persist the highest accepted config version/digest in Raft state or durable cluster state.
- Require monotonically increasing versions for policy changes.
- Permit emergency rollback only as a new, higher version that restores earlier policy content.

## 6. Registration and control-plane API

The API may use HTTP/JSON over TLS for the first version. Use stable, versioned endpoints and explicit request/response schemas. Suggested endpoints:

- `POST /api/v1/registrations` — submit or refresh a signed pending cluster registration.
- `GET /api/v1/registrations?state=pending` — operator CLI lists pending requests.
- `POST /api/v1/registrations/{cluster_id}/approve` — operator approves and optionally maps a policy.
- `POST /api/v1/registrations/{cluster_id}/reject` — operator rejects a request.
- `GET /api/v1/clusters` and `GET /api/v1/clusters/{cluster_id}` — inspect cluster state and config status.
- `PUT /api/v1/clusters/{cluster_id}/policy` — CLI uploads a local policy file or selects a policy version.
- `POST /api/v1/policies/validate` — validate without activation.
- `GET /api/v1/clusters/{cluster_id}/config` — authenticated leader retrieves current desired signed/encrypted bundle.
- `POST /api/v1/clusters/{cluster_id}/status` — leader/nodes report applied version, health, and capabilities.

Use idempotency keys for registration approval and policy publication so retries do not create duplicate versions. API errors must distinguish authentication, authorization, invalid policy, stale version, and unavailable service.

## 7. Policy and configuration format

Use a versioned, declarative policy format, preferably YAML for operator readability with strict schema validation. Convert it to a canonical internal representation before hashing/signing. Reject unknown fields by default, unless a schema version explicitly allows extensions.

Initial policy should support:

- Listener addresses and protocols.
- Named upstreams and route matching (host, path prefix/exact match, method, headers where appropriate).
- Route actions (forward, reject, redirect, basic mock response).
- Ordered filters with typed parameters and explicit execution stage.
- Local rate-limit scopes and global quota scopes.
- Timeouts, maximum request/body sizes, and connection limits.
- Configuration version metadata and expiry policy.

Do not allow arbitrary executable scripts in policy. Validate references (each route target exists; each filter has valid parameters; limits are nonnegative and bounded; listener collisions are rejected).

For the initial product, the proxy may provide a basic mock upstream/web server whose responses and endpoints are defined by the policy. The implementation should still use the same route/filter pipeline as a real upstream proxy so that rate-limit and reload behavior is representative.

## 8. Raft cluster behavior

Use a mature Rust Raft implementation if it meets the requirements; isolate it behind an internal interface so the application is not coupled to library-specific APIs. Raft state must be durably stored.

Raft replicated state includes:

- Cluster ID and membership/configuration epoch.
- Latest committed signed/encrypted configuration envelope and its digest/version.
- Highest applied configuration version.
- Rate-limit quota grant records and fencing/epoch metadata.
- Operational metadata needed to recover safely.

Do not replicate individual request counter increments in the Raft log. That would put consensus on the request hot path.

Membership changes must use the Raft library’s safe membership-change mechanism. Authenticate peer connections using the cluster identity and verify that peer IDs match the committed Raft membership. A node not in the cluster must not join by simply reaching the Raft port.

The initial deployment must define how peers find one another (static seed list, operator-provided peer list, or deployment discovery adapter). Keep discovery behind an interface. Do not silently assume that the control plane is a peer-discovery service.

## 9. Proxy request path and rate limiting

### 9.1 Two-stage rate limiting

1. **Local stage:** Per-node in-memory token buckets or counters handle fast checks and absorb bursts. Keys are built from explicit policy descriptors such as user/API key, route, tenant, or source identity. Limit cache cardinality and define eviction behavior so eviction cannot accidentally reset an enforceable bucket without a safe policy.
2. **Global stage:** The cluster allocates bounded quota leases/tokens per global scope to nodes. Each node decrements its local leased budget without a network call per request. Nodes request replenishment from the elected quota authority in batches.

Global quota grants are agreed through Raft and include scope ID, member/node identity, amount, config version, grant ID, and fencing epoch/expiry. A grant must never be issued twice while an older grant can still be spent. On node loss, unused quota may be stranded until safe expiry/reclamation; document this availability/efficiency trade-off.

When a node cannot obtain more quota, behavior is policy-defined per scope:

- `fail_closed`: deny once local allocated quota is exhausted.
- `fail_open_bounded`: permit a configured, explicitly bounded emergency allowance and report it.

Default to `fail_closed` for strict contractual/security quotas and allow explicit bounded fail-open for availability-oriented limits. Emit metrics for local denials, global quota exhaustion, lease renewals, stranded grants, and degraded mode.

This design provides bounded cluster-wide enforcement without per-request consensus. It does not provide a perfectly synchronized counter value at every node. Exact global check-and-increment for each request would require request-path coordination and would reduce availability during loss of quorum.

## 10. Configuration validation and zero-drop activation

The phrase “restart with new configuration” must not mean terminating the current serving process before the replacement is ready. The default implementation must perform a **validated hot configuration generation swap**:

1. Decrypt, authenticate, parse, and validate a candidate configuration without changing the active one.
2. Prepare all new route/filter state and any new listeners. If any step fails, reject the candidate and keep the old generation active.
3. Bind new listeners before activation where possible. Reuse existing listener sockets for unchanged addresses.
4. Atomically publish the new immutable configuration generation for new requests.
5. Let in-flight requests and upgraded/streaming connections continue using the generation and resources they started with.
6. Drain removed/changed listeners and old upstream pools gracefully. Close them only after active work completes or a configured maximum drain timeout expires.
7. Report the applied version only after activation succeeds on that node.

This avoids a process restart for normal policy changes and preserves in-flight connections. Existing keep-alive connections may continue, but each new request on them should use the currently active generation unless protocol/session semantics require pinning the connection to its original generation. Define and document that behavior.

### 10.1 Process replacement when an executable restart is required

For binary upgrades or changes that cannot be hot-reloaded, use a **supervisor plus socket activation/inherited listening sockets**:

- The supervisor owns listening sockets and starts the new worker with inherited file descriptors (or equivalent platform-specific socket activation).
- The new worker loads and validates config, becomes ready, and signals readiness before traffic switches.
- The supervisor routes new accepts to the new worker while the old worker stops accepting and drains existing connections.
- Terminate the old worker only after drain completion or the configured deadline.

Do not call `fork()` from an already multithreaded Rust async process and continue executing Rust code in the child. If a fork/exec model is selected, fork only in a single-threaded supervisor before runtime threads exist, then immediately exec. Prefer a supervisor process and inherited sockets over in-process fork logic. Platform differences (especially Windows) must be handled explicitly; the first supported OS targets must be named in the implementation plan.

## 11. Persistence, snapshots, and restart behavior

- Persist Raft logs, stable state, and snapshots using an atomic and crash-safe storage strategy.
- Persist the latest accepted signed/encrypted config bundle and metadata.
- On boot, load the last known bundle, verify signature/version/expiry, decrypt, validate, and activate it before declaring readiness.
- The leader then fetches the latest desired config from the control plane. If the control plane is unavailable, continue with a still-valid cached config; if expired or absent, follow an explicit configured startup policy (not ready/fail closed by default).
- Snapshots must preserve enough data to restore cluster membership, config generation, and quota fencing state. Secrets/private keys must not be included in Raft snapshots.
- Use atomic file replacement and restrictive permissions for file-backed key/config storage. Production secure-storage integration should be an interface, not a hard-coded filesystem assumption.

## 12. Security and operations

- TLS on control-plane and peer APIs; authenticate both sides where cluster credentials are available.
- Separate operator authorization from cluster authentication.
- Keep signing private keys and cluster private keys out of logs, diagnostics, crash dumps where feasible, and Raft state.
- Audit registration approval/rejection, policy publication, key rotation, and operator identity.
- Apply request size, rate, and pending-registration limits.
- Expose readiness separately from liveness. A node without valid config can be live but not ready to serve.
- Expose metrics for Raft term/leader/quorum, config version/digest, activation failures, drain counts, rate-limit decisions, and quota state. Never label metrics with raw user/API keys.
- Use structured logs with redaction for secrets and sensitive policy values.
- Document behavior during loss of quorum, control-plane outage, expired config, key rotation, and node replacement.

## 13. Suggested Rust workspace

```text
crates/
  common/          shared types, errors, IDs, serialization, canonicalization
  crypto/          signing, verification, envelope encryption, key interfaces
  policy/          policy schema, parser, semantic validation
  control-plane/   headless API, persistence, registration, policy publication
  proxy/           HTTP server, routing, filters, reload generations, Raft node
  raft-state/      replicated state machine and persistence integration
  rate-limit/      local buckets and quota lease logic
  cli/             operator commands and control-plane client
```

Keep crypto operations behind narrow interfaces and use maintained crates. Pin dependency versions and publish a software bill of materials for releases. Serialization formats must be versioned; never rely on Rust struct layout as a wire format.

## 14. CLI command outline

Example command names (final syntax may vary):

```text
proxyctl registration list
proxyctl registration approve <cluster-id> --policy <policy-id>
proxyctl registration reject <cluster-id> --reason <text>
proxyctl cluster list
proxyctl cluster show <cluster-id>
proxyctl policy validate ./policy.yaml
proxyctl policy push <cluster-id> ./policy.yaml
proxyctl cluster status <cluster-id>
proxyctl cluster rotate-encryption-key <cluster-id> --public-key <file>
```

The CLI must show the public-key fingerprint and cluster ID before approval or key replacement, and require an explicit confirmation flag or interactive confirmation for destructive trust changes. Provide a noninteractive mode for automation with a clear audit identity.

## 15. Acceptance criteria

The implementation is acceptable when all of the following can be demonstrated:

1. A cluster can generate identity/encryption keys and create a pending registration without control-plane certificate issuance.
2. A pending cluster cannot retrieve policy/configuration or join an authorized Raft cluster.
3. The CLI can approve a registration and attach policy; rejected/unmapped registrations remain unable to obtain config.
4. The control plane validates a local policy uploaded by CLI, assigns a monotonically increasing version, signs it, encrypts it to the cluster public key, and returns it only to the authorized cluster.
5. A proxy node rejects tampered, unsigned, wrongly bound, expired, or rolled-back configuration.
6. A compromised leader that changes a signed policy envelope cannot cause followers to activate the altered policy.
7. Proxy nodes form a Raft group, elect a leader, commit configuration envelopes, and recover membership/config state after a node restart.
8. Config validation failure leaves the prior generation serving.
9. A successful config update routes new requests to the new generation while existing requests/streams complete on the old generation without connection drops during the drain window.
10. A node can restart using a still-valid cached config while the control plane is unavailable, then update after connectivity returns.
11. Local rate limiting works without network access per request; global quota leases are not double-issued, and behavior is defined when a lease expires or quorum is lost.
12. CLI and server audit registration approval, policy publication, and key rotation without logging secrets.

## 16. Decisions to record before production

The implementer should expose these as explicit configuration or deployment choices and document defaults:

- Supported operating systems and deployment modes.
- Peer discovery mechanism and Raft transport.
- Raft library and durable storage backend.
- Control-plane persistence backend and backup/restore procedure.
- Cluster private-key storage provider and rotation workflow.
- Policy format/schema and supported filter/route set.
- Config validity duration and behavior when expired.
- Rate-limit algorithm, quota lease sizes/renewal thresholds, and failure mode by scope.
- Maximum graceful drain duration and semantics for long-lived connections.
- Whether operators require two-person approval for registration or policy changes.

These are not reasons to block an initial prototype. Use documented development defaults, but do not silently carry prototype security or persistence defaults into production.
