# `raft-state`

Replicated cluster state machine, durable `redb` persistence, and authenticated peer RPC transport built on `openraft` (`0.9`).

## Modules

- `state_machine.rs`: `ClusterCommand` (`CommitConfigEnvelope`, `MarkConfigApplied`, `IssueQuotaGrant`, `ExpireQuotaGrants`), `ClusterResponse`, `QuotaGrant`, and `ReplicatedState`. Enforces monotonic `ConfigVersion` and non-double-issued `GrantId`s inside `apply()`. Snapshots never contain private keys.
- `storage.rs`: `TypeConfig` and `RedbRaftStorage` (`raft_logs` and `raft_meta` tables in `redb`) implementing `openraft::storage::RaftStorage`, `RaftLogReader`, and `RaftSnapshotBuilder`.
- `network.rs`: Length-prefixed TCP JSON `TcpRaftNetworkFactory` and `spawn_rpc_server` with `PeerVerifier` / `KnownMemberVerifier` hooks to reject unknown peers.
- `engine.rs`: `ConsensusEngine` async trait and `OpenRaftEngine` implementation.
- `error.rs`: `RaftStateError`.

## Testing

```bash
cargo test -p raft-state
```
