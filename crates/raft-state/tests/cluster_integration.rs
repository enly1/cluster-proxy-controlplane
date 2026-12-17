use chrono::{Duration, Utc};
use common::{
    ClusterId, ConfigVersion, EncryptedBundle, FencingEpoch, PolicyId, SignedConfigEnvelope,
    SignedConfigMetadata, AAD_VERSION, ENVELOPE_SCHEMA_VERSION,
};
use openraft::{BasicNode, Config};
use raft_state::{
    handle_rpc_envelope, ClusterCommand, ClusterResponse, ConsensusEngine, KnownMemberVerifier,
    OpenRaftEngine, RaftRpcEnvelope, RaftRpcRequest, RaftRpcResponse, RaftStateError,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::time::{sleep, Duration as TokioDuration};

fn test_raft_config(cluster_name: &str) -> Config {
    Config {
        cluster_name: cluster_name.to_string(),
        heartbeat_interval: 100,
        election_timeout_min: 300,
        election_timeout_max: 600,
        ..Default::default()
    }
}

fn make_envelope(cluster_id: ClusterId, version: u64) -> SignedConfigEnvelope {
    let now = Utc::now();
    let bundle = EncryptedBundle {
        ephemeral_pubkey: [7u8; 32],
        nonce: [3u8; 12],
        ciphertext: vec![10, 20, 30, version as u8],
        aad_version: AAD_VERSION,
    };
    SignedConfigEnvelope {
        metadata: SignedConfigMetadata {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            cluster_id,
            policy_id: PolicyId::from("prod-edge"),
            config_version: ConfigVersion(version),
            issued_at: now,
            expires_at: now + Duration::hours(1),
            ciphertext_digest: bundle.ciphertext_digest(),
        },
        encrypted_bundle: bundle,
        signature: vec![0x55; 64],
    }
}

async fn wait_for_leader(nodes: &[Arc<OpenRaftEngine>]) -> usize {
    for _ in 0..100 {
        for (idx, node) in nodes.iter().enumerate() {
            if node.is_leader() {
                return idx;
            }
        }
        sleep(TokioDuration::from_millis(50)).await;
    }
    panic!("timed out waiting for Raft leader election");
}

async fn wait_for_version(nodes: &[Arc<OpenRaftEngine>], version: ConfigVersion) {
    for _ in 0..100 {
        if nodes
            .iter()
            .all(|n| n.state_snapshot().highest_accepted_version == version)
        {
            return;
        }
        sleep(TokioDuration::from_millis(50)).await;
    }
    panic!("timed out waiting for all nodes to apply version {}", version);
}

#[tokio::test]
async fn three_node_cluster_lifecycle_and_restart_recovery() {
    let tmp = TempDir::new().unwrap();
    let db_paths: Vec<_> = (1..=3)
        .map(|id| tmp.path().join(format!("node-{}.redb", id)))
        .collect();

    let cfg = test_raft_config("test-cluster");
    let mut nodes = Vec::new();
    for (idx, db_path) in db_paths.iter().enumerate() {
        let node_id = (idx + 1) as u64;
        let engine = OpenRaftEngine::start(node_id, "127.0.0.1:0", db_path, cfg.clone())
            .await
            .unwrap();
        nodes.push(Arc::new(engine));
    }

    let addrs: Vec<String> = nodes
        .iter()
        .map(|n| n.listen_addr().to_string())
        .collect();

    let mut members = BTreeMap::new();
    for (idx, addr) in addrs.iter().enumerate() {
        members.insert((idx + 1) as u64, BasicNode { addr: addr.clone() });
    }

    nodes[0].initialize_cluster(members).await.unwrap();
    let leader_idx = wait_for_leader(&nodes).await;
    let leader = &nodes[leader_idx];
    let follower_idx = (leader_idx + 1) % 3;

    // 1. Propose config v1
    let cluster_id = ClusterId::new();
    let v1 = leader
        .propose_config(make_envelope(cluster_id, 1))
        .await
        .unwrap();
    assert_eq!(v1, ConfigVersion(1));
    wait_for_version(&nodes, ConfigVersion(1)).await;

    // 2. Follower write returns NotLeader
    let follower_res = nodes[follower_idx]
        .propose_config(make_envelope(cluster_id, 2))
        .await;
    assert!(matches!(follower_res, Err(RaftStateError::NotLeader(_))));

    // 3. Stale/equal config v1 is rejected
    let stale_res = leader.propose_config(make_envelope(cluster_id, 1)).await;
    assert!(matches!(stale_res, Err(RaftStateError::ConfigRejected(_))));

    // 4. Propose config v2 and mark applied
    let v2 = leader
        .propose_config(make_envelope(cluster_id, 2))
        .await
        .unwrap();
    assert_eq!(v2, ConfigVersion(2));
    leader.mark_applied(v2).await.unwrap();
    wait_for_version(&nodes, ConfigVersion(2)).await;

    // 5. Quota grant: stale config_version rejected, current config_version accepted
    let stale_grant = leader
        .request_quota_grant("edge".to_string(), 500, 60, ConfigVersion(1))
        .await;
    assert!(matches!(stale_grant, Err(RaftStateError::QuotaDenied(_))));

    let grant = leader
        .request_quota_grant("edge".to_string(), 500, 60, ConfigVersion(2))
        .await
        .unwrap();
    assert_eq!(grant.amount, 500);
    assert_eq!(grant.config_version, ConfigVersion(2));

    // 6. Non-double-issued GrantId check via direct Raft client_write
    let dup_resp = leader
        .raft()
        .client_write(ClusterCommand::IssueQuotaGrant {
            scope: "edge".to_string(),
            node_id: leader.node_id(),
            amount: 500,
            grant_id: grant.grant_id,
            epoch: FencingEpoch(1),
            expires_at: Utc::now() + Duration::seconds(60),
            config_version: ConfigVersion(2),
        })
        .await
        .unwrap()
        .data;
    assert!(matches!(dup_resp, ClusterResponse::QuotaDenied(_)));

    // 7. Peer-ID verification hook rejects unknown node 999
    let verifier = KnownMemberVerifier;
    let unknown_rpc = RaftRpcEnvelope {
        sender_id: 999,
        request: RaftRpcRequest::Vote(openraft::raft::VoteRequest::new(
            openraft::Vote::new(10, 999),
            None,
        )),
    };
    let resp = handle_rpc_envelope(leader.raft(), &verifier, unknown_rpc).await;
    assert!(matches!(resp, RaftRpcResponse::Rejected(_)));

    // 8. Shutdown all 3 nodes and restart from redb on the same addresses
    for node in nodes.drain(..) {
        node.shutdown().await.unwrap();
    }

    let mut restarted = Vec::new();
    for (idx, db_path) in db_paths.iter().enumerate() {
        let node_id = (idx + 1) as u64;
        let engine = OpenRaftEngine::start(node_id, &addrs[idx], db_path, cfg.clone())
            .await
            .unwrap();
        restarted.push(Arc::new(engine));
    }

    // Verify recovered state immediately from redb
    for node in &restarted {
        let snap = node.state_snapshot();
        assert_eq!(snap.highest_accepted_version, ConfigVersion(2));
        assert!(snap.issued_grant_ids.contains(&grant.grant_id));
        assert_eq!(snap.cluster_id, Some(cluster_id));
    }

    let new_leader_idx = wait_for_leader(&restarted).await;
    let v3 = restarted[new_leader_idx]
        .propose_config(make_envelope(cluster_id, 3))
        .await
        .unwrap();
    assert_eq!(v3, ConfigVersion(3));
    wait_for_version(&restarted, ConfigVersion(3)).await;

    for node in restarted {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn dynamic_learner_and_membership_change() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_raft_config("dynamic-cluster");

    let n1 = Arc::new(
        OpenRaftEngine::start(1, "127.0.0.1:0", tmp.path().join("n1.redb"), cfg.clone())
            .await
            .unwrap(),
    );
    let n2 = Arc::new(
        OpenRaftEngine::start(2, "127.0.0.1:0", tmp.path().join("n2.redb"), cfg.clone())
            .await
            .unwrap(),
    );

    let mut init_members = BTreeMap::new();
    init_members.insert(
        1,
        BasicNode {
            addr: n1.listen_addr().to_string(),
        },
    );
    n1.initialize_cluster(init_members).await.unwrap();
    wait_for_leader(&[Arc::clone(&n1)]).await;

    n1.add_learner(2, n2.listen_addr().to_string())
        .await
        .unwrap();

    let mut new_voters = BTreeSet::new();
    new_voters.insert(1);
    new_voters.insert(2);
    n1.change_membership(new_voters).await.unwrap();

    let cluster_id = ClusterId::new();
    n1.propose_config(make_envelope(cluster_id, 1))
        .await
        .unwrap();
    wait_for_version(&[Arc::clone(&n1), Arc::clone(&n2)], ConfigVersion(1)).await;

    // Ensure GrantId cannot be double-issued even after membership change
    let g = n1
        .request_quota_grant("global".to_string(), 10, 0, ConfigVersion(1))
        .await
        .unwrap();
    sleep(TokioDuration::from_millis(20)).await;
    n1.reclaim_expired_grants().await.unwrap();
    assert!(!n1.state_snapshot().active_grants.contains_key(&g.grant_id));
    assert!(n1.state_snapshot().issued_grant_ids.contains(&g.grant_id));

    n1.shutdown().await.unwrap();
    n2.shutdown().await.unwrap();
}
