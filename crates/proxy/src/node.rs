use crate::admin::{build_admin_router, AdminState};
use crate::cp_client::ControlPlaneProxyClient;
use crate::error::ProxyError;
use crate::generation::{prepare_generation, GenerationManager};
use chrono::Utc;
use common::{
    ClusterStatusReport, ConfigVersion, RegistrationState, SecretStore, StoredClusterKeys,
};
use crypto::{ClusterEncryptionKeypair, ClusterIdentityKeypair, FileSecretStore};
use raft_state::{default_raft_config, ConsensusEngine, OpenRaftEngine};
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{watch, RwLock};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

#[derive(Debug, Clone)]
pub struct ProxyNodeConfig {
    pub node_id: u64,
    pub raft_addr: String,
    pub admin_addr: String,
    pub data_dir: PathBuf,
    pub control_plane_url: String,
    pub ca_cert_pem: Option<Vec<u8>>,
    pub peers: Vec<(u64, String)>,
    pub bootstrap: bool,
    pub poll_interval: Duration,
    pub drain_timeout: Duration,
}

impl Default for ProxyNodeConfig {
    fn default() -> Self {
        Self {
            node_id: 1,
            raft_addr: "127.0.0.1:7001".to_string(),
            admin_addr: "127.0.0.1:9090".to_string(),
            data_dir: PathBuf::from("./proxy-data"),
            control_plane_url: "http://127.0.0.1:8080".to_string(),
            ca_cert_pem: None,
            peers: Vec::new(),
            bootstrap: false,
            poll_interval: Duration::from_secs(30),
            drain_timeout: Duration::from_secs(10),
        }
    }
}

pub struct ProxyNode {
    pub config: ProxyNodeConfig,
    pub cluster_keys: StoredClusterKeys,
    pub generation_manager: Arc<GenerationManager>,
    pub raft: Arc<OpenRaftEngine>,
    pub raft_is_leader: Arc<AtomicBool>,
    pub admin_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl ProxyNode {
    pub async fn start(
        config: ProxyNodeConfig,
        inherited_listeners: HashMap<String, std::net::TcpListener>,
    ) -> Result<Self, ProxyError> {
        std::fs::create_dir_all(&config.data_dir)?;
        let secret_store = Arc::new(FileSecretStore::new(config.data_dir.join("secrets")));

        let cluster_keys = match secret_store.load_cluster_keys().await? {
            Some(keys) => keys,
            None => {
                let identity = ClusterIdentityKeypair::generate();
                let encryption = ClusterEncryptionKeypair::generate();
                let keys = StoredClusterKeys {
                    cluster_id: common::ClusterId::new(),
                    identity_secret_bytes: identity.secret_bytes(),
                    encryption_secret_bytes: encryption.secret_bytes(),
                };
                secret_store.save_cluster_keys(&keys).await?;
                info!(cluster_id = %keys.cluster_id, "generated and persisted new cluster keys");
                keys
            }
        };

        let cp_vkey_initial = secret_store.load_control_plane_verifying_key().await?;
        let cp_verifying_key = Arc::new(RwLock::new(cp_vkey_initial));

        let raft = Arc::new(
            OpenRaftEngine::start(
                config.node_id,
                &config.raft_addr,
                config.data_dir.join("raft.redb"),
                default_raft_config(),
            )
            .await?,
        );
        info!(
            node_id = config.node_id,
            raft_addr = %config.raft_addr,
            peers = ?config.peers,
            bootstrap = config.bootstrap,
            "proxy node joined raft cluster"
        );

        if config.bootstrap {
            let mut members_json = serde_json::Map::new();
            members_json.insert(
                config.node_id.to_string(),
                serde_json::json!({ "addr": raft.listen_addr().to_string() }),
            );
            for (peer_id, peer_addr) in &config.peers {
                members_json.insert(
                    peer_id.to_string(),
                    serde_json::json!({ "addr": peer_addr }),
                );
            }
            let members = serde_json::from_value(serde_json::Value::Object(members_json))?;
            if let Err(err) = raft.initialize_cluster(members).await {
                debug!(error = %err, "raft initialize_cluster skipped (may already be initialized)");
            }
        }

        let generation_manager = Arc::new(GenerationManager::new(config.drain_timeout));
        if !inherited_listeners.is_empty() {
            generation_manager.register_inherited_listeners(inherited_listeners);
        }

        // Hydrate cached envelope from Raft state before declaring /readyz.
        if let (Some(cp_key), Some(cached_envelope)) = (
            cp_vkey_initial,
            raft.state_snapshot().latest_envelope,
        ) {
            match prepare_generation(
                &cached_envelope,
                &cp_key,
                &cluster_keys,
                ConfigVersion::ZERO,
                Utc::now(),
                config.ca_cert_pem.as_deref(),
            ) {
                Ok(gen) => {
                    if let Err(err) = generation_manager.activate_generation(gen).await {
                        generation_manager.record_activation_failure();
                        warn!(error = %err, "failed to activate cached envelope on boot");
                    } else {
                        info!(
                            config_version = %cached_envelope.metadata.config_version,
                            "activated cached configuration generation on boot"
                        );
                    }
                }
                Err(err) => {
                    generation_manager.record_activation_failure();
                    warn!(error = %err, "cached envelope failed verification on boot");
                }
            }
        }

        let raft_is_leader = Arc::new(AtomicBool::new(raft.is_leader()));
        let admin_state =
            AdminState::with_leader_flag(Arc::clone(&generation_manager), Arc::clone(&raft_is_leader));
        let admin_router = build_admin_router(admin_state);

        let admin_listener = TcpListener::bind(&config.admin_addr)
            .await
            .map_err(|e| ProxyError::ListenerBind {
                addr: config.admin_addr.clone(),
                source: e,
            })?;
        let admin_addr = admin_listener.local_addr()?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let admin_task = {
            let mut rx = shutdown_tx.subscribe();
            tokio::spawn(async move {
                let server = axum::serve(admin_listener, admin_router).with_graceful_shutdown(async move {
                    let _ = rx.wait_for(|v| *v).await;
                });
                if let Err(err) = server.await {
                    error!(error = %err, "admin server exited with error");
                }
            })
        };

        let cp_client = ControlPlaneProxyClient::new(
            config.control_plane_url.clone(),
            config.ca_cert_pem.as_deref(),
        )?;

        let mut tasks = vec![admin_task];

        // Registration & control-plane key pinning loop.
        {
            let cp_client = cp_client.clone();
            let secret_store = Arc::clone(&secret_store);
            let cp_vkey = Arc::clone(&cp_verifying_key);
            let keys = cluster_keys.clone();
            let poll_interval = config.poll_interval;
            let node_id = config.node_id;
            let mut rx = shutdown_tx.subscribe();

            tasks.push(tokio::spawn(async move {
                let identity = ClusterIdentityKeypair::from_bytes(&keys.identity_secret_bytes);
                let encryption = ClusterEncryptionKeypair::from_bytes(&keys.encryption_secret_bytes);
                let mut metadata = BTreeMap::new();
                metadata.insert("node_id".to_string(), node_id.to_string());

                loop {
                    let pinned = *cp_vkey.read().await;
                    if pinned.is_none() {
                        match cp_client
                            .register_cluster(
                                keys.cluster_id,
                                &identity,
                                encryption.public_key_bytes(),
                                metadata.clone(),
                            )
                            .await
                        {
                            Ok(resp) => match resp.state {
                                RegistrationState::Authorized => {
                                    if let Some(key) = resp.control_plane_verifying_key {
                                        if let Err(err) =
                                            secret_store.save_control_plane_verifying_key(&key).await
                                        {
                                            warn!(error = %err, "failed to persist pinned control-plane key");
                                        } else {
                                            *cp_vkey.write().await = Some(key);
                                            info!(cluster_id = %keys.cluster_id, "cluster authorized and control-plane key pinned");
                                        }
                                    }
                                }
                                RegistrationState::Pending => {
                                    debug!(cluster_id = %keys.cluster_id, "cluster registration pending approval");
                                }
                                RegistrationState::Rejected => {
                                    warn!(cluster_id = %keys.cluster_id, "cluster registration rejected by control plane");
                                }
                            },
                            Err(err) => {
                                debug!(error = %err, "registration request failed");
                            }
                        }
                    }

                    tokio::select! {
                        _ = tokio::time::sleep(poll_interval) => {}
                        _ = rx.wait_for(|v| *v) => break,
                    }
                }
            }));
        }

        // Leader config poll loop + all-node apply + quota replenishment loop.
        {
            let cp_client = cp_client.clone();
            let cp_vkey = Arc::clone(&cp_verifying_key);
            let keys = cluster_keys.clone();
            let raft = Arc::clone(&raft);
            let raft_is_leader = Arc::clone(&raft_is_leader);
            let gen_mgr = Arc::clone(&generation_manager);
            let ca_pem = config.ca_cert_pem.clone();
            let poll_interval = config.poll_interval;
            let node_id = common::NodeId(config.node_id);

            tasks.push(tokio::spawn(async move {
                let identity = ClusterIdentityKeypair::from_bytes(&keys.identity_secret_bytes);
                let mut last_cp_poll: Option<tokio::time::Instant> = None;
                let mut last_known_leader: Option<Option<common::NodeId>> = None;
                let apply_tick = Duration::from_millis(250);

                loop {
                    let is_leader = raft.is_leader();
                    let current_leader = raft.current_leader();
                    raft_is_leader.store(is_leader, Ordering::Relaxed);

                    if last_known_leader != Some(current_leader) {
                        last_known_leader = Some(current_leader);
                        info!(
                            node_id = %node_id,
                            leader_id = ?current_leader,
                            is_leader = is_leader,
                            "raft leadership state updated"
                        );
                    }

                    let pinned_key = *cp_vkey.read().await;

                    if let Some(cp_key) = pinned_key {
                        let poll_due = last_cp_poll
                            .map(|t| t.elapsed() >= poll_interval)
                            .unwrap_or(true);

                        // Leader polls control plane for newer config versions on poll_interval.
                        if is_leader && poll_due {
                            last_cp_poll = Some(tokio::time::Instant::now());
                            match cp_client
                                .get_cluster_config(keys.cluster_id, config.node_id, &identity)
                                .await
                            {
                                Ok(Some(envelope)) => {
                                    let highest = raft.state_snapshot().highest_accepted_version;
                                    if envelope.metadata.config_version > highest {
                                        info!(
                                            node_id = %node_id,
                                            policy_id = %envelope.metadata.policy_id,
                                            version = %envelope.metadata.config_version,
                                            "leader retrieved new policy from control plane; proposing to raft"
                                        );
                                        if let Err(err) = raft.propose_config(envelope).await {
                                            warn!(error = %err, "leader failed to propose config envelope to raft");
                                        }
                                    }
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    debug!(error = %err, "leader config poll failed");
                                }
                            }
                        }

                        // All nodes check Raft state every 250ms and apply newly committed envelopes.
                        if let Some(latest_env) = raft.state_snapshot().latest_envelope {
                            let active_ver = gen_mgr
                                .active()
                                .map(|g| g.config_version)
                                .unwrap_or(ConfigVersion::ZERO);

                            if latest_env.metadata.config_version > active_ver {
                                info!(
                                    node_id = %node_id,
                                    from_version = %active_ver,
                                    to_version = %latest_env.metadata.config_version,
                                    policy_id = %latest_env.metadata.policy_id,
                                    is_leader = is_leader,
                                    "received committed policy update from raft; preparing hot reload"
                                );
                                match prepare_generation(
                                    &latest_env,
                                    &cp_key,
                                    &keys,
                                    active_ver,
                                    Utc::now(),
                                    ca_pem.as_deref(),
                                ) {
                                    Ok(new_gen) => {
                                        let ver = new_gen.config_version;
                                        let policy_id = new_gen.policy_id.clone();
                                        let digest = new_gen.policy_digest.clone();
                                        let routes: Vec<String> = new_gen
                                            .canonical_policy
                                            .spec()
                                            .routes
                                            .iter()
                                            .map(|r| {
                                                r.match_rule
                                                    .path_prefix
                                                    .clone()
                                                    .or_else(|| r.match_rule.path_exact.clone())
                                                    .unwrap_or_else(|| "/".to_string())
                                            })
                                            .collect();
                                        match gen_mgr.activate_generation(new_gen).await {
                                            Ok(_) => {
                                                info!(
                                                    node_id = %node_id,
                                                    policy_id = %policy_id,
                                                    version = %ver,
                                                    digest = %digest,
                                                    routes = ?routes,
                                                    "hot reload complete: new policy generation active"
                                                );
                                                let _ = raft.mark_applied(ver).await;
                                                let report = ClusterStatusReport {
                                                    node_id,
                                                    applied_version: ver,
                                                    config_digest: Some(digest),
                                                    healthy: true,
                                                    raft_leader: is_leader,
                                                    reported_at: Utc::now(),
                                                };
                                                if let Err(err) = cp_client
                                                    .report_status(keys.cluster_id, &identity, &report)
                                                    .await
                                                {
                                                    debug!(error = %err, "failed to report cluster status");
                                                }
                                            }
                                            Err(err) => {
                                                gen_mgr.record_activation_failure();
                                                warn!(error = %err, version = %ver, "failed to activate new generation");
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        gen_mgr.record_activation_failure();
                                        warn!(error = %err, "failed to prepare generation from raft state");
                                    }
                                }
                            }
                        }
                    }

                    // Global quota replenishment check.
                    if let Some(active_gen) = gen_mgr.active() {
                        if is_leader {
                            for (scope, spec) in &active_gen.canonical_policy.spec().rate_limits.global_scopes {
                                if active_gen.rate_limiter.global().needs_replenishment(scope, spec) {
                                    match raft
                                        .request_quota_grant(
                                            scope.clone(),
                                            spec.lease_size,
                                            spec.lease_ttl_secs,
                                            active_gen.config_version,
                                        )
                                        .await
                                    {
                                        Ok(grant) => {
                                            active_gen.rate_limiter.global().apply_grant(
                                                scope,
                                                grant.grant_id,
                                                grant.epoch,
                                                grant.amount,
                                                grant.expires_at,
                                            );
                                        }
                                        Err(err) => {
                                            debug!(scope = %scope, error = %err, "quota grant request failed");
                                        }
                                    }
                                }
                            }
                        }
                    }

                    tokio::select! {
                        _ = tokio::time::sleep(apply_tick) => {}
                        _ = shutdown_rx.wait_for(|v| *v) => break,
                    }
                }
            }));
        }

        Ok(Self {
            config,
            cluster_keys,
            generation_manager,
            raft,
            raft_is_leader,
            admin_addr,
            shutdown_tx,
            tasks,
        })
    }

    pub async fn shutdown(self) -> Result<(), ProxyError> {
        let _ = self.shutdown_tx.send(true);
        self.generation_manager.shutdown_listeners().await;
        for task in self.tasks {
            let _ = task.await;
        }
        self.raft.shutdown().await?;
        Ok(())
    }
}
