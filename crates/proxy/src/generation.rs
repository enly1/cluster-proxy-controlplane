use crate::error::ProxyError;
use crate::pipeline::serve_request;
use arc_swap::ArcSwapOption;
use chrono::{DateTime, Utc};
use common::{ConfigVersion, PolicyId, SignedConfigEnvelope, StoredClusterKeys};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use policy::{CanonicalPolicy, ListenerProtocol, ListenerSpec, PolicySpec};
use rate_limit::RateLimiter;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Immutable, validated proxy configuration generation.
pub struct ActiveGeneration {
    pub config_version: ConfigVersion,
    pub policy_id: PolicyId,
    pub policy_digest: String,
    pub canonical_policy: CanonicalPolicy,
    pub rate_limiter: Arc<RateLimiter>,
    pub http_client: reqwest::Client,
    pub in_flight: Arc<AtomicU64>,
}

impl ActiveGeneration {
    /// Increments the in-flight request counter and returns an RAII guard that
    /// decrements it when dropped (including when a streaming body finishes).
    pub fn enter_request(&self) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        InFlightGuard {
            in_flight: Arc::clone(&self.in_flight),
        }
    }

    pub fn in_flight_count(&self) -> u64 {
        self.in_flight.load(Ordering::Acquire)
    }
}

/// RAII guard tracking an in-flight request or response stream on an [`ActiveGeneration`].
pub struct InFlightGuard {
    in_flight: Arc<AtomicU64>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Verifies, decrypts, parses, and constructs a new [`ActiveGeneration`] without
/// mutating any currently active generation.
pub fn prepare_generation(
    envelope: &SignedConfigEnvelope,
    cp_verifying_key: &[u8; 32],
    cluster_keys: &StoredClusterKeys,
    min_version_exclusive: ConfigVersion,
    now: DateTime<Utc>,
    ca_pem: Option<&[u8]>,
) -> Result<ActiveGeneration, ProxyError> {
    let plaintext = crypto::verify_and_decrypt_bundle(
        cp_verifying_key,
        &cluster_keys.encryption_secret_bytes,
        envelope,
        cluster_keys.cluster_id,
        min_version_exclusive,
        now,
    )?;

    let canonical_policy = parse_and_validate_policy_bytes(&plaintext)?;

    let spec_policy_id = &canonical_policy.spec().metadata.policy_id;
    if spec_policy_id != &envelope.metadata.policy_id {
        return Err(ProxyError::PolicyIdMismatch {
            envelope: envelope.metadata.policy_id.0.clone(),
            spec: spec_policy_id.0.clone(),
        });
    }

    let policy_digest = canonical_policy.digest_hex();
    let http_client = build_upstream_http_client(
        canonical_policy.spec().limits.request_timeout_ms,
        ca_pem,
    )?;

    Ok(ActiveGeneration {
        config_version: envelope.metadata.config_version,
        policy_id: envelope.metadata.policy_id.clone(),
        policy_digest,
        canonical_policy,
        rate_limiter: Arc::new(RateLimiter::new()),
        http_client,
        in_flight: Arc::new(AtomicU64::new(0)),
    })
}

fn parse_and_validate_policy_bytes(bytes: &[u8]) -> Result<CanonicalPolicy, ProxyError> {
    if let Ok(spec) = serde_json::from_slice::<PolicySpec>(bytes) {
        policy::validate_spec(&spec)?;
        return Ok(CanonicalPolicy::new(spec));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| ProxyError::InvalidConfig(format!("policy payload is not valid UTF-8: {e}")))?;
    Ok(policy::parse_and_validate_yaml(text)?)
}

pub(crate) fn build_upstream_http_client(
    timeout_ms: u64,
    ca_pem: Option<&[u8]>,
) -> Result<reqwest::Client, ProxyError> {
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_millis(timeout_ms.max(1)))
        .redirect(reqwest::redirect::Policy::none());

    if let Some(pem) = ca_pem {
        let cert = reqwest::Certificate::from_pem(pem)
            .map_err(|e| ProxyError::Tls(format!("invalid CA PEM certificate: {e}")))?;
        builder = builder.add_root_certificate(cert);
    }

    Ok(builder.build()?)
}

struct ListenerBinding {
    bind_addr: String,
    local_addr: SocketAddr,
    protocol: ListenerProtocol,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

/// Manages hot-swappable [`ActiveGeneration`] instances, bound listeners, and graceful draining.
pub struct GenerationManager {
    active: Arc<ArcSwapOption<ActiveGeneration>>,
    listener_handles: Mutex<HashMap<String, ListenerBinding>>,
    inherited_listeners: std::sync::Mutex<HashMap<String, std::net::TcpListener>>,
    activation_failures: Arc<AtomicU64>,
    draining_count: Arc<AtomicU64>,
    max_drain_timeout: Duration,
}

impl GenerationManager {
    pub fn new(max_drain_timeout: Duration) -> Self {
        Self {
            active: Arc::new(ArcSwapOption::from(None)),
            listener_handles: Mutex::new(HashMap::new()),
            inherited_listeners: std::sync::Mutex::new(HashMap::new()),
            activation_failures: Arc::new(AtomicU64::new(0)),
            draining_count: Arc::new(AtomicU64::new(0)),
            max_drain_timeout,
        }
    }

    /// Registers pre-bound inherited listeners (e.g. from a supervisor across exec).
    pub fn register_inherited_listeners(
        &self,
        listeners: HashMap<String, std::net::TcpListener>,
    ) {
        let mut guard = self
            .inherited_listeners
            .lock()
            .expect("inherited_listeners lock poisoned");
        for (addr, l) in listeners {
            guard.insert(addr, l);
        }
    }

    pub fn active(&self) -> Option<Arc<ActiveGeneration>> {
        self.active.load_full()
    }

    pub fn active_handle(&self) -> Arc<ArcSwapOption<ActiveGeneration>> {
        Arc::clone(&self.active)
    }

    pub fn activation_failures(&self) -> u64 {
        self.activation_failures.load(Ordering::Relaxed)
    }

    pub fn record_activation_failure(&self) {
        self.activation_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn draining_count(&self) -> u64 {
        self.draining_count.load(Ordering::Relaxed)
    }

    pub async fn listener_addrs(&self) -> HashMap<String, SocketAddr> {
        self.listener_handles
            .lock()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.local_addr))
            .collect()
    }

    /// Atomically swaps in `new_gen` without modifying listeners, draining any previous generation.
    pub fn swap_generation(&self, new_gen: ActiveGeneration) -> Arc<ActiveGeneration> {
        let new_arc = Arc::new(new_gen);
        let prev = self.active.swap(Some(Arc::clone(&new_arc)));
        if let Some(old_gen) = prev {
            self.spawn_drain_task(old_gen);
        }
        new_arc
    }

    /// Binds any new/changed listeners before swapping, then atomically swaps the active
    /// generation, shuts down removed listeners, and gracefully drains the previous generation.
    pub async fn activate_generation(
        &self,
        new_gen: ActiveGeneration,
    ) -> Result<Vec<(String, SocketAddr)>, ProxyError> {
        let desired_listeners: Vec<ListenerSpec> =
            new_gen.canonical_policy.spec().listeners.clone();

        let mut handles_guard = self.listener_handles.lock().await;

        let mut reused = HashSet::new();
        let mut to_bind = Vec::new();

        for spec in &desired_listeners {
            if let Some(existing) = handles_guard.get(&spec.name) {
                if existing.bind_addr == spec.bind_addr && existing.protocol == spec.protocol {
                    reused.insert(spec.name.clone());
                    continue;
                }
            }
            to_bind.push(spec.clone());
        }

        // Bind all new/changed listeners BEFORE swapping the active generation.
        let mut newly_bound: Vec<(ListenerSpec, TcpListener, SocketAddr)> =
            Vec::with_capacity(to_bind.len());

        for spec in to_bind {
            let tcp_listener = match self.bind_listener(&spec.bind_addr).await {
                Ok(l) => l,
                Err(err) => {
                    self.activation_failures.fetch_add(1, Ordering::Relaxed);
                    drop(newly_bound);
                    return Err(err);
                }
            };
            let local_addr = tcp_listener.local_addr()?;
            newly_bound.push((spec, tcp_listener, local_addr));
        }

        // Swap the active generation atomically.
        let prev = self.active.swap(Some(Arc::new(new_gen)));
        if let Some(old_gen) = prev {
            self.spawn_drain_task(old_gen);
        }

        // Shut down listeners that are removed or replaced.
        let desired_names: HashSet<String> =
            desired_listeners.iter().map(|l| l.name.clone()).collect();
        let old_keys: Vec<String> = handles_guard
            .keys()
            .filter(|k| !reused.contains(*k))
            .cloned()
            .collect();

        for key in old_keys {
            if let Some(mut binding) = handles_guard.remove(&key) {
                if let Some(tx) = binding.shutdown_tx.take() {
                    let _ = tx.send(());
                }
                if !desired_names.contains(&key) {
                    debug!(listener = %key, "removed obsolete listener");
                } else {
                    debug!(listener = %key, "replaced listener with updated binding");
                }
            }
        }

        // Spawn accept loops for newly bound listeners.
        for (spec, tcp_listener, local_addr) in newly_bound {
            if spec.protocol == ListenerProtocol::Https {
                warn!(
                    listener = %spec.name,
                    addr = %local_addr,
                    "HTTPS listener requested without server TLS cert config; serving plain HTTP on socket"
                );
            }
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let active_ref = Arc::clone(&self.active);
            let listener_name = spec.name.clone();
            let task = tokio::spawn(run_listener_loop(
                tcp_listener,
                listener_name,
                active_ref,
                shutdown_rx,
            ));

            info!(listener = %spec.name, addr = %local_addr, "bound proxy listener");
            handles_guard.insert(
                spec.name.clone(),
                ListenerBinding {
                    bind_addr: spec.bind_addr,
                    local_addr,
                    protocol: spec.protocol,
                    shutdown_tx: Some(shutdown_tx),
                    task,
                },
            );
        }

        let mut bound_addrs = Vec::with_capacity(desired_listeners.len());
        for spec in &desired_listeners {
            if let Some(binding) = handles_guard.get(&spec.name) {
                bound_addrs.push((spec.name.clone(), binding.local_addr));
            }
        }

        Ok(bound_addrs)
    }

    async fn bind_listener(&self, bind_addr: &str) -> Result<TcpListener, ProxyError> {
        let inherited = {
            let mut guard = self
                .inherited_listeners
                .lock()
                .expect("inherited_listeners lock poisoned");
            guard.remove(bind_addr)
        };

        if let Some(std_listener) = inherited {
            std_listener
                .set_nonblocking(true)
                .map_err(|e| ProxyError::ListenerBind {
                    addr: bind_addr.to_string(),
                    source: e,
                })?;
            return TcpListener::from_std(std_listener).map_err(|e| ProxyError::ListenerBind {
                addr: bind_addr.to_string(),
                source: e,
            });
        }

        TcpListener::bind(bind_addr)
            .await
            .map_err(|e| ProxyError::ListenerBind {
                addr: bind_addr.to_string(),
                source: e,
            })
    }

    fn spawn_drain_task(&self, old_gen: Arc<ActiveGeneration>) {
        let draining_count = Arc::clone(&self.draining_count);
        let max_drain = self.max_drain_timeout;
        let version = old_gen.config_version;
        draining_count.fetch_add(1, Ordering::Relaxed);

        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + max_drain;
            loop {
                let remaining = old_gen.in_flight.load(Ordering::Acquire);
                if remaining == 0 {
                    debug!(config_version = %version, "old generation drained cleanly");
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    warn!(
                        config_version = %version,
                        in_flight = remaining,
                        "generation drain timeout reached with requests still in flight"
                    );
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            draining_count.fetch_sub(1, Ordering::Relaxed);
        });
    }

    /// Returns all currently bound listener addresses keyed by listener name.
    pub async fn bound_listeners(&self) -> HashMap<String, SocketAddr> {
        let guard = self.listener_handles.lock().await;
        guard
            .iter()
            .map(|(k, v)| (k.clone(), v.local_addr))
            .collect()
    }

    /// Shuts down all active listeners.
    pub async fn shutdown_listeners(&self) {
        let mut guard = self.listener_handles.lock().await;
        for (_, mut binding) in guard.drain() {
            if let Some(tx) = binding.shutdown_tx.take() {
                let _ = tx.send(());
            }
            binding.task.abort();
        }
    }
}

async fn run_listener_loop(
    listener: TcpListener,
    listener_name: String,
    active: Arc<ArcSwapOption<ActiveGeneration>>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            accept_res = listener.accept() => {
                let (stream, peer_addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(listener = %listener_name, error = %err, "listener accept error");
                        continue;
                    }
                };
                let active_ref = Arc::clone(&active);
                let l_name = listener_name.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: hyper::Request<Incoming>| {
                        let active_inner = Arc::clone(&active_ref);
                        let name_inner = l_name.clone();
                        async move {
                            let resp = match active_inner.load_full() {
                                Some(gen) => serve_request(gen, &name_inner, Some(peer_addr), req).await,
                                None => axum::response::Response::builder()
                                    .status(hyper::StatusCode::SERVICE_UNAVAILABLE)
                                    .body(axum::body::Body::from("no active configuration"))
                                    .expect("valid 503 response"),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });

                    if let Err(err) = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, service)
                        .await
                    {
                        debug!(error = %err, "connection closed");
                    }
                });
            }
        }
    }
}
