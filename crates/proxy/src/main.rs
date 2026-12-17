use anyhow::Context;
use clap::Parser;
use proxy::node::{ProxyNode, ProxyNodeConfig};
use proxy::supervisor::{adopt_inherited_listeners, parse_inherited_fd_specs};
use std::path::PathBuf;
use std::time::Duration;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "proxy", about = "Cluster-native encrypted-config data-plane proxy")]
struct Cli {
    #[arg(long, default_value_t = 1)]
    node_id: u64,

    #[arg(long, default_value = "127.0.0.1:7001")]
    raft_addr: String,

    #[arg(long, default_value = "127.0.0.1:9090")]
    admin_addr: String,

    #[arg(long, default_value = "./proxy-data")]
    data_dir: PathBuf,

    #[arg(long, default_value = "http://127.0.0.1:8080")]
    control_plane_url: String,

    #[arg(long)]
    ca_cert: Option<PathBuf>,

    /// Comma-separated or repeated peer specs: `<node_id>=<raft_addr>`.
    #[arg(long, value_delimiter = ',')]
    peers: Vec<String>,

    #[arg(long, default_value_t = false)]
    bootstrap: bool,

    /// Inherited listening socket FDs (`<bind_addr>=<fd>`) passed by a supervisor.
    #[arg(long, value_delimiter = ',')]
    inherited_fds: Vec<String>,

    #[arg(long, default_value_t = 30000)]
    poll_interval_ms: u64,

    #[arg(long, default_value_t = 10000)]
    drain_timeout_ms: u64,
}

fn parse_peers(raw: &[String]) -> anyhow::Result<Vec<(u64, String)>> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (id_str, addr) = trimmed
            .split_once('=')
            .with_context(|| format!("invalid peer '{trimmed}': expected '<node_id>=<addr>'"))?;
        let id = id_str
            .trim()
            .parse::<u64>()
            .with_context(|| format!("invalid peer node id in '{trimmed}'"))?;
        out.push((id, addr.trim().to_string()));
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let peers = parse_peers(&cli.peers)?;
    let ca_cert_pem = match &cli.ca_cert {
        Some(path) => Some(
            std::fs::read(path)
                .with_context(|| format!("failed to read CA cert at {}", path.display()))?,
        ),
        None => None,
    };

    let fd_specs = parse_inherited_fd_specs(&cli.inherited_fds)?;
    let inherited_listeners = adopt_inherited_listeners(&fd_specs)?;

    let config = ProxyNodeConfig {
        node_id: cli.node_id,
        raft_addr: cli.raft_addr,
        admin_addr: cli.admin_addr,
        data_dir: cli.data_dir,
        control_plane_url: cli.control_plane_url,
        ca_cert_pem,
        peers,
        bootstrap: cli.bootstrap,
        poll_interval: Duration::from_millis(cli.poll_interval_ms),
        drain_timeout: Duration::from_millis(cli.drain_timeout_ms),
    };

    let node = ProxyNode::start(config, inherited_listeners).await?;
    info!(
        node_id = cli.node_id,
        cluster_id = %node.cluster_keys.cluster_id,
        admin_addr = %node.admin_addr,
        "proxy node started"
    );

    tokio::signal::ctrl_c().await?;
    info!("shutdown signal received, draining proxy node");
    node.shutdown().await?;
    Ok(())
}
