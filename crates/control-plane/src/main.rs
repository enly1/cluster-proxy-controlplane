use clap::Parser;
use control_plane::auth::decode_hex;
use control_plane::routes::{build_router, AppState};
use control_plane::store::SqliteControlPlaneStore;
use control_plane::test_upstream::DynamicUpstreamRegistry;
use control_plane::tls::serve_tls;
use crypto::ControlPlaneSigningKeypair;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(name = "control-plane", about = "Cluster proxy control plane server")]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: SocketAddr,

    #[arg(long, default_value = "control-plane.db")]
    db_path: PathBuf,

    #[arg(long)]
    tls_cert: Option<PathBuf>,

    #[arg(long)]
    tls_key: Option<PathBuf>,

    #[arg(long)]
    signing_key_path: Option<PathBuf>,

    #[arg(long, env = "CP_OPERATOR_TOKEN")]
    operator_token: String,

    #[arg(long)]
    public_base_url: Option<String>,

    #[arg(long, default_value_t = 1000)]
    max_pending_registrations: usize,
}

fn load_or_create_signing_key(path: Option<&Path>) -> anyhow::Result<ControlPlaneSigningKeypair> {
    let Some(path) = path else {
        tracing::warn!("--signing-key-path not set; generating ephemeral signing keypair");
        return Ok(ControlPlaneSigningKeypair::generate());
    };

    if path.exists() {
        let bytes = fs::read(path)?;
        if bytes.len() == 32 {
            let arr: [u8; 32] = bytes.try_into().unwrap();
            return Ok(ControlPlaneSigningKeypair::from_bytes(&arr));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| anyhow::anyhow!("signing key file {} must be 32 raw bytes or 64-char hex", path.display()))?;
        let decoded = decode_hex(text.trim())
            .map_err(|_| anyhow::anyhow!("invalid hex in signing key file {}", path.display()))?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("signing key in {} must decode to 32 bytes", path.display()))?;
        return Ok(ControlPlaneSigningKeypair::from_bytes(&arr));
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let kp = ControlPlaneSigningKeypair::generate();
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(&kp.secret_bytes())?;
    file.sync_all()?;
    tracing::info!(
        path = %path.display(),
        fingerprint = %kp.fingerprint(),
        "generated new control-plane signing keypair"
    );
    Ok(kp)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "control_plane=info,tower_http=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let use_tls = match (&cli.tls_cert, &cli.tls_key) {
        (Some(_), Some(_)) => true,
        (None, None) => false,
        _ => anyhow::bail!("--tls-cert and --tls-key must either both be set or both be omitted"),
    };

    let public_base_url = cli.public_base_url.unwrap_or_else(|| {
        let scheme = if use_tls { "https" } else { "http" };
        format!("{scheme}://{}", cli.listen)
    });

    let store = Arc::new(SqliteControlPlaneStore::open(&cli.db_path)?);
    let cp_signing_key = Arc::new(load_or_create_signing_key(cli.signing_key_path.as_deref())?);
    let upstream_registry = Arc::new(DynamicUpstreamRegistry::new());

    let state = AppState {
        store,
        cp_signing_key,
        operator_token: cli.operator_token,
        public_base_url,
        upstream_registry,
        max_pending_registrations: cli.max_pending_registrations,
    };
    state.hydrate_upstream_registry().await?;

    let router = build_router(state);

    if let (Some(cert_path), Some(key_path)) = (&cli.tls_cert, &cli.tls_key) {
        serve_tls(cli.listen, cert_path, key_path, router).await?;
    } else {
        let listener = TcpListener::bind(cli.listen).await?;
        tracing::info!(addr = %listener.local_addr()?, "control-plane listening (plaintext HTTP)");
        axum::serve(listener, router).await?;
    }

    Ok(())
}
