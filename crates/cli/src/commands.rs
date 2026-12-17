use crate::client::ControlPlaneClient;
use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use common::{
    ApproveRegistrationResponse, AuditEvent, ClusterId, ClusterSummary, KeyFingerprint, PolicyId,
    PushPolicyResponse, RegistrationRecord, RegistrationState, RotateEncryptionKeyResponse,
};
use policy::CanonicalPolicy;
use serde::Serialize;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Table,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RegistrationStateArg {
    Pending,
    Authorized,
    Rejected,
}

impl From<RegistrationStateArg> for RegistrationState {
    fn from(arg: RegistrationStateArg) -> Self {
        match arg {
            RegistrationStateArg::Pending => RegistrationState::Pending,
            RegistrationStateArg::Authorized => RegistrationState::Authorized,
            RegistrationStateArg::Rejected => RegistrationState::Rejected,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "proxyctl",
    version,
    about = "Operator CLI for the cluster proxy control plane"
)]
pub struct Cli {
    #[arg(
        long,
        env = "PROXYCTL_URL",
        default_value = "https://127.0.0.1:8443",
        global = true,
        help = "Control-plane base URL"
    )]
    pub control_plane_url: String,

    #[arg(
        long,
        env = "PROXYCTL_TOKEN",
        global = true,
        help = "Bearer token for operator authentication"
    )]
    pub token: Option<String>,

    #[arg(
        long,
        env = "PROXYCTL_CA_CERT",
        global = true,
        help = "Optional path to PEM root CA certificate"
    )]
    pub ca_cert: Option<PathBuf>,

    #[arg(
        long,
        env = "PROXYCTL_OPERATOR_ID",
        default_value = "operator",
        global = true,
        help = "Operator identity recorded in audit logs"
    )]
    pub operator_id: String,

    #[arg(
        long,
        value_enum,
        default_value_t = OutputFormat::Table,
        global = true,
        help = "Output format"
    )]
    pub output: OutputFormat,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Manage cluster registrations
    Registration(RegistrationArgs),
    /// Inspect and manage authorized clusters
    Cluster(ClusterArgs),
    /// Validate and push proxy policies
    Policy(PolicyArgs),
    /// View control-plane audit events
    Audit(AuditArgs),
}

#[derive(Args, Debug)]
pub struct RegistrationArgs {
    #[command(subcommand)]
    pub command: RegistrationCmd,
}

#[derive(Subcommand, Debug)]
pub enum RegistrationCmd {
    /// List cluster registrations
    List {
        #[arg(long, value_enum, help = "Filter by registration state")]
        state: Option<RegistrationStateArg>,
    },
    /// Approve a pending cluster registration
    Approve {
        cluster_id: ClusterId,
        #[arg(long, help = "Optional policy ID to assign")]
        policy: Option<String>,
        #[arg(long, short = 'y', help = "Skip interactive confirmation")]
        yes: bool,
        #[arg(long, help = "Idempotency key for safe retries")]
        idempotency_key: Option<String>,
    },
    /// Reject a cluster registration
    Reject {
        cluster_id: ClusterId,
        #[arg(long, help = "Reason for rejection")]
        reason: String,
        #[arg(long, short = 'y', help = "Skip interactive confirmation")]
        yes: bool,
    },
}

#[derive(Args, Debug)]
pub struct ClusterArgs {
    #[command(subcommand)]
    pub command: ClusterCmd,
}

#[derive(Subcommand, Debug)]
pub enum ClusterCmd {
    /// List all clusters
    List,
    /// Show detailed cluster information
    Show { cluster_id: ClusterId },
    /// Show cluster applied config and health status
    Status { cluster_id: ClusterId },
    /// Rotate a cluster's X25519 encryption public key
    RotateEncryptionKey {
        cluster_id: ClusterId,
        #[arg(long, help = "Path to 32-byte raw or 64-char hex X25519 public key file")]
        public_key: PathBuf,
        #[arg(long, short = 'y', help = "Skip interactive confirmation")]
        yes: bool,
        #[arg(long, help = "Idempotency key for safe retries")]
        idempotency_key: Option<String>,
    },
}

#[derive(Args, Debug)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCmd,
}

#[derive(Subcommand, Debug)]
pub enum PolicyCmd {
    /// Validate a policy YAML file locally (and optionally remotely)
    Validate {
        file: PathBuf,
        #[arg(long, help = "Also validate against the control-plane API")]
        remote: bool,
    },
    /// Validate locally and push a policy YAML file to a cluster
    Push {
        cluster_id: ClusterId,
        file: PathBuf,
        #[arg(long, help = "Idempotency key for safe retries")]
        idempotency_key: Option<String>,
    },
}

#[derive(Args, Debug)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub command: AuditCmd,
}

#[derive(Subcommand, Debug)]
pub enum AuditCmd {
    /// List control-plane audit events
    List,
}

#[derive(Debug, Serialize)]
struct LocalPolicyValidationOutput {
    valid: bool,
    policy_id: PolicyId,
    policy_digest: String,
    remote_validated: bool,
}

#[derive(Debug, Serialize)]
struct RejectOutput {
    cluster_id: ClusterId,
    state: &'static str,
    reason: String,
}

pub fn parse_public_key_bytes(data: &[u8]) -> Result<[u8; 32]> {
    if data.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(data);
        return Ok(out);
    }

    let text = std::str::from_utf8(data).context(
        "invalid X25519 public key: expected 32 raw bytes or 64-character hex string",
    )?;
    let trimmed = text.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    if hex_str.len() != 64 {
        bail!(
            "invalid X25519 public key: expected 32 raw bytes or 64 hex characters, got {} bytes",
            data.len()
        );
    }

    let decoded = hex::decode(hex_str).context("invalid hex in X25519 public key")?;
    let key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("decoded public key is not 32 bytes"))?;
    Ok(key)
}

pub fn read_public_key_file(path: &Path) -> Result<[u8; 32]> {
    let data = std::fs::read(path)
        .with_context(|| format!("failed to read public key file '{}'", path.display()))?;
    parse_public_key_bytes(&data)
}

pub fn validate_policy_local(yaml: &str) -> Result<CanonicalPolicy> {
    policy::parse_and_validate_yaml(yaml).map_err(|e| anyhow::anyhow!("local policy validation failed: {e}"))
}

fn confirm_action(prompt: &str) -> Result<bool> {
    eprint!("{prompt} [y/N]: ");
    io::stderr().flush()?;
    let stdin = io::stdin();
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

fn build_client(cli: &Cli) -> Result<ControlPlaneClient> {
    ControlPlaneClient::new(
        &cli.control_plane_url,
        cli.token.as_deref(),
        cli.ca_cert.as_deref(),
        &cli.operator_id,
    )
    .map_err(Into::into)
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(value)?;
    println!("{json}");
    Ok(())
}

fn format_state(state: RegistrationState) -> &'static str {
    match state {
        RegistrationState::Pending => "pending",
        RegistrationState::Authorized => "authorized",
        RegistrationState::Rejected => "rejected",
    }
}

pub async fn run(cli: Cli) -> Result<()> {
    match &cli.command {
        Commands::Registration(args) => run_registration(&cli, &args.command).await,
        Commands::Cluster(args) => run_cluster(&cli, &args.command).await,
        Commands::Policy(args) => run_policy(&cli, &args.command).await,
        Commands::Audit(args) => run_audit(&cli, &args.command).await,
    }
}

async fn run_registration(cli: &Cli, cmd: &RegistrationCmd) -> Result<()> {
    let client = build_client(cli)?;
    match cmd {
        RegistrationCmd::List { state } => {
            let records = client
                .list_registrations((*state).map(Into::into))
                .await?;
            match cli.output {
                OutputFormat::Json => print_json(&records)?,
                OutputFormat::Table => print_registrations_table(&records),
            }
        }
        RegistrationCmd::Approve {
            cluster_id,
            policy,
            yes,
            idempotency_key,
        } => {
            let record = client.get_registration(*cluster_id).await?;
            eprintln!("Cluster ID:             {}", record.cluster_id);
            eprintln!("State:                  {}", format_state(record.state));
            eprintln!("Identity Fingerprint:   {}", record.identity_fingerprint);
            eprintln!("Encryption Fingerprint: {}", record.encryption_fingerprint);

            if !yes && !confirm_action(&format!("Approve registration for cluster {cluster_id}?"))? {
                eprintln!("Aborted.");
                return Ok(());
            }

            let resp = client
                .approve_registration(
                    *cluster_id,
                    policy.as_deref().map(PolicyId::from),
                    idempotency_key.clone(),
                    cli.operator_id.clone(),
                )
                .await?;

            match cli.output {
                OutputFormat::Json => print_json(&resp)?,
                OutputFormat::Table => print_approve_response(&resp),
            }
        }
        RegistrationCmd::Reject {
            cluster_id,
            reason,
            yes,
        } => {
            if !yes
                && !confirm_action(&format!(
                    "Reject registration for cluster {cluster_id} (reason: {reason})?"
                ))?
            {
                eprintln!("Aborted.");
                return Ok(());
            }

            client
                .reject_registration(*cluster_id, reason.clone(), cli.operator_id.clone())
                .await?;

            let out = RejectOutput {
                cluster_id: *cluster_id,
                state: "rejected",
                reason: reason.clone(),
            };
            match cli.output {
                OutputFormat::Json => print_json(&out)?,
                OutputFormat::Table => {
                    println!("Rejected cluster {} (reason: {})", out.cluster_id, out.reason);
                }
            }
        }
    }
    Ok(())
}

async fn run_cluster(cli: &Cli, cmd: &ClusterCmd) -> Result<()> {
    let client = build_client(cli)?;
    match cmd {
        ClusterCmd::List => {
            let clusters = client.list_clusters().await?;
            match cli.output {
                OutputFormat::Json => print_json(&clusters)?,
                OutputFormat::Table => print_clusters_table(&clusters),
            }
        }
        ClusterCmd::Show { cluster_id } => {
            let cluster = client.get_cluster(*cluster_id).await?;
            match cli.output {
                OutputFormat::Json => print_json(&cluster)?,
                OutputFormat::Table => print_cluster_detail(&cluster),
            }
        }
        ClusterCmd::Status { cluster_id } => {
            let cluster = client.get_cluster(*cluster_id).await?;
            match cli.output {
                OutputFormat::Json => print_json(&cluster)?,
                OutputFormat::Table => print_cluster_status(&cluster),
            }
        }
        ClusterCmd::RotateEncryptionKey {
            cluster_id,
            public_key,
            yes,
            idempotency_key,
        } => {
            let new_pubkey = read_public_key_file(public_key)?;
            let new_fingerprint = KeyFingerprint::from_public_bytes(&new_pubkey);
            let cluster = client.get_cluster(*cluster_id).await?;

            eprintln!("Cluster ID:                 {}", cluster.cluster_id);
            eprintln!(
                "Old Encryption Fingerprint: {}",
                cluster.encryption_fingerprint
            );
            eprintln!("New Encryption Fingerprint: {new_fingerprint}");

            if !yes
                && !confirm_action(&format!(
                    "Rotate encryption key for cluster {cluster_id}?"
                ))?
            {
                eprintln!("Aborted.");
                return Ok(());
            }

            let resp = client
                .rotate_encryption_key(
                    *cluster_id,
                    new_pubkey,
                    idempotency_key.clone(),
                    cli.operator_id.clone(),
                )
                .await?;

            match cli.output {
                OutputFormat::Json => print_json(&resp)?,
                OutputFormat::Table => print_rotate_response(&resp),
            }
        }
    }
    Ok(())
}

async fn run_policy(cli: &Cli, cmd: &PolicyCmd) -> Result<()> {
    match cmd {
        PolicyCmd::Validate { file, remote } => {
            let yaml = std::fs::read_to_string(file)
                .with_context(|| format!("failed to read policy file '{}'", file.display()))?;
            let canonical = validate_policy_local(&yaml)?;
            let policy_id = canonical.spec().metadata.policy_id.clone();
            let policy_digest = canonical.digest_hex();

            if *remote {
                let client = build_client(cli)?;
                let resp = client.validate_policy_remote(&yaml).await?;
                if !resp.valid {
                    bail!(
                        "remote policy validation failed: {}",
                        resp.errors.join("; ")
                    );
                }
            }

            let out = LocalPolicyValidationOutput {
                valid: true,
                policy_id,
                policy_digest,
                remote_validated: *remote,
            };
            match cli.output {
                OutputFormat::Json => print_json(&out)?,
                OutputFormat::Table => {
                    println!("Valid:            {}", out.valid);
                    println!("Policy ID:        {}", out.policy_id);
                    println!("Policy Digest:    {}", out.policy_digest);
                    println!("Remote Validated: {}", out.remote_validated);
                }
            }
        }
        PolicyCmd::Push {
            cluster_id,
            file,
            idempotency_key,
        } => {
            let yaml = std::fs::read_to_string(file)
                .with_context(|| format!("failed to read policy file '{}'", file.display()))?;
            let _canonical = validate_policy_local(&yaml)?;

            let client = build_client(cli)?;
            let resp = client
                .push_policy(
                    *cluster_id,
                    &yaml,
                    idempotency_key.clone(),
                    cli.operator_id.clone(),
                )
                .await?;

            match cli.output {
                OutputFormat::Json => print_json(&resp)?,
                OutputFormat::Table => print_push_response(&resp),
            }
        }
    }
    Ok(())
}

async fn run_audit(cli: &Cli, cmd: &AuditCmd) -> Result<()> {
    let client = build_client(cli)?;
    match cmd {
        AuditCmd::List => {
            let events = client.list_audit_events().await?;
            match cli.output {
                OutputFormat::Json => print_json(&events)?,
                OutputFormat::Table => print_audit_table(&events),
            }
        }
    }
    Ok(())
}

fn print_registrations_table(records: &[RegistrationRecord]) {
    if records.is_empty() {
        println!("No registrations found.");
        return;
    }
    println!(
        "{:<36}  {:<10}  {:<24}  {:<24}",
        "CLUSTER ID", "STATE", "IDENTITY FINGERPRINT", "ENCRYPTION FINGERPRINT"
    );
    for r in records {
        println!(
            "{:<36}  {:<10}  {:<24}  {:<24}",
            r.cluster_id,
            format_state(r.state),
            truncate(&r.identity_fingerprint.0, 24),
            truncate(&r.encryption_fingerprint.0, 24),
        );
    }
}

fn print_approve_response(resp: &ApproveRegistrationResponse) {
    println!("Cluster ID:             {}", resp.cluster_id);
    println!("State:                  {}", format_state(resp.state));
    println!("Identity Fingerprint:   {}", resp.identity_fingerprint);
    println!("Encryption Fingerprint: {}", resp.encryption_fingerprint);
    println!(
        "Assigned Policy:        {}",
        resp.assigned_policy_id
            .as_ref()
            .map(|p| p.0.as_str())
            .unwrap_or("-")
    );
}

fn print_clusters_table(clusters: &[ClusterSummary]) {
    if clusters.is_empty() {
        println!("No clusters found.");
        return;
    }
    println!(
        "{:<36}  {:<10}  {:<16}  {:<7}  {:<7}  {:<7}",
        "CLUSTER ID", "STATE", "POLICY", "DESIRED", "APPLIED", "HEALTHY"
    );
    for c in clusters {
        let policy = c
            .assigned_policy_id
            .as_ref()
            .map(|p| p.0.as_str())
            .unwrap_or("-");
        let healthy = c
            .last_status
            .as_ref()
            .map(|s| if s.healthy { "yes" } else { "no" })
            .unwrap_or("-");
        println!(
            "{:<36}  {:<10}  {:<16}  {:<7}  {:<7}  {:<7}",
            c.cluster_id,
            format_state(c.state),
            truncate(policy, 16),
            c.desired_version,
            c.applied_version,
            healthy,
        );
    }
}

fn print_cluster_detail(c: &ClusterSummary) {
    println!("Cluster ID:             {}", c.cluster_id);
    println!("State:                  {}", format_state(c.state));
    println!("Identity Fingerprint:   {}", c.identity_fingerprint);
    println!("Encryption Fingerprint: {}", c.encryption_fingerprint);
    println!(
        "Assigned Policy:        {}",
        c.assigned_policy_id
            .as_ref()
            .map(|p| p.0.as_str())
            .unwrap_or("-")
    );
    println!("Desired Version:        {}", c.desired_version);
    println!("Applied Version:        {}", c.applied_version);
    println!(
        "Policy Digest:          {}",
        c.policy_digest.as_deref().unwrap_or("-")
    );
    if let Some(status) = &c.last_status {
        println!("Last Status Node ID:    {}", status.node_id);
        println!("Last Status Healthy:    {}", status.healthy);
        println!("Last Status Leader:     {}", status.raft_leader);
        println!("Last Status Reported:   {}", status.reported_at);
    }
}

fn print_cluster_status(c: &ClusterSummary) {
    println!("Cluster ID:      {}", c.cluster_id);
    println!("Desired Version: {}", c.desired_version);
    println!("Applied Version: {}", c.applied_version);
    println!(
        "Policy Digest:   {}",
        c.policy_digest.as_deref().unwrap_or("-")
    );
    match &c.last_status {
        Some(status) => {
            println!("Node ID:         {}", status.node_id);
            println!("Node Applied:    {}", status.applied_version);
            println!(
                "Node Digest:     {}",
                status.config_digest.as_deref().unwrap_or("-")
            );
            println!("Healthy:         {}", status.healthy);
            println!("Raft Leader:     {}", status.raft_leader);
            println!("Reported At:     {}", status.reported_at);
        }
        None => {
            println!("Node Status:     no status reported yet");
        }
    }
}

fn print_rotate_response(resp: &RotateEncryptionKeyResponse) {
    println!("Cluster ID:      {}", resp.cluster_id);
    println!("Old Fingerprint: {}", resp.old_fingerprint);
    println!("New Fingerprint: {}", resp.new_fingerprint);
}

fn print_push_response(resp: &PushPolicyResponse) {
    println!("Cluster ID:             {}", resp.cluster_id);
    println!("Policy ID:              {}", resp.policy_id);
    println!("Config Version:         {}", resp.config_version);
    println!("Policy Digest:          {}", resp.policy_digest);
    println!("Test Upstream Base URL: {}", resp.test_upstream_base_url);
}

fn print_audit_table(events: &[AuditEvent]) {
    if events.is_empty() {
        println!("No audit events found.");
        return;
    }
    println!(
        "{:<8}  {:<14}  {:<22}  {:<36}  {:<5}  {:<8}  {}",
        "TIME", "ACTOR", "ACTION", "CLUSTER ID", "VER", "OUTCOME", "DETAILS"
    );
    for e in events {
        let cluster = e
            .cluster_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| "-".to_string());
        let ver = e
            .policy_version
            .map(|v| format!("v{}", v.0))
            .unwrap_or_else(|| "-".to_string());
        let details = e.details.as_deref().unwrap_or("-");
        println!(
            "{:<8}  {:<14}  {:<22}  {:<36}  {:<5}  {:<8}  {}",
            e.timestamp.format("%H:%M:%S"),
            truncate(&e.actor, 14),
            truncate(&e.action, 22),
            cluster,
            ver,
            truncate(&e.outcome, 8),
            details,
        );
    }
}

fn truncate(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_len.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::ClusterEncryptionKeypair;
    use tempfile::NamedTempFile;
    use uuid::Uuid;

    const VALID_POLICY_YAML: &str = r#"
schema_version: 1
metadata:
  policy_id: "default-policy"
  description: "Test policy"
  validity_ttl_secs: 3600
listeners:
  - name: "http-in"
    bind_addr: "127.0.0.1:8080"
    protocol: http
upstreams:
  backend:
    base_url: "http://127.0.0.1:9000"
routes:
  - id: "root"
    listener: "http-in"
    match_rule:
      path_prefix: "/"
      methods: ["get"]
    action:
      type: forward
      upstream: "backend"
limits:
  max_body_bytes: 1048576
  request_timeout_ms: 5000
  max_connections: 1024
"#;

    #[test]
    fn cli_parses_global_flags_and_registration_commands() {
        let id = Uuid::new_v4();
        let cli = Cli::try_parse_from([
            "proxyctl",
            "--control-plane-url",
            "https://cp.example:9443",
            "--token",
            "secret-tok",
            "--operator-id",
            "alice",
            "--output",
            "json",
            "registration",
            "list",
            "--state",
            "pending",
        ])
        .unwrap();

        assert_eq!(cli.control_plane_url, "https://cp.example:9443");
        assert_eq!(cli.token.as_deref(), Some("secret-tok"));
        assert_eq!(cli.operator_id, "alice");
        assert_eq!(cli.output, OutputFormat::Json);
        assert!(matches!(
            cli.command,
            Commands::Registration(RegistrationArgs {
                command: RegistrationCmd::List {
                    state: Some(RegistrationStateArg::Pending)
                }
            })
        ));

        let cli_approve = Cli::try_parse_from([
            "proxyctl",
            "registration",
            "approve",
            &id.to_string(),
            "--policy",
            "prod-v1",
            "--yes",
            "--idempotency-key",
            "idem-1",
        ])
        .unwrap();
        match cli_approve.command {
            Commands::Registration(RegistrationArgs {
                command:
                    RegistrationCmd::Approve {
                        cluster_id,
                        policy,
                        yes,
                        idempotency_key,
                    },
            }) => {
                assert_eq!(cluster_id, ClusterId(id));
                assert_eq!(policy.as_deref(), Some("prod-v1"));
                assert!(yes);
                assert_eq!(idempotency_key.as_deref(), Some("idem-1"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_reject = Cli::try_parse_from([
            "proxyctl",
            "registration",
            "reject",
            &id.to_string(),
            "--reason",
            "untrusted host",
            "--yes",
        ])
        .unwrap();
        match cli_reject.command {
            Commands::Registration(RegistrationArgs {
                command:
                    RegistrationCmd::Reject {
                        cluster_id,
                        reason,
                        yes,
                    },
            }) => {
                assert_eq!(cluster_id, ClusterId(id));
                assert_eq!(reason, "untrusted host");
                assert!(yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_cluster_policy_and_audit_commands() {
        let id = Uuid::new_v4();

        let cli_list = Cli::try_parse_from(["proxyctl", "cluster", "list"]).unwrap();
        assert!(matches!(
            cli_list.command,
            Commands::Cluster(ClusterArgs {
                command: ClusterCmd::List
            })
        ));

        let cli_show =
            Cli::try_parse_from(["proxyctl", "cluster", "show", &id.to_string()]).unwrap();
        assert!(matches!(
            cli_show.command,
            Commands::Cluster(ClusterArgs {
                command: ClusterCmd::Show { cluster_id }
            }) if cluster_id == ClusterId(id)
        ));

        let cli_status =
            Cli::try_parse_from(["proxyctl", "cluster", "status", &id.to_string()]).unwrap();
        assert!(matches!(
            cli_status.command,
            Commands::Cluster(ClusterArgs {
                command: ClusterCmd::Status { cluster_id }
            }) if cluster_id == ClusterId(id)
        ));

        let cli_rotate = Cli::try_parse_from([
            "proxyctl",
            "cluster",
            "rotate-encryption-key",
            &id.to_string(),
            "--public-key",
            "/tmp/new.pub",
            "--yes",
            "--idempotency-key",
            "rot-1",
        ])
        .unwrap();
        match cli_rotate.command {
            Commands::Cluster(ClusterArgs {
                command:
                    ClusterCmd::RotateEncryptionKey {
                        cluster_id,
                        public_key,
                        yes,
                        idempotency_key,
                    },
            }) => {
                assert_eq!(cluster_id, ClusterId(id));
                assert_eq!(public_key, PathBuf::from("/tmp/new.pub"));
                assert!(yes);
                assert_eq!(idempotency_key.as_deref(), Some("rot-1"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_validate = Cli::try_parse_from([
            "proxyctl",
            "policy",
            "validate",
            "./policy.yaml",
            "--remote",
        ])
        .unwrap();
        match cli_validate.command {
            Commands::Policy(PolicyArgs {
                command: PolicyCmd::Validate { file, remote },
            }) => {
                assert_eq!(file, PathBuf::from("./policy.yaml"));
                assert!(remote);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_push = Cli::try_parse_from([
            "proxyctl",
            "policy",
            "push",
            &id.to_string(),
            "./policy.yaml",
            "--idempotency-key",
            "push-1",
        ])
        .unwrap();
        match cli_push.command {
            Commands::Policy(PolicyArgs {
                command:
                    PolicyCmd::Push {
                        cluster_id,
                        file,
                        idempotency_key,
                    },
            }) => {
                assert_eq!(cluster_id, ClusterId(id));
                assert_eq!(file, PathBuf::from("./policy.yaml"));
                assert_eq!(idempotency_key.as_deref(), Some("push-1"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_audit = Cli::try_parse_from(["proxyctl", "audit", "list"]).unwrap();
        assert!(matches!(
            cli_audit.command,
            Commands::Audit(AuditArgs {
                command: AuditCmd::List
            })
        ));
    }

    #[test]
    fn public_key_parsing_supports_raw_and_hex_formats() {
        let kp = ClusterEncryptionKeypair::generate();
        let expected = kp.public_key_bytes();

        // Raw 32-byte file
        let mut raw_file = NamedTempFile::new().unwrap();
        raw_file.write_all(&expected).unwrap();
        assert_eq!(read_public_key_file(raw_file.path()).unwrap(), expected);

        // 64-char hex with trailing newline
        let mut hex_file = NamedTempFile::new().unwrap();
        writeln!(hex_file, "{}", hex::encode(expected)).unwrap();
        assert_eq!(read_public_key_file(hex_file.path()).unwrap(), expected);

        // 0x-prefixed hex
        let prefixed = format!("  0x{}  \n", hex::encode(expected));
        assert_eq!(parse_public_key_bytes(prefixed.as_bytes()).unwrap(), expected);

        // Invalid length
        assert!(parse_public_key_bytes(&[1u8; 16]).is_err());

        // Invalid hex
        assert!(parse_public_key_bytes(&[b'z'; 64]).is_err());
    }

    #[test]
    fn local_policy_validation_accepts_valid_and_rejects_invalid() {
        let canonical = validate_policy_local(VALID_POLICY_YAML).unwrap();
        assert_eq!(canonical.spec().metadata.policy_id.0, "default-policy");
        assert_eq!(canonical.digest_hex().len(), 64);

        let invalid_yaml = r#"
schema_version: 1
metadata:
  policy_id: ""
  validity_ttl_secs: 0
listeners: []
limits:
  max_request_body_bytes: 0
  request_timeout_ms: 0
  max_connections: 0
"#;
        assert!(validate_policy_local(invalid_yaml).is_err());
    }
}
