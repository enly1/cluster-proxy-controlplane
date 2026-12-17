use crate::error::ControlPlaneError;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use common::{
    ApproveRegistrationRequest, ApproveRegistrationResponse, AuditEvent, ClusterId,
    ClusterStatusReport, ClusterSummary, ConfigVersion, KeyFingerprint, PolicyId,
    PushPolicyResponse, RegisterClusterRequest, RegistrationRecord, RegistrationState,
    RejectRegistrationRequest, RotateEncryptionKeyRequest, RotateEncryptionKeyResponse,
};
use policy::CanonicalPolicy;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct SealedPolicyInput {
    pub cluster_id: ClusterId,
    pub policy_id: PolicyId,
    pub canonical_json: Vec<u8>,
    pub policy_digest: String,
    pub validity_ttl_secs: u64,
    pub idempotency_key: Option<String>,
    pub operator_id: String,
    pub test_upstream_base_url: String,
}

#[derive(Debug, Clone)]
pub struct ClusterPolicyPayload {
    pub encryption_public_key: [u8; 32],
    pub policy_id: PolicyId,
    pub config_version: ConfigVersion,
    pub canonical_json: Vec<u8>,
    pub validity_ttl_secs: u64,
}

#[derive(Debug, Clone)]
pub struct ActiveClusterPolicySummary {
    pub cluster_id: ClusterId,
    pub policy_id: PolicyId,
    pub config_version: ConfigVersion,
    pub policy_digest: String,
    pub canonical_json: Vec<u8>,
}

#[async_trait]
pub trait ControlPlaneStore: Send + Sync {
    async fn register_cluster(
        &self,
        req: RegisterClusterRequest,
        max_pending_registrations: usize,
    ) -> Result<(RegistrationRecord, Option<PolicyId>), ControlPlaneError>;

    async fn get_registration(
        &self,
        cluster_id: ClusterId,
    ) -> Result<RegistrationRecord, ControlPlaneError>;

    async fn list_registrations(
        &self,
        state: Option<RegistrationState>,
    ) -> Result<Vec<RegistrationRecord>, ControlPlaneError>;

    async fn approve_registration(
        &self,
        cluster_id: ClusterId,
        req: ApproveRegistrationRequest,
        cp_verifying_key: [u8; 32],
    ) -> Result<ApproveRegistrationResponse, ControlPlaneError>;

    async fn reject_registration(
        &self,
        cluster_id: ClusterId,
        req: RejectRegistrationRequest,
    ) -> Result<RegistrationRecord, ControlPlaneError>;

    async fn list_clusters(&self) -> Result<Vec<ClusterSummary>, ControlPlaneError>;

    async fn get_cluster(&self, cluster_id: ClusterId)
        -> Result<ClusterSummary, ControlPlaneError>;

    async fn push_policy(
        &self,
        input: SealedPolicyInput,
    ) -> Result<PushPolicyResponse, ControlPlaneError>;

    async fn rotate_encryption_key(
        &self,
        cluster_id: ClusterId,
        req: RotateEncryptionKeyRequest,
    ) -> Result<RotateEncryptionKeyResponse, ControlPlaneError>;

    async fn get_latest_policy_for_cluster(
        &self,
        cluster_id: ClusterId,
    ) -> Result<ClusterPolicyPayload, ControlPlaneError>;

    async fn record_cluster_status(
        &self,
        cluster_id: ClusterId,
        report: ClusterStatusReport,
    ) -> Result<(), ControlPlaneError>;

    async fn record_audit_event(&self, event: AuditEvent) -> Result<(), ControlPlaneError>;

    async fn list_audit_events(
        &self,
        cluster_id: Option<ClusterId>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>, ControlPlaneError>;

    async fn list_active_cluster_policies(
        &self,
    ) -> Result<Vec<ActiveClusterPolicySummary>, ControlPlaneError>;
}

#[derive(Clone)]
pub struct SqliteControlPlaneStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteControlPlaneStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ControlPlaneError> {
        let conn = Connection::open(path)?;
        Self::from_connection(conn)
    }

    pub fn open_in_memory() -> Result<Self, ControlPlaneError> {
        let conn = Connection::open_in_memory()?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: Connection) -> Result<Self, ControlPlaneError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA synchronous = NORMAL;
            ",
        )?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn with_conn<F, T>(&self, f: F) -> Result<T, ControlPlaneError>
    where
        F: FnOnce(&mut Connection) -> Result<T, ControlPlaneError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| ControlPlaneError::Internal("database mutex poisoned".to_string()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| ControlPlaneError::Internal(format!("blocking task failed: {e}")))?
    }
}

fn init_schema(conn: &Connection) -> Result<(), ControlPlaneError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS registrations (
            cluster_id TEXT PRIMARY KEY,
            state TEXT NOT NULL CHECK (state IN ('pending', 'authorized', 'rejected')),
            identity_public_key BLOB NOT NULL,
            encryption_public_key BLOB NOT NULL,
            identity_fingerprint TEXT NOT NULL,
            encryption_fingerprint TEXT NOT NULL,
            metadata_json TEXT NOT NULL,
            rejection_reason TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS clusters (
            cluster_id TEXT PRIMARY KEY REFERENCES registrations(cluster_id) ON DELETE CASCADE,
            assigned_policy_id TEXT,
            desired_version INTEGER NOT NULL DEFAULT 0,
            applied_version INTEGER NOT NULL DEFAULT 0,
            policy_digest TEXT,
            last_status_json TEXT,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS policies (
            cluster_id TEXT NOT NULL REFERENCES clusters(cluster_id) ON DELETE CASCADE,
            config_version INTEGER NOT NULL,
            policy_id TEXT NOT NULL,
            canonical_json BLOB NOT NULL,
            policy_digest TEXT NOT NULL,
            validity_ttl_secs INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (cluster_id, config_version)
        );

        CREATE TABLE IF NOT EXISTS idempotency_keys (
            scope TEXT NOT NULL,
            key TEXT NOT NULL,
            response_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (scope, key)
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            cluster_id TEXT,
            key_fingerprint TEXT,
            policy_version INTEGER,
            outcome TEXT NOT NULL,
            details TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_audit_log_cluster ON audit_log(cluster_id, id DESC);
        ",
    )?;
    Ok(())
}

fn state_to_str(state: RegistrationState) -> &'static str {
    match state {
        RegistrationState::Pending => "pending",
        RegistrationState::Authorized => "authorized",
        RegistrationState::Rejected => "rejected",
    }
}

fn str_to_state(s: &str) -> Result<RegistrationState, ControlPlaneError> {
    match s {
        "pending" => Ok(RegistrationState::Pending),
        "authorized" => Ok(RegistrationState::Authorized),
        "rejected" => Ok(RegistrationState::Rejected),
        other => Err(ControlPlaneError::Internal(format!(
            "invalid registration state in db: {other}"
        ))),
    }
}

fn parse_cluster_id(s: &str) -> Result<ClusterId, ControlPlaneError> {
    s.parse::<ClusterId>()
        .map_err(|e| ControlPlaneError::Internal(format!("invalid cluster_id in db: {e}")))
}

fn parse_timestamp(s: &str) -> Result<DateTime<Utc>, ControlPlaneError> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| ControlPlaneError::Internal(format!("invalid timestamp in db: {e}")))
}

fn blob_to_key32(blob: Vec<u8>, label: &str) -> Result<[u8; 32], ControlPlaneError> {
    blob.try_into().map_err(|_| {
        ControlPlaneError::Internal(format!("invalid {label} length in db: expected 32 bytes"))
    })
}

fn row_to_registration(row: &rusqlite::Row<'_>) -> rusqlite::Result<RegistrationRecord> {
    let cluster_id_str: String = row.get(0)?;
    let state_str: String = row.get(1)?;
    let id_key_blob: Vec<u8> = row.get(2)?;
    let enc_key_blob: Vec<u8> = row.get(3)?;
    let id_fp: String = row.get(4)?;
    let enc_fp: String = row.get(5)?;
    let metadata_json: String = row.get(6)?;
    let rejection_reason: Option<String> = row.get(7)?;
    let created_at_str: String = row.get(8)?;
    let updated_at_str: String = row.get(9)?;

    let cluster_id = parse_cluster_id(&cluster_id_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(e),
        )
    })?;
    let state = str_to_state(&state_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Text,
            Box::new(e),
        )
    })?;
    let identity_public_key = blob_to_key32(id_key_blob, "identity_public_key").map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Blob,
            Box::new(e),
        )
    })?;
    let encryption_public_key =
        blob_to_key32(enc_key_blob, "encryption_public_key").map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Blob,
                Box::new(e),
            )
        })?;
    let metadata: BTreeMap<String, String> =
        serde_json::from_str(&metadata_json).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Text,
                Box::new(e),
            )
        })?;
    let created_at = parse_timestamp(&created_at_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Text,
            Box::new(e),
        )
    })?;
    let updated_at = parse_timestamp(&updated_at_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Text,
            Box::new(e),
        )
    })?;

    Ok(RegistrationRecord {
        cluster_id,
        state,
        identity_public_key,
        encryption_public_key,
        identity_fingerprint: KeyFingerprint(id_fp),
        encryption_fingerprint: KeyFingerprint(enc_fp),
        metadata,
        created_at,
        updated_at,
        rejection_reason,
    })
}

#[allow(clippy::too_many_arguments)]
fn insert_audit_event(
    tx: &rusqlite::Transaction<'_>,
    timestamp: DateTime<Utc>,
    actor: &str,
    action: &str,
    cluster_id: Option<ClusterId>,
    key_fingerprint: Option<&KeyFingerprint>,
    policy_version: Option<ConfigVersion>,
    outcome: &str,
    details: Option<&str>,
) -> Result<(), ControlPlaneError> {
    tx.execute(
        "
        INSERT INTO audit_log (
            timestamp, actor, action, cluster_id, key_fingerprint, policy_version, outcome, details
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        ",
        params![
            timestamp.to_rfc3339(),
            actor,
            action,
            cluster_id.map(|c| c.to_string()),
            key_fingerprint.map(|k| k.0.clone()),
            policy_version.map(|v| v.0 as i64),
            outcome,
            details,
        ],
    )?;
    Ok(())
}

fn check_idempotency<T: serde::de::DeserializeOwned>(
    tx: &rusqlite::Transaction<'_>,
    scope: &str,
    key: &str,
) -> Result<Option<T>, ControlPlaneError> {
    let existing: Option<String> = tx
        .query_row(
            "SELECT response_json FROM idempotency_keys WHERE scope = ?1 AND key = ?2",
            params![scope, key],
            |row| row.get(0),
        )
        .optional()?;
    match existing {
        Some(json) => Ok(Some(serde_json::from_str(&json)?)),
        None => Ok(None),
    }
}

fn store_idempotency<T: serde::Serialize>(
    tx: &rusqlite::Transaction<'_>,
    scope: &str,
    key: &str,
    value: &T,
    now: DateTime<Utc>,
) -> Result<(), ControlPlaneError> {
    let json = serde_json::to_string(value)?;
    tx.execute(
        "
        INSERT INTO idempotency_keys (scope, key, response_json, created_at)
        VALUES (?1, ?2, ?3, ?4)
        ",
        params![scope, key, json, now.to_rfc3339()],
    )?;
    Ok(())
}

#[async_trait]
impl ControlPlaneStore for SqliteControlPlaneStore {
    async fn register_cluster(
        &self,
        req: RegisterClusterRequest,
        max_pending_registrations: usize,
    ) -> Result<(RegistrationRecord, Option<PolicyId>), ControlPlaneError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let cluster_id_str = req.cluster_id.to_string();

            let existing = tx
                .query_row(
                    "
                    SELECT cluster_id, state, identity_public_key, encryption_public_key,
                           identity_fingerprint, encryption_fingerprint, metadata_json,
                           rejection_reason, created_at, updated_at
                    FROM registrations
                    WHERE cluster_id = ?1
                    ",
                    params![&cluster_id_str],
                    row_to_registration,
                )
                .optional()?;

            if let Some(record) = existing {
                if record.identity_public_key != req.identity_public_key
                    || record.encryption_public_key != req.encryption_public_key
                {
                    return Err(ControlPlaneError::DuplicateClusterKey(format!(
                        "cluster {} is already registered with different public keys",
                        req.cluster_id
                    )));
                }

                let assigned_policy_id: Option<String> = tx
                    .query_row(
                        "SELECT assigned_policy_id FROM clusters WHERE cluster_id = ?1",
                        params![&cluster_id_str],
                        |row| row.get(0),
                    )
                    .optional()?
                    .flatten();

                return Ok((record, assigned_policy_id.map(PolicyId)));
            }

            let pending_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM registrations WHERE state = 'pending'",
                [],
                |row| row.get(0),
            )?;
            if pending_count >= max_pending_registrations as i64 {
                return Err(ControlPlaneError::RateLimited(format!(
                    "pending registration limit ({max_pending_registrations}) exceeded"
                )));
            }

            let now = Utc::now();
            let id_fp = KeyFingerprint::from_public_bytes(&req.identity_public_key);
            let enc_fp = KeyFingerprint::from_public_bytes(&req.encryption_public_key);
            let metadata_json = serde_json::to_string(&req.metadata)?;

            tx.execute(
                "
                INSERT INTO registrations (
                    cluster_id, state, identity_public_key, encryption_public_key,
                    identity_fingerprint, encryption_fingerprint, metadata_json,
                    rejection_reason, created_at, updated_at
                ) VALUES (?1, 'pending', ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?7)
                ",
                params![
                    &cluster_id_str,
                    req.identity_public_key.as_slice(),
                    req.encryption_public_key.as_slice(),
                    &id_fp.0,
                    &enc_fp.0,
                    &metadata_json,
                    now.to_rfc3339(),
                ],
            )?;

            let actor = format!("cluster:{}", req.cluster_id);
            insert_audit_event(
                &tx,
                now,
                &actor,
                "register_cluster",
                Some(req.cluster_id),
                Some(&id_fp),
                None,
                "pending",
                None,
            )?;

            tx.commit()?;

            let record = RegistrationRecord {
                cluster_id: req.cluster_id,
                state: RegistrationState::Pending,
                identity_public_key: req.identity_public_key,
                encryption_public_key: req.encryption_public_key,
                identity_fingerprint: id_fp,
                encryption_fingerprint: enc_fp,
                metadata: req.metadata,
                created_at: now,
                updated_at: now,
                rejection_reason: None,
            };

            Ok((record, None))
        })
        .await
    }

    async fn get_registration(
        &self,
        cluster_id: ClusterId,
    ) -> Result<RegistrationRecord, ControlPlaneError> {
        self.with_conn(move |conn| {
            conn.query_row(
                "
                SELECT cluster_id, state, identity_public_key, encryption_public_key,
                       identity_fingerprint, encryption_fingerprint, metadata_json,
                       rejection_reason, created_at, updated_at
                FROM registrations
                WHERE cluster_id = ?1
                ",
                params![cluster_id.to_string()],
                row_to_registration,
            )
            .optional()?
            .ok_or_else(|| {
                ControlPlaneError::NotFound(format!("cluster {cluster_id} not registered"))
            })
        })
        .await
    }

    async fn list_registrations(
        &self,
        state: Option<RegistrationState>,
    ) -> Result<Vec<RegistrationRecord>, ControlPlaneError> {
        self.with_conn(move |conn| {
            let mut records = Vec::new();
            if let Some(st) = state {
                let mut stmt = conn.prepare(
                    "
                    SELECT cluster_id, state, identity_public_key, encryption_public_key,
                           identity_fingerprint, encryption_fingerprint, metadata_json,
                           rejection_reason, created_at, updated_at
                    FROM registrations
                    WHERE state = ?1
                    ORDER BY created_at DESC
                    ",
                )?;
                let rows = stmt.query_map(params![state_to_str(st)], row_to_registration)?;
                for row in rows {
                    records.push(row?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "
                    SELECT cluster_id, state, identity_public_key, encryption_public_key,
                           identity_fingerprint, encryption_fingerprint, metadata_json,
                           rejection_reason, created_at, updated_at
                    FROM registrations
                    ORDER BY created_at DESC
                    ",
                )?;
                let rows = stmt.query_map([], row_to_registration)?;
                for row in rows {
                    records.push(row?);
                }
            }
            Ok(records)
        })
        .await
    }

    async fn approve_registration(
        &self,
        cluster_id: ClusterId,
        req: ApproveRegistrationRequest,
        cp_verifying_key: [u8; 32],
    ) -> Result<ApproveRegistrationResponse, ControlPlaneError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let scope = format!("approve:{cluster_id}");

            if let Some(ref idem_key) = req.idempotency_key {
                if let Some(cached) =
                    check_idempotency::<ApproveRegistrationResponse>(&tx, &scope, idem_key)?
                {
                    return Ok(cached);
                }
            }

            let cluster_id_str = cluster_id.to_string();
            let reg = tx
                .query_row(
                    "
                    SELECT cluster_id, state, identity_public_key, encryption_public_key,
                           identity_fingerprint, encryption_fingerprint, metadata_json,
                           rejection_reason, created_at, updated_at
                    FROM registrations
                    WHERE cluster_id = ?1
                    ",
                    params![&cluster_id_str],
                    row_to_registration,
                )
                .optional()?
                .ok_or_else(|| {
                    ControlPlaneError::NotFound(format!("cluster {cluster_id} not registered"))
                })?;

            if reg.state == RegistrationState::Rejected {
                return Err(ControlPlaneError::Forbidden(format!(
                    "cluster {cluster_id} has been rejected and cannot be approved"
                )));
            }

            let now = Utc::now();
            tx.execute(
                "UPDATE registrations SET state = 'authorized', updated_at = ?1 WHERE cluster_id = ?2",
                params![now.to_rfc3339(), &cluster_id_str],
            )?;

            let policy_id_str = req.policy_id.as_ref().map(|p| p.0.clone());
            tx.execute(
                "
                INSERT INTO clusters (cluster_id, assigned_policy_id, desired_version, applied_version, updated_at)
                VALUES (?1, ?2, 0, 0, ?3)
                ON CONFLICT(cluster_id) DO UPDATE SET
                    assigned_policy_id = COALESCE(excluded.assigned_policy_id, clusters.assigned_policy_id),
                    updated_at = excluded.updated_at
                ",
                params![&cluster_id_str, &policy_id_str, now.to_rfc3339()],
            )?;

            let assigned_policy_id: Option<String> = tx
                .query_row(
                    "SELECT assigned_policy_id FROM clusters WHERE cluster_id = ?1",
                    params![&cluster_id_str],
                    |row| row.get(0),
                )
                .optional()?
                .flatten();

            let response = ApproveRegistrationResponse {
                cluster_id,
                state: RegistrationState::Authorized,
                identity_fingerprint: reg.identity_fingerprint.clone(),
                encryption_fingerprint: reg.encryption_fingerprint,
                control_plane_verifying_key: cp_verifying_key,
                assigned_policy_id: assigned_policy_id.map(PolicyId),
            };

            if let Some(ref idem_key) = req.idempotency_key {
                store_idempotency(&tx, &scope, idem_key, &response, now)?;
            }

            insert_audit_event(
                &tx,
                now,
                &req.operator_id,
                "approve_registration",
                Some(cluster_id),
                Some(&reg.identity_fingerprint),
                None,
                "success",
                req.policy_id.as_ref().map(|p| p.0.as_str()),
            )?;

            tx.commit()?;
            Ok(response)
        })
        .await
    }

    async fn reject_registration(
        &self,
        cluster_id: ClusterId,
        req: RejectRegistrationRequest,
    ) -> Result<RegistrationRecord, ControlPlaneError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let cluster_id_str = cluster_id.to_string();

            let mut reg = tx
                .query_row(
                    "
                    SELECT cluster_id, state, identity_public_key, encryption_public_key,
                           identity_fingerprint, encryption_fingerprint, metadata_json,
                           rejection_reason, created_at, updated_at
                    FROM registrations
                    WHERE cluster_id = ?1
                    ",
                    params![&cluster_id_str],
                    row_to_registration,
                )
                .optional()?
                .ok_or_else(|| {
                    ControlPlaneError::NotFound(format!("cluster {cluster_id} not registered"))
                })?;

            let now = Utc::now();
            tx.execute(
                "
                UPDATE registrations
                SET state = 'rejected', rejection_reason = ?1, updated_at = ?2
                WHERE cluster_id = ?3
                ",
                params![&req.reason, now.to_rfc3339(), &cluster_id_str],
            )?;

            insert_audit_event(
                &tx,
                now,
                &req.operator_id,
                "reject_registration",
                Some(cluster_id),
                Some(&reg.identity_fingerprint),
                None,
                "rejected",
                Some(&req.reason),
            )?;

            tx.commit()?;

            reg.state = RegistrationState::Rejected;
            reg.rejection_reason = Some(req.reason);
            reg.updated_at = now;
            Ok(reg)
        })
        .await
    }

    async fn list_clusters(&self) -> Result<Vec<ClusterSummary>, ControlPlaneError> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "
                SELECT r.cluster_id, r.state, r.identity_fingerprint, r.encryption_fingerprint,
                       c.assigned_policy_id, COALESCE(c.desired_version, 0), COALESCE(c.applied_version, 0),
                       c.policy_digest, c.last_status_json
                FROM registrations r
                LEFT JOIN clusters c ON r.cluster_id = c.cluster_id
                ORDER BY r.created_at DESC
                ",
            )?;
            let rows = stmt.query_map([], |row| {
                let cluster_id_str: String = row.get(0)?;
                let state_str: String = row.get(1)?;
                let id_fp: String = row.get(2)?;
                let enc_fp: String = row.get(3)?;
                let assigned_policy_id: Option<String> = row.get(4)?;
                let desired_version: i64 = row.get(5)?;
                let applied_version: i64 = row.get(6)?;
                let policy_digest: Option<String> = row.get(7)?;
                let last_status_json: Option<String> = row.get(8)?;

                let cluster_id = parse_cluster_id(&cluster_id_str).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                let state = str_to_state(&state_str).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                let last_status: Option<ClusterStatusReport> = match last_status_json {
                    Some(json) => Some(serde_json::from_str(&json).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            8,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?),
                    None => None,
                };

                Ok(ClusterSummary {
                    cluster_id,
                    state,
                    identity_fingerprint: KeyFingerprint(id_fp),
                    encryption_fingerprint: KeyFingerprint(enc_fp),
                    assigned_policy_id: assigned_policy_id.map(PolicyId),
                    desired_version: ConfigVersion(desired_version.max(0) as u64),
                    applied_version: ConfigVersion(applied_version.max(0) as u64),
                    policy_digest,
                    last_status,
                })
            })?;

            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    async fn get_cluster(
        &self,
        cluster_id: ClusterId,
    ) -> Result<ClusterSummary, ControlPlaneError> {
        self.with_conn(move |conn| {
            conn.query_row(
                "
                SELECT r.cluster_id, r.state, r.identity_fingerprint, r.encryption_fingerprint,
                       c.assigned_policy_id, COALESCE(c.desired_version, 0), COALESCE(c.applied_version, 0),
                       c.policy_digest, c.last_status_json
                FROM registrations r
                LEFT JOIN clusters c ON r.cluster_id = c.cluster_id
                WHERE r.cluster_id = ?1
                ",
                params![cluster_id.to_string()],
                |row| {
                    let cluster_id_str: String = row.get(0)?;
                    let state_str: String = row.get(1)?;
                    let id_fp: String = row.get(2)?;
                    let enc_fp: String = row.get(3)?;
                    let assigned_policy_id: Option<String> = row.get(4)?;
                    let desired_version: i64 = row.get(5)?;
                    let applied_version: i64 = row.get(6)?;
                    let policy_digest: Option<String> = row.get(7)?;
                    let last_status_json: Option<String> = row.get(8)?;

                    let cluster_id = parse_cluster_id(&cluster_id_str).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?;
                    let state = str_to_state(&state_str).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            1,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?;
                    let last_status: Option<ClusterStatusReport> = match last_status_json {
                        Some(json) => Some(serde_json::from_str(&json).map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                8,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        })?),
                        None => None,
                    };

                    Ok(ClusterSummary {
                        cluster_id,
                        state,
                        identity_fingerprint: KeyFingerprint(id_fp),
                        encryption_fingerprint: KeyFingerprint(enc_fp),
                        assigned_policy_id: assigned_policy_id.map(PolicyId),
                        desired_version: ConfigVersion(desired_version.max(0) as u64),
                        applied_version: ConfigVersion(applied_version.max(0) as u64),
                        policy_digest,
                        last_status,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| ControlPlaneError::NotFound(format!("cluster {cluster_id} not found")))
        })
        .await
    }

    async fn push_policy(
        &self,
        input: SealedPolicyInput,
    ) -> Result<PushPolicyResponse, ControlPlaneError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let scope = format!("push_policy:{}", input.cluster_id);

            if let Some(ref idem_key) = input.idempotency_key {
                if let Some(cached) =
                    check_idempotency::<PushPolicyResponse>(&tx, &scope, idem_key)?
                {
                    return Ok(cached);
                }
            }

            let cluster_id_str = input.cluster_id.to_string();
            let reg_state: Option<String> = tx
                .query_row(
                    "SELECT state FROM registrations WHERE cluster_id = ?1",
                    params![&cluster_id_str],
                    |row| row.get(0),
                )
                .optional()?;

            match reg_state.as_deref().map(str_to_state).transpose()? {
                None => {
                    return Err(ControlPlaneError::NotFound(format!(
                        "cluster {} not registered",
                        input.cluster_id
                    )));
                }
                Some(RegistrationState::Authorized) => {}
                Some(other) => {
                    return Err(ControlPlaneError::Forbidden(format!(
                        "cluster {} is {:?}, must be authorized before pushing policy",
                        input.cluster_id, other
                    )));
                }
            }

            let now = Utc::now();
            tx.execute(
                "
                INSERT OR IGNORE INTO clusters (cluster_id, desired_version, applied_version, updated_at)
                VALUES (?1, 0, 0, ?2)
                ",
                params![&cluster_id_str, now.to_rfc3339()],
            )?;

            let current_version: i64 = tx.query_row(
                "SELECT desired_version FROM clusters WHERE cluster_id = ?1",
                params![&cluster_id_str],
                |row| row.get(0),
            )?;
            let next_version = ConfigVersion(current_version.max(0) as u64).next();

            tx.execute(
                "
                INSERT INTO policies (
                    cluster_id, config_version, policy_id, canonical_json,
                    policy_digest, validity_ttl_secs, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ",
                params![
                    &cluster_id_str,
                    next_version.0 as i64,
                    &input.policy_id.0,
                    &input.canonical_json,
                    &input.policy_digest,
                    input.validity_ttl_secs as i64,
                    now.to_rfc3339(),
                ],
            )?;

            tx.execute(
                "
                UPDATE clusters
                SET assigned_policy_id = ?1, desired_version = ?2, policy_digest = ?3, updated_at = ?4
                WHERE cluster_id = ?5
                ",
                params![
                    &input.policy_id.0,
                    next_version.0 as i64,
                    &input.policy_digest,
                    now.to_rfc3339(),
                    &cluster_id_str,
                ],
            )?;

            let response = PushPolicyResponse {
                cluster_id: input.cluster_id,
                policy_id: input.policy_id.clone(),
                config_version: next_version,
                policy_digest: input.policy_digest.clone(),
                test_upstream_base_url: input.test_upstream_base_url,
            };

            if let Some(ref idem_key) = input.idempotency_key {
                store_idempotency(&tx, &scope, idem_key, &response, now)?;
            }

            let details = format!(
                "policy_id={}, digest={}",
                input.policy_id.0, input.policy_digest
            );
            insert_audit_event(
                &tx,
                now,
                &input.operator_id,
                "push_policy",
                Some(input.cluster_id),
                None,
                Some(next_version),
                "success",
                Some(&details),
            )?;

            tx.commit()?;
            Ok(response)
        })
        .await
    }

    async fn rotate_encryption_key(
        &self,
        cluster_id: ClusterId,
        req: RotateEncryptionKeyRequest,
    ) -> Result<RotateEncryptionKeyResponse, ControlPlaneError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let scope = format!("rotate_key:{cluster_id}");

            if let Some(ref idem_key) = req.idempotency_key {
                if let Some(cached) =
                    check_idempotency::<RotateEncryptionKeyResponse>(&tx, &scope, idem_key)?
                {
                    return Ok(cached);
                }
            }

            let cluster_id_str = cluster_id.to_string();
            let reg = tx
                .query_row(
                    "
                    SELECT cluster_id, state, identity_public_key, encryption_public_key,
                           identity_fingerprint, encryption_fingerprint, metadata_json,
                           rejection_reason, created_at, updated_at
                    FROM registrations
                    WHERE cluster_id = ?1
                    ",
                    params![&cluster_id_str],
                    row_to_registration,
                )
                .optional()?
                .ok_or_else(|| {
                    ControlPlaneError::NotFound(format!("cluster {cluster_id} not registered"))
                })?;

            if reg.state != RegistrationState::Authorized {
                return Err(ControlPlaneError::Forbidden(format!(
                    "cluster {cluster_id} is not authorized"
                )));
            }

            let now = Utc::now();
            let old_fp = reg.encryption_fingerprint;
            let new_fp = KeyFingerprint::from_public_bytes(&req.new_encryption_public_key);

            tx.execute(
                "
                UPDATE registrations
                SET encryption_public_key = ?1, encryption_fingerprint = ?2, updated_at = ?3
                WHERE cluster_id = ?4
                ",
                params![
                    req.new_encryption_public_key.as_slice(),
                    &new_fp.0,
                    now.to_rfc3339(),
                    &cluster_id_str,
                ],
            )?;

            let response = RotateEncryptionKeyResponse {
                cluster_id,
                old_fingerprint: old_fp.clone(),
                new_fingerprint: new_fp.clone(),
            };

            if let Some(ref idem_key) = req.idempotency_key {
                store_idempotency(&tx, &scope, idem_key, &response, now)?;
            }

            let details = format!("old_fingerprint={}", old_fp.0);
            insert_audit_event(
                &tx,
                now,
                &req.operator_id,
                "rotate_encryption_key",
                Some(cluster_id),
                Some(&new_fp),
                None,
                "success",
                Some(&details),
            )?;

            tx.commit()?;
            Ok(response)
        })
        .await
    }

    async fn get_latest_policy_for_cluster(
        &self,
        cluster_id: ClusterId,
    ) -> Result<ClusterPolicyPayload, ControlPlaneError> {
        self.with_conn(move |conn| {
            let cluster_id_str = cluster_id.to_string();
            let reg = conn
                .query_row(
                    "
                    SELECT cluster_id, state, identity_public_key, encryption_public_key,
                           identity_fingerprint, encryption_fingerprint, metadata_json,
                           rejection_reason, created_at, updated_at
                    FROM registrations
                    WHERE cluster_id = ?1
                    ",
                    params![&cluster_id_str],
                    row_to_registration,
                )
                .optional()?
                .ok_or_else(|| {
                    ControlPlaneError::NotFound(format!("cluster {cluster_id} not registered"))
                })?;

            if reg.state != RegistrationState::Authorized {
                return Err(ControlPlaneError::Forbidden(format!(
                    "cluster {cluster_id} is not authorized"
                )));
            }

            let row = conn
                .query_row(
                    "
                    SELECT p.policy_id, p.config_version, p.canonical_json, p.validity_ttl_secs
                    FROM clusters c
                    JOIN policies p
                      ON p.cluster_id = c.cluster_id AND p.config_version = c.desired_version
                    WHERE c.cluster_id = ?1 AND c.desired_version > 0
                    ",
                    params![&cluster_id_str],
                    |row| {
                        let policy_id: String = row.get(0)?;
                        let config_version: i64 = row.get(1)?;
                        let canonical_json: Vec<u8> = row.get(2)?;
                        let validity_ttl_secs: i64 = row.get(3)?;
                        Ok((policy_id, config_version, canonical_json, validity_ttl_secs))
                    },
                )
                .optional()?
                .ok_or_else(|| {
                    ControlPlaneError::NotFound(format!(
                        "no policy published for cluster {cluster_id}"
                    ))
                })?;

            Ok(ClusterPolicyPayload {
                encryption_public_key: reg.encryption_public_key,
                policy_id: PolicyId(row.0),
                config_version: ConfigVersion(row.1.max(0) as u64),
                canonical_json: row.2,
                validity_ttl_secs: row.3.max(0) as u64,
            })
        })
        .await
    }

    async fn record_cluster_status(
        &self,
        cluster_id: ClusterId,
        report: ClusterStatusReport,
    ) -> Result<(), ControlPlaneError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let cluster_id_str = cluster_id.to_string();

            let state_str: Option<String> = tx
                .query_row(
                    "SELECT state FROM registrations WHERE cluster_id = ?1",
                    params![&cluster_id_str],
                    |row| row.get(0),
                )
                .optional()?;

            match state_str.as_deref().map(str_to_state).transpose()? {
                None => {
                    return Err(ControlPlaneError::NotFound(format!(
                        "cluster {cluster_id} not registered"
                    )));
                }
                Some(RegistrationState::Authorized) => {}
                Some(_) => {
                    return Err(ControlPlaneError::Forbidden(format!(
                        "cluster {cluster_id} is not authorized"
                    )));
                }
            }

            let now = Utc::now();
            let status_json = serde_json::to_string(&report)?;

            tx.execute(
                "
                UPDATE clusters
                SET applied_version = ?1, last_status_json = ?2, updated_at = ?3
                WHERE cluster_id = ?4
                ",
                params![
                    report.applied_version.0 as i64,
                    &status_json,
                    now.to_rfc3339(),
                    &cluster_id_str,
                ],
            )?;

            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn record_audit_event(&self, event: AuditEvent) -> Result<(), ControlPlaneError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            insert_audit_event(
                &tx,
                event.timestamp,
                &event.actor,
                &event.action,
                event.cluster_id,
                event.key_fingerprint.as_ref(),
                event.policy_version,
                &event.outcome,
                event.details.as_deref(),
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn list_audit_events(
        &self,
        cluster_id: Option<ClusterId>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>, ControlPlaneError> {
        self.with_conn(move |conn| {
            let limit_i64 = limit.min(1000) as i64;
            let mut events = Vec::new();

            let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<AuditEvent> {
                let ts_str: String = row.get(0)?;
                let actor: String = row.get(1)?;
                let action: String = row.get(2)?;
                let cid_str: Option<String> = row.get(3)?;
                let kfp: Option<String> = row.get(4)?;
                let pver: Option<i64> = row.get(5)?;
                let outcome: String = row.get(6)?;
                let details: Option<String> = row.get(7)?;

                let timestamp = parse_timestamp(&ts_str).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                let cluster_id = match cid_str {
                    Some(s) => Some(parse_cluster_id(&s).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            3,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?),
                    None => None,
                };

                Ok(AuditEvent {
                    timestamp,
                    actor,
                    action,
                    cluster_id,
                    key_fingerprint: kfp.map(KeyFingerprint),
                    policy_version: pver.map(|v| ConfigVersion(v.max(0) as u64)),
                    outcome,
                    details,
                })
            };

            if let Some(cid) = cluster_id {
                let mut stmt = conn.prepare(
                    "
                    SELECT timestamp, actor, action, cluster_id, key_fingerprint,
                           policy_version, outcome, details
                    FROM audit_log
                    WHERE cluster_id = ?1
                    ORDER BY id DESC
                    LIMIT ?2
                    ",
                )?;
                let rows = stmt.query_map(params![cid.to_string(), limit_i64], map_row)?;
                for row in rows {
                    events.push(row?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "
                    SELECT timestamp, actor, action, cluster_id, key_fingerprint,
                           policy_version, outcome, details
                    FROM audit_log
                    ORDER BY id DESC
                    LIMIT ?1
                    ",
                )?;
                let rows = stmt.query_map(params![limit_i64], map_row)?;
                for row in rows {
                    events.push(row?);
                }
            }

            Ok(events)
        })
        .await
    }

    async fn list_active_cluster_policies(
        &self,
    ) -> Result<Vec<ActiveClusterPolicySummary>, ControlPlaneError> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "
                SELECT c.cluster_id, p.policy_id, p.config_version, p.policy_digest, p.canonical_json
                FROM clusters c
                JOIN registrations r ON r.cluster_id = c.cluster_id
                JOIN policies p ON p.cluster_id = c.cluster_id AND p.config_version = c.desired_version
                WHERE r.state = 'authorized' AND c.desired_version > 0
                ",
            )?;
            let rows = stmt.query_map([], |row| {
                let cid_str: String = row.get(0)?;
                let policy_id: String = row.get(1)?;
                let config_version: i64 = row.get(2)?;
                let policy_digest: String = row.get(3)?;
                let canonical_json: Vec<u8> = row.get(4)?;

                let cluster_id = parse_cluster_id(&cid_str).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                Ok(ActiveClusterPolicySummary {
                    cluster_id,
                    policy_id: PolicyId(policy_id),
                    config_version: ConfigVersion(config_version.max(0) as u64),
                    policy_digest,
                    canonical_json,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }
}

pub fn extract_route_ids(canonical: &CanonicalPolicy) -> Vec<String> {
    canonical
        .spec()
        .routes
        .iter()
        .map(|r| r.id.clone())
        .collect()
}
