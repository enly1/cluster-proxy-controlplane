use crate::error::RaftStateError;
use crate::state_machine::{ClusterCommand, ClusterResponse, ReplicatedState};
use openraft::storage::{LogState, RaftLogReader, RaftSnapshotBuilder, RaftStorage};
use openraft::{
    AnyError, BasicNode, Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId, OptionalSend,
    Snapshot, SnapshotMeta, StorageError, StorageIOError, StoredMembership, Vote,
};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::fmt::Debug;
use std::io::Cursor;
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::{Arc, RwLock};

openraft::declare_raft_types!(
    pub TypeConfig:
        D = ClusterCommand,
        R = ClusterResponse,
        NodeId = u64,
        Node = BasicNode,
        Entry = openraft::Entry<TypeConfig>,
        SnapshotData = Cursor<Vec<u8>>,
        AsyncRuntime = openraft::TokioRuntime,
);

const LOGS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("raft_logs");
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("raft_meta");

const KEY_VOTE: &str = "vote";
const KEY_COMMITTED: &str = "committed";
const KEY_LAST_PURGED: &str = "last_purged_log_id";
const KEY_LAST_APPLIED: &str = "last_applied_log_id";
const KEY_LAST_MEMBERSHIP: &str = "last_membership";
const KEY_STATE_MACHINE: &str = "state_machine";
const KEY_CURRENT_SNAPSHOT: &str = "current_snapshot";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSnapshot {
    meta: SnapshotMeta<u64, BasicNode>,
    data: Vec<u8>,
}

fn to_storage_err<E: std::error::Error + Send + Sync + 'static>(
    subject: ErrorSubject<u64>,
    verb: ErrorVerb,
    err: E,
) -> StorageError<u64> {
    StorageIOError::new(subject, verb, AnyError::new(&err)).into()
}

fn read_json_meta<T: for<'de> Deserialize<'de>>(
    db: &Database,
    key: &str,
    subject: ErrorSubject<u64>,
) -> Result<Option<T>, StorageError<u64>> {
    let read_txn = db
        .begin_read()
        .map_err(|e| to_storage_err(subject.clone(), ErrorVerb::Read, e))?;
    let table = read_txn
        .open_table(META_TABLE)
        .map_err(|e| to_storage_err(subject.clone(), ErrorVerb::Read, e))?;
    let Some(val) = table
        .get(key)
        .map_err(|e| to_storage_err(subject.clone(), ErrorVerb::Read, e))?
    else {
        return Ok(None);
    };
    let parsed: T = serde_json::from_slice(val.value())
        .map_err(|e| to_storage_err(subject, ErrorVerb::Read, e))?;
    Ok(Some(parsed))
}

#[derive(Clone)]
pub struct RedbLogReader {
    db: Arc<Database>,
}

impl RaftLogReader<TypeConfig> for RedbLogReader {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<u64>> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Read, e))?;
        let table = read_txn
            .open_table(LOGS_TABLE)
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Read, e))?;

        let mut entries = Vec::new();
        let iter = table
            .range(range)
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Read, e))?;
        for item in iter {
            let (_k, v) = item.map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Read, e))?;
            let entry: Entry<TypeConfig> = serde_json::from_slice(v.value())
                .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Read, e))?;
            entries.push(entry);
        }
        Ok(entries)
    }
}

pub struct RedbSnapshotBuilder {
    db: Arc<Database>,
    last_applied_log_id: Option<LogId<u64>>,
    last_membership: StoredMembership<u64, BasicNode>,
    replicated_state: ReplicatedState,
    snapshot_id: String,
}

impl RaftSnapshotBuilder<TypeConfig> for RedbSnapshotBuilder {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>, StorageError<u64>> {
        let data = serde_json::to_vec(&self.replicated_state)
            .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;

        let meta = SnapshotMeta {
            last_log_id: self.last_applied_log_id,
            last_membership: self.last_membership.clone(),
            snapshot_id: self.snapshot_id.clone(),
        };

        let stored = StoredSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        };
        let stored_bytes = serde_json::to_vec(&stored)
            .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;
        {
            let mut table = write_txn
                .open_table(META_TABLE)
                .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;
            table
                .insert(KEY_CURRENT_SNAPSHOT, stored_bytes.as_slice())
                .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;
        }
        write_txn
            .commit()
            .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;

        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

pub struct RedbRaftStorage {
    db: Arc<Database>,
    replicated_state: Arc<RwLock<ReplicatedState>>,
    last_applied_log_id: Option<LogId<u64>>,
    last_membership: StoredMembership<u64, BasicNode>,
    snapshot_idx: u64,
}

impl RedbRaftStorage {
    /// Open or create a `redb`-backed Raft storage at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RaftStateError> {
        let db = Database::create(path)?;
        {
            let write_txn = db.begin_write()?;
            let _ = write_txn.open_table(LOGS_TABLE)?;
            let _ = write_txn.open_table(META_TABLE)?;
            write_txn.commit()?;
        }

        let db = Arc::new(db);
        let last_applied_log_id =
            read_json_meta::<LogId<u64>>(&db, KEY_LAST_APPLIED, ErrorSubject::StateMachine)
                .map_err(|e| RaftStateError::Storage(e.to_string()))?;
        let last_membership = read_json_meta::<StoredMembership<u64, BasicNode>>(
            &db,
            KEY_LAST_MEMBERSHIP,
            ErrorSubject::StateMachine,
        )
        .map_err(|e| RaftStateError::Storage(e.to_string()))?
        .unwrap_or_default();
        let replicated_state =
            read_json_meta::<ReplicatedState>(&db, KEY_STATE_MACHINE, ErrorSubject::StateMachine)
                .map_err(|e| RaftStateError::Storage(e.to_string()))?
                .unwrap_or_default();

        Ok(Self {
            db,
            replicated_state: Arc::new(RwLock::new(replicated_state)),
            last_applied_log_id,
            last_membership,
            snapshot_idx: 0,
        })
    }

    /// Return a shared handle to the in-memory replicated state mirror.
    pub fn shared_state(&self) -> Arc<RwLock<ReplicatedState>> {
        Arc::clone(&self.replicated_state)
    }
}

impl RaftLogReader<TypeConfig> for RedbRaftStorage {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<u64>> {
        let mut reader = RedbLogReader {
            db: Arc::clone(&self.db),
        };
        reader.try_get_log_entries(range).await
    }
}

impl RaftStorage<TypeConfig> for RedbRaftStorage {
    type LogReader = RedbLogReader;
    type SnapshotBuilder = RedbSnapshotBuilder;

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        let bytes = serde_json::to_vec(vote)
            .map_err(|e| to_storage_err(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| to_storage_err(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        {
            let mut table = write_txn
                .open_table(META_TABLE)
                .map_err(|e| to_storage_err(ErrorSubject::Vote, ErrorVerb::Write, e))?;
            table
                .insert(KEY_VOTE, bytes.as_slice())
                .map_err(|e| to_storage_err(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        }
        write_txn
            .commit()
            .map_err(|e| to_storage_err(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        read_json_meta(&self.db, KEY_VOTE, ErrorSubject::Vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| to_storage_err(ErrorSubject::Store, ErrorVerb::Write, e))?;
        {
            let mut table = write_txn
                .open_table(META_TABLE)
                .map_err(|e| to_storage_err(ErrorSubject::Store, ErrorVerb::Write, e))?;
            match committed {
                Some(log_id) => {
                    let bytes = serde_json::to_vec(&log_id)
                        .map_err(|e| to_storage_err(ErrorSubject::Store, ErrorVerb::Write, e))?;
                    table
                        .insert(KEY_COMMITTED, bytes.as_slice())
                        .map_err(|e| to_storage_err(ErrorSubject::Store, ErrorVerb::Write, e))?;
                }
                None => {
                    table
                        .remove(KEY_COMMITTED)
                        .map_err(|e| to_storage_err(ErrorSubject::Store, ErrorVerb::Delete, e))?;
                }
            }
        }
        write_txn
            .commit()
            .map_err(|e| to_storage_err(ErrorSubject::Store, ErrorVerb::Write, e))?;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        read_json_meta(&self.db, KEY_COMMITTED, ErrorSubject::Store)
    }

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, StorageError<u64>> {
        let last_purged_log_id =
            read_json_meta::<LogId<u64>>(&self.db, KEY_LAST_PURGED, ErrorSubject::Logs)?;

        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Read, e))?;
        let table = read_txn
            .open_table(LOGS_TABLE)
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Read, e))?;
        let last_entry = table
            .last()
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Read, e))?;

        let last_log_id = match last_entry {
            Some((_k, v)) => {
                let entry: Entry<TypeConfig> = serde_json::from_slice(v.value())
                    .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Read, e))?;
                Some(entry.log_id)
            }
            None => last_purged_log_id,
        };

        Ok(LogState {
            last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        RedbLogReader {
            db: Arc::clone(&self.db),
        }
    }

    async fn append_to_log<I>(&mut self, entries: I) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + OptionalSend,
    {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
        {
            let mut table = write_txn
                .open_table(LOGS_TABLE)
                .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
            for entry in entries {
                let bytes = serde_json::to_vec(&entry)
                    .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
                table
                    .insert(entry.log_id.index, bytes.as_slice())
                    .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
        Ok(())
    }

    async fn delete_conflict_logs_since(
        &mut self,
        log_id: LogId<u64>,
    ) -> Result<(), StorageError<u64>> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
        {
            let mut table = write_txn
                .open_table(LOGS_TABLE)
                .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
            let keys: Vec<u64> = {
                let iter = table
                    .range(log_id.index..)
                    .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
                let mut collected = Vec::new();
                for item in iter {
                    let (k, _) = item
                        .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
                    collected.push(k.value());
                }
                collected
            };
            for key in keys.into_iter().rev() {
                table
                    .remove(key)
                    .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
        Ok(())
    }

    async fn purge_logs_upto(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let purged_bytes = serde_json::to_vec(&log_id)
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
            meta.insert(KEY_LAST_PURGED, purged_bytes.as_slice())
                .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;

            let mut table = write_txn
                .open_table(LOGS_TABLE)
                .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
            let keys: Vec<u64> = {
                let iter = table
                    .range(..=log_id.index)
                    .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
                let mut collected = Vec::new();
                for item in iter {
                    let (k, _) = item
                        .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
                    collected.push(k.value());
                }
                collected
            };
            for key in keys {
                table
                    .remove(key)
                    .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| to_storage_err(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
        Ok(())
    }

    async fn last_applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, BasicNode>), StorageError<u64>> {
        Ok((self.last_applied_log_id, self.last_membership.clone()))
    }

    async fn apply_to_state_machine(
        &mut self,
        entries: &[Entry<TypeConfig>],
    ) -> Result<Vec<ClusterResponse>, StorageError<u64>> {
        let mut responses = Vec::with_capacity(entries.len());
        let mut state = self
            .replicated_state
            .read()
            .expect("replicated_state lock poisoned")
            .clone();

        for entry in entries {
            self.last_applied_log_id = Some(entry.log_id);
            match &entry.payload {
                EntryPayload::Blank => {
                    responses.push(ClusterResponse::Ok);
                }
                EntryPayload::Normal(cmd) => {
                    let resp = state.apply(cmd.clone());
                    responses.push(resp);
                }
                EntryPayload::Membership(mem) => {
                    self.last_membership =
                        StoredMembership::new(Some(entry.log_id), mem.clone());
                    state.membership_epoch = state.membership_epoch.saturating_add(1);
                    responses.push(ClusterResponse::Ok);
                }
            }
        }

        let state_bytes = serde_json::to_vec(&state)
            .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;
        let membership_bytes = serde_json::to_vec(&self.last_membership)
            .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;
        {
            let mut table = write_txn
                .open_table(META_TABLE)
                .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;
            table
                .insert(KEY_STATE_MACHINE, state_bytes.as_slice())
                .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;
            table
                .insert(KEY_LAST_MEMBERSHIP, membership_bytes.as_slice())
                .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;
            if let Some(applied) = self.last_applied_log_id {
                let applied_bytes = serde_json::to_vec(&applied)
                    .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;
                table
                    .insert(KEY_LAST_APPLIED, applied_bytes.as_slice())
                    .map_err(|e| {
                        to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e)
                    })?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;

        *self
            .replicated_state
            .write()
            .expect("replicated_state lock poisoned") = state;

        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.snapshot_idx = self.snapshot_idx.saturating_add(1);
        let snapshot_id = match self.last_applied_log_id {
            Some(log_id) => format!("{}-{}-{}", log_id.leader_id, log_id.index, self.snapshot_idx),
            None => format!("0-0-{}", self.snapshot_idx),
        };
        let replicated_state = self
            .replicated_state
            .read()
            .expect("replicated_state lock poisoned")
            .clone();

        RedbSnapshotBuilder {
            db: Arc::clone(&self.db),
            last_applied_log_id: self.last_applied_log_id,
            last_membership: self.last_membership.clone(),
            replicated_state,
            snapshot_id,
        }
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<u64>> {
        let data = snapshot.into_inner();
        let state: ReplicatedState = serde_json::from_slice(&data)
            .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Read, e))?;

        self.last_applied_log_id = meta.last_log_id;
        self.last_membership = meta.last_membership.clone();

        let stored = StoredSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        };
        let stored_bytes = serde_json::to_vec(&stored)
            .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;
        let membership_bytes = serde_json::to_vec(&self.last_membership)
            .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;
        {
            let mut table = write_txn
                .open_table(META_TABLE)
                .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;
            table
                .insert(KEY_CURRENT_SNAPSHOT, stored_bytes.as_slice())
                .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;
            table
                .insert(KEY_STATE_MACHINE, data.as_slice())
                .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;
            table
                .insert(KEY_LAST_MEMBERSHIP, membership_bytes.as_slice())
                .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;
            if let Some(applied) = self.last_applied_log_id {
                let applied_bytes = serde_json::to_vec(&applied)
                    .map_err(|e| to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e))?;
                table
                    .insert(KEY_LAST_APPLIED, applied_bytes.as_slice())
                    .map_err(|e| {
                        to_storage_err(ErrorSubject::StateMachine, ErrorVerb::Write, e)
                    })?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| to_storage_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;

        *self
            .replicated_state
            .write()
            .expect("replicated_state lock poisoned") = state;

        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<TypeConfig>>, StorageError<u64>> {
        let Some(stored) = read_json_meta::<StoredSnapshot>(
            &self.db,
            KEY_CURRENT_SNAPSHOT,
            ErrorSubject::Snapshot(None),
        )?
        else {
            return Ok(None);
        };

        Ok(Some(Snapshot {
            meta: stored.meta,
            snapshot: Box::new(Cursor::new(stored.data)),
        }))
    }
}
