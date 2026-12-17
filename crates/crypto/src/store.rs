use async_trait::async_trait;
use common::{ClusterId, CommonError, SecretStore, StoredClusterKeys};
use rand::RngCore;
use rand::rngs::OsRng;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::sync::RwLock;
use zeroize::Zeroizing;

const CLUSTER_KEYS_MAGIC: &[u8; 8] = b"CPKEYS01";
const CP_VKEY_MAGIC: &[u8; 8] = b"CPVKEY01";
const CLUSTER_KEYS_FILE: &str = "cluster_keys.bin";
const CP_VKEY_FILE: &str = "control_plane_verifying_key.bin";

#[derive(Debug, Clone)]
pub struct FileSecretStore {
    dir: PathBuf,
}

impl FileSecretStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn cluster_keys_path(&self) -> PathBuf {
        self.dir.join(CLUSTER_KEYS_FILE)
    }

    fn cp_vkey_path(&self) -> PathBuf {
        self.dir.join(CP_VKEY_FILE)
    }
}

fn atomic_write_secret(path: &Path, data: &[u8]) -> Result<(), CommonError> {
    let parent = path
        .parent()
        .ok_or_else(|| CommonError::Storage("secret path has no parent directory".to_string()))?;
    fs::create_dir_all(parent)
        .map_err(|e| CommonError::Storage(format!("failed to create secret dir: {e}")))?;

    let mut rand_suffix = [0u8; 8];
    OsRng.fill_bytes(&mut rand_suffix);
    let suffix_num = u64::from_le_bytes(rand_suffix);
    let tmp_name = format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret"),
        std::process::id(),
        suffix_num
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), CommonError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| CommonError::Storage(format!("failed to create temp secret file: {e}")))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                CommonError::Storage(format!("failed to set secret file permissions: {e}"))
            })?;
        }

        file.write_all(data)
            .map_err(|e| CommonError::Storage(format!("failed to write temp secret file: {e}")))?;
        file.sync_all()
            .map_err(|e| CommonError::Storage(format!("failed to sync temp secret file: {e}")))?;
        drop(file);

        fs::rename(&tmp_path, path)
            .map_err(|e| CommonError::Storage(format!("failed to persist secret file: {e}")))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

fn read_optional_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, CommonError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CommonError::Storage(format!(
            "failed to read secret file {}: {e}",
            path.display()
        ))),
    }
}

fn encode_cluster_keys(keys: &StoredClusterKeys) -> Zeroizing<Vec<u8>> {
    let id_str = keys.cluster_id.to_string();
    let id_bytes = id_str.as_bytes();
    let mut buf = Zeroizing::new(Vec::with_capacity(8 + 4 + id_bytes.len() + 32 + 32));
    buf.extend_from_slice(CLUSTER_KEYS_MAGIC);
    buf.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(id_bytes);
    buf.extend_from_slice(&keys.identity_secret_bytes);
    buf.extend_from_slice(&keys.encryption_secret_bytes);
    buf
}

fn decode_cluster_keys(data: &[u8]) -> Result<StoredClusterKeys, CommonError> {
    if data.len() < 12 || &data[..8] != CLUSTER_KEYS_MAGIC {
        return Err(CommonError::Storage(
            "corrupted cluster keys file".to_string(),
        ));
    }
    let id_len = u32::from_be_bytes(
        data[8..12]
            .try_into()
            .map_err(|_| CommonError::Storage("invalid cluster id length".to_string()))?,
    ) as usize;
    let expected_len = 12 + id_len + 32 + 32;
    if data.len() != expected_len {
        return Err(CommonError::Storage(
            "corrupted cluster keys file".to_string(),
        ));
    }
    let id_str = std::str::from_utf8(&data[12..12 + id_len])
        .map_err(|_| CommonError::Storage("invalid cluster id utf-8".to_string()))?;
    let cluster_id: ClusterId = id_str
        .parse()
        .map_err(|e| CommonError::Storage(format!("invalid cluster id: {e}")))?;

    let offset = 12 + id_len;
    let identity_secret_bytes: [u8; 32] = data[offset..offset + 32]
        .try_into()
        .map_err(|_| CommonError::Storage("invalid identity secret".to_string()))?;
    let encryption_secret_bytes: [u8; 32] = data[offset + 32..offset + 64]
        .try_into()
        .map_err(|_| CommonError::Storage("invalid encryption secret".to_string()))?;

    Ok(StoredClusterKeys {
        cluster_id,
        identity_secret_bytes,
        encryption_secret_bytes,
    })
}

fn encode_cp_verifying_key(key: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + 32);
    buf.extend_from_slice(CP_VKEY_MAGIC);
    buf.extend_from_slice(key);
    buf
}

fn decode_cp_verifying_key(data: &[u8]) -> Result<[u8; 32], CommonError> {
    const EXPECTED_LEN: usize = 8 + 32;
    if data.len() != EXPECTED_LEN || &data[..8] != CP_VKEY_MAGIC {
        return Err(CommonError::Storage(
            "corrupted control-plane verifying key file".to_string(),
        ));
    }
    data[8..40]
        .try_into()
        .map_err(|_| CommonError::Storage("invalid control-plane verifying key".to_string()))
}

#[async_trait]
impl SecretStore for FileSecretStore {
    async fn load_cluster_keys(&self) -> Result<Option<StoredClusterKeys>, CommonError> {
        let path = self.cluster_keys_path();
        tokio::task::spawn_blocking(move || match read_optional_file(&path)? {
            Some(bytes) => decode_cluster_keys(&bytes).map(Some),
            None => Ok(None),
        })
        .await
        .map_err(|e| CommonError::Storage(format!("task join error: {e}")))?
    }

    async fn save_cluster_keys(&self, keys: &StoredClusterKeys) -> Result<(), CommonError> {
        let path = self.cluster_keys_path();
        let encoded = encode_cluster_keys(keys);
        tokio::task::spawn_blocking(move || atomic_write_secret(&path, &encoded))
            .await
            .map_err(|e| CommonError::Storage(format!("task join error: {e}")))?
    }

    async fn load_control_plane_verifying_key(&self) -> Result<Option<[u8; 32]>, CommonError> {
        let path = self.cp_vkey_path();
        tokio::task::spawn_blocking(move || match read_optional_file(&path)? {
            Some(bytes) => decode_cp_verifying_key(&bytes).map(Some),
            None => Ok(None),
        })
        .await
        .map_err(|e| CommonError::Storage(format!("task join error: {e}")))?
    }

    async fn save_control_plane_verifying_key(&self, key: &[u8; 32]) -> Result<(), CommonError> {
        let path = self.cp_vkey_path();
        let encoded = encode_cp_verifying_key(key);
        tokio::task::spawn_blocking(move || atomic_write_secret(&path, &encoded))
            .await
            .map_err(|e| CommonError::Storage(format!("task join error: {e}")))?
    }
}

#[derive(Default)]
pub struct InMemorySecretStore {
    cluster_keys: RwLock<Option<StoredClusterKeys>>,
    cp_verifying_key: RwLock<Option<[u8; 32]>>,
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl std::fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemorySecretStore")
            .field("cluster_keys", &"<redacted>")
            .finish()
    }
}

#[async_trait]
impl SecretStore for InMemorySecretStore {
    async fn load_cluster_keys(&self) -> Result<Option<StoredClusterKeys>, CommonError> {
        Ok(self.cluster_keys.read().await.clone())
    }

    async fn save_cluster_keys(&self, keys: &StoredClusterKeys) -> Result<(), CommonError> {
        *self.cluster_keys.write().await = Some(keys.clone());
        Ok(())
    }

    async fn load_control_plane_verifying_key(&self) -> Result<Option<[u8; 32]>, CommonError> {
        Ok(*self.cp_verifying_key.read().await)
    }

    async fn save_control_plane_verifying_key(&self, key: &[u8; 32]) -> Result<(), CommonError> {
        *self.cp_verifying_key.write().await = Some(*key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn in_memory_secret_store_roundtrip() {
        let store = InMemorySecretStore::new();
        assert!(store.load_cluster_keys().await.unwrap().is_none());
        assert!(store.load_control_plane_verifying_key().await.unwrap().is_none());

        let keys = StoredClusterKeys {
            cluster_id: ClusterId::new(),
            identity_secret_bytes: [11u8; 32],
            encryption_secret_bytes: [22u8; 32],
        };
        store.save_cluster_keys(&keys).await.unwrap();
        assert_eq!(store.load_cluster_keys().await.unwrap(), Some(keys));

        let cp_key = [33u8; 32];
        store.save_control_plane_verifying_key(&cp_key).await.unwrap();
        assert_eq!(
            store.load_control_plane_verifying_key().await.unwrap(),
            Some(cp_key)
        );
    }

    #[tokio::test]
    async fn file_secret_store_roundtrip_and_permissions() {
        let dir = tempdir().unwrap();
        let store = FileSecretStore::new(dir.path().join("secrets"));

        assert!(store.load_cluster_keys().await.unwrap().is_none());
        assert!(store.load_control_plane_verifying_key().await.unwrap().is_none());

        let keys1 = StoredClusterKeys {
            cluster_id: ClusterId::new(),
            identity_secret_bytes: [1u8; 32],
            encryption_secret_bytes: [2u8; 32],
        };
        store.save_cluster_keys(&keys1).await.unwrap();
        assert_eq!(store.load_cluster_keys().await.unwrap(), Some(keys1));

        let keys2 = StoredClusterKeys {
            cluster_id: ClusterId::new(),
            identity_secret_bytes: [3u8; 32],
            encryption_secret_bytes: [4u8; 32],
        };
        store.save_cluster_keys(&keys2).await.unwrap();
        assert_eq!(store.load_cluster_keys().await.unwrap(), Some(keys2));

        let cp_key = [99u8; 32];
        store.save_control_plane_verifying_key(&cp_key).await.unwrap();
        assert_eq!(
            store.load_control_plane_verifying_key().await.unwrap(),
            Some(cp_key)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ck_mode = fs::metadata(store.cluster_keys_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(ck_mode, 0o600);

            let vk_mode = fs::metadata(store.cp_vkey_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(vk_mode, 0o600);
        }

        // Verify no leftover temp files remain
        let entries: Vec<_> = fs::read_dir(store.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries.len(), 2);
        assert!(!entries.iter().any(|n| n.contains(".tmp-")));
    }
}
