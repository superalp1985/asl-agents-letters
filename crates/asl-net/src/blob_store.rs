use std::{
    collections::HashMap,
    error::Error,
    fmt,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const FILE_MAGIC: &[u8; 8] = b"ASLBLOB1";
const HEADER_LEN: u64 = 32;

#[derive(Debug)]
pub enum BlobStoreError {
    Io(io::Error),
    QuotaExceeded {
        quota_bytes: u64,
        used_bytes: u64,
        requested_bytes: u64,
    },
}

impl fmt::Display for BlobStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::QuotaExceeded {
                quota_bytes,
                used_bytes,
                requested_bytes,
            } => write!(
                f,
                "blob store quota exceeded: {used_bytes} + {requested_bytes} > {quota_bytes} bytes"
            ),
        }
    }
}

impl Error for BlobStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::QuotaExceeded { .. } => None,
        }
    }
}

impl From<io::Error> for BlobStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ChunkKey {
    blob_id: [u8; 32],
    chunk_index: u32,
}

#[derive(Clone, Debug)]
struct ChunkEntry {
    path: PathBuf,
    byte_len: u64,
    expires_at: SystemTime,
}

/// Stores caller-encrypted chunk bytes without interpreting their contents.
pub struct BlobStore {
    root: PathBuf,
    byte_quota: u64,
    ttl: Duration,
    used_bytes: u64,
    chunks: HashMap<ChunkKey, ChunkEntry>,
}

impl BlobStore {
    /// Opens a persistent chunk store and removes chunks already expired now.
    pub fn open(
        root: impl AsRef<Path>,
        byte_quota: u64,
        ttl: Duration,
    ) -> Result<Self, BlobStoreError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;

        let mut store = Self {
            root,
            byte_quota,
            ttl,
            used_bytes: 0,
            chunks: HashMap::new(),
        };
        store.load_existing()?;
        store.cleanup_expired(SystemTime::now())?;
        if store.used_bytes > store.byte_quota {
            return Err(BlobStoreError::QuotaExceeded {
                quota_bytes: store.byte_quota,
                used_bytes: 0,
                requested_bytes: store.used_bytes,
            });
        }
        Ok(store)
    }

    /// Persists opaque bytes until the earlier of `expires_at` or `now + ttl`.
    pub fn put(
        &mut self,
        blob_id: [u8; 32],
        chunk_index: u32,
        bytes: &[u8],
        expires_at: SystemTime,
        now: SystemTime,
    ) -> Result<(), BlobStoreError> {
        if expires_at <= now {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let ttl_expiry = now
            .checked_add(self.ttl)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let expires_at = expires_at.min(ttl_expiry);
        if expires_at <= now {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }

        self.cleanup_expired(now)?;

        let key = ChunkKey {
            blob_id,
            chunk_index,
        };
        let byte_len =
            u64::try_from(bytes.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let previous_len = self.chunks.get(&key).map_or(0, |entry| entry.byte_len);
        let used_without_previous = self.used_bytes - previous_len;
        if used_without_previous.saturating_add(byte_len) > self.byte_quota {
            return Err(BlobStoreError::QuotaExceeded {
                quota_bytes: self.byte_quota,
                used_bytes: used_without_previous,
                requested_bytes: byte_len,
            });
        }

        let path = self.chunk_path(key);
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        fs::create_dir_all(parent)?;

        let temp_path = parent.join(format!("{chunk_index:08x}.tmp"));
        let result = write_chunk(&temp_path, bytes, expires_at);
        if let Err(error) = result {
            let _ = fs::remove_file(&temp_path);
            return Err(error.into());
        }

        if self.chunks.contains_key(&key) {
            if let Err(error) = fs::remove_file(&path) {
                let _ = fs::remove_file(&temp_path);
                return Err(error.into());
            }
            self.chunks.remove(&key);
            self.used_bytes = used_without_previous;
        }

        if let Err(error) = fs::rename(&temp_path, &path) {
            let _ = fs::remove_file(&temp_path);
            return Err(error.into());
        }

        self.used_bytes = used_without_previous + byte_len;
        self.chunks.insert(
            key,
            ChunkEntry {
                path,
                byte_len,
                expires_at,
            },
        );
        Ok(())
    }

    /// Returns the stored opaque bytes, or `None` when absent or expired.
    pub fn get(
        &mut self,
        blob_id: [u8; 32],
        chunk_index: u32,
        now: SystemTime,
    ) -> Result<Option<Vec<u8>>, BlobStoreError> {
        let key = ChunkKey {
            blob_id,
            chunk_index,
        };
        let Some(entry) = self.chunks.get(&key) else {
            return Ok(None);
        };
        if entry.expires_at <= now {
            self.delete(blob_id, chunk_index)?;
            return Ok(None);
        }

        Ok(Some(read_chunk(&entry.path)?.1))
    }

    /// Deletes one chunk and returns whether it existed.
    pub fn delete(&mut self, blob_id: [u8; 32], chunk_index: u32) -> Result<bool, BlobStoreError> {
        let key = ChunkKey {
            blob_id,
            chunk_index,
        };
        let Some(entry) = self.chunks.get(&key).cloned() else {
            return Ok(false);
        };
        fs::remove_file(&entry.path)?;
        self.chunks.remove(&key);
        self.used_bytes -= entry.byte_len;
        Ok(true)
    }

    /// Removes chunks whose expiration is at or before `now`, returning count.
    pub fn cleanup_expired(&mut self, now: SystemTime) -> Result<usize, BlobStoreError> {
        let expired = self
            .chunks
            .iter()
            .filter_map(|(key, entry)| (entry.expires_at <= now).then_some(*key))
            .collect::<Vec<_>>();
        for key in &expired {
            self.delete(key.blob_id, key.chunk_index)?;
        }
        Ok(expired.len())
    }

    fn load_existing(&mut self) -> Result<(), BlobStoreError> {
        for directory in fs::read_dir(&self.root)? {
            let directory = directory?;
            if !directory.file_type()?.is_dir() {
                continue;
            }
            let Some(blob_id) = parse_blob_directory(&directory.file_name()) else {
                continue;
            };
            for file in fs::read_dir(directory.path())? {
                let file = file?;
                if !file.file_type()?.is_file() {
                    continue;
                }
                let Some(chunk_index) = parse_chunk_filename(&file.file_name()) else {
                    continue;
                };
                let mut stored_chunk = File::open(file.path())?;
                let (expires_at, byte_len) = read_chunk_header(&mut stored_chunk)?;
                self.used_bytes = self
                    .used_bytes
                    .checked_add(byte_len)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
                self.chunks.insert(
                    ChunkKey {
                        blob_id,
                        chunk_index,
                    },
                    ChunkEntry {
                        path: file.path(),
                        byte_len,
                        expires_at,
                    },
                );
            }
        }
        Ok(())
    }

    fn chunk_path(&self, key: ChunkKey) -> PathBuf {
        self.root
            .join(hex_blob_id(key.blob_id))
            .join(format!("{:08x}.chunk", key.chunk_index))
    }
}

fn write_chunk(path: &Path, bytes: &[u8], expires_at: SystemTime) -> io::Result<()> {
    let expires_at_nanos = unix_nanos(expires_at)?;
    let byte_len =
        u64::try_from(bytes.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut file = File::create(path)?;
    file.write_all(FILE_MAGIC)?;
    file.write_all(&expires_at_nanos.to_le_bytes())?;
    file.write_all(&byte_len.to_le_bytes())?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn read_chunk(path: &Path) -> io::Result<(SystemTime, Vec<u8>)> {
    let mut file = File::open(path)?;
    let (expires_at, byte_len) = read_chunk_header(&mut file)?;
    let capacity =
        usize::try_from(byte_len).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    let mut bytes = vec![0; capacity];
    file.read_exact(&mut bytes)?;
    Ok((expires_at, bytes))
}

fn read_chunk_header(file: &mut File) -> io::Result<(SystemTime, u64)> {
    let mut magic = [0; 8];
    file.read_exact(&mut magic)?;
    if &magic != FILE_MAGIC {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }

    let mut expiry_bytes = [0; 16];
    file.read_exact(&mut expiry_bytes)?;
    let expires_at = system_time_from_unix_nanos(u128::from_le_bytes(expiry_bytes))?;

    let mut length_bytes = [0; 8];
    file.read_exact(&mut length_bytes)?;
    let byte_len = u64::from_le_bytes(length_bytes);
    let file_len = file.metadata()?.len();
    if file_len != HEADER_LEN.saturating_add(byte_len) {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok((expires_at, byte_len))
}

fn unix_nanos(time: SystemTime) -> io::Result<u128> {
    Ok(time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?
        .as_nanos())
}

fn system_time_from_unix_nanos(nanos: u128) -> io::Result<SystemTime> {
    let seconds = u64::try_from(nanos / 1_000_000_000)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    let subsecond_nanos = (nanos % 1_000_000_000) as u32;
    UNIX_EPOCH
        .checked_add(Duration::new(seconds, subsecond_nanos))
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

fn hex_blob_id(blob_id: [u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in blob_id {
        use fmt::Write as _;
        write!(hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    hex
}

fn parse_blob_directory(name: &std::ffi::OsStr) -> Option<[u8; 32]> {
    let name = name.to_str()?;
    if name.len() != 64 {
        return None;
    }
    let mut blob_id = [0; 32];
    for (index, byte) in blob_id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&name[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(blob_id)
}

fn parse_chunk_filename(name: &std::ffi::OsStr) -> Option<u32> {
    let name = name.to_str()?;
    let index = name.strip_suffix(".chunk")?;
    if index.len() != 8 {
        return None;
    }
    u32::from_str_radix(index, 16).ok()
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, SystemTime},
    };

    use super::{BlobStore, BlobStoreError};

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("asl-blob-store-{}-{id}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn time_after(base: SystemTime, seconds: u64) -> SystemTime {
        base + Duration::from_secs(seconds)
    }

    #[test]
    fn ciphertext_chunks_survive_reopen() {
        let root = TempDir::new();
        let blob_id = [0x5a; 32];
        let original = [0x91, 0x00, 0xfe, 0x17];
        let now = SystemTime::now();

        let mut store = BlobStore::open(&root.0, 64, Duration::from_secs(300)).unwrap();
        store
            .put(blob_id, 7, &original, time_after(now, 500), now)
            .unwrap();
        drop(store);

        let mut reopened = BlobStore::open(&root.0, 64, Duration::from_secs(300)).unwrap();
        assert_eq!(
            reopened.get(blob_id, 7, SystemTime::now()).unwrap(),
            Some(original.to_vec())
        );
    }

    #[test]
    fn replacing_a_chunk_changes_the_bytes_returned_by_get() {
        let root = TempDir::new();
        let now = SystemTime::now();
        let mut store = BlobStore::open(&root.0, 64, Duration::from_secs(300)).unwrap();

        store
            .put(
                [0x11; 32],
                2,
                b"first-ciphertext",
                time_after(now, 500),
                now,
            )
            .unwrap();
        store
            .put([0x11; 32], 2, b"replacement", time_after(now, 500), now)
            .unwrap();

        assert_eq!(
            store.get([0x11; 32], 2, now).unwrap(),
            Some(b"replacement".to_vec())
        );
    }

    #[test]
    fn deleting_a_chunk_makes_it_unavailable() {
        let root = TempDir::new();
        let now = SystemTime::now();
        let blob_id = [0x12; 32];
        let mut store = BlobStore::open(&root.0, 64, Duration::from_secs(300)).unwrap();
        store
            .put(blob_id, 3, b"opaque-bytes", time_after(now, 120), now)
            .unwrap();

        assert!(store.delete(blob_id, 3).unwrap());
        assert!(!store.delete(blob_id, 3).unwrap());
        assert_eq!(store.get(blob_id, 3, now).unwrap(), None);
    }

    #[test]
    fn cleanup_removes_chunks_at_the_ttl_boundary() {
        let root = TempDir::new();
        let now = SystemTime::now();
        let mut store = BlobStore::open(&root.0, 64, Duration::from_secs(30)).unwrap();
        store
            .put([0x22; 32], 0, b"ciphertext", time_after(now, 500), now)
            .unwrap();

        assert_eq!(
            store.get([0x22; 32], 0, time_after(now, 29)).unwrap(),
            Some(b"ciphertext".to_vec())
        );
        assert_eq!(store.cleanup_expired(time_after(now, 30)).unwrap(), 1);
        assert_eq!(store.get([0x22; 32], 0, time_after(now, 30)).unwrap(), None);
    }

    #[test]
    fn quota_counts_replacements_after_reopen_and_rejects_excess() {
        let root = TempDir::new();
        let now = SystemTime::now();
        let mut store = BlobStore::open(&root.0, 5, Duration::from_secs(300)).unwrap();
        let blob_id = [0x33; 32];

        store
            .put(blob_id, 0, b"12345", time_after(now, 500), now)
            .unwrap();
        store
            .put(blob_id, 0, b"1234", time_after(now, 500), now)
            .unwrap();
        drop(store);

        let mut reopened = BlobStore::open(&root.0, 5, Duration::from_secs(300)).unwrap();

        assert!(matches!(
            reopened.put([0x44; 32], 0, b"678", time_after(now, 500), now),
            Err(BlobStoreError::QuotaExceeded { .. })
        ));
        assert_eq!(
            reopened.get(blob_id, 0, now).unwrap(),
            Some(b"1234".to_vec())
        );
    }
}
