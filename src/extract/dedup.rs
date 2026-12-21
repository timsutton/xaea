//! Opt-in APFS deduplication for complete, single-piece files. The index
//! only suggests sources. A previously written path is mutable, so compare
//! the *clone* with the archive before publishing it.

use super::root::RootDir;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{File, Permissions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::macos::fs::MetadataExt as _;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use tempfile::{Builder, TempDir};

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Key {
    digest: [u8; 32],
    mode: u32,
}

struct Source {
    path: Box<Path>,
    dev: u64,
    ino: u64,
    flags: u32,
    changed: (i64, i64),
}

#[derive(Default)]
struct Shard {
    sources: HashMap<Key, Arc<Source>>,
    path_bytes: usize,
}

/// At most 256K entries and 64 MiB of path data per extraction. Shards
/// grow on demand. No file descriptors or segment buffers are retained.
pub(super) struct Index {
    shards: [Mutex<Shard>; 64],
    staging: TempDir,
    pub(super) cloned: AtomicU64,
}

impl Index {
    pub(super) fn new(root: &Path) -> Option<Self> {
        let staging = Builder::new()
            .prefix(".xaea-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(root)
            .ok()?;
        Some(Self {
            shards: std::array::from_fn(|_| Mutex::default()),
            staging,
            cloned: AtomicU64::new(0),
        })
    }

    fn shard(&self, key: Key) -> &Mutex<Shard> {
        &self.shards[usize::from(key.digest[0]) % self.shards.len()]
    }
}

pub(super) struct Worker {
    index: Arc<Index>,
    keys: Vec<Option<Key>>,
    scratch: Vec<u8>,
}

impl Worker {
    pub(super) fn new(index: Arc<Index>) -> Self {
        Self {
            index,
            keys: Vec::new(),
            scratch: Vec::new(),
        }
    }

    pub(super) fn begin_batch(&mut self, len: usize) {
        self.keys.clear();
        self.keys.resize(len, None);
    }

    /// Hash outside the I/O gate. Skip encoding likely hits.
    pub(super) fn prepare(&mut self, i: usize, bytes: &[u8], mode: u32) -> bool {
        let key = Key {
            digest: Sha256::digest(bytes).into(),
            mode,
        };
        self.keys[i] = Some(key);
        self.index
            .shard(key)
            .lock()
            .unwrap()
            .sources
            .contains_key(&key)
    }

    pub(super) fn remember(&self, i: usize, path: &Path, file: &File) {
        let Some(key) = self.keys[i] else { return };
        let Ok(meta) = file.metadata() else { return };
        let mut shard = self.index.shard(key).lock().unwrap();
        if shard.sources.len() >= 4096 || shard.path_bytes + path.as_os_str().len() > 1 << 20 {
            return;
        }
        let source = Source {
            path: path.into(),
            dev: meta.dev(),
            ino: meta.ino(),
            flags: meta.st_flags(),
            changed: (meta.ctime(), meta.ctime_nsec()),
        };
        if let Some(old) = shard.sources.insert(key, Arc::new(source)) {
            shard.path_bytes -= old.path.as_os_str().len();
        }
        shard.path_bytes += path.as_os_str().len();
    }

    pub(super) fn try_clone(
        &mut self,
        i: usize,
        root: &RootDir,
        path: &Path,
        bytes: &[u8],
    ) -> bool {
        let Some(key) = self.keys[i] else {
            return false;
        };
        // Look again to catch earlier files in this very batch, too.
        let source = self
            .index
            .shard(key)
            .lock()
            .unwrap()
            .sources
            .get(&key)
            .cloned();
        let Some(source) = source else { return false };
        if self
            .clone_checked(&source, root, path, bytes, key.mode)
            .is_err()
        {
            return false;
        }
        self.index.cloned.fetch_add(1, Relaxed);
        true
    }

    fn clone_checked(
        &mut self,
        source: &Source,
        root: &RootDir,
        path: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> io::Result<()> {
        // Pin the original inode beneath root, refusing symlinks and avoiding
        // blocking if the source was replaced by a FIFO.
        let file = root.open_read_nofollow(&source.path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.dev() != source.dev
            || meta.ino() != source.ino
            || meta.mode() & 0o7777 != mode
            || meta.len() != bytes.len() as u64
            || meta.st_flags() != source.flags
        {
            return Err(io::ErrorKind::InvalidData.into());
        }

        // Stage on the same volume. Any failure drops the temporary clone
        // without touching the destination or the normal write path.
        let staged = Builder::new().make_in(self.index.staging.path(), |tmp| {
            let name = CString::new(tmp.as_os_str().as_bytes())?;
            // SAFETY: file is open and name is NUL-terminated and live.
            let rc =
                unsafe { libc::fclonefileat(file.as_raw_fd(), libc::AT_FDCWD, name.as_ptr(), 0) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })?;
        // Cloning also carries extended attributes. Reject metadata changes
        // through the point of cloning, even if the data still matches.
        let after = file.metadata()?;
        if (after.ctime(), after.ctime_nsec()) != source.changed {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut copy = File::open(staged.path())?;
        let meta = copy.metadata()?;
        if meta.mode() & 0o7777 != mode
            || meta.st_flags() != source.flags
            || meta.len() != bytes.len() as u64
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.scratch.resize(64 << 10, 0);
        for chunk in bytes.chunks(self.scratch.len()) {
            let buf = &mut self.scratch[..chunk.len()];
            copy.read_exact(buf)?;
            if buf != chunk {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        root.persist_noclobber(staged.path(), path)?;
        // Ownership of the staged file moved to `path`; disarm TempPath cleanup.
        let _ = staged.into_temp_path().keep();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn matching_metadata_alone_cannot_authorize_a_clone() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let root_dir = RootDir::open(root).unwrap();
        let index = Arc::new(Index::new(root).unwrap());
        let mut worker = Worker::new(index.clone());
        let src = Path::new("source");
        let dst = Path::new("destination");
        let data = vec![1; 65537];
        let mut wrong = data.clone();
        wrong[65536] = 2;
        fs::write(root.join(src), wrong).unwrap();
        let file = File::open(root.join(src)).unwrap();
        let mode = file.metadata().unwrap().mode() & 0o777;

        // Simulate a change before the writer records the inode and ctime.
        worker.begin_batch(1);
        worker.prepare(0, &data, mode);
        worker.remember(0, src, &file);
        assert!(!worker.try_clone(0, &root_dir, dst, &data));
        assert!(!root.join(dst).exists());
        assert_eq!(fs::read_dir(index.staging.path()).unwrap().count(), 0);
    }
}
