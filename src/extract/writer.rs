//! Writer threads: they execute every filesystem syscall of the stream
//! phase, and the final link and directory-mode passes.

use super::pool::stripes::{OwnerStripe, PARALLEL_MIN_SIZE, REFILL_WATERMARK, STRIPE_BYTES};
use super::pool::{BatchTask, IoGate, SharedPool, StreamTask, StripeData, StripeJob, StripeTask};
use crate::aa::Piece;
use crate::decmpfs::{self, ArenaPrepared, CHUNK};
use crate::prof::{self, C, K};
use anyhow::{Context, Result, ensure};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::time::Duration;

/// Current process umask plus effective directory default.
pub(super) fn create_defaults() -> (u32, u32) {
    // SAFETY: umask(2) cannot fail. Reading it means setting it, so it is
    // restored at once; nothing else in the process creates files yet.
    let mask = unsafe {
        let m = libc::umask(0);
        libc::umask(m);
        m
    };
    #[allow(
        clippy::useless_conversion,
        reason = "mode_t is u16 on macOS but already u32 on Linux"
    )]
    let mask = u32::from(mask);
    (mask, 0o777 & !mask)
}

#[cfg(target_os = "macos")]
fn preallocate(f: &File, size: u64) -> std::io::Result<()> {
    let st = libc::fstore_t {
        fst_flags: libc::F_ALLOCATEALL | libc::F_PEOFPOSMODE as u32,
        fst_posmode: libc::F_PEOFPOSMODE,
        fst_offset: 0,
        fst_length: i64::try_from(size).unwrap_or(i64::MAX),
        fst_bytesalloc: 0,
    };
    // SAFETY: F_PREALLOCATE takes a pointer to an fstore_t, valid for the
    // duration of the call; `f` is an open fd.
    let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_PREALLOCATE, &raw const st) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn preallocate(f: &File, size: u64) -> std::io::Result<()> {
    let len = libc::off_t::try_from(size).unwrap_or(libc::off_t::MAX);
    // SAFETY: plain syscall on an open fd.
    let r = unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, len) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(r))
    }
}

/// Per-worker filesystem writer state (reused across batches on one worker thread).
pub(super) struct Writer {
    root: PathBuf,
    root_bytes: Vec<u8>,
    /// Process umask (used to check whether `open(mode)` produces `mode` verbatim).
    umask: u32,
    /// Reusable full-path buffer (`root/rel`) for error contexts / `create_dir_all`.
    path_buf: PathBuf,
    /// Reusable NUL-terminated full-path C string (`root/rel\0`).
    c_path: Vec<u8>,
    /// Reusable batch-level arena holding all pre-encoded compressed payloads
    /// for the current batch (prepared completely outside `IoGate`).
    batch_arena: Vec<u8>,
    prepared: Vec<Option<ArenaPrepared>>,
    /// Set when this run stores files compressed.
    enc: Option<decmpfs::Encoder>,
    /// Files the volume refused to store compressed (written plain).
    pub(super) refused: u64,
    #[cfg(target_os = "macos")]
    pub(super) dedup: Option<super::dedup::Worker>,
}

impl Writer {
    pub(super) fn new(root: PathBuf, umask: u32, enc: Option<decmpfs::Encoder>) -> Self {
        let mut root_bytes = root.as_os_str().as_bytes().to_vec();
        while root_bytes.len() > 1 && root_bytes.ends_with(b"/") {
            root_bytes.pop();
        }
        let path_buf = PathBuf::with_capacity(root_bytes.len() + 256);
        Writer {
            root,
            root_bytes,
            umask,
            path_buf,
            c_path: Vec::with_capacity(512),
            batch_arena: Vec::with_capacity(256 << 10),
            prepared: Vec::with_capacity(48),
            enc,
            refused: 0,
            #[cfg(target_os = "macos")]
            dedup: None,
        }
    }

    fn join_path(&mut self, rel: &Path) {
        self.path_buf.clear();
        self.path_buf.push(&self.root);
        self.path_buf.push(rel);
    }

    /// Fill `self.c_path` with `root/rel\0` (no heap allocation).
    fn fill_c_path(&mut self, rel: &Path) -> Result<()> {
        let rb = rel.as_os_str().as_bytes();
        ensure!(!rb.contains(&0), "path contains NUL byte: {rel:?}");
        self.c_path.clear();
        self.c_path.extend_from_slice(&self.root_bytes);
        if !rb.is_empty() {
            if !self.c_path.ends_with(b"/") {
                self.c_path.push(b'/');
            }
            self.c_path.extend_from_slice(rb);
        }
        self.c_path.push(0);
        Ok(())
    }

    /// Execute a popped batch of tasks.
    ///
    /// Pass 1 (pure CPU, *outside* `io_gate`): pre-encode each compressible
    /// file without a clone candidate into `self.batch_arena` so all cores
    /// run compression concurrently with zero APFS lock contention.
    ///
    /// Pass 2 (inside `io_gate`): execute all filesystem syscalls back-to-back.
    pub(super) fn run_batch(
        &mut self,
        batch: &[BatchTask],
        io_gate: Option<&IoGate>,
        pool: &SharedPool,
    ) -> Result<()> {
        // Avoid retaining a huge arena after an unusually large single file.
        self.batch_arena.clear();
        if self.batch_arena.capacity() > 32 << 20 {
            self.batch_arena = Vec::with_capacity(256 << 10);
        }
        self.prepared.clear();
        self.prepared.reserve(batch.len());
        #[cfg(target_os = "macos")]
        if let Some(dedup) = &mut self.dedup {
            dedup.begin_batch(batch.len());
        }

        // Pass 1: pure-CPU compression OUTSIDE `io_gate`.
        for task in batch {
            if pool.is_aborted() {
                return Ok(());
            }
            #[cfg(target_os = "macos")]
            if let Some(dedup) = &mut self.dedup
                && let BatchTask::WriteFile { piece, mode, .. } = task
                && !piece.bytes().is_empty()
                && dedup.prepare(self.prepared.len(), piece.bytes(), *mode)
            {
                self.prepared.push(None);
                continue;
            }
            let prep = match task {
                BatchTask::WriteFile { piece, .. }
                    if !piece.bytes().is_empty() && self.enc.is_some() =>
                {
                    let e = self.enc.as_mut().unwrap();
                    Some(e.prepare_into_arena(piece.bytes(), &mut self.batch_arena)?)
                }
                _ => None,
            };
            self.prepared.push(prep);
        }

        if pool.is_aborted() {
            return Ok(());
        }

        // Pass 2: APFS syscalls INSIDE `io_gate`.
        let _permit = io_gate.map(IoGate::acquire);
        for (i, task) in batch.iter().enumerate() {
            if pool.is_aborted() {
                return Ok(());
            }
            match task {
                BatchTask::Mkdir { path } => self.do_mkdir(path)?,
                BatchTask::EmptyFile { path, mode } => self.do_empty_file(path, *mode)?,
                BatchTask::WriteFile {
                    path,
                    mode,
                    piece,
                    prealloc,
                } => {
                    let bytes = piece.bytes();
                    #[cfg(target_os = "macos")]
                    if let Some(dedup) = &mut self.dedup {
                        if dedup.try_clone(i, &self.root, path, bytes) {
                            continue;
                        }
                        // A predicted hit skipped encoding in pass 1.
                        if self.prepared[i].is_none()
                            && !bytes.is_empty()
                            && let Some(enc) = &mut self.enc
                        {
                            self.prepared[i] =
                                Some(enc.prepare_into_arena(bytes, &mut self.batch_arena)?);
                        }
                    }
                    let file = self.store_file(path, *mode, bytes, *prealloc, self.prepared[i])?;
                    #[cfg(target_os = "macos")]
                    if let Some(dedup) = &self.dedup {
                        dedup.remember(i, path, &file);
                    }
                    prof::time(C::WClose, || drop(file));
                }
            }
        }
        Ok(())
    }

    /// Encode one cooperative chunk stripe for a large in-flight streaming file
    /// owned by another worker, reusing this worker's scratch buffer and shared
    /// chunk cache.
    pub(super) fn run_stripe(&mut self, task: StripeTask) {
        if let Some(enc) = self.enc.as_mut() {
            task.run(enc);
        }
    }

    fn recv_piece(rx: &Receiver<Piece>, pool: &SharedPool) -> Option<Piece> {
        loop {
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(p) => return Some(p),
                Err(RecvTimeoutError::Timeout) => {
                    if pool.is_aborted() {
                        return None;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    /// Slice a `Piece` into 64 KiB-aligned stripes, carrying any straddling
    /// partial chunk across piece boundaries in `tail_stage`, and enqueue them
    /// in a single lock acquisition. Returns the number of stripes enqueued.
    fn enqueue_piece_stripes(tail_stage: &mut Vec<u8>, mut piece: Piece, job: &StripeJob) -> usize {
        let mut batch = Vec::with_capacity(piece.len() / STRIPE_BYTES + 2);
        if !tail_stage.is_empty() {
            let want = CHUNK - tail_stage.len();
            let take = want.min(piece.len());
            tail_stage.extend_from_slice(&piece.bytes()[..take]);
            piece.start += take;
            if tail_stage.len() == CHUNK {
                let completed = std::mem::replace(tail_stage, Vec::with_capacity(CHUNK));
                batch.push(StripeData::Owned(completed));
            }
        }
        let full_bytes = (piece.len() / CHUNK) * CHUNK;
        if full_bytes > 0 {
            let mut pos = piece.start;
            let full_end = piece.start + full_bytes;
            while pos < full_end {
                let next = (pos + STRIPE_BYTES).min(full_end);
                batch.push(StripeData::Piece(Piece {
                    buf: piece.buf.clone(),
                    start: pos,
                    end: next,
                }));
                pos = next;
            }
            piece.start = full_end;
        }
        if piece.len() > 0 {
            tail_stage.extend_from_slice(piece.bytes());
        }
        if batch.is_empty() {
            0
        } else {
            job.push_many(batch)
        }
    }

    /// Cooperative parallel compression of a large streaming file after it has
    /// passed the sequential `GIVE_UP_AFTER` prefix check on a chunk boundary.
    fn run_stream_parallel(
        &mut self,
        path: &Path,
        size: u64,
        first_rem: Option<Piece>,
        rx: &Receiver<Piece>,
        pool: &SharedPool,
    ) -> Result<()> {
        struct StripeJobGuard<'a> {
            pool: &'a SharedPool,
            job: Arc<StripeJob>,
        }
        impl Drop for StripeJobGuard<'_> {
            fn drop(&mut self) {
                self.job.abort();
                self.pool.unregister_stripe_job(&self.job);
            }
        }

        let job = StripeJob::new(size);
        let guard = StripeJobGuard {
            pool,
            job: Arc::clone(&job),
        };
        let mut tail_stage = Vec::with_capacity(CHUNK);
        if let Some(rem) = first_rem {
            let _ = Self::enqueue_piece_stripes(&mut tail_stage, rem, &job);
        }
        // Register after seeding the initial remainder so woken helpers find
        // stripes immediately on their first `try_pop()`.
        pool.register_stripe_job(Arc::clone(&job));

        let mut rx_open = true;
        while rx_open {
            if pool.is_aborted() {
                return Ok(());
            }
            while rx_open && job.buffered_len() < REFILL_WATERMARK {
                match rx.try_recv() {
                    Ok(piece) => {
                        let n = Self::enqueue_piece_stripes(&mut tail_stage, piece, &job);
                        pool.notify_stripes(n);
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        rx_open = false;
                        if !tail_stage.is_empty() {
                            let n =
                                job.push_many([StripeData::Owned(std::mem::take(&mut tail_stage))]);
                            pool.notify_stripes(n);
                        }
                        job.close();
                        break;
                    }
                }
            }
            job.drain_ready(self.enc.as_mut().unwrap())
                .with_context(|| format!("compress {}", path.display()))?;
            if let Some(owner_stripe) = job.try_pop_for_owner() {
                match owner_stripe {
                    OwnerStripe::Direct(data) => {
                        let enc = self.enc.as_mut().unwrap();
                        prof::time(C::WCompress, || enc.encode_stripe_direct(data.bytes()))
                            .with_context(|| format!("compress {}", path.display()))?;
                    }
                    OwnerStripe::OutOfOrder(stask) => {
                        stask.run(self.enc.as_mut().unwrap());
                    }
                }
                continue;
            }
            if !rx_open {
                break;
            }
            if job.buffered_len() >= REFILL_WATERMARK {
                let _ = job.wait_for_progress();
                continue;
            }
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(piece) => {
                    let n = Self::enqueue_piece_stripes(&mut tail_stage, piece, &job);
                    pool.notify_stripes(n);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    rx_open = false;
                    if !tail_stage.is_empty() {
                        let n = job.push_many([StripeData::Owned(std::mem::take(&mut tail_stage))]);
                        pool.notify_stripes(n);
                    }
                    job.close();
                }
            }
        }

        loop {
            if pool.is_aborted() {
                return Ok(());
            }
            job.drain_ready(self.enc.as_mut().unwrap())
                .with_context(|| format!("compress {}", path.display()))?;
            if let Some(owner_stripe) = job.try_pop_for_owner() {
                match owner_stripe {
                    OwnerStripe::Direct(data) => {
                        let enc = self.enc.as_mut().unwrap();
                        prof::time(C::WCompress, || enc.encode_stripe_direct(data.bytes()))
                            .with_context(|| format!("compress {}", path.display()))?;
                    }
                    OwnerStripe::OutOfOrder(stask) => {
                        stask.run(self.enc.as_mut().unwrap());
                    }
                }
                continue;
            }
            if !job.wait_for_progress() {
                break;
            }
        }
        job.drain_ready(self.enc.as_mut().unwrap())
            .with_context(|| format!("compress {}", path.display()))?;
        drop(guard);
        Ok(())
    }

    /// Execute a multi-piece streaming file. In compress mode, encodes all
    /// chunks from `task.rx` *outside* `io_gate` before opening the inode
    /// (opening immediately only if the encoder gives up mid-file). Large
    /// compressible files (>= `PARALLEL_MIN_SIZE`) publish 64 KiB-aligned
    /// stripes after passing `GIVE_UP_AFTER` so idle workers can help encode.
    pub(super) fn run_stream(
        &mut self,
        task: StreamTask,
        io_gate: Option<&IoGate>,
        pool: &SharedPool,
    ) -> Result<()> {
        let StreamTask {
            path,
            mode,
            size,
            prealloc,
            rx,
        } = task;
        if let Some(e) = self.enc.as_mut()
            && size > 0
        {
            e.begin(size);
            let mut plain_fd: Option<File> = None;
            let mut off = 0u64;
            let mut pre = prealloc;
            let parallel_eligible = size >= PARALLEL_MIN_SIZE;
            while let Some(piece) = Self::recv_piece(&rx, pool) {
                if let Some(ref f) = plain_fd {
                    let bytes = piece.bytes();
                    Self::pwrite_all(f, bytes, off)?;
                    off += bytes.len() as u64;
                    continue;
                }
                let take = if parallel_eligible {
                    let need = (decmpfs::GIVE_UP_AFTER - off) as usize;
                    need.min(piece.len())
                } else {
                    piece.len()
                };
                let bytes = &piece.bytes()[..take];
                let e = self.enc.as_mut().unwrap();
                let keep = prof::time(C::WCompress, || e.push(bytes))
                    .with_context(|| format!("compress {}", path.display()))?;
                off += take as u64;
                if !keep {
                    let _permit = io_gate.map(IoGate::acquire);
                    let (open_mode, mut chmod) = self.plan_mode(mode, false);
                    let (f, fresh) = self.open_file_rel(&path, open_mode)?;
                    if !fresh {
                        chmod = Some(mode);
                    }
                    if let Some(m) = chmod {
                        prof::time(C::WFchmod, || {
                            f.set_permissions(std::fs::Permissions::from_mode(m))
                        })
                        .with_context(|| format!("fchmod {}", path.display()))?;
                    }
                    if pre > 0 {
                        let _ = preallocate(&f, pre);
                        pre = 0;
                    }
                    let e = self.enc.as_mut().unwrap();
                    prof::time(C::WStore, || e.spill(&f))
                        .with_context(|| format!("write {}", path.display()))?;
                    if take < piece.len() {
                        let rem = &piece.bytes()[take..];
                        Self::pwrite_all(&f, rem, off)?;
                        off += rem.len() as u64;
                    }
                    plain_fd = Some(f);
                } else if parallel_eligible && off == decmpfs::GIVE_UP_AFTER {
                    let rem = (take < piece.len()).then(|| Piece {
                        buf: piece.buf,
                        start: piece.start + take,
                        end: piece.end,
                    });
                    self.run_stream_parallel(&path, size, rem, &rx, pool)?;
                    break;
                }
            }
            if pool.is_aborted() {
                return Ok(());
            }
            if let Some(f) = plain_fd {
                prof::time(C::WClose, || drop(f));
                return Ok(());
            }
            // All chunks encoded! Now acquire APFS permit and create + store + close back-to-back.
            let _permit = io_gate.map(IoGate::acquire);
            let (open_mode, mut chmod) = self.plan_mode(mode, true);
            let (f, fresh) = self.open_file_rel(&path, open_mode)?;
            if !fresh {
                chmod = Some(mode);
            }
            let e = self.enc.as_mut().unwrap();
            let outcome = prof::time(C::WStore, || e.finish(&f, chmod, fresh))
                .with_context(|| format!("store compressed {}", path.display()))?;
            if outcome != decmpfs::Outcome::Compressed {
                if outcome == decmpfs::Outcome::Refused {
                    self.refused += 1;
                }
                if let Some(m) = chmod {
                    prof::time(C::WFchmod, || {
                        f.set_permissions(std::fs::Permissions::from_mode(m))
                    })
                    .with_context(|| format!("fchmod {}", path.display()))?;
                }
            }
            prof::time(C::WClose, || drop(f));
            return Ok(());
        }

        // Plain mode streaming file.
        let _permit = io_gate.map(IoGate::acquire);
        let (open_mode, mut chmod) = self.plan_mode(mode, false);
        let (f, fresh) = self.open_file_rel(&path, open_mode)?;
        if !fresh {
            chmod = Some(mode);
        }
        if let Some(m) = chmod {
            prof::time(C::WFchmod, || {
                f.set_permissions(std::fs::Permissions::from_mode(m))
            })
            .with_context(|| format!("fchmod {}", path.display()))?;
        }
        if prealloc > 0 {
            let _ = preallocate(&f, prealloc);
        }
        let mut off = 0u64;
        while let Some(piece) = Self::recv_piece(&rx, pool) {
            let bytes = piece.bytes();
            Self::pwrite_all(&f, bytes, off)?;
            off += bytes.len() as u64;
        }
        prof::time(C::WClose, || drop(f));
        Ok(())
    }

    fn do_mkdir(&mut self, rel: &Path) -> Result<()> {
        self.fill_c_path(rel)?;
        prof::time(C::WMkdir, || {
            // Fast path: raw libc::mkdir avoids std's CString heap alloc.
            // SAFETY: `self.c_path` is NUL-terminated.
            let r = unsafe { libc::mkdir(self.c_path.as_ptr().cast(), 0o777) };
            if r == 0 {
                return Ok(());
            }
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                return Ok(());
            }
            self.join_path(rel);
            std::fs::create_dir_all(&self.path_buf)
                .with_context(|| format!("mkdir {}", self.path_buf.display()))
        })
    }

    fn do_empty_file(&mut self, rel: &Path, mode: u32) -> Result<()> {
        let (open_mode, mut chmod) = self.plan_mode(mode, false);
        let (f, fresh) = self.open_file_rel(rel, open_mode)?;
        if !fresh {
            chmod = Some(mode);
        }
        if let Some(m) = chmod {
            prof::time(C::WFchmod, || {
                f.set_permissions(std::fs::Permissions::from_mode(m))
            })
            .with_context(|| format!("fchmod {}", rel.display()))?;
        }
        prof::time(C::WClose, || drop(f));
        Ok(())
    }

    /// Create `rel` with `open_mode` using `O_CREAT | O_EXCL` first (returning
    /// `fresh = true` on new inode, `false` on `O_TRUNC` fallback), using the
    /// reusable NUL-terminated `self.c_path` buffer (zero heap allocations).
    fn open_file_rel(&mut self, rel: &Path, open_mode: u32) -> Result<(File, bool)> {
        prof::count(K::Opens, 1);
        self.fill_c_path(rel)?;
        let open_c = |c_path: &[u8], flags: libc::c_int| -> Option<File> {
            let fd = prof::time(C::WOpen, || {
                // SAFETY: `c_path` is NUL-terminated and valid for the duration of open(2).
                unsafe { libc::open(c_path.as_ptr().cast(), flags, open_mode) }
            });
            // SAFETY: `fd >= 0` is a freshly opened, owned file descriptor.
            (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
        };
        let excl_flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
        let trunc_flags = libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC;
        if let Some(f) = open_c(&self.c_path, excl_flags) {
            return Ok((f, true));
        }
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::NotFound {
            self.join_path(rel);
            if let Some(p) = self.path_buf.parent() {
                prof::time(C::WMkp, || std::fs::create_dir_all(p))
                    .with_context(|| format!("mkdir -p {}", p.display()))?;
            }
            if let Some(f) = open_c(&self.c_path, excl_flags) {
                return Ok((f, true));
            }
            let e2 = std::io::Error::last_os_error();
            if e2.kind() == std::io::ErrorKind::AlreadyExists {
                if let Some(f) = open_c(&self.c_path, trunc_flags) {
                    return Ok((f, false));
                }
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("create {}", self.path_buf.display()));
            }
            return Err(e2).with_context(|| format!("create {}", self.path_buf.display()));
        }
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            if let Some(f) = open_c(&self.c_path, trunc_flags) {
                return Ok((f, false));
            }
            self.join_path(rel);
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("create {}", self.path_buf.display()));
        }
        self.join_path(rel);
        Err(e).with_context(|| format!("create {}", self.path_buf.display()))
    }

    /// Decide `(open_mode, deferred_chmod)` for `mode` given `compressing`.
    /// When `open(open_mode)` on a fresh inode already yields `mode` (and,
    /// when compressing, keeps owner-write so `fsetxattr` succeeds), no
    /// follow-up `fchmod` / `ATTR_CMN_ACCESSMASK` is needed!
    #[inline]
    fn plan_mode(&self, mode: u32, compressing: bool) -> (u32, Option<u32>) {
        if (mode & !self.umask) == mode && (!compressing || (mode & 0o200) != 0) {
            (mode, None)
        } else {
            (0o666, Some(mode))
        }
    }

    fn pwrite_all(f: &File, mut b: &[u8], mut off: u64) -> Result<()> {
        while !b.is_empty() {
            let n = prof::time(C::WPwrite, || f.write_at(b, off)).context("pwrite")?;
            prof::count(K::Pwrites, 1);
            prof::count(K::PwriteBytes, n as u64);
            ensure!(n > 0, "pwrite made no progress");
            off += n as u64;
            b = &b[n..];
        }
        Ok(())
    }

    fn store_file(
        &mut self,
        rel: &Path,
        mode: u32,
        bytes: &[u8],
        prealloc: u64,
        prepared: Option<ArenaPrepared>,
    ) -> Result<File> {
        let will_compress = matches!(
            prepared,
            Some(ArenaPrepared::Inline { .. } | ArenaPrepared::Rsrc { .. })
        );
        let (open_mode, mut chmod) = self.plan_mode(mode, will_compress);
        let (f, fresh) = self.open_file_rel(rel, open_mode)?;
        if !fresh {
            chmod = Some(mode);
        }
        if let Some(prep) = prepared
            && prep != ArenaPrepared::Plain
        {
            let e = self.enc.as_ref().expect("encoder present");
            let outcome = e
                .store_arena(&f, prep, &self.batch_arena, bytes, chmod, fresh)
                .with_context(|| format!("store compressed {}", rel.display()))?;
            if outcome == decmpfs::Outcome::Refused {
                self.refused += 1;
                if let Some(m) = chmod {
                    prof::time(C::WFchmod, || {
                        f.set_permissions(std::fs::Permissions::from_mode(m))
                    })
                    .with_context(|| format!("fchmod {}", rel.display()))?;
                }
            }
        } else {
            if let Some(m) = chmod {
                prof::time(C::WFchmod, || {
                    f.set_permissions(std::fs::Permissions::from_mode(m))
                })
                .with_context(|| format!("fchmod {}", rel.display()))?;
            }
            if prealloc > 0 {
                // Allocation failure isn't fatal — writes still work.
                let _ = preallocate(&f, prealloc);
            }
            Self::pwrite_all(&f, bytes, 0)?;
        }
        Ok(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::pool::PoolConfig;
    use crate::xz::SegBuf;
    use std::sync::Arc;
    use std::sync::mpsc::sync_channel;

    fn test_pool() -> Arc<SharedPool> {
        Arc::new(SharedPool::new(
            PoolConfig {
                nseg: 1,
                readahead: 4,
                low_water: 2,
                max_writers: 2,
                overflow_writers: 2,
                defer_budget: 0,
                max_queued_items: 16,
                max_queued_bytes: 1 << 20,
                batch_max: 8,
                batch_bytes: 64 << 10,
            },
            None,
        ))
    }

    #[cfg(target_os = "macos")]
    mod dedup {
        use super::*;
        use crate::decmpfs::CompressAlgo;
        use crate::extract::dedup::{Index, Worker};
        use std::fs;
        use std::os::macos::fs::MetadataExt as _;
        use std::os::unix::fs::{MetadataExt, symlink};
        use std::sync::atomic::Ordering::Relaxed;

        fn task(name: &str, mode: u32, bytes: &[u8]) -> BatchTask {
            BatchTask::WriteFile {
                path: Path::new(name).into(),
                mode,
                piece: Piece {
                    buf: SegBuf::from(bytes.to_vec()),
                    start: 0,
                    end: bytes.len(),
                },
                prealloc: 0,
            }
        }

        #[test]
        fn independent_clones_preserve_mode_and_compression() {
            for algo in [
                None,
                Some(CompressAlgo::Lzbitmap),
                Some(CompressAlgo::Lzfse),
                Some(CompressAlgo::Lz4),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let root = dir.path();
                if algo.is_some_and(|a| decmpfs::probe(root, a).is_err()) {
                    continue;
                }
                let pool = test_pool();
                let index = Arc::new(Index::new(root).unwrap());
                let writer = || {
                    let mut w = Writer::new(root.into(), 0o777, algo.map(decmpfs::Encoder::new));
                    w.dedup = Some(Worker::new(index.clone()));
                    w
                };
                let data = vec![b'x'; 150_000];
                // Both a same-batch match and a later hit on a different worker.
                writer()
                    .run_batch(
                        &[task("a", 0o644, &data), task("b", 0o644, &data)],
                        None,
                        &pool,
                    )
                    .unwrap();
                writer()
                    .run_batch(
                        &[
                            task("c", 0o644, &data),
                            task("d", 0o444, &data),
                            task("e", 0o444, &data),
                        ],
                        None,
                        &pool,
                    )
                    .unwrap();
                assert_eq!(index.cloned.load(Relaxed), 3, "{algo:?}");
                let mut inodes = std::collections::HashSet::new();
                for name in ["a", "b", "c", "d", "e"] {
                    let path = root.join(name);
                    let meta = fs::metadata(&path).unwrap();
                    assert!(inodes.insert(meta.ino()));
                    assert_eq!(
                        meta.mode() & 0o7777,
                        if matches!(name, "d" | "e") {
                            0o444
                        } else {
                            0o644
                        }
                    );
                    assert_eq!(meta.st_flags() & libc::UF_COMPRESSED != 0, algo.is_some());
                    assert_eq!(fs::read(path).unwrap(), data);
                }
                fs::write(root.join("b"), b"edited").unwrap();
                assert_eq!(fs::read(root.join("a")).unwrap(), data);
                assert_eq!(fs::read(root.join("c")).unwrap(), data);
            }
        }

        #[test]
        fn stale_source_falls_back_to_archive_bytes() {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let pool = test_pool();
            let index = Arc::new(Index::new(root).unwrap());
            let algo = CompressAlgo::Lzbitmap;
            let mut w = Writer::new(root.into(), 0o777, Some(decmpfs::Encoder::new(algo)));
            w.dedup = Some(Worker::new(index.clone()));
            let mut write = |name| {
                w.run_batch(&[task(name, 0o644, b"original")], None, &pool)
                    .unwrap();
            };
            write("a");
            fs::write(root.join("a"), b"tampered").unwrap();
            write("b");
            fs::rename(root.join("b"), root.join("moved")).unwrap();
            symlink("a", root.join("b")).unwrap();
            write("c");
            assert_eq!(index.cloned.load(Relaxed), 0);
            for name in ["moved", "c"] {
                let path = root.join(name);
                assert_eq!(fs::read(&path).unwrap(), b"original");
                assert_ne!(
                    fs::metadata(path).unwrap().st_flags() & libc::UF_COMPRESSED,
                    0
                );
            }
            assert_eq!(fs::read(root.join("a")).unwrap(), b"tampered");
        }
    }

    #[test]
    fn fill_c_path_rejects_interior_nul() {
        let mut w = Writer::new(PathBuf::from("/tmp/xaea-test"), 0o022, None);
        let err = w.fill_c_path(Path::new("a/b\0c")).unwrap_err();
        assert!(err.to_string().contains("NUL"), "unexpected error: {err}");
    }

    #[test]
    fn abort_drops_queued_streams_and_wakes_run_stream() {
        // 1. A StreamTask still queued in stream_q when abort() fires has its
        //    receiver dropped immediately so a blocked sender unblocks.
        let pool = test_pool();
        let (tx, rx) = sync_channel::<Piece>(1);
        assert!(pool.push_stream(StreamTask {
            path: Path::new("queued.bin").into(),
            mode: 0o644,
            size: 16,
            prealloc: 0,
            rx,
        }));
        let make_piece = |b: u8| Piece {
            buf: SegBuf::from(vec![b; 8]),
            start: 0,
            end: 8,
        };
        tx.send(make_piece(1)).unwrap();
        pool.abort();
        assert!(
            tx.send(make_piece(2)).is_err(),
            "abort() must drop queued StreamTask receivers"
        );

        // 2. A worker already blocked inside run_stream() exits promptly on
        //    pool.abort() even if the sender stays alive (parser-vs-worker deadlock).
        let dir = std::env::temp_dir().join(format!("xaea-stream-abort-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        for compress in [None, Some(decmpfs::CompressAlgo::Lzbitmap)] {
            let pool = test_pool();
            let (tx, rx) = sync_channel::<Piece>(2);
            tx.send(make_piece(b'a')).unwrap();
            let task = StreamTask {
                path: Path::new(if compress.is_some() { "c.bin" } else { "p.bin" }).into(),
                mode: 0o644,
                size: 1024,
                prealloc: 0,
                rx,
            };
            let d = dir.clone();
            let p = pool.clone();
            let handle = std::thread::spawn(move || {
                let mut w = Writer::new(d, 0o022, compress.map(decmpfs::Encoder::new));
                w.run_stream(task, None, &p)
            });
            // Keep `tx` alive across `abort()` to simulate the parser holding it.
            std::thread::sleep(Duration::from_millis(30));
            pool.abort();
            handle.join().unwrap().unwrap();
            drop(tx);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn parallel_stream_roundtrips_with_helpers_and_bails_on_incompressible() {
        use crate::decmpfs::{ChunkCache, CompressAlgo};
        use crate::extract::pool::Job;
        use std::os::macos::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let make_compressible = |len: usize| -> Vec<u8> {
            (0..len)
                .map(|i| b"parallel stripe compression test data "[i % 38] ^ (i / 4099) as u8)
                .collect()
        };
        let make_noise = |len: usize| -> Vec<u8> {
            let mut s = 0x9e37_79b9_7f4a_7c15u64;
            (0..len)
                .map(|_| {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    s as u8
                })
                .collect()
        };

        // 5.5 MiB + odd tail so it exceeds PARALLEL_MIN_SIZE (4 MiB), crosses
        // GIVE_UP_AFTER (2 MiB), and ends mid-64 KiB chunk.
        let comp_body = make_compressible((5 << 20) + 600_003);
        let noise_body = make_noise((5 << 20) + 123_457);

        for algo in [CompressAlgo::Lzbitmap, CompressAlgo::Lzfse] {
            if decmpfs::probe(root, algo).is_err() {
                continue;
            }
            let pool = Arc::new(SharedPool::new(
                PoolConfig {
                    nseg: 0,
                    readahead: 1,
                    low_water: 1,
                    max_writers: 4,
                    overflow_writers: 4,
                    defer_budget: 0,
                    max_queued_items: 16,
                    max_queued_bytes: 1 << 20,
                    batch_max: 4,
                    batch_bytes: 64 << 10,
                },
                None,
            ));
            let cache = Arc::new(ChunkCache::new(algo, 4 << 20));
            let comp_name = format!("comp-{}.bin", algo.name());
            let noise_name = format!("noise-{}.bin", algo.name());

            let (tx1, rx1) = sync_channel::<Piece>(8);
            let (tx2, rx2) = sync_channel::<Piece>(8);
            assert!(pool.push_stream(StreamTask {
                path: Path::new(&comp_name).into(),
                mode: 0o644,
                size: comp_body.len() as u64,
                prealloc: 0,
                rx: rx1,
            }));
            assert!(pool.push_stream(StreamTask {
                path: Path::new(&noise_name).into(),
                mode: 0o644,
                size: noise_body.len() as u64,
                prealloc: 0,
                rx: rx2,
            }));
            pool.close_work();

            std::thread::scope(|s| {
                // Spawn 4 unified workers so helpers steal stripes from `comp_body`.
                let mut workers = Vec::new();
                for _ in 0..4 {
                    let pool = Arc::clone(&pool);
                    let cache = Arc::clone(&cache);
                    workers.push(s.spawn(move || -> Result<()> {
                        let mut w = Writer::new(
                            root.to_path_buf(),
                            0o022,
                            Some(decmpfs::Encoder::with_cache(cache)),
                        );
                        loop {
                            match pool.take_job(vec![]) {
                                Job::Done => break,
                                Job::Stream(stask) => {
                                    let r = w.run_stream(stask, None, &pool);
                                    pool.finish_stream();
                                    r?;
                                }
                                Job::Stripe(stask) => {
                                    w.run_stripe(stask);
                                    pool.finish_stripe();
                                }
                                Job::Batch(_) | Job::Decode(_) => unreachable!(),
                            }
                        }
                        Ok(())
                    }));
                }

                // Feed odd-sized pieces (not multiples of 64 KiB) to exercise
                // chunk straddling across piece boundaries and GIVE_UP_AFTER.
                let feed = |tx: std::sync::mpsc::SyncSender<Piece>, data: &[u8]| {
                    let mut off = 0;
                    for &step in &[700_001usize, 1_900_003, 1_500_007, 2_000_000, 2_000_000] {
                        if off >= data.len() {
                            break;
                        }
                        let end = (off + step).min(data.len());
                        tx.send(Piece {
                            buf: SegBuf::from(data[off..end].to_vec()),
                            start: 0,
                            end: end - off,
                        })
                        .unwrap();
                        off = end;
                    }
                    drop(tx);
                };
                feed(tx1, &comp_body);
                feed(tx2, &noise_body);

                for h in workers {
                    h.join().unwrap().unwrap();
                }
            });

            let comp_path = root.join(&comp_name);
            assert_eq!(std::fs::read(&comp_path).unwrap(), comp_body);
            assert_ne!(
                std::fs::metadata(&comp_path).unwrap().st_flags() & libc::UF_COMPRESSED,
                0,
                "{} should stay compressed",
                algo.name()
            );

            let noise_path = root.join(&noise_name);
            assert_eq!(std::fs::read(&noise_path).unwrap(), noise_body);
            assert_eq!(
                std::fs::metadata(&noise_path).unwrap().st_flags() & libc::UF_COMPRESSED,
                0,
                "{} incompressible stream should spill to plain",
                algo.name()
            );
        }
    }
}
