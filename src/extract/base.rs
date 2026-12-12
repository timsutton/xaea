//! Opt-in APFS incremental extraction against an existing base tree (`--base`).
//!
//! For files at or above [`DEFAULT_MIN_BYTES`] (128 KiB), looks up the matching
//! relative path in the base tree (accounting for renamed top-level bundle
//! directories such as `Xcode-beta.app` vs `Xcode.app`), stages an APFS
//! copy-on-write clone in a per-worker private `0o700` directory, verifies
//! metadata, extended attributes, compression policy, and every byte against
//! the decoded archive payload, and only then atomically publishes it
//! (`renameatx_np(..., RENAME_EXCL)`) into the output tree. Any mismatch or
//! error falls back transparently to the normal encode/write path.

use crate::decmpfs::CompressAlgo;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{File, Permissions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::macos::fs::MetadataExt as _;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use tempfile::{Builder, TempDir};

/// `CLONE_NOOWNERCOPY` from `<sys/clonefile.h>`: do not copy ownership from the
/// source file when running with superuser privileges.
const CLONE_NOOWNERCOPY: u32 = 0x0002;

/// Minimum file size (128 KiB) eligible for cloning from `--base`.
///
/// Below 128 KiB, APFS clone + verify + rename syscall overhead exceeds the
/// cost of writing small files directly. At 128 KiB, incremental extraction
/// beats stock wall time on both Beta-to-RC and same-version Xcode extractions
/// while still sharing ~29% (Beta-to-RC) to ~80% (same-version) of physical
/// APFS disk space.
pub(super) const DEFAULT_MIN_BYTES: u64 = 128 << 10;

/// Above this size, probe tail/head/mid slices on the base file before calling
/// `fclonefileat` to reject same-size modified binaries (e.g. re-signed Mach-O
/// files) without staging or scanning their entire body.
const PRECHECK_MIN_BYTES: usize = 256 << 10;

/// Scratch buffer size for reading and verifying cloned files (4 × 64 KiB APFS
/// compression chunks per `read` syscall).
const VERIFY_BUF_BYTES: usize = 256 << 10;

/// Format a `u64` sequence number as a NUL-terminated ASCII filename on the
/// stack (zero heap allocations).
#[derive(Clone, Copy)]
struct SeqName {
    buf: [u8; 24],
    start: usize,
}

impl SeqName {
    fn new(mut n: u64) -> Self {
        let mut buf = [0u8; 24];
        let mut i = buf.len() - 1;
        buf[i] = 0; // NUL terminator
        loop {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        Self { buf, start: i }
    }

    fn as_ptr(&self) -> *const libc::c_char {
        self.buf[self.start..].as_ptr().cast()
    }
}

/// Check whether `flags` and (when `UF_COMPRESSED`) the `com.apple.decmpfs`
/// codec on `fd` are compatible with the extraction's compression policy.
fn decmpfs_compatible(compress_algo: Option<CompressAlgo>, flags: u32, fd: RawFd) -> bool {
    if flags & !libc::UF_COMPRESSED != 0 {
        return false;
    }
    if flags == 0 {
        return true;
    }
    let Some(algo) = compress_algo else {
        // `--no-compress` requested: never clone a compressed file.
        return false;
    };
    // `MAX_DECMPFS_XATTR_SIZE` in XNU is 3802 bytes, so a 4 KiB stack buffer
    // reads both 16-byte resource-fork headers and inline decmpfs payloads in
    // one syscall without `ERANGE`.
    let mut hdr = [0u8; 4096];
    // SAFETY: `hdr` is a valid 4096-byte writable buffer; name is NUL-terminated.
    let n = unsafe {
        libc::fgetxattr(
            fd,
            c"com.apple.decmpfs".as_ptr(),
            hdr.as_mut_ptr().cast(),
            hdr.len(),
            0,
            libc::XATTR_SHOWCOMPRESSION,
        )
    };
    if n < 16 || &hdr[0..4] != b"fpmc" {
        return false;
    }
    let typ = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    match algo {
        // Default mixed mode accepts any standard kernel-readable APFS codec
        // (ZLIB 3/4, LZFSE 11/12, LZBITMAP 13/14, LZ4 15/16).
        CompressAlgo::Mixed => matches!(typ, 3 | 4 | 11 | 12 | 13 | 14 | 15 | 16),
        CompressAlgo::Lzbitmap => matches!(typ, 13 | 14),
        CompressAlgo::Lz4 => matches!(typ, 15 | 16),
        CompressAlgo::Lzfse => matches!(typ, 11 | 12),
    }
}

/// Return true if `fd` has no visible (non-compression) extended attributes
/// other than macOS's kernel-managed `com.apple.provenance`.
///
/// Calling `flistxattr` without `XATTR_SHOWCOMPRESSION` hides
/// `com.apple.decmpfs` and compressed `com.apple.ResourceFork` while still
/// exposing quarantine, Finder info, plain resource forks, and user xattrs.
fn has_only_allowed_xattrs(fd: RawFd) -> bool {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes.
    let n = unsafe { libc::flistxattr(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n == 0 {
        return true;
    }
    if n < 0 {
        return false;
    }
    buf[..n as usize]
        .split(|&b| b == 0)
        .filter(|name| !name.is_empty())
        .all(|name| name == b"com.apple.provenance")
}

/// A clone staged inside a worker-private `0o700` directory. Unlinked on drop
/// unless published via [`StagedClone::publish`].
struct StagedClone {
    dir_fd: RawFd,
    name: SeqName,
    armed: bool,
}

impl StagedClone {
    fn publish(mut self, dest: &Path, c_buf: &mut Vec<u8>) -> std::result::Result<(), Self> {
        c_buf.clear();
        c_buf.extend_from_slice(dest.as_os_str().as_bytes());
        c_buf.push(0);
        // SAFETY: `self.dir_fd` is open for the worker's lifetime; both paths
        // are NUL-terminated. `RENAME_EXCL` refuses to clobber an existing file.
        let rc = unsafe {
            libc::renameatx_np(
                self.dir_fd,
                self.name.as_ptr(),
                libc::AT_FDCWD,
                c_buf.as_ptr().cast(),
                libc::RENAME_EXCL,
            )
        };
        if rc == 0 {
            self.armed = false;
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT)
            && let Some(parent) = dest.parent()
            && std::fs::create_dir_all(parent).is_ok()
        {
            // SAFETY: same as above.
            let rc2 = unsafe {
                libc::renameatx_np(
                    self.dir_fd,
                    self.name.as_ptr(),
                    libc::AT_FDCWD,
                    c_buf.as_ptr().cast(),
                    libc::RENAME_EXCL,
                )
            };
            if rc2 == 0 {
                self.armed = false;
                return Ok(());
            }
        }
        Err(self)
    }
}

impl Drop for StagedClone {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: `self.dir_fd` is valid while worker is alive (and all
            // `StagedClone` instances live inside the worker or its stack frame).
            unsafe {
                libc::unlinkat(self.dir_fd, self.name.as_ptr(), 0);
            }
        }
    }
}

#[derive(Clone)]
enum PrefixTarget {
    /// Look up `base_dir / rel` verbatim.
    Direct,
    /// Strip the archive's first path component and look up `dir / rest`.
    StripTop(PathBuf),
}

/// Shared incremental base-tree configuration and staging root.
pub(super) struct BaseTree {
    base_dir: PathBuf,
    base_dev: u64,
    single_subdir: Option<OsString>,
    prefix_map: RwLock<HashMap<OsString, PrefixTarget>>,
    staging: TempDir,
    next_worker_id: AtomicUsize,
    compress_algo: Option<CompressAlgo>,
    min_bytes: u64,
    disabled: AtomicBool,
    pub(super) cloned: AtomicU64,
}

impl BaseTree {
    /// Validate `base_dir` and prepare a private staging root on `out_root`.
    ///
    /// Returns `Ok(None)` (with a warning) if `base_dir` resides on a different
    /// volume than `out_root` so cloning cannot succeed.
    pub(super) fn new(
        base_dir: &Path,
        out_root: &Path,
        compress_algo: Option<CompressAlgo>,
    ) -> Result<Option<Self>> {
        Self::new_with_min(base_dir, out_root, compress_algo, DEFAULT_MIN_BYTES)
    }

    fn new_with_min(
        base_dir: &Path,
        out_root: &Path,
        compress_algo: Option<CompressAlgo>,
        min_bytes: u64,
    ) -> Result<Option<Self>> {
        let base_meta = std::fs::metadata(base_dir)
            .with_context(|| format!("--base {}", base_dir.display()))?;
        if !base_meta.is_dir() {
            bail!("--base {} is not a directory", base_dir.display());
        }
        let out_meta =
            std::fs::metadata(out_root).with_context(|| format!("stat {}", out_root.display()))?;
        if base_meta.dev() != out_meta.dev() {
            eprintln!(
                "warning: --base {} is on a different volume than {}; writing files normally",
                base_dir.display(),
                out_root.display()
            );
            return Ok(None);
        }
        let staging = Builder::new()
            .prefix(".xaea-base-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(out_root)
            .with_context(|| format!("create staging dir in {}", out_root.display()))?;

        // Check if `base_dir` has a single non-hidden directory child (e.g. a
        // parent folder containing only `Xcode-beta.app`).
        let mut single_subdir: Option<OsString> = None;
        let mut non_hidden_count = 0usize;
        if let Ok(entries) = std::fs::read_dir(base_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.as_bytes().starts_with(b".") {
                    continue;
                }
                non_hidden_count += 1;
                if non_hidden_count == 1 {
                    if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                        single_subdir = Some(name);
                    }
                } else {
                    single_subdir = None;
                    break;
                }
            }
        }

        Ok(Some(Self {
            base_dir: base_dir.to_path_buf(),
            base_dev: base_meta.dev(),
            single_subdir,
            prefix_map: RwLock::new(HashMap::new()),
            staging,
            next_worker_id: AtomicUsize::new(0),
            compress_algo,
            min_bytes,
            disabled: AtomicBool::new(false),
            cloned: AtomicU64::new(0),
        }))
    }

    fn create_worker_dir(&self) -> Option<OwnedFd> {
        let id = self.next_worker_id.fetch_add(1, Relaxed);
        let path = self.staging.path().join(format!("w{id}"));
        std::fs::DirBuilder::new().mode(0o700).create(&path).ok()?;
        let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c_path` is NUL-terminated.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is a freshly opened valid descriptor.
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Resolve an archive-relative path `rel` into `buf` under `self.base_dir`.
    fn resolve_path(&self, rel: &Path, buf: &mut PathBuf) {
        buf.clear();
        let bytes = rel.as_os_str().as_bytes();
        let Some(slash) = bytes.iter().position(|&b| b == b'/') else {
            buf.push(&self.base_dir);
            buf.push(rel);
            return;
        };
        let top = OsStr::from_bytes(&bytes[..slash]);
        let rest_bytes = &bytes[slash + 1..];
        let rest = Path::new(OsStr::from_bytes(rest_bytes));

        if let Some(target) = self.prefix_map.read().unwrap().get(top) {
            match target {
                PrefixTarget::Direct => {
                    buf.push(&self.base_dir);
                    buf.push(rel);
                }
                PrefixTarget::StripTop(dir) => {
                    buf.push(dir);
                    buf.push(rest);
                }
            }
            return;
        }

        let second = match rest_bytes.iter().position(|&b| b == b'/') {
            Some(i) => OsStr::from_bytes(&rest_bytes[..i]),
            None => OsStr::from_bytes(rest_bytes),
        };
        let resolved = self.compute_target(top, second);
        let mut map = self.prefix_map.write().unwrap();
        let target = map.entry(top.to_os_string()).or_insert(resolved);
        match target {
            PrefixTarget::Direct => {
                buf.push(&self.base_dir);
                buf.push(rel);
            }
            PrefixTarget::StripTop(dir) => {
                buf.push(dir);
                buf.push(rest);
            }
        }
    }

    fn compute_target(&self, top: &OsStr, second: &OsStr) -> PrefixTarget {
        // 1. Exact top-level match (`base/Xcode.app` exists and is a dir).
        if std::fs::metadata(self.base_dir.join(top)).is_ok_and(|m| m.is_dir()) {
            return PrefixTarget::Direct;
        }
        // 2. `base` itself is the renamed bundle root (`base/Contents` exists).
        if !second.is_empty() && std::fs::symlink_metadata(self.base_dir.join(second)).is_ok() {
            return PrefixTarget::StripTop(self.base_dir.clone());
        }
        // 3. `base` contains a single subdir which is the renamed bundle root
        //    (`base/Xcode-beta.app/Contents` exists).
        if let Some(child) = &self.single_subdir
            && !second.is_empty()
        {
            let child_dir = self.base_dir.join(child);
            if std::fs::symlink_metadata(child_dir.join(second)).is_ok() {
                return PrefixTarget::StripTop(child_dir);
            }
        }
        PrefixTarget::Direct
    }

    fn note_clone_error(&self, err: &io::Error) {
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOTSUP | libc::EXDEV | libc::ENOSYS)
        ) {
            self.disabled.store(true, Relaxed);
        }
    }
}

/// Active verified clone for a multi-piece streaming file.
pub(super) struct StreamClone {
    staged: StagedClone,
    copy: File,
    verified: u64,
}

impl StreamClone {
    /// Verify the next streamed piece against the staged clone.
    pub(super) fn verify_piece(&mut self, bytes: &[u8], scratch: &mut Vec<u8>) -> bool {
        if scratch.len() < VERIFY_BUF_BYTES {
            scratch.resize(VERIFY_BUF_BYTES, 0);
        }
        for chunk in bytes.chunks(VERIFY_BUF_BYTES) {
            let buf = &mut scratch[..chunk.len()];
            if self.copy.read_exact(buf).is_err() || buf != chunk {
                return false;
            }
        }
        self.verified += bytes.len() as u64;
        true
    }

    /// Replay the already-verified prefix (`0..self.verified`) from the private
    /// staged clone when a later streamed piece diverges.
    pub(super) fn replay_prefix(
        &mut self,
        scratch: &mut Vec<u8>,
        mut sink: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if self.verified == 0 {
            return Ok(());
        }
        if scratch.len() < VERIFY_BUF_BYTES {
            scratch.resize(VERIFY_BUF_BYTES, 0);
        }
        self.copy.seek(SeekFrom::Start(0))?;
        let mut rem = self.verified;
        while rem > 0 {
            let n = (rem as usize).min(VERIFY_BUF_BYTES);
            let buf = &mut scratch[..n];
            self.copy.read_exact(buf)?;
            sink(buf)?;
            rem -= n as u64;
        }
        Ok(())
    }

    pub(super) fn verified_bytes(&self) -> u64 {
        self.verified
    }

    /// Publish the fully verified clone into `root/rel`. On failure, returns
    /// `Err(self)` so the caller can replay verified bytes through the ordinary
    /// write path.
    pub(super) fn publish(
        self,
        base: &BaseTree,
        root: &Path,
        rel: &Path,
    ) -> std::result::Result<(), Self> {
        let StreamClone {
            staged,
            copy,
            verified,
        } = self;
        let dest = root.join(rel);
        let mut c_buf = Vec::with_capacity(dest.as_os_str().len() + 1);
        match staged.publish(&dest, &mut c_buf) {
            Ok(()) => {
                base.cloned.fetch_add(1, Relaxed);
                drop(copy);
                Ok(())
            }
            Err(staged) => Err(StreamClone {
                staged,
                copy,
                verified,
            }),
        }
    }
}

/// Per-worker incremental cloning state.
///
/// Field drop order matters: `slots` must be dropped before `staging_dir` so
/// any remaining `StagedClone` unlinks against a still-open `dir_fd`.
pub(super) struct Worker {
    slots: Vec<Option<StagedClone>>,
    staging_dir: Option<OwnedFd>,
    seq: u64,
    base: Arc<BaseTree>,
    path_buf: PathBuf,
    c_buf: Vec<u8>,
    scratch: Vec<u8>,
}

impl Worker {
    pub(super) fn new(base: Arc<BaseTree>) -> Self {
        let staging_dir = base.create_worker_dir();
        Self {
            slots: Vec::with_capacity(48),
            staging_dir,
            seq: 0,
            base,
            path_buf: PathBuf::with_capacity(512),
            c_buf: Vec::with_capacity(512),
            scratch: Vec::new(),
        }
    }

    pub(super) fn base(&self) -> &BaseTree {
        &self.base
    }

    pub(super) fn begin_batch(&mut self, len: usize) {
        self.slots.clear();
        self.slots.resize_with(len, || None);
    }

    pub(super) fn scratch_mut(&mut self) -> &mut Vec<u8> {
        &mut self.scratch
    }

    fn open_candidate(&mut self, rel: &Path, expected_size: u64) -> Option<File> {
        if expected_size == 0
            || expected_size < self.base.min_bytes
            || self.staging_dir.is_none()
            || self.base.disabled.load(Relaxed)
        {
            return None;
        }
        self.base.resolve_path(rel, &mut self.path_buf);
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path_buf)
            .ok()?;
        let meta = file.metadata().ok()?;
        let flags = meta.st_flags();
        if !meta.is_file()
            || meta.dev() != self.base.base_dev
            || meta.len() != expected_size
            || flags & !libc::UF_COMPRESSED != 0
        {
            return None;
        }
        // Reject incompatible compression policy before staging. For default
        // `Mixed` mode any standard APFS codec is accepted, so defer the
        // `fgetxattr` check to the staged copy to avoid calling it twice.
        if flags != 0 {
            match self.base.compress_algo {
                None => return None,
                Some(CompressAlgo::Mixed) => {}
                Some(_) => {
                    if !decmpfs_compatible(self.base.compress_algo, flags, file.as_raw_fd()) {
                        return None;
                    }
                }
            }
        }
        Some(file)
    }

    /// Cheap tail/head/mid probe against `src` before staging a clone.
    fn precheck_slices(&mut self, src: &File, bytes: &[u8]) -> bool {
        if bytes.len() < PRECHECK_MIN_BYTES {
            return true;
        }
        if self.scratch.len() < 32 << 10 {
            self.scratch.resize(32 << 10, 0);
        }
        // 1. Tail 32 KiB (catches Mach-O LC_CODE_SIGNATURE changes immediately).
        let tail_off = bytes.len() - (32 << 10);
        if src
            .read_exact_at(&mut self.scratch[..32 << 10], tail_off as u64)
            .is_err()
            || self.scratch[..32 << 10] != bytes[tail_off..]
        {
            return false;
        }
        // 2. Head 4 KiB (catches Mach-O headers / UUID / plist changes).
        if src.read_exact_at(&mut self.scratch[..4096], 0).is_err()
            || self.scratch[..4096] != bytes[..4096]
        {
            return false;
        }
        // 3. Mid 4 KiB (catches universal-binary first-slice signature changes).
        let mid_off = (bytes.len() / 2) & !4095;
        src.read_exact_at(&mut self.scratch[..4096], mid_off as u64)
            .is_ok()
            && self.scratch[..4096] == bytes[mid_off..mid_off + 4096]
    }

    fn stage_and_open_verified(
        &mut self,
        src: &File,
        expected_size: u64,
        mode: u32,
    ) -> Option<(StagedClone, File)> {
        let dir_fd = self.staging_dir.as_ref()?.as_raw_fd();
        self.seq = self.seq.wrapping_add(1);
        let name = SeqName::new(self.seq);
        // SAFETY: `src` and `dir_fd` are open fds; `name` is NUL-terminated.
        let rc = unsafe {
            libc::fclonefileat(src.as_raw_fd(), dir_fd, name.as_ptr(), CLONE_NOOWNERCOPY)
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            self.base.note_clone_error(&err);
            return None;
        }
        let staged = StagedClone {
            dir_fd,
            name,
            armed: true,
        };
        // SAFETY: `dir_fd` is open; `staged.name` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                staged.name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is a freshly opened descriptor.
        let copy = unsafe { File::from_raw_fd(fd) };
        let meta = copy.metadata().ok()?;
        let orig_flags = meta.st_flags();
        if !meta.is_file()
            || meta.len() != expected_size
            || !decmpfs_compatible(self.base.compress_algo, orig_flags, copy.as_raw_fd())
            || !has_only_allowed_xattrs(copy.as_raw_fd())
        {
            return None;
        }
        if meta.mode() & 0o7777 != mode {
            copy.set_permissions(Permissions::from_mode(mode)).ok()?;
            let after = copy.metadata().ok()?;
            if after.mode() & 0o7777 != mode || after.st_flags() != orig_flags {
                return None;
            }
        }
        Some((staged, copy))
    }

    fn verify_clone_full(&mut self, copy: &mut File, bytes: &[u8]) -> bool {
        if self.scratch.len() < VERIFY_BUF_BYTES {
            self.scratch.resize(VERIFY_BUF_BYTES, 0);
        }
        // For files below `PRECHECK_MIN_BYTES` (> 64 KiB), check the trailing
        // 32 KiB first so modified Mach-O code signatures fail fast without
        // decompressing the entire file.
        if bytes.len() > (64 << 10) && bytes.len() < PRECHECK_MIN_BYTES {
            let tail_len = 32 << 10;
            let tail_off = bytes.len() - tail_len;
            let buf = &mut self.scratch[..tail_len];
            if copy.read_exact_at(buf, tail_off as u64).is_err() || buf != &bytes[tail_off..] {
                return false;
            }
            for chunk in bytes[..tail_off].chunks(VERIFY_BUF_BYTES) {
                let buf = &mut self.scratch[..chunk.len()];
                if copy.read_exact(buf).is_err() || buf != chunk {
                    return false;
                }
            }
            return true;
        }
        for chunk in bytes.chunks(VERIFY_BUF_BYTES) {
            let buf = &mut self.scratch[..chunk.len()];
            if copy.read_exact(buf).is_err() || buf != chunk {
                return false;
            }
        }
        true
    }

    /// Pass 1 (outside `IoGate`): stage and fully verify a clone from `--base`.
    /// Returns `true` if encoding should be skipped.
    pub(super) fn prepare(&mut self, i: usize, rel: &Path, mode: u32, bytes: &[u8]) -> bool {
        let Some(src) = self.open_candidate(rel, bytes.len() as u64) else {
            return false;
        };
        if !self.precheck_slices(&src, bytes) {
            return false;
        }
        let Some((staged, mut copy)) = self.stage_and_open_verified(&src, bytes.len() as u64, mode)
        else {
            return false;
        };
        drop(src);
        if !self.verify_clone_full(&mut copy, bytes) {
            return false;
        }
        drop(copy);
        self.slots[i] = Some(staged);
        true
    }

    /// Pass 2 (inside `IoGate`): atomically publish a verified clone into
    /// `root/rel`. Returns `true` if the destination file is done.
    pub(super) fn try_publish(&mut self, i: usize, root: &Path, rel: &Path) -> bool {
        let Some(staged) = self.slots[i].take() else {
            return false;
        };
        let dest = root.join(rel);
        if staged.publish(&dest, &mut self.c_buf).is_ok() {
            self.base.cloned.fetch_add(1, Relaxed);
            true
        } else {
            false
        }
    }

    /// Start incremental clone verification for a multi-piece streaming file.
    pub(super) fn begin_stream(
        &mut self,
        rel: &Path,
        mode: u32,
        size: u64,
        first_piece: &[u8],
    ) -> Option<StreamClone> {
        let src = self.open_candidate(rel, size)?;
        // Quick head probe before calling fclonefileat.
        let probe_len = first_piece.len().min(4096);
        if probe_len > 0 {
            if self.scratch.len() < probe_len {
                self.scratch.resize(probe_len, 0);
            }
            if src
                .read_exact_at(&mut self.scratch[..probe_len], 0)
                .is_err()
                || self.scratch[..probe_len] != first_piece[..probe_len]
            {
                return None;
            }
        }
        let (staged, copy) = self.stage_and_open_verified(&src, size, mode)?;
        drop(src);
        let mut sc = StreamClone {
            staged,
            copy,
            verified: 0,
        };
        if !sc.verify_piece(first_piece, &mut self.scratch) {
            return None;
        }
        Some(sc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decmpfs::Encoder;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn make_payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + 17) & 0xff) as u8).collect()
    }

    fn staging_is_empty(base: &BaseTree) -> bool {
        for entry in fs::read_dir(base.staging.path()).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() && fs::read_dir(&p).unwrap().count() != 0 {
                return false;
            }
        }
        true
    }

    #[test]
    fn clones_identical_file_and_preserves_cow_independence() {
        let tmp = tempfile::tempdir().unwrap();
        let base_root = tmp.path().join("base");
        let out_root = tmp.path().join("out");
        fs::create_dir_all(base_root.join("Xcode-beta.app/Contents/MacOS")).unwrap();
        fs::create_dir_all(&out_root).unwrap();

        let data = make_payload(160 << 10);
        let base_file = base_root.join("Xcode-beta.app/Contents/MacOS/tool");
        fs::write(&base_file, &data).unwrap();
        fs::set_permissions(&base_file, Permissions::from_mode(0o644)).unwrap();

        // Point `--base` directly at the renamed bundle (`Xcode-beta.app`).
        let bt = Arc::new(
            BaseTree::new(&base_root.join("Xcode-beta.app"), &out_root, None)
                .unwrap()
                .unwrap(),
        );
        let mut worker = Worker::new(bt.clone());
        let rel = Path::new("Xcode.app/Contents/MacOS/tool");
        worker.begin_batch(1);
        assert!(worker.prepare(0, rel, 0o755, &data));
        assert!(worker.try_publish(0, &out_root, rel));
        assert_eq!(bt.cloned.load(Relaxed), 1);
        assert!(staging_is_empty(&bt));

        let out_file = out_root.join(rel);
        assert_eq!(fs::read(&out_file).unwrap(), data);
        // Clone received archive mode (0o755) without mutating base mode (0o644).
        assert_eq!(fs::metadata(&out_file).unwrap().mode() & 0o7777, 0o755);
        assert_eq!(fs::metadata(&base_file).unwrap().mode() & 0o7777, 0o644);

        // Mutating the clone must not mutate the base file (CoW independence).
        fs::write(&out_file, b"mutated").unwrap();
        assert_eq!(fs::read(&base_file).unwrap(), data);
    }

    #[test]
    fn resolves_parent_dir_with_single_renamed_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let base_parent = tmp.path().join("base_parent");
        let out_root = tmp.path().join("out");
        fs::create_dir_all(base_parent.join("Xcode-beta.app/Contents")).unwrap();
        fs::create_dir_all(&out_root).unwrap();

        let data = make_payload(140 << 10);
        fs::write(base_parent.join("Xcode-beta.app/Contents/data.bin"), &data).unwrap();

        let bt = Arc::new(
            BaseTree::new(&base_parent, &out_root, None)
                .unwrap()
                .unwrap(),
        );
        let mut worker = Worker::new(bt.clone());
        let rel = Path::new("Xcode.app/Contents/data.bin");
        worker.begin_batch(1);
        assert!(worker.prepare(0, rel, 0o644, &data));
        assert!(worker.try_publish(0, &out_root, rel));
        assert_eq!(bt.cloned.load(Relaxed), 1);
    }

    #[test]
    fn rejects_modified_bytes_xattrs_symlinks_and_small_files() {
        let tmp = tempfile::tempdir().unwrap();
        let base_root = tmp.path().join("base");
        let out_root = tmp.path().join("out");
        fs::create_dir_all(base_root.join("App/Contents")).unwrap();
        fs::create_dir_all(&out_root).unwrap();

        let data = make_payload(300 << 10);
        // 1. Same-size file differing only in the middle (past head, before tail).
        let mut mid_diff = data.clone();
        mid_diff[100 << 10] ^= 0xff;
        fs::write(base_root.join("App/Contents/mid.bin"), &mid_diff).unwrap();

        // 2. Identical file carrying an extra user xattr that must not leak.
        let xattr_path = base_root.join("App/Contents/xattr.bin");
        fs::write(&xattr_path, &data).unwrap();
        let c_xattr = CString::new(xattr_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_xattr` and xattr name are NUL-terminated; value buffer is 6 bytes.
        let rc = unsafe {
            libc::setxattr(
                c_xattr.as_ptr(),
                c"com.example.test".as_ptr(),
                b"secret".as_ptr().cast(),
                6,
                0,
                0,
            )
        };
        assert_eq!(rc, 0);

        // 3. Symlink to an identical file must be refused by O_NOFOLLOW.
        let real_path = base_root.join("App/Contents/real.bin");
        fs::write(&real_path, &data).unwrap();
        symlink(&real_path, base_root.join("App/Contents/link.bin")).unwrap();

        // 4. File below DEFAULT_MIN_BYTES (128 KiB) is skipped.
        let small = make_payload(64 << 10);
        fs::write(base_root.join("App/Contents/small.bin"), &small).unwrap();

        let bt = Arc::new(BaseTree::new(&base_root, &out_root, None).unwrap().unwrap());
        let mut worker = Worker::new(bt.clone());
        worker.begin_batch(4);
        assert!(!worker.prepare(0, Path::new("App/Contents/mid.bin"), 0o644, &data));
        assert!(!worker.prepare(1, Path::new("App/Contents/xattr.bin"), 0o644, &data));
        assert!(!worker.prepare(2, Path::new("App/Contents/link.bin"), 0o644, &data));
        assert!(!worker.prepare(3, Path::new("App/Contents/small.bin"), 0o644, &small));
        assert_eq!(bt.cloned.load(Relaxed), 0);
        assert!(staging_is_empty(&bt));
    }

    #[test]
    fn enforces_compression_policy_on_compressed_base_files() {
        let tmp = tempfile::tempdir().unwrap();
        let base_root = tmp.path().join("base");
        let out_root = tmp.path().join("out");
        fs::create_dir_all(base_root.join("App")).unwrap();
        fs::create_dir_all(&out_root).unwrap();

        // Highly compressible 160 KiB file stored with LZFSE decmpfs.
        let data = vec![b'A'; 160 << 10];
        let base_file = base_root.join("App/comp.txt");
        let f = File::create(&base_file).unwrap();
        let mut enc = Encoder::new(CompressAlgo::Lzfse);
        enc.begin(data.len() as u64);
        assert!(enc.push(&data).unwrap());
        let outcome = enc.finish(&f, Some(0o644), true).unwrap();
        drop(f);
        if outcome != crate::decmpfs::Outcome::Compressed {
            // Skip if running on a non-APFS volume where decmpfs isn't supported.
            return;
        }
        assert_ne!(
            fs::metadata(&base_file).unwrap().st_flags() & libc::UF_COMPRESSED,
            0
        );

        let rel = Path::new("App/comp.txt");

        // `--no-compress` (`None`) must NOT clone a compressed base file.
        let bt_none = Arc::new(BaseTree::new(&base_root, &out_root, None).unwrap().unwrap());
        let mut w_none = Worker::new(bt_none);
        w_none.begin_batch(1);
        assert!(!w_none.prepare(0, rel, 0o644, &data));

        // Explicit mismatched codec (`Lzbitmap`) must NOT clone an LZFSE file.
        let bt_lzb = Arc::new(
            BaseTree::new(&base_root, &out_root, Some(CompressAlgo::Lzbitmap))
                .unwrap()
                .unwrap(),
        );
        let mut w_lzb = Worker::new(bt_lzb);
        w_lzb.begin_batch(1);
        assert!(!w_lzb.prepare(0, rel, 0o644, &data));

        // Matching codec (`Lzfse`) and default `Mixed` both accept and preserve UF_COMPRESSED.
        for (i, algo) in [CompressAlgo::Lzfse, CompressAlgo::Mixed]
            .into_iter()
            .enumerate()
        {
            let sub_out = out_root.join(format!("run{i}"));
            fs::create_dir_all(&sub_out).unwrap();
            let bt = Arc::new(
                BaseTree::new(&base_root, &sub_out, Some(algo))
                    .unwrap()
                    .unwrap(),
            );
            let mut w = Worker::new(bt.clone());
            w.begin_batch(1);
            assert!(w.prepare(0, rel, 0o644, &data));
            assert!(w.try_publish(0, &sub_out, rel));
            assert_eq!(bt.cloned.load(Relaxed), 1);
            let out_p = sub_out.join(rel);
            assert_ne!(
                fs::metadata(&out_p).unwrap().st_flags() & libc::UF_COMPRESSED,
                0
            );
            assert_eq!(fs::read(&out_p).unwrap(), data);
        }
    }

    #[test]
    fn stream_clone_publishes_on_match_and_replays_on_divergence() {
        let tmp = tempfile::tempdir().unwrap();
        let base_root = tmp.path().join("base");
        let out_root = tmp.path().join("out");
        fs::create_dir_all(base_root.join("App")).unwrap();
        fs::create_dir_all(&out_root).unwrap();

        let p1 = make_payload(100 << 10);
        let p2 = make_payload(100 << 10);
        let mut full = Vec::with_capacity(p1.len() + p2.len());
        full.extend_from_slice(&p1);
        full.extend_from_slice(&p2);
        fs::write(base_root.join("App/big.bin"), &full).unwrap();

        let bt = Arc::new(BaseTree::new(&base_root, &out_root, None).unwrap().unwrap());
        let mut worker = Worker::new(bt.clone());

        // Case 1: full match -> publish.
        let rel = Path::new("App/big.bin");
        let mut sc = worker
            .begin_stream(rel, 0o644, full.len() as u64, &p1)
            .expect("begin_stream should match prefix");
        assert!(sc.verify_piece(&p2, worker.scratch_mut()));
        assert_eq!(sc.verified_bytes(), full.len() as u64);
        assert!(sc.publish(worker.base(), &out_root, rel).is_ok());
        assert_eq!(bt.cloned.load(Relaxed), 1);
        assert_eq!(fs::read(out_root.join(rel)).unwrap(), full);

        // Case 2: second piece diverges -> replay verified prefix exactly.
        let mut p2_diff = p2.clone();
        p2_diff[50 << 10] ^= 0x55;
        let mut sc2 = worker
            .begin_stream(rel, 0o644, full.len() as u64, &p1)
            .expect("begin_stream should match prefix");
        assert!(!sc2.verify_piece(&p2_diff, worker.scratch_mut()));
        let mut replayed = Vec::new();
        let mut scratch = Vec::new();
        sc2.replay_prefix(&mut scratch, |chunk| {
            replayed.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        drop(sc2);
        assert_eq!(replayed, p1);
        assert!(staging_is_empty(&bt));
    }
}
