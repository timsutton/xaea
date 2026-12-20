//! Opt-in APFS incremental extraction against one or more existing base trees
//! (`--dedup-from`).
//!
//! For files at or above [`DEFAULT_MIN_BYTES`] (128 KiB), looks up the matching
//! relative path across the configured base trees (in order, accounting for
//! renamed top-level bundle directories such as `Xcode-beta.app` or
//! `Xcode_26.5.app` vs `Xcode.app`, including scanning matching sibling bundles
//! inside a parent directory such as `/Applications`), stages an APFS
//! copy-on-write clone in a per-worker private `0o700` directory, verifies
//! metadata, extended attributes, compression policy, and every byte against
//! the decoded archive payload, and only then atomically publishes it
//! (`renameatx_np(..., RENAME_EXCL)`) into the output tree. Any mismatch or
//! error falls back transparently to the next candidate base or the normal
//! encode/write path.

use super::sources::{is_xcode, xcode_name};
use crate::decmpfs::CompressAlgo;
use anyhow::{Context, Result, bail};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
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
use std::time::SystemTime;
use tempfile::{Builder, TempDir};

/// `CLONE_NOOWNERCOPY` from `<sys/clonefile.h>`: do not copy ownership from the
/// source file when running with superuser privileges.
const CLONE_NOOWNERCOPY: u32 = 0x0002;

/// Minimum file size (128 KiB) eligible for cloning from `--dedup-from`.
///
/// Below 128 KiB, APFS clone + verify + rename syscall overhead exceeds the
/// cost of writing small files directly. At 128 KiB, incremental extraction
/// beats stock wall time on both Beta-to-RC and same-version Xcode extractions
/// while still sharing ~29% (Beta-to-RC) to ~80% (same-version) of physical
/// APFS disk space.
pub(super) const DEFAULT_MIN_BYTES: u64 = 128 << 10;

/// Above this size, probe tail/head/mid slices on the base file before calling
/// `fclonefileat` to reject same-size modified binaries (e.g. re-signed Mach-O
/// files) without staging or unlinking a clone in APFS.
const PRECHECK_MIN_BYTES: usize = 64 << 10;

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

/// Split a directory entry name into `(stem, ext)` at its final `.` (when both
/// sides are non-empty, e.g. `("Xcode-beta", ".app")`).
fn split_stem_ext(name: &[u8]) -> (&[u8], &[u8]) {
    if let Some(dot) = name.iter().rposition(|&b| b == b'.')
        && dot > 0
        && dot + 1 < name.len()
    {
        (&name[..dot], &name[dot..])
    } else {
        (name, b"")
    }
}

/// Leading family prefix of a bundle stem (before the first separator or ASCII
/// digit), e.g. `Xcode-beta` → `Xcode`, `Xcode_26.5` → `Xcode`.
fn family_prefix(stem: &[u8]) -> &[u8] {
    let end = stem
        .iter()
        .position(|b| matches!(b, b'-' | b'_' | b' ' | b'.') || b.is_ascii_digit())
        .unwrap_or(stem.len());
    if end > 0 { &stem[..end] } else { stem }
}

/// Return true if `cand` belongs to the same renamed-bundle family as `top`
/// (e.g. `Xcode_26.5.app` and `Xcode-beta.app` both match `Xcode.app`, and
/// `Xcode.app` matches `Xcode-beta.app`, while `Safari.app` and
/// `XcodeHelper.app` do not).
fn bundle_family_matches(cand: &OsStr, top: &OsStr) -> bool {
    let cand_bytes = cand.as_bytes();
    let top_bytes = top.as_bytes();
    let (top_stem, top_ext) = split_stem_ext(top_bytes);
    let cand_stem = if top_ext.is_empty() {
        cand_bytes
    } else {
        let Some(prefix_len) = cand_bytes.len().checked_sub(top_ext.len()) else {
            return false;
        };
        if !cand_bytes[prefix_len..].eq_ignore_ascii_case(top_ext) {
            return false;
        }
        &cand_bytes[..prefix_len]
    };
    let family = family_prefix(top_stem);
    if cand_stem.len() < family.len() || !cand_stem[..family.len()].eq_ignore_ascii_case(family) {
        return false;
    }
    if cand_stem.len() == family.len() {
        return true;
    }
    let next = cand_stem[family.len()];
    matches!(next, b'-' | b'_' | b' ' | b'.') || next.is_ascii_digit()
}

/// Case-insensitive natural-order comparison so `Xcode_26.10` sorts after
/// `Xcode_26.9` when timestamps tie.
fn natural_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i].is_ascii_digit() && b[j].is_ascii_digit() {
            let a_start = i;
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            let b_start = j;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let a_num = &a[a_start..i];
            let b_num = &b[b_start..j];
            let a_trim = &a_num[a_num.iter().position(|&c| c != b'0').unwrap_or(a_num.len())..];
            let b_trim = &b_num[b_num.iter().position(|&c| c != b'0').unwrap_or(b_num.len())..];
            match a_trim
                .len()
                .cmp(&b_trim.len())
                .then_with(|| a_trim.cmp(b_trim))
            {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        let ca = a[i].to_ascii_lowercase();
        let cb = b[j].to_ascii_lowercase();
        if ca != cb {
            return ca.cmp(&cb);
        }
        i += 1;
        j += 1;
    }
    a.len().cmp(&b.len())
}

/// Pre-extraction snapshot of a direct child directory (or symlink to one)
/// inside a `--dedup-from` directory.
struct ChildDir {
    xcode: bool,
    name: OsString,
    path: PathBuf,
    dev_ino: (u64, u64),
    mtime: Option<SystemTime>,
    is_real_dir: bool,
}

/// Pre-extraction snapshot of one `--dedup-from <DIR>` argument.
///
/// Snapshotting before extraction starts ensures that extracting directly into
/// a directory also passed as `--dedup-from` (e.g. `xaea x --dedup-from /Applications
/// Xcode.aea /Applications`) never mistakes the newly created output bundle
/// for a base candidate.
struct BaseSource {
    dir: PathBuf,
    dev_ino: (u64, u64),
    child_dirs: Vec<ChildDir>,
    child_names: HashSet<OsString>,
    non_hidden_count: usize,
}

type PrefixKey = (OsString, Option<OsString>);

/// Shared incremental base-tree configuration and staging root.
pub(super) struct BaseTree {
    sources: Vec<BaseSource>,
    top_level_roots: Arc<[PathBuf]>,
    out_dev: u64,
    out_dev_ino: (u64, u64),
    prefix_map: RwLock<HashMap<PrefixKey, Arc<[PathBuf]>>>,
    staging: TempDir,
    next_worker_id: AtomicUsize,
    compress_algo: Option<CompressAlgo>,
    min_bytes: u64,
    disabled: AtomicBool,
    pub(super) cloned: AtomicU64,
}

impl BaseTree {
    /// Validate `base_dirs` and prepare a private staging root on `out_root`.
    ///
    /// Recheck the actual output device after creating the destination.
    pub(super) fn new(
        base_dirs: &[PathBuf],
        out_root: &Path,
        compress_algo: Option<CompressAlgo>,
    ) -> Result<Option<Self>> {
        Self::new_with_min(base_dirs, out_root, compress_algo, DEFAULT_MIN_BYTES)
    }

    fn new_with_min(
        base_dirs: &[PathBuf],
        out_root: &Path,
        compress_algo: Option<CompressAlgo>,
        min_bytes: u64,
    ) -> Result<Option<Self>> {
        if base_dirs.is_empty() {
            return Ok(None);
        }
        // Validate every `--dedup-from` argument up front before checking volumes or
        // creating staging directories.
        let mut validated = Vec::with_capacity(base_dirs.len());
        for base_dir in base_dirs {
            let meta = std::fs::metadata(base_dir)
                .with_context(|| format!("--dedup-from {}", base_dir.display()))?;
            if !meta.is_dir() {
                bail!("--dedup-from {} is not a directory", base_dir.display());
            }
            validated.push((base_dir, meta));
        }

        let out_meta =
            std::fs::metadata(out_root).with_context(|| format!("stat {}", out_root.display()))?;
        let out_dev = out_meta.dev();
        let out_dev_ino = (out_dev, out_meta.ino());

        let mut sources = Vec::new();
        let mut seen_sources = HashSet::new();
        for (base_dir, base_meta) in validated {
            if base_meta.dev() != out_dev {
                bail!(
                    "--dedup-from {} is on a different volume than {}",
                    base_dir.display(),
                    out_root.display()
                );
            }
            if !seen_sources.insert((base_meta.dev(), base_meta.ino())) {
                continue;
            }
            let mut child_dirs = Vec::new();
            let mut child_names = HashSet::new();
            let mut non_hidden_count = 0usize;
            if let Ok(entries) = std::fs::read_dir(base_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if name.as_bytes().starts_with(b".") {
                        continue;
                    }
                    non_hidden_count += 1;
                    child_names.insert(name.clone());
                    let path = base_dir.join(&name);
                    if let Ok(meta) = std::fs::metadata(&path)
                        && meta.is_dir()
                        && meta.dev() == out_dev
                    {
                        let is_real_dir = entry.file_type().is_ok_and(|ft| ft.is_dir());
                        child_dirs.push(ChildDir {
                            xcode: xcode_name(&name) && is_xcode(&path),
                            name,
                            path,
                            dev_ino: (meta.dev(), meta.ino()),
                            mtime: meta.modified().ok(),
                            is_real_dir,
                        });
                    }
                }
            }
            sources.push(BaseSource {
                dir: base_dir.to_path_buf(),
                dev_ino: (base_meta.dev(), base_meta.ino()),
                child_dirs,
                child_names,
                non_hidden_count,
            });
        }
        if sources.is_empty() {
            return Ok(None);
        }

        let mut seen_top = HashSet::new();
        let mut top_level_roots = Vec::new();
        for src in &sources {
            if src.dev_ino != out_dev_ino && seen_top.insert(src.dev_ino) {
                top_level_roots.push(src.dir.clone());
            }
        }

        // Create staging after snapshotting so it never appears in any source's
        // pre-extraction child list.
        let staging = Builder::new()
            .prefix(".xaea-base-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(out_root)
            .with_context(|| format!("create staging dir in {}", out_root.display()))?;

        Ok(Some(Self {
            sources,
            top_level_roots: Arc::from(top_level_roots),
            out_dev,
            out_dev_ino,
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

    /// Return ordered, `(dev, ino)`-deduplicated candidate root directories
    /// whose relative layout matches `rest` under `top` (with optional leading
    /// subdirectory `second_dir`).
    fn roots_for(&self, top: &OsStr, second_dir: Option<&OsStr>) -> Arc<[PathBuf]> {
        let key: PrefixKey = (top.to_os_string(), second_dir.map(OsStr::to_os_string));
        if let Some(roots) = self.prefix_map.read().unwrap().get(&key) {
            return roots.clone();
        }
        let resolved = self.compute_targets(top, second_dir);
        let mut map = self.prefix_map.write().unwrap();
        map.entry(key).or_insert(resolved).clone()
    }

    fn compute_targets(&self, top: &OsStr, second_dir: Option<&OsStr>) -> Arc<[PathBuf]> {
        let mut roots = Vec::new();
        let mut seen = HashSet::new();
        let mut push_unique = |dev_ino: (u64, u64), path: PathBuf| {
            if dev_ino != self.out_dev_ino && seen.insert(dev_ino) {
                roots.push(path);
            }
        };

        let xcode = xcode_name(top);
        for src in &self.sources {
            // Xcode parents use only verified candidates, even for an exact
            // name or a lone child. Sort all versions together by mtime.
            // 1. Exact top-level match (`base/<top>` existed before extraction).
            let mut had_exact = false;
            for child in &src.child_dirs {
                if !xcode && child.name.as_os_str() == top {
                    had_exact = true;
                    push_unique(child.dev_ino, child.path.clone());
                }
            }

            // 2. `base` itself is a renamed bundle root (e.g. `--dedup-from
            //    /Applications/Xcode-beta.app`, where `base/Contents` exists).
            if !had_exact {
                let is_direct_root = match second_dir {
                    Some(second) => !second.is_empty() && src.child_names.contains(second),
                    None => src.non_hidden_count > src.child_dirs.len(),
                };
                if is_direct_root {
                    push_unique(src.dev_ino, src.dir.clone());
                }
            }

            // 3. `base` contains a single non-hidden directory child (handles
            //    arbitrary renames like `T` -> `renamed-dir`).
            if !xcode && src.non_hidden_count == 1 && src.child_dirs.len() == 1 {
                let child = &src.child_dirs[0];
                let has_second = second_dir.is_none_or(|s| {
                    !s.is_empty() && std::fs::symlink_metadata(child.path.join(s)).is_ok()
                });
                if has_second {
                    push_unique(child.dev_ino, child.path.clone());
                }
                continue;
            }

            // 4. Parent directory with multiple entries (e.g. `/Applications`):
            //    match sibling bundles in the same family (e.g. `Xcode_*.app`,
            //    `Xcode-beta.app`) newest first, skipping unrelated apps and
            //    deduplicating symlink aliases by `(dev, ino)`.
            let mut family: Vec<&ChildDir> = src
                .child_dirs
                .iter()
                .filter(|child| {
                    let matches = if xcode {
                        child.xcode
                    } else {
                        child.name.as_os_str() != top && bundle_family_matches(&child.name, top)
                    };
                    matches
                        && second_dir.is_none_or(|s| {
                            !s.is_empty() && std::fs::symlink_metadata(child.path.join(s)).is_ok()
                        })
                })
                .collect();
            family.sort_by(|a, b| {
                b.mtime
                    .cmp(&a.mtime)
                    .then_with(|| b.is_real_dir.cmp(&a.is_real_dir))
                    .then_with(|| {
                        let sa = split_stem_ext(a.name.as_bytes()).0;
                        let sb = split_stem_ext(b.name.as_bytes()).0;
                        natural_cmp(sb, sa)
                    })
                    .then_with(|| b.name.as_bytes().cmp(a.name.as_bytes()))
            });
            for child in family {
                push_unique(child.dev_ino, child.path.clone());
            }
        }

        Arc::from(roots)
    }

    fn note_clone_error(&self, err: &io::Error) {
        if matches!(err.raw_os_error(), Some(libc::ENOTSUP | libc::ENOSYS)) {
            self.disabled.store(true, Relaxed);
        }
    }
}

/// Active verified clone for a multi-piece streaming file.
pub(super) struct StreamClone {
    staged: StagedClone,
    copy: File,
    verified: u64,
    roots: Arc<[PathBuf]>,
    next_root: usize,
    rest: PathBuf,
    mode: u32,
    size: u64,
}

impl StreamClone {
    /// Verify the next streamed piece against the staged clone.
    fn verify_piece(&mut self, bytes: &[u8], scratch: &mut Vec<u8>) -> bool {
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
            roots,
            next_root,
            rest,
            mode,
            size,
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
                roots,
                next_root,
                rest,
                mode,
                size,
            }),
        }
    }
}

struct CachedPrefix {
    top: OsString,
    second_dir: Option<OsString>,
    roots: Arc<[PathBuf]>,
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
    cached_prefix: Option<CachedPrefix>,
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
            cached_prefix: None,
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

    fn eligible(&self, expected_size: u64) -> bool {
        expected_size > 0
            && expected_size >= self.base.min_bytes
            && self.staging_dir.is_some()
            && !self.base.disabled.load(Relaxed)
    }

    fn resolve_roots<'a>(&mut self, rel: &'a Path) -> (Arc<[PathBuf]>, &'a Path) {
        let bytes = rel.as_os_str().as_bytes();
        let Some(slash) = bytes.iter().position(|&b| b == b'/') else {
            return (self.base.top_level_roots.clone(), rel);
        };
        let top = OsStr::from_bytes(&bytes[..slash]);
        let rest_bytes = &bytes[slash + 1..];
        let rest = Path::new(OsStr::from_bytes(rest_bytes));
        let second_dir = rest_bytes
            .iter()
            .position(|&b| b == b'/')
            .map(|i| OsStr::from_bytes(&rest_bytes[..i]));

        if let Some(cached) = &self.cached_prefix
            && cached.top.as_os_str() == top
            && cached.second_dir.as_deref() == second_dir
        {
            return (cached.roots.clone(), rest);
        }
        let roots = self.base.roots_for(top, second_dir);
        self.cached_prefix = Some(CachedPrefix {
            top: top.to_os_string(),
            second_dir: second_dir.map(OsStr::to_os_string),
            roots: roots.clone(),
        });
        (roots, rest)
    }

    fn open_candidate_in(&mut self, root: &Path, rest: &Path, expected_size: u64) -> Option<File> {
        self.path_buf.clear();
        self.path_buf.push(root);
        self.path_buf.push(rest);
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path_buf)
            .ok()?;
        let meta = file.metadata().ok()?;
        let flags = meta.st_flags();
        if !meta.is_file()
            || meta.dev() != self.base.out_dev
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
        const TAIL_PROBE: usize = 32 << 10;
        if self.scratch.len() < TAIL_PROBE {
            self.scratch.resize(TAIL_PROBE, 0);
        }
        // 1. Tail 32 KiB (catches Mach-O LC_CODE_SIGNATURE changes immediately,
        //    even when the final 4 KiB is signature padding).
        let tail_off = bytes.len() - TAIL_PROBE;
        if src
            .read_exact_at(&mut self.scratch[..TAIL_PROBE], tail_off as u64)
            .is_err()
            || self.scratch[..TAIL_PROBE] != bytes[tail_off..]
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
        for chunk in bytes.chunks(VERIFY_BUF_BYTES) {
            let buf = &mut self.scratch[..chunk.len()];
            if copy.read_exact(buf).is_err() || buf != chunk {
                return false;
            }
        }
        true
    }

    /// Pass 1 (outside `IoGate`): stage and fully verify a clone from `--dedup-from`.
    /// Returns `true` if encoding should be skipped.
    pub(super) fn prepare(&mut self, i: usize, rel: &Path, mode: u32, bytes: &[u8]) -> bool {
        let size = bytes.len() as u64;
        if !self.eligible(size) {
            return false;
        }
        let (roots, rest) = self.resolve_roots(rel);
        for root in roots.iter() {
            if self.base.disabled.load(Relaxed) {
                return false;
            }
            let Some(src) = self.open_candidate_in(root, rest, size) else {
                continue;
            };
            if !self.precheck_slices(&src, bytes) {
                continue;
            }
            let Some((staged, mut copy)) = self.stage_and_open_verified(&src, size, mode) else {
                continue;
            };
            drop(src);
            if !self.verify_clone_full(&mut copy, bytes) {
                continue;
            }
            drop(copy);
            self.slots[i] = Some(staged);
            return true;
        }
        false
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
        if !self.eligible(size) {
            return None;
        }
        let (roots, rest) = self.resolve_roots(rel);
        let probe_len = first_piece.len().min(4096);
        for (idx, root) in roots.iter().enumerate() {
            if self.base.disabled.load(Relaxed) {
                return None;
            }
            let Some(src) = self.open_candidate_in(root, rest, size) else {
                continue;
            };
            // Quick head + piece-tail probe before calling fclonefileat.
            if probe_len > 0 {
                if self.scratch.len() < probe_len {
                    self.scratch.resize(probe_len, 0);
                }
                if first_piece.len() > probe_len {
                    let tail_off = first_piece.len() - probe_len;
                    if src
                        .read_exact_at(&mut self.scratch[..probe_len], tail_off as u64)
                        .is_err()
                        || self.scratch[..probe_len] != first_piece[tail_off..]
                    {
                        continue;
                    }
                }
                if src
                    .read_exact_at(&mut self.scratch[..probe_len], 0)
                    .is_err()
                    || self.scratch[..probe_len] != first_piece[..probe_len]
                {
                    continue;
                }
            }
            let Some((staged, copy)) = self.stage_and_open_verified(&src, size, mode) else {
                continue;
            };
            drop(src);
            let mut sc = StreamClone {
                staged,
                copy,
                verified: 0,
                roots: roots.clone(),
                next_root: idx + 1,
                rest: rest.to_path_buf(),
                mode,
                size,
            };
            if !sc.verify_piece(first_piece, &mut self.scratch) {
                continue;
            }
            return Some(sc);
        }
        None
    }

    /// Verify the next piece of an active [`StreamClone`]. If the current base
    /// diverges and additional candidate bases remain, attempts to fail over
    /// to a subsequent base by verifying both the already-verified prefix
    /// (against the private staged clone) and `bytes`.
    pub(super) fn verify_stream_piece(&mut self, sc: &mut StreamClone, bytes: &[u8]) -> bool {
        if sc.verify_piece(bytes, &mut self.scratch) {
            return true;
        }
        if sc.next_root >= sc.roots.len() {
            return false;
        }
        let roots = sc.roots.clone();
        let rest = sc.rest.clone();
        let tail_probe = bytes.len().min(4096);
        let tail_off = sc.verified + (bytes.len() - tail_probe) as u64;
        while sc.next_root < roots.len() {
            if self.base.disabled.load(Relaxed) {
                return false;
            }
            let root = &roots[sc.next_root];
            sc.next_root += 1;
            let Some(src) = self.open_candidate_in(root, &rest, sc.size) else {
                continue;
            };
            // Cheap tail + head probe on the diverging piece before staging.
            if tail_probe > 0 {
                if self.scratch.len() < tail_probe {
                    self.scratch.resize(tail_probe, 0);
                }
                if src
                    .read_exact_at(&mut self.scratch[..tail_probe], tail_off)
                    .is_err()
                    || self.scratch[..tail_probe] != bytes[bytes.len() - tail_probe..]
                {
                    continue;
                }
                if bytes.len() > tail_probe
                    && (src
                        .read_exact_at(&mut self.scratch[..tail_probe], sc.verified)
                        .is_err()
                        || self.scratch[..tail_probe] != bytes[..tail_probe])
                {
                    continue;
                }
            }
            let Some((new_staged, mut new_copy)) =
                self.stage_and_open_verified(&src, sc.size, sc.mode)
            else {
                continue;
            };
            drop(src);

            // Verify `new_copy[0..sc.verified]` equals our private verified
            // staged prefix `sc.copy[0..sc.verified]`.
            if sc.copy.seek(SeekFrom::Start(0)).is_err() {
                return false;
            }
            if self.scratch.len() < VERIFY_BUF_BYTES * 2 {
                self.scratch.resize(VERIFY_BUF_BYTES * 2, 0);
            }
            let (buf_a, buf_b) = self.scratch.split_at_mut(VERIFY_BUF_BYTES);
            let mut rem = sc.verified;
            let mut prefix_ok = true;
            while rem > 0 {
                let n = (rem as usize).min(VERIFY_BUF_BYTES);
                if sc.copy.read_exact(&mut buf_a[..n]).is_err()
                    || new_copy.read_exact(&mut buf_b[..n]).is_err()
                    || buf_a[..n] != buf_b[..n]
                {
                    prefix_ok = false;
                    break;
                }
                rem -= n as u64;
            }
            if !prefix_ok {
                continue;
            }
            // Now `new_copy` is positioned at `sc.verified`; verify `bytes`.
            let mut piece_ok = true;
            for chunk in bytes.chunks(VERIFY_BUF_BYTES) {
                let buf = &mut buf_b[..chunk.len()];
                if new_copy.read_exact(buf).is_err() || buf != chunk {
                    piece_ok = false;
                    break;
                }
            }
            if !piece_ok {
                continue;
            }
            sc.staged = new_staged;
            sc.copy = new_copy;
            sc.verified += bytes.len() as u64;
            return true;
        }
        false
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

    fn make_app(dir: &Path, id: &str) {
        fs::create_dir_all(dir.join("Contents")).unwrap();
        fs::write(dir.join("Contents/Info.plist"), format!(
            "<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{id}</string></dict></plist>"
        )).unwrap();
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

        // Point `--dedup-from` directly at the renamed bundle (`Xcode-beta.app`).
        let bt = Arc::new(
            BaseTree::new(&[base_root.join("Xcode-beta.app")], &out_root, None)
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
        make_app(&base_parent.join("Xcode-beta.app"), "com.apple.dt.Xcode");
        fs::create_dir_all(&out_root).unwrap();

        let data = make_payload(140 << 10);
        fs::write(base_parent.join("Xcode-beta.app/Contents/data.bin"), &data).unwrap();

        let bt = Arc::new(
            BaseTree::new(&[base_parent], &out_root, None)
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

        let bt = Arc::new(
            BaseTree::new(&[base_root], &out_root, None)
                .unwrap()
                .unwrap(),
        );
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
        let bt_none = Arc::new(
            BaseTree::new(std::slice::from_ref(&base_root), &out_root, None)
                .unwrap()
                .unwrap(),
        );
        let mut w_none = Worker::new(bt_none);
        w_none.begin_batch(1);
        assert!(!w_none.prepare(0, rel, 0o644, &data));

        // Explicit mismatched codec (`Lzbitmap`) must NOT clone an LZFSE file.
        let bt_lzb = Arc::new(
            BaseTree::new(
                std::slice::from_ref(&base_root),
                &out_root,
                Some(CompressAlgo::Lzbitmap),
            )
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
                BaseTree::new(std::slice::from_ref(&base_root), &sub_out, Some(algo))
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

        let bt = Arc::new(
            BaseTree::new(&[base_root], &out_root, None)
                .unwrap()
                .unwrap(),
        );
        let mut worker = Worker::new(bt.clone());

        // Case 1: full match -> publish.
        let rel = Path::new("App/big.bin");
        let mut sc = worker
            .begin_stream(rel, 0o644, full.len() as u64, &p1)
            .expect("begin_stream should match prefix");
        assert!(worker.verify_stream_piece(&mut sc, &p2));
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
        assert!(!worker.verify_stream_piece(&mut sc2, &p2_diff));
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

    #[test]
    fn bundle_family_and_natural_order_helpers() {
        for (cand, top, want) in [
            ("Xcode.app", "Xcode.app", true),
            ("Xcode-beta.app", "Xcode.app", true),
            ("Xcode_26.5.app", "Xcode.app", true),
            ("Xcode 26.app", "Xcode.app", true),
            ("Xcode16.app", "Xcode.app", true),
            ("Xcode.app", "Xcode-beta.app", true),
            ("Xcode_26.6.app", "Xcode-beta.app", true),
            ("XcodeHelper.app", "Xcode.app", false),
            ("Safari.app", "Xcode.app", false),
            ("Xcode_26.5", "Xcode.app", false),
            ("T-v2", "T", true),
            ("T_old", "T", true),
            ("Tools", "T", false),
        ] {
            assert_eq!(
                bundle_family_matches(OsStr::new(cand), OsStr::new(top)),
                want,
                "{cand} vs {top}"
            );
        }

        assert_eq!(
            natural_cmp(b"Xcode_26.10", b"Xcode_26.9"),
            Ordering::Greater
        );
        assert_eq!(
            natural_cmp(b"Xcode_26.4.1", b"Xcode_26.4"),
            Ordering::Greater
        );
        assert_eq!(
            natural_cmp(b"Xcode_27.3_beta_2", b"Xcode_27.3_beta_1"),
            Ordering::Greater
        );
    }

    #[test]
    fn searches_multiple_bases_in_order_and_falls_back_on_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let b1 = tmp.path().join("Xcode_26.5.app");
        let b2 = tmp.path().join("Xcode_26.4.app");
        let out_root = tmp.path().join("out");
        fs::create_dir_all(b1.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(b2.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(&out_root).unwrap();

        let data_a = make_payload(160 << 10);
        let mut data_b = make_payload(180 << 10);
        data_b[0] ^= 0x11;
        let mut bad_b = data_b.clone();
        bad_b[100 << 10] ^= 0xff; // same size, mismatched body in first base

        // `a.bin` exists only in b1; `b.bin` is modified in b1 and matches b2;
        // `stream.bin` has matching prefix only in b2.
        fs::write(b1.join("Contents/MacOS/a.bin"), &data_a).unwrap();
        fs::write(b1.join("Contents/MacOS/b.bin"), &bad_b).unwrap();
        fs::write(b2.join("Contents/MacOS/b.bin"), &data_b).unwrap();

        let p1 = make_payload(100 << 10);
        let p2 = make_payload(100 << 10);
        let mut full = Vec::with_capacity(p1.len() + p2.len());
        full.extend_from_slice(&p1);
        full.extend_from_slice(&p2);
        let mut bad_full = full.clone();
        bad_full[80 << 10] ^= 0xaa; // same head 4 KiB, diverges in piece 1
        fs::write(b1.join("Contents/MacOS/stream.bin"), &bad_full).unwrap();
        fs::write(b2.join("Contents/MacOS/stream.bin"), &full).unwrap();

        // `stream_tail.bin` matches piece 1 in b1, diverges in piece 2, and
        // fails over to b2 cleanly.
        let mut bad_tail = full.clone();
        *bad_tail.last_mut().unwrap() ^= 0xff;
        fs::write(b1.join("Contents/MacOS/stream_tail.bin"), &bad_tail).unwrap();
        fs::write(b2.join("Contents/MacOS/stream_tail.bin"), &full).unwrap();

        let bt = Arc::new(BaseTree::new(&[b1, b2], &out_root, None).unwrap().unwrap());
        let mut worker = Worker::new(bt.clone());
        worker.begin_batch(2);
        let rel_a = Path::new("Xcode.app/Contents/MacOS/a.bin");
        let rel_b = Path::new("Xcode.app/Contents/MacOS/b.bin");
        assert!(worker.prepare(0, rel_a, 0o644, &data_a));
        assert!(worker.prepare(1, rel_b, 0o644, &data_b));
        assert!(worker.try_publish(0, &out_root, rel_a));
        assert!(worker.try_publish(1, &out_root, rel_b));

        let rel_s = Path::new("Xcode.app/Contents/MacOS/stream.bin");
        let mut sc = worker
            .begin_stream(rel_s, 0o644, full.len() as u64, &p1)
            .expect("should fall back to second base for stream");
        assert!(worker.verify_stream_piece(&mut sc, &p2));
        assert!(sc.publish(worker.base(), &out_root, rel_s).is_ok());

        let rel_st = Path::new("Xcode.app/Contents/MacOS/stream_tail.bin");
        let mut sc_tail = worker
            .begin_stream(rel_st, 0o644, full.len() as u64, &p1)
            .expect("piece 1 matches b1");
        assert!(worker.verify_stream_piece(&mut sc_tail, &p2));
        assert!(sc_tail.publish(worker.base(), &out_root, rel_st).is_ok());

        assert_eq!(bt.cloned.load(Relaxed), 4);
        assert_eq!(fs::read(out_root.join(rel_a)).unwrap(), data_a);
        assert_eq!(fs::read(out_root.join(rel_b)).unwrap(), data_b);
        assert_eq!(fs::read(out_root.join(rel_s)).unwrap(), full);
        assert_eq!(fs::read(out_root.join(rel_st)).unwrap(), full);
        assert!(staging_is_empty(&bt));
    }

    #[test]
    fn xcode_discovery_checks_even_lone_exact_matches_and_allows_explicit_renames() {
        let tmp = tempfile::tempdir().unwrap();
        let apps = tmp.path();
        let bundle = apps.join("Xcode.app");
        make_app(&bundle, "org.example.Wrong");
        let roots = |src: &Path| {
            BaseTree::new(&[src.to_owned()], apps, None)
                .unwrap()
                .unwrap()
                .roots_for(OsStr::new("Xcode.app"), Some(OsStr::new("Contents")))
        };
        assert!(roots(apps).is_empty());
        let custom = apps.join("My IDE.app");
        let beta = apps.join("xCoDeBeta.APP");
        make_app(&custom, "com.apple.dt.Xcode");
        make_app(&beta, "com.apple.dt.Xcode");
        assert_eq!(&*roots(apps), &[beta]);
        assert_eq!(&*roots(&custom), &[custom]);
    }

    #[test]
    fn scans_applications_style_parent_dedups_symlinks_and_ignores_output_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let apps = tmp.path().join("Applications");
        make_app(&apps.join("Xcode_26.5.app"), "com.apple.dt.Xcode");
        make_app(&apps.join("Xcode_26.4.app"), "com.apple.dt.Xcode");
        make_app(&apps.join("Xcodes.app"), "org.example.Xcodes");
        make_app(&apps.join("Xcode-old.app"), "org.example.Wrong");
        make_app(&apps.join("Custom.app"), "com.apple.dt.Xcode");
        make_app(&apps.join("Nested/Xcode.app"), "com.apple.dt.Xcode");
        fs::create_dir_all(apps.join("Safari.app/Contents")).unwrap();
        // Symlink alias like GitHub Actions runners create (`Xcode_26.5.0.app`).
        symlink(apps.join("Xcode_26.5.app"), apps.join("Xcode_26.5.0.app")).unwrap();

        let data_5 = make_payload(160 << 10);
        let mut data_4 = make_payload(160 << 10);
        data_4[0] ^= 0x77;
        let safari_data = make_payload(160 << 10);
        fs::write(apps.join("Xcode_26.5.app/Contents/only5.bin"), &data_5).unwrap();
        fs::write(apps.join("Xcode_26.4.app/Contents/only4.bin"), &data_4).unwrap();
        fs::write(apps.join("Safari.app/Contents/safari.bin"), &safari_data).unwrap();

        // Extract directly INTO `apps` while passing `--dedup-from apps`:
        // snapshot happens before `apps/Xcode.app` is created.
        let bt = Arc::new(
            BaseTree::new(std::slice::from_ref(&apps), &apps, None)
                .unwrap()
                .unwrap(),
        );
        // Simulate extractor creating the new output bundle `apps/Xcode.app`.
        fs::create_dir_all(apps.join("Xcode.app/Contents")).unwrap();

        let roots = bt.roots_for(OsStr::new("Xcode.app"), Some(OsStr::new("Contents")));
        // Exactly the 2 distinct Xcode bundles — symlink deduplicated, Safari and
        // newly-created `Xcode.app` excluded.
        assert_eq!(roots.len(), 2, "roots = {roots:?}");
        assert!(!roots.iter().any(|p| p.ends_with("Safari.app")));
        assert!(!roots.iter().any(|p| p.ends_with("Xcode.app")));

        let mut worker = Worker::new(bt.clone());
        worker.begin_batch(3);
        let rel5 = Path::new("Xcode.app/Contents/only5.bin");
        let rel4 = Path::new("Xcode.app/Contents/only4.bin");
        let rel_safari = Path::new("Xcode.app/Contents/safari.bin");
        assert!(worker.prepare(0, rel5, 0o644, &data_5));
        assert!(worker.prepare(1, rel4, 0o644, &data_4));
        assert!(!worker.prepare(2, rel_safari, 0o644, &safari_data));
        assert!(worker.try_publish(0, &apps, rel5));
        assert!(worker.try_publish(1, &apps, rel4));
        assert_eq!(bt.cloned.load(Relaxed), 2);
        assert!(staging_is_empty(&bt));
    }
}
