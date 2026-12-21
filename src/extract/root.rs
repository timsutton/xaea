//! Descriptor-relative output root with kernel-enforced containment.
//!
//! Opening `opts.out` once and anchoring every filesystem call (`openat`,
//! `mkdirat`, `symlinkat`, `unlinkat`, `fstatat`, `setattrlistat`) to that
//! directory descriptor prevents concurrent directory renames or symlink swaps
//! from redirecting writes outside the output root.
//!
//! On macOS 13+, `O_RESOLVE_BENEATH | O_NOFOLLOW_ANY` (and
//! `FSOPT_RESOLVE_BENEATH | FSOPT_NOFOLLOW_ANY` for `setattrlistat`) enforce
//! containment in the kernel across the entire relative path walk. On Linux
//! 5.6+, `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` provides
//! the same kernel guarantee. Calls that take no lookup flags (`mkdirat`,
//! `symlinkat`, `renameatx_np`) open the parent directory with those flags
//! first and operate on the single leaf component.

use anyhow::{Context, Result, ensure};
use std::ffi::OsStr;
use std::fs::File;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "macos")]
const O_RESOLVE_BENEATH: libc::c_int = 0x0000_1000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW_ANY: libc::c_int = 0x2000_0000;
#[cfg(target_os = "macos")]
const FSOPT_NOFOLLOW: u32 = 0x0000_0001;
#[cfg(target_os = "macos")]
const FSOPT_NOFOLLOW_ANY: u32 = 0x0000_0800;
#[cfg(target_os = "macos")]
const FSOPT_RESOLVE_BENEATH: u32 = 0x0000_1000;
#[cfg(target_os = "macos")]
const RENAME_EXCL: libc::c_uint = 0x0000_0004;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn setattrlistat(
        fd: libc::c_int,
        path: *const libc::c_char,
        attrlist: *mut core::ffi::c_void,
        attrbuf: *mut core::ffi::c_void,
        attrbufsize: libc::size_t,
        options: u32,
    ) -> libc::c_int;

    fn renameatx_np(
        fromfd: libc::c_int,
        from: *const libc::c_char,
        tofd: libc::c_int,
        to: *const libc::c_char,
        flags: libc::c_uint,
    ) -> libc::c_int;
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;

/// Maximum verified directory descriptors cached per worker thread. Kept small
/// so total open fds across workers stays well below conservative `RLIMIT_NOFILE`
/// limits (and cleared whenever a worker switches back to decoding).
const DIR_CACHE_CAP: usize = 8;

/// Small per-worker MRU cache of verified directory descriptors beneath a
/// [`RootDir`]. Every cached descriptor was opened with kernel-enforced
/// containment (`O_RESOLVE_BENEATH | O_NOFOLLOW_ANY` on macOS, `openat2` on
/// Linux), so single-component `*at(2)` calls against it avoid repeated deep
/// VFS path walks and `openat`/`close` pairs without weakening symlink safety.
pub(super) struct DirCache {
    entries: Vec<(Vec<u8>, OwnedFd)>,
}

impl DirCache {
    pub(super) fn new() -> Self {
        Self {
            entries: Vec::with_capacity(DIR_CACHE_CAP),
        }
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up an exact relative directory path, promoting hits to MRU.
    fn lookup(&mut self, dir: &[u8]) -> Option<RawFd> {
        let idx = self.entries.iter().position(|(p, _)| p.as_slice() == dir)?;
        if idx != 0 {
            let entry = self.entries.remove(idx);
            self.entries.insert(0, entry);
        }
        Some(self.entries[0].1.as_raw_fd())
    }

    /// Find the longest cached directory that equals `path` or is a strict
    /// slash-delimited ancestor of `path`. Returns `(prefix_len, fd)`.
    fn longest_prefix(&self, path: &[u8]) -> Option<(usize, RawFd)> {
        let mut best: Option<(usize, RawFd)> = None;
        for (p, fd) in &self.entries {
            let plen = p.len();
            if plen > path.len() || !path.starts_with(p) {
                continue;
            }
            if (plen == path.len() || path[plen] == b'/')
                && best.is_none_or(|(blen, _)| plen > blen)
            {
                best = Some((plen, fd.as_raw_fd()));
            }
        }
        best
    }

    fn insert(&mut self, dir: &[u8], fd: OwnedFd) -> RawFd {
        let raw = fd.as_raw_fd();
        if let Some(idx) = self.entries.iter().position(|(p, _)| p.as_slice() == dir) {
            self.entries.remove(idx);
        } else if self.entries.len() == DIR_CACHE_CAP {
            self.entries.pop();
        }
        self.entries.insert(0, (dir.to_vec(), fd));
        raw
    }
}

#[inline]
fn is_fd_exhausted(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

/// An open directory descriptor for the extraction output root.
pub(super) struct RootDir {
    fd: OwnedFd,
    path: PathBuf,
    #[cfg(target_os = "macos")]
    open_beneath: libc::c_int,
    /// `O_NOFOLLOW_ANY` on macOS 13+, falling back to `O_NOFOLLOW`. XNU rejects
    /// combining `O_NOFOLLOW | O_NOFOLLOW_ANY` with `EINVAL`.
    #[cfg(target_os = "macos")]
    open_nofollow: libc::c_int,
    #[cfg(target_os = "macos")]
    fsopt_beneath: u32,
    #[cfg(target_os = "macos")]
    fsopt_nofollow_any: u32,
    #[cfg(target_os = "linux")]
    has_openat2: bool,
}

impl RootDir {
    /// Open `path` as a directory descriptor and probe kernel containment flags.
    pub(super) fn open(path: &Path) -> Result<Self> {
        let mut c_path = Vec::with_capacity(path.as_os_str().len() + 1);
        let bytes = path.as_os_str().as_bytes();
        ensure!(
            !bytes.contains(&0),
            "output path contains NUL byte: {path:?}"
        );
        c_path.extend_from_slice(bytes);
        c_path.push(0);
        // SAFETY: `c_path` is NUL-terminated and valid for the duration of open(2).
        let raw = unsafe {
            libc::open(
                c_path.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("open output directory {}", path.display()));
        }
        // SAFETY: `raw >= 0` is a freshly opened, owned directory descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        #[cfg(target_os = "macos")]
        let (open_beneath, open_nofollow, fsopt_beneath, fsopt_nofollow_any) = {
            let probe = |flag: libc::c_int| -> bool {
                // SAFETY: `"."` is a valid static C string; `fd` is an open directory fd.
                let p = unsafe {
                    libc::openat(
                        fd.as_raw_fd(),
                        c".".as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | flag,
                    )
                };
                if p >= 0 {
                    // SAFETY: closing the descriptor just opened above.
                    unsafe { libc::close(p) };
                    true
                } else {
                    false
                }
            };
            let has_beneath = probe(O_RESOLVE_BENEATH);
            let has_nofollow_any = probe(O_NOFOLLOW_ANY);
            (
                if has_beneath { O_RESOLVE_BENEATH } else { 0 },
                if has_nofollow_any {
                    O_NOFOLLOW_ANY
                } else {
                    libc::O_NOFOLLOW
                },
                if has_beneath {
                    FSOPT_RESOLVE_BENEATH
                } else {
                    0
                },
                if has_nofollow_any {
                    FSOPT_NOFOLLOW_ANY
                } else {
                    0
                },
            )
        };

        #[cfg(target_os = "linux")]
        let has_openat2 = {
            let how = OpenHow {
                flags: u64::from((libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u32),
                mode: 0,
                resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
            };
            // SAFETY: `"."` and `how` are valid for the duration of openat2(2).
            let p = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    fd.as_raw_fd(),
                    c".".as_ptr(),
                    &raw const how,
                    std::mem::size_of::<OpenHow>(),
                )
            };
            if p >= 0 {
                // SAFETY: closing the descriptor just opened above.
                unsafe { libc::close(p as libc::c_int) };
                true
            } else {
                false
            }
        };

        Ok(Self {
            fd,
            path: path.to_path_buf(),
            #[cfg(target_os = "macos")]
            open_beneath,
            #[cfg(target_os = "macos")]
            open_nofollow,
            #[cfg(target_os = "macos")]
            fsopt_beneath,
            #[cfg(target_os = "macos")]
            fsopt_nofollow_any,
            #[cfg(target_os = "linux")]
            has_openat2,
        })
    }

    pub(super) fn display_path(&self, rel: &Path) -> PathBuf {
        self.path.join(rel)
    }

    /// Low-level contained open relative to `dirfd`. Uses `O_RESOLVE_BENEATH |
    /// O_NOFOLLOW_ANY` on macOS 13+ and `openat2(RESOLVE_BENEATH |
    /// RESOLVE_NO_SYMLINKS)` on Linux 5.6+. Callers must NOT include
    /// `O_NOFOLLOW` in `base_flags` (XNU rejects `O_NOFOLLOW | O_NOFOLLOW_ANY`).
    #[inline]
    fn openat_raw(
        &self,
        dirfd: RawFd,
        c_path: &[u8],
        base_flags: libc::c_int,
        mode: u32,
    ) -> std::io::Result<RawFd> {
        #[cfg(target_os = "macos")]
        let fd = {
            let flags = base_flags | self.open_nofollow | self.open_beneath;
            // SAFETY: `c_path` is NUL-terminated and valid for the duration of openat(2).
            unsafe { libc::openat(dirfd, c_path.as_ptr().cast(), flags, mode) }
        };
        #[cfg(target_os = "linux")]
        let fd = if self.has_openat2 {
            let has_creat = (base_flags & libc::O_CREAT) != 0;
            let how = OpenHow {
                flags: u64::from((base_flags | libc::O_NOFOLLOW) as u32),
                mode: if has_creat { u64::from(mode) } else { 0 },
                resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
            };
            // SAFETY: `c_path` and `how` are valid for the duration of openat2(2).
            unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    dirfd,
                    c_path.as_ptr(),
                    &raw const how,
                    std::mem::size_of::<OpenHow>(),
                ) as libc::c_int
            }
        } else {
            let flags = base_flags | libc::O_NOFOLLOW;
            // SAFETY: `c_path` is NUL-terminated and valid for the duration of openat(2).
            unsafe { libc::openat(dirfd, c_path.as_ptr().cast(), flags, mode) }
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let fd = {
            let flags = base_flags | libc::O_NOFOLLOW;
            // SAFETY: `c_path` is NUL-terminated and valid for the duration of openat(2).
            unsafe { libc::openat(dirfd, c_path.as_ptr().cast(), flags, mode) }
        };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// Create or truncate a regular file beneath root without following any
    /// symlink component, using the longest cached ancestor prefix in `cache`
    /// to shorten kernel path walks without opening uncached parents on miss.
    /// `c_rel` must be filled via [`Self::fill_c_rel`].
    #[inline]
    pub(super) fn open_file(
        &self,
        cache: &mut DirCache,
        c_rel: &[u8],
        excl: bool,
        open_mode: u32,
    ) -> std::io::Result<File> {
        let create = if excl { libc::O_EXCL } else { libc::O_TRUNC };
        let flags = libc::O_WRONLY | libc::O_CREAT | create | libc::O_CLOEXEC;
        let body_len = c_rel.len().saturating_sub(1);
        let (base_fd, sub_off) = match c_rel[..body_len].iter().rposition(|&b| b == b'/') {
            Some(slash) => match cache.longest_prefix(&c_rel[..slash]) {
                Some((plen, fd)) => (fd, plen + 1),
                None => (self.fd.as_raw_fd(), 0),
            },
            None => (self.fd.as_raw_fd(), 0),
        };
        let fd = match self.openat_raw(base_fd, &c_rel[sub_off..], flags, open_mode) {
            Ok(fd) => fd,
            Err(e) if is_fd_exhausted(&e) && !cache.is_empty() => {
                cache.clear();
                self.openat_raw(self.fd.as_raw_fd(), c_rel, flags, open_mode)?
            }
            Err(e) => return Err(e),
        };
        // SAFETY: `fd >= 0` is a freshly opened, owned file descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Open an existing regular file beneath root for reading without
    /// following symlinks or blocking on a FIFO.
    #[cfg(target_os = "macos")]
    pub(super) fn open_read_nofollow(&self, rel: &Path) -> std::io::Result<File> {
        let mut c_rel = Vec::with_capacity(rel.as_os_str().len() + 1);
        let rb = rel.as_os_str().as_bytes();
        if rb.is_empty() || rb.contains(&0) {
            return Err(std::io::Error::new(ErrorKind::InvalidInput, "invalid path"));
        }
        c_rel.extend_from_slice(rb);
        c_rel.push(0);
        let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK;
        let fd = self.openat_raw(self.fd.as_raw_fd(), &c_rel, flags, 0)?;
        // SAFETY: `fd >= 0` is a freshly opened, owned file descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Atomically move `from` (a staged temporary file on the same volume) to
    /// `rel` beneath root without clobbering an existing occupant or
    /// traversing any symlink parent.
    #[cfg(target_os = "macos")]
    pub(super) fn persist_noclobber(&self, from: &Path, rel: &Path) -> std::io::Result<()> {
        let fb = from.as_os_str().as_bytes();
        let rb = rel.as_os_str().as_bytes();
        if fb.is_empty() || fb.contains(&0) || rb.is_empty() || rb.contains(&0) {
            return Err(std::io::Error::new(ErrorKind::InvalidInput, "invalid path"));
        }
        let mut c_from = Vec::with_capacity(fb.len() + 1);
        c_from.extend_from_slice(fb);
        c_from.push(0);
        let mut c_rel = Vec::with_capacity(rb.len() + 1);
        c_rel.extend_from_slice(rb);
        c_rel.push(0);
        let (parent_guard, leaf_off) = self.open_parent_in_place(&mut c_rel)?;
        let parent_fd = parent_guard
            .as_ref()
            .map_or(self.fd.as_raw_fd(), AsRawFd::as_raw_fd);
        // SAFETY: `c_from` and `&c_rel[leaf_off..]` are NUL-terminated; `parent_fd` is verified.
        let rc = unsafe {
            renameatx_np(
                libc::AT_FDCWD,
                c_from.as_ptr().cast(),
                parent_fd,
                c_rel[leaf_off..].as_ptr().cast(),
                RENAME_EXCL,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// Check whether a single top-level entry `name` already exists inside
    /// root (without following symlinks).
    pub(super) fn exists_lstat(&self, name: &OsStr) -> Result<bool> {
        let bytes = name.as_bytes();
        ensure!(!bytes.is_empty(), "empty top-level entry");
        ensure!(!bytes.contains(&0), "path contains NUL byte: {name:?}");
        let mut c_name = Vec::with_capacity(bytes.len() + 1);
        c_name.extend_from_slice(bytes);
        c_name.push(0);
        // SAFETY: `libc::stat` is a plain C struct where all-zeroes is valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `c_name` is NUL-terminated; `st` is valid writable memory.
        let rc = unsafe {
            libc::fstatat(
                self.fd.as_raw_fd(),
                c_name.as_ptr().cast(),
                &raw mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() == ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(e).with_context(|| format!("stat {}", self.path.join(name).display()))
        }
    }

    /// Fill `buf` with `rel\0` after verifying `rel` is non-empty and NUL-free.
    #[inline]
    pub(super) fn fill_c_rel(buf: &mut Vec<u8>, rel: &Path) -> Result<()> {
        let rb = rel.as_os_str().as_bytes();
        ensure!(!rb.is_empty(), "empty relative path");
        ensure!(!rb.contains(&0), "path contains NUL byte: {rel:?}");
        buf.clear();
        buf.extend_from_slice(rb);
        buf.push(0);
        Ok(())
    }

    /// Open the parent directory of `c_rel` (a NUL-terminated relative path)
    /// without following symlinks, returning `(owned_parent, leaf_offset)`.
    /// When `c_rel` has no `/`, returns `(None, 0)` (caller uses `self.as_raw_fd()`).
    #[cfg(target_os = "macos")]
    fn open_parent_in_place(&self, c_rel: &mut [u8]) -> std::io::Result<(Option<OwnedFd>, usize)> {
        let body_len = c_rel.len().saturating_sub(1);
        let Some(slash) = c_rel[..body_len].iter().rposition(|&b| b == b'/') else {
            return Ok((None, 0));
        };
        c_rel[slash] = 0;
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let res = self.openat_raw(self.fd.as_raw_fd(), &c_rel[..=slash], dir_flags, 0);
        c_rel[slash] = b'/';
        let pfd = res?;
        // SAFETY: `pfd >= 0` is a freshly opened, owned directory descriptor.
        Ok((Some(unsafe { OwnedFd::from_raw_fd(pfd) }), slash + 1))
    }

    /// Open the parent directory of `c_rel` (a NUL-terminated relative path)
    /// without following symlinks, returning `(parent_fd, leaf_offset)` where
    /// `parent_fd` is either `self.fd` or a verified descriptor stored in
    /// `cache`. When `c_rel` has no `/`, returns `(self.fd, 0)`.
    fn open_parent_cached(
        &self,
        cache: &mut DirCache,
        c_rel: &mut [u8],
    ) -> std::io::Result<(RawFd, usize)> {
        let body_len = c_rel.len().saturating_sub(1);
        let Some(slash) = c_rel[..body_len].iter().rposition(|&b| b == b'/') else {
            return Ok((self.fd.as_raw_fd(), 0));
        };
        let parent = &c_rel[..slash];
        if let Some(fd) = cache.lookup(parent) {
            return Ok((fd, slash + 1));
        }
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let (base_fd, sub_off) = match cache.longest_prefix(parent) {
            Some((plen, fd)) => (fd, plen + 1),
            None => (self.fd.as_raw_fd(), 0),
        };
        c_rel[slash] = 0;
        let res = match self.openat_raw(base_fd, &c_rel[sub_off..=slash], dir_flags, 0) {
            Ok(fd) => Ok(fd),
            Err(e) if is_fd_exhausted(&e) && !cache.is_empty() => {
                cache.clear();
                self.openat_raw(self.fd.as_raw_fd(), &c_rel[..=slash], dir_flags, 0)
            }
            Err(e) => Err(e),
        };
        c_rel[slash] = b'/';
        let pfd = res?;
        // SAFETY: `pfd >= 0` is a freshly opened, owned directory descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(pfd) };
        let raw = cache.insert(&c_rel[..slash], owned);
        Ok((raw, slash + 1))
    }

    /// Ensure directory `rel` exists beneath `self.fd`, probing from the
    /// deepest existing ancestor (or longest cached prefix) downward instead
    /// of reopening every ancestor from root. Refuses any intermediate symlink
    /// or non-directory, and caches the resulting directory descriptor.
    pub(super) fn mkdir_all(&self, cache: &mut DirCache, rel: &Path) -> std::io::Result<RawFd> {
        let mut path_buf = Vec::with_capacity(rel.as_os_str().len());
        for comp in rel.components() {
            let name = match comp {
                Component::Normal(s) => s.as_bytes(),
                Component::CurDir => continue,
                _ => {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("unsafe relative path component in {}", rel.display()),
                    ));
                }
            };
            if name.contains(&0) {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("path contains NUL byte: {}", rel.display()),
                ));
            }
            if !path_buf.is_empty() {
                path_buf.push(b'/');
            }
            path_buf.extend_from_slice(name);
        }
        if path_buf.is_empty() {
            return Ok(self.fd.as_raw_fd());
        }

        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let mut c_buf = Vec::with_capacity(path_buf.len() + 1);
        c_buf.extend_from_slice(&path_buf);
        c_buf.push(0);
        let body_len = path_buf.len();

        let mut retried_emfile = false;
        'retry: loop {
            let (base_fd, base_off) = match cache.longest_prefix(&path_buf) {
                Some((plen, fd)) if plen == body_len => return Ok(fd),
                Some((plen, fd)) => (fd, plen + 1),
                None => (self.fd.as_raw_fd(), 0),
            };

            // Fast check: maybe another writer just created the full path.
            match self.openat_raw(base_fd, &c_buf[base_off..], dir_flags, 0) {
                Ok(fd) => {
                    // SAFETY: `fd >= 0` is a freshly opened, owned directory descriptor.
                    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                    return Ok(cache.insert(&path_buf, owned));
                }
                Err(e) if is_fd_exhausted(&e) && !retried_emfile && !cache.is_empty() => {
                    cache.clear();
                    retried_emfile = true;
                    continue 'retry;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }

            // Walk backwards to find the deepest existing ancestor beneath `base_fd`.
            let mut cur: Option<OwnedFd> = None;
            let mut create_from = base_off;
            let mut scan = body_len;
            while let Some(rel_slash) = c_buf[base_off..scan].iter().rposition(|&b| b == b'/') {
                let pos = base_off + rel_slash;
                c_buf[pos] = 0;
                let res = self.openat_raw(base_fd, &c_buf[base_off..=pos], dir_flags, 0);
                c_buf[pos] = b'/';
                match res {
                    Ok(fd) => {
                        // SAFETY: `fd >= 0` is a freshly opened, owned directory descriptor.
                        cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
                        create_from = pos + 1;
                        break;
                    }
                    Err(e) if is_fd_exhausted(&e) && !retried_emfile && !cache.is_empty() => {
                        cache.clear();
                        retried_emfile = true;
                        continue 'retry;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        scan = pos;
                    }
                    Err(e) => return Err(e),
                }
            }

            // Create and descend only the missing trailing components.
            let mut off = create_from;
            while off < body_len {
                let end = c_buf[off..body_len]
                    .iter()
                    .position(|&b| b == b'/')
                    .map_or(body_len, |p| off + p);
                let saved = c_buf[end];
                c_buf[end] = 0;
                let dirfd = cur.as_ref().map_or(base_fd, AsRawFd::as_raw_fd);
                // SAFETY: `&c_buf[off..=end]` is a single NUL-terminated component inside `dirfd`.
                let mr = unsafe { libc::mkdirat(dirfd, c_buf[off..].as_ptr().cast(), 0o777) };
                if mr != 0 {
                    let me = std::io::Error::last_os_error();
                    if me.kind() != ErrorKind::AlreadyExists {
                        c_buf[end] = saved;
                        return Err(me);
                    }
                }
                let next = match self.openat_raw(dirfd, &c_buf[off..=end], dir_flags, 0) {
                    Ok(fd) => fd,
                    Err(e) if is_fd_exhausted(&e) && !retried_emfile && !cache.is_empty() => {
                        c_buf[end] = saved;
                        drop(cur);
                        cache.clear();
                        retried_emfile = true;
                        continue 'retry;
                    }
                    Err(e) => {
                        c_buf[end] = saved;
                        return Err(e);
                    }
                };
                c_buf[end] = saved;
                // SAFETY: `next >= 0` is a freshly opened, owned directory descriptor.
                cur = Some(unsafe { OwnedFd::from_raw_fd(next) });
                off = end + 1;
            }

            let owned = cur.expect("non-empty path_buf must open or create at least one component");
            return Ok(cache.insert(&path_buf, owned));
        }
    }

    /// Create directory `rel` beneath root, creating missing parents safely.
    /// `c_rel` must be filled with `rel\0` via [`Self::fill_c_rel`].
    pub(super) fn mkdir(&self, cache: &mut DirCache, c_rel: &mut [u8], rel: &Path) -> Result<()> {
        let (parent_fd, leaf_off) = match self.open_parent_cached(cache, c_rel) {
            Ok(pair) => pair,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let Some(parent) = rel.parent() else {
                    return Err(e)
                        .with_context(|| format!("mkdir {}", self.display_path(rel).display()));
                };
                let pfd = self
                    .mkdir_all(cache, parent)
                    .with_context(|| format!("mkdir {}", self.display_path(parent).display()))?;
                let body_len = c_rel.len().saturating_sub(1);
                let leaf_off = c_rel[..body_len]
                    .iter()
                    .rposition(|&b| b == b'/')
                    .map_or(0, |s| s + 1);
                (pfd, leaf_off)
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("mkdir {}", self.display_path(rel).display()));
            }
        };
        let leaf = c_rel[leaf_off..].as_ptr().cast();
        // SAFETY: `leaf` is a single NUL-terminated component inside verified `parent_fd`.
        let r = unsafe { libc::mkdirat(parent_fd, leaf, 0o777) };
        if r == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() == ErrorKind::AlreadyExists {
            // Confirm the occupant is a real directory, not a symlink or file.
            // SAFETY: `libc::stat` is a plain C struct where all-zeroes is valid.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `leaf` is NUL-terminated; `st` is valid writable memory.
            let sr =
                unsafe { libc::fstatat(parent_fd, leaf, &raw mut st, libc::AT_SYMLINK_NOFOLLOW) };
            if sr == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                return Ok(());
            }
        }
        Err(e).with_context(|| format!("mkdir {}", self.display_path(rel).display()))
    }

    /// Create symlink `rel -> target` beneath root, creating missing parents
    /// safely and replacing an existing non-directory occupant if present.
    pub(super) fn create_symlink(
        &self,
        cache: &mut DirCache,
        c_rel: &mut [u8],
        c_target: &[u8],
        rel: &Path,
        target: &str,
    ) -> Result<()> {
        let (parent_fd, leaf_off) = match self.open_parent_cached(cache, c_rel) {
            Ok(pair) => pair,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let Some(parent) = rel.parent() else {
                    return Err(e).with_context(|| {
                        format!("symlink {} -> {target}", self.display_path(rel).display())
                    });
                };
                let pfd = self
                    .mkdir_all(cache, parent)
                    .with_context(|| format!("mkdir -p {}", self.display_path(parent).display()))?;
                let body_len = c_rel.len().saturating_sub(1);
                let leaf_off = c_rel[..body_len]
                    .iter()
                    .rposition(|&b| b == b'/')
                    .map_or(0, |s| s + 1);
                (pfd, leaf_off)
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("symlink {} -> {target}", self.display_path(rel).display())
                });
            }
        };
        let leaf = c_rel[leaf_off..].as_ptr().cast();
        let tgt = c_target.as_ptr().cast();
        // SAFETY: `tgt` and `leaf` are NUL-terminated; `parent_fd` is a verified directory fd.
        let mut r = unsafe { libc::symlinkat(tgt, parent_fd, leaf) };
        if r != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == ErrorKind::AlreadyExists {
                // SAFETY: `leaf` is a single NUL-terminated component inside verified `parent_fd`.
                if unsafe { libc::unlinkat(parent_fd, leaf, 0) } != 0 {
                    let ue = std::io::Error::last_os_error();
                    if ue.kind() != ErrorKind::NotFound {
                        return Err(ue).with_context(|| {
                            format!("replace {} with symlink", self.display_path(rel).display())
                        });
                    }
                }
                // SAFETY: same as above.
                r = unsafe { libc::symlinkat(tgt, parent_fd, leaf) };
                if r == 0 {
                    return Ok(());
                }
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("symlink {} -> {target}", self.display_path(rel).display())
                });
            }
            return Err(e).with_context(|| {
                format!("symlink {} -> {target}", self.display_path(rel).display())
            });
        }
        Ok(())
    }

    /// Apply `mode` to directory `rel` beneath root, refusing symlinks and
    /// non-directory files swapped into place.
    pub(super) fn set_dir_mode(&self, rel: &Path, mode: u32, buf: &mut Vec<u8>) -> Result<()> {
        let rb = rel.as_os_str().as_bytes();
        ensure!(!rb.contains(&0), "path contains NUL byte: {rel:?}");

        #[cfg(target_os = "macos")]
        if self.fsopt_nofollow_any != 0 && self.fsopt_beneath != 0 {
            const ATTR_BIT_MAP_COUNT: u16 = 5;
            const ATTR_CMN_ACCESSMASK: u32 = 0x0002_0000;
            #[repr(C)]
            struct AttrList {
                bitmapcount: u16,
                reserved: u16,
                commonattr: u32,
                volattr: u32,
                dirattr: u32,
                fileattr: u32,
                forkattr: u32,
            }
            // Trailing `/` forces the kernel to resolve only a directory:
            // a swapped regular file fails ENOTDIR and a symlink fails ELOOP
            // (because FSOPT_NOFOLLOW_ANY is active).
            buf.clear();
            if rb.is_empty() {
                buf.extend_from_slice(b"./");
            } else {
                buf.extend_from_slice(rb);
                if !buf.ends_with(b"/") {
                    buf.push(b'/');
                }
            }
            buf.push(0);
            let mut al = AttrList {
                bitmapcount: ATTR_BIT_MAP_COUNT,
                reserved: 0,
                commonattr: ATTR_CMN_ACCESSMASK,
                volattr: 0,
                dirattr: 0,
                fileattr: 0,
                forkattr: 0,
            };
            let mut access_mode = mode;
            let options = FSOPT_NOFOLLOW | self.fsopt_nofollow_any | self.fsopt_beneath;
            // SAFETY: `buf` is NUL-terminated; `al` and `access_mode` match ATTR_CMN_ACCESSMASK.
            let r = unsafe {
                setattrlistat(
                    self.fd.as_raw_fd(),
                    buf.as_ptr().cast(),
                    (&raw mut al).cast(),
                    (&raw mut access_mode).cast(),
                    std::mem::size_of::<u32>(),
                    options,
                )
            };
            if r == 0 {
                return Ok(());
            }
            let e = std::io::Error::last_os_error();
            let raw = e.raw_os_error();
            if raw != Some(libc::EINVAL)
                && raw != Some(libc::ENOTSUP)
                && raw != Some(libc::EOPNOTSUPP)
            {
                return Err(e)
                    .with_context(|| format!("chmod {}", self.display_path(rel).display()));
            }
        }

        // Fallback (and Linux primary path): open the directory with
        // O_DIRECTORY | O_NOFOLLOW beneath root, then fchmod(2) the descriptor.
        buf.clear();
        if rb.is_empty() {
            buf.push(b'.');
        } else {
            buf.extend_from_slice(rb);
        }
        buf.push(0);
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let dfd = self
            .openat_raw(self.fd.as_raw_fd(), buf, dir_flags, 0)
            .with_context(|| format!("chmod {}", self.display_path(rel).display()))?;
        // SAFETY: `dfd >= 0` is a freshly opened, owned directory descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(dfd) };
        #[allow(
            clippy::useless_conversion,
            reason = "mode_t is u16 on macOS and u32 on Linux"
        )]
        let m = mode as libc::mode_t;
        // SAFETY: `owned` is a valid open directory fd.
        if unsafe { libc::fchmod(owned.as_raw_fd(), m) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("chmod {}", self.display_path(rel).display()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn fresh_dir(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "xaea-root-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        (base, root)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_enforces_beneath_and_nofollow_any() {
        let (base, root_path) = fresh_dir("flags");
        let root = RootDir::open(&root_path).unwrap();
        assert_ne!(root.open_beneath, 0, "expected O_RESOLVE_BENEATH support");
        assert_eq!(
            root.open_nofollow, O_NOFOLLOW_ANY,
            "expected O_NOFOLLOW_ANY support"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn mkdir_and_openat_refuse_symlink_escape() {
        let (base, root_path) = fresh_dir("escape");
        let outside = base.join("outside");
        symlink(&outside, root_path.join("linkdir")).unwrap();
        let root = RootDir::open(&root_path).unwrap();
        let mut cache = DirCache::new();

        // mkdir through symlink must fail.
        let mut buf = Vec::new();
        let rel = Path::new("linkdir/sub");
        RootDir::fill_c_rel(&mut buf, rel).unwrap();
        assert!(root.mkdir(&mut cache, &mut buf, rel).is_err());
        assert!(!outside.join("sub").exists());

        // mkdir_all through symlink must fail.
        assert!(
            root.mkdir_all(&mut cache, Path::new("linkdir/a/b"))
                .is_err()
        );
        assert!(!outside.join("a").exists());

        // create_symlink through symlink must fail.
        let mut sbuf = Vec::new();
        let srel = Path::new("linkdir/l");
        RootDir::fill_c_rel(&mut sbuf, srel).unwrap();
        assert!(
            root.create_symlink(&mut cache, &mut sbuf, b"tgt\0", srel, "tgt")
                .is_err()
        );
        assert!(std::fs::symlink_metadata(outside.join("l")).is_err());

        // open_file through symlink must fail.
        let mut fbuf = Vec::new();
        RootDir::fill_c_rel(&mut fbuf, Path::new("linkdir/pwned")).unwrap();
        assert!(
            root.open_file(&mut cache, &fbuf, true, 0o644).is_err(),
            "open_file must refuse traversing a symlink"
        );
        assert!(!outside.join("pwned").exists());

        // mkdir onto an existing symlink must fail (not silently return Ok).
        let mut lbuf = Vec::new();
        RootDir::fill_c_rel(&mut lbuf, Path::new("linkdir")).unwrap();
        assert!(
            root.mkdir(&mut cache, &mut lbuf, Path::new("linkdir"))
                .is_err()
        );

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn dir_cache_reuses_and_extends_verified_ancestors() {
        let (base, root_path) = fresh_dir("dircache");
        let root = RootDir::open(&root_path).unwrap();
        let mut cache = DirCache::new();

        // Create a deep path via mkdir_all, then siblings via open_file and mkdir.
        root.mkdir_all(&mut cache, Path::new("a/b/c")).unwrap();
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.entries[0].0.as_slice(), b"a/b/c");

        let mut buf = Vec::new();
        RootDir::fill_c_rel(&mut buf, Path::new("a/b/c/f1")).unwrap();
        drop(root.open_file(&mut cache, &buf, true, 0o644).unwrap());
        RootDir::fill_c_rel(&mut buf, Path::new("a/b/c/d/e")).unwrap();
        root.mkdir(&mut cache, &mut buf, Path::new("a/b/c/d/e"))
            .unwrap();
        assert!(root_path.join("a/b/c/f1").is_file());
        assert!(root_path.join("a/b/c/d/e").is_dir());

        // Eviction respects DIR_CACHE_CAP.
        for i in 0..16 {
            let p = format!("d{i}/sub");
            root.mkdir_all(&mut cache, Path::new(&p)).unwrap();
        }
        assert!(cache.entries.len() <= DIR_CACHE_CAP);
        cache.clear();
        assert!(cache.is_empty());

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn set_dir_mode_updates_dir_and_refuses_file_or_symlink() {
        let (base, root_path) = fresh_dir("dirmode");
        let outside = base.join("outside");
        std::fs::create_dir_all(outside.join("sub")).unwrap();
        std::fs::set_permissions(outside.join("sub"), std::fs::Permissions::from_mode(0o755))
            .unwrap();

        std::fs::create_dir(root_path.join("realdir")).unwrap();
        std::fs::write(root_path.join("plainfile"), b"x").unwrap();
        std::fs::set_permissions(
            root_path.join("plainfile"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        symlink(&outside, root_path.join("symdir")).unwrap();

        let root = RootDir::open(&root_path).unwrap();
        let mut buf = Vec::new();

        // Real directory succeeds.
        root.set_dir_mode(Path::new("realdir"), 0o750, &mut buf)
            .unwrap();
        let mode = std::fs::metadata(root_path.join("realdir"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o750);

        // Regular file swapped into directory's name is refused (ENOTDIR).
        assert!(
            root.set_dir_mode(Path::new("plainfile"), 0o700, &mut buf)
                .is_err()
        );
        let fmode = std::fs::metadata(root_path.join("plainfile"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(fmode, 0o644);

        // Symlink swapped into directory's name is refused (ELOOP).
        assert!(
            root.set_dir_mode(Path::new("symdir"), 0o700, &mut buf)
                .is_err()
        );

        // Nested directory through symlink is refused (ELOOP).
        assert!(
            root.set_dir_mode(Path::new("symdir/sub"), 0o700, &mut buf)
                .is_err()
        );
        let smode = std::fs::metadata(outside.join("sub"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(smode, 0o755);

        // Restore write bit before cleanup.
        std::fs::set_permissions(
            root_path.join("realdir"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }
}
