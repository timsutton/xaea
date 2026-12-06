//! `com.apple.quarantine` for `--faithful` extractions: every extracted item
//! gets the archive's quarantine, as `archiveutil extractXcodeAEA` does, so
//! Gatekeeper treats the app as it would treat the downloaded archive.
//!
//! The attribute's value is `flags;time;agent;uuid` (hex time, seconds).
//! Measured on `archiveutil`'s Xcode 27.3 b2 output: every item keeps the
//! archive's flags, agent and event UUID; files and symlinks carry the time
//! they were written, directories `00000000`.

use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[cfg(target_os = "macos")]
const NAME: &std::ffi::CStr = c"com.apple.quarantine";

/// Which kind of item a quarantine is for (they differ in the time field).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Item {
    /// A regular file or a symlink: the extraction's time.
    File,
    /// A directory: no time.
    Dir,
}

/// The two attribute values one extraction writes, and how many items
/// refused them.
#[derive(Debug)]
pub(crate) struct Quarantine {
    file: Box<[u8]>,
    dir: Box<[u8]>,
    refused: AtomicU64,
}

impl Quarantine {
    /// The archive's quarantine, or `None` when it has none (or the
    /// platform keeps none).
    pub(crate) fn of_archive(path: &Path) -> Option<Self> {
        let value = read(path)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Some(Self::from_value(&value, now))
    }

    /// The values for items extracted at `now` (Unix seconds) from an
    /// archive quarantined with `value`. A value without a time field is
    /// copied verbatim.
    pub(crate) fn from_value(value: &[u8], now: u64) -> Self {
        let mut fields = value.splitn(3, |&b| b == b';');
        let (Some(flags), Some(_time), Some(rest)) = (fields.next(), fields.next(), fields.next())
        else {
            return Quarantine {
                file: value.into(),
                dir: value.into(),
                refused: AtomicU64::new(0),
            };
        };
        let with_time = |time: &str| {
            let mut v = Vec::with_capacity(value.len() + 8);
            v.extend_from_slice(flags);
            v.push(b';');
            v.extend_from_slice(time.as_bytes());
            v.push(b';');
            v.extend_from_slice(rest);
            v.into_boxed_slice()
        };
        // The field is 8 hex digits; times past 2106 would only widen it.
        let now = u32::try_from(now).unwrap_or(u32::MAX);
        Quarantine {
            file: with_time(&format!("{now:08x}")),
            dir: with_time("00000000"),
            refused: AtomicU64::new(0),
        }
    }

    /// The value written on items of kind `item`.
    pub(crate) fn value(&self, item: Item) -> &[u8] {
        match item {
            Item::File => &self.file,
            Item::Dir => &self.dir,
        }
    }

    /// Quarantine an open file. A refusal (a volume without extended
    /// attributes) is counted, not fatal: see [`Quarantine::refused`].
    pub(crate) fn apply_file(&self, f: &File) {
        if set_fd(f, &self.file).is_err() {
            self.refused.fetch_add(1, Relaxed);
        }
    }

    /// Quarantine the item at `path` itself, never what a symlink there
    /// points to. Refusals are counted like [`Quarantine::apply_file`]'s.
    pub(crate) fn apply_path(&self, path: &Path, item: Item) {
        if set_path(path, self.value(item)).is_err() {
            self.refused.fetch_add(1, Relaxed);
        }
    }

    /// How many items the volume refused to quarantine.
    pub(crate) fn refused(&self) -> u64 {
        self.refused.load(Relaxed)
    }
}

#[cfg(target_os = "macos")]
fn read(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = vec![0u8; 1024];
    // SAFETY: `c` and `NAME` are NUL-terminated; `buf` is writable for its length.
    let n = unsafe {
        libc::getxattr(
            c.as_ptr(),
            NAME.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            0,
        )
    };
    let n = usize::try_from(n).ok().filter(|&n| n > 0)?;
    buf.truncate(n);
    Some(buf)
}

#[cfg(target_os = "macos")]
fn set_fd(f: &File, value: &[u8]) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `value` is valid for its length; `NAME` is NUL-terminated.
    let r = unsafe {
        libc::fsetxattr(
            f.as_raw_fd(),
            NAME.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn set_path(path: &Path, value: &[u8]) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `c` and `NAME` are NUL-terminated; `value` is valid for its length.
    let r = unsafe {
        libc::setxattr(
            c.as_ptr(),
            NAME.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn read(_: &Path) -> Option<Vec<u8>> {
    None
}
#[cfg(not(target_os = "macos"))]
fn set_fd(_: &File, _: &[u8]) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}
#[cfg(not(target_os = "macos"))]
fn set_path(_: &Path, _: &[u8]) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_time_per_item_kind() {
        let q = Quarantine::from_value(b"0081;6afeeeaf;Chrome;3D1A7D69-89C5", 0x6b15_a82f);
        assert_eq!(q.value(Item::File), b"0081;6b15a82f;Chrome;3D1A7D69-89C5");
        assert_eq!(q.value(Item::Dir), b"0081;00000000;Chrome;3D1A7D69-89C5");
    }

    #[test]
    fn keeps_empty_agent_and_uuid_fields() {
        let q = Quarantine::from_value(b"0083;6afeeeaf;;", 1);
        assert_eq!(q.value(Item::File), b"0083;00000001;;");
    }

    #[test]
    fn copies_unparseable_value_verbatim() {
        for v in [&b"0081"[..], b"0081;6afeeeaf", b""] {
            let q = Quarantine::from_value(v, 1);
            assert_eq!(q.value(Item::File), v);
            assert_eq!(q.value(Item::Dir), v);
        }
    }
}
