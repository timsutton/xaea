//! Opt-in faithful-extraction extras (macOS only): copying the archive
//! file's `com.apple.quarantine` extended attribute onto every extracted
//! item, the way Archive Utility and `nunarchive` do.
//!
//! The attribute is read once from the archive file (in
//! [`crate::cmd::extract`]) and threaded to the writers, which apply it
//! best-effort to each file, directory, and symlink they create. It is the
//! archive's value verbatim — not a freshly synthesized one — so the
//! extracted tree carries the same Gatekeeper provenance the archive
//! itself has.
//!
//! Everything here is a no-op off macOS and when the archive carries no
//! quarantine attribute, so the default extraction path is untouched.

#[cfg(target_os = "macos")]
use std::ffi::CString;
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// The Gatekeeper quarantine extended attribute.
pub const QUARANTINE_XATTR: &[u8] = b"com.apple.quarantine";

// macOS has no `lgetxattr`/`lsetxattr` in libc or libsystem — the kernel
// exposes only the path-based `getxattr`/`setxattr`, whose `XATTR_NOFOLLOW`
// flag already targets the link itself rather than its target. So the
// "l*" variants are unnecessary: `setxattr(.., XATTR_NOFOLLOW)` is what
// Archive Utility's "copy quarantine onto the link" behaviour maps to, and
// it keeps a planted `link -> ../../sensitive` from having the sensitive
// file tagged.
#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn getxattr(
        path: *const std::ffi::c_char,
        name: *const std::ffi::c_char,
        value: *mut std::ffi::c_void,
        size: usize,
        position: u32,
        flags: std::ffi::c_int,
    ) -> isize;
    fn setxattr(
        path: *const std::ffi::c_char,
        name: *const std::ffi::c_char,
        value: *const std::ffi::c_void,
        size: usize,
        position: u32,
        flags: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

/// Read the archive file's `com.apple.quarantine` value, if it has one.
///
/// Returns `Ok(None)` when the attribute is absent (the common case for a
/// freshly downloaded or server-fetched archive), `Ok(Some(bytes))` with the
/// verbatim value, or `Err` only on an unexpected system failure. A volume
/// or file that doesn't support extended attributes is treated as "no
/// attribute" rather than an error.
pub fn read_archive_quarantine(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `path`'s bytes are valid for its length; `name` points at
        // the NUL-terminated QUARANTINE_XATTR; XATTR_NOFOLLOW reads the file
        // itself, not a symlink target.
        let n = unsafe {
            getxattr(
                path.as_os_str().as_bytes().as_ptr().cast(),
                QUARANTINE_XATTR.as_ptr().cast(),
                std::ptr::null_mut(),
                0,
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            // Absent, or the volume/file doesn't carry xattrs at all.
            return match e.kind() {
                std::io::ErrorKind::NotFound => Ok(None),
                _ if e.raw_os_error() == Some(libc::ENOTSUP) => Ok(None),
                _ => Err(e),
            };
        }
        let mut buf = vec![0u8; n as usize];
        // SAFETY: as above, plus `buf` is valid for `buf.len()` bytes.
        let got = unsafe {
            getxattr(
                path.as_os_str().as_bytes().as_ptr().cast(),
                QUARANTINE_XATTR.as_ptr().cast(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        if got < 0 {
            return Err(std::io::Error::last_os_error());
        }
        buf.truncate(got as usize);
        Ok(Some(buf))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        Ok(None)
    }
}

/// Apply `value` as the `com.apple.quarantine` attribute of `path`.
///
/// Uses `setxattr` with `XATTR_NOFOLLOW` so a symlink is tagged itself
/// rather than its target — which is what Archive Utility does, and what
/// keeps a planted `link -> ../../sensitive` from having the sensitive file
/// tagged.
///
/// Best-effort: a failure (a volume that drops the attribute, a read-only
/// mount, or a file already chmod'd read-only) is reported to the caller as
/// `false` rather than aborting the extraction, matching how the compression
/// path treats a volume that refuses xattrs.
pub fn set_quarantine(path: &Path, value: &[u8]) -> bool {
    #[cfg(target_os = "macos")]
    {
        let Ok(name) = CString::new(QUARANTINE_XATTR) else {
            return false;
        };
        // SAFETY: `name` is NUL-terminated; `path`'s bytes are valid for its
        // length; `value` is valid for its length; XATTR_NOFOLLOW targets the
        // link itself rather than its target.
        let r = unsafe {
            setxattr(
                path.as_os_str().as_bytes().as_ptr().cast(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        r == 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, value);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The attribute value currently on `path`, or `None` if it has none.
    fn read(path: &Path) -> Option<Vec<u8>> {
        read_archive_quarantine(path).ok().flatten()
    }

    #[test]
    fn read_and_set_quarantine_roundtrip() {
        let dir = std::env::temp_dir().join(format!("xaea-quarantine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f");
        std::fs::write(&p, b"x").unwrap();
        let value = b"0081;6afeeeaf;Chrome;TEST";
        assert!(set_quarantine(&p, value));
        assert_eq!(read(&p).as_deref(), Some(&value[..]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_quarantine_absent_is_none() {
        let dir =
            std::env::temp_dir().join(format!("xaea-quarantine-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f");
        std::fs::write(&p, b"x").unwrap();
        assert_eq!(read(&p), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
