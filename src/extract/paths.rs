//! Path safety: mapping archive paths into the output root.

use anyhow::{Context, Result, bail, ensure};
use std::path::{Component, Path, PathBuf};

/// Map a record path to a path under the output root. Absolute paths are
/// rejected; `..` components are clamped to the root (Apple's archives
/// contain intentional top-level escapes such as
/// `Xcode-beta.app/…/SharedFrameworks -> ../../../SystemFrameworks`, whose
/// target never lands in the archive; symlinks keep the *original* target so
/// in-root links resolve exactly as Apple's tool produces).
/// Fast check: true when `rel` is already a canonical relative path with only
/// normal components (no leading/trailing `/`, no `//`, no `.` or `..` segments).
#[inline]
fn is_clean_relative(rel: &str) -> bool {
    let b = rel.as_bytes();
    if b.is_empty() || b[0] == b'/' || b[b.len() - 1] == b'/' || b.contains(&0) {
        return false;
    }
    for comp in rel.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return false;
        }
    }
    true
}

fn clamp(rel: &str) -> Result<PathBuf> {
    ensure!(!rel.is_empty(), "empty path");
    ensure!(!rel.as_bytes().contains(&0), "path contains NUL byte");
    ensure!(!rel.starts_with('/'), "absolute path");
    if is_clean_relative(rel) {
        return Ok(PathBuf::from(rel));
    }
    let mut out = PathBuf::with_capacity(rel.len());
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(_) => out.push(c.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop(); // clamps at root
            }
            Component::RootDir | Component::Prefix(_) => bail!("absolute path"),
        }
    }
    ensure!(
        !out.as_os_str().is_empty(),
        "path escapes to nothing: {rel:?}"
    );
    Ok(out)
}

pub(crate) fn sanitize(p: &[u8]) -> Result<PathBuf> {
    let s = std::str::from_utf8(p).context("non-UTF8 path")?;
    clamp(s)
}

pub(crate) fn sanitize_boxed(p: &[u8]) -> Result<Box<Path>> {
    let s = std::str::from_utf8(p).context("non-UTF8 path")?;
    if is_clean_relative(s) {
        return Ok(Path::new(s).into());
    }
    Ok(clamp(s)?.into_boxed_path())
}

pub(super) fn link_target(s: &[u8]) -> Result<String> {
    let s = std::str::from_utf8(s).context("non-UTF8 link target")?;
    ensure!(!s.as_bytes().contains(&0), "link target contains NUL byte");
    ensure!(!s.starts_with('/'), "absolute link target");
    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_policy() {
        assert_eq!(clamp("a/b/c").unwrap(), PathBuf::from("a/b/c"));
        assert_eq!(clamp("a/./b").unwrap(), PathBuf::from("a/b"));
        assert_eq!(clamp("a/b/../c").unwrap(), PathBuf::from("a/c"));
        assert_eq!(clamp("../../x").unwrap(), PathBuf::from("x"));
        assert_eq!(clamp("a/../../x").unwrap(), PathBuf::from("x"));
        assert_eq!(clamp("./x").unwrap(), PathBuf::from("x"));
        assert!(clamp("/abs").is_err(), "absolute paths rejected");
        assert!(clamp("").is_err());
        assert!(clamp("..").is_err(), "pure escape clamps to nothing");
        // The exact synthetic-fixture case:
        assert_eq!(
            sanitize(b"T/../../esc/../escaped/inside.bin").unwrap(),
            PathBuf::from("escaped/inside.bin")
        );
        assert!(sanitize(&[b'x', 0xff, b'y']).is_err(), "non-UTF8 rejected");
        // Interior NUL bytes must be rejected (otherwise libc open/mkdir would truncate).
        assert!(clamp("a/b\0c").is_err(), "interior NUL rejected by clamp");
        assert!(
            sanitize(b"Xcode.app/Contents/Info.plist\0x").is_err(),
            "interior NUL rejected by sanitize"
        );
        assert!(
            sanitize_boxed(b"Xcode.app/Contents/Info.plist\0x").is_err(),
            "interior NUL rejected by sanitize_boxed"
        );
        assert!(
            link_target(b"a/b\0c").is_err(),
            "interior NUL rejected by link_target"
        );
        // Link targets stay verbatim, but absolute ones are rejected.
        assert_eq!(link_target(b"a/../../b").unwrap(), "a/../../b");
        assert!(link_target(b"/etc/passwd").is_err());
    }
}
