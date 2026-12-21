//! Resolve --dedup-from before opening (and potentially spooling) the archive.

use anyhow::{Context, Result, bail, ensure};
use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Default)]
pub(crate) struct Sources {
    pub archive: bool,
    pub dirs: Vec<PathBuf>,
}

pub(crate) fn resolve(args: &[PathBuf], out: &Path) -> Result<Sources> {
    resolve_with(args, out, installed_xcodes)
}

fn resolve_with(
    args: &[PathBuf],
    out: &Path,
    discover: impl Fn(&Path, u64) -> Result<Vec<PathBuf>>,
) -> Result<Sources> {
    let mut sources = Sources::default();
    let mut searched = false;
    let mut seen = HashSet::new();
    let mut destination = None;
    for arg in args {
        let keyword = arg.as_os_str().to_str();
        if matches!(keyword, Some("archive" | "all")) {
            sources.archive = true;
            if keyword == Some("archive") {
                continue;
            }
        }
        let (ancestor, dev) = match destination {
            Some(pair) => pair,
            None => *destination.insert(existing_destination(out)?),
        };
        if matches!(keyword, Some("installed-xcodes" | "all")) {
            if !searched {
                sources.dirs.extend(discover(ancestor, dev)?);
                searched = true;
            }
        } else {
            let meta =
                fs::metadata(arg).with_context(|| format!("--dedup-from {}", arg.display()))?;
            ensure!(
                meta.is_dir(),
                "--dedup-from {} is not a directory",
                arg.display()
            );
            ensure!(
                meta.dev() == dev,
                "--dedup-from {} is on a different volume than {}",
                arg.display(),
                out.display()
            );
            if seen.insert((dev, meta.ino())) {
                sources.dirs.push(arg.clone());
            }
        }
    }
    Ok(sources)
}

// The output may not exist yet, especially for --dry-run. Follow symlinks
// and use the device containing the nearest existing directory.
fn existing_destination(out: &Path) -> Result<(&Path, u64)> {
    for path in out.ancestors() {
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        match fs::metadata(path) {
            Ok(meta) => {
                ensure!(meta.is_dir(), "{} is not a directory", path.display());
                return Ok((path, meta.dev()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
        }
    }
    bail!("cannot determine output volume for {}", out.display())
}

fn mount_point(path: &Path) -> Result<PathBuf> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: name is NUL-terminated; statfs fills info on success.
    if unsafe { libc::statfs(name.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("locate output volume");
    }
    // SAFETY: successful statfs returns a NUL-terminated mount point.
    let mount = unsafe { CStr::from_ptr(info.assume_init_ref().f_mntonname.as_ptr()) };
    Ok(PathBuf::from(OsStr::from_bytes(mount.to_bytes())))
}

fn check_index(volume: &Path, status: &str) -> Result<()> {
    let state = status.lines().last().unwrap_or_default().trim();
    if state == "Indexing enabled." {
        return Ok(());
    }
    let reason = if state.contains("disabled") {
        "disabled"
    } else {
        "unavailable"
    };
    bail!(
        "Spotlight indexing is {reason} on {}; use --dedup-from <DIR> to specify an Xcode bundle or parent directory instead",
        volume.display()
    )
}

fn installed_xcodes(path: &Path, dev: u64) -> Result<Vec<PathBuf>> {
    let volume = mount_point(path)?;
    let status = Command::new("/usr/bin/mdutil")
        .env("LC_ALL", "C")
        .arg("-s")
        .arg(&volume)
        .output()
        .context("check Spotlight indexing with mdutil")?;
    check_index(&volume, &String::from_utf8_lossy(&status.stdout))?;
    ensure!(
        status.status.success(),
        "mdutil failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let result = Command::new("/usr/bin/mdfind")
        .args(["-0", "-onlyin"])
        .arg(&volume)
        .arg("kMDItemCFBundleIdentifier == 'com.apple.dt.Xcode'")
        .output()
        .context("find installed Xcodes with Spotlight")?;
    ensure!(
        result.status.success(),
        "Spotlight query failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut hits = Vec::new();
    for raw in result.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let path = Path::new(OsStr::from_bytes(raw));
        if let Ok(meta) = fs::metadata(path)
            && meta.is_dir()
            && meta.dev() == dev
            && is_xcode(path)
        {
            hits.push((meta.modified().ok(), path.to_owned()));
        }
    }
    hits.sort_unstable_by(|a, b| b.cmp(a));
    Ok(hits.into_iter().map(|(_, path)| path).collect())
}

pub(super) fn xcode_name(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 9
        && bytes[..5].eq_ignore_ascii_case(b"xcode")
        && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".app")
}

pub(super) fn is_xcode(path: &Path) -> bool {
    let plist = path.join("Contents/Info.plist");
    plist.is_file()
        && Command::new("/usr/bin/plutil")
            .args(["-extract", "CFBundleIdentifier", "raw", "-n", "--"])
            .arg(plist)
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout == b"com.apple.dt.Xcode")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn discovery_is_opt_in_and_preserves_source_order() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let out = root.join("not/created");
        let first = root.join("First.app");
        let last = root.join("Last.app");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&last).unwrap();
        let calls = Cell::new(0);
        let discover = |ancestor: &Path, dev| {
            assert_eq!(ancestor, root);
            assert_eq!(dev, fs::metadata(root).unwrap().dev());
            calls.set(calls.get() + 1);
            Ok(vec![root.join("Custom Name.app")])
        };
        let sources = resolve_with(&["archive".into(), first.clone()], &out, discover).unwrap();
        assert!(sources.archive);
        assert_eq!(calls.get(), 0);
        let sources = resolve_with(
            &[
                first.clone(),
                "installed-xcodes".into(),
                "all".into(),
                last.clone(),
            ],
            &out,
            discover,
        )
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert!(sources.archive);
        assert_eq!(sources.dirs, [first, root.join("Custom Name.app"), last]);
        assert!(!out.exists());
    }

    #[test]
    fn empty_index_is_valid_but_disabled_index_is_an_error() {
        let out = Path::new(".");
        check_index(out, "/System/Volumes/Data:\n\tIndexing enabled. \n").unwrap();
        for keyword in ["all", "installed-xcodes"] {
            let args = [keyword.into()];
            let sources = resolve_with(&args, out, |_, _| Ok(vec![])).unwrap();
            assert_eq!(sources.archive, keyword == "all");
            assert!(sources.dirs.is_empty());
            let result = resolve_with(&args, out, |_, _| {
                check_index(out, "/:\n\tIndexing and searching disabled.\n")?;
                Ok(vec![])
            });
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("Spotlight indexing is disabled")
            );
        }
    }
}
