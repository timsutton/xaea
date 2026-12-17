//! End-to-end fidelity tests against a synthetic, fully signed profile-0
//! AEA checked in under tests/fixtures.
//!
//! The synthetic archive embeds every structural edge case we rely on:
//! multi-cluster geometry with the last-cluster capacity-padding erratum,
//! a stored (comp == orig) segment, a blob spanning cluster boundaries, a
//! blob ending exactly on a segment boundary, empty files, unicode/space
//! paths, `..`-escaping record and link paths, and non-default modes.

mod common;

use common::{check, fixture, fixture_json, sig_off, tmpdir, xaea};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};

fn inspect(extra: &[&str]) -> Value {
    let out = xaea()
        .arg("inspect")
        .arg(fixture("archive.aea"))
        .args(extra)
        .output()
        .expect("run xaea inspect");
    assert!(
        out.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn walk(dir: &Path, prefix: &str, out: &mut HashMap<String, char>) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let rel = format!("{prefix}{}", e.file_name().to_string_lossy());
        let ft = e.file_type().unwrap();
        if ft.is_dir() {
            out.insert(rel.clone(), 'D');
            walk(&e.path(), &format!("{rel}/"), out);
        } else if ft.is_symlink() {
            out.insert(rel, 'L');
        } else {
            out.insert(rel, 'F');
        }
    }
}

fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

#[test]
fn synthetic_verifies_green() {
    let v = inspect(&["--verify", "--json"]);
    assert_eq!(v["format"], "AEA1");
    assert_eq!(v["profile"], 0);
    assert_eq!(v["geometry_ok"], true);
    assert_eq!(v["segments"], 7);
    assert_eq!(v["clusters"], 4);
    assert_eq!(v["root"]["segment_size"], 65536);
    assert_eq!(check(&v, "root_mac_ok"), true);
    assert_eq!(check(&v, "cluster_macs_ok"), true);
    assert_eq!(check(&v, "segment_macs_ok"), true);
    assert_eq!(check(&v, "checksums_ok"), 7);
    assert_eq!(check(&v, "checksums_failed").as_array().unwrap().len(), 0);
    assert_eq!(check(&v, "content_signature_ok"), true);
    assert_eq!(check(&v, "signature_padded_ok"), true);
    // Self-signed test leaf must NOT verify to an Apple root.
    assert_eq!(check(&v, "trusted_root"), false);
}

#[test]
fn synthetic_extract_fidelity() {
    let (dir, _, stats) = extract_fidelity("fidelity", &["--no-compress"]);
    assert_eq!(stats["compressed"], false);
    assert!(stats.get("cloned").is_none());
    assert_eq!(stats["verified"], true);
    assert_eq!(stats["checksums"], true);
    fs::remove_dir_all(&dir).ok();
}

#[cfg(target_os = "macos")]
#[test]
fn dedup_preserves_verified_tree_and_dry_run() {
    for flag in ["--no-compress", "--compress-algo=lzfse"] {
        let (dir, _, stats) = extract_fidelity("dedup", &["--dedup", flag]);
        assert_eq!(stats["verified"], true);
        assert_eq!(stats["checksums"], true);
        // The signed synthetic archive has no duplicate files.
        assert_eq!(stats["cloned"], 0);
        fs::remove_dir_all(dir).unwrap();
    }
    let dir = tmpdir("dedup-dry");
    let out = dir.join("out");
    let run = xaea()
        .arg("extract")
        .arg(fixture("archive.aea"))
        .arg(&out)
        .args(["--dedup", "--dry-run"])
        .output()
        .unwrap();
    assert!(run.status.success());
    assert!(!out.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dedup_help_is_macos_only() {
    for flag in ["-h", "--help"] {
        let run = xaea().args(["extract", flag]).output().unwrap();
        assert!(run.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run.stdout).contains("--dedup"),
            cfg!(target_os = "macos"),
            "{flag}"
        );
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn dedup_requires_macos() {
    let run = xaea()
        .args(["extract", "--dedup", "unused.aea"])
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&run.stderr).contains("--dedup"));
}

#[cfg(target_os = "macos")]
#[test]
fn base_clones_unchanged_handles_rename_and_tampered_base() {
    // 1. Extract once to create a base tree (compressed with LZFSE, which is
    // supported on every macOS version with APFS).
    let (base_dir, base_out, base_stats) = extract_fidelity("base-src", &["--compress-algo=lzfse"]);
    assert_eq!(base_stats["verified"], true);

    // 2. Re-extract against the base tree: both files >= 128 KiB
    // (`T/readonly-big.txt` compressed 0o444 and `T/big.bin` plain) clone.
    let base_arg = base_out.to_str().unwrap();
    let (dir1, _, stats1) =
        extract_fidelity("base-same", &["--base", base_arg, "--compress-algo=lzfse"]);
    assert_eq!(stats1["verified"], true);
    assert_eq!(stats1["cloned"], 2);
    fs::remove_dir_all(dir1).unwrap();

    // 2b. `--base` with `--no-compress` must clone only the uncompressed file
    // (`T/big.bin`) and rewrite the compressed one (`T/readonly-big.txt`) plain,
    // and `--base` + `--dedup` works cleanly together.
    let (dir_nc, _, stats_nc) = extract_fidelity(
        "base-nocompress",
        &["--base", base_arg, "--no-compress", "--dedup"],
    );
    assert_eq!(stats_nc["verified"], true);
    assert_eq!(stats_nc["compressed"], false);
    assert_eq!(stats_nc["cloned"], 1);
    fs::remove_dir_all(dir_nc).unwrap();

    // 3. Rename top-level dir (`T` -> `T-old`), point `--base` at `T-old`, and
    // corrupt one byte of `T-old/big.bin`: `readonly-big.txt` still clones
    // across the top-level rename while `big.bin` falls back to normal write.
    let renamed = base_out.join("T-old");
    fs::rename(base_out.join("T"), &renamed).unwrap();
    let big = renamed.join("big.bin");
    let mut big_bytes = fs::read(&big).unwrap();
    let last = big_bytes.len() - 1;
    big_bytes[last] ^= 0xff;
    fs::write(&big, &big_bytes).unwrap();

    let (dir2, _, stats2) = extract_fidelity(
        "base-renamed-tampered",
        &["--base", renamed.to_str().unwrap(), "--compress-algo=lzfse"],
    );
    assert_eq!(stats2["verified"], true);
    assert_eq!(stats2["cloned"], 1);
    fs::remove_dir_all(dir2).unwrap();

    // 4. `--base` with `--dry-run` validates the base dir without creating out.
    let dry_dir = tmpdir("base-dry");
    let dry_out = dry_dir.join("out");
    let run = xaea()
        .arg("extract")
        .arg(fixture("archive.aea"))
        .arg(&dry_out)
        .args(["--base", renamed.to_str().unwrap(), "--dry-run"])
        .output()
        .unwrap();
    assert!(run.status.success());
    assert!(!dry_out.exists());

    // 5. Missing `--base` directory fails with exit code 6 (extraction error).
    let missing = dry_dir.join("does-not-exist");
    let bad = xaea()
        .arg("extract")
        .arg(fixture("archive.aea"))
        .arg(dry_dir.join("out2"))
        .args(["--base", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(6));

    // 6. Repeatable `--base`: first base has `big.bin` tampered, second base
    // has `readonly-big.txt` removed — together both files >= 128 KiB clone.
    let (base2_dir, base2_out, _) = extract_fidelity("base-src-2", &["--compress-algo=lzfse"]);
    let b2_tree = base2_out.join("T-v2");
    fs::rename(base2_out.join("T"), &b2_tree).unwrap();
    fs::remove_file(b2_tree.join("readonly-big.txt")).unwrap();

    let (dir_multi, _, stats_multi) = extract_fidelity(
        "base-multi",
        &[
            "--base",
            renamed.to_str().unwrap(),
            "--base",
            b2_tree.to_str().unwrap(),
            "--compress-algo=lzfse",
        ],
    );
    assert_eq!(stats_multi["verified"], true);
    assert_eq!(stats_multi["cloned"], 2);
    fs::remove_dir_all(dir_multi).unwrap();

    // 7. Extracting directly into a `--base` parent dir containing multiple
    // sibling bundles (`T-old`, `T-v2`, a symlink alias, and an unrelated dir)
    // clones across both sibling bundles without colliding with the new `T/`.
    let apps_dir = tmpdir("base-apps");
    fs::rename(&renamed, apps_dir.join("T-old")).unwrap();
    fs::rename(&b2_tree, apps_dir.join("T-v2")).unwrap();
    std::os::unix::fs::symlink(apps_dir.join("T-v2"), apps_dir.join("T-v2-alias")).unwrap();
    fs::create_dir_all(apps_dir.join("Other")).unwrap();
    let run_apps = xaea()
        .arg("extract")
        .arg(fixture("archive.aea"))
        .arg(&apps_dir)
        .args([
            "--base",
            apps_dir.to_str().unwrap(),
            "--compress-algo=lzfse",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        run_apps.status.success(),
        "{}",
        String::from_utf8_lossy(&run_apps.stderr)
    );
    let stats_apps: Value = serde_json::from_slice(&run_apps.stdout).unwrap();
    assert_eq!(stats_apps["verified"], true);
    assert_eq!(stats_apps["cloned"], 2);
    assert!(apps_dir.join("T/big.bin").is_file());
    assert!(apps_dir.join("T/readonly-big.txt").is_file());

    // 8. `--dry-run` validates every repeated `--base` directory.
    let bad_dry = xaea()
        .arg("extract")
        .arg(fixture("archive.aea"))
        .arg(dry_dir.join("out3"))
        .args([
            "--base",
            apps_dir.to_str().unwrap(),
            "--base",
            missing.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_dry.status.code(), Some(6));

    fs::remove_dir_all(apps_dir).unwrap();
    fs::remove_dir_all(base2_dir).unwrap();
    fs::remove_dir_all(dry_dir).unwrap();
    fs::remove_dir_all(base_dir).unwrap();
}

#[test]
fn base_help_is_macos_only() {
    for flag in ["-h", "--help"] {
        let run = xaea().args(["extract", flag]).output().unwrap();
        assert!(run.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run.stdout).contains("--base"),
            cfg!(target_os = "macos"),
            "{flag}"
        );
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn base_requires_macos() {
    let run = xaea()
        .args(["extract", "--base", "/tmp", "unused.aea"])
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&run.stderr).contains("--base"));
}

#[test]
fn extract_no_checksums_fidelity_and_still_verifies_macs() {
    let (dir, _, stats) = extract_fidelity("no-checksums", &["--no-checksums", "--no-compress"]);
    assert_eq!(stats["verified"], true);
    assert_eq!(stats["checksums"], false);

    // `--no-verify` reports both verified and checksums false.
    let no_verify_out = xaea()
        .arg("extract")
        .arg(fixture("archive.aea"))
        .arg(dir.join("no-verify"))
        .args(["--no-verify", "--no-compress", "--json"])
        .output()
        .unwrap();
    assert!(no_verify_out.status.success());
    let nv: Value = serde_json::from_slice(&no_verify_out.stdout).unwrap();
    assert_eq!(nv["verified"], false);
    assert_eq!(nv["checksums"], false);

    // `--no-checksums` still refuses tampered signatures, root MACs, and
    // compressed/stored segment bytes.
    let aea = fixture("archive.aea");
    let off = sig_off(&aea);
    let bad_sig = dir.join("bad-sig.aea");
    fs::copy(&aea, &bad_sig).unwrap();
    flip_byte(&bad_sig, off + 10);
    let run = xaea()
        .arg("extract")
        .arg(&bad_sig)
        .arg(dir.join("out-bad-sig"))
        .arg("--no-checksums")
        .output()
        .unwrap();
    assert!(!run.status.success(), "--no-checksums must reject bad sig");

    let bytes = fs::read(&aea).unwrap();
    let segs = segment_layout(&bytes);
    let comp_seg = segs
        .iter()
        .enumerate()
        .find(|(_, (_, orig, comp))| comp != orig)
        .unwrap();
    let stored_seg = segs
        .iter()
        .enumerate()
        .find(|(_, (_, orig, comp))| comp == orig)
        .unwrap();
    for (label, (idx, &(seg_off, _, _))) in [("compressed", comp_seg), ("stored", stored_seg)] {
        let tampered = dir.join(format!("{label}.aea"));
        fs::copy(&aea, &tampered).unwrap();
        flip_byte(&tampered, seg_off);
        let run = xaea()
            .arg("extract")
            .arg(&tampered)
            .arg(dir.join(format!("out-{label}")))
            .arg("--no-checksums")
            .output()
            .unwrap();
        assert!(
            !run.status.success(),
            "--no-checksums must reject tampered {label} segment {idx}"
        );
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            stderr.contains("segment MAC mismatch"),
            "{label} segment {idx} should report segment MAC mismatch, got: {stderr}"
        );
    }

    fs::remove_dir_all(&dir).ok();
}

/// Compression is the macOS default. It must produce the identical tree
/// (contents, modes, links), with compressible files stored compressed and
/// the rest left plain.
#[cfg(target_os = "macos")]
#[test]
fn synthetic_extract_fidelity_compressed() {
    use std::os::macos::fs::MetadataExt;
    let (dir, out, stats) = extract_fidelity("compress", &[]);
    if stats["compressed"] != true {
        eprintln!("SKIP flag checks: temp volume does not support compression");
        fs::remove_dir_all(&dir).ok();
        return;
    }
    let compressed =
        |p: &str| fs::symlink_metadata(out.join(p)).unwrap().st_flags() & libc_uf_compressed() != 0;
    // Inline xattr, multi-chunk resource fork, including read-only (0444).
    // T/readonly.txt is 400 B: LZBITMAP shrinks it below APFS's 112 B
    // embedded-xattr payload limit, while LZ4 encodes it to 154 B and
    // leaves it plain (same 1 APFS block, fewer syscalls).
    for p in ["T/plain.txt", "T/exec.sh", "T/readonly-big.txt"] {
        assert!(compressed(p), "{p} should be stored compressed");
    }
    if stats["compress_algo"] == "lzbitmap" {
        assert!(
            compressed("T/readonly.txt"),
            "T/readonly.txt should be stored compressed under lzbitmap"
        );
    }
    // Random bytes don't shrink by a block; empty files stay plain.
    for p in ["T/big.bin", "T/empty.bin"] {
        assert!(!compressed(p), "{p} should stay plain");
    }
    // Probe support on the same volume rather than assuming an OS version.
    let (mixed_dir, _, mixed) = extract_fidelity("explicit-mixed", &["--compress-algo=mixed"]);
    assert_eq!(stats["compress_algo"], mixed["compress_algo"]);
    fs::remove_dir_all(mixed_dir).unwrap();
    fs::remove_dir_all(&dir).ok();
}

#[cfg(target_os = "macos")]
#[test]
fn synthetic_extract_compress_algos() {
    use std::os::macos::fs::MetadataExt;
    for algo in ["lzbitmap", "lzfse", "lz4", "mixed"] {
        let (dir, out, stats) =
            extract_fidelity(&format!("algo-{algo}"), &["--compress-algo", algo]);
        if stats["compressed"] != true {
            eprintln!("SKIP {algo}: temp volume does not support compression");
            fs::remove_dir_all(&dir).ok();
            continue;
        }
        // Without decmpfs types 15/16, both LZ4 policies fall back to LZBITMAP.
        let used = stats["compress_algo"]
            .as_str()
            .expect("compress_algo string");
        eprintln!("--compress-algo {algo} -> resolved {used}");
        assert!(
            used == algo || (matches!(algo, "lz4" | "mixed") && used == "lzbitmap"),
            "unexpected compress_algo {used} for --compress-algo {algo}"
        );
        let compressed = |p: &str| {
            fs::symlink_metadata(out.join(p)).unwrap().st_flags() & libc_uf_compressed() != 0
        };
        assert!(compressed("T/plain.txt"), "{algo}: T/plain.txt");
        if matches!(used, "lzbitmap" | "lzfse") {
            assert!(compressed("T/readonly.txt"), "{algo}: T/readonly.txt");
        }
        assert!(
            compressed("T/readonly-big.txt"),
            "{algo}: T/readonly-big.txt"
        );
        assert!(!compressed("T/big.bin"), "{algo}: T/big.bin");
        assert!(!compressed("T/empty.bin"), "{algo}: T/empty.bin");
        fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn non_macos_stays_plain_and_rejects_mixed() {
    for flags in [&[][..], &["--compress-algo=lzbitmap"]] {
        let (dir, _, stats) = extract_fidelity("linux-plain", flags);
        assert_eq!(stats["compressed"], false);
        assert!(stats["compress_algo"].is_null());
        fs::remove_dir_all(dir).unwrap();
    }
    for flag in ["-h", "--help"] {
        let run = xaea().args(["extract", flag]).output().unwrap();
        assert!(run.status.success());
        assert!(!String::from_utf8_lossy(&run.stdout).contains("mixed"));
    }
    let run = xaea()
        .args(["extract", "--compress-algo=mixed", "unused.aea"])
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&run.stderr).contains("mixed"));
}

#[test]
fn compress_algo_conflicts_with_no_compress() {
    let dir = tmpdir("algo-conflict");
    let run = xaea()
        .args(["extract", "--no-compress", "--compress-algo", "lz4"])
        .arg(fixture("archive.aea"))
        .arg(dir.join("out"))
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    fs::remove_dir_all(&dir).ok();
}

#[cfg(target_os = "macos")]
fn libc_uf_compressed() -> u32 {
    0x20 // UF_COMPRESSED, <sys/stat.h>
}

/// Extract the synthetic archive with `extra` flags and check the exact
/// tree against its manifest. Returns (temp dir, output dir, stats).
fn extract_fidelity(tag: &str, extra: &[&str]) -> (PathBuf, PathBuf, Value) {
    let dir = tmpdir(tag);
    let man = fixture_json("manifest.json");
    let out = dir.join("out");
    let run = xaea()
        .arg("extract")
        .arg(fixture("archive.aea"))
        .arg(&out)
        .arg("--json")
        .args(extra)
        .output()
        .expect("run extract");
    assert!(
        run.status.success(),
        "extract: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    if extra.is_empty() {
        assert!(!String::from_utf8_lossy(&run.stderr).contains("falling back"));
    }
    let stats: Value = serde_json::from_slice(&run.stdout).unwrap();

    // Record counts the extractor reports.
    assert_eq!(stats["dirs"], man["stats"]["dirs"]);
    assert_eq!(stats["files"], man["stats"]["files"]);
    assert_eq!(stats["links"], man["stats"]["links"]);
    let blob_bytes: u64 = man["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["t"] == "F")
        .map(|e| e["size"].as_u64().unwrap())
        .sum();
    assert_eq!(stats["bytes"], blob_bytes);

    // Exact tree: path set, kinds, contents, modes, link targets.
    let mut actual = HashMap::new();
    walk(&out, "", &mut actual);
    let mut expected = HashMap::new();
    for e in man["entries"].as_array().unwrap() {
        expected.insert(
            e["path"].as_str().unwrap().to_string(),
            e["t"].as_str().unwrap().chars().next().unwrap(),
        );
    }
    assert_eq!(actual, expected, "tree path/kind set");

    for e in man["entries"].as_array().unwrap() {
        let p = out.join(e["path"].as_str().unwrap());
        match e["t"].as_str().unwrap() {
            "F" => {
                let want = unhex(e["hex"].as_str().unwrap());
                let got = fs::read(&p).unwrap();
                assert_eq!(got, want, "content of {}", e["path"]);
                let mut h = Sha256::new();
                h.update(&got);
                // sha2 0.11 output arrays no longer Display as hex
                let digest: [u8; 32] = h.finalize().into();
                let hex = digest.iter().fold(String::new(), |mut s, b| {
                    let _ = write!(s, "{b:02x}");
                    s
                });
                assert_eq!(hex, e["sha256"].as_str().unwrap());
                assert_eq!(
                    mode_of(&p),
                    e["mode"].as_u64().unwrap() as u32,
                    "mode of {}",
                    e["path"]
                );
            }
            "L" => {
                let tgt = fs::read_link(&p).unwrap();
                assert_eq!(tgt.to_string_lossy(), e["target"].as_str().unwrap());
            }
            "D" => {
                assert!(p.is_dir());
                assert_eq!(
                    mode_of(&p),
                    e["mode"].as_u64().unwrap() as u32,
                    "dirmode of {}",
                    e["path"]
                );
            }
            _ => unreachable!(),
        }
    }
    // Escaped link target kept verbatim; nothing was created outside root.
    assert_eq!(
        fs::read_link(out.join("T/link-out"))
            .unwrap()
            .to_string_lossy(),
        "../../../SystemFrameworks"
    );
    (dir, out, stats)
}

#[test]
fn dry_run_matches_extract_counts() {
    let dir = tmpdir("dry");
    let man = fixture_json("manifest.json");
    let run = xaea()
        .arg("extract")
        .arg(fixture("archive.aea"))
        .arg(dir.join("dry-out"))
        .arg("--dry-run")
        .arg("--json")
        .output()
        .expect("dry run");
    assert!(run.status.success());
    let stats: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(stats["dry_run"], true);
    assert_eq!(stats["dirs"], man["stats"]["dirs"]);
    assert_eq!(stats["files"], man["stats"]["files"]);
    assert_eq!(stats["links"], man["stats"]["links"]);
    assert!(
        !dir.join("dry-out").exists(),
        "dry run must not create the tree"
    );
    fs::remove_dir_all(&dir).ok();
}

fn flip_byte(path: &Path, off: usize) {
    let mut b = fs::read(path).unwrap();
    b[off] ^= 0x01;
    fs::write(path, &b).unwrap();
}

/// Run `inspect --verify` and return the JSON report if stdout carries one.
/// Since the fail-nonzero change, a failing check still prints the full
/// report and exits 1; only unparseable structure yields `None` — which is
/// itself a detection, so every caller asserts on the outcome either way.
fn verify_report(path: &Path, extra: &[&str]) -> Option<Value> {
    let out = xaea()
        .arg("inspect")
        .arg(path)
        .arg("--verify")
        .args(extra)
        .arg("--json")
        .output()
        .unwrap();
    serde_json::from_slice(&out.stdout).ok()
}

#[test]
fn tampering_is_detected() {
    let dir = tmpdir("tamper");
    let aea = fixture("archive.aea");
    let meta = inspect(&["--json"]);
    let off = sig_off(&aea);
    let rootmac_off = off + 128 + 32 + 32;
    let c1 = dir.join("t1.aea");

    // Baseline sanity for the copy+flip path itself.
    let base = verify_report(&aea, &["--no-checksums"]).expect("clean copy verifies");
    assert_eq!(check(&base, "root_mac_ok"), true);

    // 1) Signature field corrupted -> parseable report, content signature
    //    failed, header MACs intact. The signature field is zeroed out of the
    //    signed prefix and is not part of any MAC, so the header checks
    //    must all stay green.
    fs::copy(&aea, &c1).unwrap();
    flip_byte(&c1, off + 10);
    let v =
        verify_report(&c1, &["--no-checksums"]).expect("sig-field flip must still print a report");
    assert_eq!(check(&v, "content_signature_ok"), false, "sig byte flip");
    assert_eq!(
        check(&v, "signature_padded_ok"),
        true,
        "sig flip stays padded"
    );
    assert_eq!(
        check(&v, "root_mac_ok"),
        true,
        "sig flip must not touch root MAC"
    );
    assert_eq!(
        check(&v, "cluster_macs_ok"),
        true,
        "sig flip must not touch cluster MACs"
    );
    assert_eq!(
        check(&v, "segment_macs_ok"),
        true,
        "sig flip must not touch segment MACs"
    );

    // 2) Root MAC field corrupted -> reported false (the MAC is compared,
    //    not parsed). Since review #3, failing checks must also exit
    //    non-zero for CI use. The root MAC sits inside the signed prefix
    //    (the signature is computed over header + auth + sig-field-zeroed +
    //    ikm + mainsalt + rootmac + roothdr + chmac0), so the content
    //    signature fails too — the format gives no isolated root-MAC-only
    //    failure, and the report must show exactly that.
    fs::copy(&aea, &c1).unwrap();
    flip_byte(&c1, rootmac_off + 5);
    let v = verify_report(&c1, &["--no-checksums"]).expect("root MAC flip still reportable");
    assert_eq!(check(&v, "root_mac_ok"), false, "root MAC flip detected");
    assert_eq!(
        check(&v, "content_signature_ok"),
        false,
        "root MAC flip changes signed bytes: content signature must fail too"
    );
    let st = xaea()
        .arg("inspect")
        .arg(&c1)
        .arg("--verify")
        .arg("--no-checksums")
        .output()
        .unwrap();
    assert!(!st.status.success(), "failing checks exit non-zero");
    // extract refuses the same archive; --no-verify is the override hatch.
    let refused = xaea()
        .arg("extract")
        .arg(&c1)
        .arg(dir.join("refused"))
        .output()
        .unwrap();
    assert!(!refused.status.success(), "extract verifies by default");
    let forced = xaea()
        .arg("extract")
        .arg(&c1)
        .arg(dir.join("forced"))
        .arg("--no-verify")
        .output()
        .unwrap();
    assert!(
        forced.status.success(),
        "--no-verify extracts anyway: {}",
        String::from_utf8_lossy(&forced.stderr)
    );

    // 3) Last segment's payload byte flipped -> segment MAC and/or
    //    checksum must fail; a decode refusal counts too.
    fs::copy(&aea, &c1).unwrap();
    let len = fs::metadata(&c1).unwrap().len() as usize;
    flip_byte(&c1, len - 1);
    match verify_report(&c1, &[]) {
        None => {}
        Some(v) => {
            let mac_fail = check(&v, "segment_macs_ok") == &Value::Bool(false);
            let cks_total = meta["segments"].as_u64().unwrap();
            let cks_fail = check(&v, "checksums_ok").as_u64().unwrap_or(cks_total) < cks_total;
            assert!(mac_fail || cks_fail, "segment payload flip detected");
        }
    }
    fs::remove_dir_all(&dir).ok();
}

/// Walk the AEA1 cluster headers and return `(data_off, orig, comp)` for every
/// segment in payload order.
fn segment_layout(b: &[u8]) -> Vec<(usize, u32, u32)> {
    let auth_len = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
    let root_off = 12 + auth_len + 128 + 32 + 32 + 32;
    let root = &b[root_off..root_off + 0x30];
    let orig_total = u64::from_le_bytes(root[0..8].try_into().unwrap());
    let seg_size = u32::from_le_bytes(root[0x10..0x14].try_into().unwrap());
    let spc = u32::from_le_bytes(root[0x14..0x18].try_into().unwrap()) as usize;
    let total_segs = orig_total.div_ceil(u64::from(seg_size)).max(1) as usize;
    let seg_hdr_len = 8 + 32; // u32 orig, u32 comp, SHA-256 checksum
    let mut cur = root_off + 0x30 + 32; // past first cluster MAC
    let mut out = Vec::with_capacity(total_segs);
    while out.len() < total_segs {
        let n = spc.min(total_segs - out.len());
        let seghdrs_off = cur;
        cur += spc * seg_hdr_len + 32 + spc * 32; // headers + nextchmac + seghmacs
        for s in 0..n {
            let ho = seghdrs_off + s * seg_hdr_len;
            let orig = u32::from_le_bytes(b[ho..ho + 4].try_into().unwrap());
            let comp = u32::from_le_bytes(b[ho + 4..ho + 8].try_into().unwrap());
            out.push((cur, orig, comp));
            cur += comp as usize;
        }
    }
    out
}

#[test]
fn extract_rejects_tampered_segment_mac_compressed_and_stored() {
    let dir = tmpdir("segmac-inline");
    let aea = fixture("archive.aea");
    let bytes = fs::read(&aea).unwrap();
    let segs = segment_layout(&bytes);
    let comp_seg = segs
        .iter()
        .enumerate()
        .find(|(_, (_, orig, comp))| comp != orig)
        .expect("synthetic archive has compressed segments");
    let stored_seg = segs
        .iter()
        .enumerate()
        .find(|(_, (_, orig, comp))| comp == orig)
        .expect("synthetic archive has a stored (comp == orig) segment");

    for (label, (idx, &(off, _, _))) in [("compressed", comp_seg), ("stored", stored_seg)] {
        let tampered = dir.join(format!("{label}.aea"));
        fs::copy(&aea, &tampered).unwrap();
        flip_byte(&tampered, off);
        let run = xaea()
            .arg("extract")
            .arg(&tampered)
            .arg(dir.join(format!("out-{label}")))
            .output()
            .unwrap();
        assert!(
            !run.status.success(),
            "{label} segment {idx} flip must fail extract"
        );
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            stderr.contains("segment MAC mismatch"),
            "{label} segment {idx} should report inline segment MAC mismatch, got: {stderr}"
        );
    }
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn extract_into_populated_dir_ok_but_top_level_collision_aborts() {
    let dir = tmpdir("outpolicy");
    let archive = fixture("archive.aea");

    // A populated output dir is fine as long as the archive's top-level
    // entries ("T", "escaped" in the synthetic archive) are not in it.
    let busy = dir.join("busy");
    fs::create_dir_all(&busy).unwrap();
    fs::write(busy.join("occupant"), b"x").unwrap();
    let ok = xaea()
        .arg("extract")
        .arg(&archive)
        .arg(&busy)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "populated dir: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(busy.join("T/plain.txt").is_file());
    assert_eq!(fs::read(busy.join("occupant")).unwrap(), b"x");

    // Extracting again collides on "T": abort, touching nothing.
    let marker = busy.join("T/plain.txt");
    let before = fs::metadata(&marker).unwrap().modified().unwrap();
    let again = xaea()
        .arg("extract")
        .arg(&archive)
        .arg(&busy)
        .output()
        .unwrap();
    assert!(!again.status.success(), "collision must abort");
    let err = String::from_utf8_lossy(&again.stderr);
    assert!(err.contains("already exists"), "clear error: {err}");
    assert_eq!(fs::metadata(&marker).unwrap().modified().unwrap(), before);

    // A dangling symlink at the top-level name is a collision too.
    let dangling = dir.join("dangling");
    fs::create_dir_all(&dangling).unwrap();
    std::os::unix::fs::symlink("nowhere", dangling.join("T")).unwrap();
    let r = xaea()
        .arg("extract")
        .arg(&archive)
        .arg(&dangling)
        .output()
        .unwrap();
    assert!(!r.status.success(), "dangling symlink counts as existing");

    // Dry-run is a faithful preflight: it reports the same collision.
    let dry = xaea()
        .arg("extract")
        .arg(&archive)
        .arg(&busy)
        .arg("--dry-run")
        .output()
        .unwrap();
    assert!(!dry.status.success(), "dry-run reports the collision");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn extract_defaults_to_current_dir() {
    let dir = tmpdir("cwd");
    let cwd = dir.join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let run = xaea()
        .current_dir(&cwd)
        .arg("extract")
        .arg(fixture("archive.aea"))
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(cwd.join("T/plain.txt").is_file(), "extracted into cwd");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn evil_symlink_archives_are_refused_and_contained() {
    let dir = tmpdir("evil");
    for name in ["evil1.aea", "evil2.aea", "evil3.aea"] {
        let out = dir.join(format!("out-{name}"));
        let run = xaea()
            .arg("extract")
            .arg(fixture(name))
            .arg(&out)
            .output()
            .unwrap();
        assert!(
            !run.status.success(),
            "{name}: planted symlink chain must fail extraction: {}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
    // Nothing escaped into the directory containing the output trees:
    // evil1's target would have put PWNED beside `out-*`, evil2's a link
    // named `tmp`.
    assert!(!dir.join("PWNED").exists(), "tar link attack contained");
    assert!(!dir.join("tmp").exists(), "symlink-through-symlink refused");
    // The evil1 payload landed *inside* the tree as an ordinary file.
    assert!(
        dir.join("out-evil1.aea/app/up/PWNED").exists(),
        "write stayed inside the output root"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn decoders_produce_identical_trees() {
    let dir = tmpdir("decoders");
    let mut decoders = vec!["lzma-turbo"];
    if cfg!(target_os = "macos") {
        decoders.push("libcompression");
    }

    let mut trees = Vec::new();
    for &dec in &decoders {
        let v = inspect(&["--verify", "--json", "--decoder", dec]);
        assert_eq!(check(&v, "checksums_ok"), 7, "{dec}");
        assert_eq!(check(&v, "checksums_failed").as_array().unwrap().len(), 0);

        let out = dir.join(format!("out-{dec}"));
        let run = xaea()
            .arg("extract")
            .arg(fixture("archive.aea"))
            .arg(&out)
            .args(["--json", "--decoder", dec])
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "{dec}: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        let stats: Value = serde_json::from_slice(&run.stdout).unwrap();
        assert_eq!(stats["decoder"], dec);
        let mut kinds = HashMap::new();
        walk(&out, "", &mut kinds);
        let mut contents: Vec<_> = kinds
            .iter()
            .filter(|(_, k)| **k == 'F')
            .map(|(p, _)| (p.clone(), fs::read(out.join(p)).unwrap()))
            .collect();
        contents.sort();
        trees.push((kinds, contents));
    }
    for (dec, tree) in decoders.iter().zip(&trees).skip(1) {
        assert_eq!(&trees[0], tree, "{dec} produces the same tree");
    }
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn subcommand_shorthands_resolve_to_full_commands() {
    // Needs no archive: `--help` output is unique per subcommand.
    for (short, full, marker) in [("x", "extract", "--dry-run"), ("i", "inspect", "--verify")] {
        let a = xaea().args([short, "--help"]).output().unwrap();
        let b = xaea().args([full, "--help"]).output().unwrap();
        assert!(a.status.success(), "`xaea {short} --help` succeeds");
        let a = String::from_utf8_lossy(&a.stdout);
        let b = String::from_utf8_lossy(&b.stdout);
        assert!(a.contains(marker), "`{short}` shows {full}'s options");
        assert_eq!(a, b, "`xaea {short}` and `xaea {full}` print the same help");
    }
}
