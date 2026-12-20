//! `xaea extract`: unpack an archive's payload into a directory.

use super::{human, open_archive};
use crate::cli::ExtractArgs;
use crate::decmpfs::CompressAlgo;
use crate::envelope::Envelope;
use crate::exit::{Exit, WithExit, bail_exit};
use crate::extract;
use anyhow::Result;
use std::path::Path;
use std::time::Instant;

pub fn run(args: &ExtractArgs) -> Result<()> {
    args.decoder.check_available().with_exit(Exit::Usage)?;
    let out = args.out_dir.as_path();
    if out == Path::new("-") {
        bail_exit!(
            Exit::Usage,
            "`-` names standard input, which is not an output directory"
        );
    }
    let t0 = Instant::now();
    #[cfg(target_os = "macos")]
    let sources = extract::sources::resolve(&args.dedup_from, out).with_exit(Exit::Extraction)?;
    // `archive.src` (for `-`, the spool) must outlive extract(), which
    // re-opens the path for its pread segment reads.
    let archive = open_archive(&args.file)?;
    let env = Envelope::parse(&archive.map).with_exit(Exit::Rejected)?;
    if env.profile.encrypted() {
        bail_exit!(
            Exit::Rejected,
            "profile {} is encrypted: extraction supports profile 0 only \
             (encrypted profiles are inspect-only; supply a passphrase/KEM key in a future version)",
            env.profile.id()
        );
    }
    // No up-front "dir must be empty" check any more: extracting into a
    // populated directory (the cwd, by default) is fine. Collisions with
    // the archive's own top-level entries are caught by the extractor
    // before it writes the first byte of the colliding entry.
    let cores = std::thread::available_parallelism()?.get();
    // Output I/O (it may create `out` to probe it), so it joins the other
    // output-side failures under code 6.
    let compress = extract::resolve_compress(
        out,
        args.compress_policy(),
        args.compress_algo,
        args.dry_run,
    )
    .with_exit(Exit::Extraction)?;
    let writers = args
        .writers
        .unwrap_or_else(|| default_writers(cores, compress.is_some()));
    let decoders = args
        .jobs
        .unwrap_or_else(|| default_workers(cores, args.dry_run, writers));
    let opts = extract::Opts {
        out: out.to_path_buf(),
        dry: args.dry_run,
        decoders,
        writers,
        readahead: args.readahead.unwrap_or_else(|| {
            let largest = env.segments().map(|s| s.orig as usize).max().unwrap_or(0);
            extract::default_readahead(extract::physical_ram(), largest, decoders)
        }),
        prealloc: args.prealloc,
        #[cfg(target_os = "macos")]
        dedup: sources.archive,
        #[cfg(target_os = "macos")]
        base: sources.dirs,
        verify: !args.no_verify,
        checksums: !args.no_verify && !args.no_checksums,
        decoder: args.decoder,
        compress,
    };
    let st = extract::extract(&env, &archive.src.path, &opts).with_exit(Exit::Extraction)?;
    let secs = t0.elapsed().as_secs_f64();
    let rate = st.bytes as f64 / secs / (1u64 << 20) as f64;
    if args.json {
        let mut summary = serde_json::json!({
            "out": out.display().to_string(),
            "dry_run": args.dry_run,
            "verified": opts.verify,
            "checksums": opts.checksums,
            "decoder": args.decoder.name(),
            "decoders": opts.decoders, "writers": opts.writers, "readahead": opts.readahead,
            "dirs": st.dirs, "files": st.files, "links": st.links,
            "bytes": st.bytes, "compressed": st.compressed,
            "compress_algo": st.compress_algo.map(CompressAlgo::name),
            "seconds": secs, "mib_per_s": rate,
        });
        if !args.dedup_from.is_empty() {
            summary["cloned"] = st.cloned.into();
        }
        println!("{summary}");
    } else {
        let algo_note = match st.compress_algo {
            Some(algo) => format!(", {}", algo.name()),
            None => String::new(),
        };
        let clone_note = if !args.dedup_from.is_empty() && !args.dry_run {
            format!(", {} cloned", st.cloned)
        } else {
            String::new()
        };
        println!(
            "{} {} dirs, {} files{clone_note}, {} links ({}) in {secs:.1}s ({rate:.0} MiB/s payload, {} workers, {} writers{algo_note})",
            if args.dry_run {
                "verified"
            } else {
                "extracted"
            },
            st.dirs,
            st.files,
            st.links,
            human(st.bytes),
            opts.decoders,
            opts.writers,
        );
    }
    Ok(())
}

/// Default unified worker pool size.
///
/// Real extraction uses `cores + 2` workers (sharing segment decoding,
/// LZBITMAP pre-encoding, and filesystem writes dynamically) so APFS
/// kernel-lock waits overlap with CPU work without scheduler thrashing.
/// `--dry-run` performs pure CPU decode/parse with no I/O, so `cores` matches
/// hardware concurrency cleanly.
fn default_workers(cores: usize, dry: bool, writers: usize) -> usize {
    if dry {
        cores.max(2)
    } else {
        (cores + 2).max(writers + 2)
    }
}

/// Default concurrent filesystem writer / APFS I/O gate cap.
///
/// With compression pre-encoded outside the I/O gate, APFS metadata syscalls
/// peak at 4–6 concurrent threads across Apple Silicon (4 on 8–10c, 5 on 14c,
/// 6 on 16c+); higher concurrency increases kernel lock contention.
fn default_writers(cores: usize, compress: bool) -> usize {
    if compress {
        (cores / 3 + 1).clamp(4, 6)
    } else {
        6
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_concurrency_scales_with_mode_and_cores() {
        assert_eq!(default_writers(16, true), 6);
        assert_eq!(default_writers(14, true), 5);
        assert_eq!(default_writers(10, true), 4);
        assert_eq!(default_writers(8, true), 4);
        assert_eq!(default_writers(16, false), 6);
        assert_eq!(default_workers(16, false, 6), 18);
        assert_eq!(default_workers(14, false, 5), 16);
        assert_eq!(default_workers(14, true, 6), 14);
        assert_eq!(default_workers(1, true, 6), 2);
        assert_eq!(default_workers(2, false, 6), 8);
    }
}
