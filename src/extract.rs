//! Parallel extraction of the AA01 payload.
//!
//! Workers share segment decoding, file compression and filesystem work.
//! The parser consumes verified segments in order, turns records into queued
//! tasks and streams multi-piece files to a single writer. Small files can
//! be copied out of their segments into compact batches for later writes.
//! Parent directories are created on demand if the first open fails with
//! ENOENT. Each file's pieces reach its writer in record order.
//!
//! * **Symlinks and non-default directory modes run as a final pass** after
//!   all stream-phase workers have joined (bsdtar/unxip policy). While records
//!   stream, no archive-created symlink exists yet, so no file write can be
//!   redirected through one; within the final pass, a symlink whose path
//!   traverses an earlier archive symlink is refused (classic tar link
//!   attack, review #1), and directory modes are applied last so a hostile
//!   0555 dir cannot block its own subtree (review #8). That guard reads
//!   only the record list, never the tree, so on a list with no link nested
//!   under another link it is evaluated for every record up front, on one
//!   thread, before the first link exists, and the `symlink(2)` calls then
//!   fan out over `--writers` scoped helpers (link creation is APFS-serialised
//!   metadata work and stops scaling past ~8 threads).
//!
//! With `--verify` (the default) extraction refuses archives whose root/
//! cluster/segment MACs, content signature, certificate chain policy, or
//! per-segment SHA-256 checksums fail; both per-segment MACs (over the stored
//! bytes, before decoding) and per-segment SHA-256 checksums (over the
//! decoded bytes) run inline in the decoder threads so no unverified segment
//! reaches the parser or filesystem. `--no-checksums` skips only the decoded
//! SHA-256 pass while keeping all signature/chain/MAC checks; `--no-verify`
//! skips all of it.
//!
//! Memory: the read-ahead limit bounds in-flight decoded segments. Tasks
//! can pin segments after parsing, except for deferred files, which own
//! compact copies budgeted separately from the regular queue (up to
//! 128 MiB for payloads, paths and file entries plus allocation overhead
//! and a bounded index of path fingerprints).
//!
//! Status: on macOS the tool answers `SIGINFO` (Ctrl-T) by printing a
//! one-line progress report, like `dd` and friends; on Linux, which has no
//! SIGINFO, the same report is available via `SIGUSR1`.

pub(crate) mod decode;
#[cfg(target_os = "macos")]
mod dedup;
mod links;
pub(crate) mod paths;
mod pool;
mod root;
mod sink;
mod status;
mod writer;

use crate::aa::Stream;
use crate::decmpfs::{self, CompressAlgo};
use crate::envelope::{Checksum, Envelope};
use crate::kdf::{self, Key};
use crate::prof::{self, C, K};
use crate::xz::{SegBuf, XzDecoder};
use anyhow::{Context, Result, ensure};
use decode::{SegInfo, decode_segment};
use links::{LINK_PAR_MIN, link_pass, links_are_independent};
use pool::{IoGate, Job, PoolConfig, SharedPool};
use root::RootDir;
use sink::DispatchSink;
use status::Progress;
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};
use writer::Writer;

#[derive(Debug, Default)]
pub struct Stats {
    pub dirs: u64,
    pub files: u64,
    /// Files stored as independent copy-on-write clones.
    pub cloned: u64,
    pub links: u64,
    pub bytes: u64,
    /// Files were written with transparent compression (`--compress` and a
    /// volume that supports it).
    pub compressed: bool,
    /// APFS compression algorithm actually used (after probing), if any.
    pub compress_algo: Option<CompressAlgo>,
}

/// Upper bound for the default `--readahead` (decoded segments buffered
/// between the decoders and the parser). The old default was `decoders + 4`,
/// which kept decoders from running ahead during the file-heavy,
/// writer-bound first half of an Xcode archive; a deeper window lets them
/// bank the large-file tail instead. Full extract, Xcode 27.3 b2: at 160, M3
/// Max 9.0 → 8.2 s (−9%, peak RSS 3.2 → 5.3 GiB); M4 Max 6.55 → 6.10 s (−7%,
/// 3.2 → 4.8 GiB). Beyond ~160 the M4 gains nothing and the M3 only slowly
/// (640: 7.9 s, 6.3 GiB) at a steep memory price.
pub const MAX_READAHEAD: usize = 160;

/// Default `--readahead`: as deep as [`MAX_READAHEAD`], but never more than
/// 1/8 of physical RAM worth of segments, and never below the old
/// `decoders + 4`. With unknown RAM, stay at that floor. On a 16 GB Mac this
/// is 128 segments (2 GiB of buffers); from 32 GB up it is the full 160.
pub fn default_readahead(ram: Option<u64>, seg_bytes: usize, decoders: usize) -> usize {
    let floor = decoders + 4;
    let Some(ram) = ram else { return floor };
    let fit = ((ram / 8) / seg_bytes.max(1) as u64) as usize;
    fit.min(MAX_READAHEAD).max(floor)
}

/// Physical memory in bytes, if the platform tells us.
pub fn physical_ram() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut v: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        // SAFETY: `v`/`len` describe a valid u64 out-buffer for hw.memsize.
        let rc = unsafe {
            libc::sysctlbyname(
                c"hw.memsize".as_ptr(),
                (&raw mut v).cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && v > 0).then_some(v)
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: sysconf has no preconditions.
        let (pages, size) = unsafe {
            (
                libc::sysconf(libc::_SC_PHYS_PAGES),
                libc::sysconf(libc::_SC_PAGESIZE),
            )
        };
        (pages > 0 && size > 0).then(|| pages as u64 * size as u64)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Performance cores sharing one L2 cache (`hw.perflevel0.cpusperl2` on
/// Apple Silicon), if the platform reports it.
///
/// APFS metadata throughput scales cleanly inside one P-core L2 cluster and
/// drops once concurrent writers span two L2 clusters.
pub fn perf_cluster_cores() -> Option<usize> {
    #[cfg(target_os = "macos")]
    {
        let mut v: i32 = 0;
        let mut len = std::mem::size_of::<i32>();
        // SAFETY: `v`/`len` describe a valid i32 out-buffer for sysctlbyname.
        let rc = unsafe {
            libc::sysctlbyname(
                c"hw.perflevel0.cpusperl2".as_ptr(),
                (&raw mut v).cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && v > 0).then_some(v as usize)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

pub struct Opts {
    pub out: PathBuf,
    pub dry: bool,
    pub decoders: usize,
    pub writers: usize,
    /// Capacity of the decoder→parser result channel, in segments.
    pub readahead: usize,
    /// Reserve each file's full length (fcntl/posix_fallocate) before the
    /// first write so APFS doesn't grow extents mid-blob.
    pub prealloc: bool,
    #[cfg(target_os = "macos")]
    pub dedup: bool,
    /// Enforce MACs and signature/chain policy (default on; `--no-verify`
    /// clears).
    pub verify: bool,
    /// Enforce per-segment SHA-256 checksums over decoded bytes when
    /// `verify` is enabled (default on; `--no-checksums` or `--no-verify`
    /// clears).
    pub checksums: bool,
    /// LZMA implementation for segment decoding.
    pub decoder: XzDecoder,
    /// Store files with transparent APFS compression (`decmpfs`) using this
    /// algorithm. Already resolved against the output volume by
    /// [`resolve_compress`].
    pub compress: Option<CompressAlgo>,
}

/// Whether to store files compressed. Either way, a volume that can't hold
/// compressed files (see [`decmpfs::probe`]) gets plain files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compress {
    Off,
    /// The macOS default: fall back silently.
    Auto,
    /// Asked for explicitly (`--compress`): warn when falling back.
    On,
}

/// Decide whether and how this run compresses. One probe up front decides for
/// the whole run: a volume either stores compressed files or it doesn't
/// (FAT/exFAT, most network shares, Linux), and an older macOS kernel may not
/// support a newer algorithm like `lz4` (in which case we fall back to
/// `lzbitmap`). Only warn on a codec fallback if the user requested a
/// specific algorithm. Creates `out` when it has to probe it.
pub fn resolve_compress(
    out: &Path,
    want: Compress,
    requested: Option<CompressAlgo>,
    dry: bool,
) -> Result<Option<CompressAlgo>> {
    if want == Compress::Off || dry {
        return Ok(None);
    }
    std::fs::create_dir_all(out).with_context(|| format!("mkdir {}", out.display()))?;
    let algo = requested.unwrap_or_default();
    match decmpfs::probe(out, algo) {
        Ok(()) => Ok(Some(algo)),
        Err(e) => {
            if algo != CompressAlgo::Lzbitmap && decmpfs::probe(out, CompressAlgo::Lzbitmap).is_ok()
            {
                if requested.is_some() {
                    eprintln!(
                        "warning: {} does not support {} compression ({e:#}); falling back to lzbitmap",
                        out.display(),
                        algo.name()
                    );
                }
                return Ok(Some(CompressAlgo::Lzbitmap));
            }
            if want == Compress::On {
                eprintln!(
                    "warning: writing uncompressed files: {} can't hold compressed files ({e:#})",
                    out.display()
                );
            }
            Ok(None)
        }
    }
}

/// Enforce every structural guarantee that does not need a full file pass,
/// before touching the filesystem (review #2): signature + chain policy,
/// then the root/cluster header MACs — microseconds next to decoding.
/// Returns the main key so the caller can derive cluster/segment keys and
/// verify each segment's MAC inline in the decoder threads.
pub(crate) fn verify_upfront(env: &Envelope) -> Result<Key> {
    let chain = env
        .certificate_chain()
        .context("no certificate-chain auth pair")?;
    let auth = crate::sigverify::verify_all(
        chain,
        crate::sigverify::APPLE_ROOTS,
        env.signature(),
        &env.signed_prefix(),
    )
    .context("signature/chain verification")?;
    ensure!(auth.content_sig_ok, "content signature does not verify");
    ensure!(auth.sig_padded_ok, "signature field has non-zero padding");
    ensure!(auth.chain_all_ok, "certificate chain link failed to verify");
    ensure!(auth.ca_ok, "chain contains an issuer without CA:true");
    ensure!(
        auth.valid_now,
        "chain contains an out-of-validity certificate"
    );
    if !auth.trusted_root {
        eprintln!(
            "warning: signer does not chain to the vendored Apple root — content \
             integrity is verified, but Apple distribution trust is NOT established"
        );
    }
    let main = env.main_key(auth.certs[0].point());
    let macs = env.verify_header_macs(&main);
    ensure!(macs.root_ok, "root header MAC mismatch");
    ensure!(macs.clusters_ok, "cluster header MAC mismatch");
    Ok(main)
}

pub fn extract(env: &Envelope, src: &Path, opts: &Opts) -> Result<Stats> {
    // Cheap upfront checks (signature, chain policy, header MACs); per-segment
    // MACs (over stored bytes) and SHA-256 checksums (over decoded bytes) both
    // run inline in the decoder threads so every segment is verified before
    // its bytes reach the parser or filesystem.
    let main = if opts.verify {
        if opts.checksums {
            anyhow::ensure!(
                env.root.checksum == Checksum::Sha256,
                "extract verification enforces SHA-256 segment checksums; this archive \
                 declares {} — use --no-checksums or --no-verify to extract anyway",
                env.root.checksum
            );
        }
        Some(verify_upfront(env)?)
    } else {
        None
    };
    let ckeys: Option<Arc<[Key]>> = main.map(|k| {
        (0..env.clusters.len() as u32)
            .map(|i| kdf::cluster_key(&k, i))
            .collect()
    });
    extract_body(env, src, opts, ckeys.as_ref())
}

fn extract_body(
    env: &Envelope,
    src: &Path,
    opts: &Opts,
    ckeys: Option<&Arc<[Key]>>,
) -> Result<Stats> {
    let root_dir = if opts.dry {
        None
    } else {
        std::fs::create_dir_all(&opts.out)
            .with_context(|| format!("mkdir {}", opts.out.display()))?;
        Some(Arc::new(RootDir::open(&opts.out)?))
    };
    let compress_algo = if opts.dry { None } else { opts.compress };
    let compress = compress_algo.is_some();
    let spc = env.root.segments_per_cluster;
    let segs: Arc<[SegInfo]> = env
        .segments()
        .map(|s| SegInfo::new(&s, spc, opts.verify, opts.verify && opts.checksums))
        .collect();
    let nseg = segs.len();
    let fh = Arc::new(File::open(src).with_context(|| format!("open {}", src.display()))?);
    let prog = Arc::new(Progress::new());
    status::install_signal();

    let (umask, dir_default) = writer::create_defaults();
    let nworkers = if opts.dry {
        opts.decoders.max(1)
    } else {
        opts.decoders.max(2)
    };
    let io_cap = if opts.dry {
        0
    } else {
        opts.writers.max(1).min(nworkers)
    };
    let max_writers = if opts.dry {
        0
    } else if compress {
        // Full batch pre-encoding runs outside `IoGate`, so every worker can
        // pop and compress batches concurrently while `io_gate` bounds APFS
        // metadata syscalls to `io_cap`.
        nworkers
    } else {
        io_cap
    };
    let overflow_writers = if opts.dry {
        0
    } else if compress {
        nworkers
    } else {
        max_writers
    };
    let io_gate =
        (!opts.dry && compress && io_cap < nworkers).then(|| Arc::new(IoGate::new(io_cap)));
    let readahead = opts.readahead.max(1);
    const BATCH_MAX: usize = 32;
    const BATCH_BYTES: usize = 256 << 10;
    const MAX_QUEUED_ITEMS: usize = 2048;
    const MAX_QUEUED_BYTES: usize = 256 << 20;
    let low_water = 4.min(readahead);

    let seg_weights: Vec<u32> = segs.iter().map(SegInfo::decode_weight).collect();
    let tail_window = if opts.dry {
        readahead
    } else {
        readahead.min(nworkers)
    };
    let window = (readahead as u64).saturating_mul(u64::from(env.root.segment_size));
    let pool = Arc::new(SharedPool::new(
        PoolConfig {
            nseg,
            readahead,
            tail_window,
            low_water,
            max_writers,
            overflow_writers,
            // Scale the deferral budget down with both archive size and
            // read-ahead. Only compressed runs with an I/O gate use it.
            defer_budget: (window / 16)
                .min(env.root.original_size / 64)
                .min(128 << 20) as usize,
            max_queued_items: MAX_QUEUED_ITEMS,
            max_queued_bytes: MAX_QUEUED_BYTES,
            batch_max: BATCH_MAX,
            batch_bytes: BATCH_BYTES,
        },
        io_gate.clone(),
        &seg_weights,
    ));

    // Unbounded decoded-segment result channel (strictly bounded in flight by
    // `pool`'s `seg_in_flight < readahead` gate before a worker claims a segment,
    // so workers NEVER block on `dtx.send`).
    let (dtx, drx) = channel::<Result<(usize, SegBuf)>>();
    let decoder = opts.decoder;
    // Bound the compression cache by both archive size and read-ahead so
    // small archives and memory-constrained runs keep a small working set.
    let cache = compress_algo.map(|algo| {
        Arc::new(decmpfs::ChunkCache::new(
            algo,
            (window / 8).min(env.root.original_size / 32),
        ))
    });
    #[cfg(target_os = "macos")]
    let dedup = if opts.dedup && !opts.dry {
        dedup::Index::new(&opts.out).map(Arc::new)
    } else {
        None
    };
    let mut workers = Vec::with_capacity(nworkers);
    for _ in 0..nworkers {
        let (pool, fh, segs, ckeys, dtx, root_dir, io_gate) = (
            pool.clone(),
            fh.clone(),
            segs.clone(),
            ckeys.cloned(),
            dtx.clone(),
            root_dir.clone(),
            io_gate.clone(),
        );
        let cache = cache.clone();
        #[cfg(target_os = "macos")]
        let dedup = dedup.clone();
        workers.push(thread::spawn(move || -> Result<u64> {
            let mut scratch = Vec::new();
            let mut writer = root_dir.map(|root| {
                #[allow(unused_mut, reason = "dedup is macOS-only")]
                let mut w = Writer::new(root, umask, cache.map(decmpfs::Encoder::with_cache));
                #[cfg(target_os = "macos")]
                if let Some(index) = dedup {
                    w.dedup = Some(dedup::Worker::new(index));
                }
                w
            });
            let mut batch_buf = Vec::with_capacity(BATCH_MAX);
            loop {
                match pool.take_job(batch_buf) {
                    Job::Done => break,
                    Job::Decode(i) => {
                        if let Some(w) = writer.as_mut() {
                            w.clear_dir_cache();
                        }
                        let sg = &segs[i];
                        let r = decode_segment(&fh, sg, i, decoder, ckeys.as_deref(), &mut scratch)
                            .map(|b| (i, b))
                            .with_context(|| format!("decode segment {i}"));
                        prof::count(K::Segs, 1);
                        pool.finish_decode();
                        if dtx.send(r).is_err() {
                            pool.abort();
                            break;
                        }
                        batch_buf = Vec::new();
                    }
                    Job::Stream(stask) => {
                        let res = writer
                            .as_mut()
                            .expect("writer present in non-dry run")
                            .run_stream(stask, io_gate.as_deref(), &pool);
                        pool.finish_write();
                        if let Err(e) = res {
                            pool.abort();
                            return Err(e);
                        }
                        batch_buf = Vec::new();
                    }
                    Job::Batch(b) => {
                        let res = writer
                            .as_mut()
                            .expect("writer present in non-dry run")
                            .run_batch(&b, io_gate.as_deref(), &pool);
                        pool.finish_write();
                        if let Err(e) = res {
                            pool.abort();
                            return Err(e);
                        }
                        batch_buf = b;
                    }
                }
            }
            Ok(writer.map_or(0, |w| w.refused))
        }));
    }
    drop(dtx);
    drop(cache);

    let _timeline = {
        let p = prog.clone();
        prof::timeline(prog.started, move || p.seg_done.load(Relaxed))
    };
    let mut sink = DispatchSink::new(
        opts,
        root_dir.clone(),
        compress_algo,
        dir_default,
        pool.clone(),
        prog.clone(),
    );
    let mut stream = Stream::new(&mut sink);

    // Reorder decoded segments into strict payload order and parse.
    let parse_res: Result<()> = (|| {
        let mut pending: HashMap<usize, SegBuf> = HashMap::new();
        let mut expect = 0usize;
        while expect < nseg {
            let (i, buf) = prof::time(C::PRecv, || {
                loop {
                    match drx.recv_timeout(Duration::from_millis(20)) {
                        Ok(msg) => break Ok(msg),
                        Err(RecvTimeoutError::Timeout) => {
                            if pool.is_aborted() {
                                break Err(anyhow::anyhow!("extraction aborted"));
                            }
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            break Err(anyhow::anyhow!("decoder thread died"));
                        }
                    }
                }
            })??;
            if i == expect {
                prof::time(C::PFeed, || stream.feed(&buf))?;
                pool.segment_consumed();
                expect += 1;
                while let Some(b) = pending.remove(&expect) {
                    prof::time(C::PFeed, || stream.feed(&b))?;
                    pool.segment_consumed();
                    expect += 1;
                }
                prog.seg_done.store(expect, Relaxed);
                status::maybe_print(&prog, nseg);
            } else {
                pending.insert(i, buf);
            }
        }
        stream.finish()?;
        Ok(())
    })();
    drop(stream);
    let parser_done = prog.started.elapsed().as_secs_f64();
    let parse_res = parse_res.and_then(|()| sink.close_cur());
    if parse_res.is_err() {
        // Order matters: `sink.abort` closes the in-flight stream channel, and a
        // writer that sees that before the abort flag finalizes the partial file
        // and reports "incomplete" in place of the real error.
        pool.abort();
        sink.abort();
    } else {
        pool.close_work();
    }
    drop(drx);

    // While all workers drain the remaining stream-phase work, run
    // link-independence analysis concurrently on this thread!
    let t_flush = Instant::now();
    let links = std::mem::take(&mut sink.links);
    let dir_modes = std::mem::take(&mut sink.dir_modes);
    let independent = !opts.dry
        && parse_res.is_ok()
        && links.len() >= LINK_PAR_MIN
        && opts.writers > 1
        && links_are_independent(&links);

    let mut first_err: Option<anyhow::Error> = None;
    let mut refused = 0;
    for h in workers {
        let r = h
            .join()
            .map_err(|_| anyhow::anyhow!("worker thread panicked"))?;
        match r {
            Ok(n) => refused += n,
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    if !opts.dry {
        prof::add_since(C::WFlush, t_flush);
    }

    // Final pass: symlinks (after every stream-phase write is closed and joined),
    // then deferred non-default directory modes.
    let mut tail_res: Result<()> = Ok(());
    if let Some(ref root) = root_dir
        && first_err.is_none()
        && parse_res.is_ok()
    {
        tail_res = prof::time(C::WLink, || {
            link_pass(root, &links, opts.writers.max(1), independent)
        })
        .and_then(|()| {
            prof::time(C::WDirmode, || {
                let mut buf = Vec::with_capacity(256);
                for (path, mode) in dir_modes {
                    root.set_dir_mode(&path, mode, &mut buf)?;
                }
                Ok(())
            })
        });
    }

    let st = Stats {
        #[cfg(target_os = "macos")]
        cloned: dedup.map_or(0, |index| index.cloned.load(Relaxed)),
        ..sink.into_stats()
    };
    if std::env::var_os("XAEA_STATS").is_some() {
        let total = prog.started.elapsed().as_secs_f64();
        eprintln!(
            "[stats] parse+dispatch done at {parser_done:.1}s; writer drain +{:.1}s; total {total:.1}s",
            total - parser_done
        );
        prof::report();
    }
    status::maybe_print(&prog, nseg);
    if compress && refused > 0 {
        eprintln!(
            "warning: the volume refused compression for {refused} files; they were written uncompressed"
        );
    }
    if let Some(e) = first_err {
        return Err(e);
    }
    parse_res?;
    tail_res.map(|()| st)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readahead_scales_with_ram() {
        const GIB: u64 = 1 << 30;
        let seg = 16 << 20;
        // 8 GB -> 64, 16 GB -> 128, 32 GB and up -> the 160 cap.
        assert_eq!(default_readahead(Some(8 * GIB), seg, 15), 64);
        assert_eq!(default_readahead(Some(16 * GIB), seg, 15), 128);
        assert_eq!(default_readahead(Some(32 * GIB), seg, 15), 160);
        assert_eq!(default_readahead(Some(128 * GIB), seg, 15), 160);
        // Never below the old decoders + 4, whatever the RAM says.
        assert_eq!(default_readahead(Some(GIB), seg, 15), 19);
        assert_eq!(default_readahead(None, seg, 15), 19);
        // Absurdly many decoders must not panic the clamp.
        assert_eq!(default_readahead(Some(128 * GIB), seg, 400), 404);
        assert_eq!(default_readahead(Some(8 * GIB), 0, 2), 160);
    }
}
