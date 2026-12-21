# Performance notes — why `xaea` is as fast as it is

This is the measured history behind the numbers in the README: which
architecture decisions buy the speed, what the instrumentation showed,
which tempting optimizations were tried and **rejected**, and how to
re-measure. Read this before "optimizing" anything — several obvious
ideas are already in the code, and several others were proven useless or
harmful on APFS.

## Benchmarks before mixed compression

Measured 2026-12-09 on `origin/main` at rev `a29c8b8` (post-PRs #141, #142,
#145, #146) using `hyperfine 2.0.0` (`-N`, 1 warmup + 5 timed runs per variant,
warm cache, `caffeinate -i`, 1 s settle after each `rm -rf`).

Fixture: `fixtures/Xcode_27.3_Release_Candidate.aea` — 2.02 GiB compressed
(2,171,974,954 B) → 9.72 GiB file payload / 9.75 GiB AA01 stream
(10,466,523,582 B, 624 segments / 3 clusters), 167,552 entries
(30,087 dirs / 126,208 files / 11,257 links).

### MacBook Pro M4 Max (16c: 12P + 4E / 128 GB, APFS)

| variant | wall (mean ± σ) | min | CPU | peak RSS | MiB/s (stream) | on disk (`du`) | vs `archiveutil` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `xaea --compress-algo=lzbitmap` *(full verify)* | **6.70 ± 0.04 s** | 6.67 s | 91.7 s | 2.75 GiB | 1,489 | 3.86 GiB | **5.7×** |
| `xaea --no-checksums` | 6.54 ± 0.03 s | 6.51 s | 88.7 s | 3.05 GiB | 1,525 | 3.86 GiB | 5.8× |
| `xaea --compress-algo=lz4` | 5.57 ± 0.07 s | 5.51 s | 74.5 s | 2.69 GiB | 1,792 | 4.64 GiB | 6.8× |
| `xaea --compress-algo=lz4 --no-checksums` | **5.40 ± 0.04 s** | 5.34 s | 71.4 s | 3.04 GiB | 1,850 | 4.64 GiB | **7.1×** |
| `xaea --compress-algo=lzfse` | 9.98 ± 0.09 s | 9.83 s | 137.7 s | 2.60 GiB | 1,000 | 3.59 GiB | 3.8× |
| `xaea --no-compress` | 4.79 ± 0.05 s | 4.74 s | 63.2 s | 2.03 GiB | 2,084 | 10.00 GiB | 8.0× |
| `xaea --no-compress --no-checksums` | 4.50 ± 0.01 s | 4.49 s | 59.1 s | 2.24 GiB | 2,218 | 10.00 GiB | 8.5× |
| Apple `archiveutil extractXcodeAEA` | 38.14 ± 0.08 s | 38.07 s | — | — | 262 | 3.90 GiB | 1.0× |
| `xaea --dry-run` *(decode + parse + verify)* | 3.52 ± 0.06 s | 3.43 s | 53.9 s | 1.15 GiB | 2,836 | — | — |
| `xaea --dry-run --no-checksums` | 3.37 ± 0.01 s | 3.36 s | 51.2 s | 1.21 GiB | 2,961 | — | — |

### Mac mini M4 Pro (14c: 10P + 4E / 64 GB, APFS)

| variant | wall (mean ± σ) | min | CPU | peak RSS | MiB/s (stream) | on disk (`du`) | vs `archiveutil` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `xaea --compress-algo=lzbitmap` *(full verify)* | **8.44 ± 0.08 s** | 8.36 s | 95.8 s | 3.11 GiB | 1,183 | 3.86 GiB | **4.3×** |
| `xaea --no-checksums` | 8.22 ± 0.05 s | 8.14 s | 91.9 s | 3.13 GiB | 1,214 | 3.86 GiB | 4.5× |
| `xaea --compress-algo=lz4` | 6.97 ± 0.04 s | 6.92 s | 77.7 s | 3.24 GiB | 1,431 | 4.64 GiB | 5.3× |
| `xaea --compress-algo=lz4 --no-checksums` | **6.76 ± 0.05 s** | 6.70 s | 74.1 s | 3.28 GiB | 1,476 | 4.64 GiB | **5.4×** |
| `xaea --compress-algo=lzfse` | 11.64 ± 0.09 s | 11.48 s | 139.0 s | 3.07 GiB | 858 | 3.59 GiB | 3.1× |
| `xaea --no-compress` | 5.98 ± 0.03 s | 5.95 s | 66.7 s | 2.05 GiB | 1,669 | 10.00 GiB | 6.1× |
| `xaea --no-compress --no-checksums` | 5.71 ± 0.03 s | 5.66 s | 62.8 s | 2.26 GiB | 1,747 | 10.00 GiB | 6.4× |
| Apple `archiveutil extractXcodeAEA` | 36.61 ± 0.10 s | 36.50 s | — | — | 273 | 3.90 GiB | 1.0× |
| `xaea --dry-run` *(decode + parse + verify)* | 4.03 ± 0.02 s | 4.01 s | 53.9 s | 1.02 GiB | 2,478 | — | — |
| `xaea --dry-run --no-checksums` | 3.87 ± 0.09 s | 3.79 s | 50.6 s | 1.05 GiB | 2,582 | — | — |

Exact `du -sk` footprints (identical across both machines):
`lzbitmap` `4,047,008 KiB` (3.86 GiB), `lz4` `4,870,588 KiB` (4.64 GiB, +20.3% vs
`lzbitmap`, −53.6% vs `--no-compress`), `lzfse` `3,761,452 KiB` (3.59 GiB, −7.1%
vs `lzbitmap`), `--no-compress` `10,482,328 KiB` (10.00 GiB), and `archiveutil`
`4,085,556 KiB` (3.90 GiB).

## Baseline numbers (historical, v0.1.0 era)

Fixture: `fixtures/Xcode_27.3_beta_2.aea` — 2.03 GiB compressed →
9.71 GiB payload (624 segments / 3 clusters), 167,541 entries
(30,082 dirs / 126,205 files / 11,254 links).

Machine: M3 Max (16c / 128 GB), NVMe, APFS. Methodology: one tool at a
time, warm cache (this matters — all tuning below was done warm, and the
CI perf workflow primes the page cache with a warmup run to match).

| tool | time |
|---|---|
| **xaea**, verification on (default) | **10.6 s** |
| **xaea** `--no-verify` | 9.0 s |
| xaea `--dry-run` (decode+parse, no writes — the CPU floor) | 6.6 s |
| unxip (same-version `.xip`, for scale) | 24.8 s |
| Apple `archiveutil extractXcodeAEA` | 40.0 s |

≈1,000+ MiB/s of payload written. These are M3 Max numbers; the shape of
the result (writer-bound, verification cheap) should transfer, the
absolute seconds will not.

**The xaea rows above are the v0.1.0-era baseline and predate two
changes**, so don't quote them as current: transparent APFS compression
became the macOS default (#48), and decoding got faster since. Re-measured
2026-11-21 on this same machine and fixture at rev `931933a`, verification
on throughout: **12.30 s** with compression on (the default today; ~3.9 GiB
on disk), **8.23 s** with `--no-compress` (the plain-file output these rows
actually describe), **4.90 s** `--dry-run`. The `--no-verify` row and the
third-party rows were not re-run.

## The one fact that explains the architecture

**The wall is filesystem-syscall serialization, not CPU and not write
throughput.**

`XAEA_STATS=1` on the first M3 pipeline showed the parse+dispatch thread
taking **13.0 s while the writer pool drained in +0.0 s**: writers were
starved, and the parser's own `mkdir`/`open`/`pwrite` calls were the
serialization point. Moving *every* filesystem syscall off the parser
thread onto writers took 13.0 s → 9.8 s on its own (commit `3c79fbb`).
The parser thread now issues zero syscalls.

This matches the independent community finding (Jon Shier / saagarjha,
Slack, M3 Ultra): Apple's tool contends with APFS at 32 threads and
~4 writer threads is near-optimal disk throughput for this workload. Our
grid search landed in the same place (6 writers *after* syscall offload
concentrated the work).

## The pipeline and what each stage buys

```
 D decoders ──sync_channel(nd+4)──▶ reorder+parse ──per-writer ordered──▶ W writers
 pread, out-of-order LZMA          zero-copy AA01, no syscalls           all fs syscalls
 inline SHA-256 when verifying                                           queue depth 32
```

- **Segments are independently LZMA-compressed**, so out-of-order
  decoding is free — no back-references between segments. D decoder
  threads (default cores−1) each `pread` their segment and produce
  `Arc<[u8]>`. **pread, not mmap**: the payload is read through a single
  `Arc<File>` with `read_at` because `Mmap` is `Send` but not `Sync`;
  concurrent `pread` also avoids any mmap-region sharing questions.
  (envelope.rs gives each `Segment` a `data_off` to make this work.)
- **Zero-copy end to end.** The AA01 parser (`aa.rs`) slices the decoded
  segment buffers in place — `Piece { buf: Arc<[u8]>, start, end }` —
  and file blobs are handed to writers as `Piece`s. A blob's bytes are
  copied exactly once: into the page cache at `pwrite`. Decoders write
  straight into that `Arc<[u8]>` (`envelope::segbuf_filled`, via
  `Arc::new_uninit_slice`). Until that change every segment was decoded
  into a `Vec` first, and `Arc::from(Box<[u8]>)` silently allocated a
  second 16 MiB buffer and copied the segment into it, because `Arc`
  keeps its refcounts in front of the data and cannot adopt the `Box`'s
  allocation (~1.1 ms per segment on x86-64, and two live buffers per
  decoder for a moment).
- **Reorder + parse thread** reassembles segment order (HashMap keyed on
  sequence + `next_expected` cursor), runs the object-stream parser, and
  *only* dispatches work. No syscalls here — that's the whole point (see
  the one-fact section).
- **Writer threads (default 6)** execute every syscall
  (`mkdir`/`open`/`chmod`/`symlink`/`pwrite`) fed by
  **per-writer ordered `sync_channel(32)`s**. A file's records all route
  to one writer by object sequence, so each writer does contiguous
  appends to one open file at a time (`Cur` tracks the current file) —
  no seeks, no locks, no global queue contention.
- **Final pass (symlinks + directory modes) behind a Flush barrier**
  costs ~0.7 s of drain. It stays in: it is what closes the
  symlink-attack class (no archive-planted link exists while data is
  being written). Safety was traded for perf exactly once here, and it
  was worth it.

## Tuned defaults (do not change without re-running the grid)

| knob | default | measured rationale |
|---|---|---|
| workers `--jobs` | `cores + 2` (floor `writers + 2`), or `cores` (min 2) for `--dry-run` | PR #141 replaced the fixed decoder/writer split with a unified work-stealing pool sharing segment decoding, `decmpfs` pre-encoding, and filesystem writes; `cores + 2` overlaps APFS kernel-lock waits with CPU work without scheduler thrashing |
| APFS I/O slots `--writers` | `(cores / 3 + 1).clamp(4, 6)` when compressing (4 on 8–10c, 5 on 14c, 6 on 16c+), `6` when `--no-compress` | with compression pre-encoded *outside* the I/O gate (`IoGate`), APFS metadata syscalls peak at 4–6 concurrent threads across Apple Silicon; higher concurrency increases kernel lock contention |
| decoder channel `--readahead` | min(160, RAM/8 ÷ segment size), floor `jobs + 4` | was `nd + 4` (19), which stopped decoders running ahead during the writer-bound first half of the archive; 160 gives −9% (M3 Max) / −7% (M4 Max) wall for +1.5–2 GiB peak RSS, so it is capped to 1/8 of physical RAM (64 on 8 GB, 128 on 16 GB, 160 from 32 GB). Not yet measured under real memory pressure. See "Profiling build" below |
| shared work queue | 2,048 items / 256 MiB, directory-boundary batches (≤ 32 items / 256 KiB) | replaces the old per-writer `sync_channel(32)` queues, eliminating writer idle time alongside parser send-blocking and cutting `mkdir -p` fallback races (`1.59 s → 0.29 s`) |

*Historical note (pre-PR #141 split pool):* the paragraph below documents why the
earlier fixed decoder/writer pool had a machine- and mode-dependent `--jobs`
optimum; the unified work-stealing pool removed that split.

The `--jobs` optimum is machine- *and mode*-dependent. The cores−1
rationale above is M3 Max and no-compress-shaped; on the M4 Pro mini
(10P+4E) it is wrong for the compression path. Interleaved,
rotating-order, paired: with compression on, j10 beats cores−1 by
**0.46 ± 0.04 s** (n=15, 0/15 rounds against) and j14 by the same
margin, while cores−1 and j14 are indistinguishable; with
`--no-compress` the sign flips — cores−1 beats j10 by **0.35 ± 0.01 s**
(n=7, 7/7). Fewer decoders help when writers burn encode CPU and hurt
when they are I/O-blocked — that is the row's own rationale, restated
on a smaller chip. No default change: one number has to serve both
modes and the spread is ~4%. Beware sequential A/B here — `bench.py`
runs its variants sequentially, and an earlier sequential sweep's
"j14 recovers" (−0.26 s vs cores−1) did not survive interleaving.

Raw grid/A-B logs lived in `/tmp/bench_{grid,ab,g2,jobs}.log`
(transient; regenerate with `XAEA_STATS=1` runs before touching these
constants).

## Syscall diet: the ~137k `chmod`s that were never legal

`open(2)`/`mkdir(2)` already create entries with `mode & ~umask`. When a
record's requested mode equals that default (0644/0755 under the usual
umask), the follow-up `fchmod`/`chmod` is a no-op — and the parser can
skip issuing it. **~137k syscalls saved per Xcode tree, −1.2 s**, zero
observable difference; non-default modes always still get the call.
(README documents the semantics; this is the perf rationale.)

## Things tried and rejected — don't re-litigate

- **Extent preallocation** (`F_PREALLOCATE` fstore_t /
  `posix_fallocate`): implemented, measured **neutral-to-worse** on
  APFS/NVMe. Kept as opt-in `--prealloc`; default off. APFS didn't need
  the hint.
- **More writers**: before the syscall offload this actively hurt
  (APFS contention — same failure mode as Apple's tool at 32 threads).
- **Bigger writer queue is not free either**: 12 was too small, 32 won;
  it's a backpressure-vs-memory trade, not "more is better".
- **mmap for the archive**: ruled out for `Sync` reasons above; nobody
  has since shown pread being the bottleneck at these rates.
- **Pinning decode to performance cores** (M4 Pro mini, 10P+4E): the
  testable premise — E-core stragglers stalling the ordered pipeline —
  fails at the source. Per-segment decode times reproduce across runs
  (Spearman ρ = 0.997 over 622 full segments, median per-segment CV
  1.4%) with no bimodality (max interior gap ×1.02): the 4× ns/B
  spread is LZMA content, not core placement, and per-thread rankings
  shuffle between runs. Sizing the pool to the P-core count is a
  measured decode loss too — dry-run is monotonic to j14, the 4
  E-cores worth 1.06 s (17%) over j10. QoS pinning itself was never
  measured: it was gated on the straggler test firing, and the headers
  don't promise P/E exclusion anyway (QoS classes are throughput/energy
  requests; `THREAD_AFFINITY_POLICY` is an experimental L2 hint).

## Alternate LZMA decoder: Apple's libcompression (`--decoder`)

`--decoder libcompression` decodes segments with the OS's
`compression_decode_buffer(COMPRESSION_LZMA)` (LZMA2 in the same .xz
container). Opt-in: it is macOS only and its behaviour is not pinned by our
build. The comparison below is against vendored liblzma, the default at the
time.
Re-measured 2026-11-21 on the same M3 Max (16c / 128 GiB), same fixture,
rev `931933a` with vendored liblzma 5.8.x — `scripts/bench.sh`, 1 warmup
+ 7 timed runs per cell, interleaved, warm cache, load 3–6, nothing else
running. Four cells, because APFS compression (the macOS default since
#48) turns out to be a far bigger effect than the decoder and had to be
controlled for:

| cell | liblzma | libcompression | Δ |
|---|---|---|---|
| full extract, **compression on (the default)** | 12.303 ± 0.066 s | 12.337 ± 0.071 s | +0.3% |
| full extract, `--no-compress` | 8.227 ± 0.175 s | 8.126 ± 0.163 s | −1.2% |
| `--dry-run` — decode+parse, no writes (the CPU floor) | 4.902 ± 0.020 s | 4.647 ± 0.012 s | **−5.2%** |

Peak RSS was 5.74 / 5.66 GiB compressed, 5.33 / 5.24 raw, 3.15 / 3.06
dry-run — libcompression marginally lighter in every cell.

Those are run-to-run σ, not confidence intervals. What decides each
comparison is the standard error of the *difference* (σ/√7, pooled):
≈0.037 s compressed, ≈0.090 s raw, ≈0.009 s dry-run.

- **On the default path the decoders are indistinguishable.** The gap is
  0.034 s against a standard error of 0.037 s — a 95% interval of ±0.07 s.
  The "roughly 5% faster" (≈0.6 s) this section used to claim is excluded
  outright, not merely unproven.
- **`--no-compress` as well, at this sample size:** −0.101 s ± 0.18 s, so
  at most ~3% faster and consistent with zero.
- **At the CPU floor the difference is real and unmistakable:** −0.255 s
  against σ ≈ 0.016 s, roughly 29 standard errors. libcompression also
  retires ~5% fewer instructions in every cell (1.02 vs 1.07 T compressed,
  0.58 vs 0.64 T raw).

So the old table was half right, and the halves are worth separating. Its
`--dry-run` row (−5%, against xz 5.2.5) reproduces almost exactly five
major liblzma versions later: Apple's decoder genuinely is ~5% cheaper per
byte, and the old `-j 2` isolation row (31.0 vs 28.7 s, −8%) was pointing
at the same real thing. What does not survive is reading that as a
full-extract win — the old −4.7% / −5.8% full-extract rows are gone. A
full extract is writer-bound ("The one fact that explains the
architecture"), so a 5% cut in decode effort lands entirely inside slack
the writers never asked the decoders to use. The advantage is real and
invisible at the same time, which is as clean a confirmation of the
architecture model as anyone could want: **CPU saved on a stage that is
not the bottleneck buys nothing.**

Practical reading: `--decoder` is not a speed lever. Choose it for
provenance — the OS library instead of the vendored one — not for time.
The lever on this machine is `--no-compress`, worth 4.1 s, a third of the
default run.

The earlier comparison also noted that vendored liblzma 5.8.x decoded a
16 MiB segment ~23% faster than 5.2.5 in a microbenchmark on x86-64 only,
with no difference on Apple Silicon — see "What the xz upgrade does (and
doesn't) buy" below. That asymmetry is consistent with the dry-run row
above barely moving (5.40–5.80 s then, 4.90 s now, across a period that
also included the syscall offload).

Two implementation details matter:

- **Exact-size output buffer.** A first cut reserved `orig + 1` bytes to
  detect over-long streams (`compression_decode_buffer` truncates
  silently). The capacity ≠ length mismatch made `into_boxed_slice`
  realloc+copy each 16 MiB segment and peak RSS went 0.2 → 1.1 GiB at
  `-j 2`. With an exact buffer it matches liblzma. (Both decoders now
  write directly into the exact-size shared segment buffer.) Over-long or
  corrupt streams are still caught by the per-segment SHA-256 when
  verifying (the default); with `--no-verify` only the size is checked.
- **Per-thread scratch buffer** (`compression_decode_scratch_buffer_size`)
  instead of letting libcompression allocate one per call.

## The default LZMA decoder: lzma-turbo

Default since 2026-11-24 (replacing liblzma, still available as
`--decoder liblzma`), on the measurements below. x86-64 and Linux speed have
not been measured here.

[lzma-turbo](https://crates.io/crates/lzma-turbo) 0.12.1 is a pure-Rust port
of 7-Zip's `LzmaDec.c` / `Lzma2Dec.c` with 7-Zip's hand-written aarch64 /
x86-64 asm decode loop. It has no one-shot slice API, so each segment goes
through `XzReader` over the in-memory segment: LZMA2 decodes into a
block-sized dictionary window (the crate clamps it to the block's declared
size) and is copied into the segment buffer, which is zero-filled first
because `Read` needs initialised memory. Acceptance matches the liblzma
path: exactly `orig` bytes, xz check skipped when SHA-256 follows, bytes
after the stream ignored. Built with `default-features = false` plus
`native-crypto` (no encoder, no AWS-LC C dependency; SHA-256 xz checks go
through `sha2`).

Measured 2026-11-24, M3 Max (16c), Xcode 27.3 beta 2 fixture, liblzma 5.8.4
vs lzma-turbo 0.12.1. **The machine was not idle** (load average 7–46,
partly the benchmarks themselves). Only the single-thread and checksum-pass
runs were interleaved; checksum-pass CPU time was stable to about ±1%. Treat
wall times as indicative and re-measure on an idle machine before relying on
them.

| measure | liblzma | lzma-turbo | Δ |
|---|---|---|---|
| single thread, 23 real 16 MiB segments, best-of-7 | 178 MiB/s | 223 MiB/s | −20% time |
| `inspect --verify` checksum pass (decode + SHA-256, all cores), 4 interleaved rounds | 5.94–6.09 s | 4.81–4.86 s | −20% |
| same, user CPU | 69.1 s | 56.0 s | −19% |
| `bench.py -d` (`--dry-run`), 1 warmup + 5 runs, not interleaved | 5.03 ± 0.02 s | 4.12 ± 0.03 s | −18% |
| same, CPU | 71.5 s | 58.4 s | −18% |

(`libcompression` measured 4.85 ± 0.05 s / 68.1 s CPU in that dry run, and
66.2 s user CPU in the checksum pass.)
The zero-fill costs nothing measurable (71.6 vs 71.8 ms/segment). Decoded
output is byte-identical to liblzma's on all sampled segments, and all 624
segments (9.75 GiB) of the fixture pass their SHA-256 checks.

Full extract with writes (compression on, the default), `bench.py`, 1 warmup
+ 3 runs per variant, not interleaved, same busy machine:

| | liblzma | lzma-turbo | Δ |
|---|---|---|---|
| wall | 12.96 ± 0.15 s | 12.59 ± 0.17 s | −2.9% |
| CPU | 129.3 s | 120.1 s | −7% |
| peak RSS | 5.81 GiB | 5.90 GiB | +1.6% |

As "The one fact that explains the architecture" predicts, a full extract is
writer-bound, so the ~18–20% decode saving shrinks to ~3% of wall time (about
2 standard errors of the difference at n=3, so suggestive, not established)
and ~7% of CPU.

Costs of adoption: the crate declares `rust-version = 1.97.1` (xaea's MSRV
moved from 1.88), and it is Apache-2.0 where xaea is MIT.

## What verification costs (and how it hides)

Verify-by-default (batch `0820ee1`) initially regressed 8.4 s → 13.0 s.
Attribution: upfront serial segment-MAC pass ~1–1.5 s, queue-12
backpressure ~1.5 s, inline decode checksums ~0.5–1 s, final-pass drain
+0.7 s. The recovery was structural, not by cutting checks:

- Header MACs + signature + chain policy stay **synchronous upfront**
  (they're cheap, and must happen before the main key exists anyway);
- the expensive **per-segment MAC pass runs concurrently with the whole
  pipeline** via `std::thread::scope`, deliberately capped at **4
  threads** (`min(4)`) so it hides underneath the CPU-bound decode
  instead of competing with it; joined *before* the final pass, failures
  still abort extraction;
- **per-segment SHA-256 rides inline on the decoder threads** —
  essentially free next to LZMA, and it means no segment's bytes reach
  the filesystem before its own check.
- **…which makes xz's own check redundant**, so verified decodes pass
  `LZMA_IGNORE_CHECK` to liblzma (the .xz CRC64 covers the same decoded
  bytes the SHA-256 does). Microbenchmark, 16 MiB CRC64 segment, x86-64:
  110 ms → 93 ms together with the switch to one-shot
  `lzma_stream_buffer_decode` (no `BufReader` input copy, no zero-filled
  output). With `--no-verify` the xz check stays on if the stream has one.
  **Apple's segments don't:** every .xz stream header in the Xcode 27.3 b2
  fixture declares check type 0 (none) — checked by scanning for the xz
  magic and reading the low nibble of byte offset 7 (all 633 headers
  found, which includes a few `.xz` files stored inside segments; the 624
  real segments are among them). So this flag is a no-op on real archives
  (measured below); the "110 → 93 ms" above came from a synthetic CRC64
  stream and should not be read as an Apple-archive number. It stays in
  as harmless future-proofing should Apple start emitting a check.

Net: verification costs **1.6 s of a 10.6 s run** (10.6 vs 9.0), which
is why it's the default.

## Trajectory (how it got here)

M2 single-threaded → M3 first parallel pipeline **14.3 s** (byte-identical
output proven) → chmod-skip −1.2 s → stats instrumentation → syscall
offload **9.8 s** → jobs/writers grid **8.80 s** → cores−1 A/B **8.4 s**
→ hardening batch regressed to 13.0 s → queue-32 + concurrent segment
MACs → **10.6 s verified / 9.0 s unverified** at v0.1.0. Every step was
re-proven byte-identical (167,541 paths, zero diffs, permission modes
included) against the oracle tree with `scripts/verify.sh`.

## What the xz upgrade does (and doesn't) buy

The PR moves the vendored xz-utils from 5.2.5 (`xz2`/`lzma-sys`) to 5.8.4
(`liblzma-sys`). **On Apple Silicon this does not make the decoder faster**,
and neither does skipping the xz integrity check on Apple's archives.

Why, from the vendored sources' NEWS and `rangecoder/range_decoder.h`:

- The LZMA decoder speed work landed in the 5.5.x development series /
  5.6.0 (2024): "Speed optimizations to the C code and added GCC & Clang
  compatible inline assembly for x86-64." Three variants were built at
  first (basic C, branchless C, x86-64 inline assembly).
- Before 5.6.0 shipped, the branchless C variant was disabled again: in
  Lasse's benchmark feedback it "can be better than basic on x86-64 but
  often it's slightly worse on other archs. Since asm is much better on
  x86-64, branchless C is not used at all."
- The resulting default is `LZMA_RANGE_DECODER_CONFIG 0x1F0` (the asm
  range decoder) **only** for x86-64 with GCC/Clang, and `0` (basic C)
  everywhere else, including every `aarch64` build. So Apple Silicon runs
  the basic C decoder; 5.6+ only tweaked that path by "a few percent over
  5.4.x" per the NEWS, which does not show against 5.2.5 here.
- 5.8.0 added SSE2 intrinsics instead of `memcpy()` in the LZMA/LZMA2
  decoder on 32/64-bit x86 (0–5% typically, >15% on musl with highly
  compressed data). Also x86-only.

Measured, one real 16 MiB slice of an Xcode binary (`LLDB.framework`),
`lzma_stream_buffer_decode`, single thread, best of 15,
`scripts/xz_decoder_bench.sh`. The "no check" rows are what Apple's
segments actually look like (check type none); the CRC64 rows are a
stream made with `xz -6 --check=crc64`, for comparison:

| | 5.2.5 | 5.8.4 |
|---|---|---|
| M4 Max, no check | 124.7 / 124.8 / 124.8 ms | 125.0 ms |
| M4 Max, no check + `LZMA_IGNORE_CHECK` | — | 124.9 / 125.0 ms |
| M3 Max, no check | 167.7 / 155.8 / 162.8 ms | 161.6 / 155.6 / 162.1 ms |
| M4 Max, CRC64 checked | 136.5 ms | 136.8 ms |
| M4 Max, CRC64, `LZMA_IGNORE_CHECK` | 124.8 ms | 125.0 ms |
| M3 Max, CRC64 checked | 170.3 / 168.7 ms | 171.6 / 168.2 ms |
| M3 Max, CRC64, `LZMA_IGNORE_CHECK` | 153.9 / 158.9 ms | 157.1 / 154.2 ms |
| x86-64 Xeon, CRC64 checked (earlier session, not re-run) | 143 ms | 110 ms (−23%) |

- **aarch64:** the two versions are identical within noise, with or without
  a check. `LZMA_IGNORE_CHECK` is worth −8–9% *only* for streams that carry
  a CRC64 (it saves the CRC64 pass), which Apple's do not, so it changes
  nothing on real archives.
- **x86-64:** the −23% is the asm range decoder (plus the C tweaks). It
  applies to the Intel slice of the universal macOS binary and to Linux
  x86-64, not to the M-series numbers in this document.

So the xz bump is worth keeping for x86-64 and for being a maintained,
current library.

**Where the decode-only gain actually comes from** (measured 2026-11-24,
issue #43): the decode-only −4.4% on M4 Max is carried almost entirely by
the crate swap, not by the one-shot call or the removed copy. The method
was to build each of PR #38's decode-related commits (`ce88662` xz bump,
`4051cca` one-shot decode, `6017a12` direct-into-`Arc`) plus their parent
in clean worktrees, and time `extract --dry-run` on the fixture — 9 runs
per binary, interleaved in both orders, machine quiet (load ≈ 1.4), on an
M4 Max (not the M3 Max: that machine is too busy to benchmark reliably):

| bin | mean | σ | Δ vs base | Δ vs parent commit |
|---|---|---|---|---|
| base (`ce88662^`, xz2 0.1.7 / lzma-sys 0.1.20 / xz 5.2.5) | 4.608 s | 0.008 | — | — |
| base + `-DNDEBUG` (asserts compiled out; same source as base) | 4.588 s | 0.006 | −0.4% | — |
| xz (`ce88662`, liblzma 0.4.9 / xz 5.8.4) | 4.414 s | 0.007 | −4.2% | −4.2% |
| oneshot (`4051cca`) | 4.400 s | 0.009 | −4.5% | −0.3% |
| arc (`6017a12`) | 4.386 s | 0.008 | −4.8% | −0.3% |

Total: 4.608 → 4.386 s (−4.8%), consistent with the −4.4% the PR reported
(4.63 → 4.43 s). Per commit: the xz bump ~4.2%, the one-shot call ~0.3%,
the direct-into-`Arc` copy ~0.3%.

Two things this rules out: the C decoder itself is provably identical on
aarch64 (the single-segment microbenchmark above shows 124.7 vs 125.0 ms
best on M4 Max), and compiling the old decoder with `NDEBUG` (its live
`assert()`s compiled out) is worth only −0.4% — so neither the decoder's
speed nor the assert fix explains the −4.2%. The micro-cause of the crate-swap
gain (Rust wrapper, LTO/codegen, or both) was not isolated. What is
settled is the split between the decode commits: the PR's "gains come
from the one-shot call and the removed copy" framing is not supported by
the whole-extract measurement on M4 Max — the bulk of the decode-only
gain comes from the xz crate swap. The full-extract gain (~10%) is
still dominated by the syscall, symlink-pass and read-ahead changes,
which these decode-only numbers do not isolate.

### Skipping the xz check is safe here, and moot for Apple archives

liblzma's documentation says `LZMA_IGNORE_CHECK` should not be used
unless the data's integrity is verified externally. It is: with
verification on (the default), every decoded segment is SHA-256'd
against the segment checksum from the archive before any of its bytes
reach the filesystem, and every segment's MAC over the *compressed*
bytes is checked concurrently (joined before the final pass). Both are
stronger than any xz check and cover the same bytes. Since Apple's
segments carry no xz check at all, `--no-verify` extractions of Apple
archives have no integrity checking in the decode path (only the size
check); that matches what `--no-verify` documents.

## Profiling build (`--features profile`)

```sh
cargo build --release --features profile
XAEA_STATS=1 ./target/release/xaea extract FILE OUT   # per-stage breakdown
XAEA_TL=1    ./target/release/xaea extract FILE OUT   # 250 ms timeline
XAEA_WQ=64   ./target/release/xaea extract FILE OUT   # writer queue depth
```

Without the feature the probes (`src/prof.rs`) are empty inline shims.
`XAEA_STATS` then adds summed-over-threads seconds for: decoder
pread / lzma / sha256 / send-blocked; parser recv-wait / feed /
send-blocked; writer idle / mkdir / open / close / fchmod / pwrite and
the final passes. `XAEA_TL` prints, per 250 ms, segments decoded and
parsed, opens/s, MiB/s written, and thread-equivalents blocked/busy.
For kernel-side CPU, `xctrace record --template 'Time Profiler' --launch
-- xaea extract …` plus `scripts/prof_trace.py` (aggregates an exported
`time-profile` table per thread role). `scripts/fs_create_bench.rs` is
the raw `open(O_CREAT)`/`close` microbenchmark referenced below.

### What the profile showed (Xcode 27.3 b2, M3 Max, full extract ≈ 9 s)

- CPU: ~70 s user (LZMA 91%, ~8% of that `memmove` — but see "Decoder
  copy cost (#45)" below: it is LZ77 match expansion, not the
  dictionary→output flush; SHA-256 ≈ 5 s; segment MACs ≈ 1 s) + ~23 s sys,
  almost all writers. A dry run is the ~5 s decode floor (≈14 busy cores).
- Writer kernel time: `open` 51%, `pwrite` 22%, `mkdir` 12%, `close`
  9%, symlink 3%. A single writer needs ~14.8 s of sys; 8 writers burn
  ~26.8 s for no extra throughput past ~4 writers — contention, not work.
- The run has two phases. First ~5 s (≈110k files): filesystem-bound at
  ≈25k opens/s, writers saturated, parser blocked on writer queues ~97%
  of the time, decoders idle against a 19-segment window. Then ~3 s of
  large files: decode-bound, writers mostly idle. They ran back to back;
  deeper read-ahead overlaps them (hence `--readahead`).

Read-ahead sweep (full extract, 6 runs):

| `--readahead` | M3 Max wall | M3 peak RSS | M4 Max wall | M4 peak RSS |
|---|---|---|---|---|
| 19 (old) | 9.00 s | 3.2 GiB | 6.55 s | 3.2 GiB |
| 64 | 8.73 s | 3.9 GiB | 6.32 s | 3.9 GiB |
| 160 (default ≥ 32 GB) | 8.22 s | 5.3 GiB | 6.10 s | 4.8 GiB |
| 640 | 7.89 s | 6.3 GiB | 6.15 s | 4.8 GiB |

M4 Max vs 0.1.3 for the PR as a whole: `--dry-run` 4.63 → 4.43 s (−4.4%),
full extract 6.99 → 6.61 s (−5.4%), before the read-ahead change.

M4 Max reference (16c, same fixture, 5–8 runs): Apple's
`archiveutil extractXcodeAEA` 38.87 ± 0.19 s (it takes no output dir and
extracts into the cwd) against xaea 0.1.3 6.99 s, this PR 6.61 s, and
this PR with `--readahead 160` 6.09 s — ≈6.4× faster than Apple's tool.
Note archiveutil's output is smaller on disk (3.9 GiB `du` vs the 9.7 GiB
payload), i.e. it applies transparent APFS compression. xaea did not at
the time of that measurement, so the caveat then was that the two tools
were not doing identical work. They are now — xaea compresses by default
too (#48) — and still wins on the same M3 Max footing: 12.30 s against
archiveutil's 40.0 s, ≈3.3×. The probes cost nothing in default builds:
new build with
`--readahead 19` vs the pre-probe binary, A/B in both orders, 6.61–6.65 s
vs 6.65–6.67 s (σ ≈ 0.05–0.1 s).

### Tried and rejected in this round

- **Closing files on a dedicated thread** (1–2 closers): no gain (9.25 /
  9.24 / 9.40 s) — `close` serializes on the same filesystem locks.
- **Deeper writer queues** (128): no gain.
- **`openat` against a cached dir fd, or `O_EXCL` instead of `O_TRUNC`**:
  identical to full-path `open` in the microbenchmark (≈65k creates/s
  ceiling at 6 threads). Path walking is not the cost.
- **Routing files to writers by parent directory** (or in chunks of N
  consecutive files): `open` gets cheaper (16.5 → 10.1 s summed, sys
  23.6 → 18.3 s) — same-directory creates do contend — but big
  directories pin one writer and wall time gets worse (12.6 s pure;
  chunks of 2–32: 9.3–10.4 s vs 9.4 s round-robin, i.e. no gain). A
  least-loaded variant was not tried then; the spill-threshold retry of
  exactly that idea is measured under "Directory affinity measured
  (#46)".
- **More writers**: see above; 4–6 is the knee.

### Not yet tried

Parallelizing the final symlink pass (0.6–0.7 s serial tail; the
traversal check can run in the parser, creation could fan out).

### Decoder copy cost (#45)

Issue #45 read the ~8% `memmove` above as liblzma copying decoded bytes
from its internal dictionary into the caller's output buffer, and asked
whether a patch could alias the dictionary onto the output buffer to skip
that copy. Profiling a single segment refutes the attribution.

Method: a 16 MiB slice of the LLDB binary, `xz -6 --check=crc64` (4.67 MiB
in), decoded one-shot into an exact-size buffer by a `sample`-able harness
(`decode_prof`, release + debug symbols), 1 ms sampling, both decoders.
The call tree resolves entirely inside the statically-linked binary, so the
leaf addresses are unambiguous:

| leaf | samples | reached from | what it is |
|---|---|---|---|
| `_platform_memmove` @ `…f2c` | 565 | `lzma_decode` → `dict_repeat` | LZ77 match expansion (`SEQ_COPY`) |
| `DYLD-STUB$$memcpy` | 29 | `lzma_decode` → `dict_repeat` | same, small-match path |
| `_platform_memmove` @ `…db8` | 9 | `lz_decode` → `decode_buffer` | the dictionary→output flush |

Of 6065 samples, the dictionary→output flush — the exact copy #45 proposed
to remove — is **9 samples (≈ 0.15%)**, not 8%. The ~8% is `dict_repeat`
copying match bytes within the dictionary window, which is inherent to
LZ77: every decoder must materialise matches into the window. Aliasing
`dict.buf` onto the output buffer would eliminate only the 9-sample flush,
so the patch is not worth it.

Apple's `libcompression` shows **zero** `_platform_memmove` samples — its
`lzma1_chunk_decode` inlines and vectorises the match copies instead of
calling out to the platform routine — and is ~5% faster decode-only
(142.8 ms vs 150.2 ms best-of on the slice). That matches PR #60: the gain
is real but confined to the decode floor, and full extract is writer-bound,
so end-to-end wall time is indistinguishable. The decode-only win is
already available via `--decoder libcompression`; no liblzma patch is
warranted.

## Compressed extraction (the macOS default)

On macOS, `extract` stores files the way Apple's extractor does: decmpfs
with LZBITMAP (layout in FORMAT-NOTES); `--no-compress` turns it off. It
was made the default because saving ~6 GiB per Xcode install is worth ~4 s
per extraction. Xcode 27.3 b2, M3 Max, warm cache,
three runs each:

| | time | on disk | peak RSS |
|---|---|---|---|
| xaea (plain) | 7.8–8.2 s | 9.99 GiB | 5.7 GiB |
| xaea (compressed) | 12.1–12.5 s | **3.86 GiB** | 6.2 GiB |
| `archiveutil extractXcodeAEA` | 38.8 s | 3.86 GiB | — |

The output is byte-identical to the plain extraction when read back (`diff
-r`), modes and symlinks are identical, and `codesign --verify --deep
--strict` passes. It is ~0.1% smaller than Apple's (4,044,896 vs 4,049,568
KiB). It has exactly Apple's 88,006 inline files, but leaves ~970 more files
plain where a fork would not save a 4 KiB block.

Where the time goes. Encoding 9.7 GB at ~350 MB/s per core is ~28
core-seconds on top of ~76 s of LZMA, so the run is CPU-bound well before
the disk matters:

* **Writer routing was the first wall.** With round-robin file routing and
  6 writers it took 18.9 s. The parser was send-blocked 16.3 s while
  writers sat idle for 44 thread-seconds: a writer busy encoding a large
  file stalls its queue of small files while the others starve.
  Least-loaded routing (queued bytes + a 32 KiB-equivalent per open)
  brought 6 writers to 13.3–13.7 s. It is only enabled when compressing:
  on the plain path it measured neutral (7.9–8.1 s either way).
  `XAEA_BALANCE=1` turns it on there for experiments; re-measured
  paired on the M4 Pro mini it is a real +0.05 s (8/8 rounds) — below
  any bar for a default change (#46 below).
* **Then writer count.** Writers now do CPU work, so more help, up to a
  point: 6 → 13.7 s, 8 → 12.7 s, 10 → 12.6 s, 14 → 12.4 s, 20 → 16.5 s
  (sys time climbs). The default is 10 when compressing. Trimming decoders
  to 12 gained another ~0.4 s, which is within noise, so not adopted.
* Files that don't compress are detected early: after 2 MiB with < 2%
  saved, the encoded part is decoded back and the rest goes straight to
  `pwrite`. So the large `.pkg` payloads cost ~2 MiB of wasted encoding,
  not hundreds of MiB.

**A shared encode pool was measured and rejected.** The hypothesis: encoding
inside the owning writer serialises large files, so a pool that leaves writers
syscall-only would recover the stall. It does not pay, and not because encoding
is cheap. On an M4 Pro (10 performance + 4 efficiency cores, 64 GiB), 10
writers, encode is **55% of writer busy time** — 39.4 core-seconds of a 71.7 s
busy total across a 10.3 s run. Two other measurements close it:

* **Encode work is flat across files.** 126,204 files, 9.25 GiB encoded: the
  largest single file (182.9 MiB) is 1.9% of the total, the top 15 are 15.6%,
  and the six files ≥128 MiB together are 7.4%; the bulk sits in the <8 MiB
  bucket. Even perfectly parallelised, that largest file is ~0.75 s of
  single-core encode — too short for a writer to be pinned usefully.
* **The tail is already parallel.** Through the large-file tail, 4–10 writer
  threads encode at once, peaking at 9.9. A pool would relocate the same 39.4
  core-seconds onto the same cores and add no parallelism.

Least-loaded routing (above) had already removed the queue-level head-of-line
effect; this removes the within-file one as an explanation for the writer-count
plateau at 10–14. Taken with a temporary probe behind `--features profile`, not
upstreamed. The distribution is an archive property and so travels to other
machines; the saturation numbers do not — they were taken where decoder plus
writer demand exceeds the core count, and on a heterogeneous machine a
per-logical-core throughput figure is misleading anyway, since a quarter of the
threads land on efficiency cores.

The same probe puts **`finish()`/xattr store at 19.25 s across ~125k compressed
files (~154 µs each)** — bigger than `open`, and a better lever than encode
parallelism if writer time is attacked again. The 39.4 core-seconds of encode
also exceed the ~28 estimated from throughput above; different machine and
different method (directly accounted vs derived), and the gap is unexplained.

Not yet measured on M4 Max. Not tried: LZFSE for a better ratio at half the
speed.

### The per-file store path measured (#67): real wall, half CPU, nothing removable

Issue #67 asked whether the ~19.25 core-seconds the #61 probe attributed to
`WStore` (the decmpfs store in `finish()`, ~125k compressed files, ~154 µs
each — bigger than `open`) was real, and whether any of it was removable.
The wall is real, it is not core-seconds, and none of it is removable.
Measured on the M4 Pro mini (10P + 4E cores, 64 GiB) at `88cc811`,
hash-verified fixture, warm cache, `caffeinate -i`; temporary probe behind
`--features profile` (wall + `CLOCK_THREAD_CPUTIME_ID` per span, `finish`
split from `spill`, per-syscall wall), three warm runs, spread ≤ 7% on
every store metric (full-run wall σ ≈ 0.2 s). The CPU clock was validated
against a non-reducible busy loop (44 ms wall read as 44 ms CPU).
Quiescence: the series began at load 0.94 with all `md*` at 0.0%; the
resident GUI processes (Activity Monitor, sysmond, oMLX) were sampled
instantaneously (`top`, second sample) before and after every run and never
exceeded 12% each. Runs taken back-to-back carry the previous run's 1-min
load (4.4, 6.0 — self-inflicted, 15-min mean stayed ~2.1); `finish` wall
showed no trend with it (21.35 / 20.55 / 22.09). `xctrace` failed to record
on that machine without sudo, so the independent check is the standalone
microbench below rather than a sampling profile.

- **The wall is real.** `finish()` sums to **21.4 s across 10 writers**
  (20.6–22.1) on an idle machine — slightly *above* the 19.25 s taken
  under saturation. Descheduling did not inflate the headline number.
- **It is not core-seconds.** Thread-CPU inside `finish()` is **10.7 s**;
  the other ~half is kernel block time (APFS journal/lock waits inside
  the syscalls). Wall-in-closure accounting overstates CPU ~1.8× here —
  the same effect that left #66's encode figure above its throughput
  estimate, now measured directly.
- **`spill` is not the confounder**: decode-back + pwrite for give-up and
  not-worth-it files totals 0.09 s across 1,286 calls.
- **Per-syscall wall, µs/call** (126,198 finishes: 88,007 inline, 36,913
  fork): inline `com.apple.decmpfs` xattr 97 µs (8.6 s — this write
  *carries the file's compressed bytes*, ~1.2 KiB each);
  `com.apple.ResourceFork` 139 µs (5.1 s, ~83 KiB each — the compressed
  data itself); `fchflags` 39 µs (4.8 s); the 16-byte fork-path header
  xattr 57 µs (2.1 s); `fstat` 4.3 µs (0.55 s).
- **A 100-line microbench reproduces it without xaea.** Create + the same
  xattr/flag sequence, 10 threads, same volume: 99 / 160 / 26 / 4 µs —
  within 15% for the two xattr writes; `fchflags` reads lower in isolation
  (26 vs 39 µs; the microbench's files carry lighter forks). Single-thread
  floors: a 1 KB decmpfs xattr costs 17.5 µs where 16 B costs 6.8 and
  3.5 KB costs 17.4 — mostly a fixed decmpfs-xattr cost, not per-byte; a
  90 KiB fork 30 µs; `fchflags` 13 µs on a decmpfs file vs 7 µs on a plain
  one (the kernel's compression-state transition); `fstat` 1 µs. This is
  APFS behaviour under concurrent file creation, not our code shape.
- **Nothing removable.** The two xattr writes *are* the data path; the
  flag is required and must stay last (crash-safety ordering). The
  defensive `fstat` is provably redundant — `check_top_level` blocks every
  path by which `finish()` could see a pre-existing file, hardlinks exist
  only in the deferred pass, and `UF_COMPRESSED` is the only flag this
  program sets, so `fchflags(UF_COMPRESSED)` and
  `fchflags(st_flags | UF_COMPRESSED)` are the same call — but at
  4.3 µs × 125k ≈ 0.5 core-seconds ≈ 0.05 s of wall it sits below the
  noise floor: technically droppable, provably worthless.

The intuition that failed is "three or four syscalls can't cost 154 µs".
Under 10-way concurrent creation on APFS they demonstrably can, and the
dominant one is not metadata overhead at all — it is the compressed
payload going through the xattr interface because that is what decmpfs is.

### Directory affinity measured (#46): the contention is real, the savings are not on the wall

Issue #46 asked whether PR #38's directory-routing `open` win (16.5 →
10.1 s summed, sys 23.6 → 18.3 s, M3 Max, pre-least-loaded) could be
salvaged by preferring the directory's writer and spilling to the
least-loaded one once that queue runs deep. Prototyped on
`exp/dir-affinity-46-proto`, kept out of main — a knob that measures
zero does not earn its ~230 lines: a directory's mkdir binds it to a
writer, its files prefer that writer while its
queued work (the same byte counter the balancer uses) stays under a
spill threshold N, and the binding survives a spill — sticky, so the
directory returns to its writer when the queue drains. Every routed
tree measured was byte-identical to the unrouted one (both modes, full
fixture, `diff -r` plus codesign-clean).

Measured on the M4 Pro mini (10P + 4E, 64 GiB) — single-machine data;
the M3 Max the issue named was unmeasurable this round. Hash-verified
fixture, warm cache, `caffeinate -i`, advisory lock, series start gated
at 1-min load ≤ 2.1 with all `md*` at 0.0%; the runs themselves carry
self-inflicted 1-min load 5.5–14.5, as in #67. Interleaved with
rotating variant order per round, paired per-round differences,
n = 8 rounds per series. Decision rule fixed before measuring: a win
is a paired mean ≥ 0.15 s at ≥ 3 SE with ≥ 6/8 sign agreement.
Δ = base − variant; positive means affinity faster.

Compress mode (the macOS default; base 10.998 s):

| variant | Δ mean ± SE | t | rounds favoring |
|---|---|---|---|
| `dir:256k` | +0.000 ± 0.044 s | 0.0 | 4/8 |
| `dir:1m` | −2.721 ± 0.036 s | −75 | 0/8 |
| `dir:4m` | −4.016 ± 0.080 s | −50 | 0/8 |

Plain mode (base 7.257 s; `bal` = `XAEA_BALANCE=1`, the load counters
with no affinity):

| variant | Δ mean ± SE | t | rounds favoring |
|---|---|---|---|
| `bal` | +0.025 ± 0.019 s | 1.3 | 6/8 |
| `dir:1m` | −1.011 ± 0.043 s | −23 | 0/8 |
| `dir:4m` | −1.437 ± 0.047 s | −30 | 0/8 |

A second plain series (8 rounds, base 7.253 s) filled the grid:
`bal` +0.053 ± 0.008 s (8/8), `dir:256k` +0.055 ± 0.011 s (8/8). The
load counters are a real +50 ms on the plain path — consistent across
both series — but an order of magnitude below the bar, and 256k
affinity adds nothing on top of them.

The threshold ladder reproduces #38's chunking result, and the queue
arithmetic says why. A writer queue holds 32 messages; a file is two of
them (Open + Slice) and the average file is ~81 KiB, so a full queue is
~1.8 MiB of counted work. `dir:4m` can never spill — pure directory
routing with the escape hatch welded shut — and loses 4.0 s, the same
failure as #38's 12.6 s pure run. `dir:1m` spills only past half a full
queue, so a hot directory ping-pongs between its writer and one other
while the rest of the pool idles: −2.7 s. `dir:256k` spills after ~2
queued files, restoring the full spread — and measures zero. The
threshold that preserves parallelism is the threshold at which affinity
barely exists.

The profile build confirms the contention is real and that the wall
does not care (plain, one profile-feature run each, summed over writer
threads; wall there is not a timing measurement):

| variant | summed `open` | `mkdir -p` fallback | writer idle | wall |
|---|---|---|---|---|
| base | 8.85 s | 0.98 s | 21.0 s | 7.0 s |
| `dir:256k` | 9.05 s | 0.86 s | 21.4 s | 7.0 s |
| `dir:1m` | 6.77 s | 0.25 s | 31.2 s | 7.9 s |
| `dir:4m` | 6.52 s | 0.10 s | 34.8 s | 8.3 s |

So the second prize is real — affinity removes ~90% of the `mkdir -p`
fallback and a quarter of summed `open` time, reproducing #38's
contention finding on this machine — and it is worth nothing, because
the removed time lands in writer idle, which was already 21
thread-seconds. Same shape as the encode-pool rejection above: time
saved on a stage that has slack buys no wall.

The intuition that failed is "contention costs a fifth of the
filesystem-bound phase, so removing it wins a fifth." Contention costs
summed thread-seconds, not wall: with 6–10 writers there is more than a
fifth of slack, and the only routings that capture the savings spend
more than they are worth in lost parallelism.

## Inline segment MACs and eliminating the double-read

Previously, `extract` verified per-segment HMAC-SHA256s in a separate 4-thread
pool (`verify_segment_macs_with`) reading the full 2.03 GiB archive through the
`mmap`, while the decoder threads separately re-read all 2.03 GiB via `pread`
into fresh per-segment `Vec<u8>` allocations.

Two inline-MAC approaches were A/B tested against `main` (`08e9bd3`) on
`Xcode_27.3_beta_2.aea` (warm cache, 6 interleaved rotating-order rounds per
mode, `caffeinate -i`):

- **Option A (adopted — reusable `pread` scratch + inline MAC):** each decoder
  thread reuses one `Vec<u8>` scratch buffer for `pread`, verifies the segment's
  HMAC-SHA256 inline right before `xz::decode` (and on uncompressed `comp == orig`
  segments right after `read_pread_into`), and removes the 4-thread `segmac`
  pool so the 2.03 GiB `mmap` is never faulted in during `extract`.
- **Option B (rejected — direct `mmap` slice + inline MAC):** pass `sg.data`
  directly from `env.file` to scoped decoder threads and drop `pread`, verifying
  the segment MAC inline before `xz::decode`.

M4 Max (16c / 128 GiB, quiet — starting load 1.47):

| mode | variant | wall (mean ± σ) | Δ vs main (paired) | CPU | peak RSS | minor faults |
|---|---|---|---|---|---|---|
| `--dry-run` | `main` | 3.577 ± 0.005 s | — | 52.81 s | 3.18 GiB | 209k |
| `--dry-run` | **Option A** | 3.597 ± 0.041 s (3.580 s r2–6) | +0.020 ± 0.017 s | 52.49 s | **1.07 GiB** (−66%) | **82k** (−61%) |
| `--dry-run` | Option B | 3.596 ± 0.038 s (3.581 s r2–6) | +0.019 ± 0.015 s | 52.43 s | 2.86 GiB (−10%) | 188k (−10%) |
| `--no-compress` | `main` | 5.083 ± 0.470 s (4.891 s r2–6) | — | 65.08 s | 5.08 GiB | 338k |
| `--no-compress` | **Option A** | 4.925 ± 0.037 s (4.914 s r2–6) | −0.158 ± 0.181 s | 64.64 s | **2.99 GiB** (−41%) | **215k** (−37%) |
| `--no-compress` | Option B | 4.908 ± 0.033 s (4.908 s r2–6) | −0.175 ± 0.193 s | 64.51 s | 4.06 GiB (−20%) | 328k (−3%) |
| default (`compress`) | `main` | 8.846 ± 0.068 s | — | 102.97 s | 5.85 GiB | 422k |
| default (`compress`) | **Option A** | 8.914 ± 0.075 s | +0.068 ± 0.036 s (+0.8%) | 102.97 s | **3.85 GiB** (−34%) | **302k** (−29%) |
| default (`compress`) | Option B | 8.894 ± 0.072 s | +0.047 ± 0.012 s (+0.5%) | 102.92 s | 5.63 GiB (−4%) | 405k (−4%) |

M3 Max (16c / 128 GiB, interactive desktop — starting load 6.50):

| mode | `main` wall / RSS | **Option A** wall / RSS | Option B wall / RSS |
|---|---|---|---|
| `--dry-run` | 4.366 s / 3.12 GiB | **4.280 s** (−2.0%) / **1.09 GiB** | 4.264 s (−2.4%) / 2.90 GiB |
| `--no-compress` | 7.451 s / 5.37 GiB | **7.123 s** (−4.4%) / **3.22 GiB** | 7.357 s (−1.3%) / 4.26 GiB |
| default (`compress`) | 11.660 s / 5.83 GiB | **11.586 s** (−0.6%) / **3.85 GiB** | 11.649 s (−0.1%) / 5.65 GiB |

Key findings:

- **Wall time is neutral on a quiet 128 GiB machine** (within <1%). On `main`,
  hardware-accelerated HMAC-SHA256 over 2.03 GiB costs only ~0.8 core-seconds
  and finished during the I/O-bound opening second, so removing the double-read
  saves ~0.3–0.5 core-seconds of CPU without moving the wall-clock needle on a
  memory-rich host.
- **Peak RSS drops by ~2.0–2.1 GiB across every mode with Option A** (−66%
  dry-run, −41% plain, −34% compressed), and minor page faults drop by
  ~120k–128k because the 2.03 GiB `mmap` is never faulted into the process's
  resident set. Option B still faults in the entire 2.03 GiB mapping and gives
  up almost all of that RSS win for no wall-clock gain.
- **Verification is strictly stronger**: every segment's MAC is now verified
  before `xz::decode` sees its bytes and before any byte reaches the parser or
  filesystem (and `xaea cat` gets inline segment MAC verification too), with 4
  fewer threads.

## Writer hot-path and end-of-run tail bundle

Six targeted cleanups on the writer hot path and end-of-run tail were
implemented and A/B tested against `main` (`60ec238`, post-PR #125) on
`Xcode_27.3_beta_2.aea` (warm cache, 6 interleaved rotating-order rounds per
mode, `caffeinate -i`):

1. **No `memset(0)` in `decmpfs::Encoder::encode_chunk`**: reserve
   `src.len() + 1` and encode straight into `rsrc.spare_capacity_mut()` instead
   of zero-filling 9.25 GiB via `resize(start + src.len(), 0)`.
2. **Stack inline xattr buffer in `decmpfs::Encoder::finish`**: use
   `[u8; MAX_INLINE_XATTR]` (3,584 bytes) instead of ~88k heap `Vec`
   allocations.
3. **Parallel `Flush` barrier + immediate close**: send `Work::Flush` to all
   writers before waiting on acks, and pass `last: bool` on `Work::Slice` so
   writers close finished files immediately instead of holding the fd and
   encoder buffer until the next `Open`/`Flush`.
4. **128-byte padded `Load` atomics**: align each writer's load counter to an
   Apple Silicon cache line (`#[repr(align(128))]`) to eliminate false sharing.
5. **Coalesced single-piece files (`Work::WriteFile`) + `write_one_shot`**:
   buffer the pending `Open` until the first `blob()` and emit one
   `Work::WriteFile` for single-piece files (>99% of Xcode files), halving
   writer-channel traffic and doubling effective queue depth (16 → 32 files).
   For single-piece files ≤ 4 KiB (`BLOCK`), encode directly into a stack
   `[u8; MAX_INLINE_XATTR]` buffer without touching `Encoder::rsrc`.
6. **Allocation-lean `links_are_independent` hidden behind `Flush`**: lowercase
   each link path once into a single `String` (replacing ~112k `Vec<u8>` prefix
   allocations with ~11k `String`s) and run the independence check on the parser
   thread while writers drain their `Flush` queues.

M4 Max (16c / 128 GiB, quiet — starting load 1.15, 2-way `main` vs `bundle`):

| mode | variant | wall (mean ± σ) | Δ vs main (paired) | CPU | peak RSS | minor faults |
|---|---|---|---|---|---|---|
| `--dry-run` | `main` | 3.582 ± 0.002 s | — | 52.49 s | 1.06 GiB | 82.2k |
| `--dry-run` | **bundle** | 3.597 ± 0.033 s | +0.015 ± 0.033 s (+0.4%) | 52.49 s | 1.06 GiB | 81.6k |
| `--no-compress` | `main` | 5.114 ± 0.079 s | — | 65.92 s | 3.23 GiB | 231.3k |
| `--no-compress` | **bundle** | 5.079 ± 0.075 s | −0.035 ± 0.121 s (−0.7%) | 65.42 s | 3.19 GiB | 228.6k |
| default (`compress`) | `main` | 9.040 ± 0.094 s | — | 104.06 s | 3.85 GiB | 303.1k |
| default (`compress`) | **bundle** | 8.996 ± 0.052 s | −0.044 ± 0.121 s (−0.5%) | 103.44 s | 3.91 GiB | 305.5k |

Follow-up 3-way isolation on M4 Max (`main` vs `clean5` [items 1–4, 6 without
`WriteFile`] vs `bundle` [all 6], 6 interleaved rounds):

| mode | variant | wall (mean ± σ) | Δ vs main (paired) | CPU | peak RSS | minor faults |
|---|---|---|---|---|---|---|
| `--no-compress` | `main` | 5.210 ± 0.059 s | — | 66.55 s | 3.23 GiB | 231.2k |
| `--no-compress` | `clean5` | 5.185 ± 0.110 s | −0.026 ± 0.163 s (−0.5%) | 66.52 s | 3.22 GiB | 229.1k |
| `--no-compress` | **bundle** | **5.090 ± 0.053 s** | **−0.120 ± 0.043 s (−2.3%)** | **65.94 s** | **3.18 GiB** | **227.6k** |
| default (`compress`) | `main` | 9.140 ± 0.072 s | — | 104.64 s | 3.86 GiB | 302.2k |
| default (`compress`) | `clean5` | 9.071 ± 0.089 s | −0.070 ± 0.125 s (−0.8%) | 104.64 s | 3.89 GiB | 305.1k |
| default (`compress`) | **bundle** | **9.079 ± 0.048 s** | **−0.062 ± 0.095 s (−0.7%)** | **104.12 s** | **3.86 GiB** | **301.6k** |

M3 Max (16c / 128 GiB, interactive desktop — starting load 6.02):

| mode | `main` wall / CPU / RSS | **bundle** wall / CPU / RSS | Δ wall (paired) |
|---|---|---|---|
| `--dry-run` | 4.061 s / 58.10 s / 1.07 GiB | 4.085 s / 58.16 s / 1.08 GiB | +0.024 ± 0.058 s (+0.6%) |
| `--no-compress` | 7.198 s / 78.22 s / 3.24 GiB | **7.017 s** / 77.98 s / 3.22 GiB | **−0.182 ± 0.243 s (−2.5%)** |
| default (`compress`) | 11.898 s / 122.02 s / 3.87 GiB | **11.862 s** / **121.53 s** / 3.89 GiB | −0.036 ± 0.131 s (−0.3%) |

Key findings:

- **`WriteFile` coalescing carries the plain-extract win**: on `--no-compress`,
  isolating `clean5` vs `bundle` shows `WriteFile` accounts for the bulk of the
  −2.3% (−120 ms, 6/6 rounds faster) wall-time improvement on M4 Max (−2.5% /
  −182 ms on M3 Max), cutting ~0.6 s of CPU and ~50 MiB RSS by halving channel
  traffic and letting the parser stay ahead of writers (`send-blocked` drops
  3.80 → 3.57 s in `--features profile`).
- **Compressed extraction saves ~0.5–0.6 s CPU and ~45–65 ms wall (~0.5–0.7%)
  at flat RSS**: on M3/M4 Max, L2/L3-cached `memset(0)` over 64 KiB chunks runs
  near memory bandwidth, so removing 9.25 GiB of zero-fills + ~88k inline xattr
  allocations saves ~0.5–0.6 core-seconds rather than multiple seconds, while
  hiding `links_are_independent` behind `Flush` trims ~20 ms off `linkpass`
  (`0.24 → 0.22 s` compressed, `0.15 → 0.13 s` plain).
- **Remaining compressed bottleneck**: `--features profile` on M4 Max shows
  compressed writers still spend 34.9 s summed in LZBITMAP encode, 17.2 s in
  `fsetxattr`+`fchflags`, and 9.6 s in `open` (17.9 s idle across 10 writers),
  so further large wins in compressed mode require reducing kernel metadata
  syscalls or LZBITMAP cost rather than user-space buffer/channel overhead.

## Pooled 16 MiB `SegBuf` allocations (rejected on macOS)

Tested replacing per-segment `Arc::<[u8]>::new_uninit_slice(orig)` +
`write_bytes(dst, 0, orig)` in `lzma_turbo_decode` with a bounded LIFO
`SegPool` (`Weak`-backed recycle on last `SegBuf`/`Piece` drop, zero-fill
eliminated on recycled buffers) against `main` (`23e95be`, post-PR #127) on
`Xcode_27.3_beta_2.aea` (warm cache, 6 interleaved rotating-order rounds per
mode, `caffeinate -i`, verified bit-for-bit against `Xcode-beta.app`).

M4 Max (16c / 128 GiB, starting load 1.73, 2-way `main` vs `pooled-segbuf`):

| mode | variant | wall (mean ± σ) | Δ vs main (paired) | CPU | peak RSS | minor faults |
|---|---|---|---|---|---|---|
| `--dry-run` | `main` | 3.676 ± 0.097 s | — | 53.65 s | 1.07 GiB | 82.6k |
| `--dry-run` | `pooled-segbuf` | 3.773 ± 0.195 s | +0.097 ± 0.144 s (+2.6%, 3/6 faster) | 54.70 s | 1.08 GiB | 81.3k |
| `--no-compress` | `main` | 5.208 ± 0.128 s | — | 66.70 s | 3.13 GiB | 224.2k |
| `--no-compress` | `pooled-segbuf` | 5.120 ± 0.051 s | −0.089 ± 0.143 s (−1.7%, 4/6 faster) | 66.08 s | 3.33 GiB | 229.4k |
| default (`compress`) | `main` | 9.179 ± 0.111 s | — | 105.53 s | 3.89 GiB | 302.7k |
| default (`compress`) | `pooled-segbuf` | 9.216 ± 0.062 s | +0.038 ± 0.102 s (+0.4%, 1/6 faster) | 105.63 s | 3.89 GiB | 303.0k |

Why it did not pay off on macOS:

- **macOS `libmalloc` already reuses 16 MiB buffers**: 624 × 16 MiB = 9.75 GiB
  is 639k 16 KiB pages, yet `main` already incurs only 82.6k / 224.2k / 302.7k
  minor faults — essentially the compulsory first-touch faults of the peak
  working set (`1.07 / 3.13 / 3.89 GiB` = `70k / 205k / 255k` pages) plus
  decoder/writer scratch. A user-space pool cannot eliminate compulsory
  first-touch faults.
- **Zero-fill removal is in the noise**: 9.75 GiB of parallel `memset(0)` across
  15 cores at Apple Silicon memory bandwidth costs ~10–30 ms wall (~0.3% on
  quiet `--dry-run` rounds, buried in OS/APFS jitter on real extracts).
- **Private pooling costs +0.20 GiB RSS in `--no-compress`**: keeping idle
  16 MiB buffers in a private `Vec` prevents `libmalloc` from reusing that
  memory for other allocations or marking pages `MADV_FREE_REUSABLE`, raising
  peak RSS from 3.13 → 3.33 GiB (+200 MiB) and minor faults by +5.2k (+2.3%).
- **Linux caveat**: glibc's default `M_MMAP_THRESHOLD` sends 16 MiB allocations
  straight to `mmap`/`munmap` (~2.55M 4 KiB minor faults across 9.75 GiB), so
  Linux would see a much larger fault reduction from either pooling or a
  caching allocator (`jemalloc`/`mimalloc`), though that was not measured here
  (no Docker/Linux runner on the M4 Max host).

## Mode-aware `--jobs` default for compressed extraction

Post-PR #125 (no 4 competing `segmac` threads) and PR #127 (tighter writer hot
path), re-sweeping `--jobs` in default compressed mode (`-w 10`) on the M4 Max
(16c: 12P + 4E, 128 GiB, `origin/main` @ `01426de`, `Xcode_27.3_beta_2.aea`,
warm cache, 1 warmup + 6 interleaved rotating rounds, `caffeinate -i`, waiting
for `fseventsd` to settle after each `rm -rf`):

| `-j` | wall (mean ± σ) | paired Δ vs default (`j=15`) | rounds faster | CPU | peak RSS | minor faults |
|---|---|---|---|---|---|---|
| **`j=8`** | **8.504 ± 0.209 s** | **−0.661 ± 0.059 s (−7.2%)** | **6 / 6** | **100.85 s** | **3.04 GiB (−0.85 GiB)** | **241.4k (−63k)** |
| `j=10` | 8.794 ± 0.126 s | −0.370 ± 0.065 s (−4.0%) | 6 / 6 | 101.60 s | 3.50 GiB (−0.39 GiB) | 272.6k (−32k) |
| `j=12` | 8.950 ± 0.135 s | −0.215 ± 0.044 s (−2.3%) | 6 / 6 | 103.22 s | 3.65 GiB (−0.24 GiB) | 284.0k (−20k) |
| `j=6` | 8.961 ± 0.142 s | −0.203 ± 0.035 s (−2.2%) | 6 / 6 | 100.19 s | 2.23 GiB (−1.66 GiB) | 202.6k (−102k) |
| `j=15` *(old default)* | 9.165 ± 0.198 s | baseline | — | 104.14 s | 3.89 GiB | 304.3k |

Same sweep on M3 Max (16c: 12P + 4E, 128 GiB, 1 warmup + 5 interleaved rotating rounds):

| `-j` | wall (mean ± σ) | paired Δ vs old default (`j=15`) | rounds faster | CPU | peak RSS | minor faults |
|---|---|---|---|---|---|---|
| `j=6` | 10.726 ± 0.335 s | −1.170 ± 0.470 s (−9.8%) | 5 / 5 | 115.96 s | 3.16 GiB (−0.70 GiB) | 249.9k (−52k) |
| **`j=8`** | **11.110 ± 0.522 s** | **−0.786 ± 0.216 s (−6.6%)** | **5 / 5** | **118.43 s** | **3.40 GiB (−0.46 GiB)** | **268.9k (−33k)** |
| `j=10` | 11.611 ± 0.385 s | −0.284 ± 0.283 s (−2.4%) | 3 / 5 | 119.84 s | 3.52 GiB (−0.34 GiB) | 274.8k (−27k) |
| `j=12` | 11.749 ± 0.525 s | −0.147 ± 0.487 s (−1.2%) | 2 / 5 | 120.47 s | 3.65 GiB (−0.21 GiB) | 285.1k (−17k) |
| `j=15` *(old default)* | 11.896 ± 0.828 s | baseline | — | 121.71 s | 3.86 GiB | 302.1k |

With `writers = 10` burning LZBITMAP + APFS CPU, `j = 15` puts 26 active
threads on 16 cores; `j = 8` (`cores / 2`) puts 18 threads on 16 cores,
avoiding P-core starvation during the file-heavy first half while keeping the
readahead window fed for the large-file tail (on M4 Max, `j = 6` starts to
under-feed the faster writers in the tail, making `cores / 2` the right
cross-machine balance). Since `writers` already selects its default by mode
(`if compress { 10 } else { 6 }`), `decoders` now does the same:
`(cores / 2).max(2)` when `compress` is true, and
`cores.saturating_sub(1).max(2)` for `--no-compress` and `--dry-run`.

## Unified work-stealing pool, APFS 128-byte inline cutoff, `--compress-algo`, and `--no-checksums` (PRs #141, #142, #145, #146)

Four stacked changes on `main` cut default compressed extraction from ~8.3–8.5 s
to **6.70 s** on M4 Max (and ~9.9 s to **8.44 s** on M4 Pro Mac mini), while
adding opt-in speed/size tradeoffs down to **5.40 s** compressed (`--compress-algo=lz4 --no-checksums`):

1. **Unified work-stealing pool + batch pre-encoding + syscall diet (PR #141):**
   Replaced the rigid `decoders + writers` split with a single `cores + 2` pool
   pulling directory-boundary batches from a shared bounded queue, pre-encoding
   compressed batches into a reusable arena *outside* a bounded APFS `IoGate`
   (`(cores / 3 + 1).clamp(4, 6)` slots), combining `UF_COMPRESSED` + mode via
   `fsetattrlist(2)` with `O_CREAT | O_EXCL`, reusing thread-local
   `Lzma2Decoder`s, demand-zero `calloc` `SegBuf`s, and using macOS
   `CommonCrypto` for SHA-256/HMAC. Paired A/B: **−10.0%** on M4 Max (`8.26 → 7.43 s`)
   and **−7.3%** on M4 Pro (`9.90 → 9.18 s`) in default compressed mode, and
   **−4.3% to −5.1%** on `--no-compress` and `--dry-run`, with bit-for-bit
   identical on-disk output.
2. **APFS 128-byte B-tree inline xattr boundary (PR #142):**
   On APFS, `com.apple.decmpfs` xattrs `≤ 128 B` embed inline inside the B-tree
   (`st_blocks = 0`), while `≥ 129 B` spills to a full 4 KiB dstream extent
   (slightly *larger* than a plain `≤ 4 KiB` file at ~1.5× the syscall cost).
   Storing `≤ 111 B` files raw `0xFF` inline (`0 blocks`, no encoder call),
   keeping `112..=4096 B` files plain unless they compress to `≤ 128 B` (skipping
   ~64k `fsetxattr` + `fchflags` pairs on Xcode), and raising the `> 4 KiB`
   inline xattr cap to XNU's 3,802-byte limit cut another **~5%–6%** off
   compressed wall time (`7.43 → 7.02 s` on M4 Max, `9.18 → 8.59 s` on M4 Pro)
   at identical on-disk `du` usage (`4,047,008 KiB`).
3. **Selectable APFS compression codec (`--compress-algo`, PR #145):**
   Added `lz4` (`decmpfs` types 15/16, runtime-probed with fallback to
   `lzbitmap` if unsupported) and `lzfse` (`decmpfs` types 11/12) alongside the default
   `lzbitmap` (types 13/14). On `Xcode_27.3_Release_Candidate.aea`, `lz4` cuts
   another **~17%** off compressed wall time (**6.70 → 5.57 s** on M4 Max,
   **8.44 → 6.97 s** on M4 Pro) by reducing user CPU by ~17–18 core-seconds at
   +20.3% disk usage (4.64 vs 3.86 GiB, still −53.6% vs `--no-compress`), while
   `lzfse` trims 7.1% off disk usage (3.59 GiB) at 9.98 s / 11.64 s.
4. **Skip post-decode SHA-256 (`--no-checksums`, PR #146):**
   Skips only the per-segment SHA-256 pass over the 9.75 GiB decompressed stream
   while preserving ECDSA signature, certificate chain, and inline per-segment
   HMAC-SHA256 verification over every compressed byte on disk before decoding.
   Saves ~3–4 core-seconds of CPU and **~0.16–0.29 s** wall across modes
   (**5.57 → 5.40 s** on M4 Max and **6.97 → 6.76 s** on M4 Pro when combined
   with `--compress-algo=lz4`, and **4.79 → 4.50 s** / **5.98 → 5.71 s** with
   `--no-compress`).

## Selecting LZ4 or LZBITMAP per file

On Xcode 27.3 RC, 112,133 of 126,208 files occupied the same number of
APFS blocks in separate LZ4 and LZBITMAP extractions. Of those, 67,772
were at most 4 KiB. Using LZ4 only up to 8 KiB saved little CPU time.
Larger text files offered more encoding work per file and relatively
little extra space compared with switching the entire tree to LZ4.

The macOS default, `--compress-algo mixed`, uses LZ4 for single-piece
files up to 4 KiB and for larger single-piece files when at least 95%
of the first 4 KiB is printable ASCII, tab, CR or LF. All other files,
including files spanning segments, use cached LZBITMAP. Each file goes
through only one encoder. The kernel and output volume must support both
formats. As with explicit LZ4, older systems may be unable to read the
result if the compressed representation is preserved during transfer.

Release build based on `9473586`, full verification, warm input, fresh
native APFS output trees and at least 4 s between runs. Both modes ran
from the same binary. Times are CLI seconds excluding process startup.

| Machine | LZBITMAP (s) | Mixed (s) | Mean time saved |
|---|---:|---:|---:|
| M4 Max | 6.495, 6.696 | 6.373, 6.439 | 2.9% |
| M4 Pro | 8.242, 8.259 | 8.049, 7.907 | 3.3% |

Mixed went first on M4 Max and second on M4 Pro, with order reversed in
the second pair. These are small samples. Background activity on M4 Pro
overlapped the first baseline. On both machines `du -sk` went from
4,047,008 to 4,087,956 KiB (+40 MiB, 1.0%). On M4 Pro the two trees
matched for file bytes, names, modes and symlink targets, and the mixed
tree passed `codesign --verify --deep --strict`. Filesystem compression
metadata can differ. Other archives may have different tradeoffs.

## Reusing compressed chunks across files

The Xcode 27.3 RC repeats about 1.68 GB of 64 KiB chunks (including short
final chunks) in files over 4 KiB. Many duplicates are thousands of chunks
apart. A prototype retaining the last encoded chunk per hash slot added
roughly 600 MB of RSS without a consistent wall-time win. A byte-bounded
FIFO per shard keeps more small encodings resident. It admits chunks that
compress to at most 4/9 of their input size, a cutoff that kept about 1 GB
of potential hits in a 256 MiB FIFO simulation on this fixture. A sampled
fingerprint selects a candidate. The encoder decompresses it and checks
the entire length and contents before reusing it. No cache survives the
extraction. LZ4, plain writes and dry runs skip caching.

Measured 2026-12-12 against `756808c`, release builds, same RC as above,
full verification, fresh APFS output directories, alternating pair order
and 2 s to settle after cleanup. Times include process startup
(`/usr/bin/time -l`). RSS is the maximum observed for each build.

| Machine / codec | Pairs | Baseline mean | With cache | Wall reduction | Peak RSS |
|---|---:|---:|---:|---:|---:|
| M4 Max / default LZBITMAP | 5 | 6.934 s | 6.858 s | 1.1% | 3.12 → 3.37 GiB |
| M4 Pro / LZFSE | 2 | 11.500 s | 10.995 s | 4.4% | 3.13 → 3.36 GiB |

M4 Max baseline / cached seconds in pair order were 6.91/7.18, 6.85/6.67,
6.94/6.76, 6.90/6.84 and 7.07/6.84. The first cached launch took 7.18 s
including startup while the extractor reported 6.6 s. Excluding the first
pair gives 6.94 → 6.78 s (2.3%). Mean CPU time across all five pairs fell
from 94.94 to 92.96 core-seconds. The default gain is small relative to
run-to-run variation. M4 Pro LZFSE pairs were 11.52/10.91 and 11.48/11.08.

The cache holds at most 256 MiB of payload plus 3 MiB of index entries on
64-bit systems. The payload budget also respects 1/8 of the requested
read-ahead window and 1/32 of the uncompressed archive size. Archives
with few duplicates may see no benefit.

## ARM64 LZMA decoder fork (2026-12-12)

`Cargo.toml` patches `lzma-turbo` (`=0.12.2`) via `[patch.crates-io]` to
[`timsutton/lzma-turbo`](https://github.com/timsutton/lzma-turbo) (branch
`arm64-lzma-fast-match-litm`, based on upstream `v0.12.2`). Upstream's
`asm-provenance` job requires the shipped loop to match the 7-Zip SDK byte for
byte, so an upstream proposal would need to preserve that reference loop and
separately validate the optimized variant.

Two changes to `src/lzma/decode_opt/lzma_dec_opt_aarch64.S` paid off on M4
(gated on `target_endian = "little"` in `src/lzma/decode_opt/mod.rs` because
the tail byte shifts `lsr 56`/`lsr 24` assume little-endian AArch64):

- **Word-wide match copies (`Lcopy8` / `Lcopy4`)**: Copy matches in 8- or
  4-byte words when both length and distance allow (`curLen >= 4`, `rep0 >= 4`,
  and `curLen >= 9`, `rep0 >= 8` for `Lcopy8`). The final word ends exactly at
  the end of the match and may overlap the previous store. If the source wraps
  around the dictionary, fall back to the original loop. (In an early prototype
  the last load could reread bytes just overwritten when the wrapped source was
  slightly ahead of the destination; the Xcode RC checksum caught this on
  segment 492.) Adding extra branches to avoid the redundant 4-byte copy on
  `curLen == 4` and route `curLen == 8` to `Lcopy8` was slightly slower on M4
  Pro dry runs (3.805 s vs 3.791 s), so the simpler branch structure was kept.
- **Branchless matched-literal normalization (`LITM_NORM_LSR`)**: Use
  conditional selects for range normalization while decoding matched literals,
  hiding normalization behind the probability-table load dependency. A normal
  call reserves 20 bytes (`LZMA_REQUIRED_INPUT_MAX`) beyond `buf_limit`, while
  a single-symbol call (`buf_start == buf_limit`) guarantees only the bytes
  consumed by that symbol. Dispatching `buf_start == buf_limit` to the portable
  decoder prevents speculative reads past the end of the caller's input slice.
  Applying conditional selects to all normalizations was slower.

`tests/lzma_decoder.rs` checks output, input consumption, status, and errors
against `Lzma2Decoder::new_portable` across a 4 KiB dictionary, short and
near-window match distances, limited input/output slices, truncations, and bit
flips, and maps every streaming/truncated input slice flush against a
`PROT_NONE` guard page on 64-bit Unix so a regression in the single-symbol
guard faults immediately. The fork branch also passes `lzma-turbo`'s full test
suite, `asm_parity`, and front/back `guard_pages` (`--include-ignored`).

### Xcode 27.3 RC results

Full verification, default LZBITMAP, release builds, fresh APFS directories.
Each pair used the same `xaea` revision, changing only `lzma-turbo` (crates.io
`0.12.2` vs `timsutton/lzma-turbo` `arm64-lzma-fast-match-litm`). Full
extractions used `/usr/bin/time -l` with alternating AB/BA pair order and a 2 s
settle after cleanup; dry runs used `scripts/bench.py -d` (1 warmup + 5 runs).

| Machine and baseline | Baseline / patched | Mean before → after | Time saved |
|---|---|---|---:|
| M4 Pro, `2e97fcf`, dry run (5 runs) | 3.997 ± 0.014 s / 3.791 ± 0.006 s (54.0 → 51.2 core-s) | 3.997 → 3.791 s | 5.2% |
| M4 Pro, `2e97fcf`, full (3 AB/BA pairs) | 8.93/8.79, 8.83/8.66, 8.90/8.67 (95.5 → 92.9 core-s) | 8.887 → 8.707 s | 2.0% |
| M4 Max, PR #160 prototype (pre-fallback), full (4 AB/BA pairs) | 6.55/6.43, 6.67/6.44, 6.70/6.51, 6.63/6.57 | 6.638 → 6.488 s | 2.3% |

The pre-fallback prototype on M4 Max predates the `buf_start < buf_limit`
dispatch guard (which does not fire on full AEA segments) and PR #162/#163;
that combined cache and decoder build also verified and extracted Xcode 27.3
beta 2 on the M4 Max.

Other prototypes tested in the same investigation:

- Giving prepared batches to a separate queue with six filesystem writers
  took 7.60–8.29 s on M4 Max with 12, 14 or 16 CPU workers, versus
  6.71–6.77 s for the unified pool (CLI elapsed). Peak RSS fell, but the
  extra queue hurt throughput.
- Having `lzma-turbo` use the final output allocation as the LZMA2 dictionary
  took 3.96 vs 3.99 s in two M4 Pro dry-run pairs. This would require
  another dependency API change for less than 1% in the decode-heavy case.

## APFS output experiments on Xcode 27.3 RC

These were screening runs with temporary release builds, full verification
and checksums, fresh APFS output trees under a .noindex directory, and 3 s
between runs. Times are the extractor's JSON seconds, excluding process
startup. Each experimental cell is one extraction per machine. Keep small
differences in perspective given the spread between baseline runs.

### Adaptive writer limits

On `62a4623` (including the ARM64 decoder fork), the stock pool caps concurrent
filesystem operations at six on M4 Max and five on M4 Pro. It already steers
workers toward decoding when the I/O gate backs up. We also tried varying the
gate itself, keeping compression outside it. The prototypes switched to decode
at one waiter instead of two and counted admissions by limit and occupancy.
The first ramp uses all segments in flight, including active decoders, and
opens fully when no more segments can be scheduled. The second subtracts
active decoders and opens fully when the final segment is claimed. Both ramp
linearly from two to the stock cap over the 160-segment window, rounding down.
The last two policies switch at 120 decoded segments awaiting consumption.

| Policy | M4 Max (s) | M4 Pro (s) |
|---|---:|---:|
| Stock, before / after | 6.45 / 6.64 | 8.15 / 8.33 |
| Ramp with segments in flight | 6.88 | 8.63 |
| Ramp with decoded segments | 6.83 | 8.50 |
| Stock cap, drop to three at 120 | 7.14 | 8.75 |
| Four, rise to stock cap + 2 at 120 | 6.84 | 8.40 |

M4 Max ran in table order, M4 Pro in reverse between the two stock runs.
The first ramp admitted 9,305 of 14,725 batches or streams below the stock
limit on M4 Max. Dropping to three with a deep queue cut system CPU time
to 14.34 s (stock 15.02 / 15.19 s) but took longest to finish. Raising the
limit to eight drove system CPU time to 17.24 s.

### Cloning duplicates and skipping small writes to decmpfs

Earlier builds based on `8febc5d` (PR #160, before the decoder fork) tried
two ways to avoid encoding and setting extended attributes for individual
files. M4 Pro ran the listed variants in table order. M4 Max ran
the variants in reverse after the baseline.

| Policy | M4 Max (s) | M4 Pro (s) | du -sk (KiB) |
|---|---:|---:|---:|
| Stock | 6.60 | 8.33 | 4,047,008 |
| Clone identical files | 7.25 | 9.13 | 4,047,008 |
| Write 112 B through 16 KiB plain | 6.54 | 8.10 | 4,211,660 |
| Write 112 B through 64 KiB plain | 6.33 | 7.92 | 4,559,668 |

- The clone prototype indexed completed nonempty single-piece files by
  SHA-256 and mode and used `clonefile` on a hit. More than 60,000 clones
  succeeded on each machine, yet system CPU time rose from 14.49 to 17.72 s
  on M4 Max and 17.23 to 20.41 s on M4 Pro. Restricting candidates to files
  over 4 KiB still took 8.96 s on M4 Pro. `du` counts shared extents for
  each clone, so these numbers cannot establish physical space savings.
  The prototype trusted earlier paths in a private benchmark tree. Shipping
  this would also require handling replacement or modification of a source.
- The 64 KiB cutoff saved about 4–5% in these runs for 501 MiB more per
  install. The existing LZ4 option on supported macOS versions gives a
  larger speedup per additional MiB (see the original benchmarks).
- A separate scheduling probe spread batches across directories by rotating
  among queue quartiles and advancing to the next mkdir. It took 8.72 s vs
  8.60 s stock on M4 Pro. The extra queue work showed no clear payoff.

## Deferring small files in the unified pool

During a default Xcode 27.3 RC extraction, most of the regular files arrive
early. While the filesystem is busy creating them, the parser stalls and
decoded 16 MiB segments accumulate. Later the workers are busy compressing
large files and the filesystem has capacity. With a quarter of the regular
queue occupied, copy single-piece files up to 8 KiB into batches of 32.
Run those batches on the same workers once the regular queue drops below
one eighth and a filesystem slot is free, or when no other work remains.
This only runs with compression and a separate I/O limit.

The lifetime allowance is 48,000 files and the smallest of 128 MiB,
1/16 of the read-ahead window and 1/64 of the archive's original size.
It covers payload, paths and file entries. A separate capped index checks
for possibly repeated destinations and conservatively drains the queue
before reverting to ordinary scheduling on a match or non-ASCII name.
One diagnostic run held 48,000 files in 1,500 batches with 117.1 MiB
of payload. All the batches were claimed after segment 320 and before
the parser finished.

On the M4 Max (16 cores), compared with `de9bc47`, same release toolchain
and warm Xcode 27.3 RC input, full verification, fresh APFS output trees,
4 s between runs. Times are CLI seconds, excluding process startup.
RSS is from `/usr/bin/time -l`.

| Codec | Pairs | Mean baseline → deferred | Mean peak RSS | Time saved |
|---|---:|---:|---:|---:|
| Default LZBITMAP | 3 | 7.068 → 6.932 s | 3.44 → 2.52 GiB | 1.9% |
| LZ4 | 2 | 5.819 → 5.769 s | 3.33 → 2.46 GiB | 0.9% |

The default pairs in baseline/deferred seconds were 6.960/6.744,
7.042/6.939 and 7.201/7.112, with the deferred build first in the
first pair. LZ4 pairs were 5.872/5.807 and 5.767/5.730 in alternating
order. The time differences were small relative to run-to-run variation.
Peak RSS fell by 26–27% in these comparisons. Other archives may see
higher memory use if the extra buffer does little to reduce the number
of decoded segments in flight.

Reducing the baseline to `--readahead 96` also cut its peak RSS to
2.42 GiB. In two additional pairs it took 7.288/7.441 s compared with
7.023/6.920 s for deferral at the default 160 segments (2.54 GiB).
A recursive comparison checked file bytes, link targets, names, modes
and flags against a stock extraction, including a deferred build run
with `--readahead 8`. All trees used 4,047,008 KiB by `du -sk`.

On the M4 Pro (14 cores), two default LZBITMAP pairs used
`/usr/bin/time -l` wall time including startup. Baseline/deferred took
8.47/8.49 s and 8.52/8.28 s in alternating order (means 8.495 → 8.385 s).
Mean peak RSS fell 14%, from 3.44 to 2.97 GiB. Both machines ran builds
based on `de9bc47` before the opt-in `--dedup` change.

## APFS clone staging and scheduling with `--dedup`

After #168 and #169, we tested changes to clone handling on `9473586` with
the Xcode 27.3 RC, release builds, full verification and LZBITMAP. Each run
used a fresh native APFS output directory. Times are CLI seconds excluding
startup. The single-run variants are exploratory, with repeated baselines
to show the noise. On both machines we waited for other work, including
`fseventsd` activity from previous extractions, to settle between runs.

| Variant | M4 Max (16 cores) | M4 Pro (14 cores) |
|---|---:|---:|
| Stock `--dedup` | 8.35, 8.34, 8.81 | 10.19, 10.61 |
| One private staging directory per worker | 8.56 | — |
| Verify staged clones outside the I/O gate | 8.04, 8.30 | 10.24 |
| Prefer likely duplicates for deferred writes | 8.26 | — |
| Reuse one staging name per private worker directory | 8.59 | 10.84 |
| Reuse name and verify outside the gate | 8.16 | 10.79 |
| Reuse name, verify outside the gate and prefer duplicates | 8.34 | 11.01 |

The verified clone path costs more than the earlier `clonefile` prototype.
For context, the same M4 Pro-built binary took 6.43 s without and 7.89 s
with `--dedup` on M4 Max, and 8.40 s without and 10.19 s with it on M4 Pro.
The M4 Max column above uses builds compiled on that machine. Three
observations informed the decision to keep the existing implementation.

- Sharing the staging directory showed no clear penalty. Reusing a name
  still used exclusive clone creation, private staging, full verification
  and no-clobber publication.
- Releasing the gate between staging and publication looked promising on
  M4 Max, but it cost 29.15–29.74 system CPU seconds versus 26.97–27.23
  stock. M4 Pro rose from 28.48–29.75 to 32.37 system CPU seconds with
  elapsed time inside the baseline range.
- A scheduling hint based on mode, length and the first and last 16 bytes
  deferred 48,000 predicted matches. Full SHA-256 indexing and byte checks
  still decided each clone. All three changes together produced about
  67,000 clones and used 3.53 GiB peak RSS on both machines versus about
  3.7 GiB stock. There was no consistent improvement in elapsed time.

A recursive comparison of the combined prototype with default output on
M4 Pro matched all paths, bytes, link targets, modes and flags, and
`codesign --verify --deep --strict` passed. In an untimed space check on
a separate APFS disk image, the default extraction consumed 4,135,144 KiB
of free space. The combined build cloned 67,099 files and used 3,722,264 KiB,
saving 403 MiB (10%). These are volume free-space deltas, since `du` counts
shared blocks for each file.

## Tail straggler measurement and cooperative parallel chunk compression (not adopted, PR #178)

Measured on Mac mini M4 Pro (14c: 10P + 4E, 64 GiB RAM, APFS) against
`fixtures/Xcode_27.3_Release_Candidate.aea` (9.72 GiB payload, 624 segments,
126,208 files; 16 workers, 5 writers, `--release --features profile`, warm
cache, `.noindex` local APFS temp dir).

### Phase 1: Tail-straggler profiling on `fc993f4`

A temporary 20 ms worker-state sampler plus per-file timing trace across 3
warm passes of each compression mode (`mixed`, `lzbitmap`, `lzfse`, `lz4`)
established:

- **Pre-`parser_done` utilization is ~99% saturated across all modes.** Huge
  mid-archive binaries (`swift-frontend`, `sourcekitdInProc`,
  `lib_InternalSwiftScan.dylib`, `clang`, `libclang.dylib`, 122–166 MiB each)
  take 412–598 ms in `mixed`/`lzbitmap` and 1,080–1,553 ms in `lzfse`, but all
  16 workers are busy during that window; only brief 40–80 ms dips occur near
  the last LZMA segment. Parser `stream_tx` send-blocking is negligible
  (11–109 ms total across 1,116 sends).
- **Post-`parser_done` drain headroom depends strongly on codec** (excluding
  the ~200 ms `linkpass` + dir-mode pass):

| Mode | Total wall | Post-`parser_done` drain | Remaining `comp_cpu` | Avg `Idle+Done` / 16 | Theoretical max recoverable | Leading stragglers |
|---|---:|---:|---:|---:|---:|---|
| `mixed` (default) | ~8.1–8.2 s | 84–116 ms | 0.42–0.74 s | 8.3–10.7 | ~32–60 ms (~0.5%) | `RealityFoundation` (42.6 MiB, 109–114 ms), `VFX` (37.0 MiB, 101–105 ms), `CodeResources` (31.3 MiB, 55–60 ms), `SceneKit` (20.5 MiB) |
| `lzbitmap` | ~8.2–8.4 s | 72–86 ms (or 232 ms if `IoGate`-bound) | 0.35–0.70 s | 8–10 | ~19–45 ms | same tail frameworks |
| `lz4` | ~7.1–7.4 s | 18–35 ms (or 245 ms if `IoGate`-bound) | 0.14–0.27 s | 9–11 | ~12–19 ms | same tail frameworks |
| `lzfse` | ~10.9 s | **291–427 ms** (pure compression, `Fs+Gate` avg ≤ 0.18) | **1.24–2.13 s** | **11.0–11.6** | **~141–206 ms** (~1.3–2.0%) | `LLDB` (182.9 MiB, 2,926 chunks, 1,439–1,553 ms encode running 290–427 ms past `parser_done`), `CoreRealityIO` (92.4 MiB, 595 ms), `VFX` (37.0 MiB, 286 ms), `RealityFoundation` (42.6 MiB, 288 ms), `ModelIO` (47.3 MiB, 380 ms), `CoreRE` (80.9 MiB, 553 ms) |

For `LLDB` under `lzfse`, the parser had already pushed all 13 segments into
`sync_channel(16)` well before `parser_done`; ~50–64 MiB of already-decoded
pieces sat buffered in `rx` while the single owner worker encoded them
serially at ~0.49 ms/chunk.

### Phase 2: Cooperative 64 KiB stripe prototype (rejected)

A prototype (PR #178) encoded the first `GIVE_UP_AFTER` (2 MiB, exact 32-chunk
boundary) of large multi-segment `StreamTask`s (`size >= 4 MiB`) sequentially
to preserve cheap incompressible early-bail, then exposed 512 KiB (8 × 64 KiB)
zero-copy stripes on `SharedPool` at strictly lowest scheduling priority so
otherwise-idle workers could help compress tail stragglers.

Alternating stock (`fc993f4`) vs cooperative-stripe runs on M4 Pro (`--release
--features profile`, `XAEA_STATS=1`, `/usr/bin/time -l`):

| Mode | Pairs | Stock drain barrier | Par drain barrier | Stock wall (range) | Par wall (range) | Typical wall Δ | Peak RSS | `du -sk` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `lzfse` | 7 | 0.26–0.40 s (med 0.34 s) | **0.12–0.19 s (med 0.16 s)** | 10.88–11.24 s | 10.70–11.12 s | **−100 to −130 ms** (6/7 wins) | ~2.7 GiB (flat) | 3,761,452 K (identical) |
| `mixed` (default) | 9 | 0.09–0.12 s (med 0.10 s) | **0.01–0.08 s (med 0.04 s)** | 8.14–8.38 s | 8.08–8.41 s | **−40 to −60 ms** (flat CPU) | ~3.0 GiB (flat) | 4,086,784 K (−1.17 MiB) |
| `lzbitmap` | 2 | 0.07–0.09 s | **0.03–0.04 s** | 8.54–8.64 s | 8.41–8.54 s | **−100 to −130 ms** | ~3.3 GiB (flat) | 4,045,836 K (−1.17 MiB) |
| `lz4` | 2 | 0.03–0.04 s | **0.01 s** | 7.13–7.26 s | 7.16–7.26 s | ~0 ms (flat) | ~3.0 GiB (flat) | 4,869,472 K (−1.12 MiB) |

The prototype was closed without merging: on the default `mixed` codec (and
`lz4`), the ~40–60 ms (~0.5%) saving sits inside run-to-run noise and does not
justify ~1,150 lines of additional `SharedPool` priority, stripe state-machine,
and out-of-order reassembly complexity. Even under opt-in `lzfse`, the gain is
only ~1%.

## Re-measuring

```sh
cargo build --release
XAEA_STATS=1 ./target/release/xaea extract fixtures/Xcode_27.3_Release_Candidate.aea /tmp/out
# prints: parse+dispatch time, writer drain time — the two numbers that
# tell you which side of the pipeline is the bottleneck.
./scripts/verify.sh <new-tree> <oracle-tree>   # correctness gate, always
```

For A/B timing use `scripts/bench.py`: hyperfine over a real
`extract` (wiping the output dir before each run), any number of named
variants, plus machine/rev header and a mean/σ/min/CPU/peak-RSS/MiB/s
table. `-d` for dry-run, `-r`/`-w` for runs/warmups, `-h` for the rest:

```sh
scripts/bench.py fixtures/Xcode_27.3_beta_2.aea 'liblzma=--decoder liblzma' 'libcompression=--decoder libcompression'
scripts/bench.py -d -r 10 fixtures/Xcode_27.3_beta_2.aea 'w4=-w 4' 'w6=-w 6'
```

Warm the cache first (extract once to /dev/null-ish, or just discard the
first run). The CI `perf` workflow (hyperfine, warmup run, throughput =
payload bytes / mean wall) tracks the same numbers on every PR; a budget
gate (fail the run above N seconds) is planned there.

Platform caveat: all of the above was tuned on macOS/APFS by design. On
Linux the code builds and runs cleanly, but treat the defaults as
starting points — re-run the grid via `--jobs`/`--writers` before
trusting them.

To benchmark on local Linux hardware via Kubernetes (see `~/git/homelab/k8s/bench/`),
use `scripts/bench_k8s.py`. It cross-compiles `xaea` with `cargo zigbuild`, caches
`.aea` fixtures on the runner's persistent XFS volume, checks node quietness
before and after each run, and executes `scripts/bench.py` (or `--stats` with
`--features profile` and `XAEA_STATS=1`) against `--fs xfs|ext4|tmpfs`:

```sh
scripts/bench_k8s.py --status
scripts/bench_k8s.py -d fixtures/Xcode_27.3_beta_2.aea 'lzma-turbo=--decoder lzma-turbo' 'liblzma=--decoder liblzma'
scripts/bench_k8s.py --fs xfs fixtures/Xcode_27.3_beta_2.aea 'w4=-w 4' 'w8=-w 8' 'w12=-w 12'
scripts/bench_k8s.py --stats Xcode_27.3_beta_2.aea
```

## Incremental APFS extraction (`--dedup-from <DIR>`)

`--dedup-from archive` is the intra-archive mode called `--dedup` in earlier
benchmarks. `installed-xcodes` queries Spotlight on the destination volume;
`all` enables both. Explicit paths bypass Spotlight. The measurements below
used the original `--base` prototype, before Spotlight and bundle ID checks.

On macOS/APFS, consecutive Xcode releases share a large fraction of unchanged
files. Measuring overlap between `Xcode_27.3_beta_2.aea` (`Xcode-beta.app`)
and `Xcode_27.3_Release_Candidate.aea` (`Xcode.app`, 126,208 regular files,
9.717 GiB logical, 3.899 GiB physical under default `mixed` compression) on an
M4 Max showed:

* **Exact relative-path match** (accounting for top-level bundle rename
  `Xcode-beta.app` → `Xcode.app`): 116,191 / 126,208 files (92.1%),
  4.143 / 9.717 GiB logical (42.6%), 1.780 / 3.899 GiB physical (45.7%).
* **Cross-path content match** (renamed/moved identical files): only 40 extra
  files (0.006 GiB logical, 0.16% of matchable bytes). Because exact relative
  path captures 99.84% of all matchable bytes, `--dedup-from` uses direct O(1)
  path lookup without recursively indexing the source tree.
* **Size distribution of unchanged files**: files ≥ 128 KiB are only 3,895
  files (3.4% of unchanged files) yet account for ~66% of unchanged physical
  bytes (1.15 GiB); files < 64 KiB are ~109k files whose clone + verify +
  rename syscall cost exceeds direct writes.
* **APFS `fclonefileat` on `UF_COMPRESSED` files**: preserves `UF_COMPRESSED`
  and `com.apple.decmpfs` (inline and resource-fork), shares physical blocks
  between source and clone, and keeps source and clone independently editable
  (copy-on-write).

### Design and safety invariants

For files ≥ 128 KiB (`DEFAULT_MIN_BYTES`), each worker:

1. Resolves the archive-relative path against one or more `--dedup-from` roots in
   order (handling exact matches, pointing directly at a renamed bundle like
   `Xcode-beta.app`, or pointing at a parent directory such as `/Applications`
   containing multiple sibling bundles). Each `--dedup-from` directory is snapshotted
   once up front before extraction writes into the output directory so
   extracting directly into `--dedup-from` (e.g. `xaea x --dedup-from /Applications
   Xcode.aea /Applications`) never matches the new output bundle. Within a
   parent directory, Xcode discovery considers only immediate `Xcode*.app`
   children (case-insensitive) with bundle ID `com.apple.dt.Xcode`.
   Explicit bundles and Spotlight results can have arbitrary names.
   Candidates are deduplicated by `(dev,
   ino)` to avoid checking symlink aliases twice, and ordered newest `mtime`
   first (breaking ties by real directory before symlink, then descending
   natural stem order).
2. Opens each candidate with `O_NOFOLLOW | O_NONBLOCK`, checks same-device,
   exact size, and compatible compression flags (`--no-compress` rejects
   `UF_COMPRESSED`; explicit `--compress-algo` requires a matching codec;
   default `mixed` accepts any standard kernel-readable APFS decmpfs codec).
3. For batch files ≥ 64 KiB, probes tail 32 KiB (catches Mach-O
   `LC_CODE_SIGNATURE` changes immediately, even with trailing signature
   padding), head 4 KiB, and mid 4 KiB before calling `fclonefileat`.
4. Stages the clone via `fclonefileat(..., CLONE_NOOWNERCOPY)` into a
   per-worker `0o700` staging directory on the output volume, verifies xattrs
   (only `com.apple.provenance` allowed beyond hidden compression xattrs),
   adjusts permissions if needed, and reads back every byte of the private
   staged clone (256 KiB reads) against the decoded archive payload — ruling
   out TOCTOU races on a concurrently modified base tree.
5. Atomically publishes the verified clone with `renameatx_np(..., RENAME_EXCL)`
   under `IoGate`. Multi-piece streaming files (e.g. `CoreTypes.pkg`, 298 MiB)
   verify incrementally per piece, failing over to subsequent bases if a later
   piece diverges, and replay the already-verified prefix from the private
   clone if no base matches.

### Physical APFS disk space and speed (M4 Max, Xcode 27.3 RC)

Physical volume delta measured via `df -k` on a dedicated 20 GiB APFS sparse
image (stock RC adds +4,078.1 MiB on top of Beta 2):

| Threshold | Scenario | Physical delta | Saved vs stock | Cloned files |
|-----------|----------|---------------:|---------------:|-------------:|
| 64 KiB | Beta 2 → RC (`mixed`) | +2,822.3 MiB | 1,256.4 MiB (30.8%) | 6,960 |
| 128 KiB (default) | Beta 2 → RC (`mixed`) | +2,902.5 MiB | 1,175.6 MiB (28.8%) | 3,895 |
| 64 KiB | RC → RC (`mixed`) | +707.4 MiB | 3,371.3 MiB (82.7%) | 10,108 |
| 128 KiB (default) | RC → RC (`mixed`) | +818.3 MiB | 3,259.8 MiB (79.9%) | 6,194 |

5-round alternating benchmark on M4 Max (`Xcode_27.3_Release_Candidate.aea`,
default `mixed`, median / mean across 5 alternating rounds):

| Mode | Wall (median / mean) | User CPU (mean) | Sys CPU (mean) | Peak RSS (mean) | Cloned |
|------|---------------------:|----------------:|---------------:|----------------:|-------:|
| Stock (`mixed`) | 6.82 s / 6.76 s | 71.83 s | 17.95 s | 2,620 MiB | — |
| `--dedup-from` Beta 2 (128 KiB, default) | 6.76 s / 6.73 s | 65.92 s | 21.29 s | 2,611 MiB | 3,895 |
| `--dedup-from` Beta 2 (64 KiB) | 6.93 s / 6.85 s | 65.13 s | 22.43 s | 2,611 MiB | 6,960 |
| `--dedup-from` RC (64 KiB) | 5.84 s / 5.82 s | 50.25 s | 23.77 s | 1,893 MiB | 10,108 |

128 KiB was chosen as the default threshold: it beats stock wall time in every
round on Beta 2 → RC (saving ~6 s user CPU) while keeping 94% of the 64 KiB
physical disk savings (1,175.6 MiB vs 1,256.4 MiB). Under `--compress-algo
lzbitmap` (3 alternating rounds), stock averaged 7.07 s, Beta 2 → RC averaged
7.07 s (2,900 cloned), and RC → RC averaged 6.04 s (5,681 cloned, −14.6%).

Full verification against a stock RC extraction confirmed 100% identical
structure, modes, symlinks, and byte-for-byte contents across all 167,551
entries (126,208 regular files), `codesign --verify --deep --strict` passed,
base tree metadata/hashes remained untouched, and mutating both plain and
`UF_COMPRESSED` cloned files left the base tree unchanged.

#### Multi-base and `/Applications` scanning overhead (M4 Max, Xcode 27.3 RC)

Across 5 alternating rounds on M4 Max (`Xcode_27.3_Release_Candidate.aea`,
default `mixed`, CLI wall seconds, 3,895 cloned files; 1,838 files ≥ 128 KiB
have identical size but different bytes vs Beta 2, 460 have different size,
and 1 is missing):

| Mode | Wall (median / mean / min) | Cloned |
|------|---------------------------:|-------:|
| Stock (`mixed`) | 6.557 s / 6.565 s / 6.455 s | — |
| 1-base (`--dedup-from Xcode_27.3_beta_2.app`) | 6.570 s / 6.518 s / 6.315 s | 3,895 |
| 5-base (4 empty miss + Beta 2) | 6.483 s / 6.481 s / 6.364 s | 3,895 |
| 5-base (`--dedup-from <apps>`, 5 full Beta 2 clones + symlink alias + 3 unrelated `.app`s) | 6.998 s / 6.939 s / 6.824 s | 3,895 |

Checking 4 older bundles that miss via `ENOENT` added zero measurable wall
time. The 5-full-clone stress test (worst case where every one of the 1,838
same-size modified files opens and probes across all 5 bundles) added ~0.37 s
(+5.7%) over stock; shrinking the tail probe from 32 KiB to 4 KiB regressed
this case to 7.204 s mean (+0.56 s) because Mach-O code signatures frequently
have identical trailing 4 KiB padding, so the 32 KiB tail probe was kept.
Extracting directly into the `--dedup-from` parent directory (`xaea extract --dedup-from
<apps> RC.aea <apps>`) cloned all 3,895 files without colliding with the new
`Xcode.app` and passed `codesign --verify --deep --strict`.
