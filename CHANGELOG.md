# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/).

## Unreleased

### Changed

* Parallel symlink creation during `xaea extract` now spreads worker claims across distant archive subtrees and reuses path buffers to avoid per-link heap allocations and APFS directory lock contention.
* On Apple Silicon, `xaea extract` now sizes default APFS writer concurrency from the P-core L2 cluster width (`hw.perflevel0.cpusperl2`), reserving one core on 6+-core clusters during compressed extraction to reduce APFS lock contention.

## 0.3.1 - 2026-12-12

### Added

* On macOS, the new opt-in `extract --dedup` stores duplicate files as
  independently editable APFS clones and may slow extraction. In one Xcode
  27.3 RC extraction with `lzbitmap` compression, it saved 413 MiB
  (10.2%), reducing disk usage from 3.94 GiB to 3.54 GiB.

### Changed

* On macOS, `extract` now defaults to `--compress-algo mixed`, using LZ4 for
  small files and likely text and LZBITMAP for the rest. Older Macs fall
  back to LZBITMAP, which you can also select with `--compress-algo lzbitmap`.
* During compressed extraction on macOS, `xaea` can now defer small writes
  when the filesystem is busy. On an M4 Max this reduced peak memory by
  about 27% and cut default Xcode 27.3 RC extraction time by about 2%.
* On little-endian ARM64 (Apple Silicon and Linux aarch64), LZMA decoding now
  uses an optimized `lzma-turbo` fork (`timsutton/lzma-turbo`) with 4/8-byte
  match copies and branchless matched-literal normalization (~5% faster
  `extract --dry-run` and ~2% faster full Xcode extraction on M4 Pro).
* On macOS, `extract` reuses compressed data for repeated chunks in AEA
  archives with `lzbitmap` and `lzfse`. This saves encoding work at the cost
  of up to 256 MiB of cached data.

### Removed

* `--decoder liblzma`: dropped the vendored xz-utils (`liblzma-sys`) decoder
  backend in favor of the `lzma-turbo` default (~39% faster on Apple
  Silicon).

### Security

* Header and segment MAC verification now compares computed and stored
  HMAC-SHA256 values in constant time, per CommonHMAC.h's
  `timingsafe_bcmp` contract; SHA-256 checksum comparisons (non-secret
  values) are unchanged.

## 0.3.0 - 2026-12-09

### Added

* `xaea extract --compress-algo <lzbitmap|lz4|lzfse>`: choose the APFS
  transparent compression algorithm on macOS (`lzbitmap` default, `lz4` for
  ~15%–20% faster extraction at ~20% higher disk usage on macOS 27+ (with
  fallback to `lzbitmap` if unsupported), or `lzfse` for ~7% smaller disk usage
  at slower speed).
* `extract --no-checksums`: skip per-segment SHA-256 verification over
  decompressed bytes while keeping signature, certificate-chain, and
  header/segment HMAC checks (still authenticating every compressed byte on
  disk before decoding).

### Changed

* APFS compressed extraction now matches APFS's 128-byte B-tree inline xattr
  boundary (storing `≤ 111 B` raw inline with zero blocks, keeping `112–4096 B`
  files plain unless they compress to `≤ 128 B`, and raising the `> 4 KiB`
  inline xattr cap to XNU's 3802-byte limit), cutting another ~5%–6% off
  compressed extraction wall time at identical on-disk block usage.
* Replaced the fixed decoder/writer thread split with a unified work-stealing
  worker pool, directory-boundary batching, full-batch pre-encoding outside a
  bounded APFS I/O gate, and leaner extraction syscalls/decoding (reusable
  `Lzma2Decoder`, CommonCrypto SHA-256/HMAC on macOS, `fsetattrlist` +
  `O_CREAT|O_EXCL` mode handling), cutting compressed extraction wall time by
  ~7%–10% (~4%–5% on `--no-compress` and `--dry-run`) with identical on-disk
  output.

### Fixed

* End `SIGINFO` (Ctrl-T) / `SIGUSR1` progress reports with a newline instead of
  overwriting in place, preventing the macOS/BSD kernel `load:` line from
  interleaving with the previous status line.

## 0.2.2 - 2026-12-05

### Added

* Build `xaea` with `bazel build //:xaea` using the existing Cargo manifest
  and lockfile. Add `--config=release` for an optimized build with fat LTO.
  The [Bazel build guide](doc/BUILDING-WITH-BAZEL.md) also covers optional remote
  caching and Linux remote execution from macOS or Linux.
* Run the unit and integration suites with `bazel test //:tests`.
* Releases publish signed SLSA build provenance for the archives, checksums file
  and binaries; check one with `gh attestation verify <file> --repo timsutton/xaea`.

### Changed

* Default decoder count (`--jobs`) for compressed extraction is now `cores/2`
  (min 2) instead of `cores-1`, keeping plain (`--no-compress`) and `--dry-run`
  at `cores-1`. On M4 Max (16c), this cuts default compressed extraction wall
  time by ~7% (−0.66 s) and peak RSS by ~0.85 GiB (−22%) by avoiding P-core
  contention with the 10 encoding writers.
* Segment HMAC-SHA256 verification now runs inline inside the decoder threads
  using a reusable read buffer instead of a separate full-file mmap pass,
  reducing peak RSS by ~2 GiB on Xcode archives (~34%–66% lower depending on
  mode) and verifying every segment's MAC before decoding or writing (including
  in `xaea cat`).
* Reduced writer hot-path and end-of-run tail overhead (coalesced single-piece
  file dispatch, zero-fill-free LZBITMAP encoding, stack-buffered inline
  `decmpfs` xattrs, cache-line-padded writer load counters, parallel flush
  barriers, and allocation-lean symlink independence checks hidden behind the
  final drain), cutting ~2.3%–2.5% wall time on `--no-compress` and ~0.5–0.6 s
  CPU on compressed extraction.
* Release binaries are ~23% smaller (2.9 MB → 2.2 MB on macOS arm64):
  `codegen-units = 1`, `strip = "symbols"`, and `panic = "abort"` in the
  release profile.

## 0.2.1 - 2026-11-24

### Added

* `xaea cat <archive> <member>`: write one regular file from an archive to
  stdout (e.g. `xaea cat Xcode.aea Xcode-beta.app/Contents/Info.plist | plutil -p -`),
  without extracting the tree.
* `--decoder lzma-turbo`, now the default decoder: segments are decoded with the
  lzma-turbo crate (a Rust port of 7-Zip's LZMA decoder), ~20% less decode CPU
  than liblzma on Apple Silicon. `--decoder liblzma` selects the previous default.

### Changed

* Improved readability in `--help` usage.

## 0.2.0 - 2026-11-22

### Added

* Documented exit codes as a stability contract: 0 success, 2 usage, 3
  unreadable input, 4 rejected archive, 5 verification failure, 6 extraction
  failure, 1 generic (126–128 and ≥128 stay reserved for shell/signal
  conventions). Full table in [doc/ERROR-CODES.md](doc/ERROR-CODES.md).
* CI now proves the signature checks reject bad archives, instead of only
  that good ones pass: the test suite derives corrupt variants of its signed
  synthetic archive — wrong signature bytes, a malformed signature, dirty
  signature padding, a certificate chain that does not verify, a truncated
  envelope — and requires each to be refused with a named reason and no
  output written.
* One-letter subcommand shorthands: `xaea x` for `extract` and `xaea i` for
  `inspect`.
* `extract --readahead N`: how many decoded segments are buffered ahead of
  the writers. The default now scales with your RAM, which speeds up large
  extractions at the cost of some memory; lower it to use less.
* On macOS, `extract` now stores files with transparent APFS compression by
  default, as Apple's `archiveutil` does. An Xcode install takes about
  3.9 GiB on disk instead of about 10 GiB, and extraction takes about 50%
  longer (still ~3× faster than `archiveutil`). `--no-compress` writes plain
  files as before. Volumes that can't hold compressed files (exFAT, most
  network shares) get plain files automatically; `--compress` makes that
  fallback print a warning.
* `profile` cargo feature (`cargo build --features profile`): prints a
  per-stage timing breakdown (`XAEA_STATS=1`) or a live timeline
  (`XAEA_TL=1`) for performance investigations. No cost when not enabled.
* `xaea completions <shell>` prints a shell-completion script (bash, zsh,
  fish, elvish, powershell) generated from the binary's own argument parser.
* `-` as the archive path of `inspect` or `extract` reads the archive from
  standard input (`curl ... | xaea extract - outdir`). The bytes are
  spooled to a private temporary file first, so every integrity check —
  including the end-of-file geometry check — runs exactly as it does for a
  file.

### Changed

* Performance improvements yielding roughly 10% faster extraction:
  * Faster final symlink pass ([PR 55](https://github.com/timsutton/xaea/pull/55))
  * Fewer syscalls, a faster LZMA decoder, and a deeper read-ahead ([PR 38](https://github.com/timsutton/xaea/pull/38)). On Apple Silicon the decode-only gain is carried by the xz 5.8.4 crate swap (~4% on an M4 Max), not by the one-shot decode call or the removed per-segment copy

* `extract` now takes the output directory as an optional
  positional argument (`xaea extract FILE [OUT_DIR]`) instead of the
  required `-o/--out` flag. It defaults to the current directory, which may
  be non-empty, but it will abort if there exists already a matching payload
  path in the destination.

### Removed

* The `-o/--out` option of `extract` (see above).
* The `--quarantine` extract option (macOS `com.apple.quarantine` tagging).

## 0.1.3 - 2026-11-19

### Changed

* macOS release binaries are Developer ID-signed (hardened runtime) and
  notarized by the Release workflow.

## 0.1.2 - 2026-11-19

### Changed

* Universal binary release for macOS.

## 0.1.1 - 2026-11-19

### Changed

* CI Builds releases on macOS.

## 0.1.0 — 2026-11-19

First release.

### Added

* `unaea inspect` — parses the AEA1 envelope (root header, clusters,
  segments, auth pairs, signature) and reports geometry, key material
  offsets, and signing info; `--verify` folds in root/cluster/segment
  HMACs, per-segment SHA-256 checksums, the ECDSA content signature, and
  certificate-chain policy, exiting non-zero if any check fails so the
  command is usable in CI.
* `unaea extract` — full AA01 object-stream extraction with a parallel
  pipeline: out-of-order `pread` + LZMA decoder threads, a zero-syscall
  reorder/parse/dispatch thread, and writer threads that execute every
  filesystem syscall via per-writer FIFO channels.
* Verification **by default** on extract: upfront signature + chain
  policy (every link verifies, issuers are `CA:true`, validity enforced,
  SHA-1 suites rejected), header MACs, inline per-segment checksums gating
  each write, and a segment-MAC pass run concurrently with the pipeline
  and joined before the final pass. `--no-verify` opts out.
* Extraction safety policy: absolute paths rejected, `..` clamped to the
  output root, symlinks created in a final pass with a tar-link-attack
  guard, directory modes deferred until after the subtree exists,
  setuid/setgid/sticky stripped; optional `--quarantine` on macOS.
* Live progress report on Ctrl-T (`SIGINFO`; `SIGUSR1` on Linux).
* `--jobs` / `--writers` / `--dry-run` / `--prealloc` / `--json`.
* Test suite: unit tests for the key tree, format, and signature code;
  an end-to-end suite that builds a fully signed synthetic AEA at test
  time (`scripts/make_test_aea.py`) covering multi-cluster geometry,
  spec errata, tamper detection, and symlink-attack archives;
  fixture-gated tests re-checking every documented fact against a real
  Apple archive.
* Documentation: README, FORMAT-NOTES.md (format reverse-engineering
  notes including four errata in the public spec), CHANGELOG.md.
