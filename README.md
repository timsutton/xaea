# xaea

xaea is a CLI that can extract the Xcode app from an [AEA archive](https://theapplewiki.com/wiki/Apple_Encrypted_Archive) about 5 times faster than the built-in tools on macOS. It's written in Rust and runs on both macOS and Linux.

Apple now distributes Xcode on [developer.apple.com](https://developer.apple.com/download/all/) as an [AEA archive](https://theapplewiki.com/wiki/Apple_Encrypted_Archive). [Xcode 27.3 is the final release supporting the `.xip` format](https://developer.apple.com/documentation/xcode-release-notes/xcode-27_3-release-notes#Xcode-AEA), so subsequent releases will be AEA-exclusive.

This project is inspired by Saagar Jha's [unxip](https://github.com/saagarjha/unxip), and aims to make its LZMA decoding and file-writing tasks as performant as possible, while keeping the space-saving benefits of APFS compression (on macOS) and file integrity features of the AEA format.

**Note:** This tool is very new and not widely tested, its code is written nearly entirely by LLMs, and its command-line interface / behavior may change prior to its 1.0 release.

## Installation

### Homebrew

On macOS or Linux:

```sh
brew install --formula timsutton/formulae/xaea
```

This installs a prebuilt binary on Linux and on Apple Silicon Macs running macOS 26 or later. On other Macs, it builds from source.

On any Mac, you can instead install the signed and notarized universal binary as a cask:

```sh
brew install --cask timsutton/formulae/xaea
```

### Manually

Prebuilt macOS and Linux binaries can be downloaded directly from [GitHub
releases](https://github.com/timsutton/xaea/releases/latest).

### Build from source

`xaea` is a standard Rust build: `cargo install --path .` will install the release-optimized binary into your `~/.cargo/bin` directory.

## Usage

Run `xaea -h` for full usage instructions, but here are some examples:

```sh
# Extract into the current directory
xaea extract Xcode_27.3.aea

# ...or into a given directory
xaea extract Xcode_27.3.aea /Applications

# Inspect + fully verify (MACs, checksums, signature chain)
xaea inspect Xcode_27.3.aea --verify

# Dump a single file from the archive to stdout
xaea cat Xcode_27.3.aea Xcode.app/Contents/Info.plist | plutil -p -
```

## Benchmarks

Xcode 27.3 archive (2.02 GiB compressed → 9.72 GiB payload,
30,087 dirs / 126,208 files / 11,257 links), mean of 5 runs after warmup:

| tool / options | MacBook Pro M4 Max (16c / 128 GB) | Mac mini M4 Pro (14c / 64 GB) | usage on disk |
|---|---:|---:|---:|
| `xaea` (defaults, full verification) | 6.6 s | 7.8 s | 3.90 GiB |
| `xaea --compress-algo=lz4 --no-checksums` (faster) | 5.6 s | 6.7 s | 4.64 GiB |
| `xaea --compress-algo=lzfse` (smaller) | 9.4 s | 10.8 s | 3.59 GiB |
| Apple's `archiveutil extractXcodeAEA` | 38.6 s | 37.6 s | 3.90 GiB |

**TL;DR**: `xaea` produces the same result as `archiveutil` roughly **5–6× faster**.

* **`--compress-algo=lz4 --no-checksums`** is the fastest option that still uses APFS compression: `lz4` (falls back to `lzbitmap` on older macOS) uses ~20% more disk space than `lzbitmap` (still >50% smaller than uncompressed), and `--no-checksums` skips only the post-decompression SHA-256 pass while still verifying the signature, certificate chain, and HMACs over every compressed byte on disk.
* **`--no-compress`** skips APFS compression for even faster extraction at ~2.6× the disk usage (adding `--no-checksums` reaches 4.5 s on M4 Max / 5.7 s on M4 Pro).
* **`--compress-algo=lzfse`** optimizes for minimum disk space (3.59 GiB; 9.4 s on M4 Max / 10.8 s on M4 Pro). See [PERFORMANCE-NOTES.md](doc/PERFORMANCE-NOTES.md) for the full breakdown.

## More details

On macOS, [Apple's `libcompression` framework](https://developer.apple.com/documentation/compression/compression_lzma) can also be used for LZMA decoding instead of the default [`lzma-turbo`](https://crates.io/crates/lzma-turbo/) by passing `--decoder=libcompression` (it is already used for APFS transparent compression when writing extracted files).

AEA is also used by Apple to distribute other material, such as restore images. Extracting these is outside of the scope of the tool for now. See the [ipsw](https://github.com/blacktop/ipsw) tool. The format used for the Xcode image distribution uses AEA for its signing/integrity features, not for encryption.

## Documentation

The format was reverse-engineered against a real Apple artifact and documented (including four errata in the public spec) in [FORMAT-NOTES.md](doc/FORMAT-NOTES.md). The measured history behind the benchmarks — architecture rationale, tuning data, rejected experiments — is in [PERFORMANCE-NOTES.md](doc/PERFORMANCE-NOTES.md). Exit codes are a stability contract scripts can branch on; the full table is in [ERROR-CODES.md](doc/ERROR-CODES.md). More details on file verification/fidelity features in [VERIFICATION.md](doc/VERIFICATION.md).

## Acknowledgments

* [saagarjha/unxip](https://github.com/saagarjha/unxip) — the inspiration for this tool, it proved that extracting Xcode distributions could be several times faster than Apple's own tooling and in attempting to push the limits against APFS.
* [kinnay/AEA repo's FORMAT.md](https://github.com/kinnay/AEA/blob/main/FORMAT.md) — the starting
  point for the envelope layout; the errata found against Apple's real artifact are documented in doc/FORMAT-NOTES.md.
* [Apple Encrypted Archive on The Apple Wiki](https://theapplewiki.com/wiki/Apple_Encrypted_Archive) - Another detailed description of the AEA format.
