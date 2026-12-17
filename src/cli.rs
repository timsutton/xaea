//! Command-line interface definition.

use crate::decmpfs::CompressAlgo;
use crate::extract::Compress;
use crate::xz::XzDecoder;
use clap::{Args, Parser, Subcommand};
use clap_complete::Shell;
use std::path::PathBuf;

/// xaea — fast extractor for Apple Encrypted Archives (Xcode edition)
#[derive(Parser)]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Parse and (optionally) verify an AEA file
    #[command(visible_alias = "i")]
    Inspect(InspectArgs),
    /// Extract an AEA's payload (e.g. `Xcode.app`) into a directory
    #[command(visible_alias = "x")]
    Extract(ExtractArgs),
    /// Print a shell-completion script to stdout (e.g. `xaea completions zsh`)
    Completions(CompletionsArgs),
    /// Write one regular file from an archive to stdout (e.g. `xaea cat Xcode.aea Xcode.app/Contents/Info.plist | plutil -p -`)
    #[command(visible_alias = "c")]
    Cat(CatArgs),
}

// Plain comments, not doc comments, on the argument structs: clap would
// otherwise take them as the subcommands' help text.

#[derive(Args)]
pub struct InspectArgs {
    /// Archive path; `-` reads the archive from standard input
    pub file: PathBuf,
    /// Machine-readable output
    #[arg(long)]
    pub json: bool,
    /// Verify MACs, signatures and all segment checksums
    #[arg(long)]
    pub verify: bool,
    /// Skip the full checksum pass when used with --verify
    #[arg(long)]
    pub no_checksums: bool,
    /// LZMA decoder: `lzma-turbo` (Rust port of 7-Zip's decoder, the
    /// default) or `libcompression` (Apple's OS-provided library; macOS only)
    #[arg(long, value_enum, default_value_t = XzDecoder::LzmaTurbo)]
    pub decoder: XzDecoder,
}

#[derive(Args)]
pub struct ExtractArgs {
    /// Archive path; `-` reads the archive from standard input
    pub file: PathBuf,
    /// Directory to extract into (created if missing; default: the
    /// current directory). Aborts before writing anything if the
    /// archive's top-level entry (e.g. `Xcode.app`) already exists there.
    #[arg(default_value = ".")]
    pub out_dir: PathBuf,
    /// Machine-readable summary
    #[arg(long)]
    pub json: bool,
    /// Parse and decode everything, but write no files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip all integrity and authenticity checks (signature, cert chain,
    /// MAC, checksums). Only for trusted or damaged archives: a tampered
    /// or corrupt archive extracts silently. You can still validate the
    /// extracted app afterwards with `codesign --verify --deep --strict`.
    /// Verification is on by default.
    #[arg(long)]
    pub no_verify: bool,
    /// Skip per-segment SHA-256 checksums over decoded bytes while keeping
    /// signature, certificate chain, and header/segment HMAC verification.
    /// Every compressed byte on disk is still authenticated before decoding;
    /// skips only the post-decompression hash pass.
    #[arg(long)]
    pub no_checksums: bool,
    /// Worker threads in the shared decode/encode/write pool (default:
    /// cores+2, or cores for --dry-run)
    #[arg(short, long)]
    pub jobs: Option<usize>,
    /// Max concurrent filesystem writers / APFS I/O slots (default: 4–6
    /// scaled by cores when compressing, 6 when --no-compress)
    #[arg(short = 'w', long)]
    pub writers: Option<usize>,
    /// Decoded segments (~16 MiB each) buffered ahead of the parser
    /// (default: 1/8 of RAM worth, at most 160, at least decoders+4).
    /// The start of an Xcode archive is file-heavy and filesystem-bound;
    /// a deep buffer lets decoders run ahead meanwhile so the large-file
    /// tail is not decode-bound afterwards. Costs memory (up to ~+2 GiB
    /// peak vs 19); lower it on small machines.
    #[arg(long)]
    pub readahead: Option<usize>,
    /// Pre-reserve each file's extents before writing (helps on some
    /// volumes; measured neutral-to-worse on APFS/NVMe, so off by default)
    #[arg(long)]
    pub prealloc: bool,
    /// LZMA decoder: `lzma-turbo` (Rust port of 7-Zip's decoder, the
    /// default) or `libcompression` (Apple's OS-provided library; macOS only)
    #[arg(long, value_enum, default_value_t = XzDecoder::LzmaTurbo)]
    pub decoder: XzDecoder,
    /// Save disk space by cloning duplicate files on APFS (macOS only).
    /// Files remain independently editable. May slow extraction. Falls
    /// back to ordinary writes when cloning is unavailable.
    #[cfg_attr(target_os = "macos", arg(long))]
    #[cfg_attr(not(target_os = "macos"), arg(skip))]
    pub dedup: bool,
    /// Extract incrementally against one or more existing trees (e.g.
    /// `/Applications` or previous `Xcode.app` bundles) by cloning
    /// unchanged files on APFS (macOS only). May be repeated; bases are
    /// searched in order. Cloned files are verified byte-for-byte, remain
    /// independently editable, and fall back to ordinary writes if
    /// modified or missing.
    #[cfg_attr(target_os = "macos", arg(long, value_name = "DIR"))]
    #[cfg_attr(not(target_os = "macos"), arg(skip))]
    pub base: Vec<PathBuf>,
    /// Store files using APFS compression (default on macOS)
    #[arg(long, overrides_with = "no_compress")]
    pub compress: bool,
    /// Skip APFS file compression for speed, using roughly 3x the disk
    /// space (default on Linux)
    #[arg(long, overrides_with = "compress")]
    pub no_compress: bool,
    #[arg(
        long,
        value_enum,
        conflicts_with = "no_compress",
        hide_possible_values = cfg!(target_os = "macos")
    )]
    #[cfg_attr(
        not(target_os = "macos"),
        arg(help = "APFS compression algorithm (macOS only). Linux warns and writes plain files.")
    )]
    #[cfg_attr(
        target_os = "macos",
        arg(help = "\
APFS compression algorithm (implies --compress; macOS only; default: mixed)

Possible values:
- lzbitmap: Matches Apple's extractor
- lz4:      ~15-20% faster extraction at ~20% more disk space than lzbitmap (still ~54% smaller than --no-compress); macOS 27+, falls back to lzbitmap if unsupported
- mixed:    Default. Uses LZ4 for small files and likely text, LZBITMAP otherwise. Falls back to LZBITMAP when LZ4 is unsupported.
- lzfse:    ~7% less disk space than lzbitmap at slower extraction speed")
    )]
    pub compress_algo: Option<CompressAlgo>,
}

#[derive(Args)]
pub struct CatArgs {
    /// Archive path; `-` reads the archive from standard input
    pub file: PathBuf,
    /// Path of the regular file within the archive, as extraction would
    /// place it (`./x` and `a/../x` normalize the same way). Directories
    /// and symlinks are refused: `cat` prints file contents, not link text.
    pub member: String,
    /// Skip all integrity and authenticity checks (signature, cert chain,
    /// MAC, checksums). Only for trusted or damaged archives. Verification
    /// is on by default.
    #[arg(long)]
    pub no_verify: bool,
    /// Decoder threads (default: cores-1, min 2)
    #[arg(short, long)]
    pub jobs: Option<usize>,
    /// LZMA decoder: `lzma-turbo` (Rust port of 7-Zip's decoder, the
    /// default) or `libcompression` (Apple's OS-provided library; macOS only)
    #[arg(long, value_enum, default_value_t = XzDecoder::LzmaTurbo)]
    pub decoder: XzDecoder,
}

#[derive(Args)]
pub struct CompletionsArgs {
    /// Shell to generate completions for
    #[arg(value_enum)]
    pub shell: Shell,
}

impl ExtractArgs {
    /// The compression policy the `--compress`/`--no-compress`/`--compress-algo`
    /// flags ask for: explicit flags win, otherwise compress on macOS only.
    pub fn compress_policy(&self) -> Compress {
        if self.no_compress {
            Compress::Off
        } else if self.compress || self.compress_algo.is_some() {
            Compress::On
        } else if cfg!(target_os = "macos") {
            Compress::Auto
        } else {
            Compress::Off
        }
    }
}
