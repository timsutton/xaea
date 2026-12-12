//! Transparent filesystem compression (decmpfs) for extracted files.
//!
//! On APFS/HFS+ a file can keep its contents compressed on disk and have the
//! kernel decompress them on read. Such a file has an empty data fork, the
//! `UF_COMPRESSED` flag, a `com.apple.decmpfs` xattr holding a 16-byte header
//! (`"fpmc"`, compression type, uncompressed size: all little-endian), and the
//! compressed bytes either inline after that header or in the resource fork.
//! None of this is documented API, but the layout has been stable for over a
//! decade (`ditto --hfsCompression`, `afsctool` and `unxip` write it too).
//!
//! Supported algorithms (`--compress-algo`):
//!
//! * **`lzbitmap`** (types **13 / 14**, macOS 12+): what Apple's
//!   `archiveutil extractXcodeAEA` writes; balanced speed and ~61% disk
//!   savings on Xcode;
//! * **`lz4`** (types **15 / 16**, macOS 27+): ~3.2× faster encoding and faster
//!   kernel decompression on read, at the cost of ~20% more disk space than
//!   `lzbitmap` (still ~54% smaller than uncompressed). Defined in closed-source
//!   `AppleFSCompression` (rejected on macOS 15 and 26.7.2, decoded natively on
//!   macOS 27.2.1+); probe-gated at runtime with fallback to `lzbitmap` on older
//!   kernels;
//! * **`mixed`** (macOS default) chooses LZ4 for small or text-like single-piece files and
//!   cached LZBITMAP for everything else, including streamed files.
//! * **`lzfse`** (types **11 / 12**, macOS 10.11+): ~7% smaller on disk than
//!   `lzbitmap` at ~0.5× encoding speed, and supported on older macOS.
//!
//! Layout rules (shared across all three codecs):
//!
//! * **odd type** (inline): files that fit in one 64 KiB chunk whose encoded
//!   chunk plus the 16-byte header is ≤ 3802 bytes (XNU's
//!   `MAX_DECMPFS_XATTR_SIZE`). For files already ≤ 4 KiB (one APFS block),
//!   APFS embeds xattrs ≤ 128 bytes inside the B-tree (`st_blocks = 0`) and
//!   spills ≥ 129 bytes to a full 4 KiB extent (`st_blocks = 8`, identical to
//!   a plain file). Accordingly, ≤ 111 B files are stored raw inline (`0`
//!   blocks, no encode call) and 112..=4096 B files are stored inline only
//!   when they compress to ≤ 128 B total — otherwise left plain to save
//!   `fsetxattr` + `fchflags` syscalls at identical disk usage;
//! * **even type** (resource fork): everything else. The fork is a table of
//!   `n + 1` little-endian u32 offsets followed by the `n` chunks, each the
//!   encoding of 64 KiB of the file (the last one shorter);
//! * a chunk that doesn't shrink is stored as `0xFF` followed by the raw bytes;
//! * a file whose fork would not save at least one 4 KiB block stays a plain
//!   file (mostly `.pkg`, `.car` and PNG payloads).

mod cache;
use crate::prof::{self, C};
use anyhow::{Context, Result, bail, ensure};
pub use cache::ChunkCache;
use std::fs::File;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;

/// Uncompressed bytes per chunk (the decmpfs chunk size).
pub const CHUNK: usize = 64 * 1024;
/// Largest `com.apple.decmpfs` xattr accepted by XNU (`MAX_DECMPFS_XATTR_SIZE`).
const MAX_INLINE_XATTR: usize = 3802;
/// APFS embedded-xattr boundary: `com.apple.decmpfs` ≤ 128 B stays inside the
/// APFS B-tree (`st_blocks = 0`); ≥ 129 B spills to a full 4 KiB extent
/// (`st_blocks = 8`), saving zero blocks over a plain ≤ 4 KiB file.
const APFS_EMBED_XATTR: usize = 128;
const HEADER_LEN: usize = 16;
/// Allocation unit used to decide whether compressing saved anything.
const BLOCK: u64 = 4096;
/// Chunk prefix for "stored, not compressed".
const RAW_MARK: u8 = 0xFF;
const TYPE_LZFSE_INLINE: u32 = 11;
const TYPE_LZFSE_RSRC: u32 = 12;
const TYPE_LZBITMAP_INLINE: u32 = 13;
const TYPE_LZBITMAP_RSRC: u32 = 14;
const TYPE_LZ4_INLINE: u32 = 15;
const TYPE_LZ4_RSRC: u32 = 16;

/// APFS transparent compression (`decmpfs`) algorithm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum CompressAlgo {
    /// Matches Apple's extractor
    #[cfg_attr(not(target_os = "macos"), default)]
    Lzbitmap,
    /// ~15-20% faster extraction at ~20% more disk space than lzbitmap (still ~54% smaller than --no-compress); macOS 27+, falls back to lzbitmap if unsupported
    Lz4,
    /// LZ4 for small files and likely text, LZBITMAP otherwise (macOS 27+, falls back to LZBITMAP)
    #[cfg_attr(target_os = "macos", default)]
    #[cfg_attr(not(target_os = "macos"), value(skip))]
    Mixed,
    /// ~7% less disk space than lzbitmap at slower extraction speed
    Lzfse,
}

impl CompressAlgo {
    pub fn name(self) -> &'static str {
        match self {
            CompressAlgo::Lzbitmap => "lzbitmap",
            CompressAlgo::Mixed => "mixed",
            CompressAlgo::Lz4 => "lz4",
            CompressAlgo::Lzfse => "lzfse",
        }
    }

    #[cfg(target_os = "macos")]
    fn alg_id(self) -> i32 {
        match self {
            CompressAlgo::Lzbitmap | CompressAlgo::Mixed => ffi::LZBITMAP,
            CompressAlgo::Lz4 => ffi::LZ4,
            CompressAlgo::Lzfse => ffi::LZFSE,
        }
    }

    fn type_inline(self) -> u32 {
        match self {
            CompressAlgo::Lzbitmap | CompressAlgo::Mixed => TYPE_LZBITMAP_INLINE,
            CompressAlgo::Lz4 => TYPE_LZ4_INLINE,
            CompressAlgo::Lzfse => TYPE_LZFSE_INLINE,
        }
    }

    fn type_rsrc(self) -> u32 {
        match self {
            CompressAlgo::Lzbitmap | CompressAlgo::Mixed => TYPE_LZBITMAP_RSRC,
            CompressAlgo::Lz4 => TYPE_LZ4_RSRC,
            CompressAlgo::Lzfse => TYPE_LZFSE_RSRC,
        }
    }

    fn min_os_hint(self) -> &'static str {
        match self {
            CompressAlgo::Lzbitmap => "macOS 12 or later",
            CompressAlgo::Lz4 | CompressAlgo::Mixed => "kernel support for decmpfs types 15/16",
            CompressAlgo::Lzfse => "macOS 10.11 or later",
        }
    }
}

/// After this many input bytes, give up on a file that has saved < 2%:
/// archives, images and the large `.pkg` payloads never get better, and
/// encoding them only to decode them again is wasted CPU.
pub(crate) const GIVE_UP_AFTER: u64 = 2 << 20;

#[cfg(target_os = "macos")]
mod ffi {
    /// COMPRESSION_LZ4 (<compression.h>, macOS 10.11+; decmpfs type 15/16).
    pub const LZ4: i32 = 0x100;
    /// COMPRESSION_LZBITMAP (<compression.h>, macOS 12+; decmpfs type 13/14).
    pub const LZBITMAP: i32 = 0x702;
    /// COMPRESSION_LZFSE (<compression.h>, macOS 10.11+; decmpfs type 11/12).
    pub const LZFSE: i32 = 0x801;

    #[link(name = "compression")]
    unsafe extern "C" {
        pub fn compression_encode_buffer(
            dst: *mut u8,
            dst_size: usize,
            src: *const u8,
            src_size: usize,
            scratch: *mut core::ffi::c_void,
            algorithm: i32,
        ) -> usize;
        pub fn compression_encode_scratch_buffer_size(algorithm: i32) -> usize;
        pub fn compression_decode_buffer(
            dst: *mut u8,
            dst_size: usize,
            src: *const u8,
            src_size: usize,
            scratch: *mut core::ffi::c_void,
            algorithm: i32,
        ) -> usize;
        pub fn compression_decode_scratch_buffer_size(algorithm: i32) -> usize;
    }
}

/// Encode `src` into uninitialized `dst` of `dst_len` bytes; 0 when it does
/// not fit (or the OS lacks the requested codec).
///
/// # Safety
/// `dst` must be valid for writes of `dst_len` bytes (need not be initialized).
#[cfg(target_os = "macos")]
unsafe fn encode_raw(
    algo: CompressAlgo,
    dst: *mut u8,
    dst_len: usize,
    src: &[u8],
    scratch: &mut [u8],
) -> usize {
    // SAFETY: caller guarantees `dst` is valid for writes of `dst_len` bytes;
    // `src` and `scratch` are valid for their lengths, and `scratch` is sized
    // per `compression_encode_scratch_buffer_size`.
    unsafe {
        ffi::compression_encode_buffer(
            dst,
            dst_len,
            src.as_ptr(),
            src.len(),
            scratch.as_mut_ptr().cast(),
            algo.alg_id(),
        )
    }
}

#[cfg(target_os = "macos")]
fn decode_buf(algo: CompressAlgo, dst: &mut [u8], src: &[u8], scratch: &mut [u8]) -> usize {
    // SAFETY: `dst`, `src`, and `scratch` are valid for their lengths, and
    // `scratch` is sized for at least `compression_decode_scratch_buffer_size`.
    // Per <compression.h>, scratch space may be reused across serial encode
    // and decode calls.
    unsafe {
        ffi::compression_decode_buffer(
            dst.as_mut_ptr(),
            dst.len(),
            src.as_ptr(),
            src.len(),
            scratch.as_mut_ptr().cast(),
            algo.alg_id(),
        )
    }
}

#[cfg(target_os = "macos")]
fn scratch_size(algo: CompressAlgo) -> usize {
    // SAFETY: no preconditions.
    let enc = unsafe { ffi::compression_encode_scratch_buffer_size(algo.alg_id()) };
    // SAFETY: no preconditions.
    let dec = unsafe { ffi::compression_decode_scratch_buffer_size(algo.alg_id()) };
    enc.max(dec)
}

#[cfg(not(target_os = "macos"))]
unsafe fn encode_raw(_: CompressAlgo, _: *mut u8, _: usize, _: &[u8], _: &mut [u8]) -> usize {
    0
}
#[cfg(not(target_os = "macos"))]
fn decode_buf(_: CompressAlgo, _: &mut [u8], _: &[u8], _: &mut [u8]) -> usize {
    0
}
#[cfg(not(target_os = "macos"))]
fn scratch_size(_: CompressAlgo) -> usize {
    0
}

#[cfg(target_os = "macos")]
fn fsetxattr(f: &File, name: &std::ffi::CStr, val: &[u8], fresh: bool) -> std::io::Result<()> {
    let flags = if fresh { libc::XATTR_CREATE } else { 0 };
    // SAFETY: `val` is valid for its length; `name` is NUL-terminated.
    let r = unsafe {
        libc::fsetxattr(
            f.as_raw_fd(),
            name.as_ptr(),
            val.as_ptr().cast(),
            val.len(),
            0,
            flags,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn set_compressed_flag(f: &File, chmod: Option<u32>) -> std::io::Result<()> {
    if let Some(mode) = chmod {
        // Combine UF_COMPRESSED + mode change into ONE fsetattrlist(2) syscall
        // instead of fstat + fchflags + fchmod (3 syscalls -> 1).
        const ATTR_BIT_MAP_COUNT: u16 = 5;
        const ATTR_CMN_ACCESSMASK: u32 = 0x0002_0000;
        const ATTR_CMN_FLAGS: u32 = 0x0004_0000;
        #[repr(C)]
        struct AttrList {
            bitmapcount: u16,
            reserved: u16,
            commonattr: u32,
            volattr: u32,
            dirattr: u32,
            fileattr: u32,
            forkattr: u32,
        }
        #[repr(C)]
        struct AttrBuf {
            mode: u32,
            flags: u32,
        }
        let al = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_ACCESSMASK | ATTR_CMN_FLAGS,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: 0,
        };
        let buf = AttrBuf {
            mode,
            flags: libc::UF_COMPRESSED,
        };
        // SAFETY: `al` and `buf` match the requested ATTR_CMN_ACCESSMASK | ATTR_CMN_FLAGS layout.
        let r = unsafe {
            libc::fsetattrlist(
                f.as_raw_fd(),
                (&raw const al).cast::<core::ffi::c_void>() as *mut core::ffi::c_void,
                (&raw const buf).cast::<core::ffi::c_void>() as *mut core::ffi::c_void,
                std::mem::size_of::<AttrBuf>(),
                0,
            )
        };
        if r == 0 {
            return Ok(());
        }
        return Err(std::io::Error::last_os_error());
    }
    // Freshly created file has st_flags == 0; skip redundant fstat(2).
    // SAFETY: plain syscall on an fd we own.
    if unsafe { libc::fchflags(f.as_raw_fd(), libc::UF_COMPRESSED) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn fsetxattr(_: &File, _: &std::ffi::CStr, _: &[u8], _: bool) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}
#[cfg(not(target_os = "macos"))]
fn set_compressed_flag(_: &File, _: Option<u32>) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// Best-effort removal of a half-applied compression.
#[cfg(target_os = "macos")]
fn undo(f: &File) {
    for name in [c"com.apple.ResourceFork", c"com.apple.decmpfs"] {
        // SAFETY: plain syscall on an open fd with a NUL-terminated name.
        unsafe { libc::fremovexattr(f.as_raw_fd(), name.as_ptr(), libc::XATTR_SHOWCOMPRESSION) };
    }
}
#[cfg(not(target_os = "macos"))]
fn undo(_: &File) {}

/// What [`Encoder::finish`] did with the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Stored compressed; the data fork stays empty.
    Compressed,
    /// Written as a plain file: compression didn't pay.
    Plain,
    /// Written as a plain file because the volume refused the xattrs or
    /// the flag. The up-front [`probe`] makes this rare; the extractor
    /// warns when it happens.
    Refused,
}

/// Prepared result stored in a batch-level arena (`Vec<u8>`) so an entire
/// batch of files can be encoded outside `IoGate` with zero extra allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArenaPrepared {
    /// Complete inline `com.apple.decmpfs` xattr at `arena[off..off+len]`.
    Inline { off: usize, len: usize },
    /// Complete `com.apple.ResourceFork` payload at `arena[off..off+len]`.
    Rsrc {
        off: usize,
        len: usize,
        orig_size: u64,
        codec: CompressAlgo,
    },
    /// Compression didn't pay; write original bytes plainly.
    Plain,
}

/// Compressed output for a contiguous run of 64 KiB chunks encoded out-of-band
/// by a worker thread and later appended in order into an [`Encoder`].
pub struct EncodedStripe {
    /// Byte length of each encoded chunk in `data`.
    pub chunk_lens: Vec<u32>,
    /// Concatenated encoded chunk payloads (compressed bytes or `0xFF` + raw).
    pub data: Vec<u8>,
    /// Total uncompressed bytes covered by this stripe.
    pub raw_bytes: usize,
}

/// Streaming per-file encoder. One per writer thread, reused across files:
/// `begin`, any number of `push`es in file order, then `finish` (or
/// `spill` part-way). Holds one file's compressed bytes in memory, which
/// for an Xcode tree is at most a few tens of MiB.
pub struct Encoder {
    // Mixed uses the normal LZBITMAP cache and streaming path. Keep the
    // fast encoder separate so a batch can contain files of both types.
    fast: Option<Box<Encoder>>,
    cache: Option<Arc<ChunkCache>>,
    algo: CompressAlgo,
    scratch: Vec<u8>,
    /// Reusable decode buffer for verifying cache hits and spilling chunks
    /// (allocated lazily to `CHUNK + 1` on first decode).
    decode_buf: Vec<u8>,
    /// Bytes of the current chunk not yet encoded (only when a chunk spans
    /// two pushes).
    stage: Vec<u8>,
    /// Resource fork under construction: offset table, then chunks.
    rsrc: Vec<u8>,
    nchunks: usize,
    next_chunk: usize,
    size: u64,
    fed: u64,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new(CompressAlgo::default())
    }
}

impl Encoder {
    pub fn with_cache(cache: Arc<ChunkCache>) -> Self {
        let mut encoder = Self::new(cache.algo);
        if !cache.is_empty() {
            encoder.cache = Some(cache);
        }
        encoder
    }

    pub fn new(algo: CompressAlgo) -> Self {
        Encoder {
            fast: (algo == CompressAlgo::Mixed).then(|| Box::new(Self::new(CompressAlgo::Lz4))),
            algo,
            cache: None,
            scratch: vec![0u8; scratch_size(algo).max(1)],
            decode_buf: Vec::new(),
            stage: Vec::with_capacity(CHUNK),
            rsrc: Vec::new(),
            nchunks: 0,
            next_chunk: 0,
            size: 0,
            fed: 0,
        }
    }

    /// Start a file of `size` bytes.
    pub fn begin(&mut self, size: u64) {
        self.nchunks = size.div_ceil(CHUNK as u64) as usize;
        self.next_chunk = 0;
        self.size = size;
        self.fed = 0;
        self.stage.clear();
        self.rsrc.clear();
        // Don't let one huge file pin its buffer for the rest of the run.
        if self.rsrc.capacity() > 64 << 20 {
            self.rsrc = Vec::new();
        }
        self.rsrc.resize((self.nchunks + 1) * 4, 0);
    }

    /// Feed the next bytes of the file. Returns `false` once the file has
    /// proven not worth compressing; the caller should then [`spill`] and
    /// write the rest plainly.
    ///
    /// [`spill`]: Encoder::spill
    pub fn push(&mut self, mut data: &[u8]) -> Result<bool> {
        ensure!(
            self.fed + data.len() as u64 <= self.size,
            "file data overruns its declared size {}",
            self.size
        );
        self.fed += data.len() as u64;
        // Finish a chunk started by an earlier push.
        if !self.stage.is_empty() {
            let want = self.chunk_len(self.next_chunk) - self.stage.len();
            let take = want.min(data.len());
            self.stage.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.stage.len() == self.chunk_len(self.next_chunk) {
                let stage = std::mem::take(&mut self.stage);
                self.encode_chunk(&stage);
                self.stage = stage;
                self.stage.clear();
            }
        }
        // Whole chunks straight from the caller's buffer (the common case:
        // decoded segments are far larger than a chunk).
        while self.next_chunk < self.nchunks && data.len() >= self.chunk_len(self.next_chunk) {
            let n = self.chunk_len(self.next_chunk);
            self.encode_chunk(&data[..n]);
            data = &data[n..];
        }
        self.stage.extend_from_slice(data);
        let done = (self.next_chunk * CHUNK) as u64;
        let stored = (self.rsrc.len() - (self.nchunks + 1) * 4) as u64;
        Ok(!(done >= GIVE_UP_AFTER && stored * 50 >= done * 49))
    }

    fn chunk_len(&self, i: usize) -> usize {
        (self.size - (i * CHUNK) as u64).min(CHUNK as u64) as usize
    }

    fn encode_one_chunk(&mut self, src: &[u8], dst: &mut Vec<u8>) {
        let start = dst.len();
        // Reserve `src.len() + 1` up front so neither a cache-hit copy under
        // the shard mutex, an encoded chunk, nor the raw fallback (1 + len)
        // needs to zero-fill or reallocate.
        dst.reserve(src.len() + 1);
        let candidate = self.cache.as_ref().and_then(|cache| cache.candidate(src));
        if candidate
            .as_ref()
            .is_some_and(|c| c.reuse(src, dst, &mut self.decode_buf, &mut self.scratch))
        {
            return;
        }
        // Only an encoding shorter than the input is worth keeping, so
        // offer exactly `src.len()` bytes of room: libcompression returns 0
        // when the stream doesn't fit, and the raw form (1 + len) wins.
        let spare = dst.spare_capacity_mut();
        // SAFETY: `reserve(src.len() + 1)` guarantees `spare.len() >= src.len()`.
        // `compression_encode_buffer` writes at most `src.len()` bytes and
        // returns the initialized byte count (or 0 on overflow).
        let n = unsafe {
            encode_raw(
                self.algo,
                spare.as_mut_ptr().cast::<u8>(),
                src.len(),
                src,
                &mut self.scratch,
            )
        };
        if n == 0 {
            dst.push(RAW_MARK);
            dst.extend_from_slice(src);
        } else {
            assert!(n <= src.len(), "decmpfs encoder overran output buffer");
            // SAFETY: `encode_raw` initialized `n` bytes starting at `start`.
            unsafe { dst.set_len(start + n) };
            if let Some(c) = candidate {
                c.remember(src.len(), &dst[start..]);
            }
        }
    }

    fn encode_chunk(&mut self, src: &[u8]) {
        let i = self.next_chunk;
        let start = self.rsrc.len();
        self.rsrc[i * 4..i * 4 + 4].copy_from_slice(&(start as u32).to_le_bytes());
        // Split borrow: `encode_one_chunk` only needs `&mut self` without `self.rsrc`,
        // so temporarily move `rsrc` out (zero allocation) and put it back.
        let mut rsrc = std::mem::take(&mut self.rsrc);
        self.encode_one_chunk(src, &mut rsrc);
        self.rsrc = rsrc;
        self.next_chunk += 1;
    }

    /// Encode a contiguous chunk-aligned slice of complete 64 KiB chunks (plus
    /// an optional shorter final chunk) directly into `self.rsrc` with zero
    /// intermediate buffer or copy.
    pub fn encode_stripe_direct(&mut self, src: &[u8]) -> Result<()> {
        ensure!(
            self.stage.is_empty(),
            "cannot encode stripe directly while partial chunk is staged"
        );
        ensure!(
            self.fed + src.len() as u64 <= self.size,
            "file data overruns its declared size {}",
            self.size
        );
        let nchunks = src.len().div_ceil(CHUNK);
        ensure!(
            self.next_chunk + nchunks <= self.nchunks,
            "stripe chunk count overruns declared chunks {}",
            self.nchunks
        );
        for chunk in src.chunks(CHUNK) {
            ensure!(
                self.rsrc.len() <= u32::MAX as usize,
                "resource fork offset overflow ({} bytes)",
                self.rsrc.len()
            );
            self.encode_chunk(chunk);
        }
        self.fed += src.len() as u64;
        Ok(())
    }

    /// Encode a contiguous chunk-aligned slice of complete 64 KiB chunks (plus
    /// an optional shorter final chunk) into a standalone [`EncodedStripe`].
    /// Uses this encoder's scratch buffer and shared [`ChunkCache`] without
    /// touching its per-file streaming state (`rsrc`, `stage`, `fed`).
    pub fn encode_stripe(&mut self, src: &[u8]) -> EncodedStripe {
        let nchunks = src.len().div_ceil(CHUNK);
        let mut chunk_lens = Vec::with_capacity(nchunks);
        let mut data = Vec::with_capacity(src.len() / 2 + 1024);
        for chunk in src.chunks(CHUNK) {
            let before = data.len();
            self.encode_one_chunk(chunk, &mut data);
            chunk_lens.push((data.len() - before) as u32);
        }
        EncodedStripe {
            chunk_lens,
            data,
            raw_bytes: src.len(),
        }
    }

    /// Append a previously encoded [`EncodedStripe`] in chunk order to this
    /// file's in-progress resource fork.
    pub fn append_stripe(&mut self, stripe: &EncodedStripe) -> Result<()> {
        ensure!(
            self.stage.is_empty(),
            "cannot append stripe while partial chunk is staged"
        );
        ensure!(
            self.fed + stripe.raw_bytes as u64 <= self.size,
            "file data overruns its declared size {}",
            self.size
        );
        ensure!(
            self.next_chunk + stripe.chunk_lens.len() <= self.nchunks,
            "stripe chunk count overruns declared chunks {}",
            self.nchunks
        );
        let mut off = self.rsrc.len();
        for &clen in &stripe.chunk_lens {
            ensure!(
                off <= u32::MAX as usize,
                "resource fork offset overflow ({off} bytes)"
            );
            let i = self.next_chunk;
            self.rsrc[i * 4..i * 4 + 4].copy_from_slice(&(off as u32).to_le_bytes());
            off += clen as usize;
            self.next_chunk += 1;
        }
        self.rsrc.extend_from_slice(&stripe.data);
        self.fed += stripe.raw_bytes as u64;
        Ok(())
    }

    /// Encode a single-piece file directly into `arena` so an entire batch can
    /// be prepared outside `IoGate` before opening any destination inodes.
    pub fn prepare_into_arena(
        &mut self,
        data: &[u8],
        arena: &mut Vec<u8>,
    ) -> Result<ArenaPrepared> {
        if let Some(fast) = &mut self.fast {
            // Allow tabs, newlines and carriage returns. Tolerate some
            // non-ASCII bytes in comments. Compression still has to save a block.
            let sample = &data[..data.len().min(4096)];
            if data.len() <= 4096
                || sample
                    .iter()
                    .filter(|&&b| matches!(b, 32..=126 | 9 | 10 | 13))
                    .count()
                    * 20
                    >= sample.len() * 19
            {
                return fast.prepare_into_arena(data, arena);
            }
        }
        let size = data.len() as u64;
        if size <= BLOCK {
            // APFS embeds xattrs <= 128 B in the B-tree (st_blocks = 0);
            // >= 129 B spills to a 4 KiB extent (identical/worse than a plain
            // <= 4 KiB file, at ~1.5x the syscall cost).
            const EMBED_PAYLOAD: usize = APFS_EMBED_XATTR - HEADER_LEN; // 112
            const EMBED_RAW: usize = EMBED_PAYLOAD - 1; // 111
            if data.len() <= EMBED_RAW {
                let off = arena.len();
                let total = HEADER_LEN + 1 + data.len();
                arena.reserve(total);
                arena.extend_from_slice(b"fpmc");
                arena.extend_from_slice(&self.algo.type_inline().to_le_bytes());
                arena.extend_from_slice(&size.to_le_bytes());
                arena.push(RAW_MARK);
                arena.extend_from_slice(data);
                return Ok(ArenaPrepared::Inline { off, len: total });
            }
            // Try compressing into the 112-byte B-tree-embedded budget.
            // Always offer a full 256 bytes of output headroom (even for
            // 112..255 B inputs) because libcompression's LZBITMAP rejects
            // tiny dst_size (<~192 B) even when the encoded stream fits in
            // <= 112 bytes.
            const EMBED_TRY_CAP: usize = 256;
            let off = arena.len();
            arena.reserve(HEADER_LEN + EMBED_TRY_CAP);
            arena.extend_from_slice(b"fpmc");
            arena.extend_from_slice(&self.algo.type_inline().to_le_bytes());
            arena.extend_from_slice(&size.to_le_bytes());
            let spare = arena.spare_capacity_mut();
            // SAFETY: reserved HEADER_LEN + EMBED_TRY_CAP bytes; spare has >= EMBED_TRY_CAP bytes.
            let n = prof::time(C::WCompress, || unsafe {
                encode_raw(
                    self.algo,
                    spare.as_mut_ptr().cast::<u8>(),
                    EMBED_TRY_CAP,
                    data,
                    &mut self.scratch,
                )
            });
            if n > 0 && n <= EMBED_PAYLOAD {
                // SAFETY: `encode_raw` initialized `n` bytes right after the header.
                unsafe { arena.set_len(off + HEADER_LEN + n) };
                return Ok(ArenaPrepared::Inline {
                    off,
                    len: HEADER_LEN + n,
                });
            }
            arena.truncate(off);
            return Ok(ArenaPrepared::Plain);
        }

        self.begin(size);
        let keep = prof::time(C::WCompress, || self.push(data))?;
        if !keep {
            self.stage.clear();
            self.rsrc.clear();
            return Ok(ArenaPrepared::Plain);
        }
        let table = (self.nchunks + 1) * 4;
        let end = self.rsrc.len();
        if self.nchunks == 1 && HEADER_LEN + (end - table) <= MAX_INLINE_XATTR {
            let payload = &self.rsrc[table..end];
            let off = arena.len();
            let total = HEADER_LEN + payload.len();
            arena.reserve(total);
            arena.extend_from_slice(b"fpmc");
            arena.extend_from_slice(&self.algo.type_inline().to_le_bytes());
            arena.extend_from_slice(&size.to_le_bytes());
            arena.extend_from_slice(payload);
            return Ok(ArenaPrepared::Inline { off, len: total });
        }
        let worth = (end as u64).div_ceil(BLOCK) < size.div_ceil(BLOCK);
        if !worth {
            self.stage.clear();
            self.rsrc.clear();
            return Ok(ArenaPrepared::Plain);
        }
        ensure!(
            end <= u32::MAX as usize,
            "resource fork too large ({end} bytes)"
        );
        self.rsrc[self.nchunks * 4..table].copy_from_slice(&(end as u32).to_le_bytes());
        let off = arena.len();
        arena.extend_from_slice(&self.rsrc);
        Ok(ArenaPrepared::Rsrc {
            off,
            len: end,
            orig_size: size,
            codec: self.algo,
        })
    }

    /// Store an [`ArenaPrepared`] payload onto `f`. When `chmod` is
    /// `Some(mode)` and the file is stored compressed, sets both
    /// `UF_COMPRESSED` and `mode` in one `fsetattrlist(2)` syscall.
    pub fn store_arena(
        &self,
        f: &File,
        prep: ArenaPrepared,
        arena: &[u8],
        raw_data: &[u8],
        chmod: Option<u32>,
        fresh: bool,
    ) -> Result<Outcome> {
        match prep {
            ArenaPrepared::Inline { off, len } => {
                let x = &arena[off..off + len];
                let stored = prof::time(C::WStore, || {
                    fsetxattr(f, c"com.apple.decmpfs", x, fresh).is_ok()
                        && set_compressed_flag(f, chmod).is_ok()
                });
                if stored {
                    return Ok(Outcome::Compressed);
                }
                undo(f);
                prof::time(C::WStore, || f.write_all_at(raw_data, 0)).context("pwrite")?;
                Ok(Outcome::Refused)
            }
            ArenaPrepared::Rsrc {
                off,
                len,
                orig_size,
                codec,
            } => {
                let rsrc = &arena[off..off + len];
                let mut header = [0u8; HEADER_LEN];
                header[..4].copy_from_slice(b"fpmc");
                header[4..8].copy_from_slice(&codec.type_rsrc().to_le_bytes());
                header[8..].copy_from_slice(&orig_size.to_le_bytes());
                let stored = prof::time(C::WStore, || {
                    fsetxattr(f, c"com.apple.ResourceFork", rsrc, fresh).is_ok()
                        && fsetxattr(f, c"com.apple.decmpfs", &header, fresh).is_ok()
                        && set_compressed_flag(f, chmod).is_ok()
                });
                if stored {
                    return Ok(Outcome::Compressed);
                }
                undo(f);
                prof::time(C::WStore, || f.write_all_at(raw_data, 0)).context("pwrite")?;
                Ok(Outcome::Refused)
            }
            ArenaPrepared::Plain => {
                prof::time(C::WStore, || f.write_all_at(raw_data, 0)).context("pwrite")?;
                Ok(Outcome::Plain)
            }
        }
    }

    /// Store the file. `f` must be the freshly created (empty) file.
    pub fn finish(&mut self, f: &File, chmod: Option<u32>, fresh: bool) -> Result<Outcome> {
        ensure!(
            self.fed == self.size && self.stage.is_empty() && self.next_chunk == self.nchunks,
            "compressed file incomplete: {} of {} bytes",
            self.fed,
            self.size
        );
        let table = (self.nchunks + 1) * 4;
        let end = self.rsrc.len();
        let mut header = [0u8; HEADER_LEN];
        header[..4].copy_from_slice(b"fpmc");
        header[8..].copy_from_slice(&self.size.to_le_bytes());
        let inline_limit = if self.size <= BLOCK {
            APFS_EMBED_XATTR
        } else {
            MAX_INLINE_XATTR
        };
        if self.nchunks == 1 && HEADER_LEN + (end - table) <= inline_limit {
            header[4..8].copy_from_slice(&self.algo.type_inline().to_le_bytes());
            let payload = &self.rsrc[table..end];
            let total = HEADER_LEN + payload.len();
            let mut x = [0u8; MAX_INLINE_XATTR];
            x[..HEADER_LEN].copy_from_slice(&header);
            x[HEADER_LEN..total].copy_from_slice(payload);
            if fsetxattr(f, c"com.apple.decmpfs", &x[..total], fresh).is_ok()
                && set_compressed_flag(f, chmod).is_ok()
            {
                return Ok(Outcome::Compressed);
            }
            undo(f);
            return self.spill(f).map(|()| Outcome::Refused);
        }
        let worth = (end as u64).div_ceil(BLOCK) < self.size.div_ceil(BLOCK);
        if !worth {
            return self.spill(f).map(|()| Outcome::Plain);
        }
        ensure!(
            end <= u32::MAX as usize,
            "resource fork too large ({end} bytes)"
        );
        self.rsrc[self.nchunks * 4..table].copy_from_slice(&(end as u32).to_le_bytes());
        header[4..8].copy_from_slice(&self.algo.type_rsrc().to_le_bytes());
        // Fork first, then the header, then the flag: until the flag is set
        // the file reads as empty, never as half-built.
        if fsetxattr(f, c"com.apple.ResourceFork", &self.rsrc, fresh).is_ok()
            && fsetxattr(f, c"com.apple.decmpfs", &header, fresh).is_ok()
            && set_compressed_flag(f, chmod).is_ok()
        {
            return Ok(Outcome::Compressed);
        }
        undo(f);
        self.spill(f).map(|()| Outcome::Refused)
    }

    /// Write everything fed so far as plain bytes at offset 0 (decoding the
    /// encoded chunks back), for a file that is going to stay uncompressed.
    pub fn spill(&mut self, f: &File) -> Result<()> {
        if self.decode_buf.len() < CHUNK {
            self.decode_buf.resize(CHUNK + 1, 0);
        }
        let table = (self.nchunks + 1) * 4;
        for i in 0..self.next_chunk {
            let start = self.table_entry(i);
            let end = if i + 1 < self.next_chunk {
                self.table_entry(i + 1)
            } else {
                self.rsrc.len()
            };
            debug_assert!(start >= table);
            let want = self.chunk_len(i);
            let enc = &self.rsrc[start..end];
            let plain: &[u8] = if enc.first() == Some(&RAW_MARK) {
                &enc[1..]
            } else {
                let n = decode_buf(
                    self.algo,
                    &mut self.decode_buf[..want],
                    enc,
                    &mut self.scratch,
                );
                ensure!(n == want, "decmpfs round trip failed in chunk {i}");
                &self.decode_buf[..want]
            };
            ensure!(plain.len() == want, "chunk {i} has the wrong length");
            f.write_all_at(plain, (i * CHUNK) as u64)
                .context("pwrite")?;
        }
        if !self.stage.is_empty() {
            f.write_all_at(&self.stage, (self.next_chunk * CHUNK) as u64)
                .context("pwrite")?;
        }
        self.stage.clear();
        self.rsrc.clear();
        Ok(())
    }

    /// Entry `i` of the resource fork's offset table.
    fn table_entry(&self, i: usize) -> usize {
        let at = &self.rsrc[i * 4..];
        u32::from_le_bytes(*at.first_chunk().expect("offset table entry")) as usize
    }
}

/// Check, once per extraction, that `dir`'s volume and kernel store and read
/// back a compressed file using `algo` (both inline and resource-fork layouts).
/// Fails on non-APFS/HFS+ volumes, on network shares that drop the flag, and on
/// macOS releases whose kernel does not support `algo`. Leaves nothing behind.
pub fn probe(dir: &Path, algo: CompressAlgo) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("transparent compression is only available on macOS");
    }
    if algo == CompressAlgo::Mixed {
        probe(dir, CompressAlgo::Lzbitmap)?;
        return probe(dir, CompressAlgo::Lz4);
    }
    // Compressible, two chunks long for the resource-fork test, and a 5 KiB
    // prefix (> 4 KiB block, < 3802 B compressed) that actually exercises
    // compressed inline decompression (not 0xFF raw storage) for every codec.
    let data: Vec<u8> = (0..CHUNK + 4000)
        .map(|i| b"xaea decmpfs probe "[i % 19])
        .collect();
    let mut enc = Encoder::new(algo);
    for (k, body) in [&data[..], &data[..5000]].into_iter().enumerate() {
        let p = dir.join(format!(
            ".xaea-compression-probe-{}-{}-{k}",
            algo.name(),
            std::process::id()
        ));
        let r = (|| -> Result<()> {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&p)
                .with_context(|| format!("create {}", p.display()))?;
            enc.begin(body.len() as u64);
            enc.push(body)?;
            ensure!(
                k > 0 || enc.rsrc.len() < body.len() / 2,
                "{} is unavailable ({} is required)",
                algo.name(),
                algo.min_os_hint()
            );
            ensure!(
                enc.finish(&f, None, true)? == Outcome::Compressed,
                "the volume does not accept {} compressed files",
                algo.name()
            );
            drop(f);
            ensure!(
                std::fs::read(&p)? == body,
                "the volume does not read {} compressed files back correctly",
                algo.name()
            );
            Ok(())
        })();
        let _ = std::fs::remove_file(&p);
        r?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::os::macos::fs::MetadataExt;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("xaea-decmpfs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Pseudo-random bytes (incompressible) without a rand dependency.
    fn noise(n: usize, mut s: u64) -> Vec<u8> {
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s as u8
            })
            .collect()
    }

    fn text(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| b"the quick brown fox "[i % 20] ^ (i / 997) as u8)
            .collect()
    }

    fn roundtrip(
        dir: &Path,
        algo: CompressAlgo,
        name: &str,
        body: &[u8],
        pieces: usize,
    ) -> Outcome {
        let p = dir.join(format!("{}-{name}", algo.name()));
        let f = File::create(&p).unwrap();
        let mut enc = Encoder::new(algo);
        enc.begin(body.len() as u64);
        let step = body.len().div_ceil(pieces.max(1)).max(1);
        let mut plain = false;
        let mut off = 0;
        for c in body.chunks(step) {
            if plain {
                f.write_all_at(c, off as u64).unwrap();
            } else if !enc.push(c).unwrap() {
                enc.spill(&f).unwrap();
                plain = true;
            }
            off += c.len();
        }
        let out = if plain {
            Outcome::Plain
        } else {
            enc.finish(&f, None, false).unwrap()
        };
        drop(f);
        assert_eq!(
            std::fs::read(&p).unwrap(),
            body,
            "{} {name} reads back",
            algo.name()
        );
        let compressed = std::fs::metadata(&p).unwrap().st_flags() & libc::UF_COMPRESSED != 0;
        assert_eq!(
            compressed,
            out == Outcome::Compressed,
            "{} {name} flag",
            algo.name()
        );
        out
    }

    #[test]
    fn layouts_round_trip() {
        let d = tmpdir("rt");
        for algo in [
            CompressAlgo::Lzbitmap,
            CompressAlgo::Lzfse,
            CompressAlgo::Lz4,
        ] {
            if let Err(e) = probe(&std::env::temp_dir(), algo) {
                eprintln!("skipping {}: {e:#}", algo.name());
                continue;
            }
            // Inline: tiny (<=111B raw -> 0 blocks) and one-chunk >4KiB compressible.
            assert_eq!(roundtrip(&d, algo, "tiny", b"hi\n", 1), Outcome::Compressed);
            // 3000B noise is <=4KiB and >128B xattr -> spills to 8 blocks on APFS, so Plain.
            assert_eq!(
                roundtrip(&d, algo, "raw3k", &noise(3000, 1), 1),
                Outcome::Plain
            );
            assert_eq!(
                roundtrip(&d, algo, "text40k", &text(40_000), 3),
                Outcome::Compressed
            );
            // Resource fork, chunk boundaries split across odd-sized pushes.
            assert_eq!(
                roundtrip(&d, algo, "text1m", &text(1_000_003), 7),
                Outcome::Compressed
            );
            assert_eq!(
                roundtrip(&d, algo, "exact", &text(CHUNK * 3), 5),
                Outcome::Compressed
            );
            // Mostly-noise file with a compressible tail: raw chunks + encoded.
            let mut mixed = noise(200_000, 2);
            mixed.extend(text(300_000));
            assert_eq!(roundtrip(&d, algo, "mixed", &mixed, 9), Outcome::Compressed);
            // Incompressible: kept plain, both via finish() and via give-up.
            assert_eq!(
                roundtrip(&d, algo, "noise100k", &noise(100_000, 3), 2),
                Outcome::Plain
            );
            assert_eq!(
                roundtrip(&d, algo, "noise5m", &noise(5 << 20, 4), 13),
                Outcome::Plain
            );
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn mixed_batch_retains_the_codec_of_each_fork() {
        if probe(&std::env::temp_dir(), CompressAlgo::Mixed).is_err() {
            return;
        }
        let mut enc = Encoder::new(CompressAlgo::Mixed);
        let mut arena = Vec::new();
        let ascii = vec![b'a'; CHUNK * 2];
        let binary = vec![0; CHUNK * 2];
        let fast = enc.prepare_into_arena(&ascii, &mut arena).unwrap();
        let dense = enc.prepare_into_arena(&binary, &mut arena).unwrap();
        let dir = tempfile::tempdir().unwrap();
        for (name, prep, data, expected_type) in [
            ("text", fast, ascii, TYPE_LZ4_RSRC),
            ("binary", dense, binary, TYPE_LZBITMAP_RSRC),
        ] {
            let ArenaPrepared::Rsrc { codec, .. } = prep else {
                panic!("expected a resource fork for {name}");
            };
            assert_eq!(codec.type_rsrc(), expected_type);
            let path = dir.path().join(name);
            let file = File::create(&path).unwrap();
            assert_eq!(
                enc.store_arena(&file, prep, &arena, &data, None, true)
                    .unwrap(),
                Outcome::Compressed
            );
            drop(file);
            assert_eq!(std::fs::read(path).unwrap(), data);
        }
    }

    #[test]
    fn arena_prepare_and_store_round_trip() {
        let d = tmpdir("arena");
        for algo in [
            CompressAlgo::Lzbitmap,
            CompressAlgo::Lzfse,
            CompressAlgo::Lz4,
            CompressAlgo::Mixed,
        ] {
            if let Err(e) = probe(&std::env::temp_dir(), algo) {
                eprintln!("skipping {}: {e:#}", algo.name());
                continue;
            }
            let mut enc = Encoder::new(algo);
            let mut arena = Vec::new();
            // LZ4's bv41 block framing pushes 160B/400B/1KiB repetitive inputs slightly over
            // the 112-byte B-tree-embedded budget, so only LZBITMAP and LZFSE inline them.
            let rep_expect = if matches!(algo, CompressAlgo::Lz4 | CompressAlgo::Mixed) {
                Outcome::Plain
            } else {
                Outcome::Compressed
            };
            let cases: &[(&str, Vec<u8>, Outcome)] = &[
                ("tiny", b"hi\n".to_vec(), Outcome::Compressed),
                // Exactly APFS_EMBED_XATTR - HEADER_LEN - 1 = 111 raw bytes -> 0-block inline.
                ("raw111", noise(111, 2), Outcome::Compressed),
                // 112 incompressible bytes -> 129 B xattr spills to 4 KiB extent on APFS -> Plain.
                ("raw112", noise(112, 3), Outcome::Plain),
                ("raw3k", noise(3000, 1), Outcome::Plain),
                ("rep160", b"read me\n".repeat(20), rep_expect),
                ("rep400", b"read me\n".repeat(50), rep_expect),
                ("rep1k", vec![b'A'; 1024], rep_expect),
                ("noise4096", noise(4096, 4), Outcome::Plain),
                // > 4096 compressible -> Compressed (inline up to 3802 B, else rsrc).
                ("text40k", text(40_000), Outcome::Compressed),
                ("text1m", text(1_000_003), Outcome::Compressed),
                // > 4096 incompressible -> Plain (including > GIVE_UP_AFTER).
                ("noise100k", noise(100_000, 5), Outcome::Plain),
                ("noise5m", noise(5 << 20, 6), Outcome::Plain),
            ];
            for (name, body, expect) in cases {
                arena.clear();
                let prep = enc.prepare_into_arena(body, &mut arena).unwrap();
                let p = d.join(format!("{}-{name}", algo.name()));
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&p)
                    .unwrap();
                let out = enc.store_arena(&f, prep, &arena, body, None, true).unwrap();
                drop(f);
                assert_eq!(out, *expect, "{} {name} outcome", algo.name());
                assert_eq!(
                    std::fs::read(&p).unwrap(),
                    *body,
                    "{} {name} reads back",
                    algo.name()
                );
                let compressed =
                    std::fs::metadata(&p).unwrap().st_flags() & libc::UF_COMPRESSED != 0;
                assert_eq!(
                    compressed,
                    out == Outcome::Compressed,
                    "{} {name} flag",
                    algo.name()
                );
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn stripe_encode_and_direct_match_sequential() {
        let dir = tempfile::tempdir().unwrap();
        // Mix compressible text, incompressible noise chunks, and a short tail.
        let mut body = text(GIVE_UP_AFTER as usize + CHUNK * 9);
        body.extend(noise(CHUNK * 2, 77));
        body.extend(text(CHUNK * 5 + 12345));

        for algo in [
            CompressAlgo::Lzbitmap,
            CompressAlgo::Lzfse,
            CompressAlgo::Lz4,
            CompressAlgo::Mixed,
        ] {
            if let Err(e) = probe(dir.path(), algo) {
                eprintln!("skipping {}: {e:#}", algo.name());
                continue;
            }
            let cache = Arc::new(ChunkCache::new(algo, 4 << 20));
            let mut seq_enc = Encoder::with_cache(Arc::clone(&cache));
            seq_enc.begin(body.len() as u64);
            assert!(seq_enc.push(&body).unwrap());
            let seq_rsrc = seq_enc.rsrc.clone();

            let mut par_enc = Encoder::with_cache(Arc::clone(&cache));
            let mut helper_enc = Encoder::with_cache(Arc::clone(&cache));
            par_enc.begin(body.len() as u64);
            let split = GIVE_UP_AFTER as usize;
            assert!(par_enc.push(&body[..split]).unwrap());

            // Alternate out-of-order helper stripes and direct owner stripes.
            let rest = &body[split..];
            let s1 = CHUNK * 4;
            let s2 = CHUNK * 8;
            let s3 = CHUNK * 12;
            let stripe_c = helper_enc.encode_stripe(&rest[s2..s3]);
            let stripe_a = helper_enc.encode_stripe(&rest[..s1]);
            par_enc.append_stripe(&stripe_a).unwrap();
            par_enc.encode_stripe_direct(&rest[s1..s2]).unwrap();
            par_enc.append_stripe(&stripe_c).unwrap();
            let stripe_d = helper_enc.encode_stripe(&rest[s3..]);
            par_enc.append_stripe(&stripe_d).unwrap();

            assert_eq!(par_enc.rsrc, seq_rsrc, "{} rsrc differs", algo.name());

            let path = dir.path().join(format!("stripe-{}", algo.name()));
            let f = File::create(&path).unwrap();
            assert_eq!(par_enc.finish(&f, None, true).unwrap(), Outcome::Compressed);
            drop(f);
            assert_eq!(std::fs::read(&path).unwrap(), body);
            assert_ne!(
                std::fs::metadata(&path).unwrap().st_flags() & libc::UF_COMPRESSED,
                0
            );
        }
    }
}
