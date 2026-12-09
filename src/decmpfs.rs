//! Transparent filesystem compression (decmpfs) for extracted files, written
//! the way Apple's `archiveutil extractXcodeAEA` writes them.
//!
//! On APFS/HFS+ a file can keep its contents compressed on disk and have the
//! kernel decompress them on read. Such a file has an empty data fork, the
//! `UF_COMPRESSED` flag, a `com.apple.decmpfs` xattr holding a 16-byte header
//! (`"fpmc"`, compression type, uncompressed size: all little-endian), and the
//! compressed bytes either inline after that header or in the resource fork.
//! None of this is documented API, but the layout has been stable for over a
//! decade (`ditto --hfsCompression`, `afsctool` and `unxip` write it too).
//!
//! Apple's extractor uses LZBITMAP, which encodes about twice as fast as LZFSE
//! for a slightly worse ratio. We do the same, and match the policy measured on
//! its Xcode 27.3 b2 output (see doc/FORMAT-NOTES.md):
//!
//! * **type 13** (LZBITMAP, inline): files that fit in one 64 KiB chunk whose
//!   encoded chunk plus the header is ≤ 3584 bytes. The chunk lives in the
//!   xattr, so the file takes no data blocks at all;
//! * **type 14** (LZBITMAP, resource fork): everything else. The fork is a
//!   table of `n + 1` little-endian u32 offsets followed by the `n` chunks,
//!   each the encoding of 64 KiB of the file (the last one shorter);
//! * a chunk that doesn't shrink is stored as `0xFF` followed by the raw bytes;
//! * a file whose fork would not save at least one 4 KiB block stays a plain
//!   file (mostly `.pkg`, `.car` and PNG payloads).

use crate::prof::{self, C};
use anyhow::{Context, Result, bail, ensure};
use std::fs::File;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

/// Uncompressed bytes per chunk (the decmpfs chunk size).
pub const CHUNK: usize = 64 * 1024;
/// Largest `com.apple.decmpfs` xattr accepted by XNU (`MAX_DECMPFS_XATTR_SIZE`).
const MAX_INLINE_XATTR_HARD: usize = 3802;
/// Default inline cap (`3802` on macOS XNU; Apple's archiveutil uses `3584`).
const DEFAULT_MAX_INLINE_XATTR: usize = 3802;
/// APFS embedded-xattr boundary: `com.apple.decmpfs` <= 128 B stays inside the
/// APFS B-tree (`st_blocks = 0`); >= 129 B spills to a 4 KiB extent (`st_blocks = 8`).
const APFS_EMBED_XATTR: usize = 128;
const HEADER_LEN: usize = 16;
/// Allocation unit used to decide whether compressing saved anything.
const BLOCK: u64 = 4096;
/// Chunk prefix for "stored, not compressed".
const RAW_MARK: u8 = 0xFF;
const TYPE_LZBITMAP_INLINE: u32 = 13;
const TYPE_LZBITMAP_RSRC: u32 = 14;
const TYPE_LZ4_INLINE: u32 = 15;
const TYPE_LZ4_RSRC: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Codec {
    Lzbitmap,
    Lz4,
}

impl Codec {
    fn from_env() -> Self {
        match std::env::var("XAEA_COMPRESS_ALGO").ok().as_deref() {
            Some("lz4") => Codec::Lz4,
            _ => Codec::Lzbitmap,
        }
    }
    #[cfg(target_os = "macos")]
    fn alg_id(self) -> i32 {
        match self {
            Codec::Lzbitmap => ffi::LZBITMAP,
            Codec::Lz4 => ffi::LZ4,
        }
    }
    fn type_inline(self) -> u32 {
        match self {
            Codec::Lzbitmap => TYPE_LZBITMAP_INLINE,
            Codec::Lz4 => TYPE_LZ4_INLINE,
        }
    }
    fn type_rsrc(self) -> u32 {
        match self {
            Codec::Lzbitmap => TYPE_LZBITMAP_RSRC,
            Codec::Lz4 => TYPE_LZ4_RSRC,
        }
    }
}
/// After this many input bytes, give up on a file that has saved < 2%:
/// archives, images and the large `.pkg` payloads never get better, and
/// encoding them only to decode them again is wasted CPU.
const GIVE_UP_AFTER: u64 = 2 << 20;

#[cfg(target_os = "macos")]
mod ffi {
    /// COMPRESSION_LZ4 (<compression.h>, macOS 10.11+; decmpfs type 15/16).
    pub const LZ4: i32 = 0x100;
    /// COMPRESSION_LZBITMAP (<compression.h>, macOS 12+; decmpfs type 13/14).
    pub const LZBITMAP: i32 = 0x702;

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
    }
}

/// Encode `src` into uninitialized `dst` of `dst_len` bytes; 0 when it does
/// not fit (or the OS lacks LZBITMAP).
///
/// # Safety
/// `dst` must be valid for writes of `dst_len` bytes (need not be initialized).
#[cfg(target_os = "macos")]
unsafe fn encode_raw(
    codec: Codec,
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
            codec.alg_id(),
        )
    }
}

#[cfg(target_os = "macos")]
fn decode_buf(codec: Codec, dst: &mut [u8], src: &[u8]) -> usize {
    // SAFETY: both pointers are valid for the lengths passed; a null scratch
    // makes libcompression allocate its own.
    unsafe {
        ffi::compression_decode_buffer(
            dst.as_mut_ptr(),
            dst.len(),
            src.as_ptr(),
            src.len(),
            std::ptr::null_mut(),
            codec.alg_id(),
        )
    }
}

#[cfg(target_os = "macos")]
fn scratch_size(codec: Codec) -> usize {
    // SAFETY: no preconditions.
    unsafe { ffi::compression_encode_scratch_buffer_size(codec.alg_id()) }
}

#[cfg(not(target_os = "macos"))]
unsafe fn encode_raw(_: Codec, _: *mut u8, _: usize, _: &[u8], _: &mut [u8]) -> usize {
    0
}
#[cfg(not(target_os = "macos"))]
fn decode_buf(_: Codec, _: &mut [u8], _: &[u8]) -> usize {
    0
}
#[cfg(not(target_os = "macos"))]
fn scratch_size(_: Codec) -> usize {
    0
}

#[cfg(target_os = "macos")]
fn fsetxattr(f: &File, name: &std::ffi::CStr, val: &[u8], flags: i32) -> std::io::Result<()> {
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
fn fsetxattr(_: &File, _: &std::ffi::CStr, _: &[u8], _: i32) -> std::io::Result<()> {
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

/// Prepared result of encoding a complete single-piece file in memory before
/// creating its inode on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prepared {
    /// Compressed bytes live in `Encoder::inline_buf[..len]` (type 13).
    Inline(usize),
    /// Compressed bytes live in `Encoder::rsrc` (type 14) for `size` uncompressed bytes.
    Rsrc(u64),
    /// Compression didn't pay; write original bytes plainly.
    Plain,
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
    },
    /// Compression didn't pay (or APFS `<= 4 KiB` >128 B xattr spill); write plain.
    Plain,
}

/// Streaming per-file encoder. One per writer thread, reused across files:
/// `begin`, any number of `push`es in file order, then `finish` (or
/// `abandon` part-way). Holds one file's compressed bytes in memory, which
/// for an Xcode tree is at most a few tens of MiB.
pub struct Encoder {
    codec: Codec,
    max_inline_xattr: usize,
    /// 0 = legacy Apple policy (compress <=4KiB up to max_inline),
    /// 1 = APFS-aware (<=111B raw inline; 112..=4096B inline only if <=128B xattr, else plain),
    /// 2 = APFS-aware fast-skip (<=111B raw inline; 112..=4096B plain directly).
    apfs_small: u8,
    xattr_create_flag: i32,
    scratch: Vec<u8>,
    /// Bytes of the current chunk not yet encoded (only when a chunk spans
    /// two pushes).
    stage: Vec<u8>,
    /// Resource fork under construction: offset table, then chunks.
    rsrc: Vec<u8>,
    /// Reusable inline xattr staging buffer for `prepare_one_shot`.
    inline_buf: [u8; MAX_INLINE_XATTR_HARD],
    nchunks: usize,
    next_chunk: usize,
    size: u64,
    fed: u64,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder {
    pub fn new() -> Self {
        let codec = Codec::from_env();
        let max_inline_xattr = std::env::var("XAEA_MAX_INLINE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_MAX_INLINE_XATTR)
            .clamp(HEADER_LEN + 1, MAX_INLINE_XATTR_HARD);
        let apfs_small = std::env::var("XAEA_APFS_SMALL")
            .ok()
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(1);
        let use_xattr_create = std::env::var("XAEA_XATTR_CREATE")
            .ok()
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(1)
            != 0;
        #[cfg(target_os = "macos")]
        let xattr_create_flag = if use_xattr_create {
            libc::XATTR_CREATE
        } else {
            0
        };
        #[cfg(not(target_os = "macos"))]
        let xattr_create_flag = {
            let _ = use_xattr_create;
            0
        };
        Encoder {
            codec,
            max_inline_xattr,
            apfs_small,
            xattr_create_flag,
            scratch: vec![0u8; scratch_size(codec).max(1)],
            stage: Vec::with_capacity(CHUNK),
            rsrc: Vec::new(),
            inline_buf: [0u8; MAX_INLINE_XATTR_HARD],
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

    fn encode_chunk(&mut self, src: &[u8]) {
        let i = self.next_chunk;
        let start = self.rsrc.len();
        self.rsrc[i * 4..i * 4 + 4].copy_from_slice(&(start as u32).to_le_bytes());
        // Only an encoding shorter than the input is worth keeping, so
        // offer exactly `src.len()` bytes of room: libcompression returns 0
        // when the stream doesn't fit, and the raw form (1 + len) wins.
        // Reserve `src.len() + 1` so neither the encoded chunk nor the raw
        // fallback needs to zero-fill or reallocate.
        self.rsrc.reserve(src.len() + 1);
        let spare = self.rsrc.spare_capacity_mut();
        // SAFETY: `reserve(src.len() + 1)` guarantees `spare.len() >= src.len()`.
        // `compression_encode_buffer` writes at most `src.len()` bytes and
        // returns the initialized byte count (or 0 on overflow).
        let n = unsafe {
            encode_raw(
                self.codec,
                spare.as_mut_ptr().cast::<u8>(),
                src.len(),
                src,
                &mut self.scratch,
            )
        };
        if n == 0 {
            self.rsrc.push(RAW_MARK);
            self.rsrc.extend_from_slice(src);
        } else {
            assert!(n <= src.len(), "LZBITMAP encoder overran output buffer");
            // SAFETY: `lzbitmap_encode_raw` initialized `n` bytes starting at `start`.
            unsafe { self.rsrc.set_len(start + n) };
        }
        self.next_chunk += 1;
    }

    /// Encode a single-piece file directly into `arena` so an entire batch can
    /// be prepared outside `IoGate` before opening any destination inodes.
    pub fn prepare_into_arena(
        &mut self,
        data: &[u8],
        arena: &mut Vec<u8>,
    ) -> Result<ArenaPrepared> {
        let size = data.len() as u64;
        if size <= BLOCK {
            if self.apfs_small != 0 {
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
                    arena.extend_from_slice(&self.codec.type_inline().to_le_bytes());
                    arena.extend_from_slice(&size.to_le_bytes());
                    arena.push(RAW_MARK);
                    arena.extend_from_slice(data);
                    return Ok(ArenaPrepared::Inline { off, len: total });
                }
                if self.apfs_small >= 2 {
                    return Ok(ArenaPrepared::Plain);
                }
                // Try compressing into the 112-byte B-tree-embedded budget.
                // Offer 256 bytes of headroom because libcompression's LZBITMAP
                // rejects tiny dst_size (<~192 B) even when the encoded stream
                // fits in <= 112 bytes.
                const EMBED_TRY_CAP: usize = 256;
                let try_cap = EMBED_TRY_CAP.min(data.len());
                let off = arena.len();
                arena.reserve(HEADER_LEN + try_cap);
                arena.extend_from_slice(b"fpmc");
                arena.extend_from_slice(&self.codec.type_inline().to_le_bytes());
                arena.extend_from_slice(&size.to_le_bytes());
                let spare = arena.spare_capacity_mut();
                // SAFETY: reserved HEADER_LEN + try_cap bytes; spare has >= try_cap bytes.
                let n = prof::time(C::WCompress, || unsafe {
                    encode_raw(
                        self.codec,
                        spare.as_mut_ptr().cast::<u8>(),
                        try_cap,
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
            // Legacy Apple policy: compress <=4KiB up to `max_inline_xattr`.
            let max_inline_payload = self.max_inline_xattr - HEADER_LEN;
            let max_enc = max_inline_payload.min(data.len());
            let off = arena.len();
            arena.reserve(HEADER_LEN + max_enc.max(data.len().min(max_inline_payload) + 1));
            arena.extend_from_slice(b"fpmc");
            arena.extend_from_slice(&self.codec.type_inline().to_le_bytes());
            arena.extend_from_slice(&size.to_le_bytes());
            let spare = arena.spare_capacity_mut();
            // SAFETY: reserved >= HEADER_LEN + max_enc bytes.
            let n = prof::time(C::WCompress, || unsafe {
                encode_raw(
                    self.codec,
                    spare.as_mut_ptr().cast::<u8>(),
                    max_enc,
                    data,
                    &mut self.scratch,
                )
            });
            if n > 0 {
                assert!(n <= max_enc, "encoder overran output buffer");
                unsafe { arena.set_len(off + HEADER_LEN + n) };
                return Ok(ArenaPrepared::Inline {
                    off,
                    len: HEADER_LEN + n,
                });
            }
            if data.len() < max_inline_payload {
                arena.push(RAW_MARK);
                arena.extend_from_slice(data);
                return Ok(ArenaPrepared::Inline {
                    off,
                    len: HEADER_LEN + 1 + data.len(),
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
        if self.nchunks == 1 && HEADER_LEN + (end - table) <= self.max_inline_xattr {
            let payload = &self.rsrc[table..end];
            let off = arena.len();
            let total = HEADER_LEN + payload.len();
            arena.reserve(total);
            arena.extend_from_slice(b"fpmc");
            arena.extend_from_slice(&self.codec.type_inline().to_le_bytes());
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
        })
    }

    /// Store an [`ArenaPrepared`] payload onto `f`.
    pub fn store_arena(
        &self,
        f: &File,
        prep: ArenaPrepared,
        arena: &[u8],
        raw_data: &[u8],
        chmod: Option<u32>,
        fresh: bool,
    ) -> Result<Outcome> {
        let xflags = if fresh { self.xattr_create_flag } else { 0 };
        match prep {
            ArenaPrepared::Inline { off, len } => {
                let x = &arena[off..off + len];
                let stored = prof::time(C::WStore, || {
                    fsetxattr(f, c"com.apple.decmpfs", x, xflags).is_ok()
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
            } => {
                let rsrc = &arena[off..off + len];
                let mut header = [0u8; HEADER_LEN];
                header[..4].copy_from_slice(b"fpmc");
                header[4..8].copy_from_slice(&self.codec.type_rsrc().to_le_bytes());
                header[8..].copy_from_slice(&orig_size.to_le_bytes());
                let stored = prof::time(C::WStore, || {
                    fsetxattr(f, c"com.apple.ResourceFork", rsrc, xflags).is_ok()
                        && fsetxattr(f, c"com.apple.decmpfs", &header, xflags).is_ok()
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

    /// Encode a complete single-piece file in memory *before* opening its
    /// destination inode, so `open + fsetxattr + fchflags + close` execute
    /// back-to-back and plain fallbacks know their final mode before `open`.
    pub fn prepare_one_shot(&mut self, data: &[u8]) -> Result<Prepared> {
        let size = data.len() as u64;
        if size <= BLOCK {
            let max_inline_payload = self.max_inline_xattr - HEADER_LEN;
            let x = &mut self.inline_buf;
            x[..4].copy_from_slice(b"fpmc");
            x[4..8].copy_from_slice(&self.codec.type_inline().to_le_bytes());
            x[8..HEADER_LEN].copy_from_slice(&size.to_le_bytes());
            if self.apfs_small != 0 {
                const EMBED_PAYLOAD: usize = APFS_EMBED_XATTR - HEADER_LEN;
                const EMBED_RAW: usize = EMBED_PAYLOAD - 1;
                if data.len() <= EMBED_RAW {
                    x[HEADER_LEN] = RAW_MARK;
                    x[HEADER_LEN + 1..HEADER_LEN + 1 + data.len()].copy_from_slice(data);
                    return Ok(Prepared::Inline(HEADER_LEN + 1 + data.len()));
                }
                if self.apfs_small >= 2 {
                    return Ok(Prepared::Plain);
                }
                const EMBED_TRY_CAP: usize = 256;
                let try_cap = EMBED_TRY_CAP.min(data.len());
                let n = prof::time(C::WCompress, || unsafe {
                    encode_raw(
                        self.codec,
                        x[HEADER_LEN..].as_mut_ptr(),
                        try_cap,
                        data,
                        &mut self.scratch,
                    )
                });
                if n > 0 && n <= EMBED_PAYLOAD {
                    return Ok(Prepared::Inline(HEADER_LEN + n));
                }
                return Ok(Prepared::Plain);
            }
            let max_enc = max_inline_payload.min(data.len());
            // SAFETY: `x[HEADER_LEN..HEADER_LEN + max_enc]` is within `x`.
            let n = prof::time(C::WCompress, || unsafe {
                encode_raw(
                    self.codec,
                    x[HEADER_LEN..].as_mut_ptr(),
                    max_enc,
                    data,
                    &mut self.scratch,
                )
            });
            if n > 0 {
                assert!(n <= max_enc, "LZBITMAP encoder overran output buffer");
                return Ok(Prepared::Inline(HEADER_LEN + n));
            }
            if data.len() < max_inline_payload {
                x[HEADER_LEN] = RAW_MARK;
                x[HEADER_LEN + 1..HEADER_LEN + 1 + data.len()].copy_from_slice(data);
                return Ok(Prepared::Inline(HEADER_LEN + 1 + data.len()));
            }
            return Ok(Prepared::Plain);
        }

        self.begin(size);
        let keep = prof::time(C::WCompress, || self.push(data))?;
        if !keep {
            self.stage.clear();
            self.rsrc.clear();
            return Ok(Prepared::Plain);
        }
        let table = (self.nchunks + 1) * 4;
        let end = self.rsrc.len();
        if self.nchunks == 1 && HEADER_LEN + (end - table) <= self.max_inline_xattr {
            let payload_len = end - table;
            let x = &mut self.inline_buf;
            x[..4].copy_from_slice(b"fpmc");
            x[4..8].copy_from_slice(&self.codec.type_inline().to_le_bytes());
            x[8..HEADER_LEN].copy_from_slice(&size.to_le_bytes());
            x[HEADER_LEN..HEADER_LEN + payload_len].copy_from_slice(&self.rsrc[table..end]);
            return Ok(Prepared::Inline(HEADER_LEN + payload_len));
        }
        let worth = (end as u64).div_ceil(BLOCK) < size.div_ceil(BLOCK);
        if !worth {
            self.stage.clear();
            self.rsrc.clear();
            return Ok(Prepared::Plain);
        }
        ensure!(
            end <= u32::MAX as usize,
            "resource fork too large ({end} bytes)"
        );
        self.rsrc[self.nchunks * 4..table].copy_from_slice(&(end as u32).to_le_bytes());
        Ok(Prepared::Rsrc(size))
    }

    /// Store a [`Prepared`] single-piece file on freshly opened `f`.
    /// When `chmod` is `Some(mode)` and the file is stored compressed, sets
    /// both `UF_COMPRESSED` and `mode` in one `fsetattrlist` syscall.
    pub fn store_prepared(
        &mut self,
        f: &File,
        prep: Prepared,
        raw_data: &[u8],
        chmod: Option<u32>,
        fresh: bool,
    ) -> Result<Outcome> {
        let xflags = if fresh { self.xattr_create_flag } else { 0 };
        match prep {
            Prepared::Inline(total) => {
                let stored = prof::time(C::WStore, || {
                    fsetxattr(f, c"com.apple.decmpfs", &self.inline_buf[..total], xflags).is_ok()
                        && set_compressed_flag(f, chmod).is_ok()
                });
                if stored {
                    return Ok(Outcome::Compressed);
                }
                undo(f);
                prof::time(C::WStore, || f.write_all_at(raw_data, 0)).context("pwrite")?;
                Ok(Outcome::Refused)
            }
            Prepared::Rsrc(size) => {
                let mut header = [0u8; HEADER_LEN];
                header[..4].copy_from_slice(b"fpmc");
                header[4..8].copy_from_slice(&self.codec.type_rsrc().to_le_bytes());
                header[8..].copy_from_slice(&size.to_le_bytes());
                let stored = prof::time(C::WStore, || {
                    fsetxattr(f, c"com.apple.ResourceFork", &self.rsrc, xflags).is_ok()
                        && fsetxattr(f, c"com.apple.decmpfs", &header, xflags).is_ok()
                        && set_compressed_flag(f, chmod).is_ok()
                });
                if stored {
                    return Ok(Outcome::Compressed);
                }
                undo(f);
                prof::time(C::WStore, || f.write_all_at(raw_data, 0)).context("pwrite")?;
                Ok(Outcome::Refused)
            }
            Prepared::Plain => {
                prof::time(C::WStore, || f.write_all_at(raw_data, 0)).context("pwrite")?;
                Ok(Outcome::Plain)
            }
        }
    }

    /// Encode and store a complete single-piece file in one shot.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by unit tests"))]
    pub fn write_one_shot(&mut self, f: &File, data: &[u8]) -> Result<Outcome> {
        let prep = self.prepare_one_shot(data)?;
        self.store_prepared(f, prep, data, None, false)
    }

    /// Store the file. `f` must be the freshly created (empty) file.
    pub fn finish(&mut self, f: &File, chmod: Option<u32>, fresh: bool) -> Result<Outcome> {
        ensure!(
            self.fed == self.size && self.stage.is_empty() && self.next_chunk == self.nchunks,
            "compressed file incomplete: {} of {} bytes",
            self.fed,
            self.size
        );
        let xflags = if fresh { self.xattr_create_flag } else { 0 };
        let table = (self.nchunks + 1) * 4;
        let end = self.rsrc.len();
        let mut header = [0u8; HEADER_LEN];
        header[..4].copy_from_slice(b"fpmc");
        header[8..].copy_from_slice(&self.size.to_le_bytes());
        if self.nchunks == 1 && HEADER_LEN + (end - table) <= self.max_inline_xattr {
            header[4..8].copy_from_slice(&self.codec.type_inline().to_le_bytes());
            let payload = &self.rsrc[table..end];
            let total = HEADER_LEN + payload.len();
            let mut x = [0u8; MAX_INLINE_XATTR_HARD];
            x[..HEADER_LEN].copy_from_slice(&header);
            x[HEADER_LEN..total].copy_from_slice(payload);
            if fsetxattr(f, c"com.apple.decmpfs", &x[..total], xflags).is_ok()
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
        header[4..8].copy_from_slice(&self.codec.type_rsrc().to_le_bytes());
        // Fork first, then the header, then the flag: until the flag is set
        // the file reads as empty, never as half-built.
        if fsetxattr(f, c"com.apple.ResourceFork", &self.rsrc, xflags).is_ok()
            && fsetxattr(f, c"com.apple.decmpfs", &header, xflags).is_ok()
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
        let mut buf = vec![0u8; CHUNK];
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
                let n = decode_buf(self.codec, &mut buf[..want], enc);
                ensure!(n == want, "decmpfs round trip failed in chunk {i}");
                &buf[..want]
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

/// Check, once per extraction, that `dir`'s volume stores and reads back an
/// LZBITMAP-compressed file (both layouts). Fails on non-APFS/HFS+ volumes,
/// on network shares that drop the flag, and on macOS releases without
/// LZBITMAP. Leaves nothing behind.
pub fn probe(dir: &Path) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("transparent compression is only available on macOS");
    }
    // Compressible, and two chunks long so it exercises the resource fork.
    let data: Vec<u8> = (0..CHUNK + 4000)
        .map(|i| b"xaea decmpfs probe "[i % 19])
        .collect();
    let mut enc = Encoder::new();
    for (k, body) in [&data[..], &data[..100]].into_iter().enumerate() {
        let p = dir.join(format!(
            ".xaea-compression-probe-{}-{k}",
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
                "LZBITMAP is unavailable (macOS 12 or later is required)"
            );
            ensure!(
                enc.finish(&f, None, true)? == Outcome::Compressed,
                "the volume does not accept compressed files"
            );
            drop(f);
            ensure!(
                std::fs::read(&p)? == body,
                "the volume does not read compressed files back correctly"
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

    fn roundtrip(dir: &Path, name: &str, body: &[u8], pieces: usize) -> Outcome {
        let p = dir.join(name);
        let f = File::create(&p).unwrap();
        let mut enc = Encoder::new();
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
        assert_eq!(std::fs::read(&p).unwrap(), body, "{name} reads back");
        let compressed = std::fs::metadata(&p).unwrap().st_flags() & libc::UF_COMPRESSED != 0;
        assert_eq!(compressed, out == Outcome::Compressed, "{name} flag");
        out
    }

    #[test]
    fn layouts_round_trip() {
        if let Err(e) = probe(&std::env::temp_dir()) {
            eprintln!("skipping: temp volume does not support compression: {e:#}");
            return;
        }
        let d = tmpdir("rt");
        // Inline: tiny, small-and-raw, and one-chunk-but-compressible.
        assert_eq!(roundtrip(&d, "tiny", b"hi\n", 1), Outcome::Compressed);
        assert_eq!(
            roundtrip(&d, "raw3k", &noise(3000, 1), 1),
            Outcome::Compressed
        );
        assert_eq!(
            roundtrip(&d, "text40k", &text(40_000), 3),
            Outcome::Compressed
        );
        // Resource fork, chunk boundaries split across odd-sized pushes.
        assert_eq!(
            roundtrip(&d, "text1m", &text(1_000_003), 7),
            Outcome::Compressed
        );
        assert_eq!(
            roundtrip(&d, "exact", &text(CHUNK * 3), 5),
            Outcome::Compressed
        );
        // Mostly-noise file with a compressible tail: raw chunks + encoded.
        let mut mixed = noise(200_000, 2);
        mixed.extend(text(300_000));
        assert_eq!(roundtrip(&d, "mixed", &mixed, 9), Outcome::Compressed);
        // Incompressible: kept plain, both via finish() and via give-up.
        assert_eq!(
            roundtrip(&d, "noise100k", &noise(100_000, 3), 2),
            Outcome::Plain
        );
        assert_eq!(
            roundtrip(&d, "noise5m", &noise(5 << 20, 4), 13),
            Outcome::Plain
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn write_one_shot_round_trip() {
        if let Err(e) = probe(&std::env::temp_dir()) {
            eprintln!("skipping: temp volume does not support compression: {e:#}");
            return;
        }
        let d = tmpdir("oneshot");
        // Verify both APFS-aware (apfs_small=1) and legacy (apfs_small=0) policies.
        let mut enc_legacy = Encoder::new();
        enc_legacy.apfs_small = 0;
        enc_legacy.max_inline_xattr = 3584;
        let legacy_cases: &[(&str, Vec<u8>, Outcome)] = &[
            ("tiny", b"hi\n".to_vec(), Outcome::Compressed),
            ("raw3k", noise(3000, 1), Outcome::Compressed),
            ("raw3567", noise(3567, 2), Outcome::Compressed),
            ("raw3568", noise(3568, 3), Outcome::Plain),
            ("text4096", text(4096), Outcome::Compressed),
            ("noise4096", noise(4096, 4), Outcome::Plain),
            ("text40k", text(40_000), Outcome::Compressed),
            ("text1m", text(1_000_003), Outcome::Compressed),
            ("noise100k", noise(100_000, 5), Outcome::Plain),
            ("noise5m", noise(5 << 20, 6), Outcome::Plain),
        ];
        for (name, body, expect) in legacy_cases {
            let p = d.join(format!("leg_{name}"));
            let f = File::create(&p).unwrap();
            let out = enc_legacy.write_one_shot(&f, body).unwrap();
            drop(f);
            assert_eq!(out, *expect, "legacy {name} outcome");
            assert_eq!(std::fs::read(&p).unwrap(), *body, "legacy {name} reads back");
            let compressed = std::fs::metadata(&p).unwrap().st_flags() & libc::UF_COMPRESSED != 0;
            assert_eq!(compressed, out == Outcome::Compressed, "legacy {name} flag");
        }

        let mut enc_apfs = Encoder::new();
        enc_apfs.apfs_small = 1;
        let apfs_cases: &[(&str, Vec<u8>, Outcome)] = &[
            ("tiny", b"hi\n".to_vec(), Outcome::Compressed),
            ("raw111", noise(111, 7), Outcome::Compressed),
            ("raw112", noise(112, 8), Outcome::Plain),
            ("raw3k", noise(3000, 1), Outcome::Plain),
            // Highly repetitive 1 KiB compresses to <= 112 B -> 0 blocks inline!
            ("rep1k", vec![b'A'; 1024], Outcome::Compressed),
            ("text40k", text(40_000), Outcome::Compressed),
            ("noise100k", noise(100_000, 5), Outcome::Plain),
        ];
        for (name, body, expect) in apfs_cases {
            let p = d.join(format!("apfs_{name}"));
            let f = File::create(&p).unwrap();
            let out = enc_apfs.write_one_shot(&f, body).unwrap();
            drop(f);
            assert_eq!(out, *expect, "apfs {name} outcome");
            assert_eq!(std::fs::read(&p).unwrap(), *body, "apfs {name} reads back");
            let compressed = std::fs::metadata(&p).unwrap().st_flags() & libc::UF_COMPRESSED != 0;
            assert_eq!(compressed, out == Outcome::Compressed, "apfs {name} flag");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
