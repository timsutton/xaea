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
//!
//! That last rule, and how much room each chunk's encoder gets, are xaea's
//! own ([`Policy::Fast`]). [`Policy::Apple`] uses Apple's instead, so the
//! same files end up compressed in the same layouts as `archiveutil`'s.

use crate::prof::{self, C};
use anyhow::{Context, Result, bail, ensure};
use std::fs::File;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

/// Uncompressed bytes per chunk (the decmpfs chunk size).
pub const CHUNK: usize = 64 * 1024;
/// Largest `com.apple.decmpfs` xattr Apple's extractor writes inline.
const MAX_INLINE_XATTR: usize = 3584;
const HEADER_LEN: usize = 16;
/// Allocation unit used to decide whether compressing saved anything.
const BLOCK: u64 = 4096;
/// Chunk prefix for "stored, not compressed".
const RAW_MARK: u8 = 0xFF;
const TYPE_INLINE: u32 = 13;
const TYPE_RSRC: u32 = 14;
/// After this many input bytes, give up on a file that has saved < 2%:
/// archives, images and the large `.pkg` payloads never get better, and
/// encoding them only to decode them again is wasted CPU.
const GIVE_UP_AFTER: u64 = 2 << 20;
/// [`Policy::Apple`]: a fork pays when it is under this percentage of the
/// file's bytes (`aa extract`'s rule, measured on its Xcode output).
const APPLE_FORK_PERCENT: u64 = 93;

/// Which files are stored compressed, and how their chunks are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    /// xaea's rules, tuned for speed: a fork must save a 4 KiB block, each
    /// chunk's encoder gets exactly the chunk's size of room, and a file that
    /// saved under 2% of its first 2 MiB is written plain.
    #[default]
    Fast,
    /// Apple's rules (`archiveutil`, `aa extract`): a fork must be under
    /// 93% of the file's bytes and each chunk's encoder gets a whole chunk of
    /// room (LZBITMAP needs some slack beyond its output, so the room decides
    /// what it can encode). A file is given up on only once its fork can no
    /// longer get under 93%.
    Apple,
}

#[cfg(target_os = "macos")]
mod ffi {
    /// COMPRESSION_LZBITMAP (<compression.h>, macOS 12+).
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
unsafe fn lzbitmap_encode_raw(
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
            ffi::LZBITMAP,
        )
    }
}

#[cfg(target_os = "macos")]
fn lzbitmap_decode(dst: &mut [u8], src: &[u8]) -> usize {
    // SAFETY: both pointers are valid for the lengths passed; a null scratch
    // makes libcompression allocate its own.
    unsafe {
        ffi::compression_decode_buffer(
            dst.as_mut_ptr(),
            dst.len(),
            src.as_ptr(),
            src.len(),
            std::ptr::null_mut(),
            ffi::LZBITMAP,
        )
    }
}

#[cfg(target_os = "macos")]
fn scratch_size() -> usize {
    // SAFETY: no preconditions.
    unsafe { ffi::compression_encode_scratch_buffer_size(ffi::LZBITMAP) }
}

#[cfg(not(target_os = "macos"))]
unsafe fn lzbitmap_encode_raw(_: *mut u8, _: usize, _: &[u8], _: &mut [u8]) -> usize {
    0
}
#[cfg(not(target_os = "macos"))]
fn lzbitmap_decode(_: &mut [u8], _: &[u8]) -> usize {
    0
}
#[cfg(not(target_os = "macos"))]
fn scratch_size() -> usize {
    0
}

#[cfg(target_os = "macos")]
fn fsetxattr(f: &File, name: &std::ffi::CStr, val: &[u8]) -> std::io::Result<()> {
    // SAFETY: `val` is valid for its length; `name` is NUL-terminated.
    let r = unsafe {
        libc::fsetxattr(
            f.as_raw_fd(),
            name.as_ptr(),
            val.as_ptr().cast(),
            val.len(),
            0,
            0,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn set_compressed_flag(f: &File) -> std::io::Result<()> {
    // fchflags *replaces* the flag word: a fresh file has none set, but keep
    // whatever is there anyway.
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` is a valid out-buffer for fstat.
    if unsafe { libc::fstat(f.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded, so it filled `st`.
    let st = unsafe { st.assume_init() };
    // SAFETY: plain syscall on an fd we own.
    if unsafe { libc::fchflags(f.as_raw_fd(), st.st_flags | libc::UF_COMPRESSED) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn fsetxattr(_: &File, _: &std::ffi::CStr, _: &[u8]) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}
#[cfg(not(target_os = "macos"))]
fn set_compressed_flag(_: &File) -> std::io::Result<()> {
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

/// Streaming per-file encoder. One per writer thread, reused across files:
/// `begin`, any number of `push`es in file order, then `finish` (or
/// `abandon` part-way). Holds one file's compressed bytes in memory, which
/// for an Xcode tree is at most a few tens of MiB.
pub struct Encoder {
    policy: Policy,
    scratch: Vec<u8>,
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
        Self::new()
    }
}

impl Encoder {
    /// An encoder with the default [`Policy::Fast`] rules.
    pub fn new() -> Self {
        Self::with_policy(Policy::default())
    }

    pub fn with_policy(policy: Policy) -> Self {
        Encoder {
            policy,
            scratch: vec![0u8; scratch_size().max(1)],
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
        let table = ((self.nchunks + 1) * 4) as u64;
        let stored = self.rsrc.len() as u64 - table;
        Ok(match self.policy {
            Policy::Fast => !(done >= GIVE_UP_AFTER && stored * 50 >= done * 49),
            // A one-chunk file may still go inline, whatever it saves.
            // Otherwise the rest can shrink to nothing at best, so this is
            // exact.
            Policy::Apple => {
                self.nchunks == 1 || (table + stored) * 100 < self.size * APPLE_FORK_PERCENT
            }
        })
    }

    fn chunk_len(&self, i: usize) -> usize {
        (self.size - (i * CHUNK) as u64).min(CHUNK as u64) as usize
    }

    fn encode_chunk(&mut self, src: &[u8]) {
        let i = self.next_chunk;
        let start = self.rsrc.len();
        self.rsrc[i * 4..i * 4 + 4].copy_from_slice(&(start as u32).to_le_bytes());
        // Fast: only an encoding shorter than the input is worth keeping,
        // so offer exactly `src.len()` bytes of room: libcompression
        // returns 0 when the stream doesn't fit, and the raw form (1 + len)
        // wins. Apple: a whole chunk of room, keeping the encoding only when
        // it is shorter than the input.
        let room = match self.policy {
            Policy::Fast => src.len(),
            Policy::Apple => CHUNK,
        };
        // Reserve `room + 1` so neither the encoded chunk nor the raw
        // fallback (1 + len <= 1 + room) needs to zero-fill or reallocate.
        self.rsrc.reserve(room + 1);
        let spare = self.rsrc.spare_capacity_mut();
        // SAFETY: `reserve(room + 1)` guarantees `spare.len() >= room`.
        // `compression_encode_buffer` writes at most `room` bytes and
        // returns the initialized byte count (or 0 on overflow).
        let n = unsafe {
            lzbitmap_encode_raw(
                spare.as_mut_ptr().cast::<u8>(),
                room,
                src,
                &mut self.scratch,
            )
        };
        let keep = match self.policy {
            Policy::Fast => n > 0,
            Policy::Apple => n > 0 && n < src.len(),
        };
        if !keep {
            self.rsrc.push(RAW_MARK);
            self.rsrc.extend_from_slice(src);
        } else {
            assert!(n <= room, "LZBITMAP encoder overran output buffer");
            // SAFETY: `lzbitmap_encode_raw` initialized `n` bytes starting at `start`.
            unsafe { self.rsrc.set_len(start + n) };
        }
        self.next_chunk += 1;
    }

    /// Encode and store a complete single-piece file in one shot.
    ///
    /// With [`Policy::Fast`], for files ≤ 4 KiB (`BLOCK`), a resource fork
    /// can never save a 4 KiB allocation unit, so the file is either
    /// inline-compressed (type 13) or plain: encode directly into a stack
    /// `[u8; MAX_INLINE_XATTR]` buffer without touching `self.rsrc`. Other
    /// files go through the normal chunked path, but still write `data`
    /// directly on give-up instead of decoding chunks back in [`spill`].
    pub fn write_one_shot(&mut self, f: &File, data: &[u8]) -> Result<Outcome> {
        let size = data.len() as u64;
        if size <= BLOCK && self.policy == Policy::Fast {
            const MAX_INLINE_PAYLOAD: usize = MAX_INLINE_XATTR - HEADER_LEN;
            let mut x = [0u8; MAX_INLINE_XATTR];
            x[..4].copy_from_slice(b"fpmc");
            x[4..8].copy_from_slice(&TYPE_INLINE.to_le_bytes());
            x[8..HEADER_LEN].copy_from_slice(&size.to_le_bytes());
            let max_enc = MAX_INLINE_PAYLOAD.min(data.len());
            // SAFETY: `x[HEADER_LEN..HEADER_LEN + max_enc]` is within `x`.
            let n = prof::time(C::WCompress, || unsafe {
                lzbitmap_encode_raw(
                    x[HEADER_LEN..].as_mut_ptr(),
                    max_enc,
                    data,
                    &mut self.scratch,
                )
            });
            let total = if n > 0 {
                assert!(n <= max_enc, "LZBITMAP encoder overran output buffer");
                Some(HEADER_LEN + n)
            } else if data.len() < MAX_INLINE_PAYLOAD {
                x[HEADER_LEN] = RAW_MARK;
                x[HEADER_LEN + 1..HEADER_LEN + 1 + data.len()].copy_from_slice(data);
                Some(HEADER_LEN + 1 + data.len())
            } else {
                None
            };
            if let Some(total) = total {
                let stored = prof::time(C::WStore, || {
                    fsetxattr(f, c"com.apple.decmpfs", &x[..total]).is_ok()
                        && set_compressed_flag(f).is_ok()
                });
                if stored {
                    return Ok(Outcome::Compressed);
                }
                undo(f);
                prof::time(C::WStore, || f.write_all_at(data, 0)).context("pwrite")?;
                return Ok(Outcome::Refused);
            }
            prof::time(C::WStore, || f.write_all_at(data, 0)).context("pwrite")?;
            return Ok(Outcome::Plain);
        }

        self.begin(size);
        let keep = prof::time(C::WCompress, || self.push(data))?;
        if !keep {
            self.stage.clear();
            self.rsrc.clear();
            prof::time(C::WStore, || f.write_all_at(data, 0)).context("pwrite")?;
            return Ok(Outcome::Plain);
        }
        prof::time(C::WStore, || self.finish(f))
    }

    /// Store the file. `f` must be the freshly created (empty) file.
    pub fn finish(&mut self, f: &File) -> Result<Outcome> {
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
        if self.nchunks == 1 && HEADER_LEN + (end - table) <= MAX_INLINE_XATTR {
            header[4..8].copy_from_slice(&TYPE_INLINE.to_le_bytes());
            let payload = &self.rsrc[table..end];
            let total = HEADER_LEN + payload.len();
            let mut x = [0u8; MAX_INLINE_XATTR];
            x[..HEADER_LEN].copy_from_slice(&header);
            x[HEADER_LEN..total].copy_from_slice(payload);
            if fsetxattr(f, c"com.apple.decmpfs", &x[..total]).is_ok()
                && set_compressed_flag(f).is_ok()
            {
                return Ok(Outcome::Compressed);
            }
            undo(f);
            return self.spill(f).map(|()| Outcome::Refused);
        }
        let worth = match self.policy {
            Policy::Fast => (end as u64).div_ceil(BLOCK) < self.size.div_ceil(BLOCK),
            Policy::Apple => end as u64 * 100 < self.size * APPLE_FORK_PERCENT,
        };
        if !worth {
            return self.spill(f).map(|()| Outcome::Plain);
        }
        ensure!(
            end <= u32::MAX as usize,
            "resource fork too large ({end} bytes)"
        );
        self.rsrc[self.nchunks * 4..table].copy_from_slice(&(end as u32).to_le_bytes());
        header[4..8].copy_from_slice(&TYPE_RSRC.to_le_bytes());
        // Fork first, then the header, then the flag: until the flag is set
        // the file reads as empty, never as half-built.
        if fsetxattr(f, c"com.apple.ResourceFork", &self.rsrc).is_ok()
            && fsetxattr(f, c"com.apple.decmpfs", &header).is_ok()
            && set_compressed_flag(f).is_ok()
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
                let n = lzbitmap_decode(&mut buf[..want], enc);
                ensure!(n == want, "LZBITMAP round trip failed in chunk {i}");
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
                enc.finish(&f)? == Outcome::Compressed,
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
            enc.finish(&f).unwrap()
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
        let mut enc = Encoder::new();
        let cases: &[(&str, Vec<u8>, Outcome)] = &[
            ("tiny", b"hi\n".to_vec(), Outcome::Compressed),
            ("raw3k", noise(3000, 1), Outcome::Compressed),
            // Exactly MAX_INLINE_XATTR - HEADER_LEN - 1 = 3567 raw bytes -> inline.
            ("raw3567", noise(3567, 2), Outcome::Compressed),
            // 3568 incompressible bytes: raw (1 + 3568) exceeds inline cap, and
            // <= 4096 so resource fork saves no block -> Plain.
            ("raw3568", noise(3568, 3), Outcome::Plain),
            // 4096 compressible bytes -> inline.
            ("text4096", text(4096), Outcome::Compressed),
            // 4096 incompressible bytes -> Plain.
            ("noise4096", noise(4096, 4), Outcome::Plain),
            // > 4096 compressible -> Compressed.
            ("text40k", text(40_000), Outcome::Compressed),
            ("text1m", text(1_000_003), Outcome::Compressed),
            // > 4096 incompressible -> Plain (including > GIVE_UP_AFTER).
            ("noise100k", noise(100_000, 5), Outcome::Plain),
            ("noise5m", noise(5 << 20, 6), Outcome::Plain),
        ];
        for (name, body, expect) in cases {
            let p = d.join(name);
            let f = File::create(&p).unwrap();
            let out = enc.write_one_shot(&f, body).unwrap();
            drop(f);
            assert_eq!(out, *expect, "{name} outcome");
            assert_eq!(std::fs::read(&p).unwrap(), *body, "{name} reads back");
            let compressed = std::fs::metadata(&p).unwrap().st_flags() & libc::UF_COMPRESSED != 0;
            assert_eq!(compressed, out == Outcome::Compressed, "{name} flag");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Noise followed by text: compresses to roughly the noise's share.
    fn mostly_noise(noise_len: usize, text_len: usize) -> Vec<u8> {
        let mut v = noise(noise_len, 7);
        v.extend(text(text_len));
        v
    }

    /// The two policies disagree exactly where `archiveutil` and xaea's
    /// fast rules do: small files that shrink under 93% without saving a
    /// block, and files that save a block but stay over 93%.
    #[test]
    fn apple_policy_differs_from_fast_where_archiveutil_does() {
        if let Err(e) = probe(&std::env::temp_dir()) {
            eprintln!("skipping: temp volume does not support compression: {e:#}");
            return;
        }
        let d = tmpdir("policy");
        let cases: &[(&str, Vec<u8>, Outcome, Outcome)] = &[
            // (name, body, Fast, Apple)
            (
                "tiny",
                b"hi\n".to_vec(),
                Outcome::Compressed,
                Outcome::Compressed,
            ),
            (
                "raw3567",
                noise(3567, 2),
                Outcome::Compressed,
                Outcome::Compressed,
            ),
            ("raw3568", noise(3568, 3), Outcome::Plain, Outcome::Plain),
            (
                "text3900",
                text(3900),
                Outcome::Compressed,
                Outcome::Compressed,
            ),
            // ~88% of its size, still two blocks.
            (
                "under93",
                mostly_noise(6000, 1000),
                Outcome::Plain,
                Outcome::Compressed,
            ),
            // Saves blocks, but stays over 93%.
            (
                "over93",
                mostly_noise(190_000, 10_000),
                Outcome::Compressed,
                Outcome::Plain,
            ),
            (
                "text1m",
                text(1_000_003),
                Outcome::Compressed,
                Outcome::Compressed,
            ),
            ("noise5m", noise(5 << 20, 6), Outcome::Plain, Outcome::Plain),
        ];
        for (policy, pick) in [(Policy::Fast, 0), (Policy::Apple, 1)] {
            let mut enc = Encoder::with_policy(policy);
            for (name, body, fast, apple) in cases {
                let expect = [fast, apple][pick];
                // One shot, then streamed in uneven pushes.
                for pieces in [1, 3] {
                    let p = d.join(format!("{name}-{policy:?}-{pieces}"));
                    let f = File::create(&p).unwrap();
                    let out = if pieces == 1 {
                        enc.write_one_shot(&f, body).unwrap()
                    } else {
                        enc.begin(body.len() as u64);
                        let mut plain = false;
                        let mut off = 0;
                        for c in body.chunks(body.len().div_ceil(pieces)) {
                            if plain {
                                f.write_all_at(c, off as u64).unwrap();
                            } else if !enc.push(c).unwrap() {
                                enc.spill(&f).unwrap();
                                plain = true;
                            }
                            off += c.len();
                        }
                        if plain {
                            Outcome::Plain
                        } else {
                            enc.finish(&f).unwrap()
                        }
                    };
                    drop(f);
                    let what = format!("{name} {policy:?} in {pieces}");
                    assert_eq!(out, *expect, "{what} outcome");
                    assert_eq!(std::fs::read(&p).unwrap(), *body, "{what} reads back");
                }
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
