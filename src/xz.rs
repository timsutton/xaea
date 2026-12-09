//! Segment decompression: one standalone .xz stream per segment, decoded
//! straight into the buffer the writers will read.

use anyhow::{Result, bail, ensure};
use std::ops::Deref;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock};

/// Which LZMA (.xz) implementation decodes segments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum XzDecoder {
    /// liblzma (xz-utils), statically linked into xaea
    Liblzma,
    /// Apple's libcompression (COMPRESSION_LZMA), provided by the OS — macOS
    /// only; full-extract speed is indistinguishable from liblzma
    Libcompression,
    /// lzma-turbo: Rust port of 7-Zip's LZMA decoder (asm loop on
    /// aarch64/x86-64) — portable default
    #[default]
    LzmaTurbo,
}

impl XzDecoder {
    pub fn name(self) -> &'static str {
        match self {
            XzDecoder::Liblzma => "liblzma",
            XzDecoder::Libcompression => "libcompression",
            XzDecoder::LzmaTurbo => "lzma-turbo",
        }
    }

    /// Fail early (before any work) if this decoder isn't available here.
    pub fn check_available(self) -> Result<()> {
        ensure!(
            self != XzDecoder::Libcompression || cfg!(target_os = "macos"),
            "--decoder libcompression is only available on macOS"
        );
        Ok(())
    }
}

/// Bounded pool of recycled segment buffers on Linux (avoids glibc per-segment
/// 16 MiB `mmap`/`munmap` and minor page faults; on macOS, `libmalloc` already
/// caches freed large regions and demand-zero `calloc` keeps RSS lower).
#[cfg(target_os = "linux")]
fn seg_pool() -> &'static Mutex<Vec<Vec<u8>>> {
    static POOL: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(Vec::with_capacity(64)))
}

struct SegBufInner {
    buf: Vec<u8>,
    #[cfg(target_os = "linux")]
    poolable: bool,
}

#[cfg(target_os = "linux")]
impl Drop for SegBufInner {
    fn drop(&mut self) {
        if self.poolable && self.buf.len() >= (1 << 20) {
            let mut g = seg_pool().lock().unwrap();
            if g.len() < 48 {
                let v = std::mem::take(&mut self.buf);
                g.push(v);
            }
        }
    }
}

/// A segment buffer: decoded bytes shared zero-copy between the parser and
/// the writers (see `aa::Piece`).
#[derive(Clone)]
pub struct SegBuf(Arc<SegBufInner>);

impl std::fmt::Debug for SegBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegBuf")
            .field("len", &self.0.buf.len())
            .finish()
    }
}

impl Deref for SegBuf {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0.buf
    }
}

impl AsRef<[u8]> for SegBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0.buf
    }
}

impl From<Vec<u8>> for SegBuf {
    fn from(buf: Vec<u8>) -> Self {
        SegBuf(Arc::new(SegBufInner {
            buf,
            #[cfg(target_os = "linux")]
            poolable: false,
        }))
    }
}

#[cfg(target_os = "linux")]
fn take_init_buf(len: usize) -> SegBufInner {
    if len >= (1 << 20) {
        let mut g = seg_pool().lock().unwrap();
        if let Some(pos) = g.iter().rposition(|v| v.len() == len) {
            return SegBufInner {
                buf: g.swap_remove(pos),
                poolable: true,
            };
        }
    }
    SegBufInner {
        buf: vec![0u8; len],
        poolable: len >= (1 << 20),
    }
}

#[cfg(not(target_os = "linux"))]
fn take_init_buf(len: usize) -> SegBufInner {
    // `vec![0u8; len]` uses `alloc_zeroed` (demand-zero `calloc` for large
    // allocations — avoids eager `write_bytes` double-touch before decode).
    SegBufInner {
        buf: vec![0u8; len],
    }
}

/// Allocate (or on Linux, recycle) an initialized `len`-byte [`SegBuf`] and
/// let `fill` write into it in place.
pub fn segbuf_filled_slice(
    len: usize,
    fill: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<SegBuf> {
    let mut inner = take_init_buf(len);
    fill(&mut inner.buf)?;
    Ok(SegBuf(Arc::new(inner)))
}

/// Allocate (or on Linux, recycle) a `len`-byte [`SegBuf`] and let `fill`
/// write it in place through a raw pointer.
///
/// # Safety
/// When `fill` returns `Ok`, it must have initialized all `len` bytes at
/// the pointer it was given (and written nothing beyond them).
pub unsafe fn segbuf_filled(
    len: usize,
    fill: impl FnOnce(*mut u8) -> Result<()>,
) -> Result<SegBuf> {
    let mut inner = take_init_buf(len);
    fill(inner.buf.as_mut_ptr())?;
    Ok(SegBuf(Arc::new(inner)))
}

/// Decompress one standalone .xz-stream segment whose decoded size `orig`
/// is known from the segment header; anything else is an error.
///
/// `sha256_follows`: the caller will SHA-256 the decoded bytes against the
/// segment checksum, which makes the .xz stream's own integrity check
/// (e.g. CRC64 over the same decoded bytes) redundant, so lzma-turbo and
/// liblzma skip it (for liblzma, `LZMA_IGNORE_CHECK`; ~9% of decode time for
/// CRC64 streams). Apple's own
/// segments declare check type "none", so for them this flag changes nothing.
/// Without verification the xz check stays on, if the stream has one.
pub fn decode(data: &[u8], orig: usize, dec: XzDecoder, sha256_follows: bool) -> Result<SegBuf> {
    match dec {
        XzDecoder::Liblzma => liblzma_decode(data, orig, sha256_follows),
        XzDecoder::LzmaTurbo => lzma_turbo_decode(data, orig, sha256_follows),
        #[cfg(target_os = "macos")]
        XzDecoder::Libcompression => libcompression::decode(data, orig),
        #[cfg(not(target_os = "macos"))]
        XzDecoder::Libcompression => bail!("libcompression is only available on macOS"),
    }
}

/// One-shot liblzma decode (`lzma_stream_buffer_decode`) straight into the
/// exact-size segment buffer: no `Read`/`BufReader` layer copying the input
/// through a small buffer, no zero-filling of the output before decoding
/// into it. Same acceptance as the streaming decoder it replaces: one .xz
/// stream, decoded size exactly `orig` (longer → LZMA_BUF_ERROR, shorter →
/// size mismatch), bytes after the end of the stream ignored.
fn liblzma_decode(data: &[u8], orig: usize, ignore_check: bool) -> Result<SegBuf> {
    use liblzma_sys as lz;
    let flags = if ignore_check {
        lz::LZMA_IGNORE_CHECK
    } else {
        0
    };
    let fill = |dst: *mut u8| -> Result<()> {
        let (mut memlimit, mut in_pos, mut out_pos) = (u64::MAX, 0usize, 0usize);
        // SAFETY: `data` is a valid input buffer of `data.len()` bytes and
        // `dst` points to `orig` writable bytes; liblzma writes at most
        // `orig` bytes there and reports how many in `out_pos`.
        let ret = unsafe {
            lz::lzma_stream_buffer_decode(
                &raw mut memlimit,
                flags,
                std::ptr::null(),
                data.as_ptr(),
                &raw mut in_pos,
                data.len(),
                dst,
                &raw mut out_pos,
                orig,
            )
        };
        let what = match ret {
            lz::LZMA_OK => None,
            lz::LZMA_FORMAT_ERROR => Some("not an .xz stream"),
            lz::LZMA_OPTIONS_ERROR => Some("unsupported .xz options"),
            lz::LZMA_DATA_ERROR => Some("corrupt data"),
            lz::LZMA_BUF_ERROR => Some("output exceeds the declared size, or input truncated"),
            lz::LZMA_MEMLIMIT_ERROR | lz::LZMA_MEM_ERROR => Some("out of memory"),
            _ => Some("liblzma error"),
        };
        if let Some(what) = what {
            bail!("xz decode: {what} (lzma_ret {ret})");
        }
        ensure!(
            out_pos == orig,
            "xz decoded size mismatch ({out_pos} vs {orig})"
        );
        Ok(())
    };
    // SAFETY: `fill` returns Ok only when liblzma wrote exactly `orig` bytes.
    unsafe { segbuf_filled(orig, fill) }
}

fn is_trailing_garbage(e: &std::io::Error) -> bool {
    use lzma_turbo::xz::{XzError, XzErrorKind};
    e.get_ref()
        .and_then(|i| i.downcast_ref::<XzError>())
        .is_some_and(|x| x.kind == XzErrorKind::TrailingGarbage)
}

/// Fast path for single-block, bare-LZMA2 `.xz` streams with no check (or
/// `ignore_check = true`) and declared compressed size — 100% of Apple's AEA
/// segments. Reuses a thread-local `Lzma2Decoder` (avoiding an 8 MiB zeroed
/// dictionary alloc+free per segment) and reads compressed bytes straight from
/// `data` (avoiding `XzReader`'s 64 KiB `Source::buf` copy).
///
/// Returns `Ok(Some(()))` if handled, `Ok(None)` if the stream doesn't fit
/// the fast path (fall back to `XzReader`), or `Err` on a definite stream error.
fn try_lzma_turbo_fast(data: &[u8], out: &mut [u8], ignore_check: bool) -> Result<Option<()>> {
    use lzma_turbo::crc::crc32;
    use lzma_turbo::xz::block::{BlockHeader, header_size_from_first_byte};
    use lzma_turbo::xz::stream::{
        CheckType, STREAM_FOOTER_SIZE, STREAM_HEADER_SIZE, StreamFooter, StreamHeader,
    };
    use lzma_turbo::xz::vli;
    use lzma_turbo::{FinishMode, Lzma2Decoder, Status};
    use std::cell::RefCell;

    if data.len() < STREAM_HEADER_SIZE + 8 + STREAM_FOOTER_SIZE {
        return Ok(None);
    }
    let sh_bytes: &[u8; STREAM_HEADER_SIZE] = &data[..STREAM_HEADER_SIZE].try_into().unwrap();
    let Ok(sh) = StreamHeader::parse(sh_bytes) else {
        return Ok(None);
    };
    if !ignore_check && sh.flags.check != CheckType::None {
        return Ok(None);
    }
    let check_size = sh.flags.check.size();
    let Some(bh_size) = header_size_from_first_byte(data[STREAM_HEADER_SIZE]) else {
        return Ok(None);
    };
    let bh_end = STREAM_HEADER_SIZE + bh_size;
    if bh_end > data.len() {
        return Ok(None);
    }
    let Ok(bh) = BlockHeader::parse(&data[STREAM_HEADER_SIZE..bh_end]) else {
        return Ok(None);
    };
    if !bh.chain.is_plain_lzma2() {
        return Ok(None);
    }
    let Some(comp_size) = bh.compressed_size else {
        return Ok(None);
    };
    if let Some(uncomp) = bh.uncompressed_size
        && uncomp != out.len() as u64
    {
        return Ok(None);
    }
    let comp_len = usize::try_from(comp_size).unwrap_or(usize::MAX);
    let Some(comp_end) = bh_end.checked_add(comp_len) else {
        return Ok(None);
    };
    let pad_len = (4 - (comp_len % 4)) % 4;
    let Some(idx_start) = comp_end
        .checked_add(pad_len)
        .and_then(|v| v.checked_add(check_size))
    else {
        return Ok(None);
    };
    if idx_start >= data.len() {
        return Ok(None);
    }
    // Block padding must be null bytes.
    if data[comp_end..comp_end + pad_len].iter().any(|&b| b != 0) {
        return Ok(None);
    }
    // Must be a 1-block stream: index indicator 0x00, count == 1.
    if data[idx_start] != 0x00 {
        return Ok(None);
    }
    let mut pos = idx_start + 1;
    let Ok(count) = vli::decode_at(data, &mut pos) else {
        return Ok(None);
    };
    if count != 1 {
        return Ok(None);
    }
    let Ok(idx_unpadded) = vli::decode_at(data, &mut pos) else {
        return Ok(None);
    };
    let Ok(idx_uncomp) = vli::decode_at(data, &mut pos) else {
        return Ok(None);
    };
    let expect_unpadded = bh_size as u64 + comp_size + check_size as u64;
    if idx_unpadded != expect_unpadded || idx_uncomp != out.len() as u64 {
        return Ok(None);
    }
    while !(pos - idx_start).is_multiple_of(4) {
        if data.get(pos) != Some(&0) {
            return Ok(None);
        }
        pos += 1;
    }
    if pos + 4 + STREAM_FOOTER_SIZE > data.len() {
        return Ok(None);
    }
    let idx_crc_stored = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
    if crc32(&data[idx_start..pos]) != idx_crc_stored {
        return Ok(None);
    }
    let idx_size = (pos + 4 - idx_start) as u64;
    let foot_start = pos + 4;
    let foot_bytes: &[u8; STREAM_FOOTER_SIZE] = &data[foot_start..foot_start + STREAM_FOOTER_SIZE]
        .try_into()
        .unwrap();
    let Ok(footer) = StreamFooter::parse(foot_bytes) else {
        return Ok(None);
    };
    if footer.flags.raw != sh.flags.raw || footer.index_size != idx_size {
        return Ok(None);
    }

    // All structural checks passed! Decode LZMA2 with a thread-local reusable decoder.
    thread_local! {
        static DEC: RefCell<Option<(u8, u32, Lzma2Decoder)>> = const { RefCell::new(None) };
    }
    let dict_prop = bh.chain.dict_prop;
    let cap = u32::try_from(out.len()).unwrap_or(u32::MAX);
    let comp_slice = &data[bh_end..comp_end];
    let prog = DEC.with_borrow_mut(|slot| -> Result<_> {
        let need_new = match slot {
            Some((dp, c, _)) => *dp != dict_prop || *c < cap,
            None => true,
        };
        if need_new {
            let d = Lzma2Decoder::new_capped(dict_prop, cap)
                .map_err(|e| anyhow::anyhow!("xz decode: {e}"))?;
            *slot = Some((dict_prop, cap, d));
        }
        let (_, _, dec) = slot.as_mut().unwrap();
        dec.reset();
        dec.decode(comp_slice, out, FinishMode::End)
            .map_err(|e| anyhow::anyhow!("xz decode: {e}"))
    })?;
    ensure!(
        prog.status == Status::FinishedWithMark
            && prog.read == comp_slice.len()
            && prog.written == out.len(),
        "xz decode incomplete ({:?}, read {}/{}, wrote {}/{})",
        prog.status,
        prog.read,
        comp_slice.len(),
        prog.written,
        out.len()
    );
    Ok(Some(()))
}

/// lzma-turbo decode: fast reusable-decoder path for single-block bare-LZMA2
/// streams (100% of Apple's segments), falling back to `XzReader` for
/// multi-block, filtered, or xz-check-verified streams.
fn lzma_turbo_decode(data: &[u8], orig: usize, ignore_check: bool) -> Result<SegBuf> {
    use lzma_turbo::xz::{XzOptions, XzReader};
    use std::io::Read;
    segbuf_filled_slice(orig, |out| {
        if try_lzma_turbo_fast(data, out, ignore_check)?.is_some() {
            return Ok(());
        }
        let opts = XzOptions::default()
            .with_checks(!ignore_check)
            .with_concatenated(false);
        let mut rd = XzReader::with_options(data, opts);
        rd.read_exact(out)
            .map_err(|e| anyhow::anyhow!("xz decode: {e}"))?;
        // The stream must end exactly here (longer → error). Bytes after it
        // are ignored, as with liblzma: with `concatenated(false)` the reader
        // reports them as `TrailingGarbage`, but only once the stream's
        // footer and index have been validated, so that error means success.
        let mut probe = [0u8; 1];
        match rd.read(&mut probe) {
            Ok(0) => {}
            Ok(_) => bail!("xz decoded size mismatch (output exceeds {orig})"),
            Err(e) if is_trailing_garbage(&e) => {}
            Err(e) => bail!("xz decode: {e}"),
        }
        Ok(())
    })
}

#[cfg(target_os = "macos")]
mod libcompression {
    use super::SegBuf;
    use anyhow::{Result, ensure};
    use std::cell::RefCell;

    /// COMPRESSION_LZMA: LZMA2 in an .xz container (<compression.h>).
    const COMPRESSION_LZMA: i32 = 0x306;

    #[link(name = "compression")]
    unsafe extern "C" {
        fn compression_decode_buffer(
            dst: *mut u8,
            dst_size: usize,
            src: *const u8,
            src_size: usize,
            scratch: *mut core::ffi::c_void,
            algorithm: i32,
        ) -> usize;
        fn compression_decode_scratch_buffer_size(algorithm: i32) -> usize;
    }

    thread_local! {
        // One scratch buffer per decoder thread instead of letting
        // libcompression allocate one per call.
        static SCRATCH: RefCell<Vec<u8>> = RefCell::new(vec![
            0u8;
            // SAFETY: no preconditions.
            unsafe { compression_decode_scratch_buffer_size(COMPRESSION_LZMA) }
        ]);
    }

    /// The output buffer is exactly `orig` bytes: a spare byte (to detect an
    /// over-long stream, which decode_buffer silently truncates) once forced
    /// a realloc+copy and measured 5x peak RSS. Over-long streams are
    /// instead caught by the per-segment SHA-256 when verifying.
    pub fn decode(data: &[u8], orig: usize) -> Result<SegBuf> {
        let fill = |dst: *mut u8| -> Result<()> {
            // SAFETY: `dst` points to `orig` writable bytes; `data` and the
            // scratch buffer are valid for their lengths.
            let n = SCRATCH.with_borrow_mut(|scratch| unsafe {
                compression_decode_buffer(
                    dst,
                    orig,
                    data.as_ptr(),
                    data.len(),
                    scratch.as_mut_ptr().cast(),
                    COMPRESSION_LZMA,
                )
            });
            ensure!(
                n == orig,
                "libcompression xz decode failed or size mismatch ({n} vs {orig})"
            );
            Ok(())
        };
        // SAFETY: `fill` returns Ok only when all `orig` bytes were written.
        unsafe { super::segbuf_filled(orig, fill) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xz(data: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut v = Vec::new();
        // Default check for this encoder: CRC64.
        liblzma::read::XzEncoder::new(data, 6)
            .read_to_end(&mut v)
            .unwrap();
        v
    }

    #[test]
    fn liblzma_one_shot_decode() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let n = data.len();
        let enc = xz(&data);
        let dec = |b: &[u8], orig, ignore| decode(b, orig, XzDecoder::Liblzma, ignore);
        for ignore in [false, true] {
            assert_eq!(&*dec(&enc, n, ignore).unwrap(), &data[..]);
        }
        // Declared size must match exactly, in both directions.
        assert!(dec(&enc, n - 1, true).is_err(), "over-long stream");
        assert!(dec(&enc, n + 1, true).is_err(), "short stream");
        assert!(dec(&enc[..enc.len() / 2], n, true).is_err(), "truncated");

        // Flip a bit of the stored CRC64: caught when the xz check is the
        // only one, skipped when the caller's SHA-256 will cover the bytes.
        // SAFETY: `data` is valid for `data.len()` bytes.
        let crc = unsafe { liblzma_sys::lzma_crc64(data.as_ptr(), data.len(), 0) }.to_le_bytes();
        let at = enc
            .windows(8)
            .position(|w| w == crc)
            .expect("CRC64 stored in stream");
        let mut bad = enc.clone();
        bad[at] ^= 1;
        assert!(dec(&bad, n, false).is_err(), "check enforced");
        assert_eq!(&*dec(&bad, n, true).unwrap(), &data[..], "check skipped");
    }

    #[test]
    fn lzma_turbo_one_shot_decode() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let n = data.len();
        let enc = xz(&data);
        let dec = |b: &[u8], orig, ignore| decode(b, orig, XzDecoder::LzmaTurbo, ignore);
        for ignore in [false, true] {
            assert_eq!(&*dec(&enc, n, ignore).unwrap(), &data[..]);
        }
        assert!(dec(&enc, n - 1, true).is_err(), "over-long stream");
        assert!(dec(&enc, n + 1, true).is_err(), "short stream");
        assert!(dec(&enc[..enc.len() / 2], n, true).is_err(), "truncated");

        // Bytes after the end of the stream are ignored, as with liblzma.
        let mut trailing = enc.clone();
        trailing.extend_from_slice(&[0xAB; 37]);
        assert_eq!(&*dec(&trailing, n, true).unwrap(), &data[..], "trailing");
        assert_eq!(&*dec(&trailing, n, false).unwrap(), &data[..], "trailing");

        // Flip a bit of the stored CRC64: caught when the xz check is the
        // only one, skipped when the caller's SHA-256 will cover the bytes.
        // SAFETY: `data` is valid for `data.len()` bytes.
        let crc = unsafe { liblzma_sys::lzma_crc64(data.as_ptr(), data.len(), 0) }.to_le_bytes();
        let at = enc
            .windows(8)
            .position(|w| w == crc)
            .expect("CRC64 stored in stream");
        let mut bad = enc.clone();
        bad[at] ^= 1;
        assert!(dec(&bad, n, false).is_err(), "check enforced");
        assert_eq!(&*dec(&bad, n, true).unwrap(), &data[..], "check skipped");
    }

    #[test]
    fn decoders_accept_every_xz_check_type() {
        use liblzma::stream::{Check, Stream};
        use std::io::Read;
        let data: Vec<u8> = (0..50_000u32).map(|i| (i * 7 % 251) as u8).collect();
        for check in [Check::None, Check::Crc32, Check::Crc64, Check::Sha256] {
            let stream = Stream::new_easy_encoder(6, check).unwrap();
            let mut enc = Vec::new();
            liblzma::read::XzEncoder::new_stream(&data[..], stream)
                .read_to_end(&mut enc)
                .unwrap();
            for dec in [XzDecoder::Liblzma, XzDecoder::LzmaTurbo] {
                for sha256_follows in [false, true] {
                    let out = decode(&enc, data.len(), dec, sha256_follows)
                        .unwrap_or_else(|e| panic!("{dec:?} {check:?}: {e}"));
                    assert_eq!(&*out, &data[..]);
                }
            }
        }
    }
}
