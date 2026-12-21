//! Decoder threads' work: read one segment, verify its MAC, decode it, and
//! verify its decoded SHA-256 checksum.

use crate::envelope::Segment;
use crate::kdf::{self, Key};
use crate::prof::{self, C};
use crate::xz::{self, SegBuf, XzDecoder};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::os::unix::fs::FileExt;

fn read_pread_into(f: &File, off: u64, buf: &mut [u8]) -> Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = f.read_at(&mut buf[done..], off + done as u64)?;
        ensure!(n > 0, "unexpected EOF at offset {}", off + done as u64);
        done += n;
    }
    Ok(())
}

/// Decoder-side view of a segment (owned/Copy so threads can own it).
#[derive(Clone, Copy)]
pub(crate) struct SegInfo {
    off: u64,
    comp: u32,
    orig: u32,
    cluster: u32,
    local: u32,
    /// Expected HMAC-SHA256 of the stored segment bytes, when verifying.
    mac: Option<[u8; 32]>,
    /// The SHA-256 to check the decoded bytes against, when verifying.
    cksum: Option<[u8; 32]>,
}

impl SegInfo {
    pub(crate) fn new(seg: &Segment, spc: u32, verify_mac: bool, verify_cksum: bool) -> Self {
        SegInfo {
            off: seg.data_off as u64,
            comp: seg.comp,
            orig: seg.orig,
            cluster: seg.cluster,
            local: seg.index - seg.cluster * spc,
            mac: verify_mac.then(|| {
                seg.mac
                    .try_into()
                    .expect("segment MAC is 32 bytes (validated by Envelope::parse)")
            }),
            cksum: if verify_cksum {
                seg.cksum.try_into().ok()
            } else {
                None
            },
        }
    }

    /// Relative decode cost used to schedule tail segments largest-first.
    /// Uncompressed (`comp == orig`) segments are plain copies and sort last.
    #[inline]
    pub(super) fn decode_weight(&self) -> u32 {
        if self.comp == self.orig { 0 } else { self.comp }
    }
}

fn verify_mac(data: &[u8], sg: &SegInfo, ckeys: Option<&[Key]>, index: usize) -> Result<()> {
    if let (Some(want), Some(ckeys)) = (sg.mac, ckeys) {
        let segkey = kdf::segment_key(&ckeys[sg.cluster as usize], sg.local);
        let got = prof::time(C::DMac, || kdf::mac(&segkey, data, b""));
        ensure!(
            kdf::mac_eq(&got, &want),
            "segment MAC mismatch for segment {index} (corrupt or tampered archive)"
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn sha256_digest(data: &[u8]) -> [u8; 32] {
    unsafe extern "C" {
        fn CC_SHA256(data: *const u8, len: u32, md: *mut u8) -> *mut u8;
    }
    if let Ok(len) = u32::try_from(data.len()) {
        let mut md = [0u8; 32];
        // SAFETY: `data` is valid for `len` bytes and `md` is 32 writable bytes.
        unsafe {
            CC_SHA256(data.as_ptr(), len, md.as_mut_ptr());
        }
        return md;
    }
    Sha256::digest(data).into()
}

#[cfg(not(target_os = "macos"))]
fn sha256_digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Decode one segment (pread stored bytes into a reusable per-thread scratch
/// buffer, verify its HMAC-SHA256 inline, LZMA-decode to `orig`) and, when
/// verifying, check the SHA-256 of the *decoded* bytes (the AEA checksum
/// covers decompressed data — erratum 3).
pub(crate) fn decode_segment(
    fh: &File,
    sg: &SegInfo,
    index: usize,
    dec: XzDecoder,
    ckeys: Option<&[Key]>,
    scratch: &mut Vec<u8>,
) -> Result<SegBuf> {
    // Both arms produce the shared segment buffer directly (no Vec -> Arc
    // copy; see xz::segbuf_filled).
    let buf = if sg.comp == sg.orig {
        let len = sg.orig as usize;
        let buf = xz::segbuf_filled_slice(len, |s| {
            prof::time(C::DPread, || read_pread_into(fh, sg.off, s))
        })?;
        verify_mac(&buf[..], sg, ckeys, index)?;
        buf
    } else {
        let comp = sg.comp as usize;
        if scratch.len() < comp {
            scratch.resize(comp, 0);
        }
        let raw = &mut scratch[..comp];
        prof::time(C::DPread, || read_pread_into(fh, sg.off, raw))?;
        verify_mac(raw, sg, ckeys, index)?;
        prof::time(C::DDecode, || {
            xz::decode(raw, sg.orig as usize, dec, sg.cksum.is_some())
        })?
    };
    if let Some(want) = sg.cksum {
        let got: [u8; 32] = prof::time(C::DSha, || sha256_digest(&buf[..]));
        ensure!(
            got == want,
            "checksum mismatch for segment {index} (corrupt or tampered archive)"
        );
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn xz_encode(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        liblzma::read::XzEncoder::new(data, 1)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn decode_segment_can_skip_checksum_while_enforcing_mac() {
        let plain: Vec<u8> = (0..8192u32).map(|i| (i * 13 % 251) as u8).collect();
        let comp = xz_encode(&plain);
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(&comp).unwrap();
        tmp.flush().unwrap();
        let fh = File::open(tmp.path()).unwrap();

        let ck: Key = [0x42; 32];
        let segkey = kdf::segment_key(&ck, 0);
        let good_mac = kdf::mac(&segkey, &comp, b"");
        let bad_mac = [0u8; 32];
        let bad_cksum = [0xFFu8; 32];

        let make_seg = |mac: Option<[u8; 32]>, cksum: Option<[u8; 32]>| SegInfo {
            off: 0,
            comp: comp.len() as u32,
            orig: plain.len() as u32,
            cluster: 0,
            local: 0,
            mac,
            cksum,
        };

        let mut scratch = Vec::new();
        // With checksum enabled, a bad SHA-256 fails even when the MAC matches.
        let err = decode_segment(
            &fh,
            &make_seg(Some(good_mac), Some(bad_cksum)),
            0,
            XzDecoder::LzmaTurbo,
            Some(&[ck]),
            &mut scratch,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("checksum mismatch"),
            "unexpected error: {err}"
        );

        // With checksum skipped (`--no-checksums`), a valid MAC passes and decodes.
        let decoded = decode_segment(
            &fh,
            &make_seg(Some(good_mac), None),
            0,
            XzDecoder::LzmaTurbo,
            Some(&[ck]),
            &mut scratch,
        )
        .unwrap();
        assert_eq!(&*decoded, &plain[..]);

        // Even with checksum skipped, a bad MAC is still rejected before decoding.
        let err = decode_segment(
            &fh,
            &make_seg(Some(bad_mac), None),
            0,
            XzDecoder::LzmaTurbo,
            Some(&[ck]),
            &mut scratch,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("segment MAC mismatch"),
            "unexpected error: {err}"
        );
    }
}
