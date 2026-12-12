//! Incremental parser for the `AA01` Apple Archive object stream that an AEA
//! payload decodes to.
//!
//! Empirically established on Xcode 27.3 b2 (see doc/FORMAT-NOTES.md): a record
//! is `"AA01" + u16le size` (size covers the header) followed by a body of
//! 4-byte tagged fields `TAG<F>` where `<F>` encodes the payload kind:
//!
//! * `'1' | '2' | '4' | '8'` — little-endian int of that width
//! * `'A' | 'B' | 'C'`       — little-endian int of width 2, 4, 8 (length tiers)
//! * `'P'`                   — u16le length + bytes
//! * `'p'`                   — u32le length + bytes
//!
//! Records seen: `TYP{1}` ('D' dir / 'F' file / 'L' link), `PAT{P}` path,
//! `LNK{P}` link target, `UID{1}`, `GID{1}`, `MOD{2}` (full st_mode incl.
//! S_IF* bits), `DAT{A|B}` inline data length, `FLG{1}`, `AFT{1}`. A file
//! record is immediately followed by its `DAT` bytes in the stream; the bytes
//! are *not* part of the record size.

use crate::xz::SegBuf;
use anyhow::{Context, Result, bail, ensure};

/// A zero-copy slice of a decoded segment buffer.
#[derive(Clone)]
pub struct Piece {
    pub buf: SegBuf,
    pub start: usize,
    pub end: usize,
}

impl Piece {
    pub fn bytes(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }
    pub fn len(&self) -> usize {
        self.end - self.start
    }
}

#[derive(Debug, Clone)]
pub struct Record<'a> {
    pub typ: u8, // b'D', b'F', b'L'
    pub path: &'a [u8],
    pub link: Option<&'a [u8]>,
    // Parsed but not applied: chown requires root (Apple's own CLI refuses
    // too when run unprivileged); kept for a future `--Owners` option.
    #[expect(dead_code, reason = "parsed for a future --owners option")]
    pub uid: u32,
    #[expect(dead_code, reason = "parsed for a future --owners option")]
    pub gid: u32,
    pub mode: u32,
    pub dat: u64,
}

pub trait Sink {
    /// A record was fully parsed. For files, `record.dat` bytes follow and
    /// will be delivered via [`Sink::blob`] (possibly in several pieces).
    fn record(&mut self, rec: &Record<'_>) -> Result<()>;
    /// Streaming piece of the current file's data blob (zero-copy view of a
    /// decoded segment buffer).
    fn blob(&mut self, piece: Piece) -> Result<()>;
}

/// Blanket: mutable references to sinks are sinks (lets Stream borrow).
impl<P: Sink + ?Sized> Sink for &mut P {
    fn record(&mut self, rec: &Record<'_>) -> Result<()> {
        (*self).record(rec)
    }
    fn blob(&mut self, piece: Piece) -> Result<()> {
        (*self).blob(piece)
    }
}

pub struct Stream<P: Sink> {
    sink: P,
    state: State,
    buf: Vec<u8>,
}

enum State {
    Header,
    Body(u16),
    Blob(u64),
}

impl<P: Sink> Stream<P> {
    pub fn new(sink: P) -> Self {
        Stream {
            sink,
            state: State::Header,
            buf: Vec::with_capacity(4096),
        }
    }

    pub fn feed(&mut self, chunk: &SegBuf) -> Result<()> {
        let data = &chunk[..];
        let mut p = 0usize;
        while p < data.len() {
            match self.state {
                State::Header => {
                    if self.buf.is_empty() && data.len() - p >= 6 {
                        ensure!(
                            &data[p..p + 4] == b"AA01",
                            "AA01 stream desync (bad record magic)"
                        );
                        let size = u16::from_le_bytes([data[p + 4], data[p + 5]]);
                        ensure!(size >= 8, "record size {size} too small");
                        let body_len = size as usize - 6;
                        p += 6;
                        if data.len() - p >= body_len {
                            let rec = parse_record(&data[p..p + body_len])?;
                            p += body_len;
                            finalize_record(&mut self.sink, &mut self.state, &rec)?;
                        } else {
                            self.state = State::Body(size);
                        }
                        continue;
                    }
                    let need = 6 - self.buf.len();
                    let take = need.min(data.len() - p);
                    self.buf.extend_from_slice(&data[p..p + take]);
                    p += take;
                    if self.buf.len() == 6 {
                        ensure!(
                            &self.buf[..4] == b"AA01",
                            "AA01 stream desync (bad record magic)"
                        );
                        let size = u16::from_le_bytes([self.buf[4], self.buf[5]]);
                        ensure!(size >= 8, "record size {size} too small");
                        self.buf.clear();
                        self.state = State::Body(size);
                    }
                }
                State::Body(size) => {
                    let body_len = size as usize - 6;
                    if self.buf.is_empty() && data.len() - p >= body_len {
                        let rec = parse_record(&data[p..p + body_len])?;
                        p += body_len;
                        finalize_record(&mut self.sink, &mut self.state, &rec)?;
                        continue;
                    }
                    let need = body_len - self.buf.len();
                    let take = need.min(data.len() - p);
                    self.buf.extend_from_slice(&data[p..p + take]);
                    p += take;
                    if self.buf.len() == body_len {
                        let rec = parse_record(&self.buf)?;
                        finalize_record(&mut self.sink, &mut self.state, &rec)?;
                        self.buf.clear();
                    }
                }
                State::Blob(rem) => {
                    let take = (rem as usize).min(data.len() - p);
                    self.sink.blob(Piece {
                        buf: chunk.clone(),
                        start: p,
                        end: p + take,
                    })?;
                    p += take;
                    let rem = rem - take as u64;
                    self.state = if rem == 0 {
                        State::Header
                    } else {
                        State::Blob(rem)
                    };
                }
            }
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<()> {
        match self.state {
            State::Header | State::Blob(0) if self.buf.is_empty() => Ok(()),
            _ => bail!("AA01 stream ended mid-record/mid-blob"),
        }
    }

    /// Recover the sink (used by tests; the extractor drives to completion).
    #[cfg(test)]
    pub fn into_sink(self) -> P {
        self.sink
    }
}

/// Hand a fully parsed record to the sink and advance the state machine:
/// `dat > 0` enters the [`State::Blob`] countdown, otherwise straight back
/// to [`State::Header`]. Shared by the three record-finalize sites in
/// [`Stream::feed`] so their transitions cannot drift apart.
///
/// A free function over disjoint stream parts rather than a `&mut self`
/// method because on the accumulate path `rec` borrows `self.buf` (the parse
/// is zero-copy), which a whole-`self` borrow would conflict with.
fn finalize_record<P: Sink + ?Sized>(
    sink: &mut P,
    state: &mut State,
    rec: &Record<'_>,
) -> Result<()> {
    sink.record(rec)?;
    *state = if rec.dat > 0 {
        State::Blob(rec.dat)
    } else {
        State::Header
    };
    Ok(())
}

/// Parse a record body (everything after the 6-byte header).
fn parse_record(body: &[u8]) -> Result<Record<'_>> {
    let (mut typ, mut path, mut link) = (None, None, None);
    let (mut uid, mut gid, mut mode, mut dat) = (0u32, 0u32, 0u32, 0u64);
    let mut q = 0usize;
    while q < body.len() {
        ensure!(q + 4 <= body.len(), "truncated tag at {q}");
        let tag = &body[q..q + 4];
        let (key, fmt) = (&tag[..3], tag[3]);
        q += 4;
        // The narrowing casts keep the low bytes, as the format's own field
        // widths (all observed values fit) do.
        match key {
            b"TYP" => typ = Some(read_int(body, &mut q, fmt)? as u8),
            b"PAT" => path = Some(read_bytes(body, &mut q, fmt)?),
            b"LNK" => link = Some(read_bytes(body, &mut q, fmt)?),
            b"UID" => uid = read_int(body, &mut q, fmt)? as u32,
            b"GID" => gid = read_int(body, &mut q, fmt)? as u32,
            b"MOD" => mode = read_int(body, &mut q, fmt)? as u32,
            b"DAT" => dat = read_int(body, &mut q, fmt)?,
            // Observed on file records with constant values so far; keep the
            // stream parseable whatever they hold.
            b"FLG" | b"AFT" => {
                read_int(body, &mut q, fmt)?;
            }
            _ => bail!(
                "unknown AA01 tag {:?}",
                std::str::from_utf8(tag).unwrap_or("?")
            ),
        }
    }
    Ok(Record {
        typ: typ.context("record without TYP")?,
        path: path.context("record without PAT")?,
        link,
        uid,
        gid,
        mode,
        dat,
    })
}

/// Read an integer field of format `fmt` at `*q`, advancing `*q`.
fn read_int(body: &[u8], q: &mut usize, fmt: u8) -> Result<u64> {
    let width = match fmt {
        b'1' => 1,
        b'2' | b'A' => 2,
        b'4' | b'B' => 4,
        b'8' | b'C' => 8,
        c => bail!("unknown int format {:?} in record", c as char),
    };
    let field = body.get(*q..*q + width).context("truncated int field")?;
    let mut v = [0u8; 8];
    v[..width].copy_from_slice(field);
    *q += width;
    Ok(u64::from_le_bytes(v))
}

/// Read a length-prefixed bytes field of format `fmt` (`P`: u16le length,
/// `p`: u32le length) at `*q`, advancing `*q`.
fn read_bytes<'a>(body: &'a [u8], q: &mut usize, fmt: u8) -> Result<&'a [u8]> {
    let len_fmt = match fmt {
        b'P' => b'2',
        b'p' => b'4',
        c => bail!("unknown bytes format {:?} in record", c as char),
    };
    let len = read_int(body, q, len_fmt).context("truncated len")? as usize;
    let field = body.get(*q..*q + len).context("truncated bytes field")?;
    *q += len;
    Ok(field)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OwnedRecord {
        typ: u8,
        link: Option<Vec<u8>>,
        dat: u64,
    }
    struct Ev {
        recs: Vec<OwnedRecord>,
        blob: Vec<u8>,
    }
    impl Sink for Ev {
        fn record(&mut self, r: &Record<'_>) -> Result<()> {
            self.recs.push(OwnedRecord {
                typ: r.typ,
                link: r.link.map(<[u8]>::to_vec),
                dat: r.dat,
            });
            Ok(())
        }
        fn blob(&mut self, p: Piece) -> Result<()> {
            self.blob.extend_from_slice(p.bytes());
            Ok(())
        }
    }

    fn t(key: &str, fmt: char, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + payload.len());
        v.extend_from_slice(key.as_bytes());
        v.push(fmt as u8);
        v.extend_from_slice(payload);
        v
    }
    fn rec(body: &[u8]) -> Vec<u8> {
        let mut v = b"AA01".to_vec();
        v.extend_from_slice(&(6u16 + body.len() as u16).to_le_bytes());
        v.extend_from_slice(body);
        v
    }
    fn bytes16(n: u16, tail: &[u8]) -> Vec<u8> {
        let mut v = n.to_le_bytes().to_vec();
        v.extend_from_slice(tail);
        v
    }
    fn pat(s: &str) -> Vec<u8> {
        t("PAT", 'P', &bytes16(s.len() as u16, s.as_bytes()))
    }
    fn dir_rec(path: &str) -> Vec<u8> {
        let mut body = t("TYP", '1', b"D");
        body.extend(pat(path));
        body.extend(t("MOD", '2', &0o40_755u16.to_le_bytes()));
        rec(&body)
    }
    fn file_rec(path: &str, dat: u16) -> Vec<u8> {
        let mut body = t("TYP", '1', b"F");
        body.extend(pat(path));
        body.extend(t("MOD", '2', &0o100_644u16.to_le_bytes()));
        if dat > 0 {
            body.extend(t("DAT", 'A', &dat.to_le_bytes()));
        }
        body.extend(t("FLG", '1', &[0x20]));
        body.extend(t("AFT", '1', &[0x14]));
        rec(&body)
    }
    fn link_rec(path: &str, target: &str) -> Vec<u8> {
        let mut body = t("TYP", '1', b"L");
        body.extend(pat(path));
        body.extend(t(
            "LNK",
            'P',
            &bytes16(target.len() as u16, target.as_bytes()),
        ));
        body.extend(t("MOD", '2', &0o120_777u16.to_le_bytes()));
        rec(&body)
    }

    #[test]
    fn parser_survives_every_chunking() {
        let blob: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let blob2: Vec<u8> = vec![0xAA, 0xBB];
        let mut s = Vec::new();
        s.extend(dir_rec("d"));
        s.extend(file_rec("d/f.bin", 300));
        s.extend(&blob);
        s.extend(link_rec("d/l", "f.bin"));
        s.extend(file_rec("d/empty", 0));
        s.extend(file_rec("d/tiny", 2));
        s.extend(&blob2);

        for &chunk in &[1usize, 2, 3, 5, 7, 64, 1000, s.len()] {
            let mut st = Stream::new(Ev {
                recs: vec![],
                blob: vec![],
            });
            for c in s.chunks(chunk) {
                st.feed(&SegBuf::from(c.to_vec())).unwrap();
            }
            st.finish().unwrap();
            let Ev { recs, blob: got } = st.into_sink();
            assert_eq!(recs.len(), 5, "chunk={chunk}");
            assert_eq!(recs[0].typ, b'D');
            assert_eq!(recs[1].typ, b'F');
            assert_eq!(recs[1].dat, 300);
            assert_eq!(recs[2].typ, b'L');
            assert_eq!(recs[2].link.as_deref(), Some("f.bin".as_bytes()));
            assert_eq!(recs[3].dat, 0);
            assert_eq!(recs[4].dat, 2);
            let mut want = blob.clone();
            want.extend_from_slice(&blob2);
            assert_eq!(got, want, "blob bytes, chunk={chunk}");
        }
    }

    #[test]
    fn record_split_between_header_and_body() {
        // Header in one feed, whole body in the next: pins the State::Body fast
        // path, which the chunking sweep above only reaches incidentally.
        let file = file_rec("f", 3);
        let mut st = Stream::new(Ev {
            recs: vec![],
            blob: vec![],
        });
        st.feed(&SegBuf::from(file[..6].to_vec())).unwrap();
        st.feed(&SegBuf::from(file[6..].to_vec())).unwrap();
        st.feed(&SegBuf::from(vec![7u8; 3])).unwrap();
        st.finish().unwrap();
        let Ev { recs, blob: got } = st.into_sink();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].dat, 3);
        assert_eq!(got, vec![7u8; 3]);
    }

    #[test]
    fn parser_rejects_garbage_and_truncation() {
        // Bad magic -> error naming desync.
        let mut st = Stream::new(Ev {
            recs: vec![],
            blob: vec![],
        });
        let e = st
            .feed(&SegBuf::from(b"XXXX\x08\x00".to_vec()))
            .unwrap_err();
        assert!(e.to_string().contains("desync"), "{e}");

        // Trailing partial record -> finish() errors.
        let mut st = Stream::new(Ev {
            recs: vec![],
            blob: vec![],
        });
        st.feed(&SegBuf::from(dir_rec("a")[..4].to_vec())).unwrap();
        assert!(st.finish().is_err());

        // Blob promised but never delivered -> finish() errors.
        let mut st = Stream::new(Ev {
            recs: vec![],
            blob: vec![],
        });
        st.feed(&SegBuf::from(file_rec("f", 300))).unwrap();
        assert!(st.finish().is_err());
    }

    #[test]
    fn unknown_tag_is_rejected() {
        let mut body = t("TYP", '1', b"D");
        body.extend(pat("x"));
        body.extend(t("ZZZ", '1', &[0]));
        let mut st = Stream::new(Ev {
            recs: vec![],
            blob: vec![],
        });
        let e = st.feed(&SegBuf::from(rec(&body))).unwrap_err();
        assert!(e.to_string().contains("unknown AA01 tag"), "{e}");
    }
}
