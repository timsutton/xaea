//! Differential and guard-page tests for the `lzma-turbo` decoder fork.
//!
//! Compares the fast (assembly) `Lzma2Decoder` against the crate's portable
//! reference across match distances, dictionary wraparound, limited output and
//! input slices, truncations, bit flips, and `PROT_NONE` trailing guard pages
//! that catch speculative reads past the end of an input slice.

use liblzma::stream::{Filters, LzmaOptions, Stream};
use lzma_turbo::{FinishMode, Lzma2Decoder, Status};
use std::io::Read;

fn encode_lzma2_4k(data: &[u8]) -> Vec<u8> {
    let mut opts = LzmaOptions::new_preset(4).unwrap();
    opts.dict_size(4096);
    let stream = Stream::new_raw_encoder(Filters::new().lzma2(&opts)).unwrap();
    let mut buf = Vec::new();
    liblzma::read::XzEncoder::new_stream(data, stream)
        .read_to_end(&mut buf)
        .unwrap();
    buf
}

fn periodic_with_matched_literals(period: usize, len: usize) -> Vec<u8> {
    let mut seed = 42_u32;
    let pattern: Vec<u8> = (0..period)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        })
        .collect();
    let mut data: Vec<u8> = pattern.into_iter().cycle().take(len).collect();
    // Periodically break matches with single-byte perturbations so the encoder
    // emits matched literals right after matches.
    for i in (19..data.len()).step_by(283) {
        data[i] ^= 0xa5;
    }
    data
}

fn compare(mut input: &[u8], expected: Option<&[u8]>, in_step: usize, out_step: usize) {
    let mut fast = Lzma2Decoder::new(0).unwrap();
    let mut reference = Lzma2Decoder::new_portable(0).unwrap();
    let mut output = Vec::new();
    let mut a = vec![0; out_step];
    let mut b = vec![0; out_step];
    loop {
        let chunk = &input[..input.len().min(in_step)];
        let result = fast.decode(chunk, &mut a, FinishMode::Any);
        assert_eq!(result, reference.decode(chunk, &mut b, FinishMode::Any));
        let Ok(p) = result else {
            assert!(expected.is_none());
            return;
        };
        assert_eq!(&a[..p.written], &b[..p.written]);
        output.extend_from_slice(&a[..p.written]);
        input = &input[p.read..];
        if p.status == Status::FinishedWithMark || p.read + p.written == 0 {
            if let Some(data) = expected {
                assert_eq!(p.status, Status::FinishedWithMark);
                assert!(input.is_empty());
                assert_eq!(output, data);
            }
            return;
        }
        assert!(output.len() <= 4 << 20);
    }
}

#[test]
fn compare_match_distances_and_wraparound() {
    for period in [
        1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 255, 4093, 4094, 4095, 4096,
    ] {
        let data = periodic_with_matched_literals(period, 65_539);
        let mut encoded = encode_lzma2_4k(&data);

        // Exercise match truncation right on the 4- and 8-byte word-copy
        // thresholds as well as dictionary-wrap boundaries.
        for out_step in [3, 4, 5, 8, 9, 17, 4095, 4096, 65_540] {
            compare(&encoded, Some(&data), usize::MAX, out_step);
        }

        // Exercise single-symbol (buf_start == buf_limit) and the 20-byte
        // LZMA_REQUIRED_INPUT_MAX margin boundary on streaming input slices.
        for in_step in [1, 7, 19, 20, 21] {
            compare(&encoded, Some(&data), in_step, 4096);
        }

        for i in (0..encoded.len()).step_by(23) {
            compare(&encoded[..i], None, usize::MAX, 4097);
            encoded[i] ^= 0x40;
            compare(&encoded, None, usize::MAX, 4097);
            encoded[i] ^= 0x40;
        }
    }
}

/// An anonymous mapping `[rw_pages][PROT_NONE guard page]` so any byte slice
/// copied to the end of `rw_pages` sits immediately before an unreadable page.
/// Any speculative read past the end of the slice faults with SIGSEGV/SIGBUS.
#[cfg(all(unix, target_pointer_width = "64"))]
struct GuardedInput {
    base: *mut u8,
    rw_len: usize,
    total_len: usize,
}

#[cfg(all(unix, target_pointer_width = "64"))]
impl GuardedInput {
    fn new(min_capacity: usize) -> Self {
        // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
        let raw_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = usize::try_from(raw_page).expect("positive page size");
        assert!(page > 0 && page.is_power_of_two());

        let rw_len = min_capacity.max(1).next_multiple_of(page);
        let total_len = rw_len + page;

        // SAFETY: anonymous private mapping with no fixed address.
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(mapped, libc::MAP_FAILED, "mmap failed");

        let base = mapped.cast::<u8>();
        // SAFETY: `base.add(rw_len)` is page-aligned and starts the trailing
        // page inside the mapping we just created.
        let rc = unsafe { libc::mprotect(base.add(rw_len).cast(), page, libc::PROT_NONE) };
        if rc != 0 {
            // SAFETY: `mapped` and `total_len` match the `mmap` call above.
            unsafe { libc::munmap(mapped, total_len) };
            panic!("mprotect PROT_NONE failed");
        }

        Self {
            base,
            rw_len,
            total_len,
        }
    }

    /// Copies `bytes` flush against the trailing `PROT_NONE` guard page.
    fn place(&mut self, bytes: &[u8]) -> &[u8] {
        assert!(bytes.len() <= self.rw_len);
        // SAFETY: `self.base..self.base.add(self.rw_len)` is mapped read-write
        // and owned exclusively by `&mut self`, and `start + bytes.len() == rw_len`.
        unsafe {
            let start = self.base.add(self.rw_len - bytes.len());
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), start, bytes.len());
            std::slice::from_raw_parts(start, bytes.len())
        }
    }
}

#[cfg(all(unix, target_pointer_width = "64"))]
impl Drop for GuardedInput {
    fn drop(&mut self) {
        // SAFETY: `self.base` and `self.total_len` are the exact region mapped
        // in `GuardedInput::new` and are never unmapped elsewhere.
        unsafe {
            libc::munmap(self.base.cast(), self.total_len);
        }
    }
}

#[cfg(all(unix, target_pointer_width = "64"))]
fn decode_guarded(
    guarded: &mut GuardedInput,
    mut input: &[u8],
    expected: Option<&[u8]>,
    in_step: usize,
    out_step: usize,
) {
    let mut fast = Lzma2Decoder::new(0).unwrap();
    let mut reference = Lzma2Decoder::new_portable(0).unwrap();
    let mut output = Vec::new();
    let mut a = vec![0; out_step];
    let mut b = vec![0; out_step];
    loop {
        let len = input.len().min(in_step);
        let chunk = guarded.place(&input[..len]);
        let result = fast.decode(chunk, &mut a, FinishMode::Any);
        assert_eq!(result, reference.decode(chunk, &mut b, FinishMode::Any));
        let Ok(p) = result else {
            assert!(expected.is_none());
            return;
        };
        assert_eq!(&a[..p.written], &b[..p.written]);
        output.extend_from_slice(&a[..p.written]);
        input = &input[p.read..];
        if p.status == Status::FinishedWithMark || p.read + p.written == 0 {
            if let Some(data) = expected {
                assert_eq!(p.status, Status::FinishedWithMark);
                assert!(input.is_empty());
                assert_eq!(output, data);
            }
            return;
        }
        assert!(output.len() <= 4 << 20);
    }
}

#[cfg(all(unix, target_pointer_width = "64"))]
#[test]
fn input_slice_never_reads_past_guard_page() {
    // Small and medium streams with frequent matched literals after matches.
    let mut streams = Vec::new();
    for period in [3, 8, 17, 4095] {
        let data = periodic_with_matched_literals(period, 12_288);
        let encoded = encode_lzma2_4k(&data);
        streams.push((data, encoded));
    }

    let max_encoded = streams.iter().map(|(_, e)| e.len()).max().unwrap_or(0);
    let mut guarded = GuardedInput::new(max_encoded);

    for (data, encoded) in &streams {
        // Chunked feeds below, at, and above `LZMA_REQUIRED_INPUT_MAX` (20) so
        // both single-symbol calls (`buf_start == buf_limit`) and the fast loop
        // tail run directly against the `PROT_NONE` boundary.
        for in_step in [1, 3, 7, 13, 19, 20, 21, 64, usize::MAX] {
            decode_guarded(&mut guarded, encoded, Some(data), in_step, 4096);
        }
        for out_step in [3, 4, 8, 17] {
            decode_guarded(&mut guarded, encoded, Some(data), 19, out_step);
        }
        // Every prefix truncation of the first 256 bytes (and strided prefixes
        // beyond) placed flush against the guard page.
        for cut in 0..=encoded.len().min(256) {
            decode_guarded(&mut guarded, &encoded[..cut], None, usize::MAX, 4096);
        }
        for cut in (257..encoded.len()).step_by(37) {
            decode_guarded(&mut guarded, &encoded[..cut], None, usize::MAX, 4096);
        }
    }
}
