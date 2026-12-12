//! Exercise the patched decoder and the crate's portable reference with
//! identical inputs, including dictionary wrap and partial output buffers.
use liblzma::stream::{Filters, LzmaOptions, Stream};
use lzma_turbo::{FinishMode, Lzma2Decoder, Status};
use std::io::Read;

fn encode(data: &[u8]) -> Vec<u8> {
    let mut opts = LzmaOptions::new_preset(4).unwrap();
    opts.dict_size(4096);
    let stream = Stream::new_raw_encoder(Filters::new().lzma2(&opts)).unwrap();
    let mut buf = Vec::new();
    liblzma::read::XzEncoder::new_stream(data, stream)
        .read_to_end(&mut buf)
        .unwrap();
    buf
}

fn compare(mut input: &[u8], expected: Option<&[u8]>, step: usize) {
    let mut fast = Lzma2Decoder::new(0).unwrap();
    let mut reference = Lzma2Decoder::new_portable(0).unwrap();
    let mut output = Vec::new();
    let mut a = vec![0; step];
    let mut b = vec![0; step];
    loop {
        let result = fast.decode(input, &mut a, FinishMode::Any);
        assert_eq!(result, reference.decode(input, &mut b, FinishMode::Any));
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
        let mut seed = 42_u32;
        let pattern: Vec<_> = (0..period)
            .map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                (seed >> 24) as u8
            })
            .collect();
        let mut data: Vec<_> = pattern.into_iter().cycle().take(65539).collect();
        for i in (19..data.len()).step_by(283) {
            data[i] ^= 0xa5;
        }
        let mut encoded = encode(&data);
        for step in [3, 17, 4095, 4096, 65540] {
            compare(&encoded, Some(&data), step);
        }
        for i in (0..encoded.len()).step_by(23) {
            compare(&encoded[..i], None, 4097);
            encoded[i] ^= 0x40;
            compare(&encoded, None, 4097);
            encoded[i] ^= 0x40;
        }
    }
}
