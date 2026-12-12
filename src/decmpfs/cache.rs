//! Reuse compressed 64 KiB chunks across files. A sampled fingerprint only
//! selects a candidate. Always decode and compare every byte before reuse.

use super::{CHUNK, CompressAlgo, decode_buf};
use std::sync::Mutex;

const CAPACITY: usize = 1 << 20;
const SLOTS: usize = 512;

/// Favor chunks that save the most encoding work per cache byte.
fn fits_admission(src_len: usize, encoded_len: usize) -> bool {
    encoded_len * 9 <= src_len * 4
}

#[derive(Clone, Copy, Default)]
struct Entry {
    key: u64,
    start: u64,
    len: usize,
}

#[derive(Default)]
struct Shard {
    index: Vec<Entry>,
    bytes: Vec<u8>,
    // Absolute byte position, including padding skipped at wraparound.
    cursor: u64,
}

impl Shard {
    fn lookup(&self, key: u64) -> Option<&[u8]> {
        let entry = self.index.get(key as usize % SLOTS)?;
        // The first byte is the first to be overwritten. Each entry is
        // contiguous, so this one check covers partial overwrites too.
        if entry.key != key || entry.len == 0 || self.cursor - entry.start > CAPACITY as u64 {
            return None;
        }
        let off = entry.start as usize % CAPACITY;
        Some(&self.bytes[off..off + entry.len])
    }

    fn insert(&mut self, key: u64, data: &[u8]) {
        if self.index.is_empty() {
            self.index.resize(SLOTS, Entry::default());
            self.bytes = vec![0; CAPACITY];
        }
        let mut off = self.cursor as usize % CAPACITY;
        if off + data.len() > CAPACITY {
            self.cursor += (CAPACITY - off) as u64;
            off = 0;
        }
        self.bytes[off..off + data.len()].copy_from_slice(data);
        self.index[key as usize % SLOTS] = Entry {
            key,
            start: self.cursor,
            len: data.len(),
        };
        self.cursor += data.len() as u64;
    }
}

/// One per extraction, shared by encoders using the same compression format.
/// Shards allocate their storage only on first insertion.
pub struct ChunkCache {
    pub(super) algo: CompressAlgo,
    shards: Vec<Mutex<Shard>>,
}

impl ChunkCache {
    pub fn new(algo: CompressAlgo, budget: u64) -> Self {
        // LZ4 is already cheap enough that decoding hits and copying misses
        // would consume much of the saving.
        let count = if algo == CompressAlgo::Lz4 {
            0
        } else {
            (budget / CAPACITY as u64).min(256) as usize
        };
        Self {
            algo,
            shards: (0..count).map(|_| Mutex::default()).collect(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.shards.is_empty()
    }

    pub(super) fn candidate(&self, src: &[u8]) -> Option<Candidate<'_>> {
        if src.len() < 4096 || src.len() > CHUNK || self.shards.is_empty() {
            return None;
        }
        let mut key = src.len() as u64;
        for i in 0..16 {
            let off = (src.len() - 8) * i / 15;
            let word = u64::from_le_bytes(src[off..off + 8].try_into().unwrap());
            key = (key ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        // Mix upper bits down and multiply once more so differences near the
        // end of the chunk spread into both the shard index and slot index.
        key = (key ^ (key >> 33)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        // Use separate bits for the shard and its direct-mapped index.
        let shard = &self.shards[(key >> 32) as usize % self.shards.len()];
        Some(Candidate {
            shard,
            key: key.rotate_left(16),
            algo: self.algo,
        })
    }
}

pub(super) struct Candidate<'a> {
    shard: &'a Mutex<Shard>,
    key: u64,
    algo: CompressAlgo,
}

impl Candidate<'_> {
    pub(super) fn reuse(
        &self,
        src: &[u8],
        out: &mut Vec<u8>,
        decoded: &mut Vec<u8>,
        scratch: &mut [u8],
    ) -> bool {
        debug_assert!(src.len() <= CHUNK);
        let start = out.len();
        {
            let shard = self.shard.lock().unwrap();
            let Some(data) = shard.lookup(self.key) else {
                return false;
            };
            // Every admitted entry satisfies `fits_admission`; reject
            // oversized collisions before copying so `out` never reallocates
            // past the caller's reservation while holding the shard mutex.
            if !fits_admission(src.len(), data.len()) {
                return false;
            }
            out.extend_from_slice(data);
        }
        // Lazily allocate a reusable decode buffer once per worker.
        // One extra byte distinguishes a longer stream with a matching prefix
        // from an exact fit even when the decoder truncates to its output size.
        let need = src.len() + 1;
        if decoded.len() < need {
            decoded.resize(CHUNK + 1, 0);
        }
        if decode_buf(self.algo, &mut decoded[..need], &out[start..], scratch) == src.len()
            && &decoded[..src.len()] == src
        {
            return true;
        }
        out.truncate(start);
        false
    }

    pub(super) fn remember(&self, src_len: usize, encoded: &[u8]) {
        if fits_admission(src_len, encoded.len()) {
            self.shard.lock().unwrap().insert(self.key, encoded);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_invalidates_partial_overwrites_and_skips_padding() {
        let mut shard = Shard::default();
        shard.insert(0, &[1; 8]);
        shard.insert(1, &[2; 32]);
        shard.insert(2, &vec![3; CAPACITY - 44]);
        // Four bytes left. Wrapping a five-byte entry corrupts only the
        // first five bytes of key 0. Key 1 is still entirely resident.
        shard.insert(3, &[4; 5]);
        assert_eq!(shard.lookup(0), None);
        assert_eq!(shard.lookup(1), Some([2; 32].as_slice()));
        assert_eq!(shard.lookup(3), Some([4; 5].as_slice()));
        shard.insert(4, &[5; 3]);
        assert!(shard.lookup(1).is_some());
        shard.insert(5, &[6]);
        assert!(shard.lookup(1).is_none());
        shard.insert(3 + SLOTS as u64, &[7]);
        assert!(shard.lookup(3).is_none());
    }

    #[test]
    fn budget_and_codec_limit_storage() {
        let cache = |algo, budget| ChunkCache::new(algo, budget).shards.len();
        assert_eq!(cache(CompressAlgo::Lz4, u64::MAX), 0);
        assert_eq!(cache(CompressAlgo::Lzfse, CAPACITY as u64 - 1), 0);
        assert_eq!(cache(CompressAlgo::Lzbitmap, 8 << 20), 8);
        assert_eq!(cache(CompressAlgo::Lzbitmap, u64::MAX), 256);
    }

    #[test]
    fn empty_cache_omits_encoder_handle() {
        use super::super::Encoder;
        use std::sync::Arc;

        let lz4 = Arc::new(ChunkCache::new(CompressAlgo::Lz4, u64::MAX));
        assert!(Encoder::with_cache(lz4).cache.is_none());

        let tiny = Arc::new(ChunkCache::new(CompressAlgo::Lzbitmap, CAPACITY as u64 - 1));
        assert!(Encoder::with_cache(tiny).cache.is_none());

        let active = Arc::new(ChunkCache::new(CompressAlgo::Lzbitmap, CAPACITY as u64));
        assert!(Encoder::with_cache(active).cache.is_some());
    }

    #[test]
    fn oversized_collision_is_rejected_before_copy() {
        let cache = ChunkCache::new(CompressAlgo::Lzbitmap, CAPACITY as u64);
        let src = vec![b'x'; 4096];
        let candidate = cache.candidate(&src).unwrap();
        // Insert an entry that would exceed `fits_admission` for `src.len()`,
        // simulating a 64-bit key collision with a larger chunk.
        let oversized = vec![0x5a; 4096 * 4 / 9 + 1];
        candidate
            .shard
            .lock()
            .unwrap()
            .insert(candidate.key, &oversized);

        let mut out = Vec::with_capacity(1);
        out.push(42);
        let mut decoded = Vec::new();
        let mut scratch = vec![0; 1];
        assert!(!candidate.reuse(&src, &mut out, &mut decoded, &mut scratch));
        assert_eq!(out, [42]);
        assert_eq!(out.capacity(), 1);
        assert!(decoded.is_empty());
    }

    #[test]
    fn trailing_bit_change_mixes_into_shard_and_slot() {
        let cache = ChunkCache::new(CompressAlgo::Lzbitmap, 256 * CAPACITY as u64);
        let a = vec![0u8; CHUNK];
        let mut b = a.clone();
        b[CHUNK - 1] ^= 0x80;
        let ca = cache.candidate(&a).unwrap();
        let cb = cache.candidate(&b).unwrap();
        assert!(!std::ptr::eq(ca.shard, cb.shard));
        assert_ne!(ca.key as usize % SLOTS, cb.key as usize % SLOTS);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn fingerprint_collision_cannot_substitute_content() {
        use super::super::{Encoder, scratch_size};
        use std::sync::Arc;

        for algo in [CompressAlgo::Lzbitmap, CompressAlgo::Lzfse] {
            let cache = Arc::new(ChunkCache::new(algo, CAPACITY as u64));
            let mut encoder = Encoder::with_cache(cache.clone());
            let mut data = vec![b'a'; CHUNK];
            encoder.begin(CHUNK as u64);
            assert!(encoder.push(&data).unwrap());

            let mut out = vec![42];
            let mut decoded = Vec::new();
            let mut scratch = vec![0; scratch_size(algo).max(1)];
            let candidate = cache.candidate(&data).unwrap();
            assert!(candidate.reuse(&data, &mut out, &mut decoded, &mut scratch));
            assert_eq!(&out[1..], &encoder.rsrc[8..]);
            assert_eq!(decoded.len(), CHUNK + 1);
            // A shorter input with an identical prefix must also miss.
            let saved = out.clone();
            assert!(!candidate.reuse(&data[..CHUNK - 1], &mut out, &mut decoded, &mut scratch));
            data[25] = b'b'; // outside all sampled words
            let collision = cache.candidate(&data).unwrap();
            assert_eq!(candidate.key, collision.key);
            assert!(!collision.reuse(&data, &mut out, &mut decoded, &mut scratch));
            assert_eq!(out, saved);

            // A second worker mixes a hit, a collision and a partial chunk.
            let mut cached = Encoder::with_cache(cache);
            let mut plain = Encoder::new(algo);
            let mut input = vec![b'a'; CHUNK];
            input.extend_from_slice(&data);
            input.extend_from_slice(&data[..8192]);
            for enc in [&mut cached, &mut plain] {
                enc.begin(input.len() as u64);
                assert!(enc.push(&input[..13]).unwrap());
                assert!(enc.push(&input[13..]).unwrap());
            }
            assert_eq!(cached.rsrc, plain.rsrc);
        }
    }
}
