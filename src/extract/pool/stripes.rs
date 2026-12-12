//! Cooperative parallel 64 KiB chunk-stripe encoding for large multi-segment
//! files on top of [`super::SharedPool`].
//!
//! A large streaming file encodes its first `GIVE_UP_AFTER` (2 MiB) bytes
//! sequentially on its owner worker to keep incompressible early-bail cheap.
//! Once a file passes that check, the owner slices subsequent `Piece`s into
//! 64 KiB-aligned stripes (`STRIPE_CHUNKS` chunks each) and publishes them in
//! a [`StripeJob`] registered on `SharedPool`. Any worker that would otherwise
//! go idle (for example during the post-`parser_done` drain) steals stripes
//! using its own [`crate::decmpfs::Encoder`] scratch buffer and shared
//! [`crate::decmpfs::ChunkCache`], while the owner both encodes stripes itself
//! and incrementally appends contiguous completed stripes into its resource
//! fork in chunk order.

use crate::aa::Piece;
use crate::decmpfs::{CHUNK, EncodedStripe, Encoder};
use crate::prof::{self, C};
use anyhow::Result;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};

/// Minimum declared file size to enable cooperative parallel stripe encoding.
/// Must be strictly larger than `decmpfs::GIVE_UP_AFTER` (2 MiB) so there is
/// remaining work after the sequential compressibility check.
pub(in crate::extract) const PARALLEL_MIN_SIZE: u64 = 4 << 20;

/// Number of 64 KiB decmpfs chunks per stripe (512 KiB uncompressed).
pub(in crate::extract) const STRIPE_CHUNKS: usize = 8;

/// Target uncompressed byte length per stripe (512 KiB).
pub(in crate::extract) const STRIPE_BYTES: usize = STRIPE_CHUNKS * CHUNK;

/// Soft refill watermark on `pending + completed` stripes per file (~8 MiB =
/// 16 stripes, enough to feed every worker immediately while bounding peak
/// in-flight `SegBuf` and compressed-stripe memory per file).
pub(in crate::extract) const REFILL_WATERMARK: usize = 16;

/// Input bytes for a single stripe (chunk-aligned).
pub(in crate::extract) enum StripeData {
    /// Zero-copy slice of a decoded segment buffer.
    Piece(Piece),
    /// Owned bytes for a chunk straddling a segment boundary or final tail
    /// (at most `CHUNK` bytes).
    Owned(Vec<u8>),
}

impl StripeData {
    #[inline]
    pub(in crate::extract) fn bytes(&self) -> &[u8] {
        match self {
            StripeData::Piece(p) => p.bytes(),
            StripeData::Owned(v) => v,
        }
    }
}

/// A single claimed stripe ready to encode on any worker thread.
pub(in crate::extract) struct StripeTask {
    job: Option<Arc<StripeJob>>,
    seq: usize,
    data: StripeData,
}

impl StripeTask {
    #[cfg(test)]
    pub(super) fn bytes(&self) -> &[u8] {
        self.data.bytes()
    }

    /// Encode all chunks in this stripe using the worker's `Encoder` (its own
    /// scratch buffer + the shared `ChunkCache`), release the input `SegBuf`
    /// immediately, and publish the compressed result back to the owner.
    pub(in crate::extract) fn run(mut self, enc: &mut Encoder) {
        let encoded = prof::time(C::WCompress, || enc.encode_stripe(self.data.bytes()));
        // Drop input `Piece` (and its `SegBuf` ref) before taking the lock.
        self.data = StripeData::Owned(Vec::new());
        if let Some(job) = self.job.take() {
            job.complete(self.seq, encoded);
        }
    }
}

impl Drop for StripeTask {
    fn drop(&mut self) {
        // If a worker drops an unfinished task (e.g. unwinding on panic),
        // abort the job so the owner cannot hang in `wait_for_progress()`.
        if let Some(job) = self.job.take() {
            job.abort();
        }
    }
}

pub(in crate::extract) enum OwnerStripe {
    /// Next in-order stripe with no earlier in-flight or buffered stripes:
    /// the owner encodes it directly into `Encoder::rsrc` (zero alloc/copy).
    Direct(StripeData),
    /// Earlier stripes are in-flight on helpers or buffered out-of-order:
    /// encode into a standalone `EncodedStripe` and publish to `completed`.
    OutOfOrder(StripeTask),
}

pub(super) enum PopResult {
    Task(StripeTask),
    Empty,
    Done,
}

struct StripeState {
    pending: VecDeque<(usize, StripeData)>,
    next_seq: usize,
    in_flight: usize,
    completed: VecDeque<Option<EncodedStripe>>,
    flushed_seq: usize,
    closed: bool,
    aborted: bool,
}

/// Per-file cooperative stripe queue shared between the file's owner worker
/// and [`super::SharedPool`] helper workers.
pub(in crate::extract) struct StripeJob {
    file_size: u64,
    state: Mutex<StripeState>,
    cv_owner: Condvar,
}

impl StripeJob {
    pub(in crate::extract) fn new(file_size: u64) -> Arc<Self> {
        Arc::new(StripeJob {
            file_size,
            state: Mutex::new(StripeState {
                pending: VecDeque::with_capacity(48),
                next_seq: 0,
                in_flight: 0,
                completed: VecDeque::with_capacity(16),
                flushed_seq: 0,
                closed: false,
                aborted: false,
            }),
            cv_owner: Condvar::new(),
        })
    }

    #[inline]
    pub(super) fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Enqueue a batch of chunk-aligned stripes in one lock acquisition.
    /// Returns the number of stripes enqueued (0 if aborted or empty).
    pub(in crate::extract) fn push_many(
        &self,
        stripes: impl IntoIterator<Item = StripeData>,
    ) -> usize {
        let mut st = self.state.lock().unwrap();
        if st.aborted {
            drop(st);
            for s in stripes {
                drop(s);
            }
            return 0;
        }
        let mut count = 0;
        for data in stripes {
            let seq = st.next_seq;
            st.next_seq += 1;
            st.pending.push_back((seq, data));
            count += 1;
        }
        count
    }

    /// Total stripes currently buffered in `pending` plus out-of-order
    /// `completed` slots (used to bound per-file memory).
    pub(in crate::extract) fn buffered_len(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.pending.len() + st.completed.len()
    }

    /// Claim the next stripe for a helper worker (called under `SharedPool`
    /// lock; never acquires any other lock).
    pub(super) fn try_pop(self: &Arc<Self>) -> PopResult {
        let mut st = self.state.lock().unwrap();
        if st.aborted {
            return PopResult::Done;
        }
        if let Some((seq, data)) = st.pending.pop_front() {
            st.in_flight += 1;
            return PopResult::Task(StripeTask {
                job: Some(Arc::clone(self)),
                seq,
                data,
            });
        }
        if st.closed {
            PopResult::Done
        } else {
            PopResult::Empty
        }
    }

    /// Claim the next stripe for the file's owner worker. When no earlier
    /// stripes are in-flight on helpers or buffered in `completed`, returns
    /// [`OwnerStripe::Direct`] so the owner encodes straight into `Encoder::rsrc`
    /// with zero extra allocation or copy.
    pub(in crate::extract) fn try_pop_for_owner(self: &Arc<Self>) -> Option<OwnerStripe> {
        let mut st = self.state.lock().unwrap();
        if st.aborted {
            return None;
        }
        let (seq, data) = st.pending.pop_front()?;
        if st.in_flight == 0 && st.completed.is_empty() {
            debug_assert_eq!(seq, st.flushed_seq);
            st.flushed_seq += 1;
            Some(OwnerStripe::Direct(data))
        } else {
            st.in_flight += 1;
            Some(OwnerStripe::OutOfOrder(StripeTask {
                job: Some(Arc::clone(self)),
                seq,
                data,
            }))
        }
    }

    fn complete(&self, seq: usize, encoded: EncodedStripe) {
        let mut st = self.state.lock().unwrap();
        st.in_flight -= 1;
        if !st.aborted {
            let idx = seq - st.flushed_seq;
            if st.completed.len() <= idx {
                st.completed.resize_with(idx + 1, || None);
            }
            st.completed[idx] = Some(encoded);
        }
        if st.in_flight == 0 || st.completed.front().is_some_and(Option::is_some) {
            self.cv_owner.notify_one();
        }
    }

    /// Flush all contiguous completed prefix stripes into `enc` in chunk order.
    pub(in crate::extract) fn drain_ready(&self, enc: &mut Encoder) -> Result<()> {
        let mut ready = Vec::new();
        {
            let mut st = self.state.lock().unwrap();
            while st.completed.front().is_some_and(Option::is_some) {
                ready.push(st.completed.pop_front().unwrap().unwrap());
                st.flushed_seq += 1;
            }
        }
        for stripe in &ready {
            enc.append_stripe(stripe)?;
        }
        Ok(())
    }

    /// Signal that no more stripes will be pushed.
    pub(in crate::extract) fn close(&self) {
        let mut st = self.state.lock().unwrap();
        st.closed = true;
        self.cv_owner.notify_one();
    }

    /// Abort the job, dropping any queued input buffers outside the lock and
    /// waking the owner.
    pub(in crate::extract) fn abort(&self) {
        let (pending, completed) = {
            let mut st = self.state.lock().unwrap();
            st.aborted = true;
            st.closed = true;
            let p = std::mem::take(&mut st.pending);
            let c = std::mem::take(&mut st.completed);
            self.cv_owner.notify_one();
            (p, c)
        };
        drop(pending);
        drop(completed);
    }

    /// Block the owner until either a contiguous completed stripe is ready to
    /// flush, a pending stripe appears, all in-flight stripes finish, or the
    /// job is aborted. Returns `true` if there is still work to drain/wait on.
    pub(in crate::extract) fn wait_for_progress(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        loop {
            if st.aborted {
                return false;
            }
            if !st.pending.is_empty() || st.completed.front().is_some_and(Option::is_some) {
                return true;
            }
            if st.in_flight == 0 {
                return false;
            }
            st = self.cv_owner.wait(st).unwrap();
        }
    }
}
