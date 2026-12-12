//! Unified dynamic work-stealing pool + shared batched work queue.
//!
//! Replaces the rigid `D decoders` + `W writers` split and per-writer
//! `sync_channel(32)` queues with:
//! * priority for streams, directory-aware batches for ordinary tasks and
//!   a bounded backlog of small files copied out of decoded segments;
//! * a unified worker pool where every thread can both decode segments and
//!   encode/write files — automatically shifting cores between decoding,
//!   pure-CPU compression, and APFS metadata syscalls across both phases of
//!   the archive;
//! * an optional APFS I/O concurrency gate (`IoGate`) so pure-CPU LZMA decode
//!   and LZBITMAP/LZ4 encode scale to all cores without oversubscribing APFS
//!   metadata locks.

mod deferred;
pub(super) mod stripes;

use crate::aa::Piece;
use crate::prof::{self, C};
use deferred::Deferred;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
pub(super) use stripes::{StripeData, StripeJob, StripeTask};

/// Multi-piece file streamed from the parser (only ~0.5% of Xcode files cross
/// a 16 MiB segment boundary).
pub(super) struct StreamTask {
    pub(super) path: Box<Path>,
    pub(super) mode: u32,
    pub(super) size: u64,
    pub(super) prealloc: u64,
    pub(super) rx: Receiver<Piece>,
}

/// Independent work item in the shared work queue.
pub(super) enum BatchTask {
    Mkdir {
        path: Box<Path>,
    },
    EmptyFile {
        path: Box<Path>,
        mode: u32,
    },
    WriteFile {
        path: Box<Path>,
        mode: u32,
        piece: Piece,
        prealloc: u64,
    },
}

impl BatchTask {
    #[inline]
    pub(super) fn payload_bytes(&self) -> usize {
        match self {
            BatchTask::WriteFile { piece, .. } => piece.len(),
            BatchTask::Mkdir { .. } | BatchTask::EmptyFile { .. } => 0,
        }
    }
}

/// What a unified worker thread pops on each iteration.
pub(super) enum Job {
    Decode(usize),
    Stream(StreamTask),
    Batch(Vec<BatchTask>),
    Stripe(StripeTask),
    Done,
}

/// Simple counting semaphore capping concurrent APFS metadata operations while
/// letting pure-CPU decode/encode use all cores freely. Tracks `in_flight`
/// (holders + waiters) so `SharedPool` can avoid piling up pre-encoded batches
/// on `IoGate` while undecoded segments remain.
pub(super) struct IoGate {
    cap: usize,
    in_flight: AtomicUsize,
    active: Mutex<usize>,
    cv: Condvar,
}

pub(super) struct IoPermit<'a>(&'a IoGate);

impl Drop for IoPermit<'_> {
    fn drop(&mut self) {
        let mut g = self.0.active.lock().unwrap();
        *g -= 1;
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
        self.0.cv.notify_one();
    }
}

impl IoGate {
    pub(super) fn new(cap: usize) -> Self {
        IoGate {
            cap: cap.max(1),
            in_flight: AtomicUsize::new(0),
            active: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    #[inline]
    pub(super) fn cap(&self) -> usize {
        self.cap
    }

    #[inline]
    pub(super) fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    pub(super) fn acquire(&self) -> IoPermit<'_> {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        let mut g = self.active.lock().unwrap();
        while *g >= self.cap {
            g = self.cv.wait(g).unwrap();
        }
        *g += 1;
        IoPermit(self)
    }
}

struct State {
    deferred: Deferred,
    stream_q: VecDeque<StreamTask>,
    work_q: VecDeque<BatchTask>,
    stripe_jobs: Vec<Arc<StripeJob>>,
    queued_items: usize,
    queued_bytes: usize,
    seg_in_flight: usize,
    next_seg: usize,
    active_writers: usize,
    active_streams: usize,
    active_stripes: usize,
    active_decoders: usize,
    work_closed: bool,
    aborted: bool,
}

impl State {
    fn queues_empty(&self) -> bool {
        self.work_q.is_empty() && self.stream_q.is_empty() && self.deferred.is_empty()
    }
}

pub(super) struct PoolConfig {
    pub(super) nseg: usize,
    pub(super) readahead: usize,
    pub(super) low_water: usize,
    pub(super) max_writers: usize,
    pub(super) overflow_writers: usize,
    pub(super) defer_budget: usize,
    pub(super) max_queued_items: usize,
    pub(super) max_queued_bytes: usize,
    pub(super) batch_max: usize,
    pub(super) batch_bytes: usize,
}

pub(super) struct SharedPool {
    cfg: PoolConfig,
    io_gate: Option<Arc<IoGate>>,
    aborted: AtomicBool,
    state: Mutex<State>,
    cv_worker: Condvar,
    cv_parser: Condvar,
}

impl SharedPool {
    pub(super) fn new(cfg: PoolConfig, io_gate: Option<Arc<IoGate>>) -> Self {
        let deferred = Deferred::new(if io_gate.is_some() {
            cfg.defer_budget
        } else {
            0
        });
        SharedPool {
            cfg,
            io_gate,
            aborted: AtomicBool::new(false),
            state: Mutex::new(State {
                deferred,
                stream_q: VecDeque::new(),
                work_q: VecDeque::new(),
                stripe_jobs: Vec::new(),
                queued_items: 0,
                queued_bytes: 0,
                seg_in_flight: 0,
                next_seg: 0,
                active_writers: 0,
                active_streams: 0,
                active_stripes: 0,
                active_decoders: 0,
                work_closed: false,
                aborted: false,
            }),
            cv_worker: Condvar::new(),
            cv_parser: Condvar::new(),
        }
    }

    // Called by the parser before submitting each regular file. All prior
    // stream senders have closed here, so waiting for writers cannot strand
    // a worker waiting for a Piece from this thread.
    fn observe_file<'a>(
        &self,
        mut st: MutexGuard<'a, State>,
        path: &Path,
    ) -> MutexGuard<'a, State> {
        if st.deferred.needs_drain(path) {
            while !st.aborted
                && (!st.queues_empty() || st.active_writers > 0 || st.active_stripes > 0)
            {
                st = self.cv_parser.wait(st).unwrap();
            }
        }
        st
    }

    pub(super) fn push_task(&self, task: BatchTask) -> bool {
        let bytes = task.payload_bytes();
        let mut st = self.state.lock().unwrap();
        if let BatchTask::WriteFile { path, .. } | BatchTask::EmptyFile { path, .. } = &task {
            st = self.observe_file(st, path);
        }
        if st.aborted {
            return false;
        }
        let task = if st.queued_items >= self.cfg.max_queued_items / 4 {
            let Some(task) = st.deferred.try_pack(task, self.cfg.batch_max) else {
                return true;
            };
            task
        } else {
            task
        };
        // Wait only when queue is full; always allow an oversized single file
        // once the queue is empty so we can never deadlock on >max_queued_bytes.
        if st.queued_items >= self.cfg.max_queued_items
            || (st.queued_items > 0 && st.queued_bytes + bytes > self.cfg.max_queued_bytes)
        {
            st = prof::time(C::PSend, || {
                let mut g = st;
                while !g.aborted
                    && (g.queued_items >= self.cfg.max_queued_items
                        || (g.queued_items > 0
                            && g.queued_bytes + bytes > self.cfg.max_queued_bytes))
                {
                    g = self.cv_parser.wait(g).unwrap();
                }
                g
            });
        }
        if st.aborted {
            return false;
        }
        st.work_q.push_back(task);
        st.queued_items += 1;
        st.queued_bytes += bytes;
        // Wake a waiting worker when work becomes available.
        self.cv_worker.notify_one();
        true
    }

    pub(super) fn push_stream(&self, task: StreamTask) -> bool {
        let mut st = self.state.lock().unwrap();
        st = self.observe_file(st, &task.path);
        if st.aborted {
            return false;
        }
        st.stream_q.push_back(task);
        self.cv_worker.notify_one();
        true
    }

    /// Called by the parser once it finishes feeding a decoded segment into
    /// `Stream::feed`, releasing one readahead slot.
    pub(super) fn segment_consumed(&self) {
        let mut st = self.state.lock().unwrap();
        st.seg_in_flight = st.seg_in_flight.saturating_sub(1);
        if st.next_seg < self.cfg.nseg {
            self.cv_worker.notify_one();
        }
    }

    /// Parser finished pushing all stream-phase work.
    pub(super) fn close_work(&self) {
        let mut st = self.state.lock().unwrap();
        st.work_closed = true;
        self.cv_worker.notify_all();
    }

    #[inline]
    pub(super) fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    /// Abort everything on error so neither parser nor workers hang.
    pub(super) fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        let (dropped_streams, dropped_work, aborted_stripes) = {
            let mut st = self.state.lock().unwrap();
            st.aborted = true;
            // Drop queued StreamTask receivers immediately so the parser never
            // blocks in `tx.send()` waiting for a stream that will never run.
            let streams = std::mem::take(&mut st.stream_q);
            let work = (
                std::mem::take(&mut st.work_q),
                std::mem::take(&mut st.deferred),
            );
            let stripes = std::mem::take(&mut st.stripe_jobs);
            st.queued_items = 0;
            st.queued_bytes = 0;
            self.cv_worker.notify_all();
            self.cv_parser.notify_all();
            (streams, work, stripes)
        };
        for job in &aborted_stripes {
            job.abort();
        }
        drop(aborted_stripes);
        drop(dropped_streams);
        drop(dropped_work);
    }

    /// Register a large streaming file's cooperative stripe queue so otherwise-idle
    /// workers can help encode its 64 KiB chunks. Kept sorted largest-file-first so
    /// the longest critical-path straggler receives helper cores first.
    pub(super) fn register_stripe_job(&self, job: Arc<StripeJob>) {
        let mut st = self.state.lock().unwrap();
        if st.aborted {
            drop(st);
            job.abort();
            return;
        }
        let pos = st
            .stripe_jobs
            .partition_point(|j| j.file_size() >= job.file_size());
        st.stripe_jobs.insert(pos, job);
        self.cv_worker.notify_all();
    }

    pub(super) fn unregister_stripe_job(&self, job: &Arc<StripeJob>) {
        let mut st = self.state.lock().unwrap();
        st.stripe_jobs.retain(|j| !Arc::ptr_eq(j, job));
    }

    /// Wake idle workers after pushing `count` new stripes into a registered job.
    pub(super) fn notify_stripes(&self, count: usize) {
        if count == 0 {
            return;
        }
        let _st = self.state.lock().unwrap();
        if count == 1 {
            self.cv_worker.notify_one();
        } else {
            self.cv_worker.notify_all();
        }
    }

    pub(super) fn finish_decode(&self) {
        let mut st = self.state.lock().unwrap();
        st.active_decoders -= 1;
    }

    pub(super) fn finish_write(&self) {
        let mut st = self.state.lock().unwrap();
        st.active_writers -= 1;
        if st.active_writers == 0 && st.active_stripes == 0 {
            self.cv_parser.notify_one();
        }
        if st.work_closed && st.queues_empty() && st.active_streams == 0 && st.active_stripes == 0 {
            self.cv_worker.notify_all();
        } else if !st.queues_empty() {
            self.cv_worker.notify_one();
        }
    }

    pub(super) fn finish_stream(&self) {
        let mut st = self.state.lock().unwrap();
        st.active_writers -= 1;
        st.active_streams -= 1;
        if st.active_writers == 0 && st.active_stripes == 0 {
            self.cv_parser.notify_one();
        }
        if st.work_closed && st.queues_empty() && st.active_streams == 0 && st.active_stripes == 0 {
            self.cv_worker.notify_all();
        } else if !st.queues_empty() {
            self.cv_worker.notify_one();
        }
    }

    pub(super) fn finish_stripe(&self) {
        let mut st = self.state.lock().unwrap();
        st.active_stripes -= 1;
        if st.active_writers == 0 && st.active_stripes == 0 {
            self.cv_parser.notify_one();
        }
        if st.work_closed && st.queues_empty() && st.active_streams == 0 && st.active_stripes == 0 {
            self.cv_worker.notify_all();
        }
    }

    fn pop_batch(st: &mut State, cfg: &PoolConfig, batch: &mut Vec<BatchTask>) {
        batch.clear();
        let mut bbytes = 0usize;
        let soft_min = (cfg.batch_max / 2).max(1);
        while batch.len() < cfg.batch_max {
            let Some(front) = st.work_q.front() else {
                break;
            };
            // Stop at a directory boundary once we have a decent batch (or
            // right before the final slot so we never leave a lone trailing
            // `Mkdir` detached from its files in the next batch!).
            if !batch.is_empty()
                && matches!(front, BatchTask::Mkdir { .. })
                && (batch.len() >= soft_min || batch.len() + 1 >= cfg.batch_max)
            {
                break;
            }
            let cost = front.payload_bytes();
            if !batch.is_empty() && bbytes + cost > cfg.batch_bytes {
                break;
            }
            let item = st.work_q.pop_front().unwrap();
            st.queued_items -= 1;
            st.queued_bytes -= cost;
            bbytes += cost;
            batch.push(item);
            if cost >= cfg.batch_bytes {
                break;
            }
        }
    }

    /// Pull the next unit of work (reusing `batch_buf` to avoid Vec allocs).
    pub(super) fn take_job(&self, mut batch_buf: Vec<BatchTask>) -> Job {
        let mut st = self.state.lock().unwrap();
        loop {
            if st.aborted {
                return Job::Done;
            }
            // 1. Multi-piece streaming files first so parser never blocks on Piece channel.
            if let Some(s) = st.stream_q.pop_front() {
                st.active_writers += 1;
                st.active_streams += 1;
                return Job::Stream(s);
            }
            let can_decode = st.next_seg < self.cfg.nseg && st.seg_in_flight < self.cfg.readahead;
            // 2. Urgent decode only if decoded buffer is critically low (about
            //    to starve the parser) AND the work queue isn't already full.
            //    Never delay writers at startup once segment 0 has produced work!
            let work_full = st.queued_items >= self.cfg.max_queued_items / 2
                || st.queued_bytes >= self.cfg.max_queued_bytes / 2;
            if can_decode && st.seg_in_flight < self.cfg.low_water && !work_full {
                let i = st.next_seg;
                st.next_seg += 1;
                st.seg_in_flight += 1;
                st.active_decoders += 1;
                return Job::Decode(i);
            }
            // 3. Normal writer work up to soft `max_writers`, unless `io_gate`
            //    already has waiting pre-encoded batches AND segments still
            //    need decoding (prevents workers piling up idle on `IoGate`).
            let io_congested = can_decode
                && self
                    .io_gate
                    .as_ref()
                    .is_some_and(|g| g.in_flight() >= g.cap() + 2);
            // Hysteresis: park at 1/4 of the queue, drain below 1/8 when
            // the I/O gate has room. If no decode or normal job remains,
            // always make progress even with every permit in use.
            if !st.deferred.is_empty()
                && st.active_writers < self.cfg.max_writers
                && ((st.work_q.is_empty() && !can_decode)
                    || (st.queued_items < self.cfg.max_queued_items / 8
                        && self
                            .io_gate
                            .as_ref()
                            .is_some_and(|g| g.in_flight() < g.cap())))
            {
                let chunk = st.deferred.pop().unwrap();
                st.active_writers += 1;
                drop(st);
                chunk.unpack(&mut batch_buf);
                return Job::Batch(batch_buf);
            }
            if !st.work_q.is_empty() && st.active_writers < self.cfg.max_writers && !io_congested {
                Self::pop_batch(&mut st, &self.cfg, &mut batch_buf);
                st.active_writers += 1;
                self.cv_parser.notify_one();
                return Job::Batch(batch_buf);
            }
            // 4. Opportunistic decode ahead while readahead has room.
            if can_decode {
                let i = st.next_seg;
                st.next_seg += 1;
                st.seg_in_flight += 1;
                st.active_decoders += 1;
                return Job::Decode(i);
            }
            // 5. Overflow writer work (e.g. compress mode once all segments are
            //    claimed or readahead is full: put all remaining cores on encode!).
            if !st.work_q.is_empty() && st.active_writers < self.cfg.overflow_writers {
                Self::pop_batch(&mut st, &self.cfg, &mut batch_buf);
                st.active_writers += 1;
                self.cv_parser.notify_one();
                return Job::Batch(batch_buf);
            }
            // 6. Cooperative parallel chunk-stripe compression for large
            //    in-flight streaming files (strictly lowest priority: only
            //    uses cores that would otherwise sit idle).
            if !st.stripe_jobs.is_empty() {
                let mut i = 0;
                while i < st.stripe_jobs.len() {
                    match st.stripe_jobs[i].try_pop() {
                        stripes::PopResult::Task(task) => {
                            st.active_stripes += 1;
                            return Job::Stripe(task);
                        }
                        stripes::PopResult::Empty => i += 1,
                        stripes::PopResult::Done => {
                            st.stripe_jobs.remove(i);
                        }
                    }
                }
            }
            if st.work_closed
                && st.queues_empty()
                && st.next_seg >= self.cfg.nseg
                && st.active_streams == 0
                && st.active_stripes == 0
            {
                self.cv_worker.notify_all();
                return Job::Done;
            }
            st = prof::time(C::WRecv, || self.cv_worker.wait(st).unwrap());
        }
    }
}

#[cfg(test)]
mod tests;
