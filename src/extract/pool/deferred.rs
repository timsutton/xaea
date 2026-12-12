//! Move small files out of the parser's way when metadata work backs up.
//! A batch owns a single compact payload, so parking one short header cannot
//! pin its whole decoded segment. The existing workers, I/O gate and shutdown
//! barrier handle deferred writes just like regular batches.

use super::BatchTask;
use crate::aa::Piece;
use crate::xz::SegBuf;
use std::collections::{HashSet, VecDeque};
use std::hash::BuildHasher;
use std::path::Path;

const FILE_LIMIT: usize = 48_000;
const SMALL: usize = 8 << 10;
const PATH_LIMIT: usize = 196_608;

#[derive(Default)]
pub(super) struct Deferred {
    queue: VecDeque<Packed>,
    paths: HashSet<u64>,
    remaining: usize,
    count: usize,
}

#[derive(Default)]
pub(super) struct Packed {
    bytes: Vec<u8>,
    files: Vec<File>,
}

struct File {
    path: Box<Path>,
    mode: u32,
    prealloc: u64,
    end: usize,
}

impl Packed {
    pub(super) fn unpack(self, out: &mut Vec<BatchTask>) {
        out.clear();
        let buf = SegBuf::from(self.bytes);
        let mut start = 0;
        for File {
            path,
            mode,
            prealloc,
            end,
        } in self.files
        {
            out.push(BatchTask::WriteFile {
                path,
                mode,
                prealloc,
                piece: Piece {
                    buf: buf.clone(),
                    start,
                    end,
                },
            });
            start = end;
        }
    }
}

impl Deferred {
    pub(super) fn new(budget: usize) -> Self {
        Self {
            remaining: budget,
            ..Self::default()
        }
    }

    // Two canonical ASCII paths can alias on a case-insensitive volume.
    // A hash collision, a non-ASCII name (normalization depends on the
    // filesystem), or hitting the index limit all switch back to the
    // original scheduler after a single drain. No hash can substitute data.
    pub(super) fn needs_drain(&mut self, path: &Path) -> bool {
        if self.remaining == 0 && self.paths.is_empty() {
            return false;
        }
        let bytes = path.as_os_str().as_encoded_bytes();
        if bytes.is_ascii() && self.paths.len() < PATH_LIMIT {
            let id = self.paths.hasher().hash_one(bytes.to_ascii_lowercase());
            if self.paths.insert(id) {
                return false;
            }
        }
        self.remaining = 0;
        self.paths = HashSet::new();
        self.count > 0
    }

    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub(super) fn pop(&mut self) -> Option<Packed> {
        self.queue.pop_front()
    }

    // A fixed lifetime allowance also caps memory in batches already
    // handed off to workers. Account for paths and the table of end offsets.
    pub(super) fn try_pack(&mut self, task: BatchTask, batch_max: usize) -> Option<BatchTask> {
        let BatchTask::WriteFile {
            path,
            mode,
            piece,
            prealloc,
        } = task
        else {
            return Some(task);
        };
        let cost = piece.len() + path.as_os_str().len() + size_of::<File>();
        if self.count >= FILE_LIMIT || piece.len() > SMALL || cost > self.remaining {
            return Some(BatchTask::WriteFile {
                path,
                mode,
                piece,
                prealloc,
            });
        }
        if self.queue.back().is_none_or(|b| b.files.len() >= batch_max) {
            self.queue.push_back(Packed::default());
        }
        let batch = self.queue.back_mut().unwrap();
        batch.bytes.extend_from_slice(piece.bytes());
        batch.files.push(File {
            path,
            mode,
            prealloc,
            end: batch.bytes.len(),
        });
        if batch.files.len() == batch_max {
            batch.bytes.shrink_to_fit();
        }
        self.remaining -= cost;
        self.count += 1;
        None
    }
}
