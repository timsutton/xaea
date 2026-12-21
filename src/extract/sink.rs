//! The parser's sink: turns AA01 records into shared-pool work items.

use super::links::Link;
use super::paths::{link_target, sanitize_boxed};
use super::pool::{BatchTask, SharedPool, StreamTask};
use super::root::RootDir;
use super::status::Progress;
use super::{Opts, Stats};
use crate::aa::{Piece, Record, Sink};
use crate::decmpfs::CompressAlgo;
use crate::prof::{self, C};
use anyhow::{Context, Result, bail, ensure};
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::{SyncSender, sync_channel};

/// Pending file held back until the first `blob()` arrives: if that piece
/// delivers the whole file (>99.5% of Xcode files), we emit a single
/// `BatchTask::WriteFile`; otherwise we start a `StreamTask`.
struct PendingOpen {
    path: Box<Path>,
    mode: u32,
}

/// Bookkeeping for the file record currently being streamed.
struct Cur {
    expect: u64,
    written: u64,
    path_err: Option<Box<Path>>,
    prealloc: u64,
    pending_open: Option<PendingOpen>,
    /// Active piece channel for a multi-piece `StreamTask` (dropped at file end).
    stream_tx: Option<SyncSender<Piece>>,
}

pub(super) struct DispatchSink {
    dry: bool,
    root: PathBuf,
    root_dir: Option<Arc<RootDir>>,
    dir_default: u32,
    seen_top: HashSet<OsString>,
    last_top: Option<OsString>,
    pool: Arc<SharedPool>,
    cur: Option<Cur>,
    st: Stats,
    prog: Arc<Progress>,
    prealloc: bool,
    pub(super) links: Vec<Link>,
    pub(super) dir_modes: Vec<(Box<Path>, u32)>,
}

impl DispatchSink {
    pub(super) fn new(
        opts: &Opts,
        root_dir: Option<Arc<RootDir>>,
        compress_algo: Option<CompressAlgo>,
        dir_default: u32,
        pool: Arc<SharedPool>,
        prog: Arc<Progress>,
    ) -> Self {
        DispatchSink {
            dry: opts.dry,
            root: opts.out.clone(),
            root_dir,
            dir_default,
            seen_top: HashSet::new(),
            last_top: None,
            pool,
            cur: None,
            st: Stats {
                compressed: compress_algo.is_some(),
                compress_algo,
                ..Stats::default()
            },
            prog,
            prealloc: opts.prealloc,
            links: Vec::new(),
            dir_modes: Vec::new(),
        }
    }

    pub(super) fn into_stats(self) -> Stats {
        self.st
    }

    /// End the current file record, checking it got all its bytes.
    /// Drop any open streaming-file sender immediately on error so a worker
    /// blocked in `run_stream` sees channel disconnect before `join()`.
    pub(super) fn abort(&mut self) {
        self.cur = None;
    }

    pub(super) fn close_cur(&mut self) -> Result<()> {
        if let Some(c) = self.cur.take() {
            // Dropping `c.stream_tx` closes the multi-piece file's piece channel.
            drop(c.stream_tx);
            ensure!(
                c.written == c.expect,
                "short blob for {}: wrote {} of {} bytes",
                c.path_err
                    .as_deref()
                    .or_else(|| c.pending_open.as_ref().map(|p| &*p.path))
                    .map_or_else(|| "<file>".into(), |p| p.display().to_string()),
                c.written,
                c.expect
            );
            if let Some(open) = c.pending_open {
                // Empty file (expect == 0).
                ensure!(
                    self.pool.push_task(BatchTask::EmptyFile {
                        path: open.path,
                        mode: open.mode,
                    }),
                    "writer pool aborted"
                );
            }
        }
        Ok(())
    }

    fn check_top_level(&mut self, rel: &Path) -> Result<()> {
        let Some(s) = rel.to_str() else {
            return Ok(());
        };
        let top = match s.find('/') {
            Some(i) => &s[..i],
            None => s,
        };
        if top.is_empty() {
            return Ok(());
        }
        let top_os = OsStr::new(top);
        if self.last_top.as_deref() == Some(top_os) {
            return Ok(());
        }
        if self.seen_top.contains(top_os) {
            self.last_top = Some(top_os.to_os_string());
            return Ok(());
        }
        let owned = top_os.to_os_string();
        self.seen_top.insert(owned.clone());
        self.last_top = Some(owned);
        let dest = self.root.join(top_os);
        if let Some(root_dir) = &self.root_dir {
            if root_dir.exists_lstat(top_os)? {
                bail!(
                    "{} already exists; remove it or choose another output directory",
                    dest.display()
                );
            }
            Ok(())
        } else {
            match std::fs::symlink_metadata(&dest) {
                Ok(_) => bail!(
                    "{} already exists; remove it or choose another output directory",
                    dest.display()
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("stat {}", dest.display())),
            }
        }
    }
}

impl Sink for DispatchSink {
    fn record(&mut self, rec: &Record<'_>) -> Result<()> {
        self.close_cur()?;
        let rel = sanitize_boxed(rec.path)
            .with_context(|| format!("record path {:?}", String::from_utf8_lossy(rec.path)))?;
        let mode = rec.mode & 0o0777;
        self.check_top_level(&rel)?;
        match rec.typ {
            b'D' => {
                if !self.dry {
                    if mode != self.dir_default {
                        self.dir_modes.push((rel.clone(), mode));
                    }
                    ensure!(
                        self.pool.push_task(BatchTask::Mkdir { path: rel }),
                        "writer pool aborted"
                    );
                }
                self.st.dirs += 1;
            }
            b'L' => {
                let target = rec
                    .link
                    .map(link_target)
                    .context("link record without LNK")??;
                if !self.dry {
                    self.links.push((rel, target.into_boxed_str()));
                }
                self.st.links += 1;
            }
            b'F' => {
                let (pending_open, path_err) = if self.dry {
                    (None, Some(rel))
                } else {
                    (Some(PendingOpen { path: rel, mode }), None)
                };
                self.cur = Some(Cur {
                    expect: rec.dat,
                    written: 0,
                    path_err,
                    prealloc: if self.prealloc && rec.dat > 0 {
                        rec.dat
                    } else {
                        0
                    },
                    pending_open,
                    stream_tx: None,
                });
                self.st.files += 1;
                self.prog.files.fetch_add(1, Relaxed);
            }
            t => bail!("unknown object type {:?} at {rel:?}", t as char),
        }
        Ok(())
    }

    fn blob(&mut self, piece: Piece) -> Result<()> {
        let c = self.cur.as_mut().context("blob outside file record")?;
        let len = piece.len() as u64;
        c.written += len;
        self.st.bytes += len;
        self.prog.bytes_out.fetch_add(len, Relaxed);
        if !self.dry {
            let last = c.written == c.expect;
            let prealloc = std::mem::take(&mut c.prealloc);
            if let Some(open) = c.pending_open.take() {
                if last {
                    ensure!(
                        self.pool.push_task(BatchTask::WriteFile {
                            path: open.path,
                            mode: open.mode,
                            piece,
                            prealloc,
                        }),
                        "writer pool aborted"
                    );
                    return Ok(());
                }
                // Multi-piece file: spawn a bounded piece channel and enqueue on stream_q.
                let (tx, rx) = sync_channel::<Piece>(16);
                c.path_err = Some(open.path.clone());
                let size = c.expect;
                ensure!(
                    self.pool.push_stream(StreamTask {
                        path: open.path,
                        mode: open.mode,
                        size,
                        prealloc,
                        rx,
                    }),
                    "writer pool aborted"
                );
                prof::time(C::PSend, || tx.send(piece))
                    .context("stream writer closed (writer died?)")?;
                c.stream_tx = Some(tx);
                return Ok(());
            }
            let tx = c
                .stream_tx
                .as_ref()
                .context("extra blob without stream channel")?;
            prof::time(C::PSend, || tx.send(piece))
                .context("stream writer closed (writer died?)")?;
            if last {
                c.stream_tx = None;
            }
        }
        Ok(())
    }
}
