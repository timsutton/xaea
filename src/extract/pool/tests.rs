use super::*;
use crate::xz::SegBuf;

fn pool() -> SharedPool {
    SharedPool::new(
        PoolConfig {
            nseg: 1,
            readahead: 1,
            tail_window: 0,
            low_water: 1,
            max_writers: 2,
            overflow_writers: 2,
            defer_budget: 256,
            max_queued_items: 4,
            max_queued_bytes: 256,
            batch_max: 2,
            batch_bytes: 32,
        },
        Some(Arc::new(IoGate::new(1))),
        &[],
    )
}

fn file(path: &str, value: u8) -> BatchTask {
    BatchTask::WriteFile {
        path: Path::new(path).into(),
        mode: 0o644,
        piece: Piece {
            buf: SegBuf::from(vec![value; 256]),
            start: 25,
            end: 28,
        },
        prealloc: 3,
    }
}

fn backed_up() -> SharedPool {
    let pool = pool();
    assert!(matches!(pool.take_job(vec![]), Job::Decode(0)));
    pool.finish_decode();
    assert!(pool.push_task(BatchTask::Mkdir {
        path: Path::new("app").into()
    }));
    assert!(pool.push_task(file("app/foo", 1)));
    assert!(pool.push_task(file("app/bar", 2)));
    pool.segment_consumed();
    assert!(!pool.state.lock().unwrap().deferred.is_empty());
    pool
}

#[test]
fn deferred_owns_compact_payload_and_drains_before_shutdown() {
    let pool = backed_up();
    pool.close_work();
    let Job::Batch(batch) = pool.take_job(vec![]) else {
        panic!()
    };
    assert!(matches!(&batch[..], [BatchTask::Mkdir { .. }]));
    pool.finish_write();
    let Job::Batch(batch) = pool.take_job(batch) else {
        panic!()
    };
    assert_eq!(batch.len(), 2);
    for (task, value) in batch.iter().zip([1, 2]) {
        let BatchTask::WriteFile {
            piece,
            mode,
            prealloc,
            ..
        } = task
        else {
            panic!()
        };
        assert_eq!(piece.buf.len(), 6);
        assert_eq!(piece.bytes(), &[value; 3]);
        assert_eq!((*mode, *prealloc), (0o644, 3));
    }
    pool.finish_write();
    assert!(matches!(pool.take_job(batch), Job::Done));
}

#[test]
fn abort_discards_deferred_files() {
    let pool = backed_up();
    pool.abort();
    assert!(pool.state.lock().unwrap().deferred.is_empty());
    assert!(!pool.push_task(file("app/new", 3)));
    assert!(matches!(pool.take_job(vec![]), Job::Done));
}

#[test]
fn collision_waits_for_backlog_and_disables_deferral() {
    for alias in ["app/foo", "APP/FOO", "app/é"] {
        let pool = backed_up();
        std::thread::scope(|s| {
            let parser = s.spawn(|| pool.push_task(file(alias, 3)));
            for _ in 0..2 {
                assert!(matches!(pool.take_job(vec![]), Job::Batch(_)));
                pool.finish_write();
            }
            assert!(parser.join().unwrap());
        });
        assert!(pool.push_task(file("app/new", 4)));
        let st = pool.state.lock().unwrap();
        assert!(st.deferred.is_empty());
        assert_eq!(st.queued_items, 2);
    }
}

#[test]
fn budget_limits_the_total_deferred_data_even_after_a_worker_pops_it() {
    let mut deferred = Deferred::new(128);
    assert!(deferred.try_pack(file(&"a".repeat(64), 1), 2).is_none());
    let mut batch = Vec::new();
    deferred.pop().unwrap().unpack(&mut batch);
    assert!(deferred.try_pack(file(&"b".repeat(64), 2), 2).is_some());
    assert!(deferred.is_empty());
    assert_eq!(batch.len(), 1);
}

#[test]
fn large_files_and_metadata_always_stay_in_the_normal_queue() {
    let mut deferred = Deferred::new(1 << 20);
    let mut large = file("large", 1);
    let BatchTask::WriteFile { piece, .. } = &mut large else {
        panic!()
    };
    *piece = Piece {
        buf: SegBuf::from(vec![0; 8193]),
        start: 0,
        end: 8193,
    };
    assert!(deferred.try_pack(large, 2).is_some());
    let dir = BatchTask::Mkdir {
        path: Path::new("dir").into(),
    };
    assert!(deferred.try_pack(dir, 2).is_some());
    assert!(deferred.is_empty());
}

#[test]
fn tail_segments_claim_largest_weight_first_and_break_ties_in_order() {
    let weights = [100, 500, 10, 400, 0, 400];
    let pool = SharedPool::new(
        PoolConfig {
            nseg: weights.len(),
            readahead: 4,
            tail_window: 4,
            low_water: 2,
            max_writers: 0,
            overflow_writers: 0,
            defer_budget: 0,
            max_queued_items: 4,
            max_queued_bytes: 256,
            batch_max: 2,
            batch_bytes: 32,
        },
        None,
        &weights,
    );
    let mut claimed = Vec::new();
    for _ in 0..weights.len() {
        let Job::Decode(i) = pool.take_job(vec![]) else {
            panic!("expected Decode job");
        };
        claimed.push(i);
        pool.finish_decode();
        if i < 2 {
            pool.segment_consumed();
        }
    }
    assert_eq!(claimed, vec![0, 1, 3, 5, 2, 4]);
    pool.close_work();
    assert!(matches!(pool.take_job(vec![]), Job::Done));
}

#[test]
fn tail_window_clamps_to_readahead_and_never_deadlocks() {
    let weights = [1, 2, 3, 10, 30, 20];
    let pool = SharedPool::new(
        PoolConfig {
            nseg: weights.len(),
            readahead: 3,
            tail_window: 6,
            low_water: 1,
            max_writers: 0,
            overflow_writers: 0,
            defer_budget: 0,
            max_queued_items: 4,
            max_queued_bytes: 256,
            batch_max: 2,
            batch_bytes: 32,
        },
        None,
        &weights,
    );
    let mut claimed = Vec::new();
    let mut pending = std::collections::HashSet::new();
    let mut expect = 0usize;
    while claimed.len() < weights.len() {
        let Job::Decode(i) = pool.take_job(vec![]) else {
            panic!("expected Decode job");
        };
        claimed.push(i);
        pool.finish_decode();
        pending.insert(i);
        while pending.remove(&expect) {
            pool.segment_consumed();
            expect += 1;
        }
    }
    assert_eq!(expect, weights.len());
    assert_eq!(claimed, vec![0, 1, 2, 4, 5, 3]);
}
