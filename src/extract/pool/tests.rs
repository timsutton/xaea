use super::*;
use crate::xz::SegBuf;

fn pool() -> SharedPool {
    SharedPool::new(
        PoolConfig {
            nseg: 1,
            readahead: 1,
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
fn stripe_jobs_prefer_largest_wait_for_streams_and_unblock_on_abort() {
    let pool = SharedPool::new(
        PoolConfig {
            nseg: 0,
            readahead: 1,
            low_water: 1,
            max_writers: 2,
            overflow_writers: 2,
            defer_budget: 0,
            max_queued_items: 8,
            max_queued_bytes: 1 << 20,
            batch_max: 4,
            batch_bytes: 64 << 10,
        },
        None,
    );

    // Enqueue one stream and one normal batch; close work so no new items arrive.
    let (_tx, rx) = std::sync::mpsc::sync_channel(1);
    assert!(pool.push_stream(StreamTask {
        path: Path::new("big.bin").into(),
        mode: 0o644,
        size: 16 << 20,
        prealloc: 0,
        rx,
    }));
    assert!(pool.push_task(BatchTask::Mkdir {
        path: Path::new("dir").into(),
    }));
    pool.close_work();

    // Stream comes first.
    let Job::Stream(_) = pool.take_job(vec![]) else {
        panic!("expected Stream first");
    };

    // Register two stripe jobs (smaller first, larger second) while a Batch is queued.
    let small_job = StripeJob::new(4 << 20);
    let large_job = StripeJob::new(64 << 20);
    small_job.push_many([StripeData::Owned(vec![1; 16])]);
    large_job.push_many([StripeData::Owned(vec![2; 16])]);
    pool.register_stripe_job(Arc::clone(&small_job));
    pool.register_stripe_job(Arc::clone(&large_job));

    // Normal batch still takes priority over cooperative stripes.
    let Job::Batch(b) = pool.take_job(vec![]) else {
        panic!("expected Batch before Stripe");
    };
    pool.finish_write();

    // Now queues are empty; helper steals from the largest StripeJob first.
    let Job::Stripe(t1) = pool.take_job(b) else {
        panic!("expected largest Stripe");
    };
    assert_eq!(t1.bytes(), &[2; 16]);
    drop(t1);
    pool.finish_stripe();

    let Job::Stripe(t2) = pool.take_job(vec![]) else {
        panic!("expected second Stripe");
    };
    assert_eq!(t2.bytes(), &[1; 16]);
    drop(t2);
    pool.finish_stripe();

    // With active_streams > 0 and no pending stripes, a helper waits rather than
    // exiting early, and exits cleanly once the stream finishes.
    let pool_ref = &pool;
    std::thread::scope(|s| {
        let helper = s.spawn(|| pool_ref.take_job(vec![]));
        std::thread::sleep(std::time::Duration::from_millis(20));
        small_job.close();
        large_job.close();
        pool.unregister_stripe_job(&small_job);
        pool.unregister_stripe_job(&large_job);
        pool.finish_stream();
        assert!(matches!(helper.join().unwrap(), Job::Done));
    });

    // Abort must wake an owner blocked in wait_for_progress().
    let abort_pool = SharedPool::new(
        PoolConfig {
            nseg: 0,
            readahead: 1,
            low_water: 1,
            max_writers: 2,
            overflow_writers: 2,
            defer_budget: 0,
            max_queued_items: 8,
            max_queued_bytes: 1 << 20,
            batch_max: 4,
            batch_bytes: 64 << 10,
        },
        None,
    );
    let stuck_job = StripeJob::new(8 << 20);
    stuck_job.push_many([StripeData::Owned(vec![3; 16])]);
    abort_pool.register_stripe_job(Arc::clone(&stuck_job));
    let Job::Stripe(_in_flight) = abort_pool.take_job(vec![]) else {
        panic!("expected Stripe");
    };
    std::thread::scope(|s| {
        let waiter = s.spawn(|| stuck_job.wait_for_progress());
        std::thread::sleep(std::time::Duration::from_millis(20));
        abort_pool.abort();
        assert!(!waiter.join().unwrap());
    });
}
