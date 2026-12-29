// Only so many threads have a turn at once, and all of them get theirs.

use crate::turns::Turns;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn all_get_their_turns() {
    for most in [1, 3] {
        let turns = Turns::new(most);
        let (now, peak, all) = (
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        );
        let start = Instant::now();
        thread::scope(|scope| {
            for _ in 0..12 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        let turn = loop {
                            // So long that a thread that nobody wakes shows.
                            if let Some(turn) = turns.wait(5_000) {
                                break turn;
                            }
                        };
                        peak.fetch_max(now.fetch_add(1, SeqCst) + 1, SeqCst);
                        thread::sleep(Duration::from_micros(50));
                        now.fetch_sub(1, SeqCst);
                        all.fetch_add(1, SeqCst);
                        drop(turn);
                    }
                });
            }
        });
        assert_eq!((peak.into_inner(), all.into_inner()), (most, 2400));
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(turns.waiting(), 0);
    }
}

#[test]
fn the_first_to_wait_is_next() {
    let turns = Turns::new(1);
    let turn = turns.wait(0).unwrap();
    // One gives up after a while, and isn't waited for.
    let start = Instant::now();
    assert!(turns.wait(30).is_none());
    assert!(start.elapsed() >= Duration::from_millis(30));
    assert_eq!(turns.waiting(), 0);
    let (order, came) = std::sync::mpsc::channel();
    thread::scope(|scope| {
        for number in 0..5 {
            let (turns, order) = (&turns, order.clone());
            scope.spawn(move || {
                let turn = turns.wait(10_000);
                order.send(number).unwrap();
                thread::sleep(Duration::from_millis(5));
                assert!(turn.is_some());
            });
            while turns.waiting() <= number {
                thread::yield_now();
            }
        }
        drop(turn);
        let order: Vec<usize> = (0..5).map(|_| came.recv().unwrap()).collect();
        assert_eq!(order, [0, 1, 2, 3, 4]);
    });
}
