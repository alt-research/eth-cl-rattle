// Queues whose ends sleep until there is something: they wake at once, lose no wake-up, and
// stop once the other side is gone.

use crate::connection::Reach;
use crate::direct::Direct;
use crate::queue::{Bell, Queue};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Longer than any test may take, so that a lost wake-up shows as a test that hangs for it.
const LONG_MS: u64 = 60_000;

/// What a test may take in all.
const LIMIT: Duration = Duration::from_secs(20);

#[test]
fn an_item_wakes_a_waiting_end_at_once() {
    let queue = Queue::new();
    let other = queue.other_end();
    let (told, heard) = mpsc::channel();
    let waiter = thread::spawn(move || {
        let mut late = Vec::new();
        for _ in 0..100 {
            let item: Option<Instant> = loop {
                if let Some(item) = other.take_one() {
                    break Some(item);
                }
                if other.is_alone() {
                    break None;
                }
                other.wait(LONG_MS);
            };
            let Some(sent) = item else {
                break;
            };
            late.push(sent.elapsed());
            told.send(()).unwrap();
        }
        late
    });
    for _ in 0..100 {
        // The waiter is asleep by then.
        thread::sleep(Duration::from_millis(3));
        queue.put(Instant::now());
        heard.recv_timeout(LIMIT).unwrap();
    }
    let mut late = waiter.join().unwrap();
    late.sort();
    // The old queue was looked at every 5 ms at most, so it took 2.5 ms on average.
    assert!(late[50] < Duration::from_millis(2), "{:?}", late[50]);
    assert!(late[99] < Duration::from_millis(100), "{:?}", late[99]);
}

/// Producers put in items as fast as they can, and consumers that share a side take them one
/// by one. Each end that finds nothing sleeps for a minute unless it is woken.
fn share(producers: u64, consumers: usize) {
    const EACH: u64 = 20_000;
    let start = Instant::now();
    let queue: Queue<u64> = Queue::new();
    let mut taking = Vec::new();
    for _ in 0..consumers {
        let end = queue.other_end();
        taking.push(thread::spawn(move || {
            let mut sum = 0u64;
            let mut count = 0u64;
            loop {
                match end.take_one() {
                    Some(item) => {
                        sum += item;
                        count += 1;
                    }
                    None if end.is_alone() => return (sum, count),
                    None => end.wait(LONG_MS),
                }
            }
        }));
    }
    let mut putting = Vec::new();
    for p in 0..producers {
        let end = queue.other_end().other_end();
        putting.push(thread::spawn(move || {
            for i in 0..EACH {
                end.put(p * EACH + i);
                if i % 1000 == 0 {
                    thread::sleep(Duration::from_micros(200));
                }
            }
        }));
    }
    for producer in putting {
        producer.join().unwrap();
    }
    drop(queue);
    let (mut sum, mut count) = (0, 0);
    for consumer in taking {
        let (s, c) = consumer.join().unwrap();
        sum += s;
        count += c;
    }
    let all = producers * EACH;
    assert_eq!(count, all);
    assert_eq!(sum, all * (all - 1) / 2);
    assert!(start.elapsed() < LIMIT, "{:?}", start.elapsed());
}

#[test]
fn no_wake_up_is_lost_under_load() {
    share(1, 1);
    share(4, 1);
    share(1, 4);
    share(4, 4);
}

#[test]
fn one_thread_hears_all_queues_of_a_bell() {
    const QUEUES: usize = 3;
    const EACH: usize = 20_000;
    let start = Instant::now();
    let bell = Bell::new();
    let mut mine = Vec::new();
    let mut producers = Vec::new();
    for q in 0..QUEUES {
        let queue: Queue<usize> = Queue::new();
        queue.ring(&bell);
        let end = queue.other_end();
        mine.push(queue);
        producers.push(thread::spawn(move || {
            for i in 0..EACH {
                end.put(q * EACH + i);
                if i % 500 == 0 {
                    thread::sleep(Duration::from_micros(50));
                }
            }
        }));
    }
    let mut got = vec![false; QUEUES * EACH];
    let mut count = 0;
    let mut sleeps = 0;
    while count < QUEUES * EACH {
        let mut any = false;
        for queue in &mine {
            for item in queue.take() {
                assert!(!got[item]);
                got[item] = true;
                count += 1;
                any = true;
            }
        }
        if !any {
            sleeps += 1;
            bell.listen(LONG_MS);
        }
        assert!(start.elapsed() < LIMIT, "{count} of {}", QUEUES * EACH);
    }
    for producer in producers {
        producer.join().unwrap();
    }
    // It slept when there was nothing, and not once for each item.
    assert!(sleeps > 0 && sleeps < count, "{sleeps}");
}

#[test]
fn all_ends_stop_when_the_others_are_gone() {
    let start = Instant::now();
    let queue: Queue<()> = Queue::new();
    let mut waiters = Vec::new();
    for _ in 0..8 {
        let end = queue.other_end();
        waiters.push(thread::spawn(move || {
            while !end.is_alone() {
                end.wait(LONG_MS);
            }
        }));
    }
    // Ends that share a side don't count as others for each other.
    let shared = queue.other_end();
    assert!(!shared.is_alone());
    thread::sleep(Duration::from_millis(50));
    for waiter in &waiters {
        assert!(!waiter.is_finished());
    }
    drop(queue);
    assert!(shared.is_alone());
    for waiter in waiters {
        waiter.join().unwrap();
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    // The other way around: the last of many ends wakes the one on the other side.
    let one: Queue<()> = Queue::new();
    let many: Vec<Queue<()>> = (0..4).map(|_| one.other_end()).collect();
    let waiter = thread::spawn(move || {
        while !one.is_alone() {
            one.wait(LONG_MS);
        }
    });
    for end in many {
        thread::sleep(Duration::from_millis(10));
        drop(end);
    }
    waiter.join().unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn couriers_stop_when_the_chain_is_gone() {
    let start = Instant::now();
    let (direct, couriers) = Direct::new(Reach::Any, None);
    let mut running = Vec::new();
    for courier in couriers {
        running.push(thread::spawn(move || courier.run()));
    }
    thread::sleep(Duration::from_millis(50));
    assert!(running.iter().all(|courier| !courier.is_finished()));
    drop(direct);
    for courier in running {
        courier.join().unwrap();
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}
