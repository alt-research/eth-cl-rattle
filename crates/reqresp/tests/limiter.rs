// Tests of how long requests and answers have to wait.

use reqresp::{Limiter, PROTOCOLS, Protocol, quota};

const SECOND: u64 = 1_000_000_000;

/// A quota's worth goes at once, and then as much as fits into the time.
#[test]
fn quotas() {
    for protocol in PROTOCOLS {
        let (count, period) = quota(protocol);
        let mut limiter = Limiter::new();
        let start = 5 * SECOND;
        assert_eq!(limiter.open(protocol, 1, start), Some(start));
        for _ in 1..count {
            assert_eq!(limiter.chunk(protocol, start), start, "{protocol:?}");
        }
        let next = limiter.chunk(protocol, start);
        assert!(next + count >= start + period / count, "{protocol:?}");
        assert!(next <= start + period / count, "{protocol:?}");
        // One that waits as it is told never gets more than twice its quota in a period.
        let mut now = next;
        let mut sent = count + 1;
        while now < start + period {
            now = limiter.chunk(protocol, now);
            sent += 1;
        }
        assert!(sent <= 2 * count + 1, "{protocol:?}: {sent}");
    }
}

#[test]
fn open_requests() {
    let mut limiter = Limiter::new();
    let protocol = Protocol::BlocksByRange;
    assert_eq!(limiter.open(protocol, 1, 0), Some(0));
    assert_eq!(limiter.open(protocol, 1, 0), Some(0));
    assert_eq!(limiter.open(protocol, 1, 0), None);
    assert!(limiter.open(Protocol::BlocksByRoot, 1, 0).is_some());
    limiter.close(protocol);
    assert!(limiter.may_open(protocol));
    limiter.close(protocol);
    limiter.close(protocol);
    assert!(limiter.open(protocol, 1, 0).is_some());
}

/// Whoever leaves and comes back gets no new quota, as long as it isn't forgotten early.
#[test]
fn when_to_forget() {
    let mut limiter = Limiter::new();
    assert!(limiter.is_idle(0));
    limiter.open(Protocol::ColumnsByRange, 16_384, 0);
    assert!(!limiter.is_idle(100 * SECOND));
    limiter.close(Protocol::ColumnsByRange);
    assert!(!limiter.is_idle(9 * SECOND));
    assert!(limiter.is_idle(11 * SECOND));
}

/// Before asking: a full quota goes at once, and the next has to wait for a whole period.
#[test]
fn asking() {
    let mut limiter = Limiter::new();
    let protocol = Protocol::PayloadsByRange;
    assert_eq!(limiter.open(protocol, 128, 0), Some(0));
    limiter.close(protocol);
    assert_eq!(limiter.open(protocol, 128, 0), Some(10 * SECOND));
    // After a refusal, nothing for five seconds.
    let mut limiter = Limiter::new();
    limiter.open(protocol, 1, 0);
    limiter.refused(protocol, SECOND);
    let next = limiter.open(protocol, 1, SECOND).unwrap();
    assert!((6 * SECOND..7 * SECOND).contains(&next));
}

#[test]
fn for_all_together() {
    let mut limiter = Limiter::shared(6);
    let protocol = Protocol::BlocksByRange;
    let mut at_once = 0;
    while limiter.chunk(protocol, 0) == 0 {
        at_once += 1;
    }
    assert_eq!(at_once, 6 * 128);
    for _ in 0..12 {
        assert!(limiter.open(protocol, 1, 0).is_some());
    }
    assert!(limiter.open(protocol, 1, 0).is_none());
}

/// Extreme times and costs don't wrap around.
#[test]
fn extremes() {
    let mut limiter = Limiter::shared(u64::MAX);
    assert!(limiter.open(Protocol::Ping, u64::MAX, u64::MAX) >= Some(u64::MAX - 10 * SECOND));
    limiter.refused(Protocol::Ping, u64::MAX);
    limiter.chunk(Protocol::Ping, 0);
    let mut limiter = Limiter::shared(0);
    assert_eq!(limiter.open(Protocol::Ping, 0, 7), Some(7));
}
