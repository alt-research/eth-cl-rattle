// When to renew a mapping, and when to try again after a failure. All times are in
// milliseconds since 1970.

/// When a mapping is renewed: at half its lifetime, as RFC 6886 and Lighthouse do, but not
/// sooner than in a minute. One for good is added again every half hour, in case the
/// router has lost it.
pub fn renewal(now: u64, lifetime: u32) -> u64 {
    let seconds = if lifetime == 0 {
        1800
    } else {
        u64::from(lifetime / 2).max(60)
    };
    now.saturating_add(seconds.saturating_mul(1000))
}

/// When to try again after `failures` in a row: after 30 s, then twice as long each time,
/// up to half an hour, as rust-libp2p's UPnP does.
pub fn retry(now: u64, failures: u32) -> u64 {
    let mut seconds: u64 = 30;
    for _ in 0..failures.min(6) {
        seconds = seconds.saturating_mul(2);
    }
    now.saturating_add(seconds.min(1800).saturating_mul(1000))
}
