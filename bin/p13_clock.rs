// Cargo devnet binaries only. A wall clock step must not instantly move
// a running validator or its beacon node across a slot boundary.
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

struct Anchor {
    instant: Instant,
    utc: Duration,
    rate: Rate,
    sampled: Instant,
}

// Linux CLOCK_MONOTONIC is immune to wall steps but is still frequency
// adjusted. On the private mesh a local supervisor can sample its difference
// from MONOTONIC_RAW without exposing an absolute time or changing any clock.
// Only rate changes are consumed. Missing or stale samples leave Instant in use.
#[derive(Default)]
struct Rate {
    sample: Option<(Instant, i64)>,
    debt: i64,
}

impl Rate {
    fn observe(&mut self, now: Instant, value: i64) {
        if let Some((then, old)) = self.sample {
            if old == value {
                return;
            }
            let age = now.saturating_duration_since(then);
            let delta = value.saturating_sub(old);
            if age <= Duration::from_secs(1)
                && delta.unsigned_abs() <= age.as_nanos() as u64 / 16 + 100_000
            {
                self.debt = self
                    .debt
                    .saturating_add(delta)
                    .clamp(-50_000_000, 50_000_000);
            }
        }
        self.sample = Some((now, value));
    }
    fn recent(&self, now: Instant) -> bool {
        self.sample
            .is_some_and(|(t, _)| now.saturating_duration_since(t) < Duration::from_secs(1))
    }
    fn corrected(&mut self, elapsed: Duration) -> Duration {
        // A new sample may span many short calls. Carry the correction
        // forward instead of moving the clock backwards on a single call.
        let limit = (elapsed.min(Duration::from_secs(1)).as_nanos() / 8) as i64;
        let amount = self.debt.clamp(-limit, limit);
        self.debt -= amount;
        let correction = Duration::from_nanos(amount.unsigned_abs());
        if amount >= 0 {
            elapsed.saturating_sub(correction)
        } else {
            elapsed.saturating_add(correction)
        }
    }
}

#[cfg(unix)]
fn sample_rate(rate: &mut Rate, now: Instant) {
    use std::os::unix::fs::FileExt;
    static SOURCE: OnceLock<Option<std::fs::File>> = OnceLock::new();
    let file = SOURCE.get_or_init(|| {
        let fd = std::env::var_os("RATTLE_P13_RATE_FILE")?;
        let source = std::fs::File::open(fd).ok()?;
        source.metadata().ok()?.is_file().then_some(source)
    });
    if let Some(source) = file {
        let mut pair = [0u8; 16];
        if source.read_exact_at(&mut pair, 0).is_ok() {
            let (a, b) = pair.split_at(8);
            if a == b {
                rate.observe(now, i64::from_le_bytes(a.try_into().unwrap()));
            }
        }
    }
}
#[cfg(not(unix))]
fn sample_rate(_: &mut Rate, _: Instant) {}

#[test]
fn slew_sample_is_bounded_and_stale_input_cannot_rebase_time() {
    let t = Instant::now();
    let mut r = Rate::default();
    let ms = Duration::from_millis;
    r.observe(t, i64::MIN);
    r.observe(t + ms(100), 0);
    assert_eq!(r.corrected(ms(100)), ms(100));
    r.observe(t + ms(200), 2_000_000);
    assert_eq!(r.corrected(ms(1)), Duration::from_micros(875));
    assert_eq!(r.corrected(ms(99)), Duration::from_micros(97_125));
    r.observe(t + ms(300), -2_000_000);
    assert_eq!(r.corrected(ms(100)), ms(104));
    assert!(r.recent(t + ms(400)));
    assert!(!r.recent(t + ms(2000)));
    assert_eq!(
        advance_at(ms(100), ms(1000), ms(4000), 20_000),
        ms(1100) + Duration::from_micros(50)
    );
    r.observe(t + ms(2000), 10_000_000);
    assert_eq!(r.corrected(ms(100)), ms(100));
}

fn advance(previous: Duration, elapsed: Duration, wall: Duration) -> Duration {
    advance_at(previous, elapsed, wall, 1000)
}

fn advance_at(previous: Duration, elapsed: Duration, wall: Duration, divisor: u32) -> Duration {
    let predicted = previous.saturating_add(elapsed);
    // Track wall drift at up to 1 ms/s, or 50 ppm with the raw reference. Limit the correction even
    // when a thread has slept through a whole slot.
    let limit = (elapsed / divisor).min(Duration::from_millis(5));
    wall.clamp(
        predicted.saturating_sub(limit),
        predicted.saturating_add(limit),
    )
}

pub fn elapsed() -> Duration {
    static MODE: OnceLock<Option<Mutex<Anchor>>> = OnceLock::new();
    let wall = || UNIX_EPOCH.elapsed().unwrap_or_default();
    let clock = MODE.get_or_init(|| {
        if std::env::var_os("RATTLE_P13_DIR").is_none()
            || std::env::var_os("RATTLE_P13_STEADY").as_deref() != Some(std::ffi::OsStr::new("1"))
        {
            return None;
        }
        let instant = Instant::now();
        let utc = wall();
        Some(Mutex::new(Anchor {
            instant,
            utc,
            rate: Rate::default(),
            sampled: instant,
        }))
    });
    let Some(clock) = clock else { return wall() };
    let mut previous = clock.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if now.saturating_duration_since(previous.sampled) >= Duration::from_millis(50) {
        sample_rate(&mut previous.rate, now);
        previous.sampled = now;
    }
    let delta = now.saturating_duration_since(previous.instant);
    let elapsed = previous.rate.corrected(delta);
    let utc = if previous.rate.recent(now) {
        advance_at(previous.utc, elapsed, wall(), 20_000)
    } else {
        advance(previous.utc, elapsed, wall())
    };
    previous.instant = now;
    previous.utc = utc;
    utc
}

#[cfg(test)]
#[test]
fn forward_and_backward_steps_do_not_skip_or_repeat_slots() {
    let ms = Duration::from_millis;
    let before = ms(8980);
    assert_eq!(
        advance(before, ms(10), ms(9518)),
        ms(8990) + Duration::from_micros(10)
    );
    let after = advance(ms(9001), ms(1), ms(8426));
    assert!(after >= ms(9001) && after <= ms(9002));
    assert_eq!(advance(ms(1), ms(9000), ms(9300)), ms(9006));
    assert_eq!(advance(ms(1), ms(9000), ms(8999)), ms(8999));
}
