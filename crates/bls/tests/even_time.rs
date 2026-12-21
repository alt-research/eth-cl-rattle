// Whether the time to sign depends on the key, as far as a clock can tell.
//
//     cargo test --release -p bls --test even_time -- --ignored --nocapture
//
// Like dudect (https://eprint.iacr.org/2016/1123): signs with one fixed key and with
// random ones in turns, and compares the mean times with Welch's t-test. A value of t beyond
// 4.5, either way, says that the two differ. Smaller ones prove nothing. The same is done with the
// multiplication that isn't meant for secrets, where the test has to find a difference.

use bls::{Fr, SecretKey, hash_to_g2};
use std::hint::black_box;
use std::time::Instant;

/// Welch's t for two lists of times, without the slowest tenth of both, which are the
/// interruptions.
fn welch(times: &[Vec<f64>; 2]) -> f64 {
    let mut all: Vec<f64> = times.iter().flatten().copied().collect();
    all.sort_by(f64::total_cmp);
    let limit = all[all.len() * 9 / 10];
    let mut difference = 0.0;
    let mut variance = 0.0;
    for (sign, list) in [(1.0, &times[0]), (-1.0, &times[1])] {
        let kept: Vec<f64> = list.iter().copied().filter(|time| *time <= limit).collect();
        let n = kept.len() as f64;
        let mean = kept.iter().sum::<f64>() / n;
        let spread = kept.iter().map(|time| (time - mean).powi(2)).sum::<f64>() / (n - 1.0);
        difference += sign * mean;
        variance += spread / n;
    }
    difference / variance.sqrt()
}

/// Random keys come from hashes. The class of each run too, so that nothing in the machine
/// goes along with it.
fn measure(rounds: u64, work: impl Fn(&[u8; 32])) -> f64 {
    let mut fixed = [0u8; 32];
    fixed[31] = 1;
    let mut times = [Vec::new(), Vec::new()];
    for round in 0..rounds {
        let mut key = hashes::sha256(&round.to_be_bytes());
        let class = (key[31] & 1) as usize;
        key[0] &= 0x3f;
        if class == 0 {
            key = fixed;
        }
        let start = Instant::now();
        work(&key);
        times[class].push(start.elapsed().as_nanos() as f64);
    }
    welch(&times)
}

#[test]
#[ignore]
fn even_time() {
    let message = [7u8; 32];
    let hash = hash_to_g2(&message, b"tag");
    let sign = measure(40_000, |key| {
        let key = SecretKey::from_bytes(black_box(key)).unwrap();
        black_box(key.sign(&message));
    });
    let other = measure(5_000, |key| {
        let number = Fr::from_bytes(black_box(key)).unwrap().number();
        black_box(hash.mul(&number));
    });
    println!("sign: t = {sign:.2}. Not for secrets: t = {other:.2}");
    assert!(other.abs() > 4.5, "the test finds nothing at all");
    assert!(sign.abs() < 4.5);
}
