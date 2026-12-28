// How long leanXMSS keys take to make, and signatures to make and to check, on one thread:
//
//     speed xmss [SIGNATURES]
//
// A whole key has 4,194,304 parts of 1024 one-time keys, which are independent of each other,
// so its time is that of one part times their number, divided by the threads that make them.

use std::time::Instant;
use xmss::{Key, MESSAGE, PART, Signed, part, parts, verify, which_are_right};

/// A test seed, never a real one.
const SEED: [u8; 32] = [7; 32];

fn seconds(start: Instant) -> f64 {
    start.elapsed().as_secs_f64()
}

pub fn run(arguments: &[String]) -> Result<(), String> {
    let count: u32 = match arguments.first() {
        Some(text) => text.parse().map_err(|_| format!("{text} is no number"))?,
        None => 1000,
    };
    let start = Instant::now();
    part(&SEED, 32, 0).ok_or("no part")?;
    let one = seconds(start);
    println!(
        "{:<52} {:>9.1} ms",
        "a part of a whole key, 1024 one-time keys",
        one * 1e3
    );
    let whole = one * parts(32) as f64;
    println!(
        "{:<52} {:>9.1} hours, or {:.1} on 32 threads",
        "so a whole key, 2^32 one-time keys",
        whole / 3600.0,
        whole / 3600.0 / 32.0
    );
    let start = Instant::now();
    let mut key = Key::generate(&SEED, PART).ok_or("no key")?;
    println!(
        "{:<52} {:>9.1} ms",
        "a key of 1024 leaves, as in the tests",
        seconds(start) * 1e3
    );
    let mut message = [0; MESSAGE];
    let mut signatures = Vec::new();
    let mut slowest: f64 = 0.0;
    let start = Instant::now();
    for leaf in 0..count.min(1024) {
        message[..4].copy_from_slice(&leaf.to_le_bytes());
        let begin = Instant::now();
        let signature = key.sign(leaf, &message).ok_or("no signature")?;
        slowest = slowest.max(seconds(begin));
        signatures.push((message, signature));
    }
    let signed = seconds(start) / signatures.len().max(1) as f64;
    println!("{:<52} {:>9.2} ms", "a signature, on average", signed * 1e3);
    println!(
        "{:<52} {:>9.2} ms",
        "the slowest, with its part made",
        slowest * 1e3
    );
    let public_key = key.public_key();
    let start = Instant::now();
    for (message, signature) in &signatures {
        if !verify(&public_key, message, signature) {
            return Err("a signature is wrong".to_string());
        }
    }
    let checked = seconds(start) / signatures.len().max(1) as f64;
    println!("{:<52} {:>9.3} ms", "checking one", checked * 1e3);
    let mut all = Vec::new();
    for (message, signature) in &signatures {
        all.push(Signed {
            public_key: &public_key,
            message,
            signature,
        });
    }
    let start = Instant::now();
    let are_right = which_are_right(&all);
    let checked = seconds(start) / signatures.len().max(1) as f64;
    if are_right.contains(&false) {
        return Err("a signature is wrong".to_string());
    }
    println!(
        "{:<52} {:>9.4} ms",
        "checking many together, each",
        checked * 1e3
    );
    // The build with proofs has other vectors than Cargo's, which the tests of the crate use.
    for wrong in 0..all.len().min(9) {
        let mut some: Vec<Signed> = all.iter().copied().take(9).collect();
        some[wrong].message = &[0xff; MESSAGE];
        for (place, is_right) in which_are_right(&some).iter().enumerate() {
            if *is_right != (place != wrong) {
                return Err(format!(
                    "{wrong} is wrong, and {place} is found to be {is_right}"
                ));
            }
        }
    }
    Ok(())
}

/// How long a VRF tree takes to make, on one thread, and a proof from it:
///
///     speed vrf
///
/// A whole tree has 65,536 parts of 65,536 slots, which are independent of each other.
pub fn run_vrf() -> Result<(), String> {
    let seed = [7; 32];
    let start = Instant::now();
    vrf::part(&seed, vrf::DEPTH, 0).ok_or("no part")?;
    let one = seconds(start);
    println!(
        "{:<52} {:>9.1} ms",
        "a part of a VRF tree, 65,536 slots",
        one * 1e3
    );
    let whole = one * vrf::parts(vrf::DEPTH) as f64;
    println!(
        "{:<52} {:>9.1} minutes, or {:.1} on 32 threads",
        "so a whole tree, 2^32 slots",
        whole / 60.0,
        whole / 60.0 / 32.0
    );
    let tree = vrf::Tree::generate(&seed, vrf::PART + 2).ok_or("no tree")?;
    let start = Instant::now();
    let count = 20;
    for slot in 0..count {
        tree.proof(slot * 13_001).ok_or("no proof")?;
    }
    let proved = seconds(start) / count as f64;
    println!(
        "{:<52} {:>9.1} ms",
        "a proof, with its part made again",
        proved * 1e3
    );
    Ok(())
}
