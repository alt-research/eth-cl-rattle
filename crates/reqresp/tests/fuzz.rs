// Broken requests and answers. Each run takes good bytes of any kind, damages them, and
// reads them whole and in random pieces, with the same result. Nothing may panic or take
// long, and what is still read has to be the same after it is written again.
//
//     ROUNDS=1000000 SEED=1 cargo test --release -p reqresp --test fuzz -- --nocapture

mod common;

use common::{GENESIS_ROOT, Noise, answer, network, read_answer, read_request, request};
use reqresp::{Chunk, Code, PROTOCOLS, write_answer, write_error, write_request};
use std::time::{Duration, Instant};
use types::FORKS;

fn setting(name: &str, usual: u64) -> u64 {
    match std::env::var(name) {
        Ok(text) => text.parse().unwrap(),
        Err(_) => usual,
    }
}

/// Damages some bytes in one of the ways of `tools/fuzz.sh`, or not at all.
fn damage(bytes: &mut Vec<u8>, noise: &mut Noise) {
    let count = noise.below(4);
    for _ in 0..count {
        if bytes.is_empty() {
            return;
        }
        let at = noise.below(bytes.len());
        match noise.below(6) {
            0 => bytes[at] ^= 1 << noise.below(8),
            1 => bytes[at] = noise.next() as u8,
            // The first bytes matter the most.
            2 => {
                let at = noise.below(bytes.len().min(24));
                bytes[at] = [0, 1, 0x7f, 0x80, 0xfe, 0xff][noise.below(6)];
            }
            3 => {
                let end = (at + 1 + noise.below(40)).min(bytes.len());
                let piece = bytes[at..end].to_vec();
                let to = noise.below(bytes.len());
                bytes.splice(to..to, piece);
            }
            4 => {
                let end = (at + 1 + noise.below(40)).min(bytes.len());
                bytes.drain(at..end);
            }
            _ => bytes.truncate(at),
        }
    }
}

#[test]
fn broken_messages() {
    let rounds = setting("ROUNDS", 20_000);
    let seed = setting("SEED", 1);
    let mut noise = Noise(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let (mut good, mut refused, mut slowest) = (0u64, 0u64, Duration::ZERO);
    for _ in 0..rounds {
        let s = network(FORKS[noise.below(FORKS.len())]);
        let protocol = PROTOCOLS[noise.below(PROTOCOLS.len())];
        let most = [0, 2, 100][noise.below(3)];
        let asked = request(&s, protocol, most, &mut noise);
        let piece = [1, 10, 1000][noise.below(3)];
        if noise.below(2) == 0 {
            let mut bytes = write_request(&s, &asked);
            damage(&mut bytes, &mut noise);
            let start = Instant::now();
            let whole = read_request(&s, protocol, &bytes, || usize::MAX);
            slowest = slowest.max(start.elapsed());
            let pieces = read_request(&s, protocol, &bytes, || 1 + noise.below(piece));
            assert!(whole == pieces, "{protocol:?} {bytes:02x?}");
            if let Ok(read) = whole {
                let again = write_request(&s, &read);
                assert!(read_request(&s, protocol, &again, || usize::MAX) == Ok(read));
                good += 1;
            } else {
                refused += 1;
            }
            continue;
        }
        let mut bytes = Vec::new();
        for _ in 0..noise.below(4) {
            let fork = FORKS[noise.below(FORKS.len())];
            if let Some(sent) = answer(&s, protocol, fork, &mut noise) {
                bytes.extend(write_answer(&s, GENESIS_ROOT, &sent));
            }
        }
        if noise.below(4) == 0 {
            bytes.extend(write_error(Code::Other(noise.next() as u8), b"some text"));
        }
        damage(&mut bytes, &mut noise);
        let start = Instant::now();
        let (chunks, fault) = read_answer(&s, &asked, &bytes, || usize::MAX);
        slowest = slowest.max(start.elapsed());
        let pieces = read_answer(&s, &asked, &bytes, || 1 + noise.below(piece));
        assert!((&chunks, fault) == (&pieces.0, pieces.1), "{protocol:?}");
        assert!(chunks.len() as u64 <= asked.most_chunks(&s) + 1);
        for chunk in &chunks {
            if let Chunk::Data(fork, data) = chunk {
                let mut ssz = Vec::new();
                data.write(&s.at(*fork), &mut ssz);
                let again = reqresp::Answer::read(&s.at(*fork), protocol, &ssz);
                assert!(again.is_ok_and(|again| again == *data));
            }
        }
        match fault {
            None => good += 1,
            Some(_) => refused += 1,
        }
    }
    println!("seed {seed}: {rounds} runs, {good} read, {refused} refused, slowest {slowest:?}");
    assert!(good > 0 && refused > 0);
    assert!(slowest < Duration::from_secs(1), "{slowest:?}");
}
