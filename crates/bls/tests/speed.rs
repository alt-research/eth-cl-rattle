// How long things take, on one core.
//
//     cargo test --release -p bls --test speed -- --ignored --nocapture

use bls::{
    Affine, Fp, Fr, G1Affine, PublicKey, SecretKey, Signature, SignatureSet, fast_aggregate_verify,
    hash_to_g2_affine, msm, verify, verify_batch,
};
use std::hint::black_box;
use std::time::Instant;

/// Prints the shortest of some runs.
fn time<T>(name: &str, runs: usize, f: impl Fn() -> T) {
    let mut best = f64::MAX;
    for _ in 0..runs {
        let start = Instant::now();
        black_box(f());
        best = best.min(start.elapsed().as_secs_f64());
    }
    println!("{name}: {:.1} us", best * 1e6);
}

fn secret(i: u64) -> SecretKey {
    let mut bytes = hashes::sha256(&i.to_be_bytes());
    bytes[0] &= 0x3f;
    SecretKey::from_bytes(&bytes).unwrap()
}

#[test]
#[ignore]
fn speed() {
    let message = [7u8; 32];
    let keys: Vec<PublicKey> = (0..512).map(|i| secret(i).public_key()).collect();
    let signatures: Vec<Signature> = (0..512).map(|i| secret(i).sign(&message)).collect();
    let one = signatures[0].to_bytes();
    let all = Signature::aggregate(&signatures).to_bytes();
    let key = keys[0].to_bytes();
    assert!(verify(&keys[0], &message, &one));
    assert!(fast_aggregate_verify(&keys, &message, &all));
    time("sign", 100, || secret(1).sign(&message));
    time("decode a key", 1000, || PublicKey::from_bytes(&key));
    time("decode a key, unchecked", 1000, || {
        Affine::<Fp>::from_bytes_unchecked(&key)
    });
    let many: Vec<[u8; 48]> = (0..16384u64)
        .map(|i| secret(i).public_key().to_bytes())
        .collect();
    for count in [512, 4096, 16384] {
        let name = format!("decode {count} keys at once, for each");
        let start = Instant::now();
        let decoded = black_box(PublicKey::from_bytes_all(&many[..count]));
        let each = start.elapsed().as_secs_f64() / count as f64;
        assert!(decoded.iter().all(Option::is_some));
        println!("{name}: {:.1} us", each * 1e6);
    }
    time("decode a signature", 1000, || Signature::from_bytes(&one));
    time("hash to G2", 1000, || hash_to_g2_affine(&message, b"tag"));
    time("verify", 200, || verify(&keys[0], &message, &one));
    time("add 512 keys", 200, || PublicKey::aggregate(&keys));
    time("fast_aggregate_verify, 512 keys", 200, || {
        fast_aggregate_verify(&keys, &message, &all)
    });
    for distinct in [64, 1] {
        let sets: Vec<SignatureSet> = (0..64)
            .map(|i| {
                let message = [(i % distinct) as u8; 32];
                let signature = secret(i).sign(&message).to_bytes();
                SignatureSet::new(&keys[i as usize..i as usize + 1], &message, &signature)
            })
            .collect::<Option<Vec<SignatureSet>>>()
            .unwrap();
        assert!(verify_batch(&sets));
        time(&format!("batch of 64, {distinct} messages"), 20, || {
            verify_batch(&sets)
        });
    }
    let points: Vec<G1Affine> = (0..4096).map(|i| *keys[i % 512].point()).collect();
    let scalars: Vec<Fr> = (0..4096u64)
        .map(|i| Fr::from_hash(&hashes::sha256(&i.to_be_bytes())))
        .collect();
    for count in [64, 128, 512, 4096] {
        time(&format!("msm of {count}"), 10, || {
            msm(&points[..count], &scalars[..count])
        });
    }
}
