// `verify_batch_kept` gives what `verify_batch` gives, whichever hashes it keeps.

use bls::{Hashes, SecretKey, SignatureSet, verify_batch, verify_batch_kept};

fn key(number: u8) -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[0] = 1;
    bytes[31] = number;
    SecretKey::from_bytes(&bytes).unwrap()
}

/// A set of key `signer` and message `message`, with a wrong signature if `is_wrong`.
fn set(signer: u8, message: u8, is_wrong: bool) -> SignatureSet {
    let secret = key(signer);
    let signed = [message; 32];
    let mut other = signed;
    if is_wrong {
        other[1] ^= 1;
    }
    let signature = secret.sign(&other).to_bytes();
    SignatureSet::new(&[secret.public_key()], &signed, &signature).unwrap()
}

fn agree(hashes: &mut Hashes, sets: &[SignatureSet], expected: bool) {
    assert_eq!(verify_batch(sets), expected);
    assert_eq!(verify_batch_kept(sets, hashes), expected);
}

#[test]
fn kept_hashes_change_nothing() {
    let mut hashes = Hashes::new();
    agree(&mut hashes, &[], true);
    // Alone, the first time and once its hash is kept.
    for _ in 0..2 {
        agree(&mut hashes, &[set(1, 7, false)], true);
        agree(&mut hashes, &[set(2, 7, true)], false);
    }
    // Several with one message, and with several.
    let same: Vec<SignatureSet> = (1..6).map(|signer| set(signer, 7, false)).collect();
    agree(&mut hashes, &same, true);
    let mixed = [
        set(1, 7, false),
        set(2, 8, false),
        set(3, 7, false),
        set(4, 9, false),
    ];
    agree(&mut hashes, &mixed, true);
    let wrong = [set(1, 7, false), set(2, 8, true), set(3, 7, false)];
    agree(&mut hashes, &wrong, false);
    // Many more messages than places, in one batch and one after the other.
    let many: Vec<SignatureSet> = (0..40)
        .map(|message| set(message % 5 + 1, message, false))
        .collect();
    agree(&mut hashes, &many, true);
    for message in 0..40 {
        agree(&mut hashes, &[set(3, message, false)], true);
        agree(&mut hashes, &[set(3, 7, false)], true);
        agree(&mut hashes, &[set(4, message, true)], false);
    }
    agree(&mut hashes, &same, true);
    agree(&mut hashes, &wrong, false);
}
