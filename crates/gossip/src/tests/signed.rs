// Signatures of votes are checked together, and a wrong one is only that of its own vote.

use crate::signed::{Note, Signatures, Unsettled, which_are_signed};
use bls::{Hashes, SecretKey, SignatureSet};
use transition::PqCheck;
use types::PqSignature;
use xmss::Key;

/// How many votes there are. They have none to three signatures: some have one from before Izar,
/// some have those from after it, and some both.
const VOTES: usize = 23;

/// The signatures of each vote, all of them right or all of them wrong.
fn signatures(are_right: bool) -> Vec<Signatures> {
    let mut secret = [0; 32];
    secret[31] = 5;
    let secret = SecretKey::from_bytes(&secret).unwrap();
    let mut key = Key::generate(&[7; xmss::SEED], 6).unwrap();
    let mut all = Vec::new();
    for vote in 0..VOTES {
        let message = [vote as u8 + 1; 32];
        let signed = if are_right { message } else { [99; 32] };
        let mut signatures = Signatures {
            sets: Vec::new(),
            checks: Vec::new(),
        };
        if vote % 2 == 1 {
            let signature = secret.sign(&signed).to_bytes();
            let set = SignatureSet::with_key(secret.public_key(), &message, &signature);
            signatures.sets.push(set.unwrap());
        }
        for place in 0..vote % 3 {
            let mut padded = [0; xmss::MESSAGE];
            padded[..32].copy_from_slice(&signed);
            let leaf = (2 * vote + place) as u32;
            let signature = PqSignature::new(key.sign(leaf, &padded).unwrap());
            let check = PqCheck::new(&key.public_key(), &message, &signature);
            signatures.checks.push(check);
        }
        all.push(signatures);
    }
    all
}

#[test]
fn a_wrong_signature_is_that_of_its_vote() {
    let (right, other) = (signatures(true), signatures(false));
    let mut wrongs = vec![Vec::new(), (0..VOTES).collect(), vec![3, 4, 5, 22]];
    wrongs.extend((0..VOTES).map(|vote| vec![vote]));
    for wrong in wrongs {
        // One signature of each of these votes is wrong: its first one, its last, or all.
        for way in 0..3 {
            let mut votes = Vec::new();
            let mut expected = Vec::new();
            for vote in 0..VOTES {
                let mut sets = right[vote].sets.clone();
                let mut checks = right[vote].checks.clone();
                if wrong.contains(&vote) {
                    let (new_sets, new_checks) = (&other[vote].sets, &other[vote].checks);
                    if way == 2 {
                        (sets, checks) = (new_sets.clone(), new_checks.clone());
                    } else if way == 0 && !sets.is_empty() {
                        sets[0] = new_sets[0];
                    } else if way == 0 && !checks.is_empty() {
                        checks[0] = new_checks[0].clone();
                    } else if let (Some(check), Some(new)) = (checks.last_mut(), new_checks.last())
                    {
                        *check = new.clone();
                    } else if !sets.is_empty() {
                        sets[0] = new_sets[0];
                    }
                }
                // One without signatures has no wrong one.
                let is_wrong = wrong.contains(&vote) && sets.len() + checks.len() > 0;
                expected.push(!is_wrong);
                votes.push(Unsettled {
                    signatures: Signatures { sets, checks },
                    note: Note::Vote((0, 0)),
                    vote: None,
                });
            }
            let counts = if way == 0 {
                &[0, 1, 8, 9, VOTES][..]
            } else {
                &[VOTES]
            };
            for count in counts.iter().copied() {
                let found = which_are_signed(&votes[..count], &mut Hashes::new());
                assert_eq!(found, expected[..count], "{wrong:?}, {count}");
            }
        }
    }
}
