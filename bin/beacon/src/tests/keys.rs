// The public keys of a start come from the disk the next time, and a file with wrong points
// in it, whose checksum is right, still leads to the right keys.

use crate::keys::learn_keys;
use bls::{PublicKey, SecretKey};
use database::Database;
use transition::Shared;
use types::{Aside, Tracked, Validator, Validators};

fn validators(count: u64) -> Vec<Validator> {
    let mut validators = Vec::new();
    for index in 0..count {
        let mut secret = [0; 32];
        secret[24..].copy_from_slice(&(index + 1).to_be_bytes());
        validators.push(Validator {
            pubkey: SecretKey::from_bytes(&secret)
                .unwrap()
                .public_key()
                .to_bytes(),
            withdrawal_credentials: [0; 32],
            effective_balance: 32_000_000_000,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            // One in five has left, and isn't needed.
            exit_epoch: if index % 5 == 4 { 3 } else { u64::MAX },
            withdrawable_epoch: u64::MAX,
            aside: Aside::default(),
        });
    }
    validators
}

/// Starts once with a new `Shared`, and gives it.
fn start(folder: &str, validators: &Validators, threads: usize) -> Shared {
    let mut database = Database::open(folder, [7; 32]).unwrap().database;
    let mut shared = Shared::new();
    learn_keys(&mut database, &mut shared, validators, 10, threads);
    shared
}

fn saved_count(folder: &str) -> usize {
    let mut database = Database::open(folder, [7; 32]).unwrap().database;
    database.keys().unwrap().len()
}

#[test]
fn keys_come_from_the_disk_and_are_checked() {
    let folder = std::env::temp_dir().join(format!("keys-{}", std::process::id()));
    let folder = folder.to_str().unwrap().to_string();
    let _ = std::fs::remove_dir_all(&folder);
    let mut all = validators(40);
    let list = Tracked::new(all[..30].to_vec());

    // The first start decompresses the active ones and saves them. With one thread it
    // leaves them for later, and saves nothing.
    let shared = start(&folder, &list, 1);
    assert_eq!(shared.new_keys(&list, 10).len(), 24);
    assert_eq!(saved_count(&folder), 0);
    start(&folder, &list, 4);
    assert_eq!(saved_count(&folder), 24);

    // The next one finds them all, also with one thread.
    let shared = start(&folder, &list, 1);
    assert!(shared.new_keys(&list, 10).is_empty());

    // Ten more validators: only theirs are decompressed and saved.
    let list = Tracked::new(all.clone());
    let shared = start(&folder, &list, 4);
    assert!(shared.new_keys(&list, 10).is_empty());
    assert_eq!(saved_count(&folder), 32);
    // It knows whose each of them is, and nothing of those that aren't active.
    for (index, validator) in all.iter().enumerate() {
        let known = shared.known_key_at(index, &validator.pubkey);
        assert_eq!(known.is_some(), index % 5 != 4, "{index}");
        assert_eq!(
            known.flatten().map(|key| key.to_bytes()),
            known.map(|_| validator.pubkey)
        );
    }

    // A file that someone wrote with the points of other keys, and a key that no validator
    // has. Its checksum is right, so only the points show that it is wrong.
    {
        let mut database = Database::open(&folder, [7; 32]).unwrap().database;
        let wrong = PublicKey::from_bytes(&all[1].pubkey)
            .unwrap()
            .to_coordinates();
        let stranger = PublicKey::from_bytes(&validators(41)[40].pubkey).unwrap();
        database
            .save_keys(&[
                (all[0].pubkey, wrong),
                (all[2].pubkey, [0; 96]),
                (stranger.to_bytes(), stranger.to_coordinates()),
            ])
            .unwrap();
    }
    // Damage that the checksum notices.
    for name in std::fs::read_dir(format!("{folder}/keys")).unwrap() {
        let path = name.unwrap().path();
        let mut bytes = std::fs::read(&path).unwrap();
        if bytes.len() > 2000 {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            std::fs::write(&path, bytes).unwrap();
            break;
        }
    }
    let mut shared = start(&folder, &list, 4);
    assert!(shared.new_keys(&list, 10).is_empty());
    // The stranger's point is saved, but isn't taken while no validator has the key.
    let stranger = validators(41)[40].clone();
    all.push(stranger.clone());
    assert_eq!(
        shared.new_keys(&Tracked::new(all.clone()), 10),
        [stranger.pubkey]
    );
    for validator in &all {
        assert_eq!(
            shared.key(&validator.pubkey),
            PublicKey::from_bytes(&validator.pubkey)
        );
    }
    std::fs::remove_dir_all(&folder).unwrap();
}
