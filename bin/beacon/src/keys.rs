// The public keys of the validators, which a start doesn't have to decompress again. Each
// start saves the points of the keys that it had to decompress, and the next one takes them
// from the disk.
//
// A saved point is taken only for a key that the state's registry has, and only if it lies on
// the curve and is compressed to that key's bytes. For given bytes only one point does that:
// the one that decompressing finds. Whether it is in G1 isn't checked again. The node saves
// only points that passed that check, and a key gets into the registry only with a deposit
// whose signature was checked with it, or with the state that the node started from. A file
// whose checksum is wrong counts as missing. So a damaged or old file can cost the time of
// decompressing again, but it can't bring a wrong key.

use crate::clock::milliseconds;
use crate::commands::decompress;
use crate::node::log;
use crate::threads::both;
use database::Database;
use table::Set;
use transition::{KeyBatch, Shared};
use types::{Pubkey, Validators};

/// With fewer saved keys than this, a thread checks them alone.
const FEWEST_SAVED: usize = 1 << 14;

/// The saved points of keys that the registry has, if they are right.
fn of_wanted(saved: &[(Pubkey, [u8; 96])], wanted: &Set<Pubkey>) -> KeyBatch {
    let mut kept = Vec::with_capacity(saved.len());
    for pair in saved {
        if wanted.contains(&pair.0) {
            kept.push(*pair);
        }
    }
    KeyBatch::of_saved(&kept)
}

/// Checks the saved points on up to `threads` threads.
fn check_saved(
    saved: &[(Pubkey, [u8; 96])],
    wanted: &Set<Pubkey>,
    threads: usize,
) -> Vec<KeyBatch> {
    let half = saved.len() / 2;
    let (Some(left), Some(right)) = (saved.get(..half), saved.get(half..)) else {
        return vec![of_wanted(saved, wanted)];
    };
    if threads < 2 || half < FEWEST_SAVED {
        return vec![of_wanted(saved, wanted)];
    }
    let (mut batches, more) = both(
        || check_saved(left, wanted, threads / 2),
        || check_saved(right, wanted, threads - threads / 2),
    );
    for batch in more {
        batches.push(batch);
    }
    batches
}

/// Has the public keys of the validators that are active at an epoch ready before the first
/// block: from the disk where it can, and else decompressed on several threads, and then
/// saved. With fewer than two threads, those that aren't on the disk are decompressed when
/// they are first used.
pub fn learn_keys(
    database: &mut Database,
    shared: &mut Shared,
    validators: &Validators,
    epoch: u64,
    threads: usize,
) {
    let start = milliseconds();
    let needed = shared.new_keys(validators, epoch);
    if needed.is_empty() {
        return;
    }
    // The file is read while the keys of the registry are gathered.
    let (saved, wanted) = both(
        || database.keys(),
        || {
            let mut wanted: Set<Pubkey> = Set::new();
            for pubkey in &needed {
                wanted.insert(*pubkey, ());
            }
            wanted
        },
    );
    let saved = match saved {
        Ok(saved) => saved,
        Err(reason) => {
            log(&format!("The saved public keys can't be read: {reason}"));
            Vec::new()
        }
    };
    let mut found = 0usize;
    for batch in &check_saved(&saved, &wanted, threads) {
        found = found.saturating_add(batch.len());
        shared.take_keys(batch);
    }
    drop(saved);
    drop(wanted);
    let mut made = 0usize;
    if threads >= 2 && found < needed.len() {
        let rest = shared.new_keys(validators, epoch);
        let mut points = Vec::new();
        for batch in &decompress(&rest, threads) {
            made = made.saturating_add(batch.len());
            shared.take_keys(batch);
            points.extend(batch.saved());
        }
        if let Err(reason) = database.save_keys(&points) {
            log(&format!(
                "The decompressed public keys can't be saved: {reason}"
            ));
        }
    }
    // So that no block has to look keys up by their bytes.
    let places = cores::find_places(shared, validators.pages(), threads);
    shared.take_places(places);
    if found > 0 || made > 0 {
        log(&format!(
            "Public keys: {found} from the disk and {made} decompressed, in {} ms",
            milliseconds().saturating_sub(start)
        ));
    }
}
