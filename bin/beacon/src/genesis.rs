// The unsigned block and its inclusion proof are independent of history packs.
// The block is always named by its own root. An older anchor can therefore
// still verify it while the first history commitment is being saved.

use crate::backfill::kept_epochs;
use crate::clock::milliseconds;
use crate::files::{parse_block, parse_state, read_state};
use crate::network::Clock;
use crate::node::{FirstBlock, Settings, log};
use crate::trusted::check_network;
use database::{Database, sync_folder, write_whole};
use follow::genesis_block;
use ssz::merkle::depth_for;
use ssz::proof::{branch_of, is_valid_branch};
use store::{Kind, Name, Record};
use transition::{Shared, Step};
use types::{BeaconState, Fork, Root, SignedBeaconBlock, Spec, Ssz, encode};

/// Before Capella the final sibling is the root of the state-roots vector.
fn proves(s: &Spec, anchor: &BeaconState, root: &Root, branch: &[Root]) -> bool {
    let depth = depth_for(s.slots_per_historical_root);
    if let Some(batch) = anchor.historical_roots.get(0) {
        return is_valid_branch(root, branch, depth.saturating_add(1), 0, batch);
    }
    anchor
        .historical_summaries
        .get(0)
        .is_some_and(|summary| is_valid_branch(root, branch, depth, 0, &summary.block_summary_root))
}

fn direct(s: &Spec, state: &BeaconState) -> Option<Root> {
    if state.slot > s.slots_per_historical_root {
        return None;
    }
    state.block_roots.get(0).copied()
}

fn proof(folder: &str, s: &Spec, anchor: &BeaconState) -> Option<(Root, Vec<Root>)> {
    let bytes = read_small(&format!("{folder}/genesis.proof"))?;
    let (root, rest) = bytes.split_first_chunk::<32>()?;
    let (branch, tail) = rest.as_chunks::<32>();
    (tail.is_empty() && proves(s, anchor, root, branch)).then(|| (*root, branch.to_vec()))
}

// Bound reads even if an unrelated large file was copied into the folder.
fn read_small(path: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    const LIMIT: u64 = 1 << 20;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= LIMIT as usize).then_some(bytes)
}

fn ensure(path: &str, bytes: &[u8]) -> Result<(), String> {
    if read_small(path).as_deref() != Some(bytes) {
        write_whole(path, bytes)?;
    }
    Ok(())
}

/// Compare actual bytes before retiring any recovery source. The memory
/// cache is evidence of what to write, never evidence that it was written.
pub fn protect(folder: &str, s: &Spec, first: &FirstBlock) -> Result<(), String> {
    let record = Record::block(first.root, encode(s, &first.signed))
        .ok_or("the genesis block is too short")?;
    ensure(&format!("{folder}/genesis.pin"), &record.to_bytes())?;
    if !first.branch.is_empty() {
        let mut proof = first.root.to_vec();
        proof.extend_from_slice(first.branch.as_flattened());
        ensure(&format!("{folder}/genesis.proof"), &proof)?;
    }
    // A previous attempt may have renamed the file and then failed to
    // sync the directory. Matching bytes alone cannot clear that failure.
    sync_folder(folder)
}

/// A cache from processing the first window may belong to a losing fork.
pub fn prepare(s: &Spec, first: &mut FirstBlock, anchor: &BeaconState, cached: &[Root]) {
    if !first.branch.is_empty() {
        return;
    }
    if proves(s, anchor, &first.root, cached) {
        first.branch = cached.to_vec();
    } else if anchor.slot == s.slots_per_historical_root {
        // Recovery can advance an empty epoch boundary without going through
        // fork choice. The complete first window is still in this state.
        let mut branch = branch_of(&anchor.block_roots.to_vec(), depth_for(anchor.slot), 0);
        if anchor.historical_roots.get(0).is_some() {
            branch.push(anchor.state_roots.root(s));
        }
        if proves(s, anchor, &first.root, &branch) {
            first.branch = branch;
        }
    }
}

/// Do not accept a name or even a valid checksum in place of a genesis block.
fn checked(s: &Spec, bytes: &[u8], expected: Root) -> Option<FirstBlock> {
    let signed = SignedBeaconBlock::read(s, bytes).ok()?;
    let mut empty = SignedBeaconBlock::zero(s);
    empty.message.state_root = signed.message.state_root;
    if s.has(Fork::Gloas) {
        empty.message.body.signed_execution_payload_bid.message = signed
            .message
            .body
            .signed_execution_payload_bid
            .message
            .clone();
    }
    if encode(s, &empty) != bytes {
        return None;
    }
    let root = signed.message.root(s);
    if root != expected {
        return None;
    }
    Some(FirstBlock {
        root,
        signed,
        branch: Vec::new(),
        original: false,
    })
}

/// Start at the oldest root still in the anchor's ring, then follow only its
/// parents. A gap yields at most the missing parent's root, never an unrelated
/// block in an earlier slot. The slot must strictly decrease at every step.
fn ancestor(db: &Database, spec: &Spec, state: &BeaconState) -> Option<Root> {
    let window = spec.slots_per_historical_root;
    let mut slot = state.slot.saturating_sub(window);
    let mut root = *state.block_roots.get(slot.checked_rem(window)? as usize)?;
    if slot == 0 {
        return Some(root);
    }
    // Avoid walking the entire retained suffix of a pruned chain on each
    // restart when even its first history window is already gone.
    if slot > window
        && db.index().archived_before(0).is_none()
        && db.blocks_between(0, window).is_empty()
    {
        return None;
    }
    let steps = slot;
    for _ in 0..=steps {
        let Some(at) = db.slot_of_block(&root) else {
            return Some(root);
        };
        if at == 0 {
            return Some(root);
        }
        if at > slot {
            return None;
        }
        // A record checksum covers the supplied key, not the SSZ tree
        // root. A blinded record lacks the lists needed to derive it.
        // Such records can still contribute to a verified summary above.
        let bytes = db.block(&root).ok()??;
        let (rules, signed) = parse_block(spec, &bytes, "genesis ancestor").ok()?;
        if signed.message.slot != at || signed.message.root(&rules) != root {
            return None;
        }
        root = signed.message.parent_root;
        slot = at - 1;
    }
    None
}

fn from_state(
    settings: &Settings,
    anchor: &BeaconState,
    s: &Spec,
    state: &BeaconState,
) -> Option<FirstBlock> {
    check_network(settings.spec, state).ok()?;
    if state.genesis_time != anchor.genesis_time
        || state.genesis_validators_root != anchor.genesis_validators_root
    {
        return None;
    }
    let signed = genesis_block(s, state).ok()?;
    let root = signed.message.root(s);
    Some(FirstBlock {
        root,
        signed,
        branch: Vec::new(),
        original: false,
    })
}

/// On an older post-Capella network reconstruct the first vector from the
/// index. Empty slots repeat their predecessor. If a single block is absent,
/// its successor still names it. Only a match to the saved summary counts.
fn from_index(db: &Database, s: &Spec, anchor: &BeaconState, root: Root) -> Option<Vec<Root>> {
    if anchor.historical_roots.get(0).is_some() || anchor.historical_summaries.get(0).is_none() {
        return None;
    }
    let window = s.slots_per_historical_root;
    let depth = depth_for(window);
    // Include the successor as a witness for the last slot. The slice
    // ending at window is exclusive, so the successor itself is never a leaf.
    let places = db.blocks_between(1, window);
    let mut roots = vec![root; window as usize];
    let mut previous = root;
    let mut next = 1;
    for place in &places {
        roots.get_mut(next..place.slot as usize)?.fill(previous);
        previous = place.root;
        next = place.slot as usize;
    }
    roots.get_mut(next..)?.fill(previous);
    let branch = branch_of(&roots, depth, 0);
    if proves(s, anchor, &root, &branch) {
        return Some(branch);
    }
    // Restrict repairs to holes. Do not guess a root from a file name.
    let mut last = 0;
    for place in &places {
        if place.slot.saturating_sub(last) > 1 {
            let bytes = db.block_or_blinded(&place.root).ok()??;
            let (_, parent) = store::block_place(&bytes)?;
            *roots.get_mut(place.slot.checked_sub(1)? as usize)? = parent;
        }
        last = place.slot;
    }
    let branch = branch_of(&roots, depth, 0);
    proves(s, anchor, &root, &branch).then_some(branch)
}

/// An old pre-Capella archive also needs state roots for missed slots.
/// Rebuild just the first window, as in archive recovery, and verify the result.
fn replay(db: &Database, s: &Spec, state: &BeaconState, root: Root) -> Option<Vec<Root>> {
    let mut state = state.clone();
    let mut shared = Shared::new();
    let mut rules = s.clone();
    rules.checks_signatures = false;
    let mut previous = root;
    for place in db.blocks_between(1, s.slots_per_historical_root.saturating_sub(1)) {
        let bytes = db.block(&place.root).ok()??;
        let (at, signed) = parse_block(s, &bytes, "first history window").ok()?;
        if signed.message.slot != place.slot
            || signed.message.parent_root != previous
            || signed.message.root(&at) != place.root
        {
            continue;
        }
        let mut step = Step::new(&rules, &mut state, &mut shared);
        step.apply(&signed).ok()?;
        rules = step.s.clone();
        previous = place.root;
    }
    Step::new(&rules, &mut state, &mut shared)
        .process_slots(s.slots_per_historical_root)
        .ok()?;
    Some(shared.genesis_branch)
}

/// A direct root or a proof lets even a pruned node check the pin. Try the
/// first window before walking a potentially long legacy archive. The first
/// child's parent here is only a candidate for a proof, never a trust anchor.
fn origin(
    db: &Database,
    s: &Spec,
    anchor: &BeaconState,
    folder: &str,
) -> Option<(Root, Vec<Root>)> {
    if let Some(root) = direct(s, anchor) {
        return Some((root, Vec::new()));
    }
    if let Some(found) = proof(folder, s, anchor) {
        return Some(found);
    }
    if anchor.historical_roots.get(0).is_none() {
        let places = db.blocks_between(0, s.slots_per_historical_root.saturating_sub(1));
        if let Some(first) = places.first() {
            let likely = if first.slot == 0 {
                Some(first.root)
            } else {
                db.block_or_blinded(&first.root)
                    .ok()
                    .flatten()
                    .and_then(|b| store::block_place(&b))
                    .map(|(_, parent)| parent)
            };
            if let Some(root) = likely
                && let Some(branch) = from_index(db, s, anchor, root)
            {
                return Some((root, branch));
            }
        }
    }
    None
}

/// Try the archive and the external file independently. Neither a
/// slot-zero filename nor the validators root alone identifies the block.
fn initial(
    settings: &Settings,
    db: &Database,
    anchor: &BeaconState,
    file: Option<&str>,
    expected: Option<Root>,
) -> Option<FirstBlock> {
    let saved = match expected {
        Some(root) => Some(Name::of_block(Kind::State, 0, root)),
        None => db
            .index()
            .archived_before(0)
            .filter(|name| name.kind == Kind::State),
    };
    let check = |(s, state): (Spec, BeaconState)| {
        let mut block = from_state(settings, anchor, &s, &state)?;
        if let Some(root) = expected {
            return (block.root == root).then_some(block);
        }
        // Pre-Capella history commits to both vectors. Verify this batch
        // independently of every block in later windows.
        let branch = replay(db, &s, &state, block.root)?;
        if !proves(&s, anchor, &block.root, &branch) {
            return None;
        }
        block.branch = branch;
        Some(block)
    };
    saved
        .and_then(|name| db.files().read(&name).ok().flatten())
        .and_then(|record| {
            parse_state(
                settings.spec,
                &record.content,
                "saved genesis",
                settings.threads,
            )
            .ok()
        })
        .and_then(check)
        .or_else(|| check(read_state(settings.spec, file?, settings.threads).ok()?))
}

/// Earlier builds named the record by the first historical commitment.
/// That key only selects a decoder. Both forms must yield the independently
/// verified block root.
fn pinned(folder: &str, s: &Spec, anchor: &BeaconState, root: Root) -> Option<FirstBlock> {
    let bytes = read_small(&format!("{folder}/genesis.pin"))?;
    let legacy = anchor.historical_roots.get(0).copied().or_else(|| {
        anchor
            .historical_summaries
            .get(0)
            .map(|summary| summary.block_summary_root)
    });
    let name = Name::of_block(Kind::Block, 0, root);
    let record = Record::read(&name, bytes.clone())
        .ok()
        .or_else(|| Record::read(&Name::of_block(Kind::Block, 0, legacy?), bytes).ok())?;
    checked(s, &record.content, root)
}

fn candidate(
    settings: &Settings,
    db: &Database,
    anchor: &BeaconState,
    file: Option<&str>,
    s: &Spec,
) -> Option<FirstBlock> {
    let (root, branch) = if let Some(found) = origin(db, s, anchor, settings.folder) {
        found
    } else {
        if anchor.historical_roots.get(0).is_some()
            && let Some(first) = initial(settings, db, anchor, file, None)
        {
            return Some(first);
        }
        let root = ancestor(db, s, anchor)?;
        (root, from_index(db, s, anchor, root).unwrap_or_default())
    };
    let mut first = pinned(settings.folder, s, anchor, root)
        .or_else(|| {
            let name = Name::of_block(Kind::Block, 0, root);
            let record = db.files().read(&name).ok()??;
            checked(s, &record.content, root)
        })
        .or_else(|| initial(settings, db, anchor, file, Some(root)))?;
    first.branch = branch;
    prepare(s, &mut first, anchor, &[]);
    Some(first)
}

/// Called before replay can prune a legacy folder's only copy of the state.
/// Do not expose an unverified file as finalized just because it was indexed.
pub fn restore(
    settings: &Settings,
    db: &mut Database,
    state: &BeaconState,
    file: Option<&str>,
) -> Option<FirstBlock> {
    let spec = settings.spec;
    let s = spec.at(spec.fork_at(0));
    // A node can be offline for longer than the retention window. Use the
    // same clock as pruning, even before replay has advanced fork choice.
    let clock = Clock {
        spec: spec.clone(),
        genesis_time: state.genesis_time,
        genesis_validators_root: state.genesis_validators_root,
    };
    let epoch = clock.epoch(milliseconds());
    let keep = db.index().has_archive() || epoch <= kept_epochs(spec, epoch);
    let first = candidate(settings, db, state, file, &s);
    let mut remove = Vec::new();
    let mut stored = false;
    for place in db.blocks_between(0, 0) {
        if let Some(block) = &first
            && block.root == place.root
            && let Ok(Some(bytes)) = db.block(&place.root)
            && encode(&s, &block.signed) == bytes
        {
            stored = true;
        } else {
            remove.push(Name::of_block(Kind::Block, 0, place.root));
        }
    }
    if !remove.is_empty() {
        db.forget(&remove);
    }
    let block = first.as_ref()?;
    if keep
        && !stored
        && let Some(record) = Record::block(block.root, encode(&s, &block.signed))
        && let Err(reason) = db.save(&[record])
    {
        log(&format!("Couldn't restore the genesis block: {reason}"));
    }
    if let Err(reason) = protect(settings.folder, &s, block) {
        log(&format!("Couldn't save the genesis block: {reason}"));
    }
    first
}
