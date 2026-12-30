// The genesis block is unsigned. Keep a checked copy outside the history packs so
// pruning the first window does not make the API depend on when the node started.

use crate::backfill::kept_epochs;
use crate::clock::milliseconds;
use crate::files::{parse_state, read, read_state};
use crate::network::Clock;
use crate::node::{FirstBlock, Settings, log};
use crate::trusted::check_network;
use database::{Database, write_whole};
use follow::genesis_block;
use store::{Kind, Name, Record};
use types::{BeaconState, Fork, Root, SignedBeaconBlock, Spec, Ssz, encode};

/// The first historical commitment is permanent. It includes the genesis root,
/// even on a network that reached Capella after its first window.
fn history(state: &BeaconState) -> Option<Root> {
    state.historical_roots.get(0).copied().or_else(|| {
        state
            .historical_summaries
            .get(0)
            .map(|summary| summary.block_summary_root)
    })
}

/// A standalone, checksummed record keyed by the first historical commitment.
/// Before the first window closes the anchor itself knows the genesis root.
pub struct Pin {
    path: String,
    record: Record,
}

impl Pin {
    pub fn save(&self) -> Result<(), String> {
        write_whole(&self.path, &self.record.to_bytes())
    }
}

fn path(folder: &str) -> String {
    format!("{folder}/genesis.pin")
}

pub fn pin(
    folder: &str,
    s: &Spec,
    first: &mut FirstBlock,
    state: &BeaconState,
) -> Result<Option<Pin>, String> {
    let key = history(state).unwrap_or(first.root);
    if first.pinned == Some(key) {
        return Ok(None);
    }
    let record =
        Record::block(key, encode(s, &first.signed)).ok_or("the genesis block is too short")?;
    first.pinned = Some(key);
    Ok(Some(Pin {
        path: path(folder),
        record,
    }))
}

/// Do not accept a name or even a valid checksum in place of a genesis block.
fn checked(s: &Spec, bytes: &[u8], expected: Option<Root>) -> Option<FirstBlock> {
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
    if expected.is_some_and(|known| root != known) {
        return None;
    }
    Some(FirstBlock {
        root,
        signed,
        pinned: None,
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
        let bytes = db.block_or_blinded(&root).ok()??;
        let (found, parent) = store::block_place(&bytes)?;
        if found != at {
            return None;
        }
        root = parent;
        slot = at - 1;
    }
    None
}

fn from_state(
    settings: &Settings,
    anchor: &BeaconState,
    s: &Spec,
    state: &BeaconState,
    root: Root,
) -> Option<FirstBlock> {
    check_network(settings.spec, state).ok()?;
    if state.genesis_time != anchor.genesis_time
        || state.genesis_validators_root != anchor.genesis_validators_root
    {
        return None;
    }
    let signed = genesis_block(s, state).ok()?;
    if signed.message.root(s) != root {
        return None;
    }
    Some(FirstBlock {
        root,
        signed,
        pinned: None,
        original: false,
    })
}

fn candidate(
    settings: &Settings,
    db: &Database,
    anchor: &BeaconState,
    file: Option<&str>,
    s: &Spec,
) -> Option<FirstBlock> {
    let direct = (anchor.slot <= s.slots_per_historical_root)
        .then(|| anchor.block_roots.get(0).copied())
        .flatten();
    if let Some(key) = history(anchor).or(direct)
        && let Ok(bytes) = read(&path(settings.folder))
        && let Ok(record) = Record::read(&Name::of_block(Kind::Block, 0, key), bytes)
        && let Some(mut first) = checked(s, &record.content, direct)
    {
        first.pinned = Some(key);
        return Some(first);
    }
    let root = ancestor(db, s, anchor)?;
    if let Some(bytes) = db.block(&root).ok().flatten()
        && let Some(first) = checked(s, &bytes, Some(root))
    {
        return Some(first);
    }
    let name = Name::of_block(Kind::State, 0, root);
    if let Ok(Some(record)) = db.files().read(&name)
        && let Ok((rules, state)) = parse_state(
            settings.spec,
            &record.content,
            "saved genesis",
            settings.threads,
        )
        && let Some(first) = from_state(settings, anchor, &rules, &state, root)
    {
        return Some(first);
    }
    let file = file?;
    let (rules, state) = read_state(settings.spec, file, settings.threads).ok()?;
    from_state(settings, anchor, &rules, &state, root)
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
    let mut first = candidate(settings, db, state, file, &s);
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
    let block = first.as_mut()?;
    if let Err(reason) = save(settings, db, state, &s, block, keep && !stored) {
        log(&format!("Couldn't save the genesis block: {reason}"));
    }
    first
}

fn save(
    settings: &Settings,
    db: &mut Database,
    state: &BeaconState,
    s: &Spec,
    first: &mut FirstBlock,
    missing: bool,
) -> Result<(), String> {
    if let Some(pin) = pin(settings.folder, s, first, state)?
        && let Err(reason) = pin.save()
    {
        first.pinned = None;
        return Err(reason);
    }
    if missing {
        let record = Record::block(first.root, encode(s, &first.signed))
            .ok_or("the genesis block is too short")?;
        db.save(&[record])?;
    }
    Ok(())
}
