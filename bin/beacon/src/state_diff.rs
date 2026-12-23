// How a state differs from an older one, in few bytes, for the archive of old states.
//
// Most of a state's bytes are its registry: the validators, their balances, their
// participation and their inactivity scores. Each epoch changes almost every balance a
// little, and few validators. So the balances go as the differences of the numbers, the
// validators only where they changed, and the bytes of participation as their XOR. All other
// fields are encoded without the registry, and given as the parts of the older encoding that
// they copy, and the bytes in between. Lists in them that grow or move, such as the
// window of the payload timeliness committees, only shift what comes after them. All of
// that is compressed with Snappy.
//
// This learns from Lighthouse, whose archive keeps states as such diffs between layers of a
// hierarchy, with the balances apart and a binary diff of the rest. Its own code is written
// anew, and differs: one layer, and a delta of its own instead of xdelta3.

use table::Table;
use types::{BeaconState, Fork, Spec, Ssz, Tracked, Validator, encode};

/// The first byte of a diff, for this version of the format.
const VERSION: u8 = 1;

/// The parts of the older encoding that the rest can copy have this many bytes, or more.
const PIECE: usize = 64;

/// The most bytes that the parts of a diff may come to, as Snappy's length can say.
const MOST: usize = u32::MAX as usize;

/// A factor of the rolling hash, which is odd.
const FACTOR: u64 = 0x100_0000_01b3;

/// The bytes of a validator in SSZ.
const VALIDATOR: usize = 121;

fn put_number(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Reads what `put_number` wrote.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn number(&mut self) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = *self.bytes.get(self.at)?;
            self.at = self.at.checked_add(1)?;
            if shift > 63 || (shift == 63 && byte > 1) {
                return None;
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Some(value);
            }
            shift = shift.saturating_add(7);
        }
    }

    fn size(&mut self) -> Option<usize> {
        usize::try_from(self.number()?).ok()
    }

    fn take(&mut self, count: usize) -> Option<&[u8]> {
        let end = self.at.checked_add(count)?;
        let bytes = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(bytes)
    }

    fn is_done(&self) -> bool {
        self.at == self.bytes.len()
    }
}

/// A difference of numbers, as a small number: 0, -1, 1, -2, 2 and so on. Any two numbers
/// have one.
fn zigzag(old: u64, new: u64) -> u64 {
    let change = new.wrapping_sub(old) as i64;
    (change.wrapping_shl(1) ^ (change >> 63)) as u64
}

fn unzigzag(old: u64, small: u64) -> u64 {
    let change = (small >> 1) ^ (small & 1).wrapping_neg();
    old.wrapping_add(change)
}

fn put_numbers(out: &mut Vec<u8>, old: &[u64], new: &[u64]) {
    put_number(out, new.len() as u64);
    for (i, value) in new.iter().enumerate() {
        put_number(out, zigzag(old.get(i).copied().unwrap_or(0), *value));
    }
}

fn read_numbers(reader: &mut Reader, old: &[u64]) -> Option<Vec<u64>> {
    let count = reader.size()?;
    // Each number takes at least one byte.
    if count > reader.bytes.len() {
        return None;
    }
    let mut new = Vec::with_capacity(count);
    for i in 0..count {
        new.push(unzigzag(old.get(i).copied().unwrap_or(0), reader.number()?));
    }
    Some(new)
}

fn put_flags(out: &mut Vec<u8>, old: &[u8], new: &[u8]) {
    put_number(out, new.len() as u64);
    for (i, flags) in new.iter().enumerate() {
        out.push(flags ^ old.get(i).copied().unwrap_or(0));
    }
}

fn read_flags(reader: &mut Reader, old: &[u8]) -> Option<Vec<u8>> {
    let count = reader.size()?;
    let changes = reader.take(count)?;
    let mut new = Vec::with_capacity(count);
    for (i, change) in changes.iter().enumerate() {
        new.push(change ^ old.get(i).copied().unwrap_or(0));
    }
    Some(new)
}

/// The validators that are new or changed, each after how many stayed the same, and then
/// how many stay the same after the last.
fn put_validators(out: &mut Vec<u8>, s: &Spec, old: &BeaconState, new: &BeaconState) {
    put_number(out, new.validators.len() as u64);
    let mut same = 0u64;
    let mut i = 0usize;
    for page in new.validators.pages() {
        for validator in page.iter() {
            if old.validators.get(i) == Some(validator) {
                same = same.saturating_add(1);
            } else {
                put_number(out, same);
                same = 0;
                out.extend_from_slice(&encode(s, validator));
            }
            i = i.saturating_add(1);
        }
    }
    put_number(out, same);
}

fn read_validators(reader: &mut Reader, s: &Spec, old: &BeaconState) -> Option<Vec<Validator>> {
    let count = reader.size()?;
    if count > reader.bytes.len() {
        return None;
    }
    let mut new = Vec::with_capacity(count);
    loop {
        let same = reader.size()?;
        if same > count.saturating_sub(new.len()) {
            return None;
        }
        for _ in 0..same {
            new.push(old.validators.get(new.len())?.clone());
        }
        if new.len() == count {
            return Some(new);
        }
        new.push(Validator::read(s, reader.take(VALIDATOR)?).ok()?);
    }
}

/// A hash of `PIECE` bytes from `at` on, which `roll` moves by one byte.
fn hash_at(bytes: &[u8], at: usize) -> Option<u64> {
    let piece = bytes.get(at..at.checked_add(PIECE)?)?;
    let mut hash = 0u64;
    for byte in piece {
        hash = hash.wrapping_mul(FACTOR).wrapping_add(u64::from(*byte));
    }
    Some(hash)
}

/// The factor of the byte that leaves the window.
fn top_factor() -> u64 {
    let mut top = 1u64;
    for _ in 1..PIECE {
        top = top.wrapping_mul(FACTOR);
    }
    top
}

/// How many bytes from `old_at` and `new_at` on are the same.
fn same_from(old: &[u8], old_at: usize, new: &[u8], new_at: usize) -> usize {
    let (Some(old), Some(new)) = (old.get(old_at..), new.get(new_at..)) else {
        return 0;
    };
    let mut count = 0usize;
    for (a, b) in old.iter().zip(new.iter()) {
        if a != b {
            break;
        }
        count = count.saturating_add(1);
    }
    count
}

/// `new` as copies from `old` and bytes in between: for each copy, how many bytes come
/// before it, those bytes, where in `old` it begins, and how long it is. The bytes after the
/// last copy end it.
fn put_delta(out: &mut Vec<u8>, old: &[u8], new: &[u8]) {
    let mut pieces: Table<u64, usize> = Table::new();
    let mut at = 0usize;
    while let Some(hash) = hash_at(old, at) {
        if !pieces.contains(&hash) {
            pieces.insert(hash, at);
        }
        at = at.saturating_add(PIECE);
    }
    let top = top_factor();
    put_number(out, new.len() as u64);
    // The bytes from `written` on aren't in the delta yet.
    let mut written = 0usize;
    let mut at = 0usize;
    // Where the last copy ended in `old`, where the next is likely to begin.
    let mut next_old = 0usize;
    let mut hash = hash_at(new, 0);
    while let Some(current) = hash {
        let mut found = None;
        if at.saturating_sub(written) == 0 && same_from(old, next_old, new, at) >= PIECE {
            found = Some(next_old);
        } else if let Some(place) = pieces.get(&current)
            && same_from(old, *place, new, at) >= PIECE
        {
            found = Some(*place);
        }
        if let Some(place) = found {
            let size = same_from(old, place, new, at);
            let between = new.get(written..at).unwrap_or(&[]);
            put_number(out, between.len() as u64);
            out.extend_from_slice(between);
            put_number(out, place as u64);
            put_number(out, size as u64);
            at = at.saturating_add(size);
            written = at;
            next_old = place.saturating_add(size);
            hash = hash_at(new, at);
            continue;
        }
        // The window moves on by one byte.
        let (Some(leaving), Some(coming)) = (new.get(at), new.get(at.saturating_add(PIECE))) else {
            break;
        };
        let rest = current.wrapping_sub(u64::from(*leaving).wrapping_mul(top));
        hash = Some(rest.wrapping_mul(FACTOR).wrapping_add(u64::from(*coming)));
        at = at.saturating_add(1);
    }
    out.extend_from_slice(new.get(written..).unwrap_or(&[]));
}

fn read_delta(reader: &mut Reader, old: &[u8]) -> Option<Vec<u8>> {
    let size = reader.size()?;
    let mut new: Vec<u8> = Vec::new();
    loop {
        let left = size.checked_sub(new.len())?;
        // What remains is the end, or else a copy follows.
        if reader.bytes.len().checked_sub(reader.at)? == left {
            new.extend_from_slice(reader.take(left)?);
            return Some(new);
        }
        let between = reader.size()?;
        new.extend_from_slice(reader.take(between)?);
        let place = reader.size()?;
        let count = reader.size()?;
        if count == 0 || count > size.checked_sub(new.len())? {
            return None;
        }
        new.extend_from_slice(old.get(place..place.checked_add(count)?)?);
    }
}

/// A state without its registry, which the delta is of.
fn rest(s: &Spec, state: &BeaconState) -> Vec<u8> {
    let mut rest = state.clone();
    rest.validators = Tracked::new(Vec::new());
    rest.balances = Tracked::new(Vec::new());
    rest.inactivity_scores = Tracked::new(Vec::new());
    rest.previous_epoch_participation = Tracked::new(Vec::new());
    rest.current_epoch_participation = Tracked::new(Vec::new());
    encode(s, &rest)
}

/// How `new` differs from `old`. Each comes with the rules of its own fork. `None` if it
/// would be too large for Snappy.
pub fn diff(old_s: &Spec, old: &BeaconState, s: &Spec, new: &BeaconState) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    put_validators(&mut body, s, old, new);
    put_numbers(&mut body, &old.balances.to_vec(), &new.balances.to_vec());
    put_numbers(
        &mut body,
        &old.inactivity_scores.to_vec(),
        &new.inactivity_scores.to_vec(),
    );
    put_flags(
        &mut body,
        &old.previous_epoch_participation.to_vec(),
        &new.previous_epoch_participation.to_vec(),
    );
    put_flags(
        &mut body,
        &old.current_epoch_participation.to_vec(),
        &new.current_epoch_participation.to_vec(),
    );
    put_delta(&mut body, &rest(old_s, old), &rest(s, new));
    if body.len() > MOST {
        return None;
    }
    let mut diff = vec![VERSION];
    diff.extend(snappy::compress(&body));
    Some(diff)
}

/// The slot of a state, which comes after the time of the genesis and the root of its
/// validators in any fork.
fn slot_of(ssz: &[u8]) -> Option<u64> {
    let (slot, _) = ssz.get(40..)?.split_first_chunk::<8>()?;
    Some(u64::from_le_bytes(*slot))
}

/// The state that a diff leads to from `old`, and the rules of its fork. `spec` has those of
/// the network. `None` if the diff is broken, or not of this version.
pub fn apply(
    spec: &Spec,
    old_s: &Spec,
    old: &BeaconState,
    diff: &[u8],
) -> Option<(Spec, BeaconState)> {
    let (version, compressed) = diff.split_first()?;
    if *version != VERSION {
        return None;
    }
    let body = snappy::decompress(compressed, MOST).ok()?;
    let mut reader = Reader {
        bytes: &body,
        at: 0,
    };
    let validators = read_validators(&mut reader, old_s, old)?;
    let balances = read_numbers(&mut reader, &old.balances.to_vec())?;
    let inactivity = read_numbers(&mut reader, &old.inactivity_scores.to_vec())?;
    let previous = read_flags(&mut reader, &old.previous_epoch_participation.to_vec())?;
    let current = read_flags(&mut reader, &old.current_epoch_participation.to_vec())?;
    let rest = read_delta(&mut reader, &rest(old_s, old))?;
    if !reader.is_done() {
        return None;
    }
    let epoch = slot_of(&rest)?.checked_div(spec.slots_per_epoch)?;
    let s = spec.at(spec.fork_at(epoch));
    let mut state = BeaconState::read(&s, &rest).ok()?;
    state.validators = Tracked::new(validators);
    state.balances = Tracked::new(balances);
    state.inactivity_scores = Tracked::new(inactivity);
    if s.has(Fork::Altair) {
        state.previous_epoch_participation = Tracked::new(previous);
        state.current_epoch_participation = Tracked::new(current);
    }
    Some((s, state))
}
