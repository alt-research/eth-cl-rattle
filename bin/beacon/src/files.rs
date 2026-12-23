// Reading states and blocks, whose fork has to be found out first.

use std::fs;
use transition::check_state;
use types::{BeaconState, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz};

/// The most bytes that a compressed file may have once it's unpacked.
const LIMIT: usize = 1 << 31;

pub fn read(path: &str) -> Result<Vec<u8>, String> {
    let bytes = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    if !path.ends_with("_snappy") {
        return Ok(bytes);
    }
    snappy::decompress(&bytes, LIMIT).map_err(|error| format!("{path}: {error:?}"))
}

pub fn write(path: &str, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|error| format!("{path}: {error}"))
}

/// The slot of a state, which comes after the time and the root of the genesis.
fn slot_of_state(bytes: &[u8]) -> Option<u64> {
    let (slot, _) = bytes.get(8 + 32..)?.split_first_chunk::<8>()?;
    Some(u64::from_le_bytes(*slot))
}

/// Reads something of a slot. `name` is for the error.
fn parse_at<T: Ssz>(
    spec: &Spec,
    bytes: &[u8],
    slot: Option<u64>,
    name: &str,
) -> Result<(Spec, T), String> {
    let slot = slot.ok_or_else(|| format!("{name} is too short"))?;
    // `config` refuses a file with empty epochs.
    let epoch = slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
    let s = spec.at(spec.fork_at(epoch));
    let value = T::read(&s, bytes)
        .map_err(|fault| format!("{name} isn't of {}: {}", s.fork.name(), fault.name()))?;
    Ok((s, value))
}

/// A state, and the rules of its fork. With more than one thread, the trees of its lists are
/// made on them at once, so that its root is quick. With one, that waits until the root is
/// first taken.
pub fn parse_state(
    spec: &Spec,
    bytes: &[u8],
    name: &str,
    threads: usize,
) -> Result<(Spec, BeaconState), String> {
    let (s, mut state) = parse_at(spec, bytes, slot_of_state(bytes), name)?;
    check_state(&s, &state).map_err(|invalid| format!("{name}: {}", invalid.0))?;
    if threads >= 2 {
        cores::refresh_state(&s, &mut state, threads);
    }
    Ok((s, state))
}

/// A signed block, and the rules of its fork.
pub fn parse_block(
    spec: &Spec,
    bytes: &[u8],
    name: &str,
) -> Result<(Spec, SignedBeaconBlock), String> {
    let slot = store::block_place(bytes).map(|(slot, _)| slot);
    parse_at(spec, bytes, slot, name)
}

/// The signed envelope of a payload, whose slot is that of its block.
pub fn parse_envelope(
    s: &Spec,
    bytes: &[u8],
    name: &str,
) -> Result<SignedExecutionPayloadEnvelope, String> {
    SignedExecutionPayloadEnvelope::read(s, bytes)
        .map_err(|fault| format!("{name} isn't of {}: {}", s.fork.name(), fault.name()))
}

pub fn read_state(spec: &Spec, path: &str, threads: usize) -> Result<(Spec, BeaconState), String> {
    parse_state(spec, &read(path)?, path, threads)
}

pub fn read_block(spec: &Spec, path: &str) -> Result<(Spec, SignedBeaconBlock), String> {
    parse_block(spec, &read(path)?, path)
}
