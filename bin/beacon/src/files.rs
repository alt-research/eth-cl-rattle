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

fn number_at(bytes: &[u8], place: usize) -> Option<u64> {
    let mut number = [0; 8];
    number.copy_from_slice(bytes.get(place..place.saturating_add(8))?);
    Some(u64::from_le_bytes(number))
}

/// Reads something whose slot is at a place in it. `name` is for the error.
fn parse_at<T: Ssz>(
    spec: &Spec,
    bytes: &[u8],
    slot_place: usize,
    name: &str,
) -> Result<(Spec, T), String> {
    let slot = number_at(bytes, slot_place).ok_or_else(|| format!("{name} is too short"))?;
    // `config` refuses a file with empty epochs.
    let epoch = slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
    let s = spec.at(spec.fork_at(epoch));
    let value = T::read(&s, bytes)
        .map_err(|fault| format!("{name} isn't of {}: {}", s.fork.name(), fault.name()))?;
    Ok((s, value))
}

/// A state, and the rules of its fork. Its slot comes after the time and the
/// root of the genesis.
pub fn parse_state(spec: &Spec, bytes: &[u8], name: &str) -> Result<(Spec, BeaconState), String> {
    let (s, state) = parse_at(spec, bytes, 8 + 32, name)?;
    check_state(&s, &state).map_err(|invalid| format!("{name}: {}", invalid.0))?;
    Ok((s, state))
}

/// A signed block. Its slot comes after an offset and the signature.
pub fn parse_block(
    spec: &Spec,
    bytes: &[u8],
    name: &str,
) -> Result<(Spec, SignedBeaconBlock), String> {
    parse_at(spec, bytes, 4 + 96, name)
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

pub fn read_state(spec: &Spec, path: &str) -> Result<(Spec, BeaconState), String> {
    parse_state(spec, &read(path)?, path)
}

pub fn read_block(spec: &Spec, path: &str) -> Result<(Spec, SignedBeaconBlock), String> {
    parse_block(spec, &read(path)?, path)
}
