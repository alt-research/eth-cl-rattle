// Reading states and blocks, whose fork has to be found out first.

use std::fs;
use transition::check_state;
use types::{BeaconState, SignedBeaconBlock, Spec, Ssz};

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

fn read_at<T: Ssz>(spec: &Spec, path: &str, slot_place: usize) -> Result<(Spec, T), String> {
    let bytes = read(path)?;
    let slot = number_at(&bytes, slot_place).ok_or_else(|| format!("{path} is too short"))?;
    // `config` refuses a file with empty epochs.
    let epoch = slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
    let s = spec.at(spec.fork_at(epoch));
    let value = T::read(&s, &bytes)
        .map_err(|fault| format!("{path} isn't of {}: {}", s.fork.name(), fault.name()))?;
    Ok((s, value))
}

/// A state, and the rules of its fork. Its slot comes after the time and the
/// root of the genesis.
pub fn read_state(spec: &Spec, path: &str) -> Result<(Spec, BeaconState), String> {
    let (s, state) = read_at(spec, path, 8 + 32)?;
    check_state(&s, &state).map_err(|invalid| format!("{path}: {}", invalid.0))?;
    Ok((s, state))
}

/// A signed block. Its slot comes after an offset and the signature.
pub fn read_block(spec: &Spec, path: &str) -> Result<(Spec, SignedBeaconBlock), String> {
    read_at(spec, path, 4 + 96)
}
