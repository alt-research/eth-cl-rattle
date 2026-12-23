// The parts of the Beacon API's JSON. Numbers are texts there.

use json::Json;
use types::{PqPubkey, Pubkey, as_pubkey};

pub fn number(value: Option<&Json>) -> Option<u64> {
    let digits = value?.text()?;
    if digits.starts_with('+') {
        return None;
    }
    u64::from_str_radix(digits, 10).ok()
}

/// Some nodes write a place in a list as a number.
pub fn count(value: &Json) -> Option<u64> {
    match value {
        Json::Number(digits) => u64::from_str_radix(digits, 10).ok(),
        _ => number(Some(value)),
    }
}

pub fn fixed<const N: usize>(value: Option<&Json>) -> Option<[u8; N]> {
    let text = value?.text()?;
    if !text.starts_with("0x") {
        return None;
    }
    <[u8; N]>::try_from(json::hex(text)?.as_slice()).ok()
}

/// A public key of either kind. One of Izar has 40 bytes, and is known here as in deposits,
/// with eight zero bytes first.
pub fn key(value: Option<&Json>) -> Option<Pubkey> {
    match fixed::<40>(value) {
        Some(key) => Some(as_pubkey(&key as &PqPubkey)),
        None => fixed(value),
    }
}

/// Whether something is said to be so. If the member is missing, nobody knows.
pub fn truth(value: Option<&Json>) -> Option<bool> {
    match value? {
        Json::Bool(truth) => Some(*truth),
        _ => None,
    }
}

pub fn list(value: Option<&Json>) -> Option<&[Json]> {
    match value? {
        Json::List(items) => Some(items),
        _ => None,
    }
}
