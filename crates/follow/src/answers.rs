// What a node's Beacon API answers in JSON.

use crate::planner::Place;
use json::Json;
use types::Root;

/// The start of a network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Genesis {
    pub time: u64,
    pub validators_root: Root,
}

fn number(value: Option<&Json>) -> Option<u64> {
    let text = value?.text()?;
    if text.starts_with('+') {
        return None;
    }
    u64::from_str_radix(text, 10).ok()
}

fn root(value: Option<&Json>) -> Option<Root> {
    <[u8; 32]>::try_from(value?.bytes()?.as_slice()).ok()
}

/// Reads the answer to `/eth/v1/beacon/genesis`.
pub fn read_genesis(text: &[u8]) -> Option<Genesis> {
    let answer = json::parse(text).ok()?;
    let data = answer.get("data")?;
    Some(Genesis {
        time: number(data.get("genesis_time"))?,
        validators_root: root(data.get("genesis_validators_root"))?,
    })
}

/// Reads the answer to `/eth/v1/beacon/headers/head`.
pub fn read_head(text: &[u8]) -> Option<Place> {
    let answer = json::parse(text).ok()?;
    let data = answer.get("data")?;
    let message = data.get("header")?.get("message")?;
    Some(Place {
        slot: number(message.get("slot"))?,
        root: root(data.get("root"))?,
    })
}
