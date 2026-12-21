// The stream of a node's events: when it has a new head, and from Gloas on, when the payload
// of a block has come.

use crate::read::{fixed, number, truth};
use types::Root;

/// The longest event that is read.
const MOST: usize = 1 << 16;

/// A new head, with the blocks that fixed the duties of its epoch and of the next one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NewHead {
    pub slot: u64,
    pub root: Root,
    pub this_epoch: Root,
    pub next_epoch: Root,
    pub is_optimistic: bool,
}

/// A block whose payload and blobs a node has checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NewPayload {
    pub slot: u64,
    pub root: Root,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    Head(NewHead),
    Payload(NewPayload),
}

/// What the lines are about that come next.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Kind {
    Head,
    Payload,
    #[default]
    Other,
}

/// Takes the stream piece by piece.
#[derive(Default)]
pub struct Events {
    line: Vec<u8>,
    kind: Kind,
}

impl Events {
    pub fn new() -> Events {
        Events::default()
    }

    /// Takes the next bytes, and gives the events that end in them.
    pub fn take(&mut self, bytes: &[u8]) -> Vec<Event> {
        let mut found = Vec::new();
        for byte in bytes {
            if *byte != b'\n' {
                if self.line.len() < MOST {
                    self.line.push(*byte);
                }
                continue;
            }
            let line = std::mem::take(&mut self.line);
            if let Some(event) = self.end_line(&line) {
                found.push(event);
            }
        }
        found
    }

    fn end_line(&mut self, line: &[u8]) -> Option<Event> {
        let line = line.trim_ascii();
        if let Some(name) = line.strip_prefix(b"event:") {
            let name = name.trim_ascii();
            self.kind = if name == b"head" {
                Kind::Head
            } else if name == b"execution_payload_available" {
                Kind::Payload
            } else {
                Kind::Other
            };
            return None;
        }
        let data = line.strip_prefix(b"data:")?;
        match self.kind {
            Kind::Head => Some(Event::Head(read_new_head(data)?)),
            Kind::Payload => Some(Event::Payload(read_new_payload(data)?)),
            Kind::Other => None,
        }
    }
}

fn read_new_payload(text: &[u8]) -> Option<NewPayload> {
    let event = json::parse(text).ok()?;
    Some(NewPayload {
        slot: number(event.get("slot"))?,
        root: fixed(event.get("block_root"))?,
    })
}

fn read_new_head(text: &[u8]) -> Option<NewHead> {
    let event = json::parse(text).ok()?;
    Some(NewHead {
        slot: number(event.get("slot"))?,
        root: fixed(event.get("block"))?,
        this_epoch: fixed(event.get("previous_duty_dependent_root"))?,
        next_epoch: fixed(event.get("current_duty_dependent_root"))?,
        is_optimistic: truth(event.get("execution_optimistic"))?,
    })
}
