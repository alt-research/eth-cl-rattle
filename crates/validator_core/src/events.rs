// The stream of a node's events: when it has a new head.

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

/// Takes the stream piece by piece.
#[derive(Default)]
pub struct Events {
    line: Vec<u8>,
    is_head: bool,
}

impl Events {
    pub fn new() -> Events {
        Events::default()
    }

    /// Takes the next bytes, and gives the last new head in them.
    pub fn take(&mut self, bytes: &[u8]) -> Option<NewHead> {
        let mut found = None;
        for byte in bytes {
            if *byte != b'\n' {
                if self.line.len() < MOST {
                    self.line.push(*byte);
                }
                continue;
            }
            let line = std::mem::take(&mut self.line);
            if let Some(head) = self.end_line(&line) {
                found = Some(head);
            }
        }
        found
    }

    fn end_line(&mut self, line: &[u8]) -> Option<NewHead> {
        let line = line.trim_ascii();
        if let Some(name) = line.strip_prefix(b"event:") {
            self.is_head = name.trim_ascii() == b"head";
            return None;
        }
        let data = line.strip_prefix(b"data:")?;
        if !self.is_head {
            return None;
        }
        read_new_head(data)
    }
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
