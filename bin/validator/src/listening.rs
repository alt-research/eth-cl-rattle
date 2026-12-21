// Hears from a node when it has a new head.
//
// A vote needn't wait then until it's due, and duties that have changed are noticed at once.
// Without this, all goes by the clock.

use crate::board::{Board, log};
use crate::clock::{now, pause};
use crate::connection::connect;
use http::{Response, get};
use std::io::{ErrorKind, Read, Write};
use std::time::Duration;
use validator_core::bodies::EVENTS;
use validator_core::events::Events;

/// How long to wait before the next try.
const PAUSE_MS: u64 = 2000;
/// How long to wait for the connection.
const CONNECT_MS: u64 = 4000;
/// How often to see whether the program ends.
const LOOK_MS: u64 = 500;
/// A node that says nothing for so many slots may be gone without a word.
const SILENT_SLOTS: u64 = 8;

/// An event is small, and is taken out as it comes.
const MOST_BODY: usize = 1 << 20;

pub fn run(board: &Board) {
    let mut last = String::new();
    while !board.is_over() {
        if let Some(place) = board.order().first()
            && let Err(reason) = listen(board, *place)
            && reason != last
        {
            log(&format!("no news of heads: {reason}. Trying again"));
            last = reason;
        }
        pause(PAUSE_MS);
    }
}

/// Listens to one node until it ends, or until another is better.
fn listen(board: &Board, place: usize) -> Result<(), String> {
    let Some(address) = board.nodes.get(place) else {
        return Ok(());
    };
    let host = &address.host;
    let told = |error: std::io::Error| format!("{host}: {error}");
    let mut stream = connect(address, now().saturating_add(CONNECT_MS))?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(CONNECT_MS)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(LOOK_MS)));
    stream
        .write_all(&get(address, EVENTS, "text/event-stream"))
        .map_err(told)?;
    let mut response = Response::new(MOST_BODY);
    let mut events = Events::new();
    let mut buffer = vec![0; 1 << 14];
    let silence = board.clock.slot_length.saturating_mul(SILENT_SLOTS);
    let mut heard = now();
    while !board.is_over() {
        let count = match stream.read(&mut buffer) {
            Ok(0) => return Err(format!("{host} has closed the connection")),
            Ok(count) => count,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if board.slot().is_some() && now().saturating_sub(heard) > silence {
                    return Err(format!("{host} says nothing"));
                }
                if board.order().first() != Some(&place) {
                    return Ok(());
                }
                continue;
            }
            Err(error) => return Err(told(error)),
        };
        heard = now();
        let is_done = response
            .take(buffer.get(..count).unwrap_or(&[]))
            .map_err(|reason| format!("{host}: {reason}"))?;
        if response.status != 0 && response.status != 200 {
            return Err(format!("{host} answered {}", response.status));
        }
        let body = std::mem::take(&mut response.body);
        if let Some(head) = events.take(&body) {
            let epoch = board.chain.epoch_of(head.slot);
            let mut facts = board.facts.lock();
            facts.head = Some(head);
            if facts.duties.take_head(&head, epoch) {
                facts.is_stale = true;
            }
        }
        if is_done {
            return Err(format!("{host} has ended its news"));
        }
    }
    Ok(())
}
