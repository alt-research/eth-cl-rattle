// Distributed validators, with `--distributed`: each of several operators has a share of a
// validator's key, and middleware such as Obol's Charon stands between their validator clients
// and the node. It combines what a threshold of the shares sign, so the program needs to know
// little of it. But a share's selection proof is not the validator's, and only the combined
// proof says who aggregates. So the partial proofs go to the middleware, and the combined ones
// that come back decide, and are the ones that go into aggregates.
//
// - Votes: once the duties of an epoch are known, their partial proofs are noted. This thread
//   asks at the start of each slot for the combined proofs of the epoch's slots from then on
//   that it doesn't have yet, and once in each epoch for those of the next, apart, as the
//   Beacon API asks. Those whom a combined proof chooses aggregate, and the nodes are told so.
// - Sync committees: in each slot, the partial proofs are sent once they are signed, and the
//   combined ones that are there by the time to contribute decide.
//
// Without a combined proof, a validator doesn't aggregate. The partial proof never decides.

use crate::board::{Board, log};
use crate::clock::{now, pause};
use crate::connection::Connection;
use crate::nodes::{JSON, Nodes};
use http::{Response, post_to};
use types::{Reveal, Signature, Spec};
use validator_core::answers::read_error;
use validator_core::bodies;
use validator_core::selections::{self, SYNC_SELECTIONS, Selection, VOTE_SELECTIONS};

/// How long to wait before the next look at the clock.
const LOOK_MS: u64 = 10;
/// How long each node has to take what it's told.
const LONG_MS: u64 = 2000;
/// The longest answer: the proofs of very many validators.
const MOST_BODY: usize = 8 << 20;

/// Hands partial proofs to the middleware, and gives its answer. Middleware may hold a request
/// until it has combined all, so this has connections of its own: one that takes long says
/// nothing of how the node is, and the other threads go on asking it.
fn exchange(
    board: &Board,
    path: &str,
    asked: &[Selection],
    is_sync: bool,
    end: u64,
) -> Result<Vec<Selection>, String> {
    let fields = [("Content-Type", JSON), ("Accept", JSON)];
    let body = selections::body(asked);
    let mut last = "there is no node".to_string();
    for place in board.order() {
        let Some(address) = board.nodes.get(place) else {
            continue;
        };
        let mut connection = Connection::new(address.clone());
        let request = post_to(address, path, &fields, &body);
        let host = &address.host;
        match connection.ask(&request, MOST_BODY, end) {
            Ok(answer) if answer.status == 200 => {
                return selections::read(&answer.body, is_sync)
                    .ok_or_else(|| format!("{host}: its answer can't be read"));
            }
            Ok(answer) => {
                let said = read_error(&answer.body);
                last = format!("{host} answered {}: {said}", answer.status);
            }
            Err(reason) => last = format!("{host}: {reason}"),
        }
        if now() >= end {
            break;
        }
    }
    Err(last)
}

pub fn run(board: &Board) {
    if !board.distributed {
        return;
    }
    let mut nodes = Nodes::new(board);
    let mut done = None;
    // The epoch in which the combined proofs of the next were asked for.
    let mut ahead = None;
    while !board.is_over() {
        if let Some(slot) = board.slot()
            && done != Some(slot)
        {
            done = Some(slot);
            if board.may_sign(slot) {
                select(board, &mut nodes, slot, &mut ahead);
            }
        }
        pause(LOOK_MS);
    }
}

/// Asks for the combined proofs of the votes that need them.
fn select(board: &Board, nodes: &mut Nodes, slot: u64, ahead: &mut Option<u64>) {
    let clock = &board.clock;
    let epoch = board.chain.epoch_of(slot);
    let next = clock.first_slot(epoch.saturating_add(1));
    board
        .facts
        .lock()
        .selections
        .forget_before(clock.first_slot(epoch));
    let end = board.end_of(slot);
    ask(board, nodes, slot, slot, next, end);
    if *ahead != Some(epoch) {
        let after = clock.first_slot(epoch.saturating_add(2));
        if ask(board, nodes, slot, next, after, end) {
            *ahead = Some(epoch);
        }
    }
}

/// Asks for the combined proofs of the slots from `first` to before `last`, if some are
/// missing. Gives whether it asked.
fn ask(board: &Board, nodes: &mut Nodes, slot: u64, first: u64, last: u64, end: u64) -> bool {
    let asked = board.facts.lock().selections.missing(first, last);
    if asked.is_empty() {
        return false;
    }
    let answer = match exchange(board, VOTE_SELECTIONS, &asked, false, end) {
        Ok(answer) => answer,
        Err(reason) => {
            log(&format!(
                "slot {slot}: no combined selection proofs for {} votes: {reason}",
                asked.len()
            ));
            return true;
        }
    };
    let combined = selections::combined(&asked, &answer);
    say_missing(slot, &combined, "votes");
    let mut chosen = Vec::new();
    {
        let mut facts = board.facts.lock();
        for (index, at, proof) in facts.selections.take(&asked, &combined) {
            if let Some(duty) = facts.duties.choose(index, at, &proof) {
                chosen.push((duty, true));
            }
        }
    }
    if !chosen.is_empty() {
        log(&format!(
            "slot {slot}: {} of our validators aggregate, by the combined proofs",
            chosen.len()
        ));
        let body = bodies::subscriptions(&chosen);
        if let Err(reason) = nodes.tell_all(bodies::SUBSCRIPTIONS, &body, LONG_MS) {
            log(&format!(
                "slot {slot}: a node doesn't know who aggregates: {reason}"
            ));
        }
    }
    true
}

/// Says if an answer lacks proofs that were asked for.
fn say_missing(slot: u64, combined: &[Option<Signature>], what: &str) {
    let mut missing: usize = 0;
    for proof in combined {
        if proof.is_none() {
            missing = missing.saturating_add(1);
        }
    }
    if missing > 0 {
        log(&format!(
            "slot {slot}: the middleware gave no combined selection proofs for {missing} of {} {what}",
            combined.len()
        ));
    }
}

/// The combined proofs of the sync committee's selection, in place of the partial ones that
/// the keys gave: `asked` has for each the validator and the part of the committee. Those that
/// don't come by `end` are `None`.
pub fn combine_sync(
    board: &Board,
    slot: u64,
    asked: &[(u64, u64)],
    partial: &[Option<Signature>],
    end: u64,
) -> Vec<Option<Signature>> {
    let mut wanted = Vec::with_capacity(asked.len());
    for ((validator_index, subcommittee), proof) in asked.iter().zip(partial) {
        if let Some(proof) = proof {
            wanted.push(Selection {
                validator_index: *validator_index,
                slot,
                subcommittee: Some(*subcommittee),
                proof: *proof,
            });
        }
    }
    let mut found = vec![None; asked.len()];
    if wanted.is_empty() {
        return found;
    }
    let answer = match exchange(board, SYNC_SELECTIONS, &wanted, true, end) {
        Ok(answer) => answer,
        Err(reason) => {
            let late = now().saturating_sub(board.clock.start_of(slot));
            log(&format!(
                "slot {slot}: no combined selection proofs for {} places in sync committees, \
                 after {late} ms: {reason}",
                wanted.len()
            ));
            return found;
        }
    };
    let combined = selections::combined(&wanted, &answer);
    say_missing(slot, &combined, "places in sync committees");
    for (place, (validator_index, subcommittee)) in asked.iter().enumerate() {
        for (selection, proof) in wanted.iter().zip(&combined) {
            if selection.validator_index == *validator_index
                && selection.subcommittee == Some(*subcommittee)
                && let Some(entry) = found.get_mut(place)
            {
                *entry = *proof;
            }
        }
    }
    found
}

/// The bytes of a new block in SSZ, as the node gave them, or as JSON gives them: middleware
/// gives blocks only in JSON. Without `--distributed`, only SSZ is taken.
pub fn block_bytes(
    board: &Board,
    s: &Spec,
    response: &Response,
    is_blinded: bool,
) -> Result<Vec<u8>, String> {
    let is_json = match response.field("Content-Type") {
        Some(kind) => kind.trim().starts_with(JSON),
        None => false,
    };
    if !board.distributed || !is_json {
        return Ok(response.body.clone());
    }
    let answer = json::parse(&response.body).map_err(|_| "its block can't be read")?;
    let data = answer.get("data").ok_or("its block can't be read")?;
    beacon_api::new_block_in_ssz(s, data, is_blinded)
        .map_err(|misread| format!("its block can't be read at {}", misread.0))
}

/// The randao reveal that a new block must have: ours, or with middleware the one that it
/// combined from the shares, which only it knows.
pub fn randao_of(board: &Board, ours: &Reveal, found: &Signature) -> Reveal {
    if board.distributed {
        Reveal::Signature(*found)
    } else {
        ours.clone()
    }
}
