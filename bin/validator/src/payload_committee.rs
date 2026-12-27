// Payload committees: from Gloas on, a block's payload comes after it, and in each slot some
// validators say whether it came in time.
//
// They say so as soon as the node has the payload and its blobs, or else at a fixed time in
// the slot. Nobody gets slashed for these messages.

use crate::board::{Board, log};
use crate::clock::{now, pause};
use crate::keys::Job;
use crate::nodes::{JSON, Nodes};
use types::PayloadAttestationData;
use types::network::PayloadAttestationMessage;
use validator_core::answers::{PayloadDuty, read_payload_vote};
use validator_core::bodies;
use validator_core::checks::check_payload_vote;
use validator_core::clock::Moment;

/// How long to wait before the next look at the clock.
const LOOK_MS: u64 = 5;

/// What a node says that has no block in the slot. Then there is nothing to sign.
const NO_CONTENT: u16 = 204;

pub fn run(board: &Board) {
    let mut nodes = Nodes::new(board);
    let mut done = None;
    // The slot in which the node was asked before it was due.
    let mut early = None;
    while !board.is_over() {
        if let Some(slot) = board.slot()
            && done != Some(slot)
        {
            let due = board
                .clock
                .due(&board.chain.spec, slot, Moment::PayloadVote);
            let is_due = now() >= due;
            if is_due || early != Some(slot) && board.has_payload(slot) {
                early = Some(slot);
                if judge(board, &mut nodes, slot, is_due, due) {
                    done = Some(slot);
                }
            }
        }
        pause(LOOK_MS);
    }
}

/// Signs what the node has seen, and gives whether that is settled for this slot. Before it's
/// due, only a payload that is there with all its blobs is worth a message.
fn judge(board: &Board, nodes: &mut Nodes, slot: u64, is_due: bool, due: u64) -> bool {
    let duties = {
        let facts = board.facts.lock();
        let mut duties = facts.duties.payloads_at(slot);
        duties.retain(|duty| facts.lookout.may_sign(&duty.pubkey));
        duties
    };
    if duties.is_empty() || !board.may_sign(slot) {
        // The duties can still come until it's due.
        return is_due;
    }
    let read = |response: &http::Response| {
        if response.status == NO_CONTENT {
            return Err("it has no block of this slot".to_string());
        }
        let data = read_payload_vote(&response.body).ok_or("what it has seen can't be read")?;
        check_payload_vote(&data, slot)?;
        if !is_due && !(data.payload_present && data.blob_data_available) {
            return Err("it doesn't have the whole payload yet".to_string());
        }
        Ok(data)
    };
    let end = if is_due { board.end_of(slot) } else { due };
    let result = nodes
        .get(&bodies::payload_vote_data(slot), JSON, read, end)
        .and_then(|data| sign(board, nodes, slot, &duties, &data));
    match result {
        Ok(()) => true,
        Err(reason) => {
            if is_due {
                let count = duties.len();
                log(&format!(
                    "slot {slot}: {count} payload votes missed: {reason}"
                ));
            }
            is_due
        }
    }
}

fn sign(
    board: &Board,
    nodes: &mut Nodes,
    slot: u64,
    duties: &[PayloadDuty],
    data: &PayloadAttestationData,
) -> Result<(), String> {
    let s = board.chain.spec_at(slot);
    let harmless = board.chain.payload_vote(data);
    let mut jobs = Vec::with_capacity(duties.len());
    for duty in duties {
        jobs.push(Job::harmless(&duty.pubkey, &harmless));
    }
    let end = board.end_of(slot);
    let seen = match (data.payload_present, data.blob_data_available) {
        (true, true) => "is there",
        (true, false) => "lacks blobs",
        (false, _) => "isn't there",
    };
    let mut total = 0usize;
    let failed = sign_in_turns!(
        &board.keys,
        &board.chain,
        &jobs,
        end,
        |signed: crate::keys::Turn| {
            let mut messages = Vec::with_capacity(signed.len());
            for (place, seal) in signed {
                if let Some(duty) = duties.get(place) {
                    messages.push(PayloadAttestationMessage {
                        validator_index: duty.validator_index,
                        data: *data,
                        signature: seal.signature,
                        pq_signature: seal.pq_signature,
                    });
                }
            }
            let count = messages.len();
            total = total.saturating_add(count);
            let body = bodies::payload_votes(&s, messages);
            let sent = nodes.publish(bodies::PAYLOAD_VOTES, JSON, s.fork.name(), &body, end);
            if let Err(reason) = sent {
                // They are signed, so they aren't made anew.
                log(&format!(
                    "slot {slot}: {count} payload votes lost: {reason}"
                ));
                return;
            }
            let late = now().saturating_sub(board.clock.start_of(slot));
            log(&format!(
                "slot {slot}: {count} payload votes: the payload {seen}, after {late} ms"
            ));
        }
    );
    for (place, reason) in failed {
        if let Some(duty) = duties.get(place) {
            let index = duty.validator_index;
            log(&format!(
                "slot {slot}: validator {index} has no payload vote: {reason}"
            ));
        }
    }
    if total == 0 {
        return Err("none of them was signed".to_string());
    }
    Ok(())
}
