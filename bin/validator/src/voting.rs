// Votes: each active validator gives one in every epoch.

use crate::aggregating::aggregate;
use crate::board::{Board, log};
use crate::clock::{now, pause};
use crate::keys::Job;
use crate::nodes::{JSON, Nodes};
use types::AttestationData;
use types::network::SingleAttestation;
use validator_core::answers::read_vote;
use validator_core::bodies;
use validator_core::checks::check_vote;
use validator_core::clock::Moment;
use validator_core::duties::Vote;
use validator_core::signing::Message;

/// How long to wait before the next look at the clock.
const LOOK_MS: u64 = 5;

/// Waits for a slot that wasn't handled yet, and in it for its block to be the head, but no
/// longer than until something is due. `None` if the program ends.
pub fn next_slot(board: &Board, done: Option<u64>, moment: Moment) -> Option<u64> {
    while !board.is_over() {
        if let Some(slot) = board.slot()
            && done != Some(slot)
            && (now() >= board.clock.due(&board.chain.spec, slot, moment)
                || board.head_of(slot).is_some())
        {
            return Some(slot);
        }
        pause(LOOK_MS);
    }
    None
}

/// Waits until a moment.
pub fn wait_until(board: &Board, end: u64) {
    while now() < end && !board.is_over() {
        pause(LOOK_MS);
    }
}

pub fn run(board: &Board) {
    let mut nodes = Nodes::new(board);
    let mut done = None;
    while let Some(slot) = next_slot(board, done, Moment::Vote) {
        done = Some(slot);
        if !board.may_sign(slot) {
            continue;
        }
        let votes = {
            let facts = board.facts.lock();
            let mut votes = facts.duties.votes_at(slot);
            votes.retain(|vote| facts.lookout.may_sign(&vote.duty.pubkey));
            votes
        };
        if votes.is_empty() {
            continue;
        }
        let data = match vote(board, &mut nodes, slot, &votes) {
            Ok(data) => data,
            Err(reason) => {
                log(&format!(
                    "slot {slot}: {} votes missed: {reason}",
                    votes.len()
                ));
                continue;
            }
        };
        if let Err(reason) = aggregate(board, &mut nodes, slot, &votes, &data) {
            log(&format!("slot {slot}: aggregates missed: {reason}"));
        }
    }
}

/// Gives the votes of a slot, and says for what.
fn vote(
    board: &Board,
    nodes: &mut Nodes,
    slot: u64,
    votes: &[Vote],
) -> Result<AttestationData, String> {
    let chain = &board.chain;
    let s = chain.spec_at(slot);
    let epoch = chain.epoch_of(slot);
    let end = board.clock.due(&s, slot, Moment::Aggregate);
    let read = |response: &http::Response| {
        let data = read_vote(&response.body).ok_or("its vote can't be read")?;
        check_vote(&s, &data, slot, epoch)?;
        Ok(data)
    };
    let data = nodes.get(&bodies::vote_data(slot), JSON, read, end)?;
    let mut promises = Vec::with_capacity(votes.len());
    for vote in votes {
        promises.push(chain.vote(&vote.duty.pubkey, &data));
    }
    let answers = match board.keeper.lock().approve(&promises) {
        Ok(answers) => answers,
        Err(reason) => {
            board.stop(reason.clone());
            return Err(reason);
        }
    };
    let message = Message::Vote(data);
    let mut jobs = Vec::with_capacity(votes.len());
    let mut duties = Vec::with_capacity(votes.len());
    for (vote, answer) in votes.iter().zip(answers) {
        let duty = &vote.duty;
        match answer {
            Ok(approved) => {
                jobs.push(Job::approved(&approved, &message));
                duties.push(duty);
            }
            Err(danger) => log(&format!(
                "slot {slot}: validator {} doesn't vote, since slashing protection says {danger:?}",
                duty.validator_index
            )),
        }
    }
    let mut failure = None;
    let failed = sign_in_turns!(
        &board.keys,
        chain,
        &jobs,
        end,
        |signed: crate::keys::Turn| {
            let mut list = Vec::with_capacity(signed.len());
            for (place, seal) in signed {
                if let Some(duty) = duties.get(place) {
                    list.push(SingleAttestation {
                        committee_index: duty.committee_index,
                        attester_index: duty.validator_index,
                        data,
                        signature: seal.signature,
                        pq_signature: seal.pq_signature,
                    });
                }
            }
            let count = list.len();
            let body = bodies::votes(&s, list);
            let until = board.end_of(slot);
            if let Err(reason) = nodes.publish(bodies::VOTES, JSON, s.fork.name(), &body, until) {
                failure = Some(reason);
                return;
            }
            let late = now().saturating_sub(board.clock.start_of(slot));
            log(&format!(
                "slot {slot}: {count} votes for {}, epochs {} to {}, after {late} ms",
                json::to_hex(&data.beacon_block_root),
                data.source.epoch,
                data.target.epoch
            ));
        }
    );
    for (place, reason) in failed {
        if let Some(duty) = duties.get(place) {
            log(&format!(
                "slot {slot}: validator {} doesn't vote: {reason}",
                duty.validator_index
            ));
        }
    }
    if let Some(reason) = failure {
        return Err(reason);
    }
    Ok(data)
}
