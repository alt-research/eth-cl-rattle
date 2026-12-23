// Aggregates: about sixteen members of each committee add up its votes.

use crate::board::{Board, log};
use crate::keys::Job;
use crate::nodes::{JSON, Nodes};
use crate::voting::wait_until;
use types::network::{AggregateAndProof, SignedAggregateAndProof};
use types::{AttestationData, Ssz};
use validator_core::answers::read_aggregate;
use validator_core::bodies;
use validator_core::checks::check_aggregate;
use validator_core::clock::Moment;
use validator_core::duties::Vote;

/// Aggregates the votes of the committees in which one of ours was chosen for it. `data` is
/// what our validators voted for.
pub fn aggregate(
    board: &Board,
    nodes: &mut Nodes,
    slot: u64,
    votes: &[Vote],
    data: &AttestationData,
) -> Result<(), String> {
    let mut committees: Vec<u64> = Vec::new();
    for vote in votes {
        let committee = vote.duty.committee_index;
        if vote.aggregates.is_some() && !committees.contains(&committee) {
            committees.push(committee);
        }
    }
    if committees.is_empty() {
        return Ok(());
    }
    let chain = &board.chain;
    let s = chain.spec_at(slot);
    wait_until(board, board.clock.due(&s, slot, Moment::Aggregate));
    let end = board.end_of(slot);
    let root = data.root(&s);
    let mut messages = Vec::new();
    for committee in committees {
        let read = |response: &http::Response| {
            let aggregate =
                read_aggregate(&s, &response.body).ok_or("its aggregate can't be read")?;
            check_aggregate(&aggregate, data, committee)?;
            Ok(aggregate)
        };
        let path = bodies::aggregate(&root, slot, committee);
        let aggregate = match nodes.get(&path, JSON, read, end) {
            Ok(aggregate) => aggregate,
            Err(reason) => {
                log(&format!(
                    "slot {slot}: no aggregate of committee {committee}: {reason}"
                ));
                continue;
            }
        };
        for vote in votes {
            let Some(proof) = vote.aggregates else {
                continue;
            };
            if vote.duty.committee_index != committee {
                continue;
            }
            let message = AggregateAndProof {
                aggregator_index: vote.duty.validator_index,
                aggregate: aggregate.clone(),
                selection_proof: proof,
            };
            let harmless = chain.aggregate(&message);
            messages.push((vote.duty.pubkey, message, harmless));
        }
    }
    let mut jobs = Vec::with_capacity(messages.len());
    for (pubkey, _, harmless) in &messages {
        jobs.push(Job::harmless(pubkey, harmless));
    }
    let mut failure = Ok(());
    let failed = sign_in_turns!(
        &board.keys,
        chain,
        &jobs,
        end,
        |signed: crate::keys::Turn| {
            let mut list = Vec::with_capacity(signed.len());
            for (place, seal) in signed {
                if let Some((_, message, _)) = messages.get(place) {
                    let message = message.clone();
                    list.push(SignedAggregateAndProof {
                        message,
                        signature: seal.signature,
                    });
                }
            }
            let count = list.len();
            let body = bodies::aggregates(&s, list);
            match nodes.publish(bodies::AGGREGATES, JSON, s.fork.name(), &body, end) {
                Ok(_) => log(&format!("slot {slot}: {count} aggregates")),
                Err(reason) => failure = Err(reason),
            }
        }
    );
    for (place, reason) in failed {
        if let Some((_, message, _)) = messages.get(place) {
            let index = message.aggregator_index;
            log(&format!(
                "slot {slot}: validator {index} doesn't aggregate: {reason}"
            ));
        }
    }
    failure
}
