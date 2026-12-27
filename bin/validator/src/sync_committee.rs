// Sync committees: their members sign the head in every slot, and some of them add up the
// signatures of a quarter of the committee.

use crate::board::{Board, log};
use crate::clock::now;
use crate::distributed::combine_sync;
use crate::keys::Job;
use crate::nodes::{JSON, Nodes};
use crate::voting::{next_slot, wait_until};
use types::network::{ContributionAndProof, SignedContributionAndProof, SyncCommitteeMessage};
use types::{Fork, Root, Signature};
use validator_core::answers::{SyncDuty, read_contribution, read_head};
use validator_core::bodies;
use validator_core::checks::check_contribution;
use validator_core::clock::Moment;
use validator_core::signing::{SUBCOMMITTEES, is_sync_aggregator};

pub fn run(board: &Board) {
    let mut nodes = Nodes::new(board);
    let mut done = None;
    while let Some(slot) = next_slot(board, done, Moment::SyncMessage) {
        done = Some(slot);
        // Izar has no sync committees.
        if !board.may_sign(slot) || board.chain.spec_at(slot).fork >= Fork::Izar {
            continue;
        }
        let period = board.chain.sync_period(slot);
        let duties = {
            let facts = board.facts.lock();
            let mut duties = facts.duties.sync_duties(period).to_vec();
            duties.retain(|duty| facts.lookout.may_sign(&duty.pubkey));
            duties
        };
        if duties.is_empty() {
            continue;
        }
        let head = match sign_head(board, &mut nodes, slot, &duties) {
            Ok(head) => head,
            Err(reason) => {
                let count = duties.len();
                log(&format!(
                    "slot {slot}: {count} sync messages missed: {reason}"
                ));
                continue;
            }
        };
        if let Err(reason) = contribute(board, &mut nodes, slot, &duties, &head) {
            log(&format!("slot {slot}: contributions missed: {reason}"));
        }
    }
}

/// Signs the head for each member, and gives the head.
fn sign_head(
    board: &Board,
    nodes: &mut Nodes,
    slot: u64,
    duties: &[SyncDuty],
) -> Result<Root, String> {
    let s = board.chain.spec_at(slot);
    let head = match board.head_of(slot) {
        Some(head) => head,
        None => {
            // A node that is still syncing has a head too, but a very old one.
            if !board.has_good_node() {
                return Err("no node has caught up with the chain".to_string());
            }
            let read = |response: &http::Response| match read_head(&response.body) {
                Some(head) if !head.is_optimistic => Ok(head.root),
                Some(_) => Err("its head hasn't been checked yet".to_string()),
                None => Err("its head can't be read".to_string()),
            };
            let end = board.clock.due(&s, slot, Moment::Contribution);
            nodes.get(bodies::HEAD_ROOT, JSON, read, end)?
        }
    };
    let harmless = board.chain.sync_message(slot, &head);
    let mut jobs = Vec::with_capacity(duties.len());
    for duty in duties {
        jobs.push(Job::harmless(&duty.pubkey, &harmless));
    }
    let end = board.end_of(slot);
    let mut failure = None;
    let failed = sign_in_turns!(
        &board.keys,
        &board.chain,
        &jobs,
        end,
        |signed: crate::keys::Turn| {
            let mut messages = Vec::with_capacity(signed.len());
            for (place, seal) in signed {
                if let Some(duty) = duties.get(place) {
                    messages.push(SyncCommitteeMessage {
                        slot,
                        beacon_block_root: head,
                        validator_index: duty.validator_index,
                        signature: seal.signature,
                    });
                }
            }
            let count = messages.len();
            let body = bodies::sync_messages(&s, messages);
            if let Err(reason) =
                nodes.publish(bodies::SYNC_MESSAGES, JSON, s.fork.name(), &body, end)
            {
                failure = Some(reason);
                return;
            }
            let late = now().saturating_sub(board.clock.start_of(slot));
            log(&format!(
                "slot {slot}: {count} sync messages, after {late} ms"
            ));
        }
    );
    for (place, reason) in failed {
        if let Some(duty) = duties.get(place) {
            let index = duty.validator_index;
            log(&format!(
                "slot {slot}: validator {index} has no sync message: {reason}"
            ));
        }
    }
    if let Some(reason) = failure {
        return Err(reason);
    }
    Ok(head)
}

/// In which quarters of the committee someone is.
fn subcommittees(board: &Board, duty: &SyncDuty) -> Vec<u64> {
    let size = board.chain.spec.sync_committee_size / SUBCOMMITTEES;
    let mut found = Vec::new();
    for position in &duty.positions {
        let subcommittee = position.checked_div(size).unwrap_or(0);
        if !found.contains(&subcommittee) {
            found.push(subcommittee);
        }
    }
    found
}

/// Adds up the signatures in the quarters in which one of ours was chosen for it. `head` is
/// what they signed, and not what is the head by now.
fn contribute(
    board: &Board,
    nodes: &mut Nodes,
    slot: u64,
    duties: &[SyncDuty],
    head: &Root,
) -> Result<(), String> {
    let chain = &board.chain;
    let s = chain.spec_at(slot);
    let mut asked = Vec::new();
    for duty in duties {
        for subcommittee in subcommittees(board, duty) {
            asked.push((subcommittee, duty, chain.sync_selection(slot, subcommittee)));
        }
    }
    let mut jobs = Vec::with_capacity(asked.len());
    for (_, duty, harmless) in &asked {
        jobs.push(Job::harmless(&duty.pubkey, harmless));
    }
    let due = board.clock.due(&s, slot, Moment::Contribution);
    let mut proofs: Vec<Option<Signature>> = Vec::with_capacity(jobs.len());
    for seal in board.keys.sign_all(chain, &jobs, due) {
        proofs.push(seal.map(|seal| seal.signature));
    }
    if board.distributed {
        let mut places = Vec::with_capacity(asked.len());
        for (subcommittee, duty, _) in &asked {
            places.push((duty.validator_index, *subcommittee));
        }
        // Others may send their parts only when contributions are due, as Teku does, and the
        // middleware answers once it has enough. So this waits until the slot ends.
        proofs = combine_sync(board, slot, &places, &proofs, board.end_of(slot));
    }
    let mut chosen = Vec::new();
    for ((subcommittee, duty, _), proof) in asked.iter().zip(proofs) {
        if let Some(proof) = proof
            && is_sync_aggregator(&s, &proof)
        {
            chosen.push((*subcommittee, *duty, proof));
        }
    }
    if chosen.is_empty() {
        return Ok(());
    }
    wait_until(board, board.clock.due(&s, slot, Moment::Contribution));
    let end = board.end_of(slot);
    let mut messages = Vec::new();
    for subcommittee in 0..SUBCOMMITTEES {
        if !chosen.iter().any(|(other, _, _)| *other == subcommittee) {
            continue;
        }
        let read = |response: &http::Response| {
            let contribution =
                read_contribution(&s, &response.body).ok_or("its contribution can't be read")?;
            check_contribution(&contribution, slot, subcommittee, head)?;
            Ok(contribution)
        };
        let path = bodies::contribution(slot, subcommittee, head);
        let contribution = match nodes.get(&path, JSON, read, end) {
            Ok(contribution) => contribution,
            Err(reason) => {
                log(&format!(
                    "slot {slot}: no contribution of part {subcommittee}: {reason}"
                ));
                continue;
            }
        };
        for (other, duty, proof) in &chosen {
            if *other != subcommittee {
                continue;
            }
            let message = ContributionAndProof {
                aggregator_index: duty.validator_index,
                contribution: contribution.clone(),
                selection_proof: *proof,
            };
            let harmless = chain.contribution(&message);
            messages.push((duty.pubkey, message, harmless));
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
                    list.push(SignedContributionAndProof {
                        message,
                        signature: seal.signature,
                    });
                }
            }
            let count = list.len();
            let body = bodies::contributions(&s, list);
            match nodes.publish(bodies::CONTRIBUTIONS, JSON, s.fork.name(), &body, end) {
                Ok(_) => log(&format!("slot {slot}: {count} contributions")),
                Err(reason) => failure = Err(reason),
            }
        }
    );
    for (place, reason) in failed {
        if let Some((_, message, _)) = messages.get(place) {
            let index = message.aggregator_index;
            log(&format!(
                "slot {slot}: validator {index} has no contribution: {reason}"
            ));
        }
    }
    failure
}
