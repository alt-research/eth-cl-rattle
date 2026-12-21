// Sync committees: their members sign the head in every slot, and some of them add up the
// signatures of a quarter of the committee.

use crate::board::{Board, log};
use crate::clock::now;
use crate::nodes::{JSON, Nodes};
use crate::voting::{next_slot, wait_until};
use types::Root;
use types::network::{ContributionAndProof, SignedContributionAndProof, SyncCommitteeMessage};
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
        if !board.may_sign(slot) {
            continue;
        }
        let period = board.chain.sync_period(slot);
        let duties = board.facts.lock().duties.sync_duties(period).to_vec();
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
    let mut messages = Vec::with_capacity(duties.len());
    for duty in duties {
        if let Some(signature) = board.keys.sign_harmless(&duty.pubkey, &harmless) {
            messages.push(SyncCommitteeMessage {
                slot,
                beacon_block_root: head,
                validator_index: duty.validator_index,
                signature,
            });
        }
    }
    let count = messages.len();
    let body = bodies::sync_messages(&s, messages);
    let end = board.end_of(slot);
    nodes.publish(bodies::SYNC_MESSAGES, JSON, s.fork.name(), &body, end)?;
    let late = now().saturating_sub(board.clock.start_of(slot));
    log(&format!(
        "slot {slot}: {count} sync messages, after {late} ms"
    ));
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
    let mut chosen = Vec::new();
    for duty in duties {
        for subcommittee in subcommittees(board, duty) {
            let harmless = chain.sync_selection(slot, subcommittee);
            if let Some(proof) = board.keys.sign_harmless(&duty.pubkey, &harmless)
                && is_sync_aggregator(&s, &proof)
            {
                chosen.push((subcommittee, duty, proof));
            }
        }
    }
    if chosen.is_empty() {
        return Ok(());
    }
    wait_until(board, board.clock.due(&s, slot, Moment::Contribution));
    let end = board.end_of(slot);
    let mut signed = Vec::new();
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
            if let Some(signature) = board.keys.sign_harmless(&duty.pubkey, &harmless) {
                signed.push(SignedContributionAndProof { message, signature });
            }
        }
    }
    let count = signed.len();
    if count > 0 {
        let body = bodies::contributions(&s, signed);
        nodes.publish(bodies::CONTRIBUTIONS, JSON, s.fork.name(), &body, end)?;
        log(&format!("slot {slot}: {count} contributions"));
    }
    Ok(())
}
