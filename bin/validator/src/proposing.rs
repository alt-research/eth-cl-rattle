// Blocks: in each slot, one of all validators makes one. From Gloas on, it signs the block's
// payload, too, and publishes it right after the block.

use crate::board::{Board, log};
use crate::clock::{now, pause};
use crate::keys::Job;
use crate::nodes::{JSON, Nodes, SSZ};
use http::Response;
use types::{Fork, Spec};
use validator_core::answers::BlockDuty;
use validator_core::bodies;
use validator_core::checks::{Contents, check_block};
use validator_core::clock::Moment;
use validator_core::signing::Message;

/// How long to wait before the next look at the clock.
const LOOK_MS: u64 = 5;

/// What the node says if the payload is a builder's, which only that builder can publish.
const BLINDED: &str = "Eth-Execution-Payload-Blinded";
/// The same from Gloas on, the other way round.
const INCLUDED: &str = "Eth-Execution-Payload-Included";

/// What a status of 202 means.
const ALREADY: &str = ", but the node had it already or can't use it";

pub fn run(board: &Board) {
    let mut nodes = Nodes::new(board);
    let mut done = None;
    while !board.is_over() {
        // The genesis is the block of slot 0.
        if let Some(slot) = board.slot()
            && slot > 0
            && done != Some(slot)
        {
            let duty = board.facts.lock().duties.block_at(slot);
            if let Some(duty) = duty {
                done = Some(slot);
                if board.keys.has(&duty.pubkey) && board.may_sign(slot) {
                    propose(board, &mut nodes, &duty);
                }
            } else if now() > board.clock.due(&board.chain.spec, slot, Moment::Vote) {
                // Nobody would vote for a block that comes this late.
                done = Some(slot);
            }
        }
        pause(LOOK_MS);
    }
}

fn propose(board: &Board, nodes: &mut Nodes, duty: &BlockDuty) {
    let (slot, index) = (duty.slot, duty.validator_index);
    match make(board, nodes, duty) {
        Ok(text) => log(&format!("slot {slot}: block by validator {index}: {text}")),
        Err(reason) => log(&format!(
            "slot {slot}: block by validator {index} missed: {reason}"
        )),
    }
}

/// Has a node make a block, signs it and publishes it. Once a block is signed, it's that one
/// or none, whatever happens.
fn make(board: &Board, nodes: &mut Nodes, duty: &BlockDuty) -> Result<String, String> {
    let chain = &board.chain;
    let slot = duty.slot;
    let s = chain.spec_at(slot);
    let end = board.end_of(slot);
    let harmless = chain.randao(slot);
    let randao = board
        .keys
        .sign(chain, &Job::harmless(&duty.pubkey, &harmless), end)?;
    let fee_recipient = board.fee_recipient_of(&duty.pubkey);
    let graffiti = board.graffiti_of(&duty.pubkey);
    let read = |response: &Response| {
        if let Some(blinded) = response.field(BLINDED)
            && !blinded.eq_ignore_ascii_case("false")
        {
            return Err("the block's payload is a builder's".to_string());
        }
        if s.has(Fork::Gloas)
            && let Some(included) = response.field(INCLUDED)
            && !included.eq_ignore_ascii_case("true")
        {
            return Err("the block came without its payload".to_string());
        }
        let contents = Contents::read(&s, &response.body)?;
        check_block(&s, &contents, duty, &randao, &fee_recipient)?;
        Ok(response.body.clone())
    };
    let bytes = if s.has(Fork::Gloas) {
        let path = bodies::new_late_block(slot, &randao, &graffiti);
        let fields = [
            ("Content-Type", JSON),
            ("Accept", SSZ),
            ("Eth-Consensus-Version", s.fork.name()),
        ];
        nodes.post(&path, &fields, bodies::NO_BUILDERS, read, end)?
    } else {
        let path = bodies::new_block(slot, &randao, &graffiti);
        nodes.get(&path, SSZ, read, end)?
    };
    let made = now().saturating_sub(board.clock.start_of(slot));
    let contents = Contents::read(&s, &bytes)?;
    let promise = chain.block(&duty.pubkey, &contents.block);
    let mut answers = match board.keeper.lock().approve(&[promise]) {
        Ok(answers) => answers,
        Err(reason) => {
            board.stop(reason.clone());
            return Err(reason);
        }
    };
    let approved = match answers.pop() {
        Some(Ok(approved)) => approved,
        Some(Err(danger)) => return Err(format!("slashing protection says {danger:?}")),
        None => return Err("slashing protection says nothing".to_string()),
    };
    let message = Message::block(&s, &contents.block);
    let signature = board
        .keys
        .sign(chain, &Job::approved(&approved, &message), end)?;
    let body = contents.signed(&signature);
    let status = nodes.publish(bodies::BLOCKS, SSZ, s.fork.name(), &body, end)?;
    let late = now().saturating_sub(board.clock.start_of(slot));
    if let Some(envelope) = &contents.envelope {
        let mut text = format!(
            "{} transactions and {} blobs, made after {made} ms and out after {late} ms",
            envelope.payload.transactions.len(),
            contents
                .block
                .body
                .signed_execution_payload_bid
                .message
                .blob_kzg_commitments
                .len()
        );
        if status == 202 {
            text.push_str(ALREADY);
        }
        match publish_payload(board, nodes, &s, duty, &contents) {
            Ok(late) => text.push_str(&format!(", its payload after {late} ms")),
            Err(reason) => text.push_str(&format!(", but its payload is missing: {reason}")),
        }
        return Ok(text);
    }
    let payload = &contents.block.body.execution_payload;
    let mut text = format!(
        "{} transactions and {} blobs, made after {made} ms and out after {late} ms",
        payload.transactions.len(),
        contents.block.body.blob_kzg_commitments.len()
    );
    if status == 202 {
        text.push_str(ALREADY);
    }
    Ok(text)
}

/// Signs the payload of a block that is out, and publishes it with its blobs. Gives when, in
/// milliseconds after the start of the slot. A node that doesn't know the block yet is asked
/// again.
fn publish_payload(
    board: &Board,
    nodes: &mut Nodes,
    s: &Spec,
    duty: &BlockDuty,
    contents: &Contents,
) -> Result<u64, String> {
    let envelope = contents.envelope.as_ref().ok_or("there is none")?;
    let end = board.end_of(duty.slot);
    let harmless = board.chain.payload(envelope);
    let job = Job::harmless(&duty.pubkey, &harmless);
    let signature = board.keys.sign(&board.chain, &job, end)?;
    let fields = [
        ("Content-Type", SSZ),
        ("Accept", JSON),
        ("Eth-Consensus-Version", s.fork.name()),
        ("Eth-Blob-Data-Included", "true"),
    ];
    let body = contents.signed_payload(&signature);
    let read = |_: &Response| Ok(());
    nodes.post(bodies::PAYLOADS, &fields, &body, read, end)?;
    Ok(now().saturating_sub(board.clock.start_of(duty.slot)))
}
