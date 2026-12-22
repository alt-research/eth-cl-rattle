// Blocks: in each slot, one of all validators makes one. From Gloas on, it signs the block's
// payload, too, and publishes it right after the block.
//
// Up to Fulu, a node can give a blinded block, with only the header of a builder's payload,
// if the validators want that. Once that is signed, only the builder can publish the block. If
// it doesn't, the slot is lost: slashing protection refuses any other block of the slot.

use crate::board::{Board, log};
use crate::clock::{now, pause};
use crate::keeper::Approved;
use crate::nodes::{JSON, Nodes, SSZ};
use http::Response;
use types::builder::{BlindedBeaconBlock, SignedBlindedBeaconBlock};
use types::{Fork, Spec, Ssz, encode};
use validator_core::answers::BlockDuty;
use validator_core::bodies;
use validator_core::checks::{Contents, check_blinded, check_block};
use validator_core::clock::Moment;
use validator_core::signing::Promise;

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
    let randao = board
        .keys
        .sign_harmless(&duty.pubkey, &chain.randao(slot))
        .ok_or("its key is missing")?;
    let read = |response: &Response| {
        if let Some(blinded) = response.field(BLINDED)
            && !blinded.eq_ignore_ascii_case("false")
        {
            if board.builders.is_none() || s.has(Fork::Gloas) {
                return Err("the block's payload is a builder's".to_string());
            }
            let block =
                BlindedBeaconBlock::read(&s, &response.body).map_err(|fault| fault.name())?;
            check_blinded(&s, &block, duty, &randao)?;
            return Ok((true, response.body.clone()));
        }
        if s.has(Fork::Gloas)
            && let Some(included) = response.field(INCLUDED)
            && !included.eq_ignore_ascii_case("true")
        {
            return Err("the block came without its payload".to_string());
        }
        let contents = Contents::read(&s, &response.body)?;
        check_block(&s, &contents, duty, &randao, &board.fee_recipient)?;
        Ok((false, response.body.clone()))
    };
    let (is_blinded, bytes) = if s.has(Fork::Gloas) {
        let path = bodies::new_late_block(slot, &randao, &board.graffiti);
        let fields = [
            ("Content-Type", JSON),
            ("Accept", SSZ),
            ("Eth-Consensus-Version", s.fork.name()),
        ];
        nodes.post(&path, &fields, bodies::NO_BUILDERS, read, end)?
    } else {
        let boost = board.builders.map_or(0, |builders| builders.boost_factor);
        let path = bodies::new_block(slot, &randao, &board.graffiti, boost);
        nodes.get(&path, SSZ, read, end)?
    };
    let made = now().saturating_sub(board.clock.start_of(slot));
    if is_blinded {
        return propose_blinded(board, nodes, &s, duty, &bytes, made);
    }
    let contents = Contents::read(&s, &bytes)?;
    let approved = approve(board, chain.block(&duty.pubkey, &contents.block))?;
    let signature = board.keys.sign(&approved).ok_or("its key is missing")?;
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

/// Has slashing protection write down a block before it is signed.
fn approve(board: &Board, promise: Promise) -> Result<Approved, String> {
    let mut answers = match board.keeper.lock().approve(&[promise]) {
        Ok(answers) => answers,
        Err(reason) => {
            board.stop(reason.clone());
            return Err(reason);
        }
    };
    match answers.pop() {
        Some(Ok(approved)) => Ok(approved),
        Some(Err(danger)) => Err(format!("slashing protection says {danger:?}")),
        None => Err("slashing protection says nothing".to_string()),
    }
}

/// Signs a block with a builder's payload, and hands it to a node, which hands it to the
/// builder. It isn't asked for again, whatever happens.
fn propose_blinded(
    board: &Board,
    nodes: &mut Nodes,
    s: &Spec,
    duty: &BlockDuty,
    bytes: &[u8],
    made: u64,
) -> Result<String, String> {
    let block = BlindedBeaconBlock::read(s, bytes).map_err(|fault| fault.name())?;
    let approved = approve(board, board.chain.blinded_block(&duty.pubkey, &block))?;
    let signature = board.keys.sign(&approved).ok_or("its key is missing")?;
    let header = &block.body.execution_payload_header;
    let text = format!(
        "a builder's payload {} with {} blobs, made after {made} ms",
        json::to_hex(&header.block_hash),
        block.body.blob_kzg_commitments.len()
    );
    let signed = SignedBlindedBeaconBlock {
        message: block,
        signature,
    };
    let body = encode(s, &signed);
    let end = board.end_of(duty.slot);
    let published = nodes.publish(bodies::BLINDED_BLOCKS, SSZ, s.fork.name(), &body, end);
    let late = now().saturating_sub(board.clock.start_of(duty.slot));
    match published {
        Ok(202) => Ok(format!("{text}, out after {late} ms{ALREADY}")),
        Ok(_) => Ok(format!("{text}, out after {late} ms")),
        Err(reason) => Err(format!(
            "{text}, but no node could hand it to the builder after {late} ms: {reason}"
        )),
    }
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
    let signature = board
        .keys
        .sign_harmless(&duty.pubkey, &board.chain.payload(envelope))
        .ok_or("its key is missing")?;
    let fields = [
        ("Content-Type", SSZ),
        ("Accept", JSON),
        ("Eth-Consensus-Version", s.fork.name()),
        ("Eth-Blob-Data-Included", "true"),
    ];
    let body = contents.signed_payload(&signature);
    let end = board.end_of(duty.slot);
    let read = |_: &Response| Ok(());
    nodes.post(bodies::PAYLOADS, &fields, &body, read, end)?;
    Ok(now().saturating_sub(board.clock.start_of(duty.slot)))
}
