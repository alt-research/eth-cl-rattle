// Blocks: in each slot, one of all validators makes one.

use crate::board::{Board, log};
use crate::clock::{now, pause};
use crate::nodes::{Nodes, SSZ};
use http::Response;
use validator_core::answers::BlockDuty;
use validator_core::bodies;
use validator_core::checks::{Contents, check_block};
use validator_core::clock::Moment;

/// How long to wait before the next look at the clock.
const LOOK_MS: u64 = 5;

/// What the node says if the payload is a builder's, which only that builder can publish.
const BLINDED: &str = "Eth-Execution-Payload-Blinded";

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
            return Err("the block's payload is a builder's".to_string());
        }
        let contents = Contents::read(&s, &response.body)?;
        check_block(&s, &contents.block, duty, &randao, &board.fee_recipient)?;
        Ok(response.body.clone())
    };
    let path = bodies::new_block(slot, &randao, &board.graffiti);
    let bytes = nodes.get(&path, SSZ, read, end)?;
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
    let signature = board.keys.sign(&approved).ok_or("its key is missing")?;
    let body = contents.signed(&signature);
    let status = nodes.publish(bodies::BLOCKS, SSZ, s.fork.name(), &body, end)?;
    let late = now().saturating_sub(board.clock.start_of(slot));
    let payload = &contents.block.body.execution_payload;
    let mut text = format!(
        "{} transactions and {} blobs, made after {made} ms and out after {late} ms",
        payload.transactions.len(),
        contents.block.body.blob_kzg_commitments.len()
    );
    if status == 202 {
        text.push_str(", but the node had it already or can't use it");
    }
    Ok(text)
}
