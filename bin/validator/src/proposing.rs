// Blocks: in each slot, one of all validators makes one. From Gloas on, it signs the block's
// payload, too, and publishes it right after the block.
//
// Up to Fulu, a node can give a blinded block, with only the header of a builder's payload,
// if the validators want that. Once that is signed, only the builder can publish the block. If
// it doesn't, the slot is lost: slashing protection refuses any other block of the slot.
// From Gloas on, a block can take the bid of a builder instead, who publishes the payload
// after it. If the payload doesn't come, the block stays, without it.
//
// A block that isn't right is never signed. If builders may take part, a node is asked again
// then, for a block without them.

use crate::board::{Board, Builders, log};
use crate::clock::{now, pause};
use crate::distributed::{block_bytes, randao_of};
use crate::keeper::Approved;
use crate::keys::Job;
use crate::nodes::{JSON, Nodes, SSZ};
use http::Response;
use types::builder::{BlindedBeaconBlock, SignedBlindedBeaconBlock};
use types::{BeaconBlock, Fork, Pubkey, Reveal, SignedBeaconBlock, Spec, Ssz, encode, key_in};
use validator_core::answers::BlockDuty;
use validator_core::checks::{Contents, check_bid_block, check_blinded, check_block};
use validator_core::clock::Moment;
use validator_core::signing::{Message, Promise};
use validator_core::{bodies, builders};

/// How long to wait before the next look at the clock.
const LOOK_MS: u64 = 5;

/// What the node says if the payload is a builder's, which only that builder can publish.
const BLINDED: &str = "Eth-Execution-Payload-Blinded";
/// The same from Gloas on, the other way round.
const INCLUDED: &str = "Eth-Execution-Payload-Included";

/// The builder whose bid a block takes, if the node asked it itself, from Gloas on.
const BUILDER_URL: &str = "Eth-Builder-Url";

/// Whose payload a block that a node made has.
#[derive(Clone, PartialEq, Eq)]
enum Made {
    /// The node's own.
    Own,
    /// A builder's, of which the block only has the header, up to Fulu.
    Blinded,
    /// A builder's, from Gloas on, whose bid the block takes, and the builder's address if the
    /// node asked it for the bid.
    Bid(Option<String>),
}

/// What a status of 202 means.
const ALREADY: &str = ", but the node had it already or can't use it";

/// What a validator reveals in its block of a slot.
struct Ahead {
    slot: u64,
    pubkey: Pubkey,
    reveal: Reveal,
}

/// Makes the reveal of a block in the next slot, from Izar on, so that the block needn't wait
/// for it.
fn look_ahead(board: &Board, slot: u64, ahead: &mut Option<Ahead>) {
    let Some(duty) = board.facts.lock().duties.block_at(slot) else {
        return;
    };
    let pubkey = duty.pubkey;
    let is_there = match ahead {
        Some(known) => known.slot == slot && known.pubkey == pubkey,
        None => false,
    };
    if is_there || key_in(&pubkey).is_none() {
        return;
    }
    if let Some(reveal) = board.keys.reveal(&pubkey, slot) {
        *ahead = Some(Ahead {
            slot,
            pubkey,
            reveal,
        });
    }
}

pub fn run(board: &Board) {
    let mut nodes = Nodes::new(board);
    let mut done = None;
    let mut ahead = None;
    while !board.is_over() {
        // The genesis is the block of slot 0.
        if let Some(slot) = board.slot()
            && slot > 0
            && done != Some(slot)
        {
            let (duty, is_free) = {
                let facts = board.facts.lock();
                let duty = facts.duties.block_at(slot);
                let is_free = duty.is_some_and(|duty| facts.lookout.may_sign(&duty.pubkey));
                (duty, is_free)
            };
            if let Some(duty) = duty {
                done = Some(slot);
                if board.keys.has(&duty.pubkey) && board.may_sign(slot) && is_free {
                    propose(board, &mut nodes, &duty, ahead.take());
                }
            } else if now() > board.clock.due(&board.chain.spec, slot, Moment::Vote) {
                // Nobody would vote for a block that comes this late.
                done = Some(slot);
            }
        } else if let Some(slot) = board.slot() {
            look_ahead(board, slot.saturating_add(1), &mut ahead);
        }
        pause(LOOK_MS);
    }
}

fn propose(board: &Board, nodes: &mut Nodes, duty: &BlockDuty, ahead: Option<Ahead>) {
    let (slot, index) = (duty.slot, duty.validator_index);
    match make(board, nodes, duty, ahead) {
        Ok(text) => log(&format!("slot {slot}: block by validator {index}: {text}")),
        Err(reason) => log(&format!(
            "slot {slot}: block by validator {index} missed: {reason}"
        )),
    }
}

/// What a proposer reveals: its signature of the epoch, or from Izar on the secret of the
/// slot, which may have been made ahead.
fn reveal(board: &Board, duty: &BlockDuty, ahead: Option<Ahead>) -> Result<Reveal, String> {
    if key_in(&duty.pubkey).is_none() {
        let harmless = board.chain.randao(duty.slot);
        let job = Job::harmless(&duty.pubkey, &harmless);
        let seal = board
            .keys
            .sign(&board.chain, &job, board.end_of(duty.slot))?;
        return Ok(Reveal::Signature(seal.signature));
    }
    if let Some(ahead) = ahead
        && ahead.slot == duty.slot
        && ahead.pubkey == duty.pubkey
    {
        return Ok(ahead.reveal);
    }
    board
        .keys
        .reveal(&duty.pubkey, duty.slot)
        .ok_or_else(|| "its key has no secret for the slot".to_string())
}

/// Has a node make a block, and checks it. Gives whose payload it has, and its bytes. A
/// builder's payload is only taken with `builders`, which say what the user wants of them.
fn ask_for_block(
    board: &Board,
    nodes: &mut Nodes,
    s: &Spec,
    duty: &BlockDuty,
    ours: &Reveal,
    builders: Option<&Builders>,
) -> Result<(Made, Vec<u8>), String> {
    let slot = duty.slot;
    let end = board.end_of(slot);
    let graffiti = board.graffiti_of(&duty.pubkey);
    let read = |response: &Response| {
        if let Some(blinded) = response.field(BLINDED)
            && !blinded.eq_ignore_ascii_case("false")
        {
            if builders.is_none() || s.has(Fork::Gloas) {
                return Err("the block's payload is a builder's".to_string());
            }
            let bytes = block_bytes(board, s, response, true)?;
            let block = BlindedBeaconBlock::read(s, &bytes).map_err(|fault| fault.name())?;
            let Reveal::Signature(randao) = randao_of(board, ours, &block.body.randao_reveal)
            else {
                return Err("a blinded block has no such reveal".to_string());
            };
            check_blinded(s, &block, duty, &randao)?;
            return Ok((Made::Blinded, bytes));
        }
        if s.has(Fork::Gloas)
            && let Some(included) = response.field(INCLUDED)
            && !included.eq_ignore_ascii_case("true")
        {
            if builders.is_none() {
                return Err("the block came without its payload".to_string());
            }
            let block = BeaconBlock::read(s, &response.body).map_err(|fault| fault.name())?;
            let found = &block
                .body
                .signed_execution_payload_bid
                .message
                .fee_recipient;
            let recipient = board.fee_recipient_in(slot, &duty.pubkey, found);
            let randao = randao_of(board, ours, &block.body.randao_reveal);
            check_bid_block(s, &block, duty, &randao, &recipient)?;
            // It goes back with the block, in a head of its own, so it can't hold a line end.
            let url = response
                .field(BUILDER_URL)
                .filter(|url| url.bytes().all(|byte| byte.is_ascii_graphic()))
                .map(str::to_string);
            return Ok((Made::Bid(url), response.body.clone()));
        }
        let bytes = block_bytes(board, s, response, false)?;
        {
            let contents = Contents::read(s, &bytes)?;
            let body = &contents.block.body;
            let found = if s.has(Fork::Gloas) {
                &body.signed_execution_payload_bid.message.fee_recipient
            } else {
                &body.execution_payload.fee_recipient
            };
            let recipient = board.fee_recipient_in(slot, &duty.pubkey, found);
            let randao = randao_of(board, ours, &body.randao_reveal);
            check_block(s, &contents, duty, &randao, &recipient)?;
        }
        Ok((Made::Own, bytes))
    };
    if s.has(Fork::Gloas) {
        let path = bodies::new_late_block(slot, ours, &graffiti);
        let fields = [
            ("Content-Type", JSON),
            ("Accept", SSZ),
            ("Eth-Consensus-Version", s.fork.name()),
        ];
        let body = match builders {
            Some(builders) => {
                // Only the builders for which the proposer has signed a request ahead.
                let auths = board
                    .facts
                    .lock()
                    .auths
                    .iter()
                    .find(|(wanted, pubkey, _)| *wanted == slot && *pubkey == duty.pubkey)
                    .map(|(_, _, auths)| auths.clone())
                    .unwrap_or_default();
                let config = builders::config(&builders.of(&duty.pubkey), slot, &auths);
                bodies::builder_config(s, &config)
            }
            None => bodies::NO_BUILDERS.to_vec(),
        };
        nodes.post(&path, &fields, &body, read, end)
    } else {
        let boost = board
            .builders
            .as_ref()
            .map_or(0, |builders| builders.boost_factor);
        let path = bodies::new_block(slot, ours, &graffiti, boost);
        nodes.get(&path, SSZ, read, end)
    }
}

/// Has a node make a block, signs it and publishes it. Once a block is signed, it's that one
/// or none, whatever happens.
fn make(
    board: &Board,
    nodes: &mut Nodes,
    duty: &BlockDuty,
    ahead: Option<Ahead>,
) -> Result<String, String> {
    let chain = &board.chain;
    let slot = duty.slot;
    let s = chain.spec_at(slot);
    let end = board.end_of(slot);
    let ours = reveal(board, duty, ahead)?;
    let builders = board.builders.as_ref();
    let mut found = ask_for_block(board, nodes, &s, duty, &ours, builders);
    if let Err(reason) = &found
        && builders.is_some()
        && now() < end
    {
        // Nothing is signed yet, so the slot isn't lost.
        log(&format!(
            "slot {slot}: no block with builders, so one is made without them: {reason}"
        ));
        found = ask_for_block(board, nodes, &s, duty, &ours, None);
    }
    let (whose, bytes) = found?;
    let made = now().saturating_sub(board.clock.start_of(slot));
    match whose {
        Made::Blinded => return propose_blinded(board, nodes, &s, duty, &bytes, made),
        Made::Bid(url) => return propose_bid(board, nodes, &s, duty, &bytes, made, url),
        Made::Own => {}
    }
    let contents = Contents::read(&s, &bytes)?;
    let approved = approve(board, chain.block(&duty.pubkey, &contents.block))?;
    let message = Message::block(&s, &contents.block);
    let seal = board
        .keys
        .sign(chain, &Job::approved(&approved, &message), end)?;
    let body = contents.signed(&seal);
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
    let end = board.end_of(duty.slot);
    let approved = approve(board, board.chain.blinded_block(&duty.pubkey, &block))?;
    let message = Message::blinded_block(s, &block);
    let seal = board
        .keys
        .sign(&board.chain, &Job::approved(&approved, &message), end)?;
    let header = &block.body.execution_payload_header;
    let text = format!(
        "a builder's payload {} with {} blobs, made after {made} ms",
        json::to_hex(&header.block_hash),
        block.body.blob_kzg_commitments.len()
    );
    let signed = SignedBlindedBeaconBlock {
        message: block,
        signature: seal.signature,
    };
    let body = encode(s, &signed);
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

/// Signs a block that takes a builder's bid, and publishes it. The builder publishes the
/// payload.
fn propose_bid(
    board: &Board,
    nodes: &mut Nodes,
    s: &Spec,
    duty: &BlockDuty,
    bytes: &[u8],
    made: u64,
    url: Option<String>,
) -> Result<String, String> {
    let block = BeaconBlock::read(s, bytes).map_err(|fault| fault.name())?;
    let end = board.end_of(duty.slot);
    let approved = approve(board, board.chain.block(&duty.pubkey, &block))?;
    let message = Message::block(s, &block);
    let seal = board
        .keys
        .sign(&board.chain, &Job::approved(&approved, &message), end)?;
    let bid = &block.body.signed_execution_payload_bid.message;
    let text = format!(
        "the bid of builder {} for {} Gwei with {} blobs, made after {made} ms",
        bid.builder_index,
        bid.value,
        bid.blob_kzg_commitments.len()
    );
    let signed = SignedBeaconBlock {
        message: block,
        signature: seal.signature,
        pq_signature: seal.pq_signature,
    };
    let body = encode(s, &signed);
    // The node hands the block to the builder that it asked for the bid.
    let mut fields = vec![
        ("Content-Type", SSZ),
        ("Accept", JSON),
        ("Eth-Consensus-Version", s.fork.name()),
    ];
    if let Some(url) = &url {
        fields.push((BUILDER_URL, url.as_str()));
    }
    let published = |response: &Response| Ok(response.status);
    let status = nodes.post(bodies::BLOCKS, &fields, &body, published, end)?;
    let late = now().saturating_sub(board.clock.start_of(duty.slot));
    let already = if status == 202 { ALREADY } else { "" };
    let to = match &url {
        Some(url) => format!(", also to {url}"),
        None => String::new(),
    };
    Ok(format!("{text}, out after {late} ms{to}{already}"))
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
    let seal = board.keys.sign(&board.chain, &job, end)?;
    let fields = [
        ("Content-Type", SSZ),
        ("Accept", JSON),
        ("Eth-Consensus-Version", s.fork.name()),
        ("Eth-Blob-Data-Included", "true"),
    ];
    let body = contents.signed_payload(&seal);
    let read = |_: &Response| Ok(());
    nodes.post(bodies::PAYLOADS, &fields, &body, read, end)?;
    Ok(now().saturating_sub(board.clock.start_of(duty.slot)))
}
