// `beacon follow`: follows the chain of another node through its Beacon API.
//
// The other node is only trusted for the first state, for whether the blobs of a block are
// there, and for not leaving out blocks. While nothing else is to be done, the blocks from
// before the first state come from it too, as older.rs says.

use crate::clock::pause;
use crate::node::{Node, Origin, Patience, Settings, insist, open};
use crate::older::Older;
use crate::source::Source;
use follow::{Ask, Block, Planner};
use json::to_hex;
use types::Root;

/// How long to wait before the node is asked for its head again.
const PAUSE_MS: u64 = 500;

/// How often the same thing is asked for before the node is asked for its head again.
const MOST_TRIES: u64 = 3;

/// How many blocks are added before the head is looked for and saved, while the node's
/// head is far away.
const BATCH: u64 = 32;

/// Follows the chain until something is wrong with it.
/// `roots` is a file of the roots of TLS for an https:// `url`, instead of the system's.
pub fn follow(settings: &Settings, url: &str, roots: Option<&str>) -> Result<bool, String> {
    let mut source = Source::new(url, roots)?;
    let genesis = insist(|| source.genesis());
    let mut node = open(settings, genesis, Origin::Source(&mut source))?;
    run(&mut node, &mut source)
}

fn run(node: &mut Node, source: &mut Source) -> Result<bool, String> {
    let slot = node.newest_slot();
    let mut planner = Planner::new(slot);
    let mut patience = Patience::new();
    let mut older = Older::new(node);
    let mut since = 0u64;
    loop {
        let ask = planner.next();
        let answer = match ask {
            Ask::Head => match source.head() {
                Ok(head) => {
                    patience.succeed();
                    node.tick();
                    if node.store.find(&head.root).is_some() {
                        // All that the node has is here.
                        since = 0;
                        node.finds_engine();
                        node.settle()?;
                        // From Gloas on, its payload comes a bit later, or not at all.
                        if let Some(root) = node.payload_of_head() {
                            match source.envelope_of(&root) {
                                Ok(Some(ssz)) => add_payload(node, &root, ssz)?,
                                Ok(None) => {}
                                Err(reason) => patience.fail(reason),
                            }
                            node.settle()?;
                        }
                        if older.run(node, source) == 0 {
                            pause(PAUSE_MS);
                        }
                    } else {
                        planner.go_to(head);
                    }
                    continue;
                }
                Err(reason) => Err(reason),
            },
            Ask::BlockAt(slot) => source.block_at(node.settings.spec, slot),
            Ask::BlockOf(root) => source.block_of(node.settings.spec, &root),
        };
        let block = match answer {
            Ok(block) => {
                patience.succeed();
                block
            }
            Err(reason) => {
                patience.fail(reason);
                // By then there can be another head.
                if patience.failures >= MOST_TRIES {
                    planner.forget();
                }
                continue;
            }
        };
        let is_parent_known = match &block {
            Some(block) => node.store.find(&block.signed.message.parent_root).is_some(),
            None => false,
        };
        let final_slot = node
            .store
            .finalized
            .epoch
            .saturating_mul(node.settings.spec.slots_per_epoch);
        let blocks = match planner.take(block, is_parent_known, final_slot) {
            Ok(blocks) => blocks,
            Err(reason) => {
                patience.fail(reason.to_string());
                continue;
            }
        };
        for block in blocks {
            if let Some(root) = node.payload_before(&block.signed.message) {
                let answer = match source.envelope_of(&root) {
                    Ok(Some(ssz)) => Ok(ssz),
                    Ok(None) => Err(format!(
                        "the node doesn't have the payload of {}",
                        to_hex(&root)
                    )),
                    Err(reason) => Err(reason),
                };
                match answer {
                    Ok(ssz) => add_payload(node, &root, ssz)?,
                    Err(reason) => {
                        patience.fail(reason);
                        planner.forget();
                        break;
                    }
                }
            }
            add(node, block)?;
            since = since.saturating_add(1);
            if since >= BATCH {
                since = 0;
                node.settle()?;
            }
        }
    }
}

/// Adds the payload of a block, which came from the other node.
fn add_payload(node: &mut Node, root: &Root, ssz: Vec<u8>) -> Result<(), String> {
    node.add_payload(root, ssz)
        .map_err(|reason| format!("the payload of {} isn't valid: {reason}", to_hex(root)))
}

/// Adds a block that came from the other node, and saves it.
fn add(node: &mut Node, block: Block) -> Result<(), String> {
    // The other node has checked it as well, so one of the two is wrong, and going on
    // would lead nowhere.
    node.add(&block.signed).map_err(|reason| {
        let place = block.place;
        format!(
            "{} {} isn't valid: {reason}",
            place.slot,
            to_hex(&place.root)
        )
    })?;
    node.save(block, Vec::new())
}
