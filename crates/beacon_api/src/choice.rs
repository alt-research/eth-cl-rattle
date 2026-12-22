// `debug/fork_choice`: all nodes of the fork choice. Version 1, which is deprecated, has
// one node per block. Version 2 has one per block and payload status, as Gloas has them.

use crate::duties::{Answered, put_list, refused};
use crate::exploring::{ChoiceNode, Exploring, ForkChoice, PayloadState, Validity};
use crate::node::Node;
use crate::response::Response;
use crate::text::{Object, put};
use crate::values::ToJson;
use types::Spec;

pub(crate) fn is_path(parts: &[&str]) -> bool {
    matches!(parts, ["eth", "v1" | "v2", "debug", "fork_choice"])
}

pub(crate) fn get<N: Node + Exploring>(node: &mut N, version: &str) -> Answered {
    let s = node.spec().clone();
    let choice = node.fork_choice().map_err(refused)?;
    let mut body = Vec::new();
    if version == "v2" {
        let mut object = Object::open(&mut body);
        object.name(&mut body, "data");
        put_choice(&s, &choice, true, &mut body);
        object.close(&mut body);
    } else {
        put_choice(&s, &choice, false, &mut body);
    }
    Ok(Response::json(body))
}

fn state_name(state: PayloadState) -> &'static str {
    match state {
        PayloadState::Pending => "pending",
        PayloadState::Empty => "empty",
        PayloadState::Full => "full",
    }
}

fn validity_name(validity: Validity) -> &'static str {
    match validity {
        Validity::Valid => "valid",
        Validity::Invalid => "invalid",
        Validity::Optimistic => "optimistic",
    }
}

/// Version 1 has the nodes of blocks: those whose parent is another block.
fn is_of_block(node: &ChoiceNode) -> bool {
    node.parent_root != node.root
}

fn put_choice(s: &Spec, choice: &ForkChoice, is_v2: bool, out: &mut Vec<u8>) {
    let mut nodes = Vec::new();
    for node in &choice.nodes {
        if is_v2 || is_of_block(node) {
            nodes.push(*node);
        }
    }
    let mut object = Object::open(out);
    object.name(out, "justified_checkpoint");
    choice.justified.put_json(s, out);
    object.name(out, "finalized_checkpoint");
    choice.finalized.put_json(s, out);
    object.name(out, "fork_choice_nodes");
    put_list(out, &nodes, |node, out| {
        if is_v2 {
            put_node_v2(s, node, out);
        } else {
            put_node(node, out);
        }
    });
    object.name(out, "extra_data");
    put(out, "{}");
    object.close(out);
}

fn put_node(node: &ChoiceNode, out: &mut Vec<u8>) {
    let mut object = Object::open(out);
    object.number(out, "slot", node.slot);
    object.hex(out, "block_root", &node.root);
    object.hex(out, "parent_root", &node.parent_root);
    object.number(out, "justified_epoch", node.justified.epoch);
    object.number(out, "finalized_epoch", node.finalized.epoch);
    object.number(out, "weight", node.weight);
    object.text(out, "validity", validity_name(node.validity));
    object.hex(out, "execution_block_hash", &node.execution_block_hash);
    object.name(out, "extra_data");
    put(out, "{}");
    object.close(out);
}

fn put_node_v2(s: &Spec, node: &ChoiceNode, out: &mut Vec<u8>) {
    let mut object = Object::open(out);
    object.number(out, "slot", node.slot);
    object.hex(out, "block_root", &node.root);
    object.text(out, "payload_status", state_name(node.state));
    object.hex(out, "parent_root", &node.parent_root);
    match node.parent_state {
        Some(state) => object.text(out, "parent_payload_status", state_name(state)),
        None => {
            object.name(out, "parent_payload_status");
            put(out, "null");
        }
    }
    object.name(out, "justified_checkpoint");
    node.justified.put_json(s, out);
    object.name(out, "finalized_checkpoint");
    node.finalized.put_json(s, out);
    object.number(out, "weight", node.weight);
    object.text(out, "validity", validity_name(node.validity));
    object.hex(out, "execution_block_hash", &node.execution_block_hash);
    object.number(out, "payload_attester_count", node.payload_votes);
    object.number(out, "payload_availability_yes_count", node.payload_present);
    object.number(
        out,
        "payload_data_availability_yes_count",
        node.payload_available,
    );
    object.name(out, "extra_data");
    put(out, "{}");
    object.close(out);
}
