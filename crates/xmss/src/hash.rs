// The hashes that everything here is made of. Each one starts with the key's own number and
// says what it is for, so no two places hash the same.

use crate::{CHAINS, NODE, Node};
use hashes::keccak256;

/// What a hash is for, as in FIPS 205.
const CHAIN: u8 = 0;
const LEAF: u8 = 1;
const TREE: u8 = 2;

/// The bytes that say where a hash is in the key: a layer and a tree, which are always 0
/// here, a kind, and three numbers.
const PLACE: usize = 22;

/// How far the values of the chains start, after the key's number and the place.
const START: usize = NODE + PLACE;

/// The first 20 bytes of a hash.
fn cut(hash: &[u8; 32]) -> Node {
    let mut node = [0; NODE];
    node.copy_from_slice(&hash[..NODE]);
    node
}

/// Writes the key's number and the place to the start of a message.
fn begin(message: &mut [u8], own: &Node, kind: u8, a: u32, b: u32, c: u32) {
    if message.len() < START {
        return;
    }
    message[..NODE].copy_from_slice(own);
    message[29] = kind;
    message[30..34].copy_from_slice(&a.to_be_bytes());
    message[34..38].copy_from_slice(&b.to_be_bytes());
    message[38..42].copy_from_slice(&c.to_be_bytes());
}

/// The value of a chain at its end, position 3, from the one at some position.
pub(crate) fn walk(own: &Node, leaf: u32, chain: u32, from: u8, value: Node) -> Node {
    let mut message = [0; START + NODE];
    begin(&mut message, own, CHAIN, leaf, chain, 0);
    let mut value = value;
    let mut at = from;
    while at < 3 {
        message[41] = at;
        message[START..].copy_from_slice(&value);
        value = cut(&keccak256(&message));
        at += 1;
    }
    value
}

/// A leaf of the tree: the hash of the ends of its chains.
pub(crate) fn leaf(own: &Node, leaf: u32, ends: &[Node; CHAINS]) -> Node {
    let mut message = [0; START];
    begin(&mut message, own, LEAF, leaf, 0, 0);
    let mut whole = Vec::with_capacity(START + CHAINS * NODE);
    whole.extend_from_slice(&message);
    for end in ends {
        whole.extend_from_slice(end);
    }
    cut(&keccak256(&whole))
}

/// Node `index` at some height, from the two below it.
pub(crate) fn parent(own: &Node, height: u32, index: u32, left: &Node, right: &Node) -> Node {
    let mut message = [0; START + 2 * NODE];
    begin(&mut message, own, TREE, 0, height, index);
    message[START..START + NODE].copy_from_slice(left);
    message[START + NODE..].copy_from_slice(right);
    cut(&keccak256(&message))
}
