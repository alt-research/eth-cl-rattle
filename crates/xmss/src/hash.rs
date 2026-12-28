// The hashes that everything here is made of. Each one starts with the key's own number and
// says what it is for, so no two places hash the same.

use crate::{CHAINS, MESSAGE, NODE, Node, SEED};
use hashes::{keccak256, shake256, shake256_into};

/// What a hash is for, as in FIPS 205, and two kinds of leanXMSS's own.
const CHAIN: u8 = 0;
const LEAF: u8 = 1;
const TREE: u8 = 2;
const SECRETS: u8 = 5;
const SURROGATE: u8 = 8;
const KEYS: u8 = 9;

/// The bytes that say where a hash is in the key: a layer and a tree, which are always 0
/// here, a kind, and three numbers.
pub(crate) const PLACE: usize = 22;

/// How far the values of the chains start, after the key's number and the place.
const START: usize = NODE + PLACE;

/// What comes before the key's first and last leaf in what makes its number.
const TAG: &[u8; 8] = b"leanXMSS";

/// What comes before a message: FIPS 205's frame for a context, which is the scheme's name.
pub(crate) const FRAME: [u8; 20] = *b"\x00\x12leanXMSS:160-v1\x00\x00\x00";

/// The first 20 bytes of a hash.
pub(crate) fn cut(hash: &[u8; 32]) -> Node {
    let mut node = [0; NODE];
    node.copy_from_slice(&hash[..NODE]);
    node
}

/// A place in the key.
fn place(kind: u8, a: u32, b: u32, c: u32) -> [u8; PLACE] {
    let mut place = [0; PLACE];
    place[9] = kind;
    place[10..14].copy_from_slice(&a.to_be_bytes());
    place[14..18].copy_from_slice(&b.to_be_bytes());
    place[18..22].copy_from_slice(&c.to_be_bytes());
    place
}

/// Writes the key's number and a place to the start of a message.
fn begin(message: &mut [u8], own: &Node, kind: u8, a: u32, b: u32, c: u32) {
    if message.len() < START {
        return;
    }
    message[..NODE].copy_from_slice(own);
    message[NODE..START].copy_from_slice(&place(kind, a, b, c));
}

/// What a step of a chain hashes: where it is, and the value.
pub(crate) type StepInput = [u8; START + NODE];

/// The input of the step of a chain from a position, where it has some value.
pub(crate) fn step_input(own: &Node, leaf: u32, chain: u32, from: u8, value: &Node) -> StepInput {
    let mut message = [0; START + NODE];
    begin(&mut message, own, CHAIN, leaf, chain, from as u32);
    message[START..].copy_from_slice(value);
    message
}

/// The value of a chain at position `to`, from the one at position `from`, which is lower.
/// Each step hashes the value with the place of the step.
pub(crate) fn chain(own: &Node, leaf: u32, chain: u32, from: u8, to: u8, value: Node) -> Node {
    let mut message = step_input(own, leaf, chain, from, &value);
    let mut value = value;
    let mut at = from;
    while at < to {
        message[41] = at;
        message[START..].copy_from_slice(&value);
        value = cut(&keccak256(&message));
        at += 1;
    }
    value
}

/// What is hashed to a leaf of the tree: the ends of its chains.
pub(crate) fn leaf_input(
    own: &Node,
    leaf: u32,
    ends: &[Node; CHAINS],
) -> [u8; START + CHAINS * NODE] {
    let mut message = [0; START + CHAINS * NODE];
    begin(&mut message, own, LEAF, leaf, 0, 0);
    let mut i = 0;
    while i < CHAINS {
        let at = START + i * NODE;
        message[at..at + NODE].copy_from_slice(&ends[i]);
        i += 1;
    }
    message
}

/// A leaf of the tree.
pub(crate) fn leaf(own: &Node, leaf: u32, ends: &[Node; CHAINS]) -> Node {
    cut(&keccak256(&leaf_input(own, leaf, ends)))
}

/// What is hashed to node `index` at some height: the two below it.
pub(crate) fn parent_input(
    own: &Node,
    height: u32,
    index: u32,
    left: &Node,
    right: &Node,
) -> [u8; START + 2 * NODE] {
    let mut message = [0; START + 2 * NODE];
    begin(&mut message, own, TREE, 0, height, index);
    message[START..START + NODE].copy_from_slice(left);
    message[START + NODE..].copy_from_slice(right);
    message
}

/// Node `index` at some height, from the two below it.
pub(crate) fn parent(own: &Node, height: u32, index: u32, left: &Node, right: &Node) -> Node {
    cut(&keccak256(&parent_input(own, height, index, left, right)))
}

/// What SHAKE256 makes of the key's number, a place and the seed. Only the seed's holder can
/// know it.
fn secret_bytes(own: &Node, seed: &[u8; SEED], place: &[u8; PLACE], out: &mut [u8]) {
    let mut message = [0; NODE + PLACE + SEED];
    message[..NODE].copy_from_slice(own);
    message[NODE..START].copy_from_slice(place);
    message[START..].copy_from_slice(seed);
    shake256_into(&message, out);
}

/// Where the chains of a leaf start: one SHAKE256 for all of them.
pub(crate) fn starts(own: &Node, seed: &[u8; SEED], leaf: u32) -> [Node; CHAINS] {
    let mut bytes = [0; CHAINS * NODE];
    secret_bytes(own, seed, &place(SECRETS, leaf, 0, 0), &mut bytes);
    let mut starts = [[0; NODE]; CHAINS];
    let mut i = 0;
    while i < CHAINS {
        starts[i].copy_from_slice(&bytes[i * NODE..i * NODE + NODE]);
        i += 1;
    }
    starts
}

/// What stands for node 1 at a height that a key's leaves don't reach: the subtree over the
/// leaves from `2^height` to `2^(height + 1) - 1`, which the key doesn't have.
pub(crate) fn surrogate(own: &Node, seed: &[u8; SEED], height: u32) -> Node {
    let mut node = [0; NODE];
    secret_bytes(own, seed, &place(SURROGATE, 0, height, 1), &mut node);
    node
}

/// The key's own number, and the secret that its random numbers come from. They depend on
/// the seed and on the key's first and last leaf, 0 and `last`.
pub(crate) fn key_values(seed: &[u8; SEED], last: u32) -> (Node, [u8; 32]) {
    let mut message = [0; NODE + PLACE + SEED];
    message[..8].copy_from_slice(TAG);
    message[16..20].copy_from_slice(&last.to_be_bytes());
    message[NODE..START].copy_from_slice(&place(KEYS, 0, 0, 0));
    message[START..].copy_from_slice(seed);
    let both: [u8; NODE + 32] = shake256(&message);
    let mut own = [0; NODE];
    own.copy_from_slice(&both[..NODE]);
    let mut prf = [0; 32];
    prf.copy_from_slice(&both[NODE..]);
    (own, prf)
}

/// Where the search for a random number starts, for a message at a leaf. Nobody without the
/// secret can tell it.
pub(crate) fn first_random(prf: &[u8; 32], own: &Node, leaf: u32, message: &[u8; MESSAGE]) -> Node {
    let mut whole = [0; 32 + NODE + 20 + MESSAGE + 4];
    whole[..32].copy_from_slice(prf);
    whole[32..52].copy_from_slice(own);
    whole[52..72].copy_from_slice(&FRAME);
    whole[72..112].copy_from_slice(message);
    whole[112..].copy_from_slice(&leaf.to_be_bytes());
    cut(&keccak256(&whole))
}
