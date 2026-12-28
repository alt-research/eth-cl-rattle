// Whether signatures are right.
//
// All hashes of a signature are Keccak-256 of short messages, and most don't need each other's
// results: the chains stand side by side, and so do several signatures. So each step is taken
// for all chains of a few signatures at once, then their leaves are hashed, and then each level
// of their paths, always as many at a time as fit into the processor's vectors.

use crate::hash::{FRAME, StepInput, cut, leaf_input, parent_input, step_input};
use crate::{CHAINS, HEIGHT, MESSAGE, NODE, Node, PUBLIC_KEY, SIGNATURE};
use hashes::{keccak256, keccak256_each};

/// The digits of each hash that is signed add up to this. Without that, who sees a
/// signature could go on along the chains, and sign another message.
const SUM: u32 = 160;

/// How many signatures are checked side by side. More don't fit into the processor's first
/// cache with the inputs of all their chains.
const GROUP: usize = 4;

/// A signature, with the key and the message that it should fit.
#[derive(Clone, Copy)]
pub struct Signed<'a> {
    pub public_key: &'a [u8; PUBLIC_KEY],
    pub message: &'a [u8; MESSAGE],
    pub signature: &'a [u8],
}

/// Bytes of a list, or zeros where it is too short.
fn node_at(bytes: &[u8], at: usize) -> Node {
    let mut node = [0; NODE];
    if let Some(found) = bytes.get(at..at.saturating_add(NODE))
        && found.len() == NODE
    {
        node.copy_from_slice(found);
    }
    node
}

/// What is hashed for the digits of a signature.
fn digits_input(
    own: &Node,
    root: &Node,
    leaf: u32,
    message: &[u8; MESSAGE],
    random: &Node,
) -> [u8; 4 * NODE + MESSAGE + 4] {
    let mut whole = [0; 4 * NODE + MESSAGE + 4];
    whole[..20].copy_from_slice(random);
    whole[20..40].copy_from_slice(own);
    whole[40..60].copy_from_slice(root);
    whole[60..80].copy_from_slice(&FRAME);
    whole[80..120].copy_from_slice(message);
    whole[120..].copy_from_slice(&leaf.to_be_bytes());
    whole
}

/// The digits in a hash. `None` if they have the wrong sum.
fn digits_of(hash: &[u8; 32]) -> Option<[u8; CHAINS]> {
    let mut digits = [0; CHAINS];
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < CHAINS {
        // Two bits each, the high ones first.
        let digit = hash[i / 4] >> (6 - 2 * (i % 4)) & 3;
        digits[i] = digit;
        sum = sum.wrapping_add(digit as u32);
        i += 1;
    }
    if sum == SUM { Some(digits) } else { None }
}

/// How far along each chain the signature of a message is. `None` if nobody can sign the
/// message with this random number.
pub(crate) fn digits(
    own: &Node,
    root: &Node,
    leaf: u32,
    message: &[u8; MESSAGE],
    random: &Node,
) -> Option<[u8; CHAINS]> {
    digits_of(&keccak256(&digits_input(own, root, leaf, message, random)))
}

/// The leaf that made a signature. `None` if it is too short to say.
pub fn leaf_of(signature: &[u8]) -> Option<u32> {
    let mut number = [0; 4];
    if let Some(found) = signature.get(..4)
        && found.len() == 4
    {
        number.copy_from_slice(found);
        return Some(u32::from_be_bytes(number));
    }
    None
}

/// A signature on its way to the root.
struct Path<'a> {
    /// Its place in its group.
    place: usize,
    own: Node,
    root: Node,
    leaf: u32,
    signature: &'a [u8],
    digits: [u8; CHAINS],
    /// How far its chains are, and in the end their ends.
    values: [Node; CHAINS],
    /// The leaf, and then the nodes above it.
    node: Node,
}

/// The values of a signature's chains.
fn values_of(signature: &[u8]) -> [Node; CHAINS] {
    let mut values = [[0; NODE]; CHAINS];
    for i in 0..CHAINS {
        values[i] = node_at(signature, 4 + NODE + i * NODE);
    }
    values
}

/// The signatures of a group whose digits have the right sum, each at the start of its way. The
/// others are wrong.
fn start<'a>(group: &[Signed<'a>]) -> Vec<Path<'a>> {
    let mut inputs = Vec::with_capacity(group.len());
    for signed in group {
        let own = node_at(signed.public_key, 0);
        let root = node_at(signed.public_key, NODE);
        let leaf = leaf_of(signed.signature).unwrap_or(0);
        let random = node_at(signed.signature, 4);
        inputs.push(digits_input(&own, &root, leaf, signed.message, &random));
    }
    let mut hashes = Vec::with_capacity(group.len());
    keccak256_each(&inputs, &mut hashes);
    let mut paths = Vec::with_capacity(group.len());
    for (place, (signed, hash)) in group.iter().zip(&hashes).enumerate() {
        if signed.signature.len() == SIGNATURE
            && let Some(leaf) = leaf_of(signed.signature)
            && let Some(digits) = digits_of(hash)
        {
            paths.push(Path {
                place,
                own: node_at(signed.public_key, 0),
                root: node_at(signed.public_key, NODE),
                leaf,
                signature: signed.signature,
                digits,
                values: values_of(signed.signature),
                node: [0; NODE],
            });
        }
    }
    paths
}

/// Takes the step from a position on all chains that are there.
fn take_step(
    paths: &mut [Path],
    from: u8,
    inputs: &mut Vec<StepInput>,
    hashes: &mut Vec<[u8; 32]>,
) {
    inputs.clear();
    for path in paths.iter() {
        for i in 0..CHAINS {
            if path.digits[i] <= from {
                let value = &path.values[i];
                inputs.push(step_input(&path.own, path.leaf, i as u32, from, value));
            }
        }
    }
    hashes.clear();
    keccak256_each(inputs, hashes);
    let mut next = 0usize;
    for path in paths.iter_mut() {
        for i in 0..CHAINS {
            if path.digits[i] <= from {
                if let Some(hash) = hashes.get(next) {
                    path.values[i] = cut(hash);
                }
                next = next.saturating_add(1);
            }
        }
    }
}

/// Goes on to the ends of all chains, and hashes those to the leaves.
fn find_leaves(paths: &mut [Path]) {
    let mut inputs = Vec::with_capacity(GROUP * CHAINS);
    let mut hashes = Vec::with_capacity(GROUP * CHAINS);
    for from in 0..3 {
        take_step(paths, from, &mut inputs, &mut hashes);
    }
    let mut inputs = Vec::with_capacity(paths.len());
    for path in paths.iter() {
        inputs.push(leaf_input(&path.own, path.leaf, &path.values));
    }
    take_nodes(paths, &inputs, &mut hashes);
}

/// Makes the hash of its input the node of each path.
fn take_nodes<const N: usize>(paths: &mut [Path], inputs: &[[u8; N]], hashes: &mut Vec<[u8; 32]>) {
    hashes.clear();
    keccak256_each(inputs, hashes);
    for (path, hash) in paths.iter_mut().zip(hashes.iter()) {
        path.node = cut(hash);
    }
}

/// Goes from the leaves up to the roots.
fn climb(paths: &mut [Path]) {
    let mut inputs = Vec::with_capacity(paths.len());
    let mut hashes = Vec::with_capacity(paths.len());
    for height in 0..HEIGHT {
        inputs.clear();
        for path in paths.iter() {
            let sibling = node_at(path.signature, 4 + NODE + CHAINS * NODE + height * NODE);
            let index = path.leaf >> height;
            let (left, right) = if index & 1 == 1 {
                (&sibling, &path.node)
            } else {
                (&path.node, &sibling)
            };
            let above = height as u32 + 1;
            inputs.push(parent_input(&path.own, above, index >> 1, left, right));
        }
        take_nodes(paths, &inputs, &mut hashes);
    }
}

/// Whether each of these signatures is right, with whichever leaves made them.
pub fn which_are_right(all: &[Signed]) -> Vec<bool> {
    let mut out = Vec::with_capacity(all.len());
    for group in all.chunks(GROUP) {
        let mut paths = start(group);
        find_leaves(&mut paths);
        climb(&mut paths);
        let mut are_right = vec![false; group.len()];
        for path in &paths {
            if let Some(is_right) = are_right.get_mut(path.place) {
                *is_right = path.node == path.root;
            }
        }
        out.extend_from_slice(&are_right);
    }
    out
}

/// Whether a signature of a message is right, with whichever leaf made it.
pub fn verify(public_key: &[u8; PUBLIC_KEY], message: &[u8; MESSAGE], signature: &[u8]) -> bool {
    let signed = Signed {
        public_key,
        message,
        signature,
    };
    which_are_right(&[signed]) == [true]
}
