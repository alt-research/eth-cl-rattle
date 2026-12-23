// Whether a signature is right.

use crate::hash::{leaf, parent, walk};
use crate::{CHAINS, HEIGHT, MESSAGE, NODE, Node, PUBLIC_KEY, SIGNATURE};
use hashes::keccak256;

/// What comes before a message: FIPS 205's frame for a context, which is the scheme's name.
const FRAME: [u8; 20] = *b"\x00\x12leanXMSS:160-v1\x00\x00\x00";

/// The digits of each hash that is signed add up to this. Without that, who sees a
/// signature could go on along the chains, and sign another message.
const SUM: u32 = 160;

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

/// How far along each chain the signature of a message is. `None` if nobody can sign the
/// message with this random number.
pub(crate) fn digits(
    own: &Node,
    root: &Node,
    leaf: u32,
    message: &[u8; MESSAGE],
    random: &Node,
) -> Option<[u8; CHAINS]> {
    let mut whole = [0; 4 * NODE + MESSAGE + 4];
    whole[..20].copy_from_slice(random);
    whole[20..40].copy_from_slice(own);
    whole[40..60].copy_from_slice(root);
    whole[60..80].copy_from_slice(&FRAME);
    whole[80..120].copy_from_slice(message);
    whole[120..].copy_from_slice(&leaf.to_be_bytes());
    let hash = keccak256(&whole);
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

/// Whether a signature of a message is right, with whichever leaf made it.
pub fn verify(public_key: &[u8; PUBLIC_KEY], message: &[u8; MESSAGE], signature: &[u8]) -> bool {
    if signature.len() != SIGNATURE {
        return false;
    }
    let own = node_at(public_key, 0);
    let root = node_at(public_key, NODE);
    let Some(number) = leaf_of(signature) else {
        return false;
    };
    let Some(digits) = digits(&own, &root, number, message, &node_at(signature, 4)) else {
        return false;
    };
    let mut ends = [[0; NODE]; CHAINS];
    let mut i = 0;
    while i < CHAINS {
        let value = node_at(signature, 4 + NODE + i * NODE);
        ends[i] = walk(&own, number, i as u32, digits[i], value);
        i += 1;
    }
    let mut node = leaf(&own, number, &ends);
    let mut index = number;
    let mut height = 0;
    while height < HEIGHT {
        let sibling = node_at(signature, 4 + NODE + CHAINS * NODE + height * NODE);
        let is_right = index & 1 == 1;
        index >>= 1;
        height += 1;
        let (left, right) = if is_right {
            (sibling, node)
        } else {
            (node, sibling)
        };
        node = parent(&own, height as u32, index, &left, &right);
    }
    node == root
}
