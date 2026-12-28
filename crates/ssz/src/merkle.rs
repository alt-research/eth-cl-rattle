// Roots of lists of 32-byte chunks.

use hashes::{sha256_level, sha256_pair};

mod zeros;

pub type Root = [u8; 32];

pub const ZERO_ROOT: Root = [0; 32];

/// The deepest tree whose padding has a table entry. No type of the consensus
/// layer comes near to it.
pub const MAX_DEPTH: usize = 64;

/// The root of a tree of zeros.
pub fn zero_root(depth: usize) -> Root {
    ZERO_ROOTS[if depth < MAX_DEPTH { depth } else { MAX_DEPTH }]
}

static ZERO_ROOTS: [Root; MAX_DEPTH + 1] = zeros::TABLE;

/// The least power of two that isn't below `n`.
pub fn next_power_of_two(n: u64) -> u64 {
    let mut power = 1;
    while power < n && power < 1 << 63 {
        power *= 2;
    }
    power
}

/// How deep a tree has to be for `n` leaves. At most 63.
pub fn depth_for(n: u64) -> usize {
    let mut depth = 0;
    while depth < 63 && (1u64 << depth) < n {
        depth += 1;
    }
    depth
}

/// The root of a tree of the given depth, whose first leaves are `chunks` and
/// the rest of it zero. If there are more chunks than that, it is the root of a tree
/// deep enough for them.
pub fn root_at_depth(chunks: &[Root], depth: usize) -> Root {
    if chunks.is_empty() {
        return zero_root(depth);
    }
    if chunks.len() == 1 {
        return pad(chunks[0], 0, depth);
    }
    let mut level = Vec::with_capacity(chunks.len() / 2 + 1);
    sha256_level(chunks, &ZERO_ROOT, &mut level);
    let mut height = 1;
    // No list is long enough for the second condition to end this.
    while level.len() > 1 && height < MAX_DEPTH {
        let mut above = Vec::with_capacity(level.len() / 2 + 1);
        sha256_level(&level, &zero_root(height), &mut above);
        level = above;
        height += 1;
    }
    match level.first() {
        Some(root) => pad(*root, height, depth),
        None => zero_root(depth),
    }
}

/// The roots of several trees of a depth. `chunks` has the first `width` leaves of each, one
/// tree after another, and the rest of their leaves are zero. As every level of a tree gets an
/// even number of nodes, the trees' levels are hashed as if they were one.
pub fn roots_side_by_side(chunks: Vec<Root>, width: usize, depth: usize) -> Vec<Root> {
    let mut level = chunks;
    let mut width = width;
    for height in 0..depth {
        if width % 2 == 1 {
            let mut even = Vec::with_capacity(level.len().saturating_mul(2));
            for nodes in level.chunks(width) {
                even.extend_from_slice(nodes);
                even.push(zero_root(height));
            }
            level = even;
        }
        let mut above = Vec::with_capacity(level.len() / 2);
        sha256_level(&level, &ZERO_ROOT, &mut above);
        level = above;
        width = width.div_ceil(2);
    }
    level
}

/// Puts a tree of height `from` into the left corner of one of height `to`.
pub fn pad(root: Root, from: usize, to: usize) -> Root {
    let mut root = root;
    let mut height = from;
    while height < to {
        root = sha256_pair(&root, &zero_root(height));
        height += 1;
    }
    root
}

/// The root of at most `limit` chunks.
pub fn merkleize(chunks: &[Root], limit: u64) -> Root {
    root_at_depth(chunks, depth_for(limit))
}

/// The root of EIP-7916's tree: subtrees of 1, 4, 16 and so on chunks hang off
/// a spine that a zero closes.
pub fn merkleize_progressive(chunks: &[Root]) -> Root {
    let mut roots = Vec::new();
    let mut rest = chunks;
    let mut depth = 0;
    while !rest.is_empty() && depth < 62 {
        let width = (1usize << depth).min(rest.len());
        roots.push(root_at_depth(&rest[..width], depth));
        rest = &rest[width..];
        depth += 2;
    }
    close_spine(&roots)
}

/// Joins the subtrees of a progressive tree, the smallest first.
pub fn close_spine(roots: &[Root]) -> Root {
    let mut root = ZERO_ROOT;
    let mut i = roots.len();
    while i > 0 {
        i -= 1;
        root = sha256_pair(&roots[i], &root);
    }
    root
}

/// A number as a little-endian chunk.
pub fn number_chunk(n: u64) -> Root {
    let mut chunk = ZERO_ROOT;
    let bytes = n.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        chunk[i] = bytes[i];
        i += 1;
    }
    chunk
}

pub fn mix_in_length(root: &Root, length: u64) -> Root {
    sha256_pair(root, &number_chunk(length))
}

/// Cuts bytes into chunks, the last one filled up with zeros.
pub fn chunks_of(bytes: &[u8]) -> Vec<Root> {
    let mut chunks = Vec::with_capacity(bytes.len().div_ceil(32));
    let mut rest = bytes;
    while !rest.is_empty() {
        let width = rest.len().min(32);
        let mut chunk = ZERO_ROOT;
        chunk[..width].copy_from_slice(&rest[..width]);
        chunks.push(chunk);
        rest = &rest[width..];
    }
    chunks
}
