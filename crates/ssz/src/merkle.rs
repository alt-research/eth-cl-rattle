// Roots of lists of 32-byte chunks.

use hashes::sha256_pair;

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
/// the rest of it zero. Chunks past its width don't count.
pub fn root_at_depth(chunks: &[Root], depth: usize) -> Root {
    if chunks.is_empty() {
        return zero_root(depth);
    }
    if chunks.len() == 1 {
        return pad(chunks[0], 0, depth);
    }
    // The first level goes into a new list, and the others overwrite it.
    let mut level = Vec::with_capacity(chunks.len() / 2 + 1);
    let mut i = 0;
    while i + 1 < chunks.len() {
        level.push(sha256_pair(&chunks[i], &chunks[i + 1]));
        i += 2;
    }
    if i < chunks.len() {
        level.push(sha256_pair(&chunks[i], &ZERO_ROOT));
    }
    let mut height = 1;
    let mut width = level.len();
    while width > 1 {
        let mut to = 0;
        i = 0;
        while i + 1 < width {
            level[to] = sha256_pair(&level[i], &level[i + 1]);
            to += 1;
            i += 2;
        }
        if i < width {
            level[to] = sha256_pair(&level[i], &zero_root(height));
            to += 1;
        }
        width = to;
        height += 1;
    }
    pad(level[0], height, depth)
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
