// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::merkle::{
    MAX_DEPTH, Root, ZERO_ROOT, depth_for, merkleize, merkleize_progressive, number_chunk,
    root_at_depth, zero_root,
};
use crate::tree::{Form, Tree, binary};
use hashes::sha256_pair;

#[test]
fn the_table_of_zero_roots_is_right() {
    let mut root = ZERO_ROOT;
    for depth in 0..=MAX_DEPTH {
        assert_eq!(zero_root(depth), root);
        root = sha256_pair(&root, &root);
    }
}

/// The definition, without any short cut.
fn plain(chunks: &[Root], depth: usize) -> Root {
    if depth == 0 {
        return if chunks.is_empty() {
            ZERO_ROOT
        } else {
            chunks[0]
        };
    }
    let half = chunks.len().min(1 << (depth - 1));
    sha256_pair(
        &plain(&chunks[..half], depth - 1),
        &plain(&chunks[half..], depth - 1),
    )
}

#[test]
fn roots_follow_the_definition() {
    let chunks: Vec<Root> = (0..40).map(|i| number_chunk(i * i + 1)).collect();
    for n in 0..chunks.len() {
        for depth in depth_for(n as u64)..8 {
            assert_eq!(
                root_at_depth(&chunks[..n], depth),
                plain(&chunks[..n], depth)
            );
        }
    }
}

#[test]
fn updates_agree_with_roots_from_scratch() {
    for form in [binary(128), Form::Progressive] {
        let mut tree = Tree::new(form);
        let mut chunks: Vec<Root> = Vec::new();
        let mut random = 1u64;
        for step in 0..400u64 {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(step);
            let count = (random >> 33) as usize % 101;
            let mut changes = Vec::new();
            for i in 0..count {
                if i >= chunks.len() || (random >> (i % 60)) % 7 == 0 {
                    changes.push((i, number_chunk(random ^ i as u64)));
                }
            }
            chunks.resize(count, ZERO_ROOT);
            for (i, chunk) in &changes {
                chunks[*i] = *chunk;
            }
            tree.update(count, &changes);
            let expected = match form {
                Form::Binary(_) => merkleize(&chunks, 128),
                Form::Progressive => merkleize_progressive(&chunks),
            };
            assert_eq!(tree.root(), expected, "step {step}");
        }
    }
}
