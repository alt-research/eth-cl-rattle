// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::merkle::{
    MAX_DEPTH, Root, ZERO_ROOT, depth_for, merkleize, merkleize_progressive, number_chunk,
    root_at_depth, zero_root,
};
use crate::pages::Pages;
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
                    changes.push(i);
                }
            }
            chunks.resize(count, ZERO_ROOT);
            for i in &changes {
                chunks[*i] = number_chunk(random ^ *i as u64);
            }
            // A copy has to stay as it is.
            let copy = tree.clone();
            let before = tree.root();
            tree.update(count, &changes, &chunks);
            assert_eq!(copy.root(), before);
            let expected = match form {
                Form::Binary(_) => merkleize(&chunks, 128),
                Form::Progressive => merkleize_progressive(&chunks),
            };
            assert_eq!(tree.root(), expected, "step {step}");
        }
    }
}

/// A paged list and a plain one go through the same random changes, and so do copies of
/// the paged one, which have to keep what they had.
#[test]
fn pages_are_like_a_plain_list() {
    for shift in [0, 1, 3] {
        let mut pages = Pages::new((0..20u64).collect(), shift);
        let mut plain: Vec<u64> = (0..20).collect();
        let mut copies = Vec::new();
        let mut random = 7u64;
        for step in 0..3000u64 {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(step);
            let place = (random >> 40) as usize % (plain.len() + 2);
            match (random >> 33) % 8 {
                0 | 1 => {
                    pages.push(step);
                    plain.push(step);
                }
                2 => assert_eq!(pages.pop(), plain.pop()),
                3 if step % 5 == 0 => {
                    pages.resize(place * 3 / 2, step);
                    plain.resize(place * 3 / 2, step);
                }
                4 => {
                    let places = [place, place + 1, place + 9];
                    pages.put(&places, &[step, step + 1, step + 2]);
                    for (i, place) in places.iter().enumerate() {
                        if let Some(old) = plain.get_mut(*place) {
                            *old = step + i as u64;
                        }
                    }
                }
                _ => {
                    assert_eq!(pages.get(place), plain.get(place));
                    if let Some(item) = pages.get_mut(place) {
                        *item = step;
                        plain[place] = step;
                    }
                }
            }
            assert_eq!(pages.len(), plain.len());
            assert_eq!(pages.to_vec(), plain);
            let whole = Pages::new(plain.clone(), shift);
            assert!(pages == whole, "the pages aren't full");
            let run = pages.run(place, 5);
            assert_eq!(run, &plain[place.min(plain.len())..][..run.len()]);
            if step % 100 == 0 {
                copies.push((pages.clone(), plain.clone()));
            }
        }
        for (pages, plain) in &copies {
            assert_eq!(pages.to_vec(), *plain);
        }
    }
}

#[test]
fn equal_pages_are_shared() {
    let old = Pages::new((0..64u64).collect(), 3);
    let mut new: Vec<u64> = (0..60).collect();
    new[9] = 0;
    let mut new = Pages::new(new, 3);
    let same = new.share(&old);
    assert_eq!(same, [true, false, true, true, true, true, true, false]);
    for (i, page) in new.pages().iter().enumerate() {
        assert_eq!(std::sync::Arc::ptr_eq(page, &old.pages()[i]), same[i]);
    }
    let zeros = Pages::repeat(0u8, 29, 3);
    assert_eq!(zeros.to_vec(), vec![0; 29]);
    assert!(std::sync::Arc::ptr_eq(&zeros.pages()[0], &zeros.pages()[2]));
}
