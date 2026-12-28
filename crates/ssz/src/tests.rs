// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::merkle::{
    MAX_DEPTH, Root, ZERO_ROOT, depth_for, merkleize, merkleize_progressive, number_chunk,
    root_at_depth, roots_side_by_side, zero_root,
};
use crate::pages::Pages;
use crate::tree::{Form, Part, Span, Tree, binary, spans_for};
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
fn trees_side_by_side_have_their_own_roots() {
    let chunks: Vec<Root> = (0..60).map(|i| number_chunk(i * i + 1)).collect();
    for width in 1..=20 {
        for depth in depth_for(width as u64)..8 {
            for count in 0..=chunks.len() / width {
                let some = &chunks[..count * width];
                let expected: Vec<Root> = some.chunks(width).map(|it| plain(it, depth)).collect();
                assert_eq!(
                    roots_side_by_side(some.to_vec(), width, depth),
                    expected,
                    "{count} trees of {width} chunks"
                );
            }
        }
    }
}

#[test]
fn updates_agree_with_roots_from_scratch() {
    let forms = [binary(128), Form::Progressive];
    for (form, lowest) in forms.iter().flat_map(|form| (1..=8).map(|it| (*form, it))) {
        let mut tree = Tree::new(form, lowest);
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
            assert_eq!(tree.root(), expected, "step {step}, lowest {lowest}");
        }
    }
}

/// Trees that were made in one go or from parts have all that later changes need.
#[test]
fn whole_trees_can_be_changed_later() {
    let from_scratch = |form: Form, chunks: &[Root]| match form {
        Form::Binary(_) => merkleize(chunks, 1024),
        Form::Progressive => merkleize_progressive(chunks),
    };
    for form in [binary(1024), Form::Progressive] {
        for lowest in 1..=8 {
            for count in [1, 2, 5, 21, 31, 32, 33, 85, 100, 256, 341, 342, 700, 980] {
                let mut chunks: Vec<Root> = (0..count).map(|i| number_chunk(i + 1)).collect();
                let count = chunks.len();
                let mut trees = vec![Tree::of_chunks(form, lowest, &chunks)];
                for wanted in [1, 2, 3, 7, 40] {
                    let spans = spans_for(form, lowest, count, wanted);
                    let parts = spans.iter().map(|span| {
                        let end = span.start + span.count;
                        Part::of(span, lowest, &chunks[span.start..end])
                    });
                    let tree = Tree::of_parts(form, lowest, count, parts.collect());
                    trees.push(tree.expect("the parts fit"));
                }
                let root = from_scratch(form, &chunks);
                for tree in &trees {
                    assert_eq!(tree.root(), root, "{count} chunks, lowest {lowest}");
                    assert_eq!(tree.count(), count);
                }
                // One chunk changes, and then there are more, and then fewer.
                chunks[count / 2] = number_chunk(9999);
                let one = chunks.clone();
                chunks.extend((0..40).map(number_chunk));
                let more = chunks.clone();
                let new: Vec<usize> = (count..count + 40).collect();
                let fewer = &chunks[..count / 3];
                for tree in &mut trees {
                    tree.update(count, &[count / 2], &one);
                    assert_eq!(tree.root(), from_scratch(form, &one));
                    tree.update(count + 40, &new, &more);
                    let expected = from_scratch(form, &more);
                    assert_eq!(tree.root(), expected, "{count} chunks, lowest {lowest}");
                    tree.update(fewer.len(), &[], &fewer.to_vec());
                    assert_eq!(tree.root(), from_scratch(form, fewer));
                }
            }
        }
    }
}

/// Parts that were made for a tree with other levels aren't taken.
#[test]
fn parts_with_other_levels_are_refused() {
    let chunks: Vec<Root> = (0..100).map(number_chunk).collect();
    let form = binary(128);
    let parts = |lowest: usize, cut: usize| -> Vec<Part> {
        let spans = spans_for(form, cut, 100, 4);
        let of = |span: &Span| {
            let end = span.start + span.count;
            Part::of(span, lowest, &chunks[span.start..end])
        };
        spans.iter().map(of).collect()
    };
    assert!(Tree::of_parts(form, 3, 100, parts(3, 3)).is_some());
    assert!(Tree::of_parts(form, 3, 100, parts(2, 3)).is_none());
    assert!(Tree::of_parts(form, 5, 100, parts(5, 5)).is_some());
    // One part for everything, where nothing but its own levels tells.
    let whole = |lowest: usize| {
        let spans = spans_for(form, 3, 100, 1);
        spans
            .iter()
            .map(|span| Part::of(span, lowest, &chunks))
            .collect()
    };
    assert!(Tree::of_parts(form, 3, 100, whole(3)).is_some());
    for other in [1, 2, 4, 5] {
        assert!(Tree::of_parts(form, 3, 100, whole(other)).is_none());
    }
    // Pieces that are lower than the lowest level that is kept, so that they have none.
    for height in [1, 2, 3, 4] {
        let count = 1 << height;
        let of = |start: usize| {
            let span = Span {
                start,
                count,
                height,
            };
            Part::of(&span, 5, &chunks[start..start + count])
        };
        assert!(Tree::of_parts(form, 5, count, vec![of(0)]).is_some());
        assert!(Tree::of_parts(form, 5, 2 * count, vec![of(0), of(count)]).is_none());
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
