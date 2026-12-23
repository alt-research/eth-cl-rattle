use crate::{DEPTH, NODE, Node, PART, SEED, Tree, leaf, node, parent, part, parts, secret};

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn fixed<const N: usize>(hex: &str) -> [u8; N] {
    bytes(hex).try_into().unwrap()
}

/// The lines of `vrf.txt`, which the consensus specs' own functions made.
fn lines() -> Vec<Vec<&'static str>> {
    let text = include_str!("vrf.txt");
    let lines = text.lines().filter(|line| !line.starts_with('#'));
    lines.map(|line| line.split(' ').collect()).collect()
}

#[test]
fn secrets_and_nodes_are_the_specs() {
    let (mut secrets, mut nodes) = (0, 0);
    for words in lines() {
        let seed: [u8; SEED] = fixed(words[1]);
        match words[0] {
            "secret" => {
                let slot = words[2].parse().unwrap();
                assert_eq!(secret(&seed, slot), fixed::<NODE>(words[3]), "{slot}");
                secrets += 1;
            }
            "node" => {
                let height = words[2].parse().unwrap();
                let index = words[3].parse().unwrap();
                let made = node(&seed, height, index).unwrap();
                assert_eq!(made, fixed::<NODE>(words[4]), "{height} {index}");
                nodes += 1;
            }
            _ => panic!("{words:?}"),
        }
    }
    assert_eq!((secrets, nodes), (75, 225));
}

#[test]
fn nodes_are_their_childrens() {
    let seed = [3; SEED];
    let a = node(&seed, 0, 6).unwrap();
    assert_eq!(a, leaf(&secret(&seed, 6), 6));
    let b = node(&seed, 0, 7).unwrap();
    assert_eq!(node(&seed, 1, 3), Some(parent(&a, &b)));
    // Nothing outside the tree.
    assert_eq!(node(&seed, 33, 0), None);
    assert_eq!(node(&seed, 2, 1 << 30), None);
    assert!(node(&seed, 2, (1 << 30) - 1).is_some());
}

/// Whether a proof is of a slot of a tree of `depth`, as `is_vrf_proof` of `transition` checks
/// those of 32.
fn opens(root: &Node, depth: u32, slot: u64, proof: &[Node]) -> bool {
    let Some((secret, path)) = proof.split_first() else {
        return false;
    };
    if path.len() != depth as usize {
        return false;
    }
    let mut node = leaf(secret, slot);
    for (height, sibling) in path.iter().enumerate() {
        node = if (slot >> height) & 1 == 1 {
            parent(sibling, &node)
        } else {
            parent(&node, sibling)
        };
    }
    node == *root
}

#[test]
fn proofs_are_the_specs() {
    let mut checked = 0;
    for words in lines() {
        if words[0] != "node" || words[2] != "12" {
            continue;
        }
        let seed: [u8; SEED] = fixed(words[1]);
        let tree = Tree::generate(&seed, 12).unwrap();
        assert_eq!(tree.root(), fixed::<NODE>(words[4]));
        for slot in [0, 1, 1000, 2049, 4095] {
            let proof = tree.proof(slot).unwrap();
            assert_eq!(proof[0], secret(&seed, slot));
            // `compute_vrf_proof`, for a smaller tree.
            for height in 0..12 {
                let sibling = (slot >> height) ^ 1;
                assert_eq!(Some(proof[1 + height]), node(&seed, height as u32, sibling));
            }
            assert!(opens(&tree.root(), 12, slot, &proof));
            for at in 0..proof.len() {
                let mut changed = proof.clone();
                changed[at][at % NODE] ^= 1;
                assert!(!opens(&tree.root(), 12, slot, &changed));
            }
            assert!(!opens(&tree.root(), 12, slot ^ 1, &proof));
        }
        assert!(tree.proof(4096).is_none());
        checked += 1;
    }
    assert_eq!(checked, 5);
}

#[test]
fn trees_from_parts_and_caches_are_the_same() {
    let seed = [9; SEED];
    let depth = PART + 2;
    assert_eq!(parts(depth), 4);
    assert_eq!(parts(DEPTH), 1 << 16);
    assert_eq!(parts(10), 1);
    let all: Vec<Node> = (0..4).map(|i| part(&seed, depth, i).unwrap()).collect();
    assert_eq!(part(&seed, depth, 4), None);
    let tree = Tree::from_parts(&seed, depth, &all).unwrap();
    let root = parent(&parent(&all[0], &all[1]), &parent(&all[2], &all[3]));
    assert_eq!(tree.root(), root);
    assert!(Tree::from_parts(&seed, depth, &all[1..]).is_none());
    let cache = tree.cache();
    assert_eq!(cache.len(), 8 + 4 * NODE);
    let again = Tree::from_cache(&seed, &root, &cache).unwrap();
    for slot in [0, 65535, 65536, 200_000, (1 << depth) - 1] {
        let proof = tree.proof(slot).unwrap();
        assert_eq!(again.proof(slot).unwrap(), proof);
        assert!(opens(&root, depth, slot, &proof));
        assert_eq!(Some(proof[17]), node(&seed, 16, (slot >> 16) ^ 1));
    }
    // A cache has to lead to the root.
    let mut changed = cache.clone();
    changed[8 + NODE] ^= 1;
    assert!(Tree::from_cache(&seed, &root, &changed).is_none());
    assert!(Tree::from_cache(&seed, &all[0], &cache).is_none());
    assert!(Tree::from_cache(&seed, &root, &cache[..cache.len() - 1]).is_none());
    let mut first = cache.clone();
    first[0] = 1;
    assert!(Tree::from_cache(&seed, &root, &first).is_none());
    assert!(Tree::generate(&seed, DEPTH + 1).is_none());
}
