# vrf

The tree of a validator's secrets for RANDAO, from Izar on (EIP-8530). A validator has one
secret for each of the 2^32 slots, read from SHAKE256 of a seed. Each secret has a leaf, and
the leaves make a tree of SHAKE256 nodes, 32 levels high. The deposit registers its root. A
proposer reveals the secret of its block's slot, with the leaf's path to the root, in the
block's `vrf_reveal`. Anyone can check it with `transition::is_vrf_proof`.

| Module | What it does |
|---|---|
| `tree.rs` | Secrets, leaves and nodes, as the validator guide's `compute_vrf_secret`, `compute_vrf_leaf` and `compute_vrf_node` make them. A tree from its parts or its cache, and the proof of a slot. |

## Keeping a tree

A whole tree has 2^33 nodes, which is 320 GiB. So a `Tree` keeps its levels from 16 up,
131,071 nodes or 5 MiB, and makes the 65,536 leaves under a slot again for its proof. Its
65,536 parts, each the subtree of 65,536 slots, can be made apart, on as many threads as there
are, by `part`; `Tree::from_parts` puts their roots together. This crate has no threads.

`Tree::cache` writes level 16, with the first slot and the last before it, four bytes each:
the cache of py-lean-pq's `VrfKey`. It holds no secret, but `Tree::from_cache` reads it only
with the root from the keystore, and refuses one that leads elsewhere.

The secrets come from the seed only. py-lean-pq's pruned keys, which stand in for the parts
they don't have, are no part of the specs, and nothing here makes them.

## How fast

`speed vrf` makes one part and a tree of 2^18 slots, on one thread, and times proofs from it.

| Machine | One part | A whole tree, from that | A proof |
|---|---|---|---|
| M1 Pro, one thread | 39.7 ms | 43 minutes | 39.5 ms |

Whole trees made from their seeds, on 16 threads of a Xeon at 2.2 GHz with 32 cores, whose
load average was 90 to 160 from other jobs, took 19 and 26 minutes. On the same machine at the
same time, py-lean-pq, which makes a tree on one thread, took 0.173 s for one part. Later, with
less load on the machine, it took 1 hour 50 minutes for a whole tree.

## What is tested

- 75 secrets and 225 nodes, of 5 seeds, at heights from 0 to 12 and at slots up to 2^32 - 1, are
  those of the specs' own code (`src/vrf.txt`, made by `tools/vectors.py`).
- The proofs of trees of depth 12 are the spec's: each sibling is `compute_vrf_node`, the root
  is the node of height 12, and a changed proof, or one for another slot, does not lead to
  the root.
- A tree from its parts and one from its cache are the tree that was made whole.
- A whole tree, of the seed of 32 bytes of 1, has the same root as py-lean-pq 0.26.0 makes from
  it, the same cache to the byte, and the same proofs at 10 slots from 0 to 2^32 - 1.
- Each proof that a block carries in `validator_core`'s tests opens with
  `transition::is_vrf_proof`.

## What is proved

That no function has undefined behavior or panics, and that each one ends, whatever its input
([SOUNDNESS.md](../../SOUNDNESS.md)). That the results are right is tested and not proved.

## What was learned from whom

| Idea | Where it is known from |
|---|---|
| The secrets, leaves, nodes and proofs | The Izar validator guide, and the consensus specs' `compute_vrf_proof` |
| Keeping level 16, about the square root of the leaves, and making the part under a slot again | [leanVM](https://github.com/leanEthereum/leanVM/tree/bindings-v0.26.0/crates/lean_vrf)'s `lean_vrf`, which is py-lean-pq's `VrfKey` |
| The cache's first and last slot, then the nodes | py-lean-pq's `cache_to_bytes` and `from_cache_bytes` |

leanVM makes a whole tree on one thread. Making its parts apart, on many, is new here.
