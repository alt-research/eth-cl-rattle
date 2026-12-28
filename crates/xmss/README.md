# xmss

leanXMSS, the signatures of validators and builders from Izar on
([EIP-8530](https://github.com/ethereum/EIPs/blob/94433ac718cc93de3a0cc1ce674c019ccd4d1d5f/EIPS/eip-8530.md)).
The rules are those of `formal/Scheme/Spec.lean` in
[lean-xmss](https://github.com/ethereum/lean-xmss), which the consensus specs name. The
code is written anew from them.

> [!WARNING]
> Nobody has audited this. Never keep real keys with it.

| Module | What it does |
|---|---|
| `hash` | The tweaked hash, Keccak-256 cut to 20 bytes, and the secrets, which SHAKE256 makes from the seed |
| `verify` | Checks a signature against a public key and a message, or many of them side by side |
| `keys` | Makes a key from a seed, its cache, and a key from a cache |
| `sign` | Signs a message at a leaf: looks for the random number, then walks the chains |

A key is a tree of 2^32 one-time keys. Each of them may sign only one message, and this
crate doesn't know which were used: whoever signs has to, as `XMSSLeafCounter` of the
consensus specs says. Signing is the same each time, so the same message at the same leaf
gives the same signature again.

## Keys

The tree has to be whole for its root, so a whole key takes 2^32 one-time keys of 80
chains each. Its 4,194,304 parts of 1024 leaves are independent: `part` makes one, and
`Key::from_parts` puts them together, so that a program can make them on many threads.

A key keeps the levels from 10 up, about 160 MB, or fewer of them, from a higher level
`kept` up: at 16, 2.6 MB. Below that it keeps the parts that the next leaves need, and
makes them again when it gets to them: every 1024 signatures at 10, every 65,536 at 16.
`Key::cache` writes the nodes of level 10 as py-lean-pq does, and `Key::from_cache`
reads them and checks them against the public key. The cache isn't secret.

A smaller tree, of height 0 to 32, has the levels above it from "surrogates" of the seed,
as in the Lean specification. The consensus specs' tests use height 10.

## Each leaf once

[leaves.rs](../validator_core/src/leaves.rs) of `validator_core` counts the leaves that
each key has used, for all that it signs, in a file that is on the disk before a signature
leaves, as the journal of slashing protection is. A write may reserve leaves ahead, so that
most signatures need none: a crash loses those, but gives none twice. The file never goes
back, and a program with keys doesn't start without it, or with a key that it doesn't
count. Counts move to another program in a file like that of EIP-3076, and never go back
there either.

Its tests stop a simulated machine after each step of a program, with each part of what
wasn't synced, and kill a real one after each of its first steps and at random times, for
one key and for 16 at once. No leaf came twice.

## How fast

On one thread, with `cargo run --release -p speed -- xmss 1024`, on December 23, 2026:

| | Apple M1 Pro | Xeon at 2.2 GHz, with other jobs running |
|---|---|---|
| A part, 1024 one-time keys | 70.6 ms | 252 ms |
| So a whole key, on one thread | 82 hours | 294 hours |
| A key of height 10 | 69.6 ms | 242 ms |
| A signature, on average | 20.3 ms | 65.8 ms |
| The slowest of 1024 | 152 ms | 316 ms |
| Checking a signature | 0.033 ms | 0.113 ms |

The times of whole keys are those of a part, times the number of parts. On 16 threads of
the Xeon, 128 parts took 3.5 s, which would make a whole key in about 31 hours.

Since December 28, 2026, chains and signatures are checked side by side. On that day, `speed xmss 256`
with proofs took 0.034 ms for a signature on a 2.25 GHz EPYC 7B12, where v0.5.2 took 0.054 ms, and
0.020 ms for each of the 256 together. Cargo's build has no vectors and took 0.053 ms for each, as before.

Most of a signature's time goes to the search for its random number. The 80 digits of a
digest add up to 160 once in 84,352 tries on average, and each try is one permutation of
Keccak. The search pads its input once, and in each try changes only the word of the
number that differs.

## What is tested

That the results are right is tested, not proved:

```sh
cargo test --release -p xmss
```

[keys.txt](src/keys.txt) holds public keys, caches and signatures that the consensus
specs' own code made (py-lean-pq 0.26.0), with [vectors.py](tools/vectors.py): the
specs' 24 test keys at 8 leaves each, and 27 other keys of heights 0 to 13. Ours have to be
the same. Changed signatures and messages, and caches that don't fit the key, have to be
refused.

The other way round, [check.py](tools/check.py) takes signatures that ours made, of 30
keys of height 10, one of height 12 and one of height 16 at 8 leaves each, and three
changed copies of each. On December 23, 2026, the specs' `xmss_verify` and py-lean-pq
accepted all 256 and refused all 768 changed ones. The specs' verifier also refused the
good ones for another message.

## What is proved

That no function has undefined behavior or panics, and that each one ends, whatever its input
([SOUNDNESS.md](../../SOUNDNESS.md)). That the results are right, and that a leaf signs only once,
is tested and not proved.

## What was learned from whom

| Idea | Where it is known from |
|---|---|
| The scheme, its addresses, the secrets from the seed and the surrogates | lean-xmss's `Spec.lean` |
| The least random number that fits, so that signing again gives the same signature | `Spec.lean`, and [leanVM](https://github.com/leanEthereum/leanVM/tree/bindings-v0.26.0/crates/lean_xmss)'s `lean_xmss` |
| A try that costs one permutation, since the digest's input is one block | leanVM's `lean_xmss` |
| Each step at once for all chains that take it, and four hashes at a time | leanVM's `lean_xmss` and its `lanes.rs`, and XKCP |
| Keeping the levels from 10 up, and the cache of level 10 | leanVM's `lean_xmss`, which is py-lean-pq |
| A key from its cache only with a public key from a trusted place | py-lean-pq's `from_cache_bytes` |
| A key that makes the part of the tree that it needs, and stands in for the rest | pqc-rattle's signer, which makes a key for a range of leaves |
| The leaf is noted before the signature is released, for every message, and moves with the key | The Izar validator guide's "Protection best practices"; RFC 8554 for LMS, whose state is stored before a signature leaves |
| A program with keys that doesn't start without the file of what they did | Lighthouse, which needs `--init-slashing-protection` to start without its database |
| The file's frames, and how a crash or a lost frame shows in them | The journal of this client's slashing protection |

leanVM makes a whole key on one thread. Making its parts apart, on many, is new here.
