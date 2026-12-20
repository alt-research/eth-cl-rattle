---
name: add-eip
description: Add or change an Ethereum consensus rule in eth-cl-rattle, such as a new EIP, fork, container, operation or gossip check. Use when editing the state transition, fork choice or types in this repository.
---

# Add an EIP

Read [CONTRIBUTING.md](../../CONTRIBUTING.md) first. Its rules keep the project's claims true.

## Find the rule

1. Read the EIP, and then the same rule in the
   [consensus specs](https://github.com/ethereum/consensus-specs), in `specs/FORK` or
   `specs/_features`. Where they differ, the specs and their tests win. Note the version.
2. Find the place in the code. [docs/EIPS.md](../../docs/EIPS.md) names the function for
   each EIP so far, so start from one that is alike:

| Change | Where |
|---|---|
| A new fork | `Fork` and `Spec` in `crates/types/src/spec.rs`, `crates/transition/src/upgrade.rs`, `crates/config` |
| A container or a field | `crates/types/src`, with lengths in `shape.rs`. A field names the fork that it begins with. |
| An operation in a block | `crates/transition/src/block.rs`, and a file for its rules |
| A step at the end of an epoch | `process_epoch` in `crates/transition/src/epoch.rs` |
| Fork choice | `crates/fork_choice/src` |
| A gossip check | `crates/gossip/src` |
| Light clients | `crates/light/src`, with the places of fields in `places.rs` |

3. If the text of the specs is unclear, look at how other clients read it. Then write the
   code yourself, and add what you learned to [docs/CLIENTS.md](../../docs/CLIENTS.md).

## Write it

- Guard it by fork, as in `if s.has(Fork::Electra)`, so that older blocks stay as they are.
- Use plain loops, with no dependencies and no `unsafe`. All crates are proved never to
  panic, and no function knows what its callers checked. So use `add`, `subtract`,
  `multiply`, `scale` and `divide` from `math.rs`, and look an index up with `at` or `get`.
- `for` loops mostly need nothing else. A `while` needs an invariant and a measure in the
  crate's `proofs/Invariants.antt`: `bazel run //crates/transition:transition.dev` shows
  which ones are missing, and the text to paste.
- Fields and containers made with the macros of `crates/types` need no more work, but a new
  length in `shape.rs` uses `saturating_mul` and the like.
- Keep very large functions apart, since the prover has a limit for each one.

## Check it

1. `cargo fmt --check`, `cargo clippy --release --all-targets` and `cargo test --release`.
2. The tests of its fork, and then all of them, with the skill `run-tests`. Old forks have
   to pass as before.
3. Break the new rule on purpose, and see that a test fails. Then put it back.
4. `bazel build //...` with proofs, if Rattle is there. If not, say that it wasn't done.

Then add the EIP to `docs/EIPS.md`, and the new counts to `docs/TESTS.md`.
