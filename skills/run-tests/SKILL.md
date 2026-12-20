---
name: run-tests
description: Run Ethereum's official consensus tests against eth-cl-rattle, for all forks or for one fork, runner or case. Use when asked to test eth-cl-rattle, to check a change to it, or to reproduce its numbers.
---

# Run the official tests

`cargo test` has only a few tests. What counts are the official ones, which aren't in this
repository.

## Get them

[docs/TESTS.md](../../docs/TESTS.md#the-vectors) lists the archives with their hashes, and
the folder for each. Ask before you download: the largest are `minimal.tar.gz` and
`mainnet.tar.gz` of the consensus specs, and everything takes about 11 GB once it is
unpacked. Put them in a new folder outside the repository, and check each archive's
hash before you unpack it (`sha256sum`, or `shasum -a 256` on a Mac).

`minimal.tar.gz` alone has most of the cases, and is enough for checking a change.

## Run them

```sh
cargo build --release
C=target/release/conformance    # or bazel-bin/tests/conformance/conformance
tools/run_suites.sh $C VECTORS LOGS                 # everything, on all cores
tools/run_suites.sh $C VECTORS LOGS 'gloas'         # suites whose names match
$C consensus VECTORS/consensus/tests minimal/fulu/sanity
$C consensus VECTORS/consensus/tests '*/gloas/operations/execution_payload_bid'
```

- The names are PRESET/FORK/RUNNER/HANDLER, and `*` stands for any one of them.
- The program uses one core. The script runs many at once, and adds up the counts.
- The exit code is 1 if a test fails, and also if none ran. Go by the last line.
- `not run` counts cases that have no suite. There should be none.

After a change to the runner itself, run it on altered tests too, as
[docs/TESTS.md](../../docs/TESTS.md#altered-tests) says. All of those have to fail.

To look for input that stops the program, use `tools/fuzz.sh $C VECTORS/consensus/tests
LOGS 100 SEED`, with a new even number as `SEED`. An odd one changes states.

## What to say

Give the counts that passed, failed and weren't run, and which program ran them. Compare
them with [docs/TESTS.md](../../docs/TESTS.md). If some fail, name them with their errors.
Never change a test, or its expected result, to make it pass.
