---
name: check-proofs
description: Build eth-cl-rattle with Rattle and check its proofs that it has no undefined behavior and never panics. Use when asked to verify eth-cl-rattle's claims, reproduce its verdicts, or build the proved executables.
---

# Check the proofs

## Before you start

Check these, and tell the user about any that is missing before you go on:

- x86-64 Linux, so `uname -sm` prints `Linux x86_64`. Nothing else can check the proofs.
  On a Mac, offer the tests instead, with the skill `run-tests`.
- AVX2, 16 GiB of memory and about 20 GB of free disk. Building Rattle's compiler takes
  more: see its README.
- [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`.
- Rattle in `../rattle`, at the commit that the top of `MODULE.bazel` names, with its
  compiler built.

If the compiler isn't built, warn the user that this takes several hours, and start only
if they agree. Follow "Building from source" in `../rattle/rattle/README.md`, and run it
in the background or in `tmux`.

## Steps

```sh
git -C ../rattle rev-parse HEAD      # has to be the commit in MODULE.bazel
git -C ../rattle status --short      # has to be empty
bazel build //... || exit 1          # a few minutes the first time, on 32 cores
for p in bin/beacon/beacon bin/validator/validator \
         tests/conformance/conformance tests/speed/speed \
         crates/store/check/store_check crates/produce/check/produce_check \
         crates/beacon_api/examples/folder/folder crates/beacon_api/examples/vectors/vectors; do
    cmp "bazel-bin/$p" "bazel-bin/$p.verdict" || exit 1
    echo "$p is proved"
done
grep -rnE "proved|axioms|cc_deps" --include=BUILD.bazel bin crates tests
grep -rnE "unsafe|extern" --include='*.rs' bin crates tests
grep -L '^#!\[total\]' crates/*/src/total.rt
grep -L 'root = "src/total.rt"' $(ls crates/*/BUILD.bazel | grep -v crates/cores/)
grep -L '^#!\[never_panics\]' bin/*/src/never_panics.rt crates/store/database/src/never_panics.rt \
    crates/cores/src/never_panics.rt
grep -L 'root = "src/never_panics.rt"' bin/*/BUILD.bazel crates/store/database/BUILD.bazel \
    crates/cores/BUILD.bazel
```

The build fails unless every proof checks, and ends with `Build completed successfully`.
The last six commands have to print nothing. A hit of the first two may be an unproved
module, an axiom or foreign code. The other four name a crate or a program that no
longer claims never to panic.

To see that the proofs refuse faulty code, run `tools/break_proofs.py ../FOLDER`, with a
new folder beside the repository. It takes about fifteen minutes, and its last line has to
end with `0 not as expected`.

For a result that matters, leave out old caches: `bazel --output_base=NEW_FOLDER build
//...`.

## What to say

- What is proved: no run of these eight executables has undefined behavior, for any
  input, as long as what Rattle trusts is right.
- Also: the crates with `#![total]` always finish without panicking. Both `beacon` and
  `validator` have `#![never_panics]`, as do the database and `crates/cores`, which starts
  threads to hash a new state.
- What is not: that any result is right, that there is enough memory, that the two programs
  in `tests/` never panic, and anything that Cargo built.

Point to [SOUNDNESS.md](../../SOUNDNESS.md) for the rest. If a proof fails, quote the first
error, and don't get past it with `proved = False` or an axiom.
