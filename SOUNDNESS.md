# Formal verification in eth-cl-rattle: scope, assumptions, risks

This page says what the proofs are about, what they take for granted, and where
they could mislead you. Its outline follows
[mlkem-native's](https://github.com/pq-code-package/mlkem-native/blob/main/SOUNDNESS.md).

If you find a way to get a false proof, please report it as
[SECURITY.md](SECURITY.md) says.

## Overview

What you would like to know is: *this program follows Ethereum's consensus rules, whatever
it is given.* What is proved is less: *no run of this executable has undefined behavior, and
none panics.* Three gaps lie between the two.

```
   What you want                                  What is proved about it
  ┌──────────────────────────┐      Gap A       ┌──────────────────────────┐
  │ It follows Ethereum's    │<· · · · · · · · >│ It has no undefined      │
  │ rules, and can't be      │  Is this what    │ behavior, and it never   │
  │ crashed or fooled        │  you wanted?     │ panics                   │
  └──────────────────────────┘                  └────────────▲─────────────┘
                                                             │ Gap C
                                                             │ Can the proof
                                                             │ be wrong?
  ┌──────────────────────────┐      Gap B       ┌────────────┴─────────────┐
  │ The executable, on your  │<· · · · · · · · >│ A model of the program,  │
  │ processor and Linux      │  Does it behave  │ of x86-64 and of Linux   │
  │                          │  like this?      │                          │
  └──────────────────────────┘                  └──────────────────────────┘
```

## Gap A: is this what you wanted?

### What is covered

Every crate, and every line of the programs `bin/beacon`, `bin/validator` and `tests/conformance`, with the
parts of Rattle's library that they use. `tests/speed` is covered too. There are no
unproved modules, no axioms, no foreign code and no `unsafe`. You can check that:

```bash
grep -rnE "proved|axioms|cc_deps" --include=BUILD.bazel bin crates tests
grep -rnE "unsafe|extern" --include='*.rs' bin crates tests
```

Both print nothing.

More is proved of the code that matters most:

| Code | Claim | Where it is made |
|---|---|---|
| The 36 crates in `crates/` but `cores` | No function panics, and each one ends, whatever its input | `#![total]` in each `src/total.rt` |
| The program `bin/beacon` | It never panics, whatever its arguments and files are | `#![never_panics]` in `src/never_panics.rt` |
| The program `bin/validator` | The same. That it never signs twice is tested, not proved. | `#![never_panics]` in `src/never_panics.rt` |
| `crates/store/database`, which reads and writes the files of `crates/store` | It never panics. That it ends isn't proved, since a disk may never answer. | The same |
| `crates/cores`, which shares the hashing of a new state among threads | It never panics, on any thread. That it ends isn't proved, since it waits for threads. | The same |

These files are the roots that Bazel builds from. They only list the modules, which are the
same ones that Cargo builds. You can check that nothing is left out, which prints nothing:

```bash
grep -L '^#!\[total\]' crates/*/src/total.rt
grep -L 'root = "src/total.rt"' $(ls crates/*/BUILD.bazel | grep -v crates/cores/)
grep -L '^#!\[never_panics\]' bin/{beacon,validator}/src/never_panics.rt crates/{store/database,cores}/src/never_panics.rt
grep -L 'root = "src/never_panics.rt"' bin/{beacon,validator}/BUILD.bazel crates/{store/database,cores}/BUILD.bazel
```

So the checks on a message from the network, the state transition, fork choice, light clients
and the cryptography can't be stopped by an overflow, a bad index, a division by zero or an
endless loop. If you break one of the checks behind that, the build names the line and stops:
`tools/break_proofs.py` does it [324 times](docs/TESTS.md#broken-code).

`proofs/` has what Rattle doesn't find by itself: the invariants of loops, the sizes by which
recursion ends, and a few lemmas.

### What is not covered

| Property | What there is instead |
|---|---|
| Results are right: states, heads, which blocks and messages are valid | [Tests](docs/TESTS.md), blocks of [real networks](docs/NETWORKS.md), and reading the code next to the specs |
| The cryptography is right | Test vectors |
| It ends in good time | The crates' functions are proved to end, but not how soon. [Fuzzing](docs/TESTS.md#fuzzing) found nothing that takes much longer than usual. |
| It has enough stack and memory | Recursion has a limit in all that reads input. Nothing else, so a program can still run out, which stops it. |
| `tests/conformance` and `tests/speed` never panic | Nothing. Rattle proves only that they have no undefined behavior. |
| It runs in constant time | Nothing. Signing is written to take the same steps for every key, and nothing else is. |
| What Cargo builds | Nothing. Those programs rely on `rustc`, like any Rust program. They also hash without vectors, with `crates/hashes/src/lanes.rs` in place of Rattle's, so Cargo's tests say nothing about those. And `beacon` starts its threads with `both` in `bin/beacon/src/main.rs`, in place of the `join` of Rattle's library. The official tests run on Rattle's build. |

### What is easy to read too much into

- **"Valid" is relative.** `beacon` says that a block is *valid* if it follows from the
  state that you give it. It doesn't know whether that state is in the real chain, so
  compare its root with a source that you trust.
- **"Never panics" isn't "right".** Where a sum, an index or a division couldn't be shown to
  be fine, the code refuses the block, or goes on with a limit or a zero. That is meant for
  cases that can't come up, but nothing proves that they can't.
- **States are trusted.** `check_state` refuses those whose lists don't fit together or
  whose numbers are impossible, and `beacon` asks it. No other made-up state can stop the
  program, but what comes out for it means nothing. A state with the right root can't be
  made up.
- **Nothing is proved about how threads work together.** Some decompress public keys before the
  first block, and `crates/cores` shares the hashing of a new state among some. In `beacon
  node`, the chain, the network, the disk, the execution client and other work have threads of
  their own, eight more dial other nodes, and each connection over TCP has two. They hand each
  other messages under locks, and sleep until some come. The proof that it never panics covers
  all of them, but not that no message gets lost or waits for long: that a thread is woken is
  only tested, and each also looks again by itself after a second at most, or after a minute if
  all it does is ask the router. Nothing is proved to end there, as for all of `beacon`, and
  Rattle's proofs of ending assume that no thread is starved.
- **It ends if it gets no thread.** Rattle's library ends the program if the system refuses it a
  new one. So there is a limit to how many others can make it start: with the default of
  `--discovery.target-peers` it has at most 76 connections with other nodes, and the API at most
  64 clients and 256 more that only wait for events, with two threads each if they come over TCP.
- **Payloads.** Their hashes are checked. Whether their transactions are right is up to an
  execution client. `beacon` asks one only with `--execution-endpoint`, and then takes
  its word: nothing is proved or checked about the answer, except that reading it can't
  panic.
- **The network's code is proved too, and no more than this one.** discv5-rattle, libp2p-rattle,
  quic-rattle and tls-rattle never panic, as part of `beacon`. That they speak the protocols rightly, and that nobody can
  read or change what is sent, rests on tests.
- **A node that joins a network trusts only its start.** `beacon node` takes the first state
  from a Beacon API, whose root you can compare with another source. After that it checks
  every block, vote and column by itself. From before Fulu it doesn't check that blobs can be
  had. Other nodes can still slow it down, by leaving things out or by taking up all its
  connections.
- **The clock and the socket.** With `--execution-endpoint`, `beacon` reads the time for its
  tokens and talks to the client over TCP. The proof that it never panics covers both, but a
  client may answer slowly or not at all. Each read and write gives up after 30 seconds.
  `beacon follow` then tries again for as long as it takes, so it doesn't end by itself.
  Cargo's builds read the clock through a stand-in in `main.rs`, which isn't proved.
- **`beacon follow` trusts another node in three things.** It checks every block that
  it gets, whatever the other node says. It takes that node's word for the first state,
  whose root you can compare with another source, for whether a block's blobs can be had,
  and for not leaving out a better chain. Votes that aren't in blocks don't reach it, so near
  the tip its head can be another one for a while.
- **After a crash.** That `crates/store` finds the right data again is tested and not proved.
- **Passing on isn't believing.** The gossip checks accept a message if a node should pass
  it on. Fork choice then checks it once more.
- **Gloas, Heze and Izar** are as in v1.7.2 of the specs. Gloas runs on Hoodi and Sepolia, but not
  yet on mainnet. The EIPs of Heze and Izar are drafts, and Izar's signature scheme is still being
  audited, so these are the least certain parts.
- **A leaf signs once.** That a post-quantum key never signs twice with a leaf is tested, not proved.
  It takes that the data folder isn't put back to an older copy, and that no other program has the key.

### Known weak spots

- Signatures are checked in a batch, with multipliers of 128 bits from a hash of the whole
  batch. Someone who can find a batch that cancels out, which takes about 2^128 tries,
  would get a wrong signature through.
- If a batch is wrong, nothing says which signature it was.
- When 512 or more public keys are decompressed at once, they are checked together to be in
  the right group: 128 sums, each over a half of the keys that a hash of all of them picks.
  Someone who can find keys that fit, which takes about 2^128 tries, would get a key from
  outside the group through. A key that comes with a deposit is checked by itself.
- `crates/table` finds keys by a hash that is no secret. Who could choose very many keys
  could make it slow, so only what costs something becomes a key: blocks, deposits and
  signed messages.
- No proof is about time. `bls::SecretKey` is written to take the same steps for every key,
  and [measuring it](crates/bls/tests/even_time.rs) shows no difference, which is less than a
  proof. Secrets aren't wiped from memory.
- Recovering a blob from its cells doesn't check that the cells belong together. Check
  their proofs first, as the gossip checks do.
- The trusted setup of KZG is read from a file in the sources, and isn't checked to be the
  powers of one secret.
- `crates/slashing_protection` lives in memory. `bin/validator` stores what it signs before a
  signature leaves, which is tested with a program that is killed, but not proved.

## Gap B: does the real system behave like the model?

The proofs are about models of the language, of x86-64 and of Linux. They hold for a
real run only as far as these match:

- **The front end.** Rattle proves things about an intermediate form of the program.
  A bug in how it reads the source could mean that it proves them about another
  program than the one you read.
- **The processor.** It has to be an x86-64-v3 one that the model covers, with no
  bugs. The model is tested against real ones, and not proved to match.
- **Linux.** The kernel has to behave as Linux 6.18 is meant to, with no debugger
  attached, and with nobody writing to the program's memory.

Nothing checks these at run time. Rattle's
[threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the full lists.

## Gap C: can the proof be wrong?

- **The proof checker.** AnTT's kernel is new, and nobody has read all of it. Rattle's
  threat model lists known holes in Rattle, and points to those in AnTT.
- **The compiler's executable.** The sources of Rattle's backend are verified, but
  not the executable that you run, which comes out of a bootstrap.
- **The build.** Bazel, its rules and its caches are trusted. For a result that matters,
  build once more in a new folder:

  ```bash
  bazel --output_base=/tmp/fresh build //...
  ```

- **Hostile sources.** Rattle doesn't defend against sources, build files or a
  machine that try to fool it.

## What would narrow the gaps

In the order in which it would help most:

1. Contracts for what is small and has a clear specification: SHA-256, SSZ's encoding,
   the shuffling, and the deposit tree.
2. Contracts for the steps of the state transition, against a formal version of the specs.
3. Limits on time and memory. The proofs say that each function ends, but not how soon.
