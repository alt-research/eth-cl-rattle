<p align="center">
  <img src="docs/images/logo.svg" width="120" alt="">
</p>

<h1 align="center">eth-cl-rattle</h1>

<p align="center">
  <strong>An Ethereum consensus client, proved never to panic or have undefined behavior, down to its executable</strong>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/no_undefined_behavior-proved-brightgreen.svg" alt="No undefined behavior: proved"></a>
  <a href="#formal-verification"><img src="https://img.shields.io/badge/never_panics-proved-brightgreen.svg" alt="Never panics: proved"></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C_unaudited-orange.svg" alt="Status: research, unaudited"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue.svg" alt="License: GPL-3.0"></a>
  <br>
  <a href="docs/EIPS.md"><img src="https://img.shields.io/badge/forks-Phase_0_to_Heze-627eea.svg?logo=ethereum&logoColor=white" alt="Forks: Phase 0 to Heze"></a>
  <a href="docs/TESTS.md"><img src="https://img.shields.io/badge/official_tests-97%2C952_passed-brightgreen.svg?logo=ethereum&logoColor=white" alt="Official tests: 97,952 passed"></a>
  <a href="#quickstart"><img src="https://img.shields.io/badge/builds_with-stable_Rust-b7410e.svg?logo=rust&logoColor=white" alt="Builds with stable Rust"></a>
  <a href="#checking-the-proofs"><img src="https://img.shields.io/badge/proofs-x86--64_Linux-333333.svg?logo=linux&logoColor=white" alt="Proofs: x86-64 Linux"></a>
  <a href="#design"><img src="https://img.shields.io/badge/dependencies-none-lightgrey.svg" alt="Dependencies: none"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#how-it-works">How it works</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#questions">Questions</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

eth-cl-rattle is a client for Ethereum's consensus layer: a beacon node, a validator client, and
the rules that both go by, which are what a block does to the beacon chain's state, which block
is the head, what light clients can trust, and which messages a node passes on. It covers every fork from Phase 0 to Fulu, which mainnet runs today, and
the next two: Gloas, which the specs plan for January 26, 2027, and Heze. Izar, the draft of a
fork with signatures for after quantum computers, is [there too](#izar). It is written in
the Rust dialect of [Rattle][Rattle], a language whose compiler can prove the programs that
it builds.

> [!WARNING]
> This is a research project that nobody has audited, and Rattle is a research preview
> with known holes. `beacon node` has followed public networks for hours, but has only made
> blocks in small private ones. Never run a validator with it that is worth anything.

| Claim | Basis |
|---|---|
| No run has undefined behavior, whatever its input | **Proved** by Rattle, for whole programs |
| No message, block or file makes it panic or run forever | **Proved**, for [all 36 crates](SOUNDNESS.md#what-is-covered). It can still run out of memory. |
| It follows Ethereum's rules | **Tested** with all 97,952 official tests listed [below](#tests), and on 7,020 blocks of public and private [networks](docs/NETWORKS.md). Not proved. |

## Features

- ⛓️ **The state transition** of nine forks and the draft of a tenth: blocks, epochs, rewards, deposits,
  withdrawals, slashings, sync committees, builders, and the step from each fork to the next.
- 🌿 **Fork choice**, with proposer boost, late blocks, payloads that come apart from their
  blocks (EIP-7732), and the fast confirmation rule.
- 📡 **Checks of gossip**: accept, ignore or reject, for all topics.
- 💡 **Light clients**: making and checking bootstraps and updates, and serving them from
  `beacon node`.
- 🧊 **Blobs and data columns** (EIP-4844 and EIP-7594), with which columns a node keeps.
- 🔐 **Its own cryptography**: BLS signatures in batches, KZG proofs, cells and their
  recovery, SHA-256 and Keccak-256.
- 🛡️ **For validators**: protection against signing twice (EIP-3076), keystores and keys
  from a seed (EIP-2333 to EIP-2335), and the duties of an epoch.
- 🔄 **Following a chain** through another node's Beacon API: `beacon follow`
  checks each block, hands its payload to an execution client, finds the head, and keeps
  all that in a database.
- 🌐 **Joining a network**, up to Heze: `beacon node` finds other nodes with discv5, talks to
  them over libp2p, by QUIC or TCP, takes part in the gossip, proves the data columns that it has to keep,
  and gives blocks, payloads and columns to others.
- 🔎 **A Beacon API** for blocks, states, peers and events, and metrics for Prometheus:
  `beacon node` serves them, so that ethpandaops' `ethereum-package` can start it like any
  other client. The API can have TLS 1.3, and so can the validator client's key manager.
- 📦 **No `unsafe`, axioms or foreign code**: the proofs rest on Rattle alone. The networking is
  from [discv5-rattle](https://github.com/jiayaoqijia/discv5-rattle),
  [libp2p-rattle](https://github.com/jiayaoqijia/libp2p-rattle) and
  [quic-rattle](https://github.com/jiayaoqijia/quic-rattle), and HTTPS from
  [tls-rattle](https://github.com/jiayaoqijia/tls-rattle), with TLS 1.3. They have the same proofs.

## Quickstart

For x86-64 Linux, each [release](https://github.com/alt-research/eth-cl-rattle/releases) has
`beacon` and `validator`, built with proofs. [docs/RELEASES.md](docs/RELEASES.md) says how to check
that they are what these sources give.

To build them yourself with [stable Rust](https://rustup.rs), on x86-64 Linux or macOS arm64:

```sh
git clone https://github.com/alt-research/eth-cl-rattle.git
cd eth-cl-rattle
cargo build --release
```

`beacon` reads states and blocks as files, in the format of the
[Beacon API](https://ethereum.github.io/beacon-APIs/). Any case of the
[official tests](docs/TESTS.md#the-vectors) has some:

```sh
CASE=consensus/tests/mainnet/fulu/sanity/blocks/pyspec_tests/full_withdrawal_in_epoch_transition
target/release/beacon state --config $CASE/config.yaml $CASE/pre.ssz_snappy
target/release/beacon blocks --config $CASE/config.yaml $CASE/pre.ssz_snappy $CASE/blocks_0.ssz_snappy
```

```text
root        0xb4bbcc098adfa37ee0987a504d2d82e89c6ddd3c4d605b7b4c1f26be8241a03b
slot        0 (epoch 0, fulu)
validators  256 (255 active, with 8160 ETH)
justified   epoch 0, 0x0000000000000000000000000000000000000000000000000000000000000000
finalized   epoch 0, 0x0000000000000000000000000000000000000000000000000000000000000000
32 0x3e7f7167949ac8dff28c51dcbd0bbc469d39eeed4f5f513e58a061884e2ef559 is valid
```

`beacon follow` follows a network through a node that already does, and starts from that
node's last final state. With an execution client, such as
[eth-rattle](https://github.com/alt-research/eth-rattle) or geth, the transactions are
checked too:

```sh
target/release/beacon follow --config config.yaml --data-dir data \
    --checkpoint-sync-url http://127.0.0.1:5052 \
    --execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret jwt.hex
```

`beacon node` does the same without that node. It joins the network and gets the blocks and
their data columns from many others. It needs a Beacon API only for the first state:

```sh
target/release/beacon node --config config.yaml --data-dir data \
    --checkpoint-sync-url http://127.0.0.1:5052 --bootnodes enr:... \
    --trusted-setup crates/kzg/trusted_setup_4096.json --discovery.advertise-ip 192.0.2.1 \
    --execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret jwt.hex
```

Both work up to Gloas. [docs/NETWORKS.md](docs/NETWORKS.md#following-a-chain) shows them on a
private network.

What Cargo builds has no proof. For that, see [Checking the proofs](#checking-the-proofs). On Linux
it uses the allocator of glibc, which keeps much of the memory that was freed, for each of many
threads. For a large network, start it with `MALLOC_ARENA_MAX=2` in the environment. On Hoodi, the
node then took 1,125 MB instead of 1,864.

### With an AI agent

The repository has [skills](skills) for coding agents. In Claude Code, install them with:

```text
/plugin install eth-cl-rattle --marketplace alt-research/eth-cl-rattle
```

In a checkout of this repository they load without that.

| Skill | Ask for, as an example |
|---|---|
| 🛡️ [`check-proofs`](skills/check-proofs/SKILL.md) | "Build eth-cl-rattle and check its proofs" |
| ✅ [`run-tests`](skills/run-tests/SKILL.md) | "Run the official fork choice tests for Gloas" |
| ⛓️ [`apply-blocks`](skills/apply-blocks/SKILL.md) | "Check this block against its parent's state" |
| 🧩 [`add-eip`](skills/add-eip/SKILL.md) | "Add EIP-7805 to eth-cl-rattle" |

## How it works

```mermaid
flowchart LR
    message["Message from<br/>the network"] --> gossip{"Gossip checks"}
    gossip -- "ignore or reject" --> drop(["dropped"])
    gossip -- "accept" --> choice["Fork choice"]
    choice <--> transition["State transition<br/>block + state = new state"]
    transition --> signatures["All signatures<br/>in batches"]
    choice --> head(["Head, justified and<br/>final blocks"])
    execution["Execution client"] -. "is the payload valid?" .-> choice
    classDef good fill:#2ea44f,stroke:#1a7f37,color:#ffffff
    classDef bad fill:#cf222e,stroke:#a40e26,color:#ffffff
    class head good
    class drop bad
```

All forks share one state type and one set of functions. Where a fork changed a rule,
the function branches on the fork, so each rule is in one place.

### What is in the core

| | Part of a consensus client | Here |
|---|---|---|
| ✅ | State transition, genesis, changes of forks | Phase 0 to Heze |
| ✅ | Fork choice | The same, with the fast confirmation rule |
| ✅ | Validation of gossip | All topics, with partial data columns |
| ✅ | Light client protocol | Both sides. `beacon node` serves light clients on gossip, by request and on the Beacon API. |
| ✅ | Blobs, data columns, custody | Checks, proofs and recovery |
| ✅ | Slashing protection, deposit tree | EIP-3076 and EIP-4881 |
| ✅ | Hashes of payloads | Checked here. What the transactions do is up to an execution client. |
| ✅ | Networking: discv5, and libp2p over TCP and QUIC | `beacon node`, with yamux and mplex over TCP. It dials over QUIC first when a node's record has `quic`, and over TCP after. It has [spoken QUIC](docs/TESTS.md#over-quic) with Lighthouse, Prysm, Teku, Nimbus, Lodestar, Grandine and ethlambda, and with all of them but Prysm while TCP was refused. Two thirds of its peers on Hoodi were over QUIC. It listens over IPv4 and IPv6, and has [spoken IPv6](docs/TESTS.md#over-ipv6) with Lighthouse and Lodestar. It asks home routers to map its ports, with UPnP or NAT-PMP. |
| ✅ | Requests between nodes | Asked and answered: status, ping, metadata, goodbye, and blocks, payloads, blobs and columns by range and by root |
| 🟡 | Sync | `beacon node` gets blocks, payloads, blobs and columns from other nodes, also those from before its first state, as far back as the specs want them kept. `beacon follow` gets blocks and payloads from one node's Beacon API, also those from before its first state, but no blobs or columns. |
| ✅ | Gossip | Blocks, columns, votes, aggregates, sync messages, slashings, exits, Gloas's payloads and more are checked, used and passed on |
| 🟡 | Slasher | `beacon node --slasher` finds two blocks for one slot, two votes for one target and votes that surround others, over 4096 epochs, and makes the slashings. In [private networks](docs/TESTS.md#slasher) from Fulu to Heze, Lighthouse, Teku and our node put them into blocks, also after the slasher's node was killed six times. On public networks, only proposers can be slashed from January 7, 2027, until Izar ([EIP-8560](https://eips.ethereum.org/EIPS/eip-8560)), and it then just logs what it finds in votes. |
| ✅ | Engine API | Payloads up to Heze, and the head, safe and final blocks go to an execution client, which can also be away for a while. From Gloas on, [`beacon blocks`](docs/NETWORKS.md#with-an-execution-client) reads signed envelopes with `--payload-dir`. |
| 🟡 | Beacon API | `beacon node` serves node, config, headers, blocks, states, events, rewards, pools, light clients, the fork choice, and what validators need up to Heze. The validator clients of Lighthouse and Teku work with it, too, and so does Charon, the middleware of distributed validators. |
| 🟡 | Database | `beacon follow` and `beacon node` keep blocks, columns and states on disk, and find them again after a crash. With `--archive`, `beacon node` keeps [diffs of old states](crates/store/README.md#the-files) and answers with any state since its first one. |
| 🟡 | Making blocks | `beacon node` makes blocks for validators, with votes and operations from its pools, payloads from its execution client or [from builders](docs/NETWORKS.md#with-a-builder), and the columns that go with a block. Blobs only from Fulu on. From Gloas on, builders' bids come by gossip and from the builders that the validators name. |
| ✅ | Validator client | `validator` votes, aggregates, takes part in sync committees and proposes blocks from Electra to Heze, through the Beacon API of `beacon node` or of other clients, over HTTP or HTTPS, with local keys or keys in a remote signer such as Web3Signer, and a key manager API. With `--distributed`, it holds [shares of distributed validators](bin/validator/README.md#distributed-validators) behind Charon. `validator exit` makes validators leave, after it has checked that each exit can be valid. |

So it can follow a network by itself up to Heze, with validators of its own in private networks,
[beside six other consensus clients](docs/TESTS.md#hegota) and with
[eth-rattle](https://github.com/alt-research/eth-rattle) as its execution client.

### Izar

The fork after Heze replaces BLS by [leanXMSS](https://github.com/ethereum/lean-xmss), whose
signatures are made of hashes. It is a draft, leanXMSS is still being audited, and only a part
of it is here:

| | Part | State |
|---|---|---|
| ✅ | State transition and fork choice | The rules of the [consensus specs v1.7.3][specs], with [their tests](docs/TESTS.md#izar) of both presets |
| ✅ | Checking the new signatures and the secrets of proposers | [xmss](crates/xmss/src), [post_quantum.rs](crates/transition/src/post_quantum.rs) |
| 🟡 | Gossip, requests, pools, making blocks, slasher, Beacon API | Written, with tests of our own. A node without validators [follows `orb-devnet-1`](docs/TESTS.md#a-public-network-with-izar), a public devnet of eight other clients with Izar. [A private network](docs/TESTS.md#a-network-with-izar) of our nodes alone went through the fork and on. |
| 🟡 | Validator client | `validator make-key` makes the new keys, and `run` signs with them, each of a key's 2^32 leaves [once at most](crates/xmss/README.md#each-leaf-once). It ran in the same private network, with small keys. |
| ❌ | Light clients | The specs have none for Izar yet. |

### To do

What a node needs and the core doesn't have yet, in the order that each builds on the one
before:

- [ ] **Beacon API.** Left to do: serving the API from `beacon follow`.
- [ ] **Database.** Left to do: old states from before the first state, which take the
  genesis and all blocks since, as Lighthouse makes them with `--reconstruct-historic-states`,
  and making several old states at once, which Teku and Prysm do about ten times as fast.
- [ ] **Sync.** Left to do: blobs by gossip.
  A node that keeps all 128 groups added about three blocks a second before its columns were
  proved on several threads. That hasn't been measured again.
- [ ] **Networking.** Left to do: runs of days on public networks, and PCP and pinholes for IPv6
  in home routers.
- [ ] **Slasher.** Left to do: a run with as many validators as mainnet's, whose cells would
  take 32 GiB.
- [ ] **Izar.** Left to do: validators beside those of other clients, a key of full size, and
  the new keys in the key manager API, remote signers and distributed validators.
- [ ] **Mainnet.** The node has followed it [for three hours](docs/TESTS.md#mainnet), without an
  execution client. Left to do: longer runs with one, and validators.

[CONTRIBUTING.md](CONTRIBUTING.md) says how to help.

## Formal verification

| Code | Property | Tool | Caveats |
|---|---|---|---|
| `beacon`, `validator`, `conformance` and `speed`, with all crates and library code in them | No undefined behavior, for any input | Rattle, at commit [`3237c1496`][commit] | Trust, Resources, Build |
| 36 of the 37 top-level crates in `crates/`, including the rules and cryptography | No function panics, and each one ends, for any input | The same | Trust, Resources, Time, Build |
| `beacon` and `validator` | Neither panics, whatever the arguments and files, on any thread | The same | Trust, Resources, Build |
| `crates/store/database`, which reads and writes the files | It never panics, whatever is in them | The same | Trust, Resources, Time, Build |
| `crates/cores`, the 37th, which hashes a new state and checks a block's signatures on several threads | It never panics, on any thread | The same | Trust, Resources, Build |

Caveats:

- **Trust**: a proof is as good as what it takes on trust, such as the proof checker
  and the model of the processor.
- **Resources**: a program can still run out of stack or memory, which stops it.
- **Time**: each function ends, but the proofs don't say how soon.
- **Build**: this is about executables that Bazel built with proofs. One that Cargo
  built has none.
- **Threads**: of the crates, only `crates/cores` starts them, to hash the lists of a state
  that was just read, and to check a block in `beacon node`. `beacon blocks` starts them too, to decompress public keys before the
  first block and to check each block, and `--threads 1` leaves all of that out. `beacon node` has one for each of its parts
  and two for each connection over TCP. All start through Rattle's library, so the proofs cover
  them, and safe code has no data races.

**What is not proved** is that any result is right. No contracts have been written for the
state transition, fork choice or the cryptography. Rattle finds most of the proofs by itself.
The crates only add the invariants of their loops and a few lemmas, in `proofs/`. As a
control, 345 faults were put into the code, one at a time, and
[the proofs refused each](docs/TESTS.md#broken-code).
[SOUNDNESS.md](SOUNDNESS.md) goes through the scope, the assumptions and the risks, and
Rattle's [threat model][threat] applies to all of this too.

### Checking the proofs

You need x86-64 Linux, [Bazelisk](https://github.com/bazelbuild/bazelisk), and Rattle beside
this repository:

```sh
git clone https://github.com/anthropics/rattle.git ../rattle
git -C ../rattle checkout 3237c1496bb7566637d2bacf51c67d8c984d4e56
```

Build its compiler as [its README][building] says, which takes several hours once. Then
this builds everything and checks all proofs, with those of Rattle's library:

```sh
bazel build //...
```

On 32 vCPUs, Rattle's library takes about five minutes the first time, and the code here
about one. The build fails unless every proof checks. Next to each program is the
executable that its verdict is about, which has to be the same file:

```sh
cmp bazel-bin/bin/beacon/beacon bazel-bin/bin/beacon/beacon.verdict
```

## Tests

All of these were run with the program built with proofs:

| | Official tests | Forks | Passed |
|---|---|---|---|
| ✅ | [Consensus specs v1.7.3][specs], minimal preset | Phase 0 to Izar | 74,620 of 74,620 |
| ✅ | The same, mainnet preset | Phase 0 to Izar | 11,420 of 11,420 |
| ✅ | The same, for BLS signatures | Altair | 21 of 21 |
| ✅ | Compliance of fork choice, from v1.7.3 | Altair to Gloas | 10,304 of 10,304 |
| ✅ | [SSZ specs v0.2.0](https://github.com/ethereum/ssz-specs) | | 575 of 575 |
| ✅ | [Cryptography specs v0.1.0](https://github.com/ethereum/cryptography-specs): KZG and BLS | | 364 of 364 |
| ✅ | [BLS12-381 tests v0.1.2](https://github.com/ethereum/bls12-381-tests) | | 98 of 98 |
| ✅ | [Slashing protection v5.3.0](https://github.com/eth-clients/slashing-protection-interchange-tests) (EIP-3076) | | 38 of 38 |
| ✅ | [Deposit snapshots](https://eips.ethereum.org/EIPS/eip-4881) (EIP-4881) | | 512 of 512 |

```sh
tools/run_suites.sh bazel-bin/tests/conformance/conformance VECTORS LOGS
# 307 suites: 97952 passed, 0 failed, 0 not run
```

- [docs/NETWORKS.md](docs/NETWORKS.md): the same program on real blocks, from Hoodi with its
  1.7 million validators to private networks of six clients, and how to find a mistake.
- [docs/TESTS.md](docs/TESTS.md): where the vectors are from, all commands, what they
  don't cover, the controls with altered tests, and fuzzing.
- [docs/EIPS.md](docs/EIPS.md): each EIP with its code.

## Benchmarks

A made-up state with a million validators, about as many as mainnet has, on one thread. The
block has the signatures of a quarter of them and of a whole sync committee, which is as
full as a block can be:

| | Rattle, with proofs | Stable rustc 1.100 |
|---|---|---|
| A block whose committees are new, with all signatures and the state root | 171 ms | 126 ms |
| A block whose committees were seen before | 27 ms | 59 ms |
| The same, where one in a hundred didn't sign | 28 ms | 59 ms |
| The end of an epoch | 117 ms | 129 ms |
| The state's root after that | 33 ms | 64 ms |
| Once: the root of the whole state | 1.0 s | 2.5 s |
| Once: a block's 250,000 public keys | 8.1 s | 6.2 s |
| Memory, at most | 0.7 GB | 1.4 GB |

`tests/speed` measures this. The left column is the best of five runs of December 24, 2026, on a
2.25 GHz EPYC 7B12, but for the memory. The right one and the memory are from v0.1.0, the best of
three runs on an Apple M1 Pro. So the columns don't compare the compilers. Rattle's build hashes
eight tree nodes at a time, with its vectors, which stable `rustc` doesn't have. Cargo's build
checks for integer overflows while it runs.

The sum of a committee's public keys is kept the first time that most of the committee
signed. After that, the keys of those who didn't sign are taken off the sum, which is much
less work than adding up the keys of those who did. On a chain, votes of the same committee
often come in more than one block, and the later ones then cost little.

Public keys that are new are decompressed many at once. Each still needs its own square
root, but whether they are all in the right group is checked for all of them together, with
128 sums over random halves of the keys. That takes 16 additions for a key, where the check
of one key by itself takes over a hundred doublings. It made a block's 250,000 keys take
8.6 s, where they took 21.6 s. In v0.1.0 they took 9.3 s: each product then ended in a
choice without jumps, which keeps signing free of jumps that depend on the key. Square roots
are powers, and their products now leave out that last step, since a product of values
below twice the modulus stays below it. Only the result is reduced, with the same steps for
every key, and the keys take 8.1 s.

On the same kind of machine, v0.1.0 took 184 ms for the first row, 60 and 61 ms for the next two,
156 ms for the end of an epoch, 39 ms for the root after it, and 1.5 s for the whole one.

### Real blocks

Saved blocks of two test networks, which both run Gloas. All of a network's blocks are
applied in one run, from a state that was just read, and on one thread unless the row
says otherwise:

| | Sepolia | Hoodi |
|---|---|---|
| Validators | 2,089 | 1,737,025 |
| Blocks, all valid | 423 | 403 |
| All of them | 4.5 s | 78 s |
| The first 32, with every active validator's public key to decompress | 0.5 s | 45 s |
| All of them, with 32 threads for the keys | 4.4 s | 44 s |
| The first 32, with 32 threads for the keys | 0.4 s | 12 s |
| After those, a block that begins an epoch | 90 ms | 754 ms |
| After those, another block | 7 ms | 54 ms |

The last two rows are medians. Before the keys were checked together, Hoodi's first 32
blocks took 100 s.

The threads do two things. After `beacon` reads a state, it hashes the state's lists on
them, as [below](#the-root-of-a-state-that-was-just-read). Before the first of four or more
blocks, `beacon blocks` splits the public keys of the active validators among them, and each
decompresses its part. When the rows above were measured, applying a block was still the work of
one thread, so the last two rows stayed as they are. By now `beacon blocks` also checks a block's
signatures and the root of its state on them, as `beacon node` does. The machine has 32 threads on
16 cores.

The rows above were measured before the state was hashed on threads, and before square
roots took fewer steps. Later, on the same machine, Hoodi's blocks took 40.2 s with both and
32 threads, where v0.1.0 took 42.6 s, and the first 32 of them 8.4 s, where they took
11.0 s. On one thread they took 72.7 s, and 76.9 s with v0.1.0. The medians of the blocks
after the first 32 were the same for both.

Twelve blocks of each network also went through Lighthouse 8.3.3, with its caches built,
and the states after each block are the same, byte for byte. These are medians:

| | This program, one thread | Lighthouse, one core | Lighthouse, 32 cores |
|---|---|---|---|
| Hoodi, 3 blocks that begin an epoch | 766 ms | 3,213 ms | 2,989 ms |
| Hoodi, 9 other blocks | 56 ms | 107 ms | 84 ms |
| Sepolia, 3 blocks that begin an epoch | 86 ms | 304 ms | 305 ms |
| Sepolia, 9 other blocks | 7 ms | 7 ms | 8 ms |

Teku 26.12.0 and Nimbus 26.12.0 got two blocks of each network, and reach the same states
too. [docs/TESTS.md](docs/TESTS.md#real-blocks-timed) has the commands.

### Compared with other clients

The made-up state and its blocks went through the tools of four clients, on the same machine in
the same hour. All four accept both blocks, and their states after each block and after the
epoch are the same as this program's, byte for byte, or have the same root.

Only Lighthouse's `lcli`, of release 8.3.3, measures a step by itself with everything
decompressed and shuffled before, as a running node has it. These are the best of five runs:

| | This program, one thread | Lighthouse, one core | Lighthouse, 32 cores |
|---|---|---|---|
| A block whose committees are new | 171 ms | 328 ms | 315 ms |
| A block whose committees were seen before | 27 ms | 328 ms | 315 ms |
| The same, where one in a hundred didn't sign | 28 ms | 322 ms | 305 ms |
| The end of an epoch | 117 ms | 631 ms | 617 ms |
| Once: the root of the whole state | 1.03 s | 1.71 s | 0.08 s |

This program's column and the last row are from December 24, 2026, and the rest is from v0.1.0's
measurements on the same kind of machine.

The tools of Nimbus and Prysm apply one block to a state that they just read, so they
decompress the keys of everyone who signed first. For this program, that is the first block
of a run:

| A block, with 250,000 public keys to decompress | |
|---|---|
| This program | 8.1 s |
| Nimbus 26.12.0, `ncli` | 18.0 s |
| Prysm 7.4.0, `pcli` | 20.0 s |

- **From cold.** Decompressing a public key and checking it takes this program 37 µs on that
  machine when there are many, most of it for the square root. A node pays it once for each
  validator.
- **Threads.** No step of these tables uses them in this program. It hashes a state that it
  just read on all cores, as the next table shows, and decompresses public keys ahead on
  them, as above.
- **Not the same trade.** Lighthouse keeps its state as a tree, so that a node can hold many
  states that share memory. That can cost time in steps like these and saves it elsewhere.
  This program keeps plain lists.
- **One more number.** Nimbus takes 429 ms for the end of the epoch, in the best of three
  runs, each right after reading the state.
- **Teku** 26.12.0 gives the same states, but its command only has the time of the whole
  run, which is mostly starting up.
- **Only these steps.** The numbers say nothing about a full node, where the network, the
  database and fork choice count too.

### At the head of a large network

Seven clients followed Hoodi, with more than a million validators, on one machine on December 28, 2026.
None had an execution client that runs payloads. The numbers are from an hour after seven and a half, when nearly
all had fetched their older data. The times are medians over the same 281 blocks, after the start of the slot:

| | Block | Payload | CPU, % of a core | Memory | From a checkpoint to the head |
|---|---|---|---|---|---|
| This program | **0.98 s** | 1.69 s | **26.5** | **1,464 MB** | **23 s** |
| Lodestar | 1.03 s | **1.67 s** | 93.7 | 4,251 MB | 58 s |
| ethlambda | 1.14 s | 1.74 s | 131.0 | 2,018 MB | 434 s |
| Grandine | 1.15 s | 1.77 s | 87.1 | 5,009 MB | 401 s |
| Lighthouse | 1.38 s | 1.87 s | 168.8 | 6,195 MB | 279 s |
| Nimbus | 1.87 s | 2.77 s | 99.9 | 3,988 MB | 436 s |
| Teku | 2.66 s | – | 32.1 | 9,934 MB | 213 s |

It was the first of the seven with 282 of 294 blocks. With payloads, it and Lodestar are level. **Its folder is the
largest,** 16.6 GB, where Lodestar's has 0.9: it fetches and keeps the older blocks and columns that the specs ask for, and
while it does, it takes more CPU, 37 % of a core over the whole run and Teku 33. Nimbus joined late and still fetched. It
is one run in one place. [docs/TESTS.md](docs/TESTS.md#seven-clients-all-settled) has the details.

### The root of a state that was just read

A node that starts from a saved state, like `beacon state`, hashes all of its lists first.
This program does it on all cores. Its lists are cut into many parts, and a thread that is
done with one takes the next, whichever list it is of. From Gloas on the lists have progressive
trees, which are cut where their subtrees meet. `speed root` times only that, as Lighthouse's `lcli
state-root` does. Both ran in turns on an EPYC 7B12, whose 32 threads run on 16 cores. The first row is
the best of three rounds, of December 24, 2026. The others are medians of the next day, of nine rounds for
this program and three for Lighthouse. For Lighthouse, it is the better one of its releases 8.3.3 and
8.4.0-rc.2:

| | Validators | This program, 1 thread | 16 | 32 | Lighthouse, 1 thread | 16 | 32 |
|---|---|---|---|---|---|---|---|
| The made-up state, in Fulu | 1,000,000 | 1.00 s | 83 ms | 80 ms | 1.71 s | 118 ms | 79 ms |
| Hoodi, in Gloas | 1,737,025 | 1.78 s | 131 ms | 100 ms | 3.05 s | 206 ms | 124 ms |
| Sepolia, in Gloas | 2,089 | 13.5 ms | 4.0 ms | 4.0 ms | 27.2 ms | 6.7 ms | 8.7 ms |

Lighthouse's hashing picks the processor's SHA instructions, which this one has and Rattle's
library doesn't offer yet. On a 2.2 GHz Intel Xeon that lacks them, the same root of Hoodi's
state took an earlier version of this program 2.08 s on one thread, 188 ms on 16 and 177 ms on 32, and
Lighthouse 8.3.3 9.93 s, 733 ms and 640 ms.

Two changes on December 24, 2026 made this program faster: before, the first two rows took 1.48
and 2.59 s on one thread, and 103 and 167 ms on 32. The public keys of eight validators are now
hashed at a time, like all other nodes, and hashing copies fewer words around. Until December 25, each
list started threads of its own, about 31 for one root on 16 threads. With Sepolia's small state, that
took longer than the hashing, and Lighthouse was faster. Now they start once for the whole state, and
only as many as there is work for.

[docs/TESTS.md](docs/TESTS.md#against-other-clients) has the commands.

## Design

```mermaid
flowchart TD
    beacon["bin/beacon"] --> transition
    beacon --> engine["engine<br/>Engine API"] --> transition
    beacon --> follow["follow<br/>another node's chain"] --> transition
    beacon --> choice
    beacon --> store["store<br/>database"]
    beacon --> gossip
    beacon --> peers["peers<br/>whom to ask for what"] --> requests
    beacon --> link["link<br/>one connection"] --> requests
    link --> libp2p["libp2p-rattle"]
    link --> quic["quic-rattle"]
    beacon --> discv5["discv5-rattle"]
    conformance["tests/conformance"] --> gossip["gossip<br/>checks of messages"]
    conformance --> light["light<br/>light clients"] --> transition
    gossip --> choice["fork_choice"] --> transition["transition<br/>slots, epochs, blocks"]
    gossip --> sidecars["sidecars<br/>blobs, columns, custody"] --> kzg["kzg"] --> bls["bls"]
    gossip --> payload["payload_hash"] --> hashes
    choice --> table["table<br/>maps"]
    transition --> bls --> hashes["hashes"]
    transition --> types["types<br/>containers, presets"] --> ssz["ssz<br/>hash trees"] --> hashes
    types --> reading["ssz_read<br/>checks of an encoding"]
    beacon --> snappy["snappy<br/>unpacks messages"]
    api["beacon_api<br/>Beacon API"] --> choice
    requests["reqresp<br/>requests between nodes"] --> transition
    requests --> snappy
    keystore["keystore<br/>keys and duties"] --> transition
    conformance --> snappy
```

The arrows show the main dependencies. Outside this repository there are only Rattle's
standard library, discv5-rattle, libp2p-rattle, quic-rattle and tls-rattle.

| Path | Contents |
|---|---|
| [`crates/transition`](crates/transition) | The state transition, with one function for each rule |
| [`crates/fork_choice`](crates/fork_choice) | Blocks, votes, payloads, the head, pruning, and fast confirmation |
| [`crates/gossip`](crates/gossip) | Whether to accept, ignore or reject each kind of message |
| [`crates/light`](crates/light) | Light clients, and the data that full nodes make for them |
| [`crates/sidecars`](crates/sidecars) | Blobs, data columns, and who keeps which |
| [`crates/types`](crates/types) | All containers with their presets, how they are read and written, and how two of them differ |
| [`crates/ssz_read`](crates/ssz_read), [`crates/ssz`](crates/ssz) | The checks of an encoding, hash trees that remember their parts, and Merkle proofs |
| [`crates/bls`](crates/bls), [`crates/kzg`](crates/kzg), [`crates/hashes`](crates/hashes) | BLS12-381 with signatures, KZG proofs and cells, SHA-256 and Keccak-256 |
| [`crates/payload_hash`](crates/payload_hash) | The hash of an execution payload's block |
| [`crates/engine`](crates/engine) | The Engine API's calls and answers, and its tokens |
| [`crates/http`](crates/http) | HTTP as a client needs it |
| [`crates/follow`](crates/follow) | Which block to ask another node for next, and what makes a checkpoint to start from |
| [`crates/beacon_api`](crates/beacon_api) | The server side of the Beacon API, in JSON and SSZ |
| [`crates/reqresp`](crates/reqresp) | Requests to other nodes and their answers, as bytes, and how long they have to wait |
| [`crates/link`](crates/link) | A connection with another node: the streams on it, what they are for, and how much may wait on them |
| [`crates/peers`](crates/peers) | The other nodes: their scores, whom to dial, and whom to ask for which block or column |
| [`crates/portmap`](crates/portmap) | What a home router is asked and answers, over UPnP and NAT-PMP, to pass the node's ports on |
| [`crates/store`](crates/store) | The database: its files, the order of writing, recovery after a crash, pruning, and era files |
| [`crates/keystore`](crates/keystore) | Validators' keystores, keys from a seed, and duties |
| [`crates/validator_core`](crates/validator_core) | What a validator client does and when, and the journal of what it signed |
| [`crates/pools`](crates/pools) | What came over the network for blocks, and the best choice of it |
| [`crates/produce`](crates/produce) | Making blocks and the columns that go with them |
| [`crates/slasher`](crates/slasher) | Finds what validators can be slashed for, over the weak subjectivity period |
| [`crates/slashing_protection`](crates/slashing_protection), [`crates/deposits`](crates/deposits) | EIP-3076 and EIP-4881 |
| [`crates/config`](crates/config), [`crates/yaml`](crates/yaml), [`crates/json`](crates/json) | Files of networks and tests |
| [`crates/snappy`](crates/snappy), [`crates/table`](crates/table) | Unpacks messages and files, also in Snappy's frames, and a hash map |
| [`bin/beacon`](bin/beacon) | Looks at states, applies blocks, follows a chain, and joins a network |
| [`bin/validator`](bin/validator) | The validator client |
| [`tests/conformance`](tests/conformance) | Runs the official tests, and fuzzes with them |
| [`tests/speed`](tests/speed) | Measures the state transition with a million validators |
| [`tests/conflicts`](tests/conflicts) | Signs what a slasher has to find, in private networks |
| [`tools/`](tools) | Scripts that run all suites, alter tests and break code as controls, fuzz, check a network, and build without proofs |
| [`devnet/`](devnet) | Private networks to check, for Kurtosis |
| [`skills/`](skills) | Instructions for coding agents |

## Security

**Bugs that remain possible.** It could accept a wrong block, refuse a right one, or choose
the wrong head. It could take too long, or run out of memory. The proofs rule out none of
these, so the tests and the fuzzing look for them.

**The Beacon API** is for your own programs. It is answered by the thread that follows the chain,
so who can reach it can slow the node down. It listens on 127.0.0.1 unless you say otherwise.

**Side channels.** No proof is about time. Signing takes the same steps for every key, and
measurements show no difference, but nobody has audited it. Everything else runs in variable
time. Never use it with a key that matters.

**Reporting.** Please report security problems in private, as
[SECURITY.md](SECURITY.md) says.

## Questions

### Is it production-ready?

No. Nobody else has audited it ([its own review](docs/REVIEW.md) found 51 things to fix), its results are tested and not proved, and it has followed public
networks for hours, not for months. If you need a consensus client, use one of the
[established ones](https://ethereum.org/en/developers/docs/nodes-and-clients/).

### How does it relate to the other clients?

It learns from all of them, and its code is written anew from the
[consensus specs][specs]. [docs/CLIENTS.md](docs/CLIENTS.md) says what was learned from
Lighthouse, Prysm, Teku, Nimbus, Lodestar, Grandine and others, and why the design is
closest to Lighthouse's.

### What does "no undefined behavior" give me that safe Rust doesn't?

Safe Rust rests on rustc, LLVM and the `unsafe` code in its standard library. Here, the
standard library and the compiler's backend are proved too, so the claim is about the
executable: a made-up block or message can't corrupt its memory.

Safe Rust also allows a panic, such as at a bad index or an overflow. In a validator, a
message that does that is an attack on the network. Here, it is proved that none can.

In return, you trust Rattle's front end, its proof checker and its models, which are much
younger.

### Do I need Rattle to use it?

No. With Cargo it builds and runs like any other Rust program, but without the proofs.

### Is there an execution client like this?

[eth-rattle](https://github.com/alt-research/eth-rattle) does the same for the execution
layer. The two together are a node: `beacon node --execution-endpoint` hands it each payload, and
both [followed private networks](docs/TESTS.md#as-a-node-of-a-network) with the other clients.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the checks to
run and the rules that keep the claims above true.

## License and credits

Copyright (C) 2026 the eth-cl-rattle authors. This is free software under the
[GNU General Public License, version 3](LICENSE), and comes with no warranty.

[THIRD_PARTY.md](THIRD_PARTY.md) lists what comes from elsewhere, with its license.

- The rules are from the [consensus specs][specs], which are in the public domain (CC0).
- The ideas in [docs/CLIENTS.md](docs/CLIENTS.md) are from the teams of the other clients.
- The layout of this page owes much to
  [mlkem-native](https://github.com/pq-code-package/mlkem-native).

[Rattle]: https://github.com/anthropics/rattle
[commit]: https://github.com/anthropics/rattle/commit/3237c1496bb7566637d2bacf51c67d8c984d4e56
[threat]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md
[building]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source
[specs]: https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3
