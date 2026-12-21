# Requests to other nodes

This crate turns requests between beacon nodes, and the answers to them, into bytes and
back. It doesn't open connections: whoever has the libp2p streams passes on what comes in
and sends what this crate writes.

| Module | What it does |
|---|---|
| `protocol` | The 15 methods, their names on the network, and which fork has which |
| `messages` | What requests and answers hold, and how many chunks a request allows |
| `limits` | The shortest and longest SSZ of each, by fork |
| `payload` | A length, and that much data in Snappy's frames |
| `requests`, `answers` | Whole requests, and answers chunk by chunk |
| `limiter` | How long to wait before the next chunk or request |

The checksum (CRC-32C) and the framing format are in [`crates/snappy`](../snappy).

## How to use it

To ask: `Limiter::open` with all the chunks that may come, wait until the time that it
gives, send `write_request` and close the stream for writing. Give what comes back to an
`AnswerReader`, and call `finish` when the other side closes.

To answer: call `Limiter::open` for one chunk, and give what comes in to a `RequestReader`.
If that finds a fault, send `write_error(Code::InvalidRequest, ..)`. Otherwise send
`write_answer` for each chunk, or `write_framed` for data that a store already keeps in
frames. Before each chunk after the first, wait for `Limiter::chunk`.

Use one `Limiter` for each node and direction, and a `Limiter::shared` for all nodes
together. Wait for the later of the two times. Keep a node's limiter until `is_idle`, also
after it has left, so that coming back gives it nothing extra.

## What readers promise

- They take bytes in pieces of any size, and the pieces make no difference.
- They hold at most one incomplete chunk, and believe no length before the bytes are there:
  a claim of ten megabytes takes no memory.
- A length that the method doesn't allow is refused at once, and a frame that is too long as
  soon as its header is there.
- No stream may take more bytes than the specification's `max_compressed_len`, so padding
  can't go on forever.
- After an error code, the error counts even if its message is broken or missing.

## Learned from others

The rules are those of the [consensus
specs](https://github.com/ethereum/consensus-specs) (commit `518f395`), the [networking
spec](https://github.com/ethereum/devp2p) (`9a2eb4d`), Google's description of [Snappy's
framing format](https://github.com/google/snappy/blob/main/framing_format.txt)
(`9466064`), and RFC 3720 for the checksum. This crate also learns from all the clients,
and its code is written anew.

| From | Idea |
|---|---|
| [Lighthouse](https://github.com/sigp/lighthouse) (`57c2abc`) | Limits for each fork from the shortest and longest value, the quotas, that a bucket only needs the time when it will be full, two open requests at a time, and the codes 139 and 140 |
| [Lodestar](https://github.com/ChainSafe/lodestar) (`02a513b`) | Refusing a frame by its header, an error without a message at the end of a stream, waiting five seconds after code 139, and counting columns and not blocks |
| [Nimbus](https://github.com/status-im/nimbus-eth2) (`51b25eb`) | Making others wait instead of refusing, a second limit for all nodes together, letting invalid requests count as well, and sending what is already in frames |
| [Teku](https://github.com/Consensys/teku) (`019ea0b`) | A reader that is a state machine and is told when the stream ends, and dropping skipped bytes as they come |
| [Prysm](https://github.com/prysmaticlabs/prysm) (`b469a26`) | A bucket for each method |

[Grandine](https://github.com/grandinetech/grandine) uses a descendant of Lighthouse's
code here, which was not looked at separately.

Some choices differ from some clients. A length with needless bytes is accepted, since the
specification only says that there SHOULD be none. Asking for no blocks gets an empty
answer and no error. An empty list may come with a stream identifier or without.

## Proved

Rattle proves that no function in this crate or in `crates/snappy` panics, runs forever or
has undefined behavior, for any input. That is all: it doesn't prove that the bytes are the
right ones, that the limits are right, or that there is enough memory.

```sh
bazel build //crates/reqresp //crates/snappy
```

The build checks this for the crate by itself. Rattle's strongest check, the verdict, is only
for programs, so this crate gets one when a program first uses it.

## Tested

```sh
cargo test --release -p snappy -p reqresp
```

- The checksum: the values of RFC 3720, and 600 inputs against its definition bit by bit.
- Frames: Lodestar's 34 raw blocks in a chunk, 13 good and 21 bad, and four of its streams.
  Streams with both kinds of chunks, skipped ones and two identifiers, cut at every byte and
  with every bit changed.
- Every method in every fork that has it: there and back, whole, byte by byte, and cut.
- Messages from the tests of Lighthouse and Lodestar, good and bad.
- The longest blocks and columns, built and measured.
- How long a limiter makes others wait.

Two tests need files that are not in this repository, and are left out without them:

```sh
git clone https://github.com/google/snappy
SNAPPY=$PWD/snappy/testdata cargo test --release -p snappy
git clone https://github.com/ChainSafe/lodestar
LODESTAR_BLOCK=$PWD/lodestar/packages/reqresp/test/fixtures/goerliShadowForkBlock.13249 \
    cargo test --release -p reqresp
```

Fuzzing damages good messages of every kind, and reads them whole and in random pieces.
Both have to give the same, nothing may panic or take a second, and what is still read has
to stay the same when it is written and read again. Four seeds with a million runs each found
nothing:

```sh
ROUNDS=1000000 SEED=1 cargo test --release -p reqresp --test fuzz -- --nocapture
```

## Open

- Nothing here has talked to another client yet. That needs the streams.
- The methods for light clients, and the old versions 1 of blocks and metadata, are missing.
- Timeouts belong to the streams: clients wait about ten seconds for each chunk.
- Whether an answer fits its request, such as its slots and roots, is for sync to check.
- The quotas are what other clients use, and were not measured here.
