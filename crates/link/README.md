# A connection with another node

This crate follows one connection from its first byte on: it opens it, says who this node is,
and keeps track of what each stream is for. Those are gossip, requests, answers and `identify`.
Under the streams, there is yamux or mplex over Noise on TCP, or QUIC. It has no socket and no
clock. Whoever has them passes on what comes in, sends what this crate writes, and says what time it is.

| Module | What it does |
|---|---|
| `link` | The connection, its streams, and all that waits on them |
| `progress` | Whether the other node takes what is sent to it |

## How to use it

`receive` takes what has come, or `receive_datagram` over QUIC, and gives the `News`: a request, a
chunk of an answer, or an RPC of gossip. After each call, send what `take_output` or `transmit`
gives, and hang up if there is an `error`.

About once a second, call `look`. It counts what the other node hasn't taken yet of answers and gossip,
cuts off the answers of which it takes hardly anything, and gives how many those were. `count` does
only the counting. Both look at each stream, so they aren't for each time that something comes.

`waits`, `answers_wait` and `answers` give what was counted, with all that was sent since. So the
numbers may be too high until the next `count`, but never too low. The bytes of a stream count
until the other node has taken them, also after `finish`, and over QUIC until it has confirmed them.
So a node can have read an answer of which the last bytes still count. To tell how many answers are
still open, `answers` leaves out those with only a few bytes left.

## How much may wait, and for how long

| What | Limit | Why this much |
|---|---|---|
| Bytes that wait on one stream | `MOST_WAITING`, 32 MiB | More than two of the longest RPCs. This is for gossip, as an answer has 16 MiB at most. |
| Taking 64 KiB of a stream, or all of it if it has less | `PATIENCE`, 30 seconds | See below |
| The bytes of an answer that was cut off | 30 seconds more, then the connection ends | Over QUIC, they stay in memory until the other node has confirmed that it knows of the end. |
| An RPC of gossip, from its first byte to its last | `RPC_PATIENCE`, 60 seconds | The longest one has 12.2 MB, which takes so long at 1.6 Mbit/s. After that time, a block is of no use. |
| Requests that are still coming in | `MOST_COMING`, 2 | `MAX_CONCURRENT_REQUESTS` of the specs |

If an answer is stuck, only its stream ends. The stream for gossip can't be replaced, so if that one
is stuck, the connection ends.

**Thirty seconds, and not ten.** Lighthouse, Teku and Lodestar give each chunk of an answer ten
seconds. Here, what counts is what the other node has taken, and yamux tells that only once half of
a stream's window is used. For a node like this one, that is 512 KiB. If it gets six answers at once
over a line with 2 Mbit/s, each stream has its next 512 KiB only after 12.6 seconds. So ten seconds
would cut off an honest node. How much waits in these thirty seconds has limits of its own.

**What this crate doesn't limit.** It knows only its own connection. How much may wait for one node and
for all of them together, and how many bytes of unfinished RPCs there may be, is decided in
[room.rs](../../bin/beacon/src/network/room.rs) of the beacon node, with the numbers from here.

## Learned from others

The code is written anew. These ideas are known from others:

| From | Idea |
|---|---|
| [Lighthouse](https://github.com/sigp/lighthouse) | A time limit for each chunk of an answer after which its stream ends, and counting a request until its answer is gone |
| [Teku](https://github.com/Consensys/teku) | A time limit for writing a chunk, and limits for the open streams of one node and of all |
| [Lodestar](https://github.com/ChainSafe/lodestar) | A time limit for a stream to run dry |
| [go-libp2p](https://github.com/libp2p/go-libp2p) | Counting the memory of a stream, a connection and all of them, each with a limit of its own |

## Proved

Rattle proves that no function in this crate panics, runs forever or has undefined behavior, for
any input. It doesn't prove that the limits are right, or that there is enough memory.

```sh
bazel build //crates/link
```

## Tested

```sh
cargo test --release -p link
```

The tests join two of these connections, or one of them with a libp2p connection that the test
drives, and they have their own clock. So half a minute of silence takes no time. They check what is
counted, and that these limits hold:

- An answer of which nothing is taken ends after 30 seconds, but not before, while a slow one beside
  it goes on.
- Over QUIC, a node that doesn't confirm the end of a stream has to go.
- Gossip that isn't taken ends the connection, unless some of it is.
- An RPC has 60 seconds, and the one after it has its own.
- A thousand small answers leave nothing behind.
