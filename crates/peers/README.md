# What a node knows of the others

This crate keeps what a beacon node knows of other nodes, and decides whom to dial, whom to ask for which
block, payload or column, whom to leave, and how much each of them may take of this node. It has no
socket and no clock: whoever uses it says what has happened, and when.

| Module | What it does |
|---|---|
| `book` | The addresses of other nodes, their scores, and whom to dial next |
| `calls` | How often others may connect |
| `area` | Which addresses may belong to one user |
| `judge` | Whether a node is on the same chain |
| `pool`, `shelf` | The blocks and payloads that wait for something, and whom to ask for what is missing |
| `backfill` | What to ask for of the chain from before the first state |
| `pace` | How quickly each node answers |
| `search` | When to look for nodes in subnets |
| `shares` | Who gives way if there are more things than places |
| `turns` | Whose request is next |
| `lines` | How much the log says of others |

## What others can take

Names cost nothing, and addresses cost little. So a limit for each node isn't enough, and one for all
together isn't either, since a few who send much could take all of it. Most limits here are for a node or an
address, for its network, and for all.

| What | Limit | Why this much |
|---|---|---|
| Connections from one address of IPv4, or from one /64 of IPv6 | 16 at once, then one every 5 s | go-libp2p's numbers. An honest node dials the same one again after 10 s at the earliest. |
| From one /24, or one /48 | 64 at once, then two a second | Four addresses that use up theirs. A private address has this limit, too, as many nodes can be behind it. |
| From all | 128 at once, then 50 a second | A handshake takes about 2 ms, so all of them take a tenth of a core. A node with the usual target has at most 144 connections that others opened, and those come within seconds. The last 32 at once are for addresses that haven't called lately. |
| Nodes at one address in the book | 8, and 64 in one network | So many connections may be here from one address. discv5 has ten of a /24 in its table. |
| Nodes in the book | 2,000, and 500 banned ones | The network has some thousands, and a node needs about a hundred. |
| Blocks that nobody asked for | 16 with 16 MiB of a node, 128 with 64 MiB of all | A slot has one block, and a fork or two. |
| Payloads whose block isn't here | 2 of a node, 32 with 64 MiB of all | A slot has one payload, of 10 MiB at most. |
| Lines of the log | 16 about blocks and 32 about nodes in 12 s | An honest chain has none of the first ones. |

**Calls** are counted before any key is used, over TCP and QUIC together, and those that are turned down
don't count. Over QUIC anybody can write any address on a datagram. So a call counts for its address only
once that is proved. Until then there is one call from each address, and all of them leave half of what may
come at once to others. Who calls again has to prove its address first, with a Retry packet. This machine's own
addresses have only the limit for all.

**The book** tells apart who was only named by somebody, who has answered from the address in its record,
and who was there when this node dialed it. If it's full, or if there are too many at an address, those go
first that are least sure, and then those that couldn't be reached most often. None of them pushes out one
that is more sure than itself. Every second node that is dialed is one that has answered or was there, as long as
there is one to dial. A node whose record moves to another address has to answer from there first.

**Who gives way** (`Room`) is whoever has the most, counted in places and bytes together. That one loses
what came last, but never to somebody who would then have as much. So nobody can fill all places, and nobody
can push out somebody who has little. What this node has made always finds room. For blocks, "whoever" is
first the validator that signed them, since many nodes can pass on the blocks of one key, and then the node that sent them.

**Turns** are taken by nodes, one request each. So a request waits for one of each other node at most,
however many those have made.

## What this crate doesn't limit

- With some hundred addresses in as many networks, one party can use up the limit for all. Then new nodes
  get in only by chance, but this node goes on dialing others by itself, and has places for them.
- How many connections there may be at a time, and how much may wait for one node, is decided in
  [room.rs](../../bin/beacon/src/network/room.rs) of the beacon node, and how long a stream may be stuck in
  [`crates/link`](../link/README.md).

## Learned from others

The code is written anew. These ideas are known from others:

| From | Idea |
|---|---|
| [go-libp2p](https://github.com/libp2p/go-libp2p) | Limits in time for new connections, by address and by network, before the handshake, and a Retry over QUIC if many come |
| [Bitcoin Core](https://github.com/bitcoin/bitcoin) | A book that keeps apart the addresses that were only heard of and those that were reached, and takes turns between both |
| [Lighthouse](https://github.com/sigp/lighthouse) | Scores that halve with time, and limits for the nodes that are remembered |
| [Teku](https://github.com/Consensys/teku) and [Prysm](https://github.com/OffchainLabs/prysm) | Remembering for a while who was bad, also after it has left |
| [Lodestar](https://github.com/ChainSafe/lodestar) | A limit for the records that wait to be dialed |
