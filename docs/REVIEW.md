# The review of December 2026

On December 27, 2026, the project went through its own code, and that of the four libraries it
uses for the network, to find what an attacker, bad luck or a mistake of the operator can do to a
node or a validator. This isn't an audit by somebody else, and doesn't replace one.

The code was read in eight parts. A finding counts once a test failed because of it, once its cost
was measured, or, for a few, once the code was read against the specs. What was fixed has a test
wherever one was possible.

What isn't fixed yet isn't in this file. [SECURITY.md](../SECURITY.md) says how to report
problems.

| Part | High | Medium | Low |
|---|--:|--:|--:|
| Network of the node | 2 | 4 | 1 |
| Beacon API, builders, execution client | 6 | 3 | 2 |
| Validator client | 1 | 1 | 1 |
| [libp2p-rattle](https://github.com/jiayaoqijia/libp2p-rattle), [discv5-rattle](https://github.com/jiayaoqijia/discv5-rattle) | 1 | 3 | 2 |
| [tls-rattle](https://github.com/jiayaoqijia/tls-rattle), [quic-rattle](https://github.com/jiayaoqijia/quic-rattle) | | 3 | 5 |
| Database | | | 4 |
| Keys and cryptography | | | 3 |
| Transition, fork choice, configuration | | | 9 |
| **Fixed** | **10** | **14** | **27** |

High means that somebody without any right, or time alone, can stop a node or make it lose its
duties, or that a validator can get slashed. For the Beacon API, it means that for whoever reaches it. By default,
that is only the computer that the node runs on. None of the findings was a wrong signature that
is accepted, undefined behavior, or a panic.

## What was fixed

**Network of the node**

- One connection could have many streams of gossip, and each could hold a large message that never
  ends. Only the newest stream is read now, as go-libp2p and rust-libp2p do it.
- Made-up columns for blocks that nobody knows were kept with all their cells. A column waits for
  its block only if it could be whole, for the number of blobs that the network allows.
- Messages that wait for a verdict have a limit in bytes, and not only in number.
- Blocks that nobody asked for can't fill the places of those that syncing needs.
- Votes that were seen are forgotten after three epochs, also while nothing becomes final.
- A request that skips blocks counted as one block, and got up to 128. It gets one now, as from
  Teku and Lodestar.
- Only blocks that a proposer signed count when a second block of theirs is looked for.

**Beacon API, builders, execution client**

- A body in chunks was read again from its start each time that more came.
- Fee recipients and subscriptions were kept for validators that don't exist, and for good.
- Large requests from several clients were all answered before the chain had its turn again, and
  answers that nobody reads had no limit together.
- The block of the next slot could be asked for a whole slot early, and the node waited for it.
- Looking for a validator that counts for custody went through all of them.
- A builder or an execution client that sends its answer slowly could hold up a proposal.
- Blocks that are asked for without a reveal took the place of the one to sign.
- On an empty parent, a builder's bid was held to the gas limit of a payload that never came.

**Validator client**

- With doppelganger protection, a key that came while the program ran signed at once. Each key now
  waits for its own two to three epochs.
- A key in two keystore files could come back after the key manager had deleted it. The program
  now refuses to start with such files.
- What a relay says goes into the log as one short line.

**Libraries**

- Gossipsub: topics that nobody uses make room for others, and copies, control messages and peers
  with a bad score cost less.
- discv5: votes on the node's address count for IPv4 and IPv6 apart.
- TLS: limits on the work for a certificate or a hello from a stranger.
- QUIC: a closing connection sends no more than three times what came, and a connection ends at
  the integrity limit of its keys.

**Database, keys, rules**

- A start after a kill first makes sure that the names in the folder are on the disk. The files
  with the node's key, its beginning and its custody are written as a whole.
- A state of another network is refused, and so are settings that aren't numbers, and forks that
  are out of order.
- Keystores that ask for much more memory than others are refused.
- Corner cases of the rules now follow the specs: old forks, a payload that was invalid once, and
  validators who signed twice. A clock that is set back changes nothing.

## What was fixed after it

These aren't in the table. The review had found most of them, and only suspected that blocks,
payloads and requests can take so much memory.

- High, for whoever reaches the Beacon API: The chain's thread made all answers, and one with all
  validators or a whole state held it up for a second or more. Two threads beside it
  [make them now](TESTS.md#while-others-ask-for-much).
- Medium: The state of an empty slot after the start of an epoch was worked out twice for each request.
- Medium: While nothing became final, the memory grew by a state for each block. Older states leave it now, and
  [come back](CLIENTS.md#how-many-states-fit-in-memory) if something needs them.
- Low: Blocks and payloads that nobody asked for had a limit in number, but not in bytes. Together,
  128 of these blocks could take 1.3 GB, and 32 of these payloads 320 MB. Now each kind has 64 MiB, and the
  blocks of one node have 16.
- Low: On one connection, parts of up to 128 requests that never end could wait, with 17 MB. Now
  two of each kind can, as many as the specs let a node send at once.
- Low: A web page in a browser on the node's machine could use the Beacon API under a name of its own that
  leads to 127.0.0.1. There, the API only answers to names that it knows now, and so do the metrics and the key
  manager. They also refuse what a browser sends for pages of other servers.
- Low: A request for a block without a reveal, or with somebody else's, could take the bids that builders
  sent for the proposer's own request. Now it asks no builder, and a wrong reveal is refused before
  anything is waited for.
- Low: 64 clients that say nothing could keep all others out of the Beacon API for half a minute. Now the
  one that has been silent for longest makes room after two seconds.
- Low: 64 clients that get events could keep all others out for as long as they liked. Now they have places of
  their own.
- Low: A client that gets events got no sign of life after a block's events until the next one, so that a proxy could
  end the connection. The server took a time in milliseconds for one in seconds.
- Low, in Cargo's builds only: ChaCha20-Poly1305 compared a message's tag up to the first byte that
  differs, so the time that it took said how much of a made-up tag was right. Now it compares all of it. The programs
  with proofs always did.
- Low: An error message of the execution client went into the log whole. It is one short line now.

## What the tests of other clients found

[Their files](TESTS.md#with-the-files-of-other-clients) turned these up:

- Medium: A key in a file for slashing protection that had lost a digit was read as another key. The import
  succeeded, and the validator that was meant started without its history. Such a file is refused now, and so is
  anything else in hex with an odd number of digits.
- Medium, for private networks only: Forks and schedules that a `config.yaml` left out started when mainnet's do.
  They never start now.
- Low: A `config.yaml` could have two entries of one epoch in a schedule, or more blobs than fit into a block.
- Low: The key manager wanted `Bearer` in just this case, and a validator's own `min_bid` and
  `builder_boost_factor` didn't come before those of a builder that it inherits.
- Low: The Beacon API took a wrong peer ID for one that it doesn't know, and `config/spec` lacked 24 constants.

## What was fixed since v0.5.1

- Medium: If `validator import` failed because the file was damaged after its first part, it left an empty journal
  behind. The next `validator run` took that for the record of what was signed, so keys could sign again what
  another client had signed before. Now the whole file is read before anything is written. The validator also says
  at its start how many of its keys have nothing in the record.

## What was fixed since v0.5.2

- High: A node could ask for answers and never read them. Only each stream had a limit for what waits, so one
  connection could make this node keep 2 GiB. Now answers have a limit for each node and one for all of them, and
  who takes hardly anything of an answer for half a minute loses it. The same node now makes this one keep at most 132 MiB.
- Medium: Connections on which nobody said who they were took the places of others, and kept this node from
  dialing. Now 32 of them may be here, an address of the internet may have eight connections, and neither stops
  this node from dialing.
- Medium: Each connection could begin an RPC of gossip of up to 12.2 MB and never end it. Now all of those together
  have 128 MB, the oldest one makes room, and none may take longer than a minute.
- Medium: Discovery looked at every packet that came, and a wrong handshake left the question open that it
  answered. One takes up to three multiplications on the curve, so 2,500 in a second from one address kept the
  network's thread busy all the time. Now an address has a limit and all of them have one together, both lower for
  handshakes, and each question has one answer. The same packets take half a hundredth of the thread. Answers to
  what this node asked come through all the same.
- Medium: One node could send so many votes that nothing else had room to wait for a verdict. Blocks and columns
  were dropped then, and counted as seen. Now a node can take a quarter of the room, or an equal part if fewer
  than four are connected, and what isn't a block, a payload or a column leaves a quarter of the places and half
  of the bytes. What has no room can come again.
- Low: Whoever was asked for a message of a topic that this node left right after it lost score, though the answer
  had come. It happened when subnets changed.
- Medium: Nodes that call could take all places, and then this node dialed nobody but for subnets that lacked nodes. One
  party with many addresses could so be all that it hears of. Now it still dials a few until a fifth of the nodes that
  it wants are ones that it chose, and those stay.
- Medium: Many tiny messages over TCP, QUIC or TLS cost much work, as what waited beside them was moved each time. Now a
  message costs what it brings, and nobody can change TLS keys again and again without sending anything.
- Medium, only for who can reach the Beacon API: A request for the duties of very many validators went through the whole
  sync committee for each of them, also for one that was named again and again. Now each is looked up, and only once.
- Medium: Nothing limited how often others may connect, and each connection takes 2 ms of the network's thread. Now an
  address, a network and all together have [limits in time](../crates/peers/README.md#what-others-can-take), over TCP
  and QUIC together, before any key is used.
- Medium: When the book of known nodes was full, it forgot the oldest ones, and those that were never tried were dialed
  first. So made-up records could push out all others. Now those that have answered stay, one address or network has few
  places, and every second node that is dialed is one that is surely there.
- Medium: Places for blocks, payloads and columns whose parent or block isn't here had limits for each node and for all,
  so a few nodes could take all of them, and so could the blocks of one validator. Now whoever has the most gives way,
  and the node's own blocks always have room.
- Medium, only for nodes behind a private address, as in a container: Of 26 nodes or more whose connections came from one
  such address, gossip took no message, since many at one address lose score. Now each of them counts for itself.
- Low: From one network others could open all connections. Now a fourth of the target is the limit.
- Low: What nodes asked for was answered in the order in which it came, so whoever asked for much came first. Now the
  nodes take turns.
- Low: All QUIC connections together had no limit for what is on its way. With 200 of them that was 834 MiB, and
  it is 307 MiB now.
- Low: A message of any topic was unpacked if it had up to 10 MiB, which takes 64 ms, also where its type allows some
  hundred bytes. Now the type says how long it can be.
- Low: Others could make the log grow without end. Now there are at most 48 lines about them in 12 seconds.
- Low: The name of a new data folder was on the disk, but not those of new folders above it.
- Medium: Late in a slot, a request for its block took the place of the payload that was on its way for the next slot.
  With slots of 2 s, the node's next block was lost. With 12 s, its payload would come later. Now such a request is
  refused, since it is too late for that block.

## What was fixed since v0.5.3

- Low: A node that leaves a topic of votes asks its peers to keep it out for ten seconds. If it came back sooner, this
  node took it in again too early, and lost score there. Those that leave say so first, and then what they asked for
  wasn't noted. Now it counts, and this node waits a heartbeat longer than it was told.

## What was fixed since v0.5.4

- Medium: Blocks that the fork choice has forgotten were taken for final ones, but some of them had lost. Those stay on
  the disk until a newer final state is saved, or until the next epoch is final. So an answer to a request for a range
  of slots could have blocks of two branches, for which other nodes may leave this one, and the Beacon API called such
  blocks canonical and final. Now only those count to which the last final block leads back. A node of another client
  that left this one for such an answer showed it.
