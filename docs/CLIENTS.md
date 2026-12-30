# What other clients taught this one

eth-cl-rattle learns from all consensus clients. Its code is written anew from the
[consensus specs](https://github.com/ethereum/consensus-specs), and none of it comes from
another client. This page says what was looked at, and what was learned.

## The clients

Looked at on December 19, 2026. The lines are those of the state transition alone, without
tests, unless the table says otherwise. Count them in another way and you get other numbers.

| Client | Language | Commit | Lines | Official tests that it uses |
|---|---|---|---|---|
| [Lighthouse](https://github.com/sigp/lighthouse) | Rust | 57c2abc | 13,557 | v1.7.0-beta.4 |
| [Prysm](https://github.com/OffchainLabs/prysm) | Go | b469a26 | 53,516, with fork choice and more | v1.7.0-beta.5 |
| [Teku](https://github.com/Consensys/teku) | Java | eb69e9a | 84,719, the whole specification | v1.7.0 |
| [Nimbus](https://github.com/status-im/nimbus-eth2) | Nim | 51b25eb | 51,915, the whole specification | |
| [Lodestar](https://github.com/ChainSafe/lodestar) | TypeScript | 02a513b | 32,247 | |
| [Grandine](https://github.com/grandinetech/grandine) | Rust | 3e3cf5f | 22,082 | v1.7.0-beta.6 |
| [ream](https://github.com/ReamLabs/ream) | Rust | 56ce009 | 11,600, from Electra on | v1.7.0-alpha.11 |
| [lambda_ethereum_consensus](https://github.com/lambdaclass/lambda_ethereum_consensus) | Elixir | 18cd542 | 20,828 | |

[ethlambda](https://github.com/lambdaclass/ethlambda) (a1a6bd3), a client for the lean
chain, was looked at too.

## Why the design is closest to Lighthouse's

The question was which client's shape is the easiest to write in Rattle, whose prover works
best on plain functions and loops.

- **Lighthouse** has one type for the state and one set of functions, which branch on the
  fork. That gives the least code, and each rule is in one place. It is written in Rust,
  so its ideas fit the language.
- **ream** is smaller still, but begins at Electra, so it can't run the tests of the six
  forks before that.
- **Grandine** is fast, with a type and a module for each fork. That is more code to
  prove, and much of its speed comes from libraries that Rattle can't use.
- The others are in languages with a garbage collector, and lean on it.

## What was learned

| Idea | Where it is known from | Here |
|---|---|---|
| One state type and one code path for all forks | Lighthouse | `BeaconState` in [types](../crates/types/src/beacon.rs), and all of [transition](../crates/transition/src) |
| All signatures of a block checked in one batch | All clients | `Step::settle` in [step.rs](../crates/transition/src/step.rs) |
| A block's signatures checked while the state is worked on, and shared out among threads | Lodestar (a pool of workers), Grandine (rayon). Lighthouse uses blst's threads, before the state transition. Here it is while the state's root is worked out | `check_block` in [checks.rs](../crates/cores/src/checks.rs) |
| The keys of an attestation's voters added up on several threads as well, which is the most work in a block | Grandine (each attestation by itself), Lodestar (its workers get the voters' indices) | `sums_of` there, and [votes.rs](../crates/transition/src/votes.rs), which notes what has to be added up |
| Effective balances next to each other in small numbers, for picking committees by balance | Lodestar (`EffectiveBalanceIncrements`, 16 bits each), Lighthouse (`EpochCache`) | `increments` in [committees.rs](../crates/transition/src/committees.rs) |
| Hash trees that remember the parts that didn't change | All clients, each in its own way | [tree.rs](../crates/ssz/src/tree.rs) |
| Threads that share out all of a state's lists, rather than one list after the other | Lighthouse (rayon's one pool of threads splits every tree). Here they are started for each state, and as many as there is work for | `refresh_state` in [trees.rs](../crates/cores/src/trees.rs) |
| The next epoch's state made before its first block comes, once, when a quarter of the slot is left | Lighthouse (`state_advance_timer.rs`), and the others in ways of their own | `prepare_epoch` in [node.rs](../bin/beacon/src/node.rs), at `prepare_ms` in [chain.rs](../bin/beacon/src/chain.rs) |
| Payloads prepared only for proposers that work through this node | Lighthouse (`prepare_beacon_proposer`), Lodestar (`prepareNextSlot.ts`) | `look_for_proposer` in [desk.rs](../bin/beacon/src/desk.rs) |
| States that share the parts that are the same | All clients, each in its own way: see [below](#how-many-states-fit-in-memory) | [pages.rs](../crates/ssz/src/pages.rs) |
| Shuffling a whole list at once, and not each index alone | Lighthouse, and most others | [shuffle.rs](../crates/transition/src/shuffle.rs) |
| What the active validators hold, and how much of that has voted for the right target, summed up once and kept until the epoch ends, instead of counted again for each block | Lighthouse (`ProgressiveBalancesCache`), Teku, Lodestar | [totals.rs](../crates/transition/src/totals.rs) |
| Validators found by their public keys without a search of the registry for each key | Lighthouse (`pubkey_cache.rs`), Teku (`ValidatorIndexCache`), Lodestar (`getValidatorIndex`), which keep an index of all keys for all states. Here all keys that a block or an epoch names are looked for in one pass, and whether a state has a key is always read from that state | `look_for` in [shared.rs](../crates/transition/src/shared.rs) |
| All rewards and penalties of an epoch in one pass over the validators | Lighthouse (`single_pass.rs`) | `reward` in [rewards.rs](../crates/transition/src/rewards.rs) |
| Finding candidates for activation, ejection and slashing penalties while counting the epoch's votes | Lodestar (`epochTransitionCache.ts`), Lighthouse (`single_pass.rs`) | `summarize` in [rewards.rs](../crates/transition/src/rewards.rs) and `Candidates` in [registry.rs](../crates/transition/src/registry.rs) |
| All votes counted in one pass, when many have moved since the last count | Lodestar (`computeDeltas`, which always goes through all) | `count_votes` in [attestations.rs](../crates/fork_choice/src/attestations.rs) |
| The committees of a vote found with its target's block, without making the state at the start of its epoch | Lighthouse (`with_committee_cache`) | `index_checked` in [attestations.rs](../crates/fork_choice/src/attestations.rs) |
| Votes wait a moment for others, to be checked in one batch | Nimbus (10 ms, up to 72 signatures), Lodestar (100 ms at most, 32 signatures) | `GATHER`, 10 ms, and `MOST_SIGNATURES`, 32, in [news.rs](../bin/beacon/src/news.rs) |
| Checking whether a validator has voted for an epoch already, and checking again when the signatures of a batch are known | Lighthouse (`observed_gossip_attesters`), Lodestar (`seenAttesters`) | `single_attestation_unsettled` in [attestations.rs](../crates/gossip/src/attestations.rs) and `settle` in [signed.rs](../crates/gossip/src/signed.rs) |
| A vote's signature decoded once: what blocks are made from takes it as the check left it | Nimbus (`CookedSig`), Teku (`BLSSignature`, which keeps what it decoded). Lodestar decodes it again, without the check for the subgroup | `decoded` in [votes.rs](../crates/pools/src/votes.rs), only for a signature with the same bytes |
| Whether the final block is in a block's chain, not looked for block by block each time that the head is chosen | Nimbus, which notes it for each block (`sharedFinalizedEpoch`) | `all_with_checkpoint` in [tree.rs](../crates/fork_choice/src/tree.rs), one pass over all blocks |
| Blocks of fork choice in one list, each after its parent | The proto-array, by protolambda, which most clients use | [tree.rs](../crates/fork_choice/src/tree.rs) |
| Keeping only the newest messages for slashing protection | EIP-3076's minimal strategy | [slashing_protection](../crates/slashing_protection/src) |
| Running the official vectors as the main test | All clients | [tests/conformance](../tests/conformance) |

For following a chain, in [follow](../crates/follow/src) and [node.rs](../bin/beacon/src/node.rs):

| Idea | Where it is known from |
|---|---|
| The finalized state first, and then its block, which the state names | Lighthouse, ethlambda |
| Checking the time and the validators of the genesis | Nimbus, ethlambda |
| No limit for a whole download, but one for how long the node may be silent | ethlambda |
| Asking for a block three times before giving up on it | Nimbus |
| Stopping at an invalid block, since the node that was trusted gave it | Nimbus |
| Going back from the head by parents to a block that is known | Most clients, for blocks from peers |
| Counting a block's votes without checking their signatures twice | Lighthouse |
| Telling the execution client the head again after it was away | Lighthouse, Nimbus |

For joining a network, in [peers](../crates/peers/src), [link](../crates/link/src) and
[`beacon node`](../bin/beacon/src/network):

| Idea | Where it is known from |
|---|---|
| Both yamux and mplex, since some clients know only one of them over TCP | Prysm, and Lodestar and Nimbus, which have only mplex |
| Scores that start at zero, halve with time, and have one limit for leaving and one for a ban | Lighthouse, Lodestar |
| Waiting longer before dialing a node again whose goodbye said that it was full | Lighthouse, Lodestar |
| Asking for a status at once, and answering first and judging afterwards | All clients |
| At most two open requests of a kind for each node | The consensus specs |
| A time limit for a node that takes hardly anything of an answer, after which its stream ends | Lighthouse, Teku and Lodestar, with ten seconds for each chunk; here it is [half a minute](../crates/link/README.md#how-much-may-wait-and-for-how-long) |
| Counting a request until its answer is gone, and not only until it is written | Lighthouse |
| A limit for what waits for one node and for what waits for all | go-libp2p, for all memory; Teku, for open streams |
| Each node may have a part of the memory that is still free, so that some is always left for others | The shared memory of network switches: "Dynamic queue length thresholds" by A. Choudhury and E. Hahne |
| At most eight connections from one address, and 32 whose handshake isn't over | go-libp2p |
| The address with the most connections makes room for a new one | Bitcoin Core, by groups of addresses |
| Limits in time for new connections, for one address, one network and all, before any handshake, and proving the address over QUIC when many come | go-libp2p |
| At most a part of the connections that others open from one network | go-libp2p for a /48; Bitcoin Core, which groups addresses by network |
| Keeping apart the nodes that somebody only named and those that have answered, and dialing both in turns | Bitcoin Core, with its two tables |
| A limit for the known nodes of one address and one network | The tables of discv5, and Bitcoin Core |
| Where there are more things than places, whoever has the most loses the last one | "Stochastic fairness queueing" by P. McKenney, for the packets of routers |
| Answering what nodes ask for in turns, one request of each | RFC 970 by J. Nagle, for the packets of routers |
| A message of gossip is only unpacked if it isn't longer than its type allows | Lodestar, for all topics. Lighthouse has a limit for bids. |
| Blocks in ranges of 32 slots, the final part of the chain first, and unknown parents by their roots | Lighthouse, Lodestar |
| Taking an empty answer as a hint and not as a proof that slots are empty | Lighthouse, Teku |
| After an answer that ends too early, asking for the slots after its last block, as long as that brings more | Teku |
| Checking the proposer's signature before keeping a block whose parent isn't known, since the root doesn't say which signature is with it | Teku, Prysm |
| Waiting a little for columns by gossip before asking for them | Teku |
| Swapping slow peers of a mesh for others, half of them by chance | The paper on [Perigee](https://arxiv.org/abs/2006.14186), and a post on [ethresear.ch](https://ethresear.ch/t/selecting-optimal-outbound-neighbors-soon-for-fast-bandwidth-efficient-propagation-in-p2p-networks/23358) |
| Proving all columns of a block together | Lighthouse |
| Proving the columns of all older blocks of an answer together, beside the chain | Lighthouse; ethlambda proves a block's columns in groups, on other threads |
| Checking together that the points of many proofs are in their group | gnark-crypto (`IsInSubGroupBatchG1`), a library for Go |
| Checking the signatures of an answer's older payloads together | Prysm |
| Checking the signatures of an answer's older blocks together | Lighthouse (`import_historical_block_batch`), Prysm (`SignatureBatch` in its backfill) |
| QUIC on the UDP port of the same number as TCP's, `--quic-port` for another one, and `--disable-quic` | ethlambda and Prysm for the number; Lighthouse, Grandine and Nimbus for the option of the port; Lighthouse, Prysm and Grandine for the other |
| Dialing a node over QUIC when its record has `quic`, and over TCP if QUIC gives no answer | Lighthouse, which waits 250 ms before it also tries TCP; Lodestar and ethlambda |
| No answer for a minute to new connections from the address of a node that was just turned away, or that hung up at once three times in a row | go-libp2p, which limits new connections by address before any handshake; ethlambda, which limits those of one address |
| Counting peers by direction and transport, in `libp2p_peers_multi` | Lighthouse, Grandine |
| A block counts once the columns that this node checks are here and proved | All clients |
| Answering `status/2` and `metadata/3` before Fulu as well, since Nimbus asks for no others | Lighthouse |
| Keeping only the columns of the custody groups that a node tells of, while it checks more of them | Lighthouse, Lodestar, Nimbus, Teku |
| Asking the execution client for all columns that are checked, not only for those that are kept | Lodestar |
| Asking for the number of custody groups as soon as Fulu is scheduled | Lighthouse |
| Moving to the new topics before a fork, and leaving the old ones two epochs after | All clients |
| Two subnets of votes that the node's name decides, and others every 256 epochs | The consensus specs, Prysm, Lodestar. Lighthouse always keeps the same two |
| At least three nodes in each subnet that is needed, and room for a few more if some lack them | Lighthouse, Prysm |
| Looking for nodes with this node's columns while it catches up, too | Lighthouse |
| Beyond the target, every 30 seconds, goodbyes first to nodes with a bad score, then to those in no needed subnet, then from the most crowded subnets, but not to the last ones of a subnet, and no dialing them again for five minutes | Lighthouse and Lodestar for the order and the time; Prysm and Lodestar for the five minutes |
| A fifth of the target kept of the nodes that this one dialed | Lighthouse, which keeps 30 %, and Lodestar, 10 % |
| Dialing on until a fifth are dialed ones, even if others have taken all places | Lighthouse, and Prysm with its own share |
| One socket for both families on `::`, and IPv4 alone where that can't be | Nimbus, and Teku with `::` |
| `ip6`, `tcp6`, `udp6` and `quic6` in the record, with the same ports as IPv4 | EIP-778; Lighthouse and Lodestar for the same ports |
| The address of IPv6 from the user, or this machine's public one, but not a private one | Lighthouse and Lodestar, which turn IPv6 on only with a global address |
| Asking the router to map the ports over UPnP, and over NAT-PMP if that fails, and `--disable-upnp` | Lighthouse and Grandine for UPnP and the option; Nimbus and Prysm for NAT-PMP |
| Leases of an hour that are renewed at half their time, a lease for good where the router wants one, and the mappings taken away at the end | RFC 6886 and Lighthouse; Prysm and Nimbus for the lease for good |
| Answers only from the gateway, the description only at the address that answered, and limits on sizes | igd-next |
| Not asking the router if the node's own address is public | Nimbus |
| A receive buffer of 7 MiB for QUIC, and a warning if Linux gives less | quic-go, and ethlambda for the advice on `net.core.rmem_max` |
| All subnets of votes together with the weight 1 for the scores of nodes, and those of the sync committee with 0.4 | Lighthouse, Teku and Prysm, and Prysm for the second |
| Sending its own messages to all nodes in a topic, not just to some | Nimbus, Lodestar, and Teku for small ones |
| A code of its own for blocks from before what a node has | The consensus specs, Teku |
| A block from before Gloas counts as one whose payload is there, in votes and for the first block of the fork | The consensus specs, Lodestar |
| Checking an envelope against the post-state and applying its requests only when a later block builds on it | [Gloas fork choice](https://github.com/ethereum/consensus-specs/blob/v1.7.0/specs/gloas/fork-choice.md#new-verify_execution_payload_envelope), [Lighthouse](https://github.com/sigp/lighthouse/blob/v8.4.0-rc.2/consensus/state_processing/src/envelope_processing.rs) |
| Saying that a payload came in time as soon as the node has it, and trying again when it's due | Lighthouse |
| Building on the parent of a block that came late and got few votes | The consensus specs, and Lighthouse, Prysm and Teku |
| Not telling the execution client of such a block while the next proposer works through this node, but no longer than until the next slot's re-org cutoff | Lighthouse, up to Fulu |

For a payload from Gloas on, in [chain.rs](../bin/beacon/src/chain.rs),
[executor.rs](../bin/beacon/src/executor.rs), [saver.rs](../bin/beacon/src/saver.rs),
[splitter.rs](../bin/beacon/src/splitter.rs) and the
[shelf](../crates/peers/src/shelf.rs) of `peers`. On December 23, 2026, the order of this work in
Lighthouse, Teku, Lodestar, Grandine, Nimbus, Prysm and ethlambda was read; the code here is
written anew.

| Idea | Where it is known from |
|---|---|
| Saying that a payload is there once it passed the checks of the gossip and its columns are here, before the execution client has answered, since the payload committee votes on just that | The consensus specs (`validator.md`), Teku, Lodestar, Grandine, Prysm |
| Handing a payload to the execution client on a thread of its own as soon as it passed its checks and its block is in the chain, while its columns are still on their way | Teku, Lighthouse, Prysm |
| Announcing a payload before it is written, and adding no more blocks while many wait to be written | Lodestar |
| Giving the newest blocks and columns from memory to those who ask | Lighthouse |
| Removing the envelope if the execution client finds it invalid | Prysm |
| Writing new blocks and payloads on a thread of their own, while the chain goes on | Teku |
| Seeing to it that the allocator gives freed memory back | Lighthouse (jemalloc, or settings for the one of glibc), ethlambda (jemalloc) |
| Making the columns of the node's own blocks and payloads beside the chain's thread | Lighthouse |
| Computing their cells as soon as the block is built, while it is still to be signed, for all blobs at once | Prysm |
| Using these cells when a validator client sends the blobs back with its payload, instead of starting over | Lodestar |

For the blocks from before the first state, in [backfill.rs](../crates/peers/src/backfill.rs)
of `peers` and [backfill.rs](../bin/beacon/src/backfill.rs) of `beacon`. On December 22, 2026,
the backfill of Lighthouse, Prysm, Teku, Nimbus, Lodestar and Grandine was read again; the
code here is written anew.

| Idea | Where it is known from |
|---|---|
| Ranges of 32 slots, newest first, from the oldest block that is there, with a few open at once | Lighthouse (one epoch, five open), Prysm (32 slots, two), Nimbus (32 slots) |
| A block counts only if its root is what the block after it names, back from the anchor's block | All clients |
| Proposers' signatures checked in one batch, with the keys of a newer state and the fork of each block's epoch, and not whether the proposer was the right one | Lighthouse, Prysm, Teku; Nimbus checks them one at a time |
| A parent that an answer leaves out is asked for by its root, which shows who left it out | Teku asks by root after an empty range, Nimbus blames a node that withheld blocks once a later one doesn't link |
| A range that a node said was empty is asked for again, from another, once a block in it turns up | Lighthouse, Prysm |
| The oldest block and its parent, written after the blocks, so that a crash only repeats work | Lighthouse (`AnchorInfo`), Prysm (`BackfillStatus`), Grandine |
| Older blocks written beside the chain and not on its thread, and told of only once they are on the disk | Lighthouse (a worker of its beacon processor), Prysm (the loop of its backfill service), Teku (`onFinalizedBlocks`, which its storage answers later) |
| A restart looks for blocks that were saved before that note | Nimbus, which finds its oldest block from the database |
| As far back as `compute_min_epochs_for_block_requests`, which counts from now and is shorter from Gloas on | The consensus specs, Lighthouse, Prysm, Grandine |
| Only while the head needs nothing from other nodes, and not early in a slot | Lighthouse (pauses during range sync, works at set times in a slot), Teku, Grandine |
| Telling other nodes the oldest slot as it moves, as `earliest_available_slot` | Lighthouse, Teku, Grandine; the consensus specs |
| Blobs by range before Fulu within their window, checked against the block's commitments, their inclusion proof and KZG | Lighthouse, Prysm, Teku |
| Columns by range from nodes that keep them, and only those that this node keeps | Prysm, Nimbus |
| Of older blocks, a range has only those to which the last final one leads back | Lighthouse (goes along the roots of the final chain), Lodestar (keeps final blocks apart) |
| No more is fetched while enough waits to be saved | Lighthouse (a few batches at most are fetched or being imported) |
| From Gloas on, a payload only if the bid of the block after it builds on it, checked against the bid and its hash | The consensus specs, Lighthouse, Prysm, Teku |
| A payload's signature only where the key is known: the proposer's own, or a builder that was in the registry before | The consensus specs, Prysm (`DepositEpoch`), Lighthouse checks only the proposer's own |
| Neither the execution client nor the fork choice hears of older blocks | All clients |
| Keeping more custody groups for the effective balances of validators in the last final state, counted from those that registered in the last few epochs, never fewer, and as many after a restart | The consensus specs, Lighthouse, Teku, Lodestar, Prysm, Grandine |
| Saying so at once, in the record and the metadata, and that only later slots have all columns | The consensus specs, Teku, Lodestar, Grandine |
| The subnets of a node's columns from its record's name and `cgc` | All clients |
| Lookups of random nodes that keep the records of subnets that lack nodes, four at once | Lighthouse, Prysm, Nimbus, Lodestar |
| Pauses between searches that find nothing, as small networks never have all subnets | Lighthouse, which tries three times |
| The number of nodes in each subnet as `network_subnet_peer_count` | Teku |
| Telling the execution client the columns that are kept, with the lowest bit first | Lighthouse, Prysm, Geth, Reth |

For old states, in [archive.rs](../bin/beacon/src/archive.rs) and
[state_diff.rs](../bin/beacon/src/state_diff.rs) of `beacon` and the [index](../crates/store/src/index.rs)
of `store`. The code is written anew; the choices were measured as
[TESTS.md](TESTS.md#old-states) says.

| Idea | Where it is known from |
|---|---|
| Whole states and diffs at numbers of slots that are powers of 2, in `--hierarchy-exponents` | Lighthouse, with seven layers by default and two here; Prysm (`--state-diff-exponents`) and Grandine (`--state-hierarchy`) |
| Validators compared one by one, balances and inactivity scores as differences, the rest as a delta of bytes | Lighthouse, with xdelta3 for the rest |
| States in between made from the nearest kept one and the blocks after it | Lighthouse, Prysm, Teku, Lodestar and Nimbus, of which the last three keep only whole states |
| `--archive` | Lighthouse, where it also makes the states from before the first one; Prysm has `--enable-archive` |

For builders, in [builder](../crates/builder/src), [builders.rs](../bin/beacon/src/builders.rs),
[direct.rs](../bin/beacon/src/direct.rs) and [the validator client](../bin/validator/src/proposing.rs):

| Idea | Where it is known from |
|---|---|
| Asking the builder and the node's own execution client at once, and taking the node's own payload whenever in doubt | Lighthouse, Teku, and the [builder specs](https://github.com/ethereum/builder-specs/blob/main/specs/bellatrix/validator.md) |
| The node's own payload wins if it is worth at least the builder's times the boost factor, in percent | The Beacon API's `builder_boost_factor`, Lighthouse |
| Asking for no bid for a validator that hasn't registered | Prysm |
| No builders after more than three missed slots in a row, eight in an epoch, or three epochs without finality | Lighthouse's defaults |
| Checking the bid in the node, and not trusting MEV-Boost to, since it can be told not to | The builder specs; ethereum-package turns MEV-Boost's check off |
| 950 ms for a bid, none after two seconds into the slot, and four seconds for the payload | MEV-Boost |
| The second version of handing in a blinded block from Fulu on, where the builder publishes, and the first before | The builder specs, Lighthouse |
| Never a second block for a slot whose blinded block was signed | The builder specs |
| Signing registrations without waiting for doppelganger protection, since they are harmless | Lighthouse |
| From Gloas on, the highest bid by gossip for each slot and parent, and the bid's worth against the node's own payload | The Gloas specs, Lighthouse |
| The builders that the validators name in `builder_definitions.yml`, in the format of Lighthouse's, with `--builder-min-bid` | Lighthouse, ethlambda |
| Handing builders the preferences of all entries at once, each with its own time, and answering once all have answered | Lighthouse, ethlambda, Nimbus |
| Addresses that a validator client names only on the internet, unless `--allow-private-builder-urls`; each name looked up once for a connection, and no redirects | ethlambda |
| At most a few submissions of preferences at once, and short answers of builders | ethlambda, Teku |
| A remote signer's `BUILDER_REQUEST_AUTH` without `fork_info` | Lighthouse, ethlambda |

For what others may cost a node, from [the review of December 2026](REVIEW.md):

| Idea | Where it is known from |
|---|---|
| Only the newest stream of gossip of a connection is read | go-libp2p, rust-libp2p |
| The rest that a peer asks for when it leaves a topic counts though it is out of the mesh by then, and this side waits a heartbeat longer | rust-libp2p |
| A request for blocks with another step than one gets one block | Teku, Lodestar |
| Blocks that nobody asked for have places of their own | Lodestar |
| A fee recipient that isn't told again for three epochs is forgotten | Teku |
| A block can be asked for half a second before its slot, and not sooner | Lodestar |
| Two seconds for the whole answer of an execution client that hands over a payload | Teku |
| A clock that is set back changes nothing in the fork choice | Teku |

For the threads' waiting, in [queue.rs](../bin/beacon/src/queue.rs),
[pipe.rs](../bin/beacon/src/pipe.rs) and the network's [mod.rs](../bin/beacon/src/network/mod.rs).
On December 23, 2026, how Lighthouse, Nimbus and Teku wait was read: Lighthouse's beacon
processor and tokio, Nimbus's chronos and taskpools, and Teku's executors and Netty. The code
here is written anew.

| Idea | Where it is known from |
|---|---|
| A thread with nothing to do sleeps until another hands it something, and doesn't look from time to time | All three |
| A count of rings, read before the last look, so that a ring between the look and the sleep ends the sleep at once | Nimbus's taskpools (`EventCount`) |
| One thread that waits for several queues at once, and wakes for whichever has something | Lighthouse (the beacon processor takes one stream of its channels), and the event loops of all three |
| Sleeping until the first timer is due, and no longer | Nimbus (chronos gives `epoll` the time until its first timer), Teku (one thread for all delays) |
| Sockets read and written beside the thread that uses what comes over them | All three, through `epoll`. Here threads block in the sockets, as Rust's library can't wait for several at once |

For the answers that the Beacon API gives about states, in [beside.rs](../bin/beacon/src/beside.rs)
and [apart.rs](../bin/beacon/src/apart.rs). Lighthouse was read again for it on December 27, 2026.

| Idea | Where it is known from |
|---|---|
| Answers about states are made beside the chain, on threads of their own, from a copy of the state that shares its memory | Lighthouse |
| Questions that take long have a queue of their own, so that short ones don't wait for them | Lighthouse (two priorities for the API's requests) |
| The server of the API has a thread of its own, and answers questions about the node and its head from a copy that the chain's thread leaves for it ([reception.rs](../bin/beacon/src/reception.rs)) | Lighthouse (`canonical_head`), Grandine (a snapshot of its store), ethlambda |
| An API on this machine, its metrics and the key manager only answer clients that call it by an address, `localhost` or a name that an option allows | Geth (`--http.vhosts`), Teku (`--rest-api-host-allowlist`, and one like it for its metrics and its validator client) |
| They also refuse what a browser sends for pages of other servers, by `Sec-Fetch-Site`, or else by `Origin` | Go's library (`http.CrossOriginProtection`). Here it goes for all methods |

For its large answers, such as all validators of a state, in
[parts.rs](../crates/beacon_api/src/parts.rs), [text.rs](../crates/beacon_api/src/text.rs) and
[turns.rs](../bin/beacon/src/turns.rs). On December 28, 2026, how ethlambda, Grandine, Lighthouse, Lodestar, Nimbus
and Teku make and send them was read. All but Teku make the whole answer in memory before they send any of it.

| Idea | Where it is known from |
|---|---|
| An answer is sent while it is made, so that it is never in memory as a whole | Teku, which writes it to the client's stream. Here each part of half a megabyte is made from a copy of the state, and only once the client has taken the one before |
| Validators are written as text straight from the state, with several digits at once | ethlambda |
| How long an answer is gets known before any of it is written, so that its memory never has to grow | Lodestar, for a state's SSZ. Here all is counted first, by the same code that writes it, as the answer starts with its length |
| Only so many large answers are made at once | ethlambda (two at a time). Here it is so many parts, and nobody has a turn while a client reads |
| Who asks for the same state at the same time gets the same copy | ethlambda, where several who ask for one state wait until it is read once |

For the time that a block takes from Izar on, with a signature of two kilobytes for each vote. On
December 28, 2026, the branches of all clients for the devnet `orb-devnet-1` were read for it, and
[leanVM](https://github.com/leanEthereum/leanVM) (d3cf25b), with which most of them check signatures.

| Idea | Where it is known from |
|---|---|
| Keccak-256 of four messages at once ([wide_keccak.rs](../crates/hashes/src/wide_keccak.rs)): a round reads one state and writes another, and the sums of the columns are taken along the way | [XKCP](https://github.com/XKCP/XKCP) (`KeccakP-1600-times4`), leanVM (`lanes.rs`), which goes row by row because of the few registers |
| A step at once for all chains of a signature that take it ([verify.rs](../crates/xmss/src/verify.rs)) | leanVM. The others check one signature after the other with it; here four go side by side, also on their paths up |
| The signatures of a block shared out over threads | Lighthouse, Grandine (rayon), Lodestar (`verifyBatch`, at least four for each thread) |
| A block's root worked out once ([rooted.rs](../crates/transition/src/rooted.rs)), from its header | Lighthouse (`get_block_header_root`), Grandine (a value that keeps its root, `Hc`) |

The parts of a node have such tables of their own:
[the database](../crates/store/README.md), [the Beacon API](../crates/beacon_api/README.md),
[requests between nodes](../crates/reqresp/README.md) and
[keys and duties](../crates/keystore/README.md) and
[post-quantum signatures](../crates/xmss/README.md#what-was-learned-from-whom) and
[RANDAO's secrets from Izar on](../crates/vrf/README.md#what-was-learned-from-whom). So has
[the validator client](../bin/validator/README.md#what-was-learned-from-whom). The options for an execution client have
the names that [ethlambda](https://github.com/lambdaclass/ethlambda) gives them.

## How many states fit in memory

Until blocks are final, a node needs the states after many of them. On December 21, 2026, the
clients were looked at again for how they do that:

| Client | How states share memory | How many it keeps |
|---|---|---|
| Lighthouse | Trees whose nodes are shared, with several items in a leaf (its library milhouse) | 128, and others from the database, as differences to earlier ones |
| Prysm | Long lists with one common value, and the few items that differ in each state | 32, and those at the start of epochs. Others are worked out again from blocks |
| Teku | The SSZ tree itself, whose nodes are shared | 8, and 6 and 20 for epochs and checkpoints. Others are worked out again |
| Nimbus | Not at all | A few, such as the head's. Others are worked out again from the database |
| Lodestar | The SSZ tree itself, whose nodes are shared | 64, and the checkpoints of 3 epochs |
| Grandine | Trees whose nodes are shared, with several items in a leaf | Those of the newest slots. Older ones go to the database |

ethlambda's trees also have several items in a leaf, and keep one hash for each leaf (its `ssz-tree`, modeled on milhouse).

Here, each long list is cut into pages of 32 to 1,024 items, and each level of its hash tree
into pages of 16 nodes. A copy of a state shares them all, and a change copies only the page
that it is on. That is what the trees of the others come to, but with one step from the list
to an item instead of a walk through a tree:

- Rattle's prover is at its best with loops over lists. A tree of shared nodes needs recursion,
  and a proof for each that it ends.
- As in milhouse and `ssz-tree`, a list of numbers has no hashes below a certain size, which is one kilobyte
  here. They are worked out again when a number in it changes.
- Going through all validators stays as fast as with a plain list, as the items of a page
  are next to each other.
- Working states out again saves more memory, but costs time when they are needed, and needs
  the blocks. The state transition and the fork choice don't have those, so only the node does it.

While all is well, a node has the states after the blocks of three or four epochs. If nothing becomes
final, there are more and more of them: [TESTS.md](TESTS.md#the-states-of-many-blocks) says how much
memory each takes. So [resting.rs](../crates/fork_choice/src/resting.rs) lets the older ones go. These stay:

- those after the newest 128 blocks and of the newest 128 slots, as in Lighthouse
- those that votes are counted by, that of the head, and that of the last final block
- in the head's chain, one for each eight epochs, and fewer of those that are older
- the last six that came back

If something needs another one, [reviving.rs](../bin/beacon/src/reviving.rs) makes it again on a thread of
its own, from the last state before it that stayed and the blocks after that, as Lodestar and Teku do. What
needs it waits meanwhile. The thread goes on in pieces of 64 blocks or eight epochs. What the node needs itself
comes first, then blocks that a validator signed, then votes, and of each kind the state that is
nearest. The same thread moves a state on if a block or a vote comes two or more epochs after
the block that it builds on, so that this doesn't hold up the chain.

## What they keep of a payload once it is final

From Gloas on, a payload comes in an envelope of its own. On December 24, 2026, the sources of the six
clients for Gloas were looked at for what stays on the disk of a final one, and how it is given to a
node that asks for it later. All but Nimbus keep it without its transactions, withdrawals and block
access list, which the execution client has too, and ask the execution client for these again with
`engine_getPayloadBodiesByHashV2`, which gives the bodies of up to 32 payloads by their hashes:

| Client | What stays | Checked against | If the execution client can't answer |
|---|---|---|---|
| Lighthouse 8.4.0-rc.2 | The rest, once the payload is final, and at once for those that it fetches from before its checkpoint (`historical_blocks.rs`). The bodies stay with `--prune-payloads false`, and always without an execution client (`migrate.rs`, `config.rs`) | The block hash, worked out again (`payload_envelope_streamer`) | `ResourceUnavailable`, or a server error for a range |
| Teku 26.11 | The rest, from the start. Whole ones only in memory (`StoreTransactionUpdatesFactory.java`) | The roots of the three lists in the header that it keeps | The envelope is left out, or a server error if the client is away |
| Lodestar 2.0.0 | The rest, with the roots of the three lists, once it is final and was found valid. Payloads that were still optimistic stay whole, and all with `--chain.dedupePayloads false` (`archiveBlocks.ts`) | Those roots (`headerEnvelope.ts`) | The answer ends there, or is `ResourceUnavailable` |
| Prysm | Not even the header, from the start: the block hash, and the rest of the envelope (`execution_payload_envelope.go`) | That the block it gets has the hash | A server error, or by root the envelope is left out |
| Grandine | The rest, from the start, compressed. The bodies stay with `--store-payloads` (`storage.rs`) | Nothing | Left out by root, `ResourceUnavailable` for a range |
| Nimbus 26.12.0 | All of it, in Snappy's frames (`beacon_chain_db.nim`) | | |

This node keeps the rest too, and the block access list with it, about 3 % of a payload: on
`hegota-devnet-0`, an eth-rattle that had joined late gave the transactions and withdrawals of all
payloads that were looked at, but the access lists only of those that it had executed itself: `null`
for those up to slot 64,000, and all from slot 64,800 on. A client that leaves the access list to the execution client can't give out such a
payload again.

**Blocks from before Gloas** have their payload in them. The same sources, looked at on December 28, 2026:

| Client | What stays of a final one | Compressed | Given out whole | How long |
|---|---|---|---|---|
| Lighthouse | The block with only the payload's header. The payload is a record of its own until it is final, or always with `--prune-payloads false` | No. Its LevelDB only does so if it is told to | The bodies of 32 at a time with `engine_getPayloadBodiesByHashV1`, and the header worked out from the payload has to be the one that is kept (`beacon_block_streamer.rs`) | Not removed. Older ones are fetched for as long as the specs want |
| Prysm | The same, in a new folder. All of it with `--save-full-execution-payloads` | Snappy | The same method for all blinded blocks of a range at once (`payload_body.go`). The header is filled in, and not worked out again | Not removed, unless `--beacon-db-pruning` is given |
| Grandine | The same. The payload stays apart until a checkpoint, or always with `--store-payloads` | zstd | The same, 32 at a time (`queries.rs`). It isn't compared with the header | As the specs want |
| Teku | The whole block | LZ4 in RocksDB, Snappy in LevelDB | As it is | As the specs want in a new folder (`MINIMAL`) |
| Lodestar | The whole block | By LevelDB, whose default is Snappy | As it is | As the specs want (`pruneHistory`) |
| Nimbus | The whole block | Snappy's frames, as a peer gets them | As it is | As the specs want (`--history=prune`) |

Here, an old block goes into a [pack](../crates/store/README.md#the-files). With an execution client, its
transactions and withdrawals go, once that client has shown that it gives them back, and later the
SHA-256 of the whole block has to be the one that is kept. Without one, the block is compressed whole, as Teku,
Lodestar and Nimbus do. [TESTS.md](TESTS.md#large-old-blocks) says what each takes for blocks of mainnet and Hoodi.

What the consensus specs want, as of v1.7.3: envelopes, like blocks, for
`compute_min_epochs_for_block_requests()` epochs, which is 14,299 on mainnet from Gloas on (EIP-8061),
and all that are newer than the finalized checkpoint. An answer may leave out envelopes that a node
doesn't have. Columns are for 4,096 epochs. They say nothing of how payloads are kept, but that those
that were fetched for the time before a node's first state are "stored and served as received", as
their signatures need the same bytes. The Engine API says that a client may not answer for final
payloads by hash, and gives `null` for one whose body it has pruned.

Here it is as in Lodestar, with three differences, which [the database](../crates/store/README.md#the-files)
explains: a payload is kept without its body only if the execution client gave that body back already,
and it came to the same bytes; only payloads from before the oldest state that a restart may begin with,
so that a restart never needs a body; and what comes back is checked against a SHA-256 of all the
bytes of the envelope, so that it is the envelope as it came. Without an execution client, or with one
that doesn't answer, payloads stay whole, as in Lighthouse. [TESTS.md](TESTS.md#old-payloads-without-their-bodies)
has the sizes of the folders before and after, beside those of the other clients.

## When they run the fast confirmation rule

[That rule](https://github.com/ethereum/consensus-specs/blob/master/specs/phase0/fast-confirmation.md) finds
blocks that stay in the chain long before they are final. It runs at the start of each slot, and what it needs
changes seldom, but there is much of it: the balance of each validator at two checkpoints, and who attests in
which slot. On December 28, 2026, the sources of the six clients were looked at for how they do that:

| Client | Runs | Where | Kept from slot to slot |
|---|---|---|---|
| Lighthouse | With `--enable-fast-confirmation` | On a thread of its own, each time the head is looked for | The balances at both checkpoints and in the head's state, and the committees of three epochs |
| Teku | With `--Xfast-confirmation-enabled` | On a thread of its own, for half a slot at most | |
| Prysm | With `--enable-fast-confirmation` | Beside the rest, once the votes of the last slot count | The committees of three epochs, and what each slot's have |
| Lodestar | With `chain.fastConfirmation` | On the main thread | The balances at both checkpoints |
| Grandine | With `--fast-confirmation` | As a task of its own, on a copy of the store | |
| Nimbus | Always | On the main thread, each time the head is looked for | The balances, and who attests when |

Here it runs on the chain's thread, but only while a client of the Beacon API
[listens to it](../crates/beacon_api/README.md#events). It learns from Lighthouse and Lodestar to keep the
balances. Like Grandine, it takes the votes as fork choice has counted them already, if both go by the same
checkpoint. So there is little left to move to a thread or to turn off.
[TESTS.md](TESTS.md#what-a-client-of-the-events-costs) has what it takes.

## The EIPs and tests that they use

The sources of the clients name these EIPs most often: 7732, 7251, 3076, 7688, 2335, 6110,
8025, 4844, 7594, 8282, 7549, 7685, 4881, 8061, 2333, 7916, 7044, 7002. [EIPS.md](EIPS.md)
has those that are done here, and those that aren't.

They run the official tests of the consensus specs, and most also those for BLS, KZG and
slashing protection. All of these [are run here too](TESTS.md).

Each also has files of its own for its tests: keystores, settings, messages, blocks and rules for the Beacon API.
This client is compared with those of seven clients, [for keys and settings](TESTS.md#the-test-data-of-other-clients)
and [for blocks, states and messages](TESTS.md#with-the-files-of-other-clients).
