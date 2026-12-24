# produce

Makes blocks up to Gloas: from the state before one, what the [pools](../pools/README.md) have
and a payload from an execution client, to a block that only its proposer still has to sign,
and then the blobs or columns that are sent with it. The code is written anew from the consensus
specs and the Engine API, and it learns from all the clients, as
[listed below](#what-was-learned-from-whom).

| Module | What it does |
|---|---|
| `errand` | When to ask the execution client for what, and when to stop waiting |
| `block` | What the execution client has to know, and the block with its state root |
| `blobs` | The sidecars of a signed block: blobs in Deneb and Electra, columns in Fulu. From Gloas on, the columns of its payload |
| [`check`](check) | A program that tests this with blocks of others, and with other clients |

There is no clock, socket or thread in here.

From Gloas on (EIP-7732), the payload isn't in the block. `Made::envelope` has it, for the proposer
to sign as well, and the block has a bid of the proposer to itself: with the builder's index
`BUILDER_INDEX_SELF_BUILD`, for nothing, and without a signature. `make_block` checks
the payload against the block as other nodes will. `make_block_with_bid` takes the bid of a
builder instead, who publishes the payload, so there is no envelope to sign.

Up to Fulu, `make_blinded_block` makes a block with a builder's payload, of which it only knows
the header. A payload that has the right withdrawals stands in for it, so that the block goes
through the whole state transition as well. The header then takes its place in the state, and the
root of the blinded block is that of the full one. `unblind` gives the full block once the builder
reveals the payload, but only if it is the one that the header is of.

## Using it

This is what a node does, with times in a slot of 12 seconds:

| When | What |
|---|---|
| 4 s before the slot | Clone the head's state and move it on to the slot. If the proposer is one of ours, `payload_attributes`, then `Errand::new`. |
| When `errand.next(now)` says `Order` | `engine::forkchoice_updated_with`, then `errand.ordered` with the payload's name, or `errand.failed` |
| If the head changes | The same again on the new state. `errand.is_for` says whether the old order is still right. |
| When it says `Fetch`, at the start of the slot | `engine::get_payload`, and at the same time `pools.choose` on the state |
| Then | `make_block`, and hand the block to the validator. `setup.compute_cells` for each blob, on threads if there are some. |
| Once it's signed | `column_sidecars`, publish the block first and then the columns |
| When it says `GiveUp`, 2 s into the slot | No block |

```rust
let wish = Wish {
    randao_reveal, graffiti, eth1_data: None, deposits: Vec::new(),
    parent_requests,  // from Gloas on
};
let made = make_block(&s, &state, &mut shared, &wish, contents, Some(&built))?;
made.block;      // with its state root
made.state;      // the state after it, so that nobody has to apply the block again
made.kept;       // All, Signed or Nothing: a warning for the log if it isn't All
made.envelope;   // the payload to sign, from Gloas on
```

- From Gloas on, the caller decides whether the block builds on its parent's payload, as the fork
  choice says. If so, `parent_requests` are what that payload requested. `payload_attributes`,
  `parent_hash` and `pools.choose` then need a state to which
  `Step::apply_parent_execution_payload` was applied, and `make_block` one to which it wasn't. A
  parent from before Gloas always has its payload, and no requests are left of it.

- `make_block` applies the block with **all checks**, also of signatures. If something from the
  pools is wrong, it tries again without what has a wrong signature, and then with nothing
  from the pools. Only a wrong RANDAO reveal or payload leaves no block.
- With `s.checks_signatures` off, it's faster, and trusts the pools.
- The execution client's blobs aren't checked against their commitments. `is_bundle_proved` does
  that for whoever wants it.
- Before Electra, blocks have to vote on the deposit contract and bring deposits. Without
  `eth1_data` the block repeats the state's, which is valid unless the state waits for deposits.
  Then the caller has to bring them, and [`deposits`](../deposits) has the tree for that.

## What is proved

Rattle proves that no function here has undefined behavior, panics or runs forever, for
any input. The proof is about how the code runs, **not about its results**, and it doesn't
cover running out of memory. The program in `check` is proved to have no undefined behavior.
On x86-64 Linux:

```sh
bazel build //crates/produce/...
```

It fails unless every proof checks.

## What is tested

**Unit tests.** `cargo test --release -p produce` makes a chain through all forks from
Phase 0 to Gloas, in which some payloads never come, with all signatures, votes, contributions, exits, slashings and new addresses from the
pools. It also tries contents and payloads that are wrong, checks the sidecars with
[`sidecars`](../sidecars), and goes through late and failing execution clients. The Engine API's
calls and answers have tests in [`engine`](../engine).

Blocks from Gloas on have only these tests so far. All that follows was done up to Fulu.

**The official tests' blocks, made again.** `produce_check vectors` takes the blocks of the tests
`sanity`, `finality` and `random`, version 1.7.0 of the consensus specs, from Phase 0 to Fulu. It
takes each apart into its reveal, graffiti, operations and payload, and makes a block of these. All
6,038 valid blocks of the 1,241 cases came out byte for byte, with the same state roots. The 276 that are
wrong didn't come out.

| | Phase 0 | Altair | Bellatrix | Capella | Deneb | Electra | Fulu |
|---|---|---|---|---|---|---|---|
| Minimal: the same, refused | 250, 17 | 258, 16 | 261, 16 | 289, 20 | 295, 23 | 349, 25 | 337, 21 |
| Mainnet: the same, refused | 542, 17 | 550, 16 | 553, 16 | 563, 20 | 569, 23 | 617, 25 | 605, 21 |

**Blocks of a real network, made again.** `produce_check network` did the same with 212 blocks that
Lighthouse, Teku and Prysm made in a private network at Fulu. All came out the same. With all checks,
one took 13 ms on an Apple laptop, and 170 ms at most. The blocks that we have of Sepolia and Hoodi are
from Gloas, so only [the pool](../pools/README.md#what-is-tested) could be tested with them.

**A private network with six other clients.** `produce_check propose` took over 128 of the 768
validators of a network at Fulu, in which Lighthouse, Prysm, Teku, Nimbus, Lodestar and Grandine
each ran a node with geth. It keeps its own states from the genesis on, takes the votes and
contributions from Lighthouse's pools, gets the payloads from an execution client of its own, signs,
and publishes through Lighthouse's Beacon API. That checks the whole block before it sends it.

| Payloads from | Blocks | In the chains of all six | Blobs | Columns, compared with Lighthouse's |
|---|---|---|---|---|
| [eth-rattle](https://github.com/alt-research/eth-rattle) | 8 | 8 | 142 | The same bytes |
| geth 1.17.11 | 6 | 6 | 55 | The same bytes |
| geth 1.17.11, as it comes | 3 | 3 | None | Not compared |

- `Kept` was `All` for each block, and all blobs had right proofs. The blocks had the votes of 17 to 35
  validators, out of the 20 or so that vote in a slot, and but for two blocks all signatures of the sync
  committee from the validators that were running.
- Making a block took 33 ms in the middle, on a server that was busy with other work, and computing
  its columns 84 ms with 21 blobs at most. Lighthouse had accepted the blocks 0.2 to 2.3 s after the
  start of the slot.
- By default, geth 1.17 fetches all blobs of only 15 % of the transactions, and samples of the
  others. So it had none for its payloads, until it ran with `--blobpool.fetchprobability 100`. Whoever
  proposes with geth and wants to have blobs in the blocks has to know that.
- **An execution client that is away.** Twice, geth was restarted 5 s before our slot, and refused
  every order for up to 3 s. The blocks were still out 0.1 s after the start of their slots, and in
  the chains of all six. They had no transactions, since geth had lost them in the restart. A client
  that takes too long, or never comes back, is only covered by the unit tests.

To do the same, with the vectors and a network's files in place:

```sh
cargo run --release -p produce_check -- vectors TESTS minimal/fulu
cargo run --release -p produce_check -- network CONFIG STATE BLOCKS
cargo run --release -p produce_check -- propose     # prints its options
```

## What was learned from whom

Read on December 21, 2026, up to Fulu.

| | Lighthouse 57c2abc | Prysm b469a26 | Teku 019ea0b | Nimbus 51b25eb | Lodestar 02a513b | Grandine 3e3cf5f | Here |
|---|---|---|---|---|---|---|---|
| Asks for a payload before the slot | 4 s | With each new head, and 8 s at the latest | 8 s, and again 0.5 s | About 1.5 s | 4 s | About 1 s, and with a new state | 4 s |
| Only for its own validators | Yes | Yes | Yes | Yes | Yes | Yes | Up to the node |
| Remembers a payload by | Head and attributes | Slot and head | One at a time, checked against head and time | Head and attributes | Head, time, RANDAO, fees | Head and slot | Head and attributes |
| If it has none at the slot | Asks, fetches at once | The same | Waits for the answer | Asks, waits 500 ms | Asks, waits 500 ms | Asks, fetches | Asks, waits 500 ms |
| Waits for `getPayload` | 2 s | 1 s | 2 s | 1.5 s | 12 s, with 2 more tries | 1 s | Until 2 s into the slot |
| If that fails | No block | Asks once more | No block | Tries until the deadline | Tries twice more | Asks once more | Tries, then asks again, until the deadline |
| Checks its own block's signatures | Only the RANDAO reveal | No | No | Only the RANDAO reveal | No | All, unless it's told to trust itself | All |
| If an operation is wrong | No block | Up to 3 tries without that kind | No block | No block | No block | No block | Without the wrong ones, then without any |
| Checks the blobs' proofs | No | No | No | No | If asked to | No | If asked to |
| Computes columns | When publishing | When publishing | When publishing | When publishing | When publishing | When publishing | Cells before, columns when signed |
| Votes on the deposit contract | No | Until Electra's switch | Until Electra's switch | No | No | No | Only with a vote from the caller |

- From **Nimbus** and **Lodestar** comes the wait of half a second: a payload that was only just
  asked for is empty.
- From **Lighthouse** comes remembering the whole order, so that a changed withdrawal or fee
  recipient isn't missed.
- From **Prysm** comes trying again without what is wrong, and from **Grandine** checking
  everything before the proposer signs.
- From **Nimbus** comes comparing the payload's withdrawals with those that were asked for. Here
  the state transition does that.
- **Not done**: reorganizing a late block away, which
  Lighthouse, Prysm, Teku, Lodestar and Grandine can do, and asking several execution clients at
  once (Nimbus). `BuiltPayload` has the value and the advice that a choice between payloads needs.
