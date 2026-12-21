# pools

What came over the network and can go into a block, and the best choice of it for one
block. The code is written anew from the consensus specs, and it learns from all the
clients, as [listed below](#what-was-learned-from-whom).

| Module | What it keeps | Limit | Forgotten |
|---|---|---|---|
| `attestations` | Votes, by the root of their data and then by committee | 256 different data for a slot | When no block can have them any more: before the previous epoch |
| `votes` | The votes of one committee: single ones, and up to 16 aggregates that overlap | One vote for each member | With the data |
| `sync` | Signatures of the sync committee, by slot, block and subcommittee | 1,024 of these for a slot | After 3 slots |
| `operations` | Voluntary exits, by validator | 16,384 | When the final state has the validator leaving |
| | Withdrawal addresses, by validator | 16,384 | When the final state has the address |
| | Proposer slashings, by validator | 1,024 | When the final state can't slash the validator any more |
| | Attester slashings | 64 | When it can slash nobody in them any more |
| `payloads` | What the payload committees say, by slot and block, from Gloas on | 64 different data for a slot | After 2 slots |
| `contents` | All of them together, and what they give for a block | | |

A full pool takes nothing new until there is room again. Only an aggregate can push out
another one, if it has more votes.

## Using it

```rust
let mut pools = Pools::new();
// What `gossip` has accepted. `step` is over a state that knows the committees.
pools.attestations.add_single(&mut step, &single)?;      // from Electra on
pools.attestations.add(&mut step, &aggregate)?;          // of one committee
pools.sync.add_message(&step, &message, subnet)?;
pools.sync.add_contribution(&s, &contribution)?;
pools.operations.add_exit(&exit);                        // and three more like it
// For validators whose turn it is to aggregate
pools.attestations.aggregate(&step, &data_root, committee);
pools.sync.contribution(slot, &block_root, subcommittee);
// For a block: `step` is over its parent's state, moved on to the slot
let contents = pools.choose(&mut step)?;
pools.on_slot(&s, slot);
pools.on_finalized(&finalized_step);
```

The pools check no signature, since `gossip` has done that. They do check that a vote's
place in its committee is right. `Contents::keep_signed` is for when a block turns out to
have a wrong signature after all.

## How it chooses

- **Votes** are worth what they add to the rewards: for each flag that the validator doesn't
  have in the state yet, the flag's weight times the effective balance. The best attestation is
  taken again and again, and each time the others only count for what it left. Since that can only
  make them worth less, it's enough to look again at the one that seems best.
- **Aggregates** that overlap can't be added up, and nobody can take a sum apart. So they
  stay side by side, and it is decided for each block which of them to join. Single votes fill the
  gaps.
- **From Electra on**, one attestation holds the votes of all committees of a slot for the
  same data. They are joined when the block is made.
- **Committees** differ between branches of the chain. Each vote is kept with the root of
  the block that decided them, and only counts in states that have the same one.
- **Slashings** come first, and whoever they slash doesn't leave by an exit too. Attester
  slashings are taken by the balance that they slash.
- Signatures that cancel out, so that their sum is infinity, are left out: other clients
  refuse such a sum.

From Gloas on, a block also has what the payload committee of the slot before said about its parent
(EIP-7732). These messages are all worth the same, so those with the most signatures come first.
`choose` then needs a state to which the parent's payload was applied, if the block builds on that.

## What is proved

Rattle proves that no function here has undefined behavior, panics or runs forever, for
any input. The proof is about how the code runs, **not about its results**, and it doesn't
cover running out of memory. On x86-64 Linux:

```sh
bazel build //crates/pools
```

It fails unless every proof checks.

## What is tested

`cargo test --release -p pools` has 11 tests: joining and limits, votes for the wrong
target, head, fork or branch, all forks from Phase 0 to Electra, the order of choice, and that
what is chosen is accepted by the state transition and then worth nothing any more.
[`produce`](../produce/README.md#what-is-tested) tests whole chains.

`produce_check network` gave the pool the votes of real blocks, each with those of the next
eight, and compared what it chose for each block with what the proposer had. A vote is worth
the same in both.

| Network | Blocks | Validators | The pool's choice, compared with the proposers' | Worth less | Choosing, median and most |
|---|---|---|---|---|---|
| A private network with Lighthouse, Teku and Prysm (Fulu) | 212 | 384 | 100.38 % | In no block | 0.0 ms, 7.5 ms |
| Sepolia (Gloas) | 81 | 2,089 | 100.10 % | In no block | 0.0 ms, 7.3 ms |
| Hoodi (Gloas) | 63 | 1,737,025 | 100.33 % | In no block | 8.7 ms, 14.9 ms |

The times are from an Apple laptop, on one core. On Linux, the program that Rattle compiled chose
votes of the same worth. That machine was busy with other work, so its times say little.

Adding a vote takes 85 µs there, nearly all of it for decompressing the signature.

The proposers couldn't know the votes that came in later blocks, so this doesn't say that the pool
is better than theirs. It says that it misses nothing. The signatures of an aggregate can't be
taken apart, so this test runs without them.

## What was learned from whom

Read on December 21, 2026, up to Fulu.

| | Lighthouse 57c2abc | Prysm b469a26 | Teku 019ea0b | Nimbus 51b25eb | Lodestar 02a513b | Grandine 3e3cf5f | Here |
|---|---|---|---|---|---|---|---|
| Votes are kept by | Checkpoints, then data | Data, and committees from Electra on | Data | Data and committee | Slot, data, committee | Epoch, data, committee | Data, then committee |
| Aggregates that overlap | All kept; joined with each that is disjoint | All that bring something | All kept | All kept, never joined | Up to 8, 4 before Electra; joined with the first disjoint one | All kept, never joined | Up to 16, joined for a block |
| Limit | 16,384 data for a slot, for single votes | None found | 187,500 votes | A ring of 33 slots | 16,384 for a slot, for single votes | None found | 256 data for a slot |
| Committees are joined | For a block | For a block, in layers | For a block | For a block | For a block | For a block | For a block |
| What a vote is worth | Rewards, if the validator has no flag yet | Rewards of new flags | Rewards of new flags | 1, if the validator has no flag yet | Rewards of new flags | Rewards of new flags | Rewards of new flags |
| Counted again after a choice | Yes | Yes | Yes | Yes | Within one data | No, only whether anything is new | Yes |
| Time limit | None found | None found | 150 ms, and 350 ms in all | None found | None | At the next slot, when done ahead | None: see the times above |
| Same committees are checked by | The shuffling of the block | The target, or signatures | The seed | The dependent root | The shuffling | The dependent root | The dependent root |
| Exits, slashings and addresses | No limit; pruned when final | No limit; pruned when included | 10,000, slashings 1,000; pruned when included | 64, slashings 8 and 64, addresses 16,384; the newest first | No limit; pruned when final | No limit; pruned when final | See above |
| Exits of validators that the block slashes | Left out | Not looked at: only the state counts | Left out | Left out | Left out | Left out, for any slashing in the pool | Left out |
| Nobody signed for the sync committee | Infinity signature | The same | The same | The same | The same | The same | The same |

- From **Lodestar** comes the order of the table: data, then committee, with a limit for each.
- From **Lighthouse** and **Prysm** comes the greedy choice, with counting again only what
  seems best.
- From **Nimbus** and **Teku** comes keeping what decided the committees with the votes.
- From **Grandine** and **Teku** comes leaving out sums that are infinity.
- **Not done**: choosing ahead of time (Grandine), and putting the votes of a block that lost its place
  back into the pool (Prysm). They stay in the pool here anyway until they are too old.
