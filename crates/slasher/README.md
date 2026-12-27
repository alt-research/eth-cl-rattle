# The slasher

It finds validators that signed two blocks for one slot, two votes for one target, or a
vote that surrounds another, either way round. It then makes the proposer and attester
slashings that prove it. It takes in what the node checked already: headers of blocks
whose signatures were right, from gossip and from blocks that were added, and indexed
votes from gossip and from blocks.

The crate reads and writes no files, has no threads and no clock. It is total. `beacon
node --slasher` runs it on a thread of its own, in [`slashing.rs`](../../bin/beacon/src/slashing.rs),
with the files in [`database`](../store/database), so the chain never waits for it.

```rust
let mut slasher = Slasher::new(config, &folder.list_of(&["votes", "proposals", "progress"])?, MOST_CHUNKS);
slasher.take_vote(indexed_attestation);
slasher.take_header(signed_header);
loop {
    for name in slasher.wants() { slasher.give(&name, folder.read(&name)?); }
    let outcome = slasher.step(epoch);
    hand_over(outcome.findings);        // before the actions, so a crash can't lose them
    folder.perform_all(&outcome.actions)?;
    if slasher.wants().is_empty() { break; }
}
let actions = slasher.flush();          // at the end
```

`refused()` gives the setup of files that another setup made. A folder is read only with
the setup that made it.

## What the node does with a finding

Each finding is checked at the head by the same gate that checks a slashing from gossip.
That gate applies the state transition's rules, signatures included. A finding that passes
goes into the pool for this node's proposers, and with `--slasher-broadcast`, which is on
unless it is false, to other nodes. A line in the log says what was found and of whom:

```text
The slasher found two votes for one target of validators 17, 40 in epoch 812
The slasher found two blocks of proposer 9 for slot 26001
```

From an epoch that the network's `config.yaml` names, on January 7, 2027, for public networks,
attesters can't be slashed until Izar, the fork after Heze
([EIP-8560](https://eips.ethereum.org/EIPS/eip-8560)). What it finds in votes is then only logged,
once for each validator while it runs.

The options have Lighthouse's names: `--slasher`, `--slasher-dir` (else `slasher` in the
data folder), `--slasher-history-length` (4096 epochs), `--slasher-chunk-size` (16 epochs),
`--slasher-validator-chunk-size` (256), `--slasher-update-period` (12 s),
`--slasher-slot-offset` (10.5 s) and `--slasher-broadcast`. The metrics start with
`slasher_`, with Prysm's names where Prysm counts the same.

## How it finds them

It keeps a **cell** of 8 bytes for each validator and target epoch in the window of
`--slasher-history-length` epochs: the distance from the vote's source to its target, the
round of the window that the target is in, and the number of the vote's data among the
data of that target. Each data of a target gets the next number when it first comes, by
the SHA-256 of its encoding. An empty cell is zero.

- **Two votes for one target**: the validator's cell has another number.
- **A vote that surrounds older ones**: an older vote of the validator, with a target
  after the new source and before the new target, has a source after the new source.
- **A vote that older ones surround**: an older vote, with a target after the new target,
  has a source before the new source.

The cells of 256 validators and 16 epochs are one file. Beside them, each group of
validators has a file with each one's highest source and highest target of its kept
votes. An honest validator's votes go up in both, so the highest values show at once that
nothing older can surround a new vote, or be surrounded by it. Then no cells but the new
target's are read. Only a vote that may be slashable makes it go through the other cells
of that validator, at most a file for each 16 epochs of the window.

A vote is kept, in the votes of its target, only if it is the first in some cell. So
cells say which kept vote to read when a check finds something. Votes in a batch are
taken largest first, so aggregates are kept and the single votes that they hold aren't.

A cell is a hint, and never the proof. A finding is made only of two votes or two headers
that the slasher was given, with the validator in both. It is made only if
`is_slashable_data` of the state transition holds for the two votes, or if the two headers
are of one slot and one proposer and differ. A damaged cell or lost file can make it miss
something, but never accuse. The tests below damage files on purpose.

Headers are kept by slot and proposer, for the epochs of the window.

## The files

```text
slasher/cells/000000000003-000000000017.cells      validators 768-1023, epochs 272-287 mod H
slasher/cells/000000000003-000000000256.cells      their highest sources and targets
slasher/votes/000000000812-00000000000000000041.votes   votes for epoch 812, in writing 41
slasher/proposals/00000000000000000812.proposals   the headers of epoch 812
slasher/progress/00000000000000000041.progress     what the cells have
```

Each has the store's head of 136 bytes with the SHA-256 of all, and its content begins with
the setup: the history and both chunk sizes. It writes in this order, and syncs each
folder before the next part:

1. The votes that it kept since the last writing, in a new file for each target. No file
   of votes changes after it is written. The headers of each epoch that changed.
2. The files of cells that changed.
3. The progress: the setup, the number of this writing and the epoch.
4. Removals: votes and headers of epochs before the window, and older progress. The
   newest progress before this one is kept.

A restart reads the newest progress that is whole and has the same setup. It then goes
over the votes of later writings again, and reads all headers. So a crash at any step
loses at most what came since the last writing that ended, and a progress that is a step
behind its cells is no harm: the votes are compared again, and find the cells set as
they would set them.

It writes when an epoch begins, once the votes that were due were compared, and when more
than `MOST_CHUNKS` files of cells are in memory. It does not write while a finding waits
for the votes it needs, unless that has waited 64 steps. If writing fails, the thread
starts again from what is on the disk.

## Memory and disk

By the format, a validator takes 8 bytes of cells for each epoch of the window: with 4096
epochs, 32 KiB. Mainnet's million validators would take 32 GiB of cells in 1 million
files. That isn't measured here. Each kept vote takes 236 bytes and 8 for each validator
in it, and only votes for targets in the window are kept. Votes more than two epochs
early, older than the window, or with a source after the target are dropped, and so is
what doesn't fit in the queue to the thread, 262,144 messages.

In memory there are at most 8,192 files of cells, 256 MiB with the default sizes, unless
the votes of one step need more. There are also the votes of the last two epochs, up to
16,384 early ones, and those of older epochs that a finding needs. Lighthouse's book
estimates 4.56 GB × (history / 256) × (validators / 250,000) for its own database, and
asks for 16 GB of memory.

[`docs/TESTS.md`](../../docs/TESTS.md#slasher) has what was measured on a private network,
and [`docs/NETWORKS.md`](../../docs/NETWORKS.md#slashings) how to run it.

## What it learns from other clients

All three keep the 4096 epochs (54,000 in Grandine) that cover the weak subjectivity
period, and compare votes in batches.

- **Lighthouse** and **Prysm** keep for each validator and epoch two distances, the
  min and max spans: from a source, how far away the nearest and the farthest targets of
  later and earlier votes are. A new vote is then checked against one value of each, but
  updates many epochs of both arrays. Their files are chunks of 16 epochs and 256
  validators, kept in MDBX, LMDB, redb or BoltDB. Lighthouse compresses each chunk. Both
  keep a record of each validator's vote for each target, for double votes. The option
  names, the sizes and the times of rounds here are theirs.
- **Grandine** keeps the arrays of the nearest and farthest targets for each validator
  whole in one value of libmdbx, of 54,000 entries, and the votes by target and
  validator.
- Lighthouse defers votes of epochs that haven't begun, and drops those too old. So does
  this one.
- Lighthouse feeds its slasher with gossip messages whose signature is right even when
  they are dropped for another reason, such as one that was seen before. Here, too, a vote
  of a validator that voted for that target already has its signature checked for the
  slasher, up to 1024 of them between prunings of what was seen.

Here the cells keep one vote's source, not the spans. A vote changes one cell, not up to
4096 entries, and honest votes need no other file to be read, since the highest values
show that nothing can be surrounded. Only votes that may be slashable scan the cells. The
same cell holds the double vote check. All three clients keep what they store in a
database with transactions. Here a folder of plain files is enough, since the order of
writing makes any crash safe.

## Tests

`cargo test --release -p slasher` (about 40 s):

- 300 random histories of 24 validators, with files of 1 to 32 validators and 1 to 4
  epochs, and first epochs near 0 and near the round of the window wrapping. Each is compared with a slow checker that
  compares every vote with all others. They find the same validators, every finding is
  slashable and made of given votes, and the files stay within their bounds.
- In 300 more, restarts at random steps lose nothing that was written.
- A crash at each action of 40 histories, 22,437 crashes, with renames applied or not
  and unsynced bytes cut. No validator is accused that the slow checker doesn't find, and
  it finds all that the slow checker finds with what was written before the crash.
- Bits flipped in files, and made-up files with a right checksum: misses, never false
  accusations.
- Another setup is refused, and wrong setups are checked.

`cargo test --release -p beacon slashing` runs the thread on a real folder over a restart.
