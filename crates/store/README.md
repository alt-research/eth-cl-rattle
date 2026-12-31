# The node's database

What a node keeps on disk so that a restart doesn't start over: a finalized state, the
blocks after it with their payload envelopes and data columns (or before Fulu their blobs),
the blocks before it that were fetched later, the decompressed public keys, and pointers to
the head and the checkpoints. It is a folder of plain files, one for each record, where the
columns of a block are one record, and old blocks and columns go into packs, one of each kind for 64
slots. There is no B-tree, no log and no transactions.

| Part | What it does | What is proved |
|---|---|---|
| `crates/store` | Decides: names, the format, the order of writing, recovery, pruning, era files. It touches no files. | No function panics, and each one ends |
| [`database`](database) | Does what `store` says, on a real folder. This is what a node calls. | No function panics |
| [`check`](check) | Runs both on saved chains of real networks, and gets killed on purpose | No undefined behavior |

A disk may never answer, so `database` can't be proved to end, and is a package of its own.
What comes back after a crash isn't proved either. The tests below are for that.

## Using it

```rust
let restart = Database::open("beacon-db", genesis_validators_root)?;
let mut database = restart.database;          // restart.found: where to go on from
database.save(&[Record::block(root, ssz)?, Record::envelope(slot, root, ssz)])?;
database.save(&[Record::state(anchor.root, ssz)?])?;
database.point(Pointers { network, anchor, head, justified, finalized })?;
database.prune(&Keep { blocks_from, columns_from })?;
database.save(&[Record::columns(slot, root, vec![(17, ssz), (42, ssz)])?])?;
database.save(&[Record::blob(slot, root, index, ssz), Record::block(root, ssz)?])?;
database.save_history(&History { oldest, parent })?;   // older blocks, once they are saved
```

- `save` returns once the records would outlast a power failure. Hand it many at once if
  you can, since it then syncs each folder only once.
- `point` refuses pointers to something that isn't there, and `save_history` a history whose
  oldest block isn't.
- So that a thread doesn't wait for the disk, another one can write with `database.files()`,
  in the same way. The database counts the records only once it is told of them with
  `learn_records`, or `learn` for their names. `beacon` writes the older blocks and then their
  history like that, one job at a time, so that the history's number (`next_number`) is still
  the next one when the thread is done.
- The **anchor** is the state that a restart begins with. It has to be final, but may be
  older than the finalized checkpoint. A state of Hoodi takes 235 MB, so writing one in
  each epoch would be 50 GB a day. The blocks after it are applied again.
- Take the anchor's state right after its block, before any empty slot: `fork_choice`
  begins only with that one. At slot zero, the node can make the unsigned block from the
  genesis state. It saves the block with the first replacement anchor.
- `prune` is for when something new is final. It removes older pointers and states, blocks
  that lost to a fork, and whatever is older than `Keep` and the anchor both allow.
- If `found.is_whole` is false, blocks between the anchor and the head are damaged. Then
  the anchor has to be the head until they came again.
- A folder belongs to one network, and to one program at a time.

## The files

```text
beacon-db/lock
beacon-db/genesis.pin
beacon-db/genesis.proof
beacon-db/states/000011841536-<block root>.state
beacon-db/diffs/000011841792-<block root>.diff
beacon-db/blocks/000011841537-<block root>.block
beacon-db/envelopes/000011841537-<block root>.envelope
beacon-db/blinded_envelopes/000011834001-<block root>.blinded
beacon-db/column_sets/000011841537-<block root>-<which columns, in hex>.columns
beacon-db/columns/000011841537-<block root>-017.column
beacon-db/blobs/000010000001-<block root>-002.blob
beacon-db/pointers/00000000000000000068.pointers
beacon-db/keys/00000000000000000069.keys
beacon-db/history/00000000000000000070.history
beacon-db/packs/00000000000000184906.pack
beacon-db/column_packs/00000000000000184906.columnpack
```

Include `genesis.pin` and, once present, `genesis.proof` when copying a node's folder.
[The beacon node](../../bin/beacon/src/genesis.rs) saves the unsigned block under its own
root before moving the anchor. While slot zero is still in the anchor's block roots, that
entry verifies the block. After the first window the node verifies the root and its SSZ
branch against the first historical root or block summary. Writing the proof leaves the
old anchor's copy usable. Neither file says how far back complete history goes.

Versions predating the pin ignore both files. A pin named by the first historical
commitment is migrated only after the node has independently verified the block root.
For a post-Capella first window, the node can check the block index against the saved
summary. The next window's first block can supply a missing last parent. For a
pre-Capella window, the node can replay that window from the genesis state even when
later blocks are missing. If it has to follow parents from the anchor, it checks each
whole block against its root. A blinded record alone cannot prove a parent link.

If a gap prevents verification, the node leaves genesis unavailable and retries as
older blocks arrive. During migration it keeps the initial state and the packs through
the first successor while other expired states and columns can go. When only a verified
parent chain establishes the root, the node keeps block history until it can rebuild
the proof. Restore the original network genesis state and missing first-window blocks
in that case. A failed write or directory sync defers pruning until both the contents
and the names of the files are confirmed on disk.

The saved network and genesis time must match an external start. When the folder alone
supplies an outdated time in `beginning.txt`, the saved state supplies the correct time
for the clock and the next copy of that file.

A history says how far back the blocks go from before the first state: the oldest block such
that all after it are there, with their data, and the root of its parent, which is the next
to fetch. It is written after the blocks that it names, so a crash leaves an older one, and
the newest two stay. `beacon node` and `beacon follow` write the same history, so either goes on
from the other's, but `follow` keeps no blobs or columns. Blobs go when columns of the same slot
would.

**Columns** of a block that are saved together are one file, whose name has a bit for each of
them. So a listing says which columns are there. A table after the head has the size and the
SHA-256 of each column, and one can be read without the others. Columns that come later, such
as those of new custody groups, make another file. Older versions gave each column a file in
`columns`, which this one still reads. They don't know the new files, so with an older version
those columns count as missing.

One file is also faster. On a virtual machine's disk, saving 128 columns of 29 KB took 347 ms
with a file for each and 11 ms with one for all (medians of nine), since each file has to be
synced. A node can do nothing else with its chain meanwhile.

When `beacon node` keeps more custody groups than before, it fetches the new columns of older
blocks too, back to where the specs want columns kept, and saves them in such files.
[`backfill.rs`](../../bin/beacon/src/backfill.rs) says in which order, and when it tells others.

**Keys** are the public keys that `beacon node` decompressed, with 48 bytes for each key and 96
for its point: 157 MB for the 1,089,157 active validators of Hoodi. A start takes a point only for a key
of its state's registry, and only if the point lies on the curve and is compressed to that
key's bytes. Only the right point does that, and the check costs about 0.3 µs, where
decompressing costs about 30. Whether the point is in G1 isn't checked again: only points
that were checked are saved, and [`keys.rs`](../../bin/beacon/src/keys.rs) says why that is
enough. A damaged file counts as missing, so its keys are decompressed again, and the point of a
key that the registry doesn't have is left out. More than 16 files, or one that is damaged,
become one file.

**Packs** have the old blocks and envelopes of 64 slots each. A disk gives each file whole
blocks of 4 KiB, so a block of 1.4 KB in a file of its own takes almost three times as much. And
neighbours have a lot in common, such as the keys and roots that they repeat, so they are compressed
together, those of each kind in groups of up to 1 MiB. Snappy looks back 64 KiB, so more in a group
saves nothing, but costs each reader of a record. What has more than 64 KiB, as most blocks of mainnet
from before Gloas, has a group of its own. On `hegota-devnet-0`, 148,708 files became 1,185 packs, and
what had taken 766 MiB takes 275. [TESTS.md](../../docs/TESTS.md#old-blocks-in-packs) has what else that
changed, and [what large blocks take](../../docs/TESTS.md#large-old-blocks).

- [`pack.rs`](src/pack.rs) describes the format. A table has the slot and root of each record and the
  SHA-256 of each group, and the head's SHA-256 is only of the table. So a start reads just the
  tables, and one record is read and checked with only its group.
- A record is in a file of its own or else in the pack of its slot, and the file is looked for first.
  The files go only once the pack is written and synced, so after a crash some are there twice, and
  the next round removes them.
- A pack is made once all its slots are before the oldest anchor, all older blocks have been fetched
  up to there, and none of its whole envelopes may still be blinded. So a restart needs no pack.
  Without an execution client that gives their bodies, whole envelopes go into the packs as they are.
- A pack is only written once all of its records came back from it, by their SHA-256.
- While a pack is made, it has at most 32 MiB in memory: small records as they are, and large ones
  compressed. What there is no room for stays alone, and so does what is damaged or differs from what
  the pack has by the same name. The blocks of 64 slots of mainnet take 5 MB.
- `prune` removes a pack once all of its slots are old enough.
- [`packing.rs`](../../bin/beacon/src/packing.rs) makes them on a thread of its own, 64 packs at a
  time, so a folder of an older version gets smaller while the node goes on.
- **Older versions.** Those before v0.2.1 don't know packs, and for them, all blocks in there count as
  missing. Up to v0.5.2 they do know them, also with large blocks, but not those with blinded blocks or
  whole envelopes: they say in their log that such a pack can't be read, count what is in it as
  missing, and leave it as it is. A newer version finds all of it again.

**Packs of columns** have the old columns of 64 slots each. A file for the columns of a block ends in a
block of the disk that is half empty on average, and Snappy takes a fifth off the columns of
`hegota-devnet-0`.

- [`column_pack.rs`](src/column_pack.rs) describes the format. Each column is compressed by itself, since
  those of a block have little in common, and has its size and SHA-256 in a row. The head's SHA-256 is
  only of the table of blocks. So a start reads just the tables, and one column is read and checked
  without the others.
- What comes back is the column as it was saved, byte for byte. A column that is damaged counts as
  missing, and the others of its pack don't.
- A pack is made once all its slots are before the oldest anchor and nothing more is to come: while the
  node fetches older blocks, or more columns of them, those slots wait. If more columns come after the
  pack was made, it is made again with them.
- Columns go once they are older than `Keep` says, and packs only as a whole, so some stay up to 64
  slots longer.

**Diffs** are only there with `beacon node --archive`. One says how the state after its block
differs from an older whole state: that state's slot (8 bytes) and its block's root (32), then
what [`state_diff.rs`](../../bin/beacon/src/state_diff.rs) makes. The archive keeps all
blocks, the oldest state of each window of 2^15 slots and a diff every 2^8 slots, and a state
in between is made from the diff before it and the blocks after that. The root of each state
on the way is checked against its block, so a damaged diff leads to the whole state before it
instead. Older versions don't know the folder, and leave it alone. A start without
`--archive` removes the diffs and the blocks and states that only the archive needs.

**Blinded blocks** are old blocks from Bellatrix to Fulu without the transactions and withdrawals of the
payload in them, which the execution client keeps too. Those were 95.5 % of the bytes of 237 random blocks
of mainnet. Only packs have such blocks. Each has the SHA-256 of the whole block's SSZ, how many
bytes that has, and then the SSZ of the block in which those two lists are empty.

- A block is blinded on its way into a pack, if the execution client gives its body for its block hash with
  `engine_getPayloadBodiesByHashV1`, and the blinded one with that body comes to the same bytes.
  All others stay whole. The whole one's file goes once the pack is written and synced.
- Packs of an older version, or that were made while the execution client was away, are made
  again once nothing else is to do, the newest first. If the execution client has no body for eight packs in a
  row, it isn't asked for an hour: it may still fetch the older ones itself, or have dropped them.
- When another node or the Beacon API asks for such a block, the body comes from the execution client
  again, and the block goes out only if it has the SHA-256 that was saved. If it can't be had, it is
  left out of an answer by roots. An answer for a range ends before it, since its blocks have to
  follow on each other, or is `ResourceUnavailable` if it would be the first. The Beacon API then gives 503.
- With `--archive`, all blocks stay whole, since old states are made again from them.
- [`bodies.rs`](../../bin/beacon/src/bodies.rs) blinds them, on the thread that packs, and
  `blinding.rs` fills them again, on the one for envelopes.

Mainnet has such blocks until Gloas, which its configuration has for January 26, 2027. From then on the
specs want blocks for 14,299 epochs, about two months, so by April the last of them can go.

**Blinded envelopes** are final payloads since Gloas without their transactions and withdrawals, which the
execution client keeps too. Each has the SHA-256 of the whole envelope's SSZ, and then the SSZ of
the envelope in which those two lists are empty. The block access list stays, since an execution
client has it only for blocks that it executed itself, and not for those that it fetched when it
joined the network. On `hegota-devnet-0`, nine envelopes from slot 1,000 to 68,960 had 77 to
186 KB, of which 97 % were transactions and 3 % the block access list. The 67,526 blinded
envelopes of a node there take 6.4 KB each on the disk on average, as files have whole blocks of
4 KB.
[TESTS.md](../../docs/TESTS.md#old-payloads-without-their-bodies) has the sizes.

- A payload whose body the execution client doesn't give, or gives differently, stays whole. The
  node asks again for all of those after a day, and only looks at newer ones meanwhile.

- Only envelopes from before the anchors of the pointers that stay are blinded, so a restart
  never needs one of them. Those after the oldest anchor stay whole. A node saves a new anchor
  every 32 epochs, so these are those of 1,000 to 2,000 slots. With at most 100,000 validators, a
  state has less than 20 MB, and the node saves one every 8 epochs, so it is a quarter of them.
- An envelope is blinded only once the execution client gave the body for its block hash, and
  the blinded one with that body came to the same bytes. Then the blinded one is written and
  synced, and only then is the whole one removed. After a crash in between, both are there,
  and `prune` removes the whole one.
- When another node asks for it, the body comes from the execution client again, and the
  envelope goes out only if it has the SHA-256 that was saved. So it is byte for byte what
  came, and what was checked then. If the execution client can't give it, the envelope is
  left out of the answer, as the specs allow for one that a node doesn't have. An answer of
  the Beacon API waits for it, as one for an old state that the archive makes, and the last
  16 that were filled are kept for a minute.
- Without an execution client, or with one that doesn't answer
  `engine_getPayloadBodiesByHashV2`, all envelopes stay whole, and go into packs so.
- [`blinding.rs`](../../bin/beacon/src/blinding.rs) does this on a thread of its own, 32
  envelopes at a time, the oldest first, and fills them again there for those who ask. So a
  folder of an older version gets smaller while the node goes on, and the chain's thread
  doesn't wait for the execution client. If that doesn't give the bodies of so many in time,
  or its answer is too large, it is asked for fewer, down to one, and an envelope whose body
  doesn't come alone stays whole until the next round. Older versions don't know the folder,
  and for them, the blinded envelopes count as missing.

What this costs: an old block or envelope comes only after the execution client has answered, and the
execution client has to keep the bodies for as long as they are given out. One that
prunes them, a new one that got the chain without its history, or none at all, and what is blinded
can't be given out any more, as in the other clients that do this. The node then
leaves it out, and says so in its log.

The SHA-256 is of all bytes, where the block hash of the payload is of the execution client's
header, in which the three lists are tries. A check of the block hash, as Lighthouse has it,
would need the rules of each fork for that header, and says no more: the block hash was
checked against the block when the envelope came, and the SHA-256 is of what came.

Each has a head of 136 bytes, which [`record.rs`](src/record.rs) describes, and then the
SSZ as it came, or for diffs what the archive writes. The head repeats the name and has a SHA-256 of everything, or for columns of
their table, so a file that was cut short, changed or swapped is noticed, and counts as
missing.

**Writing** goes in this order: all bytes to `NAME.part`, sync, rename to `NAME`, sync the
folder. Pointers come in a second round, after all that they point to. So each crash leaves
either the old pointers or the new ones, and both have all that they need.

**Recovery** removes `.part` files, reads all pointers and the blocks from the oldest anchor
on, and takes the newest pointers for which all blocks and the state are whole. Pruning
keeps the last two pointers, and the last ones of the anchor before. So a damaged state
costs some time, but not the database.

## What it learns from other clients

The code is written anew. These ideas were known before:

| Idea | Where it is known from |
|---|---|
| Data first and pointers last, instead of transactions | Nimbus (`beacon_chain_db.nim`) |
| Flat files: `.part`, sync, rename, sync the folder. A name counts only if it is written as the store writes it, and the index comes from the names. | Lodestar (`flatFileStore`) |
| A version and a head of fixed size in each file | Prysm and Lodestar, for data columns |
| An anchor, from which the hot blocks are applied again. History is a choice. | Teku (`ANCHOR_CHECKPOINT`, `StateStorageMode`), Grandine |
| Decompressed public keys on disk | Lighthouse, Grandine, Nimbus |
| An archive of old states as diffs against whole states, in layers whose sizes are powers of two, with the balances apart from the rest. Here there are two layers, and the rest is a delta of the state's own making. | Lighthouse (`--archive`, `--hierarchy-exponents`) |
| One file for the columns of a block | Prysm and Lodestar. Theirs grows when another column comes. Here each file is written once. |
| Era files for history | Nimbus, which made the format |
| Many old blocks in one file, for a fixed number of slots | Nimbus, whose era files can stand in for its database |
| Neighbours compressed together | Teku, whose LevelDB or RocksDB does so with what is stored side by side |
| Snappy for blocks | Prysm, Nimbus and Teku |
| Old columns compressed | Nimbus, which has each in Snappy's frames; Teku and ethlambda, whose databases compress what is in them |
| Final payloads without their transactions, withdrawals and block access list, given again with `engine_getPayloadBodiesByHashV2`, 32 at a time | Lighthouse, Teku, Lodestar, Prysm and Grandine. Lodestar does it once a payload is final, and only if it was found valid. Lighthouse keeps all of them without an execution client. Here the block access list stays. [CLIENTS.md](../../docs/CLIENTS.md#what-they-keep-of-a-payload-once-it-is-final) has the details. |
| Old blocks from before Gloas without the transactions and withdrawals in them, given again with `engine_getPayloadBodiesByHashV1` | Lighthouse, Prysm and Grandine |

What was left out, and why:

- **Blocks as Snappy frames.** Nimbus stores the bytes of a response to a peer, so that
  serving a block is a copy. The content here is whatever the caller gives, so this only
  needs another kind of record once that is worth it.
- **Snapshots and replay**, as Teku, Prysm, Lodestar and Nimbus keep them for old states.
  On Hoodi, a whole state takes 150 MB with Snappy, and a diff from a state 13 epochs older 3
  MB. So for the same time to make a state, a whole state every 8 epochs would take about 19
  GB for each 1,024 epochs, and the diffs about 1 GB.
  [`docs/TESTS.md`](../../docs/TESTS.md#old-states) has the numbers.
- **Zstandard for large blocks**, as Grandine has it. Of 237 random blocks of mainnet, zstd at level 3 kept
  38.3 % of the bytes, zlib at level 1 41.0 %, and the longer search for Snappy's format, which is here
  already, 41.3 %.
- **More than two layers.** Lighthouse has seven. Two make a diff against a state up to
  1,024 epochs older, which on Hoodi took 5.5 MB for 326 epochs.

## Era files

[`era.rs`](src/era.rs) reads and writes the [format](https://github.com/status-im/nimbus-eth2/blob/stable/docs/e2store.md)
in which clients share history. Blocks and states stay in Snappy's frames. The published
files differ from the description in one thing: for an empty slot, the index leads to the
start of the file, and isn't zero. This reads both, and writes what is published.

## Tests

```sh
cargo test --release -p store -p database

# Published era files, from https://sepolia.era.nimbus.team for example
ERAS=FOLDER cargo test --release -p store_check -- --nocapture

# Blocks, envelopes, columns and states of a real network
crates/store/check/fetch_chain.py https://beacon.sepolia.ethpandaops.io CHAIN 4
# The same from 700 slots before the finalized block on, so that some of it gets packed
crates/store/check/fetch_chain.py URL CHAIN 22 700
bazel build //crates/store/check:store_check
C=bazel-bin/crates/store/check/store_check
$C CHAIN NEW_FOLDER && $C CHAIN NEW_FOLDER
crates/store/check/kill.py $C CHAIN OTHER_FOLDER 50
```

- **Crashes.** The tests have a disk that loses power before, during and after each step.
  What wasn't synced is lost, kept, zeroed or cut at random, file by file and name by name.
  After each crash, the last pointers that were done have to be there or newer ones, with
  every byte that they need. As a control, the same tests fail if one kind of sync is left
  out.
- **Blinding.** The same disk loses power before, during and after each step of a chain of 48
  slots whose final envelopes are blinded as the node does it, between its saves, pointers and
  prunes: 13,258 crashes. After each, every envelope up to the head of the last pointers that
  were done is there: the whole one as it was written, or the blinded one as it should be. The
  same test fails if a whole one goes before its blinded one is there, or if one after the
  anchor is blinded.
- **Packing.** The same disk loses power before, during and after each step of a chain whose old
  blocks and columns are packed: 10,164 crashes, and 897 more in runs that go on after each. It also does
  while blocks are blinded, on their way into a pack and in one that is there, 4,928 times, and while whole
  envelopes go into packs and are blinded there, 10,836 times. After each,
  every block, envelope and column is there, in its own file or in its pack. The same test fails if the
  packs' folder isn't synced before the files go. Mistakes put in on purpose, such as files that go
  before their pack is there, or packs made while older blocks still come, make tests fail: 13 of 13 for
  blocks, and [14 of 15](../../docs/TESTS.md#old-columns-in-packs) for columns and what came with them.
- **Damage.** Each bit of a record is flipped and each length is tried. States, blocks and
  pointers are damaged in a full database, which has to find the next best.
- **Real chains.** `store_check` writes them as a node would, and compares all that it finds
  after a restart, byte for byte. `kill.py` kills it at random moments. With 675 blocks of
  `hegota-devnet-0`, of which it packed ten times 64 slots, it was killed 404 times, with nothing lost.
  With 236 blocks of a local network, which it blinded on their way into the packs, it was killed 44 times,
  with the same end.

The crashes are those of a model of a disk. Nobody pulled the plug of a real one.
