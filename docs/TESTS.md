# Tests

What the program was run on, how to do that again, and what came out. These are tests and
not proofs: see [the README](../README.md#formal-verification) for what is proved.

The program is `tests/conformance`, built with proofs by Rattle 3237c14 on x86-64 Linux,
from the sources with these SHA-256 hashes:

```sh
find crates bin tests -name '*.rs' -o -name '*.rt' -o -name '*.antt' | LC_ALL=C sort | xargs sha256sum | sha256sum
# 30d2b926c044d9fed8914dc307a3d42511f1ee7e305e5d6658a3c14390e55a93
sha256sum bazel-bin/tests/conformance/conformance bazel-bin/bin/beacon/beacon \
    bazel-bin/bin/validator/validator bazel-bin/tests/speed/speed
# b138554021ace570d396d84fc30db440383689a832abf1de7864a6b4fedc1c3b
# dbd40bf0f421cfbc715de2d8f1b8c21a79a5a778ab11c8c17997df9a57731dc3
# 27d9dd12186b7cc71519616cf7a6896b3793c39816228455d50ae9583d1b2275
# b4886ca838aeb80a13e89f99675246ee3e9cf76cdb49337c252f446561f9e441
```

## The vectors

None of them are in this repository. Each archive goes into a folder of its own:

| Folder | Archive | SHA-256 |
|---|---|---|
| `consensus` | `general.tar.gz` of the [consensus specs, v1.7.3](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3) | `3bb36a4b261a117ef69367dce45b5f143125e5491b98317d8ce45ca364026f02` |
| `consensus` | `minimal.tar.gz` | `4da82b30acaa225f373b708976fdbb46da23ddc09680fee8217c3ac3aabd764b` |
| `consensus` | `mainnet.tar.gz` | `b9e54e55b136396bdc756a0f032384a362378903ad970b15cc89893fc2bd4b54` |
| `compliance` | `comptests.tar.gz` of v1.7.3 | `b1f238b8d72b19aa8482be478845e1017061ab3e0f36ab94b67427ad1cf57e66` |
| `crypto` | `tests.zip` of the [cryptography specs, v0.1.0](https://github.com/ethereum/cryptography-specs/releases/tag/v0.1.0) | `eeb4893eb544f770810d9499007ebb0b9319431ea412bd54736e1c274da3d037` |
| `ssz` | The fixtures of the [SSZ specs, v0.2.0](https://github.com/ethereum/ssz-specs/releases/tag/v0.2.0) | `a4431f19f99b6f153517cc53c96a0aba6e0713255e7283f795452b13ca91a776` |
| `bls` | The YAML files of [bls12-381-tests, v0.1.2](https://github.com/ethereum/bls12-381-tests/releases/tag/v0.1.2) | `a4ef909b6248395094949a3bcdeb4e1b5b999733d4436f2c5006edba99d29279` |
| `slashing` | The [slashing protection tests, v5.3.0](https://github.com/eth-clients/slashing-protection-interchange-tests/releases/tag/v5.3.0) | `516d551cfb3e50e4ac2f42db0992f4ceb573a7cb1616d727a725c8161485329f` |
| `deposits` | `test_cases.yaml` of [EIP-4881](https://eips.ethereum.org/EIPS/eip-4881) | `0317dfca9bcc2ba709a6f082c40b9e126e4d7670b5b8743f2078d706953dd302` |

The three archives of the first folder all unpack to `tests`. Unpacked, everything takes
about 11 GB.

## Running them

```sh
tools/run_suites.sh bazel-bin/tests/conformance/conformance VECTORS LOGS
# 307 suites: 97952 passed, 0 failed, 0 not run
```

That takes about four minutes on 32 vCPUs. The script exits with a nonzero status
if the pattern selects no suites, a suite stops early, or any case fails or is
skipped. Run `python3 -B tools/test_reports.py` to check the suite runner and
the validator report without downloading the vectors.

To run one suite by itself, or one case:

```sh
C=bazel-bin/tests/conformance/conformance
$C consensus VECTORS/consensus/tests minimal/gloas/fork_choice
$C consensus VECTORS/consensus/tests '*/*/operations/voluntary_exit'
$C consensus VECTORS/compliance/tests
$C bls VECTORS/bls
$C bls VECTORS/crypto/tests/bls
$C bls VECTORS/consensus/tests/general/altair/bls
$C kzg VECTORS/crypto/tests/kzg
$C ssz VECTORS/ssz/fixtures
$C slashing VECTORS/slashing
$C deposits VECTORS/deposits/test_cases.yaml
```

Each ends with a line such as `all: 92 passed, 0 failed`, after one for each group and the
first failures. It exits with 1 if a test fails, and also if none ran. Cases that have no
suite here are counted as `not run`, and there are none.

## Results

Every case of every archive runs, and passes:

### By suite

| Suite | Minimal | Mainnet | What it compares |
|---|---|---|---|
| `ssz_static` | 63,482 | 2,830 | Encoding and root of each container |
| `operations` | 3,225 | 3,024 | The state after one operation |
| `epoch_processing` | 1,248 | 1,120 | The state after one step of an epoch |
| `sanity`, `finality`, `random` | 1,065 | 975 | The state after slots and blocks |
| `rewards` | 463 | 463 | Each validator's rewards |
| `fork`, `transition` | 503 | 437 | The step from one fork to the next |
| `genesis`, `shuffling` | 310 | 300 | |
| `fork_choice`, `sync` | 635 | 355 | The head, checkpoints and more after each step |
| `fast_confirmation` | 1,686 | – | |
| `networking` | 1,880 | 1,877 | Accept, ignore or reject for each message, and the custody of columns |
| `light_client`, `merkle_proof` | 123 | 39 | |
| `fork_choice_compliance` | 10,304 | – | As `fork_choice`, for chains that were made at random |

A dash means that the archive has none. Beside these, 575 cases are for SSZ, 344 for KZG,
139 for BLS, 38 for slashing protection and 512 for the deposit tree.

### By fork

Of `minimal`, `mainnet` and the compliance tests:

| Fork | Passed |
|---|---|
| Phase 0 | 4,855 |
| Altair | 7,648 |
| Bellatrix | 8,259 |
| Capella | 8,808 |
| Deneb | 9,207 |
| Electra | 10,664 |
| Fulu | 11,345 |
| Gloas | 13,710 |
| Heze | 12,528 |
| Izar | 9,320 |

## How some suites are run

- **Fork choice** runs each case twice: as it is, and with forgetting what is final after
  each block. Both have to give every expected answer. Some compliance tests send an old
  block again that has been forgotten by then, and the second run skips those.
- **Blocks bring their slashings to fork choice.** The description of the format only says
  so for attestations, but the compliance tests don't pass without it. That was a mistake
  in this runner, which the compliance tests found.
- **Slashing protection** keeps only the newest messages. The tests say for each message
  whether that strategy may sign it, and whether a client that keeps everything may. This
  one also signs the same message once more, as the second kind does. So a test passes if
  nothing is signed that the second kind refuses, and nothing is refused that the first
  kind signs.
- **BLS and KZG** check each valid proof or signature once more with other data, which has
  to fail.
- **Signatures** are checked except where a case turns them off with `bls_setting: 2`, as
  most do where they don't matter.

## Altered tests

A runner that accepts everything would pass too. As a control, `tools/alter_vectors.py`
takes every 20th case and changes one thing in what it expects, such as a bit of the state
or a message's verdict. None of these may pass. With `--same` it makes the same copies
without the change, and all of those have to pass.

| | Cases | Passed | Failed |
|---|---|---|---|
| Altered | 7,302 | 0 | 7,302 |
| The same, not altered | 7,302 | 7,302 | 0 |

```sh
tools/alter_vectors.py VECTORS/consensus/tests ALTERED/consensus/tests 20
tools/alter_vectors.py VECTORS/compliance/tests ALTERED/compliance/tests 20
tools/run_suites.sh bazel-bin/tests/conformance/conformance ALTERED LOGS '^(consensus|compliance)'
```

## Broken code

The proofs could be empty, too. As a control, `tools/break_proofs.py` makes 345 changes to the
code, one at a time, that can cause a panic or an endless loop: it takes out a check, or
starts a loop one too far. Each crate has some, and so have `beacon` and `validator`. The build has to refuse
each, and to name the place. Seventeen more changes look alike but do no harm, since another check
makes up for them, and those have to be accepted.

| | Changes | Refused | Accepted |
|---|---|---|---|
| Faults | 345 | 345 | 0 |
| Harmless | 17 | 0 | 17 |

```sh
tools/break_proofs.py ../eth-cl-rattle-broken
# 362 changes: 345 refused, 17 accepted, 0 not as expected
```

The complete list was run on December 23, 2026 (UTC), on the sources of 2b397ac, in eight parts
at once in folders of their own. What has changed since was run again, each crate on sources in which it is
the same as in those named above: the 116 changes to `beacon` and `store` on b23bb1d, the 5 to `produce` on
40a4114, the 43 to `bls`, `ssz`, `types` and `cores` on 2b4a846, the 28 to `json`, `fork_choice` and `peers`
on dbda7fa, and the one to `commands.rs` of `validator` on v0.1.0.

Four faults for the hashes side by side came to the list on December 28, 2026. They were run on that day
with the others for `hashes`, `ssz`, `xmss`, `types`, `transition`, `gossip` and `fork_choice` and for five
files of `beacon`, on the sources of a9c4085: 87 were refused, and four harmless changes accepted. Seventeen changes on
the list name code that isn't there any more since then, also in v0.5.2: 7 for `beacon`, 4 for `ssz`, 2 each
for `transition`, `cores` and `beacon_api`. They need new places before the complete list can run again.

Seven of the harmless ones were on the list of faults at first, until the proofs accepted them.

## Fuzzing

`conformance fuzz` runs the cases again and again with changes to their files: other bits,
numbers that are very large or a little off, pieces that moved, and files that are cut
short. Most runs don't check signatures, as hardly a change would get past them. In fork
choice, blocks that were changed get the right state root, so that they can still be
accepted, and those after them get the new parent. Nothing may stop the program, or take it
much longer than the case without changes.

```sh
tools/fuzz.sh bazel-bin/tests/conformance/conformance VECTORS/consensus/tests LOGS ROUNDS SEED
```

| Changes to | Runs | Crashes | Slow runs |
|---|---|---|---|
| Blocks, operations and messages | 471,200 | 0 | 0 |
| States (an odd `SEED`) | 282,720 | 0 | 2 |

The two slow runs were chance: their cases ran again by themselves, 780 times, and none was
slow.

Those runs were before states shared their memory. After that came 306,396 more, half of them
with changed states, without a crash. Two were slow, on a machine that others used as well.
Their cases ran again, with those next to them, more than 6,000 times, and none was slow.

It is proved that none of the crates can panic, as [SOUNDNESS.md](../SOUNDNESS.md#what-is-covered)
says. So fuzzing is a check on those proofs, and on the test program around them, for which
nothing like that is proved. It also looks for slow runs, which no proof here excludes.

It was of more use before those proofs:

- An earlier version with the same rules ran about 18 million times on changed messages,
  types and blocks, at night and without a crash.
- Changed *states* did make it crash, as validators had impossible balances. `check_state`
  has refused those since then, and the runner doesn't run them.
- As a control, the check that an attestation's committee exists was taken out, and then
  the one that its slot isn't in the future. Fuzzing found both within seconds.

## Against other clients

With a folder as its second argument, `tests/speed` writes what it measures as SSZ files:

| File | What it is |
|---|---|
| `state_before.ssz` | The state one slot before the blocks' slot |
| `state.ssz` | The state at the blocks' slot |
| `block.ssz` | A block that everyone signed |
| `block_partial.ssz` | The same, where one attester in a hundred didn't sign |
| `before_epoch.ssz`, `after_epoch.ssz` | The states one slot before the end of the epoch, and after it |

Other clients' tools can run on these files, which shows whether they agree and how long
they take. Lighthouse's and Teku's are in their images. Nimbus's `ncli` is built with `make
ncli` from its sources at v26.12.0, and Prysm's `pcli` with `go build ./tools/pcli` from its
sources at v7.4.0:

```sh
mkdir compare && cd compare && ../bazel-bin/tests/speed/speed 1000000 .
lcli="docker run --rm -v $PWD:/d sigp/lcli:v8.3.3 lcli"
for block in block block_partial; do
    $lcli transition-blocks --pre-state-path /d/state.ssz --block-path /d/$block.ssz \
        --post-state-output-path /d/lh_$block.ssz --runs 5 --exclude-cache-builds
done
$lcli skip-slots --pre-state-path /d/before_epoch.ssz --slots 1 --runs 5 --output-path /d/lh_epoch.ssz
$lcli state-root --state-path /d/state.ssz
teku="docker run --rm -u 0 -v $PWD:/d consensys/teku:26.12.0 transition"
$teku blocks --network=mainnet --pre=/d/state_before.ssz --post=/d/teku_block.ssz /d/block.ssz
$teku slots --network=mainnet --pre=/d/before_epoch.ssz --post=/d/teku_epoch.ssz 13168032
ncli --print-times transition state_before.ssz block.ssz nimbus_block.ssz
ncli --print-times slots before_epoch.ssz 1 nimbus_epoch.ssz
pcli state-transition --block-path block.ssz --pre-state-path state_before.ssz
beacon=../bazel-bin/bin/beacon/beacon
$beacon diff after_epoch.ssz lh_epoch.ssz
$beacon diff lh_block.ssz teku_block.ssz
$beacon state lh_block.ssz
```

For Lighthouse on one core, add `--cpuset-cpus 2 -e RAYON_NUM_THREADS=1` after `--rm`.

`speed` takes the root of the whole state on all the cores that it may use, as `beacon` does
with a state that it read. So `taskset -c 2` in front of it gives the time on one core, and
`taskset -c 0-15` on one thread of each of the machine's 16 cores. `speed root` reads a saved
state and takes only its root, three times on one thread and three times on all, each time
from a copy that has no trees:

```sh
taskset -c 2 ../bazel-bin/tests/speed/speed 1000000
../bazel-bin/tests/speed/speed root hoodi/config.yaml hoodi/state.ssz
docker run --rm -v $PWD/hoodi:/d -v $PWD/hoodi-settings:/s sigp/lcli:v8.3.3 \
    lcli --testnet-dir /s state-root --state-path /d/state.ssz
```

`hoodi-settings` is the folder that the next section describes. The tests of `crates/cores`
compare the roots made on 1 to 32 threads with the one made on none, for binary and
progressive lists of many lengths, and for whole states of four forks. One of them checks that the threads
leave no tree to be made on one thread, which would give the same root and only take longer.

**They agree.** With a million validators:

- Lighthouse 8.3.3, Teku 26.12.0 and Nimbus 26.12.0 give the same state after the epoch as
  this program, byte for byte.
- All three, and Prysm 7.4.0, accept both blocks. The states of the three after each block
  are the same, byte for byte. Their root is the one that Prysm prints and that the block
  names, which this program worked out.
- For the second block, this program takes the keys of those who didn't sign off the sums
  that it kept, and the others add up the keys of those who did.

`beacon blocks` can't apply these two blocks itself, because it also checks the hash of a
block's payload, and the made-up payloads have none that fits.

**The times** are in [the README](../README.md#benchmarks). Lighthouse's tool times each
step by itself, after it built its caches. Nimbus's prints the time of the one step that it
ran, and for Prysm's it is the time between its two log lines. Teku's command has neither,
and most of its 30 seconds are starting up and reading the state. Lodestar and Grandine have
no such tool in their releases, so they weren't measured.

### The test data of other clients

Other clients keep keys, keystores, settings and messages of their own for their tests.
`tests/others_keys` reads them from checkouts of seven clients and compares what we make of them
with what each client's tests expect. The files aren't in this repository:

```sh
mkdir others && cd others
for repo in sigp/lighthouse Consensys/teku OffchainLabs/prysm ChainSafe/lodestar \
    grandinetech/grandine lambdaclass/ethlambda; do
    git clone --depth 1 https://github.com/$repo
done
git clone --depth 1 https://github.com/status-im/nimbus-eth2 nimbus
cd ..
OTHERS=$PWD/others cargo test --release -p others_keys --no-fail-fast -- --nocapture
```

Without `OTHERS`, only the cases that need no files run, and each other test says that it is left
out. On December 27, 2026:

| | From | Cases | The same | Different on purpose | Wrong |
|---|---|---|---|---|---|
| Derived keys, keystores, deposits | Lighthouse, Teku, Prysm, Nimbus, Grandine | 335 | 324 | 11 | 0 |
| Slashing protection and its files | Lighthouse, Teku, Nimbus, Lodestar, Grandine | 267 | 254 | 13 | 0 |
| Settings, presets, fork digests | Lighthouse, Teku, Prysm, Lodestar, ethlambda | 2,509 | 2,479 | 30 | 0 |
| Calls and answers of the Engine API, tokens | all | 305 | 302 | 3 | 0 |
| Answers of builders | Teku, Prysm, Grandine, ethlambda | 178 | 174 | 4 | 0 |
| The keymanager API | Nimbus, Grandine | 43 | 42 | 1 | 0 |
| Requests to remote signers | Teku, Nimbus, Grandine | 48 | 39 | 9 | 0 |
| Answers of beacon nodes to validators | Teku, Nimbus | 40 | 39 | 1 | 0 |

The commits were ethlambda 899e4be, Grandine bb4cec4, Lighthouse b31bb4e, Lodestar 3b3cafb,
Nimbus 51b25eb, Prysm 5363985 and Teku 476abe6. Each line that differs on purpose is printed with
its reason. Most are of these kinds:

- Slashing protection keeps only the newest slot, source and target of a key. So it refuses some
  votes and blocks that others sign out of order, and never the other way round.
- EIP-2335 lets a keystore have more members and lack its public key, which Lighthouse refuses. It
  wants a UUID, which one of Teku's files lacks.
- A setting that a file leaves out has the preset's value, as in Prysm. Teku refuses such a file. Forks and
  schedules that a file leaves out never start, though.
- Some samples can't exist by the specs: a payload with a commitment but no blob, a block with a
  short graffiti, a request of one byte.
- Remote signers are asked by `AGGREGATE_AND_PROOF_V2` in all forks, and by the header of blocks
  from before Bellatrix.

In their first run, four comparisons were wrong, and each was a mistake of this client. They are fixed, and have
tests of their own that need no files:

- Forks and schedules that a `config.yaml` leaves out had mainnet's epochs. In Lighthouse, Teku, Nimbus and Grandine,
  such a fork never comes.
- The keymanager API wanted `Bearer` in that case, while RFC 9110 leaves the case of a scheme free.

Reading the tests showed more, which is fixed too: [REVIEW.md](REVIEW.md#what-the-tests-of-other-clients-found)
lists it. Two rules are still looser or stricter here than elsewhere. Entries of a schedule from before Fulu or Gloas
are read, though the specs forbid them, since the test networks of Prysm and Lodestar have some. And no list in
`builder_definitions.yml` may have the same `url` twice, while Lighthouse allows it with other `auth_data`: this
client signs one request for each `url`.

Two signing roots in Nimbus's examples of the Remote Signing API, for an aggregate of Electra and a
contribution, aren't those of their messages in any domain or preset. Nimbus only reads and writes
these examples, and the other nine have our roots.

## Real blocks, timed

`tools/time_blocks.py` applies the saved blocks of a network in one run, and says how long
each took. `tools/check_network.py` saves such blocks, as
[NETWORKS.md](NETWORKS.md) says. With `--lighthouse`, twelve of the blocks also go through
Lighthouse's `lcli`, which has to reach the same state after each:

```sh
tools/time_blocks.py bazel-bin/bin/beacon/beacon sepolia/config.yaml sepolia/state.ssz sepolia/blocks \
    --lighthouse sepolia
tools/time_blocks.py bazel-bin/bin/beacon/beacon hoodi/config.yaml hoodi/state.ssz hoodi/blocks \
    --lighthouse hoodi-settings
```

Release 8.3.3 of Lighthouse doesn't know that Hoodi runs Gloas. So `hoodi-settings` is a
folder with Hoodi's `config.yaml` and a file `deposit_contract_block.txt` that holds `0`.

The results are in [the README](../README.md#real-blocks), of December 23, 2026, with the
program of v0.1.0. There were three more rounds, two of them with Lighthouse 8.4.0-rc.2. This
program's medians differ by up to 7 percent there and Lighthouse's by up to 17, and all states
are the same. This program's time is that of
the block within the run of all blocks. That run has one thread. `BEACON_THREADS=32` in
front of the command gives it 32 for the public keys. Lighthouse's is the fastest of three runs of that
one block, with its caches built before. Teku and Nimbus got two blocks of each network
with their `transition` commands, as above, and reach the same states.

### Validators by their public keys

Requests from the execution layer, deposits and a builder's registrations name validators by their public
keys. A key that a node hasn't met yet has to be looked for, and one that no validator has would
be looked for each time. Now all keys that a block, an epoch or a call of the Beacon API names are
looked for in one pass, and a state's step remembers which ones aren't there.

With 1,740,000 validators, about as many as Hoodi has, on one thread of an Intel Xeon at 2.2 GHz, as
the median of seven:

| | One after the other, as before | All at once |
|---|---|---|
| 16 keys that no validator has, as many as a block may have withdrawal requests | 498 ms | 31 ms |
| 1,000 keys of validators, such as a pool's registrations for a builder | 15.3 s | 37 ms |

- **Why it matters.** Anyone can send a withdrawal request for a key that doesn't exist, so each
  block could have cost half a second more. Registrations held up the chain's thread for as long as the table says.
- **Ordinary blocks** take as long as before: over 109 blocks of Hoodi on 16 threads, in three turns each, applying one took 6.9 to 7.0 ms
  in the middle, and 7.1 to 7.7 without this change.
- **To repeat it:** `cargo test --release -p transition times_with -- --ignored --nocapture`.
- **Tests:** each key is found where a plain search finds it, also when validators are added in between, and
  when another state has other validators at the same places.

### The points of many proofs

Each cell of a blob comes with a proof, which is a point of a curve. Before a batch of cells is checked, each of these
points has to be in the right group. From 224 points on, that is now checked for all of them together, by 128 random
sums, as for public keys. With one thread on an AMD EPYC 7B12, in ms, each the best of five, in two rounds that differ by up to 1 percent:

| Cells checked together | Before | Now |
|---|---|---|
| 152 | 28.0 | 28.0 |
| 256 | 44.2 | 41.5 |
| 320 | 54.3 | 48.2 |
| 512 | 83.5 | 68.1 |
| 640 | 102.6 | 81.1 |
| 768: all 128 columns of a block with 6 blobs | 113.0 | 85.4 |

- **How sure it is:** a point outside the group gets through less than once in 2^128 times, and which points are in which
  sum depends on all of them.
- **Few points:** below 1,024 points, the sums are made with 16 buckets instead of 256.
- **Older columns** are now divided among threads in parts of at least 128 instead of 64. By these times, 256 columns
  of blocks with 7 blobs need about 12 percent less in two parts than in four. This is worked out and not measured.
- **Commitments** are read together with the proofs since then. A node that keeps four columns of each block has only a
  quarter as many of them as cells, so on their own they were nearly always too few for the faster way. On December 27, 2026, two nodes
  at Hoodi's head noted for half an hour how long each check of older columns took. It was 213 µs for each cell with
  this change and 227 without, over 832,993 and 1,002,268 cells, on an Intel Xeon at 2.2 GHz. Half of the checks had more than 476 and 492
  cells.
- **To repeat it:** `cargo test --release -p kzg --test speed -- --ignored --nocapture`.
- **Tests:** wrong points are refused alone and among others, also those of order 3 whose sum is right again, and
  each of the 128 random bits of a point has a sum of its own.

### Squares

A number of BLS12-381's base field has six limbs, and a square was a product of the number with itself. Now it has steps
of its own, as in blst and other libraries: products of two different limbs are worked out once and doubled. That takes 63
products of limbs, with those that reduce the result, and not 78. Square roots are mostly squares, and decoding a key, a signature or a proof
needs one or more. With one thread on an AMD EPYC 7B12, the best of three rounds that took turns with the version before:

| | Before | Now | |
|---|---|---|---|
| Decode a public key, checked | 89.2 µs | 84.8 µs | −5 % |
| Decode 16,384 keys at once, for each | 36.8 µs | 34.9 µs | −5 % |
| Decode a signature | 132.8 µs | 126.0 µs | −5 % |
| Hash a message to a point | 301.7 µs | 288.2 µs | −4 % |
| Check one signature | 1,829 µs | 1,747 µs | −4 % |
| Check 64 signatures of 64 messages | 46.0 ms | 44.4 ms | −3 % |
| Check 64 signatures of one message | 7.97 ms | 7.77 ms | −2 % |
| Check 320 cells of columns | 46.0 ms | 44.7 ms | −3 % |
| Check all 128 columns of a block with 6 blobs | 84.7 ms | 82.2 ms | −3 % |
| Sign | 911 µs | 867 µs | −5 % |

- **What it means for a node:** little. BLS is only a part of its work, and we didn't measure a whole node with it. By these numbers it
  would be one or two percent of its CPU.
- **The same steps for every number,** as before, so the time still says nothing about a secret key.
- **Tests:** for 4,069 numbers up to twice the modulus, the square has the same limbs as the product, also before the last step.
  The part before the result is reduced is compared with a long multiplication for any six limbs: 100,000 at random, and all 117,649 ways to take
  each from seven values such as 0, 1 and 2^64 − 1. Those make carries go through many limbs, and three of 17 mistakes made on purpose
  are only noticed there. The tests notice all 17.
- **To repeat it:** `cargo test --release -p bls --test speed -- --ignored --nocapture`, and the same for `kzg`.

## The states of many blocks

`speed keep` applies saved blocks and keeps the state after each of them, as fork choice
does while nothing is final. It prints the time of each block, and the memory of the whole
process after it:

```sh
bazel-bin/tests/speed/speed keep sepolia/config.yaml sepolia/state.ssz sepolia/blocks/*.ssz
bazel-bin/tests/speed/speed keep hoodi/config.yaml hoodi/state.ssz hoodi/blocks/*.ssz
```

On December 21, 2026, with the program before and after states shared their pages. The blocks
of Hoodi are the 403 of [the README](../README.md#real-blocks), of which the old program
got only 20, for want of memory:

| | Before | After |
|---|---|---|
| Hoodi: memory for each more block | 435 MB | 6.9 MB |
| Hoodi: 403 states | (175 GB) | 3.4 GB |
| Sepolia: memory for each more block | 9.2 MB | 0.2 MB |
| Sepolia: 81 states | 761 MB | 38 MB |
| Hoodi: copying a state | 340 to 480 ms | below 0.1 ms |

The number in parentheses is worked out and not measured. A block that begins an epoch needs
more, about 50 MB on Hoodi, since all balances change.

The states after the last blocks of both networks are the same as before, byte for byte. So are
the states of a million validators [above](#against-other-clients), which Lighthouse, Teku and
Nimbus gave too.

Times of the old and the new program, side by side on a machine that others used as well. The
rows are the best of three runs, for the blocks of the networks the best of three medians:

| | Before | After |
|---|---|---|
| A million validators: a block whose committees are new | 216 ms | 232 ms |
| A block whose committees were seen before | 73 ms | 68 ms |
| The same, where one in a hundred didn't sign | 69 ms | 71 ms |
| The end of an epoch | 177 ms | 171 ms |
| The state's root after that | 45 ms | 39 ms |
| Once: the root of the whole state | 1.7 s | 1.7 s |
| Memory, at most | 0.9 GB | 0.7 GB |
| Hoodi, a block | 66 ms | 60 ms |
| Hoodi, the block that begins an epoch | 994 ms | 958 ms |
| Sepolia, a block | 7 ms | 7 ms |

The best runs hide that the end of an epoch is often slower with pages. For a million
validators, the medians of six comparisons were 185 to 248 ms before and 186 to 339 ms after:
one was even, and the others 15 to 37% slower. On Hoodi's blocks, where hashing takes most of
an epoch's time, no such difference showed. Without huge pages from Linux, blocks with a
million validators took about 35% longer too, such as 103 ms instead of 74 ms.

The times don't have the copy that fork choice makes of a state before each block. Where memory is
short, the new program can take longer the first time that it needs some: it asks for huge
pages, for which Linux may have to move other memory first. With six programs at once, that
made the root of the whole state take 12 s instead of 2.8 s.

### Two fewer passes over the validators

On December 30, 2026, we compared v0.5.5 with a version that finds candidates for registry
updates and slashing penalties while counting votes. It also stops comparing chunks of balances
as soon as enough have changed to rebuild the whole tree.

We ran the two proved builds of `speed 1000000` on one thread each. On an Intel Xeon at
2.20 GHz, four cores ran four trials each. Two ran v0.5.5 first and last, with the new version
in between. The other two did the reverse. On a shared AMD EPYC 7B12, one core ran five pairs,
v0.5.5 first. These are medians in ms.

| A million validators | Xeon, v0.5.5 | Xeon, now | EPYC, v0.5.5 | EPYC, now |
|---|---:|---:|---:|---:|
| Last slot of the epoch | 153.23 | 134.12 | 147.71 | 147.90 |
| Root after that | 40.49 | 41.18 | 49.51 | 55.30 |
| Block with new committees | 325.29 | 373.84 | 385.79 | 387.67 |
| Block with committees seen before | 47.47 | 46.75 | 36.85 | 38.24 |
| The same, where one in a hundred didn't sign | 49.64 | 49.86 | 40.09 | 40.88 |

On the Xeon the last slot took 12.5% less time, but the block with new committees took
15% more. The EPYC gave no clear gain in those five pairs. The last slot took 119 to 193 ms
before and 102 to 573 ms after. In five other pairs while replaying Hoodi on another core the
medians were 152.23 and 140.93 ms. All six [SSZ files](#against-other-clients) were identical
to v0.5.5's. The state after the epoch also matched those saved from Lighthouse, Nimbus and Teku.

To time the transition alone on the Xeon, we used release builds with Cargo and a copy of
`before_epoch.ssz` with its tree ready. After `learn_totals`, we timed only `process_slots`
to the next slot and checked the resulting root afterwards. In three rounds of seven runs
each, rotating the order, the median was 294.33 ms before, 264.14 ms with just the two passes
saved, and 257.57 ms with both changes.

On the EPYC we also ran `speed keep` three times per version from Hoodi slot 4,637,536 through
4,637,653. All 110 blocks gave the expected roots. The three blocks that began an epoch
in each replay took a median of 651 ms before and 552 ms after over the nine measurements.
The other blocks took 92 and 90 ms. The sums of the 110 block times overlapped (12.27 to 14.37 s
before, 13.32 to 14.72 s after), so these runs don't establish a speedup over the whole replay.

### While nothing becomes final

Up to v0.4.0, the node kept the states after all blocks since the last final one. Now
[older ones leave the memory](CLIENTS.md#how-many-states-fit-in-memory), and it makes them again if
something needs them. On December 27, 2026, two nodes followed Hoodi from 10:26 to 11:58 UTC, side by side on
one machine. Both were changed so that nothing became final for them after their first state, that of epoch 146231.
Their memory, in MB, at the start of an epoch:

| Epoch | Epochs without a final one | Before | Now |
|---|---|---|---|
| 146234 | 3 | 1,338 | 1,343 |
| 146236 | 5 | 1,687 | 1,577 |
| 146238 | 7 | 1,963 | 1,686 |
| 146240 | 9 | 2,248 | 1,736 |
| 146242 | 11 | 2,470 | 1,783 |
| 146244 | 13 | 2,713 | 1,805 |
| 146246 | 15 | 2,925 | 1,835 |
| 146248 | 17 | 3,169 | 1,863 |

Over the last twelve epochs, that is 124 MB for each epoch before, or 28 GB a day, and 24 MB now. It was 13 MB over
the last six. In the last 75 minutes, both nodes had the same 356 blocks as head, the middle one 0.97 and
0.98 s into its slot, and used 33 and 31 % of a core. We didn't count how often a state had to be made again there,
so this doesn't show what that costs.

The tests in `tests/resting.rs` do it with small states: for blocks and votes that build on old blocks, also across
forks, after 300 empty slots, with 700 slots on the way, and in the order of what is needed first. They compare each
state with the one that was let go. Of 35 mistakes made in this on purpose, one at a time, the tests notice all, two
of them only because the tests don't end any more.

What this doesn't change:

- The API only answers about states that are there.
- After a restart, the node applies all blocks since the last final one again.

## With execution clients

`beacon blocks --execution-endpoint URL --execution-jwt-secret FILE` hands each payload to an
execution client with `engine_newPayload`, and makes it the head with
`engine_forkchoiceUpdated`. The two options have the names that ethlambda gives them. On
December 21, 2026, the 212 blocks of a run of [`devnet/engine.yaml`](../devnet/engine.yaml)
went to four clients that started from the network's genesis and had no peers, so all they
had came from `beacon`:

| Execution client | Payloads | Valid |
|---|---|---|
| geth 1.17.11 | 212 | 212 |
| Reth 2.12.1 | 212 | 212 |
| Nethermind 2.3.0 | 212 | 212 |
| [eth-rattle](https://github.com/alt-research/eth-rattle) | 212 | 212 |

The blocks held 25,677 transactions with 2,729 blobs, 3,345 withdrawals and 19 requests from
the execution layer, and used 2.03 billion gas. A fifth client, with another genesis, could
only say `SYNCING`, which `beacon` puts beside its own verdict. With a wrong secret, it stops.
[NETWORKS.md](NETWORKS.md#with-an-execution-client) says how to repeat this.

### Replaying Gloas envelopes

On December 21, 2026 (UTC), a fresh run of [the eight-node validator
network](NETWORKS.md#with-validators) switched from Fulu to Gloas at epoch 2
(slot 16). Lighthouse, Teku, Lodestar, Nimbus, Prysm and three nodes running
`eth-cl-rattle` agreed on all 39 block roots from slots 1 through 39. All eight
served the same bytes for each of the 24 signed Gloas envelopes.

Starting from genesis, `beacon blocks --payload-dir` sent those blocks' payloads
to three fresh execution clients. The chain included 352 blobs and 3,843
transactions that used 489,425,379 gas.

| Execution client | Fulu payloads valid | Gloas payloads valid |
|---|---:|---:|
| Geth 1.17.12-unstable (`07542c4a`) | 15/15 | 24/24 |
| Reth 2.12.1-dev (`6b21efe6`) | 15/15 | 24/24 |
| eth-rattle | 15/15 | 24/24 |

All three reached the execution hash in slot 39's bid. Each replay produced
the same final state bytes as Teku and the live `eth-cl-rattle` node at that slot.
Flipping one bit in the signature of slot 16's envelope stopped replay at slot 16.
Teku's rewards for epochs 2 through 4 showed 100% participation for source,
target, head and sync messages in each of the eight groups. All 24 scheduled
blocks were included, seven from validators using `eth-cl-rattle` nodes. There
were no slashings.

#### Public network samples

On December 21, 2026, `beacon blocks --payload-dir` replayed two saved chains through
a simulated Engine API. Each computed block root matched the one in the database.
The final roots also matched the canonical headers from the public Beacon APIs.

| Network | First slot | Last slot | Blocks | Signed envelopes checked |
|---|---:|---:|---:|---:|
| Sepolia | 11,844,161 | 11,844,303 | 138 | 138 |
| Hoodi | 4,637,537 | 4,637,653 | 110 | 110 |

The simulated client checked the chain of payload hashes and the head updates. It
answered `VALID` without executing transactions. For the first five Sepolia blocks,
`tools/check_network.py replay` with `--save-envelopes` fetched byte-for-byte matches
from the public node.

#### Local regression test

The [local test](../bin/beacon/src/tests/gloas.rs) crosses the fork from Fulu.
It leaves out the payload at slot 10, and the block in slot 11 builds on slot 9's
payload. Only those two payloads go to the execution client. A missing file for slot
11, another block's envelope, a bad signature and a changed payload all stop replay.
If the client refuses a payload, it gets no head update for it.

### Engine API fixtures

The calls themselves were compared with 11,665 of the execution specs' own, for every fork
from Paris to Bogota. Each was read, its block's hash was checked, and it was written again:

| | Calls |
|---|---|
| Written as they were | 11,614 |
| With more withdrawals or requests than a beacon block may have, and so refused | 5 |
| With Heze's registrations as in `hegota-devnet-0`, not as in beta.6 | 46 |

With [`devnet/heze-beta6.patch`](../devnet/heze-beta6.patch), the 46 are written as they were
too. The calls are from `fixtures_hegota-devnet.tar.gz` of the release
[tests-hegota-devnet@v0.1.0](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v0.1.0),
and 46 of them are kept with the code:

```sh
tools/engine_fixtures.py fixtures/blockchain_tests_engine > payloads.jsonl
ENGINE_FIXTURES=$PWD/payloads.jsonl cargo test --release -p engine all_calls -- --nocapture
```

## Following a chain

`beacon follow` gets a chain from another client's Beacon API and checks every block itself.
On December 21, 2026, it followed a network of [`devnet/follow.yaml`](../devnet/follow.yaml),
which has Lighthouse, Prysm, Teku, Nimbus, Lodestar and Grandine at Fulu, with transactions
and blobs. Six runs started from genesis, each with another of the six clients as its source,
and two from a final block.

`tools/check_follow.py` then asked all six clients about every head that a run had, and about
every final checkpoint. When epoch 5 was final:

| Source | Execution client | Started from | Heads in the chain of all six | Final checkpoints the same |
|---|---|---|---|---|
| Lighthouse | eth-rattle | Genesis | 206 of 206 | 4 of 4 |
| Teku | geth | Genesis | 205 of 205 | 4 of 4 |
| Prysm | None | Genesis | 184 of 184 | 4 of 4 |
| Nimbus | None | Genesis | 199 of 199, and 16 dropped | 4 of 4 |
| Lodestar | None | Genesis | 173 of 173, and 16 dropped | 4 of 4 |
| Grandine | None | Genesis | 171 of 171, and 16 dropped | 4 of 4 |
| Prysm | geth | Slot 64 | 104 of 104 | 3 of 3 |
| Grandine | eth-rattle | Slot 64 | 91 of 91, and 16 dropped | 3 of 3 |

The dropped ones are of the split below.

What else happened to them:

- **Killed:** two more runs, with Lighthouse and Nimbus, were stopped with `kill -9` 20 times
  each, at random moments in their first three seconds. Every start worked with what the one
  before had saved, and in the end both had the same heads and final checkpoints as the
  clients.
- **Left alone:** eth-rattle was away for 30 seconds, and Teku was paused for 40. Both runs
  waited, and caught up.
- **From a checkpoint:** the two runs from slot 64 had a new geth and a new eth-rattle. Those
  got the older blocks from their peers, and then said that each payload was valid.
- **Split:** for five minutes, no packets went between two halves of the network, so that it
  had two chains. The four runs whose source was on the losing side, one of them with
  eth-rattle, had taken 16 blocks that then weren't in the chain any more. They went over to
  the other side's when their source did. All eight runs then had the same head as all six
  clients.

`tools/follow_faults.py` plays a node and an execution client that misbehave. The node cuts
its answers or says 503, and sends blocks with a wrong signature, another state root or
nothing in them, or a state of another network. The execution client is late, fails, or finds
payloads invalid, some only after it called them valid. All 17 cases end as they should.

[NETWORKS.md](NETWORKS.md#following-a-chain) says how to repeat this.

## As a node of a network

`beacon node` finds the other nodes and gets everything from them, but for the first state.
On December 21, 2026, it joined three private networks. As above, `tools/check_follow.py` asked
the other clients about each head and each final checkpoint that it had:

| Network | Other clients | This node | Heads in the chain of all | Final checkpoints the same |
|---|---|---|---|---|
| [`node.yaml`](../devnet/node.yaml), Fulu | Lighthouse, Prysm, Teku | With eth-rattle | 130 of 130 | 1 of 1 |
| | | With geth | 130 of 130 | 1 of 1 |
| [`node-forks.yaml`](../devnet/node-forks.yaml), Electra to Fulu, and more blobs twice | Lighthouse, Prysm | With eth-rattle | 135 of 135 | 15 of 15 |
| | | With geth | 179 of 179 | 17 of 17 |
| | | With all 128 custody groups | 181 of 181 | 17 of 17 |
| | | From slot 24 on, a final one | 138 of 138 | 16 of 16 |
| [`follow.yaml`](../devnet/follow.yaml), Fulu | All six | With eth-rattle | 130 of 130 | 1 of 1 |
| | | With geth, killed 20 times | 137 of 137 | 1 of 1 |

In the last network, Nimbus, Lodestar and Teku offer only mplex over TCP. The node was connected
with all six. Its execution clients called every payload valid.

What else happened to them:

- **Giving blocks to others:** a new Lighthouse that was connected with nothing but this node
  got all 104 blocks from it, with their 128 columns each, in 12 seconds.
- **Killed:** one node was stopped with `kill -9` 20 times, at random moments in its first
  three seconds, and another 4 times later on. Each start went on with what was saved.
- **Execution client frozen:** eth-rattle was stopped for 20 seconds. The node waited, and had
  the others' head 5 seconds after it went on.
- **Junk:** in 30 seconds, 6,667 connections with random bytes or nothing and 33,335 random
  packets came from one address. The node went on with every block, and closed all 300
  connections that had been left open.
- **In time:** each new head was there within 0.6 seconds of the first client that said it had
  it, as with the other clients. They were asked several times a second.

These runs also found two mistakes, which are fixed: a node that had been held up didn't ask
for columns of blocks newer than what others had last said of themselves, and one with all
columns proved each by itself, which took too long.

What wasn't tried in these runs: more than a few nodes, and nodes that lie in clever ways.

### In ethereum-package

On December 21, 2026, ethpandaops' `ethereum-package` started two of this node beside nightly
builds of the six other clients, as [NETWORKS.md](NETWORKS.md#as-a-participant-of-ethereum-package)
describes. The network went from Electra to Fulu at epoch 2, and allowed more blobs at epochs 4
and 6. One node keeps 8 of the 128 custody groups, and one keeps all.

- **Assertoor:** its two checks passed with all eight nodes: that all are in sync and stay so, and
  that the chain gets final with enough votes and without forks.
- **Dora** showed all eight as online and at the same head.
- **Heads:** `tools/check_follow.py` found no difference to any of the six clients:

| This node | Heads in the chain of all six | Final checkpoints the same |
|---|---|---|
| With geth, killed at slot 45 and started again | 73 of 73 | 6 of 6 |
| With Reth and all custody groups | 75 of 75 | 6 of 6 |
| Without an execution client, from a final block at slot 24 | 36 of 36 | 5 of 5 |

- **Killed:** 20 seconds after `kill -9` the node was started again, and had the others' head 5
  seconds later.
- **In time:** after the change to Fulu, half of the heads were there within 0.7 seconds of the
  start of the slot, and within 1.9 with all columns. For five other clients that was 1.0 to 1.9
  seconds, and Teku wasn't measured.
- **The same answers:** the Beacon API was asked for blocks, headers, states and more, and gave
  what Lighthouse, Teku and Lodestar give. What differs is known: Lodestar writes the addresses of
  fee recipients with capital letters, the state of genesis isn't kept, and seven settings that
  Lighthouse shows aren't in the network's configuration.

Earlier runs of this network found four mistakes, which are fixed:

- Nimbus asks for `status/2` even before Fulu, and leaves a node that doesn't know it. This node
  answered it only from Fulu on.
- A connection from before a fork never got the requests that are new in that fork, so nobody
  could ask it for columns.
- For up to a second after a fork, the node's status had the old fork's digest, and it left nodes
  alone for two hours whose status did. Both nodes lost Grandine at the fork.
- It learned how many columns another node keeps only if they met after the fork, so it asked too
  few nodes for them.

**Split:** in another run, on a machine of its own, Assertoor cut the network into two halves of
four for 24 slots, with one of this node in each. Both followed their own half. 18 seconds after
the halves were joined again, the one on the losing side had changed to the other chain, and after
28 seconds all eight nodes had the same head. The chain became final again, and Assertoor's test
passed. The node and Lodestar, on opposite sides, had left each other for unanswered pings, and
weren't connected again when the test ended. A node left like that is now dialed again after 10
minutes and not after two hours. That change came after the run.

These runs had no validators on this node. [Others](#on-our-own-node) did.

## Starting again

At a start, `beacon node` decompresses the public keys of the active validators of its first
state before the first block, on all threads. It saves them, and the next start
[takes them from the disk](../crates/store/README.md#the-files), after it has checked each
point. On December 22, 2026, it started 24 times from copies of one folder of Hoodi: a final
state of slot 4,637,632 with 1,089,157 active validators, and the blocks after it up to slot
4,637,823, which it applies again. Each start had a new copy of the folder, and only the file of
keys stayed from one start to the next. The builds were those with proofs of commit f131762 and
of this one, on a virtual machine with 32 threads on 16 cores. These are the seconds until the
log named the head:

| Threads | Before | The first start, which saves the keys | With saved keys |
|---|---|---|---|
| 32 | 40.1, 40.4, 41.2 | 44.0 | 39.0, 39.3, 39.6 |
| 4 | 47.6, 47.7, 48.4, 48.7, 50.6 | 50.2 | 39.2, 39.3, 39.8, 40.4, 41.7 |

So a start with 4 threads takes 8.6 s less in the median, and one with 32 takes 1.1 s less. The
keys took 6.5 s with 32 threads and 12.8 s with 4 the first time, which includes writing the
file of 157 MB, and 2.0 to 2.2 s from the disk with either. Of those, the SHA-256 of the file
and putting the keys in place take the most, each on one thread. Most of a start is applying the
blocks again. With 4 threads, the two builds took turns, on a machine with nothing else to do.
In an earlier series of three with each, one of the starts with saved keys took 50.3 s, while
the machine had other work: its keys were there after 11.9 s, as in the others.

[`keys.rs`](../bin/beacon/src/tests/keys.rs) of `beacon` starts four times on one folder.
The keys come from the disk the second time, also with one thread, and when ten validators come
along, only theirs are decompressed and saved. Then the folder gets a file with a right checksum,
but with another key's point for one key, zeros for another, and the point of a key that no
validator has, and a file of the others has a bit flipped. All keys still come out right, and
the stranger's point is left out. In `crates/bls`, every flipped bit of a point or of the key's
bytes is refused, and so are another key's point, the other root and infinity. A point outside
G1 isn't, which is why only points that were checked come this way.

**Many saved blocks.** Before b23bb1d, a start kept the states of all blocks that it applied again
until the last of them. Now it lets go of those before a newer final block on the way. On December
23, 2026 (UTC), both versions started twice from copies of one folder of the public `hegota-devnet-0`,
with 1,784 blocks after the saved state, on 8 vCPUs. After 150 s, the old one took 567 and 571 MB, and
the new one 205 MB both times. Both took 37 to 42 s for the blocks. `saved_blocks_are_let_go_once_a_later_one_is_final`,
in [restart.rs](../bin/beacon/src/tests/restart.rs), counts the blocks that stay in memory.

**A saved state that got lost.** Those 1,784 blocks were too many, since a node saves a newer final
state every 32 epochs, or 1,024 slots, to start from. Since 771b4c2, another thread writes the pointers
that name this state. Before it had, the node removed what no pointers on the disk name, and with it the
new state. After that it could write no pointers any more, and didn't say so. No block was lost: the next
start went on from the state before, and applied all blocks since. That start just took longer, the longer
the node had run. v0.1.0 is from before 771b4c2 and doesn't have this fault. Since b23bb1d, a state that is
newer than those that the pointers name stays. With that, the same folder, filled up to the head again, had
the state of slot 67,360 and new pointers, and the next start applied 925 blocks, with 136 MB after 90 s.
`a_new_state_waits_for_its_pointers` in `crates/store` and `starts_again_if_another_thread_writes_the_pointers`
in `restart.rs` fail without the change.

**Catching up while others are stuck.** A node joins the gossip once it is near the newest block. Until
03217a2 it took that from the nodes that it knew: unless most of them were ahead, it joined. If the first one
that came was itself stuck far behind, that was at once. This does little harm by itself, since the node goes
on catching up. But c91ad36, which v0.1.0 doesn't have, also makes the next epoch's state at the end of each
epoch once the node has joined. Thousands of slots behind, that takes it through a hundred epochs without
blocks, on the thread that applies the blocks, and again for each new head.

On December 24, 2026 (UTC), ten nodes caught up with Hoodi at the same time on one machine with 32 vCPUs, each from
a copy of one folder, about 3,480 slots behind. Five had the program with proofs of d056e2e, and five that
of 03217a2:

| | d056e2e | 03217a2 |
|---|---|---|
| Joined the gossip far too early, about 3,480 slots behind | 4 of 5 | none |
| Longest time without a new head | 124, 181, 173 and 197 s, and 4 s for the fifth | 5 to 13 s |
| Caught up | The fifth after 826 s. The others were still 1,848 to 2,207 slots behind after 819 to 966 s. | After 791 to 865 s |

In a round before, three nodes of v0.1.0 ran beside three of d056e2e and four of a build of d056e2e with more
messages. Two of v0.1.0 joined that early, too, and caught up like the others, with at most 5 s without a new
head. Of the other seven only one did, and it stood still for 178, 159 and 61 s.

Now nodes that are far behind don't count, and unless this node's newest block is of about now, another
node has to be about where it is. If most of the others are more than 128 slots ahead, it leaves the gossip
until it has caught up. And it makes no state for an epoch that is more than three away from its head, for
which Lighthouse has a limit, too, of 256 slots. `a_node_is_near_if_others_are_where_it_is` in
`crates/peers`, `no_epoch_is_prepared_far_from_the_head` in `crates/fork_choice` and
`a_node_that_fell_behind_leaves_the_gossip` in [news.rs](../bin/beacon/src/tests/news.rs) are about these.

**Catching up faster.** In such a run, the thread that applies the blocks was busy all the time, with about
275 ms for each block. About 40 % of that went into sums over all 1.1 million validators, which were worked out
again for each block, and into shuffling the same committees three times at the end of an epoch. Now
[totals.rs](../crates/transition/src/totals.rs) keeps the sums until the epoch ends, and one shuffle does. On
December 24, 2026 (UTC), nodes caught up with Hoodi as above, on the same machine, each about 3,800 to 3,900 slots
behind, first two of each version at the same time, and then three:

| | v0.2.0 | With kept sums | Also looking for nodes with its columns |
|---|---|---|---|
| Two of each | 1,027 and 1,035 slots behind after 810 s | Caught up after 610 and 813 s | |
| Three of each | 191, 272 and 400 slots behind after 921 to 925 s | | Caught up after 559, 561 and 562 s |

The one that took 813 s had stood still for 143 s after its first block: none of its few nodes had the columns
that it needed, and it only looked for such nodes once it followed the gossip. That is the change of the last
column. A node that leaves soon after it came is now also dialed later each time, up to five minutes, and not
every ten seconds.

`tests/conformance` works out the sums again after each block of the official tests and compares them
with the kept ones. Six mistakes were put in on purpose, such as a slashed validator that still counts, or a
sum that is kept into the next epoch, and the tests of `crates/transition` noticed each. Blocks no longer wait
for the disk while a node catches up, and what waits is saved together. That made no difference on this machine,
whose disk had little else to do.

**A block's checks on several threads.** After that, the thread that applies the blocks still spent 39 % of its
time on signatures and on the keys of those who voted. Now `check_block` in
[checks.rs](../crates/cores/src/checks.rs) applies a block first, and then checks its signatures, adds up its
voters' keys and works out its state root on up to 8 threads at once. Nothing is kept of a block until all of
that is right. On 62 ordinary blocks of Hoodi, on a machine with 32 vCPUs and little else to do, by the median:

| Threads | 1 | 2 | 4 | 6 | 8 | 12 |
|---|---|---|---|---|---|---|
| Signatures, keys and state root, ms | 62.2 | 61.4 | 31.8 | 22.1 | 20.4 | 15.9 |
| The whole block, ms | 74.4 | 74.5 | 46.1 | 37.4 | 34.2 | 29.9 |

`speed apart THREADS CONFIG STATE BLOCK...` prints these, and they are of b67bdb4. With two threads, one works
out the state's root and the other does all the rest, so that gains nothing. A block at the start of an epoch
took about 470 ms before these checks, on any number of threads.

On December 24, 2026 (UTC), nodes caught up with Hoodi from the same state, two at a time on that kind of
machine, with 16 vCPUs for each and their folders in memory. Each pair ran once:

| Pair | Behind the head | At the head after | Slots a second | CPU time | Memory |
|---|---|---|---|---|---|
| 1. The version before (25db810) | 16 h | 832 s | 6.0 | 921 s | 2.8 GiB |
| 1. Signatures beside the state's root (3d5e1c5) | 16 h | 734 s | 6.8 | 922 s | 2.9 GiB |
| 2. Lodestar | 17 h | 539 s | 10.5 | 1,687 s | 5.2 GiB |
| 2. The voters' keys on several threads, too (4401336) | 17 h | 546 s | 9.7 | 934 s | 2.9 GiB |
| 3. Lodestar | 20 h | 469 s | 14.5 | 1,978 s | 5.4 GiB |
| 3. The merged version (1c58441) | 20 h | 654 s | 9.7 | 1,101 s | 3.1 GiB |
| 4. Lodestar | 21 h | 678 s | 9.9 | 2,724 s | 5.6 GiB |
| 4. Columns checked beside the chain, too (7f5a0d4) | 21 h | 700 s | 9.3 | 1,372 s | 3.2 GiB |
| 5. Lodestar | 23 h | 692 s | 10.6 | 2,283 s | 6.1 GiB |
| 5. The voters of a block kept from its check, too (f1228b7) | 23 h | 523 s | 13.5 | 1,129 s | 3.2 GiB |
| 6. Lodestar | 24 h | Not in 899 s: 192 slots behind | 8.1 | 2,300 s | 6.5 GiB |
| 6. f1228b7 again | 24 h | 534 s | 13.7 | 1,128 s | 3.2 GiB |

The pairs ran at different times, and with other peers, so the times of one can't be set against the other's.
Slots a second are counted from a node's first answer with its head. Lodestar was ahead of the versions before
f1228b7 in two of the three pairs, once by 185 s, and level in the other. This client was ahead of it in the
two pairs since, with half the CPU time and memory. Six pairs aren't many: Lodestar's own times went from 8.1
to 14.5 slots a second. Each node had an execution client without any blocks, which says "syncing" to every
payload, so no time for the payloads' transactions is in this.

**The voters of a block.** Checking a block's signatures needs the keys of all who voted in it, and applying the
block needs their flags and weights. Each voter was looked up for both, and for the fork choice once more. Now
the first look is kept, and used by all three. Each validator's weight is in a list with two bytes for each
([weights.rs](../crates/transition/src/weights.rs)). On 109 blocks of Hoodi, by the median, `speed apart` took 7.3
to 7.6 ms to apply an ordinary block, and 12.0 to 12.3 ms before. A block at the start of an epoch took 642 to
876 ms, and 815 to 993 ms before. Committees are shuffled eight pairs at a time. While a node catches up, the
proofs of the columns that others sent are checked on a thread of their own, so that the thread that applies the
blocks doesn't wait for them.

Eighteen mistakes that change a result were put in on purpose, such as a sum without one of its voters, or a
signature that nobody checks. Four of the first 14 weren't noticed by the tests of these crates, all in the sums
of the voters' keys, so there are now tests with real keys and votes, and each of the 18 is noticed.

**Slow and short answers.** A node may send fewer blocks than it was asked for, or take long. The rest of a
range is now asked for at once after a short answer, and from a second node if the first is slow and the blocks
are needed soon. In a simulation in [tests.rs](../crates/peers/src/tests.rs) with nodes that send only the first
five blocks of a range, 100 slots took 23 requests and 1.5 s, and 71 requests and 2.5 s before. Nine mistakes put
in on purpose are all noticed. It hasn't been measured on a real network.

**Starting an epoch on several threads.** A block at the start of an epoch then still took 640 to 910 ms to apply
on Hoodi, where an ordinary one takes 7. Now the rewards are worked out in one pass over the balances. Other
threads shuffle the committees meanwhile and draw who proposes and who votes on payloads two epochs ahead.
The parts of the state's root that changed a lot are hashed on several threads, and another thread writes the
state to start from. When more than an eighth of all validators have voted anew, the fork choice counts all votes
again in one pass, and doesn't move each vote by itself. By `speed apart 16` on 109 blocks of Hoodi, on
December 24, 2026 (UTC):

| | Before | After |
|---|---|---|
| Applying the first block of an epoch, ms, median and range of 9 | 797, 698 to 911 | 325, 311 to 345 |
| Applying another block, ms, median of each of three runs | 7.3, 7.7, 7.6 | 7.1, 6.7, 6.6 |

The two versions, both built with proofs, caught up with Hoodi at the same time and from the same state, 28 hours
old and 8,400 slots behind, with 16 vCPUs each:

| | At the head after | Behind after 300 s | CPU time | Memory at the end |
|---|---|---|---|---|
| Before | 815 s | 5,032 slots | 1,677 s | 3.4 GiB |
| After | 626 s | 3,955 slots | 1,701 s | 3.4 GiB |

This pair ran once. How long it takes depends on the nodes that send the blocks, too: earlier builds of this change
were there after 495 to 519 s on the same day. The table before this one is from the same machine.

Later that day, public keys were [hashed eight at a time](../README.md#the-root-of-a-state-that-was-just-read), which
makes the root of a whole state a third faster. That didn't help here: with 9,000 slots to go, the version before
was at the head after 535.4 s, and the new one after 535.6 s. Three runs of each over the same 109 blocks as in
the first table, while the machine had other work, gave no clear difference for ordinary blocks either: 7.2, 9.1
and 9.5 ms before, and 6.4, 9.0 and 9.8 ms after.

**The sync committee's turn.** Every 256 epochs, the state chooses the sync committee after the next one.
From Electra on, a validator with 32 ETH is only taken in one of 64 tries, so on a network where all have so
little there are about 33,000 tries, and each looked up its candidate in the shuffled list by itself, with 90
hashes and more. On December 24, 2026 (UTC), this node had the first block of epoch 2,304 of the public
`hegota-devnet-0` 1.87 s after the start of its slot, and a second one 2.02 s, where five other clients had it
after 0.21 to 0.38 s. Now all candidates are shuffled at once. With 16 threads, that block took 921 to 927 ms to
apply before, and 18 to 19 ms after, in three runs each of builds by Cargo with the
[devnet's patches](NETWORKS.md#public-networks).

In a recording of a later epoch's start, the node also did that work three times: for the epoch's first block,
for a bid, and for a proposer's preferences, which both look at the next epoch, too. Now it is done once for all
three (`an_epoch_is_started_once` in `crates/gossip`).

**Beside five other clients.** In the same way, one pair at a time and for at most 900 s each, with an earlier
version of this change (its commits up to 5370ec6):

| Other client | This client at the head after | The other after 900 s | Memory, this and the other | CPU time, this and the other |
|---|---|---|---|---|
| Lighthouse v8.4.0-rc.2 | 720 s | 6,649 slots behind | 3.4 and 4.6 GiB | 1,617 and 1,522 s |
| Grandine 3.0.0-rc.5 | 591 s | 6,142 slots behind | 3.3 and 5.8 GiB | 1,299 and 2,012 s |
| Nimbus v26.12.0 | 540 s | 6,427 slots behind | 3.4 and 4.0 GiB | 1,263 and 731 s |
| Teku 26.12.0 | 582 s | 6,704 slots behind | 3.4 and 11.2 GiB | 1,311 and 1,975 s |

This says less about how fast the others compute than it seems to. Lighthouse used 1.7 cores of 16 and warned twice
that it had few peers, and Nimbus and Teku had 7 peers at the end, so they probably waited for blocks and columns of
others most of the time. Each pair ran once. Lodestar, in the table further above, was the only one that came close.
The machine's processor, an Intel Xeon at 2.2 GHz, has no SHA instructions. This client doesn't use them, but
others do where they are there, and would hash faster then.

## Older blocks

On December 22, 2026, `beacon node` started from the last final state of two private networks
with the minimal preset, and fetched the blocks before it, as
[NETWORKS.md](NETWORKS.md#older-blocks) says. Each time it was killed with `kill -9` as soon as
it had noted the first range of them, and started again. `tools/check_backfill.py` then compared
each file with what the other clients serve:

| Network | First state | Slots before it | Killed | All there | Byte for byte the same as |
|---|---|---|---|---|---|
| [`electra.yaml`](../devnet/electra.yaml), Electra with Reth | Slot 64 | 56 blocks with 432 blobs, and 8 empty slots | After 13 s, with the first range noted | 24 s after the kill | Teku and Prysm: all of it. Lighthouse: the blocks |
| [`node-forks.yaml`](../devnet/node-forks.yaml), Electra to Fulu at slot 32 | Slot 48 | 48 blocks, and the 8 columns that it keeps of each of the 16 with blobs | After the first range | 9 s after the kill | Lighthouse and Prysm: all of it. Teku: the blocks |
| [`backfill.yaml`](../devnet/backfill.yaml), Electra, Fulu at slot 48, Gloas at slot 80 | Slot 88 | 88 blocks, 320 columns, and the payload envelopes of the 8 blocks of Gloas | After the first range | 3 s after the kill | Lighthouse and Prysm: all of it. Teku: the blocks and envelopes |

Each block before Fulu had a blob for each of its commitments, and each one after it the
columns that the node keeps. Lighthouse had no blobs of its own in the first network ("no blobs
stored"), and Teku answers columns only in JSON, so those weren't compared there. Started once
more, the node fetched nothing again. While it fetched, the status that Lighthouse had from it
said `earliest_available_slot` 64, or 48, and afterwards 0. After each restart, Prysm said
goodbye once, with the code for a fault. With its debug log on, it had lowered the node's score
for dials that failed while the node was gone. Without a restart, it didn't say goodbye, in
two runs. In a network younger than 64 slots, the root of the genesis block is in the first
state, so that block isn't fetched, and the node says that its blocks begin at slot 1. A first run of the Gloas network
stood still when the machine's disk was full, which stops geth, and isn't counted.

The unit tests in [`tests_backfill.rs`](../crates/peers/src/tests_backfill.rs) give the plan
nodes that answer with nothing, leave out blocks, send blocks of another chain, stop at
the start, or keep their blobs, columns or payloads. Others always answer as they should. Each
test ends with all blocks and their data, or with nothing asked of a node that has nothing
to give. Nodes that left blocks out or sent another chain's are blamed, and honest ones never.
For 300 slots from Deneb through Fulu to Gloas, one such node and an honest one take 47 to 56
requests, and two honest ones fewer than 80.
[`backfill.rs`](../bin/beacon/src/tests/backfill.rs) of `beacon` signs 50 blocks of Electra
before a node's first state with real keys, with 26 real blobs, and makes the node fetch them
from another:
byte for byte the same, in 12 requests at most. A copy with a bad signature or a bad proof of a
blob is refused, the node that sent it is blamed, and the next node's copy is kept.

### Columns of new custody groups

On December 22, 2026, three nodes of ours joined [`backfill.yaml`](../devnet/backfill.yaml)
from the genesis, outside Kurtosis, with 8 custody groups, and were started again with
`--custody-group-count 128`, as [NETWORKS.md](NETWORKS.md#custody-of-validators) says. Each then
fetched the 120 new columns of all older blocks with blobs, back to Fulu at slot 48.
`tools/check_backfill.py` compared what they saved with Prysm, whose validators make it keep all
128 columns:

| Node | Started again at slot | Killed with `kill -9` | Blocks | Columns, byte for byte as Prysm's |
|---|---|---|---|---|
| A | 91 | No | 43 | 5,504 |
| B, with the first build | 256 | 2 s and 20 s after its fill began | 187 | 23,936 |
| C | 394 | 20 s after its fill began | 285 | 35,456 |

Those of node A were also the same as those of Lighthouse, which then had
`earliest_available_slot` 0 and `custody_group_count` 128 from it. Node B had saved nothing when it
was killed, both times, and its third start ended the fill. Node C had saved the blocks back to slot
222, and its next start went on from there. A block of Gloas whose payload the next block left
out needs no columns, and none were fetched for it.

The first build checked each column by itself, on the chain's thread. During its fill, node B
fell 7 slots behind, and Lighthouse banned it when its requests by root timed out. The build of
this run checked the columns of a block that came in one answer together, on all threads, as the
node does when it syncs forward. Since then, those of all blocks of an answer are checked
[together and beside the chain](#less-cpu-at-the-head). During its fill, from slot 431 to 440, node C named each head 201 to
525 ms after the start of its slot, as in the 29 slots before (326 ms in the median). The one
exception was the slot of its restart.

**Others get them.** A new Lighthouse that keeps 64 groups, with eth-rattle as its execution
client and node A as its only peer, started from the last final state of the other Lighthouse.
Its backfill took 512 columns of each of epochs 6 to 9 from node A. It kept those of the 19 blocks
of slots 72 to 90: 1,216 columns, the same as those of the other Lighthouse, and 1,140 of them of
groups that node A got only by its fill. Then it stopped at epoch 5, before it had kept those of
epochs 6 to 8. It asked for the blobs of Electra by range, and from Gloas on, the node no longer
offers that method. A new Lighthouse that keeps all 128 groups got no further than epoch 16. The
node ends an answer at 16 MiB, and 8 blocks of 128 columns with 6 blobs take about 19 MB.
Lighthouse took the shorter answers as faults (`NotEnoughResponsesReturned`).

From 20:09 on, the first Lighthouse lowered the scores of Teku and Prysm for the same fault, in
answers to its own requests for columns, and banned both. It went on alone, on a fork from slot
281 on, so it was compared with only up to slot 272.

The unit tests in [`fill.rs`](../bin/beacon/src/tests/fill.rs) of `beacon` make 80 slots of Fulu
with real blobs, and a node that kept 2 columns and keeps 4 now. Other nodes answer as `beacon
node` does. In each round, the earliest slot that the node tells never goes up, and from that
slot on, all of its columns are on the disk. In the end, it has them all, byte for byte as made.
A node that sends a column with a wrong proof is blamed, and only that one. Nothing is asked
while the blocks aren't final, and a node started again goes on. The planner's tests in
[`tests_backfill.rs`](../crates/peers/src/tests_backfill.rs) ask only for columns, of blocks that
are on the disk, from nodes that have them, and give new columns also to blocks that wait.

### Half the columns

Fulu's `das-core.md` has a node check the columns of 8 custody groups for each block, but keep only
those of the groups that it tells others of, which are 4 without validators. This node kept all that it
checked, and told of 8. Since December 24, 2026 it tells of 4 and keeps only their columns, as Lighthouse,
Lodestar, Nimbus and Teku do. It still checks 8, and still asks its execution client for all 8.

- **A fresh node** on the public `hegota-devnet-0` was at the head within 45 s, and had all blocks back to
  the genesis within 48 minutes. It had no execution client. Its metadata said 4 groups, and for each block
  with blobs that we asked it for, it had exactly the columns 5, 22, 29 and 96.
- **On the disk,** its columns took 924 MiB in 42,235 files, where a node that kept 8 groups had 1,678 MiB in
  as many files at that time. That node's whole folder was 2,622 MiB.
- **An older folder,** with the columns of 8 groups, was at the head again within 40 s of its start with this
  version, and told of 4 groups. The columns that it already had stay until they are too old to be kept.
- **From 4 to 8 groups:** the fresh node was then started again with `--custody-group-count 8`. It told of 8,
  had 4 columns of blocks before its start and 8 of a block after it, and noted the slot from which on it has
  all 8.

A node with validators keeps one group for each 32 ETH and at least 8, [as before](#custody-of-validators).
These nodes were built by Cargo with both patches for this devnet's
[older rules](NETWORKS.md#public-networks), so they have no proofs.

### Beside other writers

Each file of an older block is synced, and there are up to three a block. While the chain's
thread did that, a busy disk held it up. On `hegota-devnet-0`, a node of commit 4da2ee5 with
`devnet/heze-beta6.patch` fetched 60,064 slots of older blocks and took more than a second for 11
small answers, up to 8.2 s. On that machine, the files of 32 blocks took 0.24 s to sync on a quiet
disk, and 11.4 s at the median beside four programs that wrote. Now a thread of its own,
[`writer.rs`](../bin/beacon/src/writer.rs), writes them, first the blocks with their data and then
the history that names them. The chain's thread learns of them only once they are on the disk.
Until then, what came waits in the plan, which holds 256 blocks at the most, so a slow disk slows
the fetching and not the head. The columns of new custody groups and the folder's beginning go the
same way.

On December 23, 2026, two nodes joined Hoodi from the same final state at slot 4,647,744, at the
same time and on the same disk of a virtual machine that did other work too: one of commit 9d301ec,
before this change, and one with it. Neither had an execution client. Once both fetched older
blocks, [`tools/disk_load.py`](../tools/disk_load.py) asked each for the sync status and the head's
header, one after the other, each on a new connection, for 300 s. Then it did the same for 300 s
while four threads wrote 256 MB files and synced each one, and then for 300 s more without them.
Meanwhile it timed, every 10 s, the writing and syncing of 96 files as large as 32 blocks' with
their payloads and columns. That took 0.23 s at the median while the disk was quiet, and 16 s beside
the four writers, at the longest 27 s.

| While the disk | Node | Small answers | Over 1 s | Head seen into its slot, median and latest | Older blocks saved |
|---|---|---|---|---|---|
| Is quiet | Before | 4,858: 25 ms median, 99 % in 217 ms, longest 2.1 s | 5 | 1.6 s, 5.2 s | 8.2 a second |
| | After | 4,938: 36 ms, 181 ms, 1.6 s | 2 | 1.6 s, 5.1 s | 9.5 a second |
| Has four writers | Before | 628: 45 ms, 15.5 s, 23.6 s | 37 | 9.4 s, 28.3 s | 1.4 a second |
| | After | 4,020: 36 ms, 524 ms, 2.9 s | 30 | 3.0 s, 4.5 s | 6.1 a second |
| Is quiet again | Before | 5,534: 11 ms, 195 ms, 1.5 s | 4 | 1.4 s, 3.1 s | 6.0 a second |
| | After | 5,944: 11 ms, 160 ms, 1.2 s | 1 | 1.2 s, 3.1 s | 6.6 a second |

Beside the writers, the node from before answered 628 times and the other 4,020, as each of its
answers waited for its saves. It saw a head up to 28 s late, more than two slots, and saved older
blocks less than a quarter as fast. With the change, small answers took as long at the median as on a quiet disk. The
head came 1.4 s later than then, and 30 answers took more than a second, up to 2.9 s. The chain's
thread still saves new blocks, their columns and states itself, which the slow syncs may explain,
but that wasn't measured apart. Neither node said that something couldn't be saved.

Then both were started again on their folders, with their ports swapped. Each went on from its
history, below the first state, and the same measurement gave the same picture. Beside the
writers, the node from before answered 622 times, 99 % in 15.7 s and at the longest in 34.8 s, and
saw a head up to 33.4 s late (7.6 s at the median). The node with the change answered 3,976 times,
99 % in 691 ms and at the longest in 3.4 s (27 over 1 s), and saw each head 3.1 s into its slot at
the median and 4.8 s at the latest. It saved 6.0 older blocks a second, and the other 1.5. On a
quiet disk, both answered in about 40 ms at the median and saw the head about 1.5 s into its
slot. The 13,127 blocks and 13,061 payload envelopes that both had then, from slot 4,634,018 to
4,648,027, were byte for byte the same in both folders, and the node with the change had all
that the other had. Their columns weren't compared, since each node keeps other ones. The
public Hoodi node refused `tools/check_backfill.py` (403), so nothing was compared with it.

The unit tests in [`backfill.rs`](../bin/beacon/src/tests/backfill.rs) let the writer write
nothing for 50 rounds. Meanwhile no block that came is known or told, and the history stays
where it was. Once it writes, the blocks and then their history are on the disk, and the node tells
of them only after it has heard so. After a crash before that history, a start finds the blocks on
the disk and asks for none of them again. While the folders of blocks and blobs can't be written,
no history is written either, and once they can, all comes again. The first version of the writer,
which did what the code before it did after a failed write, lost the blobs of the first state's
own block there. A writer on a thread of its own writes all, and ends once the chain's thread
lets go of it. In [`fill.rs`](../bin/beacon/src/tests/fill.rs), columns are told only once they
are written.

### For `beacon follow`

On December 22, 2026, `beacon follow` started from Teku's last final state of
[`backfill.yaml`](../devnet/backfill.yaml), at slot 1,472, and fetched the blocks before it from
Teku, as [NETWORKS.md](NETWORKS.md#following-a-chain) says. Within 45 s it had all of them, back
to the genesis block. `tools/check_backfill.py --blocks-only` then compared them with Prysm and
Teku: from slot 0 to 1,469, 1,055 blocks and 970 payload envelopes, at 415 empty slots, all byte
for byte the same, and every payload that the next block builds on was there. The Lighthouse of
that network had been alone on a fork since slot 281, as above, and wasn't compared. A second
`follow` from slot 1,504 was killed with `kill -9` once it had 418 blocks on the disk. Started
again, it went on from slot 925, where its history pointed, and had then all 1,078 blocks and 993
envelopes, the same as Prysm's and Teku's.

For public networks, [`tools/serve_blocks.py`](../tools/serve_blocks.py) served the two saved
chains of [the samples above](#public-network-samples) over the Beacon API, from the state after
the newest block, which `beacon blocks --out` made in 34 s on Hoodi. All blocks and envelopes
came, byte for byte as saved:

| Network | Blocks and envelopes | Active validators | Walk | Only from 40 to 80 % into a slot |
|---|---|---|---|---|
| Sepolia, slots 11,844,160 to 11,844,303 | 139 and 139 | 1,873 | 9.3 s | 21.3 s |
| Hoodi, slots 4,637,536 to 4,637,653 | 111 and 111 | 1,089,157 | 10.4 s | 20.6 s |

The walk is the time from the line that says that older blocks are asked for to the one that
says that they wait, since the server has no more. Each batch of 32 blocks and their envelopes,
fetched, checked and written with a sync of each file, took about 2 s, while the node does
nothing else. So batches begin only from 40 to 80 % into a slot, as the head's block comes at
its start, and that took twice as long. On Hoodi, the block of slot 4,637,600 with one bit of its signature flipped was refused
("isn't signed by its proposer"), and the 50 blocks from slot 4,637,601 on were kept, with the
history there. So was the envelope of slot 4,637,620 with one bit of its payload's parent hash
flipped ("isn't the one that its bid promised"), and the 30 blocks from slot 4,637,621 on were
kept. With its last byte flipped instead, it didn't parse.

The unit tests in [`older.rs`](../bin/beacon/src/tests/older.rs) of `beacon` walk the signed
chain of the backfill tests down to the genesis block, each block asked for once and saved byte
for byte, with the history at the genesis. Nothing is asked in the first 40 % of a slot or its
last 20 %. A block with another signature, another block for a root, and a block that the node
doesn't have each stop the walk there, with all above kept. It asks again only after a minute,
and then goes on. After a crash between saving blocks and noting them, a start goes on from the
history and reads those blocks from the disk instead of asking for them.

## Old payloads without their bodies

[The database](../crates/store/README.md#the-files) keeps the final envelopes from before
the oldest anchor of its pointers without their transactions and withdrawals, and gets these again
from the execution client when another node or the Beacon API asks.

**On the folder of the public `hegota-devnet-0`**, on December 24, 2026 from 06:10 UTC: a copy of
the folder of a node that has all payloads of that devnet since its genesis, with an eth-rattle that
had joined the devnet late. The program was this version with the two patches of [`devnet/`](../devnet) for that
devnet, built by Cargo, so it is tested and not proved. The version before it had blinded none of
69,148 envelopes on another copy within 15 minutes: it left the block access list to the execution
client too, which had none for the blocks that it had fetched rather than executed. So the access
list now stays here.

| | Before | After |
|---|---|---|
| Folder | 9.44 GB | 2.58 GB |
| Envelopes | 69,089 whole | 1,773 whole (0.21 GB), 67,526 blinded (0.44 GB) |
| Columns, blocks | | 1.63 GB, 0.29 GB |
| The envelopes of slots 1 to 70,200 over the Beacon API | 68,966, 7,335,545,920 bytes of SSZ | the same 68,966, byte for byte |
| One answer, six at a time | 13.2 ms in the middle, 17.1 ms for 90 %, 118 ms at the most | 15.4 ms, 19.2 ms, 49 ms |

- The node was killed 20 times with SIGKILL meanwhile, and started again each time. Each start adds
  its last blocks again for about 20 s before it blinds anything, so 8 of the first 12 kills, 13 to
  29 s apart, hit no blinding. The last 8, 42 to 62 s apart, came in the middle of it.
- Between the kills it blinded about 100 envelopes a second, all within 18 minutes with the 20 starts,
  and was at the head again afterwards.
- The folder before had the size that `du -sm` gives, worked out in decimal units like the one after.

**On a local devnet**, on December 24, 2026 from 02:19 UTC, with the version that left the access
list to the execution client too, where that client had executed all blocks itself: [`devnet/hegota.yaml`](../devnet/hegota.yaml)
with the image of v0.2.0, without Dora, and with spamoor's `eoatx` at 60 transactions a second
instead of 20. From outside the enclave, v0.1.0 and v0.2.0 as released followed it from the
genesis, each with an eth-rattle of its own (the image `eth-rattle:local` of December 22, whose
program has the SHA-256 `2502a03f…`), which has `engine_getPayloadBodiesByHashV2`. At 03:15, at
slot 544, both were stopped, and the `beacon` of this change started on their folders: v0.2.0 with
the commits of this change, built with proofs by Rattle 3237c14 from sources whose hash, worked out
as at the top of this page, is `3e47eecc…`, and with the SHA-256 `6dff1e51…`. Other tests ran on
the same machine meanwhile.

- Within 5 s of the start, each had blinded the 255 envelopes before slot 256, the anchor of the
  older pointers that it keeps, while it went on to the head. Once slot 768 was final, the 256
  from slot 256 to 511 followed, within 5 s again: at 03:40 for one, and at 03:45 for the other,
  which looks only every 10 minutes once it has found nothing to blind.
- The 511 blinded envelopes had 22.2 MB of SSZ, 23.5 MB on the disk. Blinded, each has 918 to 926
  bytes, so 2.2 MB on the disk in all. At slot 854, the folder of each node took 123.4 MB on
  the disk: envelopes 15.5 MB whole (343) and 2.2 MB blinded (511), columns 101.3 MB, blocks
  3.6 MB. Without blinding it would have taken 144.7 MB, and its envelopes 38.9 MB. The columns
  are most of it, as spamoor sent blobs, and a node keeps them for 4,096 epochs.
- Before the switch, the Beacon API of each node gave the envelopes of slots 1 to 544 in SSZ.
  After each shrink, the new program gave those of slots 1 to 543 again, the blinded ones too:
  all the same bytes. A blinded one took 12.5 to 13.0 ms in the middle, 15 ms for 90 %, and
  58 ms at the most, a whole one 7 ms.
- A new node of this change without an execution client then started from the final state of
  the node on v0.2.0's folder, with that node and the devnet's first as its bootnodes. It had 6
  peers, both followers among them, and had all 628 blocks and 627 envelopes back to the genesis
  within 75 s, over req/resp. Its envelopes of slots 1 to 543 were the same bytes again. For its
  answers to that node, the node on v0.2.0's folder asked its execution client for 61 bodies, in
  4 calls of 4 to 7 ms, which a proxy between the two counted. With that node as its only peer,
  the new one waited: that node doesn't keep the columns that the new one has to.
- The node on v0.2.0's folder was restarted at 03:20 with 255 envelopes blinded. It started
  from slot 512, and was at the head again.

How late into its slot each node gave a new head over the Beacon API, from
`/eth/v1/beacon/headers/head` every 0.1 s:

| Node | Slots | Middle | 90 % | Latest |
|---|---|---|---|---|
| v0.1.0 | 162 to 503 | 110 ms | 134 ms | 192 ms |
| v0.2.0 | 162 to 503 | 89 ms | 132 ms | 171 ms |
| This change, on v0.1.0's folder, from 2 minutes after its start | 568 to 859 | 93 ms | 136 ms | 209 ms |
| This change, on v0.2.0's folder, after its restart | 634 to 860 | 96 ms | 137 ms | 210 ms |
| The same two, a minute before and after the second shrink | 839 to 849, 786 to 805 | 63 ms, 97 ms | 116 ms, 132 ms | 121 ms, 136 ms |

The last three rows are of the same program, which is v0.2.0 and this change. Some of the
differences are those of the machine, which was busier at some times than at others.

**Beside other clients on the public `hegota-devnet-0`**, around 02:30 UTC that day, the folders of the six nodes
[beside each other](#beside-five-clients-on-a-public-devnet), as `du` gave them, and what each gave
for slot 1,000 over the Beacon API. This node there was v0.1.0, which keeps all blocks and envelopes
since the genesis:

| Node | Folder | Block 1,000 | Envelope 1,000 |
|---|---|---|---|
| This node, v0.1.0 | 9.30 GB, of which envelopes 7.39 GB (68,158 files) | yes | yes |
| This node with blinded envelopes, on the copy of 06:28 UTC above | 2.58 GB, of which envelopes 0.65 GB | yes | from the execution client |
| Nimbus 26.12.0 | 8.52 GB | yes | yes |
| Teku 26.11.1 | 0.90 GB | yes | no |
| Lighthouse 8.4.0-rc.2 | 0.85 GB, of which 0.76 GB logs | no | no |
| ethlambda 2.0.1 | 0.70 GB | no | no |
| Lodestar 2.0.0 | 0.20 GB | no | no |

The second row was measured four hours later, when the whole folder had grown by 0.14 GB. Most of
what is left is columns: this node kept 8 custody groups then, where the others keep 4, and the specs
want them for 4,096 epochs. [Now it keeps 4 too](#half-the-columns), which saves 0.8 GB, and
[old blocks in packs](#old-blocks-in-packs) save 0.5 GB more.

**What got worse.** An old envelope now needs the execution client. On the local devnet, eth-rattle
gave the body of one payload, 94 KB of JSON on average, in 1.7 ms (the middle of 96 calls, the
slowest 9.8 ms), and of 32 at a time, 3 MB, in 42 ms (the slowest of 3 calls 80 ms). The node's
thread for old payloads decodes that JSON, puts the bodies back and encodes the envelopes again. The
Beacon API waits a round of its server for the answer. Answers to other nodes come first on that
thread, but one that comes while a batch is being blinded waits for it, and an answer stops asking
the execution client after 5 s. If the execution client prunes the bodies, is replaced by one that
got the chain without its history, or is gone, the blinded envelopes can't be given out, and the
node leaves them out of its answers, as Lighthouse, Teku and Lodestar do. Nimbus would still give
them. While a folder gets smaller, the chain's thread looks through the names of all whole envelopes
for each batch of 32. With the 68,158 envelopes and the anchor of the public devnet's folder, that
took 0.76 ms in the middle of 200 batches on an Apple M1 Pro, and 0.99 ms at the most.

The [store's tests](../crates/store/README.md#tests) cut the power of a model of a disk at each
step of blinding.

## Old blocks in packs

Since December 25, 2026, the node puts old blocks and blinded envelopes of 64 slots each
[into one file](../crates/store/README.md#the-files). On the public `hegota-devnet-0`, a node with all
blocks since the genesis and columns of 8 custody groups was stopped at 04:39 UTC that day and started
with the new version, built with Cargo and the patch for that devnet. In MiB, as `du` gives it:

| | Before | After |
|---|---|---|
| Blocks | 75,681 files, 306 | 1,297 files, 15 |
| Blinded envelopes | 74,314 files, 460 | 7 files, 11 |
| Packs | | 1,185 files, 249 |
| The whole folder | 2,645 | 2,156 |

- **How long.** All packs were there within 41 s of the start, while the node came back to the head.
  By then it had used 30 s of CPU for everything, and at most 98 MB of memory.
- **Nothing changed.** A script of its own, which knows only the description of the format, read all
  packs and compared them with copies of the files from before: 148,708 records are the same, byte for
  byte. The other 1,290 aren't in a pack: 7 have more than 64 KiB, and the rest are too new.
- **Answers.** For 500 slots at random, the Beacon API gave the same bytes for blocks and for envelopes
  as another node of ours without packs, 492 of each, and neither had the other 8. `tools/check_backfill.py`
  reads packs, too: 458 blocks from slot 544 to 700 and from 20,000 to 20,300 are those of Nimbus.
- **Reading.** 995 blocks in a row took 53 and 54 s from packs, and 57 and 60 s from files. Most of
  that was [a wait that is gone now](#how-soon-the-beacon-api-answers), so this says only that packs
  aren't slower by much.
- **A start** reads the tables of all packs. The next one, with 1,185 of them, took 8.3 s with 433
  blocks to apply after the saved state. The last two before had taken 3.3 s with 154 blocks and
  13.5 s with 689.

Columns are most of what is left, and [go into packs](#old-columns-in-packs), too.

### Old columns in packs

Since the same day, old columns go into [packs of their own](../crates/store/README.md#the-files), and the
packs of blocks are compressed with a longer search. On `hegota-devnet-0`, the folder above was used again
at 08:21 UTC, now with the columns of 45,686 blocks, many of 8 custody groups. In MiB, as `du` gives it:

| | Before | After |
|---|---|---|
| Columns | 45,686 files, 1,740 | 396 files and 745 packs, 1,303 |
| The whole folder | 2,186 | 1,641 |

- **How long.** That was within 64 s of the start, while the node came back to the head. It used 63 s of CPU
  for everything, and at most 184 MB of memory.
- **Nothing changed.** A script of its own, which knows only the description of the format, compared the packs
  with a copy of the files from before: 349,876 columns of 45,298 blocks are the same, byte for byte. The
  columns of the other 388 blocks were too new.
- **The longer search** looks at more earlier places for each repeat, 32 at most, as LZ4's high compression does. On 101 packs of that
  folder, blocks took 49.3 KiB for each pack instead of 52.4, and payloads 120.4 instead of 152.1. Zstandard
  would take 47.5 and 103.7. Packs that are there already stay as they are, so this folder has little of it.
  Messages to other nodes are compressed as before. For a column by itself, the search saves nothing.
- **Mistakes on purpose.** Of 15 in the code of this change, 14 make a test fail. The last one leaves out a
  comparison that no input can fail as long as the rest is right.

### Columns straight into their packs

Until December 27, 2026, the columns of older blocks were first written to a file for each block, and
packed later. Those of a whole pack, which are the blocks of 64 slots, now go straight into it. v0.4.0 and the same
code with this change fetched older blocks of Hoodi on one machine for 30 minutes:

| For each block that was fetched | v0.4.0 | With this change |
|---|--:|--:|
| Written to the disk | 180 KB | 109 KB |
| `fsync` | 3.0 | 2.1 |

- **In all:** 3.85 GB for 21,391 blocks, and 2.56 GB for 23,481. Memory was the same, 1.7 GB at most.
- **Limit:** a pack's columns wait in memory until all are there, 32 MiB at most. With more, they
  go into files first, as before.
- **Mistakes on purpose.** Each of 13 in the code of this change makes a test fail. One of them, columns that
  come unsorted, got its test only after nothing had noticed it.

### Large old blocks

Until v0.5.2, blocks of more than 64 KiB weren't packed or compressed, and without an execution client,
nothing since Gloas was. Now both go into packs, and with an execution client, blocks from before Gloas
[lose their transactions and withdrawals](../crates/store/README.md#the-files) on the way. A program of its own packed
real records on December 28, 2026 as the node does it. It read each one back and compared it with the original, a
blinded one after filling it again with the original's lists. All were the same, byte for byte. The times are from the quieter
of two runs. In the other, with other builds on the machine, the sizes were the same, and packing took up to 45 % more CPU.
All folders were in memory, so what a disk takes to read comes on top, before and after.

**Mainnet**, whose blocks are large until Gloas: 493 blocks from the last five months, fetched over a public Beacon
API. 237 were picked at random, one from each part of that time, and the rest are four whole windows of 64 slots. Of the 237, 217 had
more than 64 KiB, half had more than 171 KB, and the largest had 461 KB. Transactions were 95.5 % of the bytes.

| The 256 blocks of the four windows | As in v0.5.2 | Packed whole | Without transactions |
|---|--:|--:|--:|
| On the disk, MiB | 43.9 | 17.6 | 0.75 |
| CPU for the pack of 64 slots | | 543 ms | 242 ms |
| Reading one block | 0.8 to 0.9 ms | 0.5 ms | 1.5 ms, and the execution client's answer |
| **All blocks that the specs ask for, worked out from that** | **190 GB** | **76 to 78 GB** | **3 to 5 GB** |

- That is for 33,024 epochs with a block in 99.4 % of the slots. The columns of 4 custody groups for 4,096 epochs would add
  about 5 GB, with the 4.7 blobs that these blocks had on average, and states and keys about 1 GB. No node of ours has
  followed mainnet for so long, so this isn't measured.
- A folder of v0.5.2 would need about 2.4 hours of CPU to be packed whole, on one thread in the background, and 65 minutes with an
  execution client, not counting what that needs.
- **It won't stay so.** Mainnet's configuration has Gloas for January 26, 2027. After it, new blocks are small, and
  the specs want fewer: 14,299 epochs. So by April, no node needs large old blocks any more.

**Hoodi**, where Gloas is active already: the settled folder of v0.5.2 from [the comparison of seven clients](#seven-clients-all-settled), without its
columns. It has 7,148 packs' worth of slots with 503,306 blocks and payloads. The second half is worked out for a node
with an execution client, by taking the transactions out of the payloads first, which v0.5.2 did too:

| | v0.5.2 | Now |
|---|--:|--:|
| Without an execution client: files | 188,828 | 7,148 |
| On the disk, MiB | 7,116 | 5,455 |
| CPU for one pack, at most | | 48 ms, 577 |
| Reading one block, 99 % of them | 3.2 ms, 4.4 | 3.3 ms, 4.3 |
| With one: files | 17,773 | 7,148 |
| On the disk, MiB | 5,483 | 2,923 |
| CPU for one pack, at most | | 82 ms, 396 |
| Reading one block | 3.3 ms | 2.8 ms, and the execution client's answer |

- So the whole folder of 16.0 GB, most of which are columns, gets 1.7 GB smaller without an execution client, and one with it 2.7 GB.
- Hoodi's blocks without transactions still have about 8 KB each, since more than a million validators vote there.
- **Memory.** A pack of 64 blocks of 10 MiB each took at most 87 MiB, and 51 to 82 s of the background thread. As much as fits into
  32 MiB goes in, compressed: 3 blocks of noise, 5 that were half text, or 59 of zeros. The rest stays in files of its own, as before.
- **v0.5.2 with the new folder.** It reads packs of large blocks. It says that those with blinded blocks or whole payloads can't be read,
  goes on without them, and changes none of them. The new version then finds all again.

**With real execution clients.** The same day, two of our nodes followed a local network whose validators ran on Lighthouse, one with
eth-rattle and one with reth. It had the minimal preset, and Gloas from slot 144 on.

- Both took the transactions out of the 126 blocks of slots 2 to 127, and the one with reth out of the 16 up to slot 143 too, which the
  other hadn't packed yet at the end. Of slots 1 to 300, both then gave the same 300 blocks over the Beacon API as Lighthouse, byte for byte.
- A third node came when only those two could be asked, and got 192 old blocks from them.
- Over the Beacon API, 90 % of the first 210 blocks took at most 5.2 ms from the node with eth-rattle, more than half of them filled again.
  At first that was 104 ms, since the node slept for up to 100 ms before it asked for a body. Payloads waited like that before, too. The
  node with reth kept that build to the end, with 106 ms.

**On purpose:** of 24 mistakes put into the code, one at a time, tests found 22. The other two change nothing that a node does: reading
blocks since Gloas for lists that they don't have, and not forgetting a blinded block by a name that nobody uses for that. The second
has a check now. The tests of [the store](../crates/store/README.md#tests) lose power at 15,764 more moments than before.

### Columns that wait for the disk

On December 25, 2026, our node with validators on `hegota-devnet-0` took 4.5 GB of memory. More ETH for them had
raised its custody groups to 36, so it fetched those columns for all blocks that need them, and they came
faster than it saved them, 16 blocks a second. Nothing limited how many waited. Now no more are asked for
while 64 MiB wait. Lighthouse doesn't ask for more either while enough batches wait. In
[`fill.rs`](../bin/beacon/src/tests/fill.rs), a node whose disk takes nothing has stopped asking
before it gets to the oldest quarter of the slots, and gets those once the disk works again. Without the limit, that test fails.

### The whole chain in a new folder

On December 25, 2026, a node of `hegota-devnet-0` with an empty folder and 4 custody groups began at a checkpoint, and
fetched all blocks back to slot 0 while it followed the head. That was done twice, before and after a change:

| | Before | After |
|---|---|---|
| Began at | 08:21 UTC, with a restart for a newer build at 08:54 | 10:39 UTC |
| Folder at the most, MiB | at least 4,093, at 09:04 | 967 |
| Folder with all blocks, MiB | 1,041, at 09:13 | 925, at 11:24 |

- **What changed.** Fetched payloads stayed whole for up to 10 minutes, since that is how often the node looked for old ones once it
  had found none. Now it looks every 5 s while it fetches. Lighthouse stores such payloads
  [without their transactions at once](CLIENTS.md#what-they-keep-of-a-payload-once-it-is-final). Here they are saved whole first,
  and lose them only once the execution client has shown that it has them.
- **The same as others have.** The first folder had the blocks of slots 1 to 200 and 20,000 to 20,300 as Nimbus gives them, and of 500
  random old payloads, 492 are the same as from Nimbus, and neither has the other 8. The second one has 77,657 blocks. In four ranges from
  slot 1 to 78,040, 177 blocks are the same as those that the devnet's own node gives, which was a Silver then, and it has none for the 6 empty slots.
- **To repeat it:** `tools/check_backfill.py` reads such a folder, also its packs of columns.

## Old states

With `--archive`, `beacon node` keeps a whole state for each 2^15 slots and how the state
differs from it every 2^8 slots, and makes the states in between from those and the blocks
after them, as [the store's README](../crates/store/README.md#the-files) says. The choice came
from real states of two public networks, on a laptop with 8 cores (Apple M1 Pro), with Cargo's
release build and the blocks' signatures not checked again:

| | Sepolia, slot 11,833,824 | Hoodi, slot 4,627,200 |
|---|---|---|
| Validators | 2,089 | 1,737,025, of which 1,089,117 active |
| Whole state, SSZ | 3,545,539 bytes | 248,089,224 bytes |
| With Snappy | 3,079,197 bytes | 150,546,110 bytes |
| Root of the whole state, without remembered roots | | 4.3 to 4.5 s |
| Applying the 403 blocks of 13 epochs after it | | 28.7 to 32.7 s |
| Diff after 31 slots, from that state | 6 KB | 0.67 MB |
| After 13 epochs | 195 KB after 14 | 3.15 MB |
| Diff from the state of the epoch before | 60 KB | 1.24 to 1.97 MB |
| Diff to the state of slot 4,637,632, 326 epochs later | | 5.5 MB |
| Making a diff, applying one | 11 to 15 ms, about 1 ms | 43 to 109 ms, 52 to 137 ms |

Each state made from a diff was byte for byte the one that the blocks made. So a whole state
every 8 epochs, where the blocks after it are applied again as Teku, Prysm, Lodestar and
Nimbus do, takes as long to make a state as a diff every 8 epochs, but 150 MB each time on
Hoodi instead of 0.7 to 5.5 MB. Over 1,024 epochs that is 128 whole states, 19.3 GB, against one
whole state and 128 diffs. If the diffs grow no faster than measured up to 326 epochs, those
come to about 1 GB. The blocks are kept besides, all of them.

[`archive.rs`](../bin/beacon/src/tests/archive.rs) of `beacon` runs the archive's own code on
such data too (`real_states_come_back`, ignored unless it is asked for): the blocks are
written as a node writes them, each counts as final once it is applied, and the archive keeps
its diffs on its thread meanwhile. Then it makes states, and each one's root is checked against
its block. All were right. With a diff every 2^8 slots, the times until a state was there:

| Hoodi, the state of slot | Begins at | Blocks applied | Time |
|---|---|---|---|
| 4,627,201 | The whole state of slot 4,627,200, read before | 1 | 0.42 to 0.44 s |
| 4,627,328 | The same | 122 | 6.9 s |
| 4,627,455 | The same | 239 | 12.6 s |
| 4,627,456 | Its own diff, of 2,506,867 bytes | 0 | 4.6 s |
| 4,627,457 | The same | 1 | 5.0 s |
| 4,627,629 | The same | 163 | 13.7 s |

A state from a diff has no remembered roots, so its root, which its block names, costs a whole
hash of 4.6 s on Hoodi. With a diff every 2^5 slots, 13 diffs of 1.66 to 2.95 MB, each state
after a diff took 4.6 to 6.3 s, and up to 31 slots after the whole state 0.42 to 1.4 s. On
Sepolia, with a diff every 2^8 slots, the two diffs had 60 and 183 KB, and each state took 0.06
to 0.97 s.

On December 22, 2026, a node of ours with `--archive --hierarchy-exponents 5,8` started from
the genesis of [`backfill.yaml`](../devnet/backfill.yaml), with the minimal preset, 384
validators, Electra, Fulu at slot 48 and Gloas at slot 80, when that network was at slot
1,120. It fetched the blocks from Teku and Prysm, and kept a diff every 4 epochs and the whole
states that it saved at slots 0, 264, 518, 768 and 1,024: 36 diffs of 3.9 to 12.3 KB, and
5 states of 64 to 70 KB. [`tools/compare_states.py`](../tools/compare_states.py) then asked
it, Prysm and Teku for every state from slot 0 to 800. All 801 were the same byte for byte in
all three, also at the 189 slots without a block, and each root was the one that Teku gave.
Prysm gave no root for a slot without a block, nor for slot 261, where it has blocks of two
forks, and at six slots without a block one that isn't the root of the state that it serves.
Ours took 0.016 to 1.57 s, 0.059 s in the median, while it followed the chain. Then it was
killed with `kill -9` at slot 1,290 and started again with the version of this commit, and it
still had all 36 diffs, the 5 states and the blocks. Asked again for every final state, from
slot 0 to 1,240, it gave all 1,241 the same byte for byte as Prysm and Teku, with the root that
Teku gave, in 0.011 to 0.21 s, 0.052 s in the median. Prysm's root differed at slot 1,127 too,
again a slot without a block.

The unit tests make a chain of real blocks with votes that becomes final, with a diff every four
slots. Every final state comes back byte for byte. A damaged diff, and then a missing one, leads
to the whole state before it instead, with the same states. A block of another fork in the
database is left out, and without that, the same test fails. An old state over the Beacon API
waits for the archive, and comes as SSZ, and so does its root, then at once. A node that starts
again applies its blocks again and prunes, and keeps all of the archive, and all states come
back. Started once more without `--archive`, it removes the diffs. If a start tells the database of
the archive only after that pruning, none of the diffs are left, and the test fails. In
[`state_diff.rs`](../bin/beacon/src/tests/state_diff.rs), a diff leads back to its state for
changes of every kind, also in both directions and for no change. Each of its bits flipped gives
no state, the same one, or one with another root: 2,243, 130 and 1,283 of 3,656. In `store`, a
crash at each step of writing diffs leaves each one whole or not there, every flipped bit of one
is noticed, an archive keeps the oldest state of each window, all blocks and its diffs, and a
start without `--archive` removes the diffs. A node that starts again after an epoch whose first
slot was empty, so that its saved state is of the block before, keeps its archive, also where
Bellatrix began with that slot. It has the rules of a `config.yaml`, which begin with those of
Phase 0, and every final state comes back, from before the start and after it.

### Under load

An old state can mean applying a few hundred blocks, so the archive makes one at a time, on its
own thread, and keeps the last one that it made, which Lighthouse does too. Requests for others
wait meanwhile. At first, a waiting request kept one of the 64 places for clients, so that
enough of them kept all others out, a validator client among them. Now they don't count among
those 64, as long as no more than 256 wait, as many as Lodestar's queue for making states holds.
Past that, a request is told at once to ask again later, with status 503.

On December 22 and 23, 2026 (UTC), [`devnet/archive.yaml`](../devnet/archive.yaml) had
Lighthouse, Teku and Prysm with the mainnet preset, 192 validators and slots of 6 seconds, at
Gloas from epoch 1 on, and a node of ours with `--archive` and its default layers, which followed
it from the genesis. Its states had 2.8 to 3.2 MB as SSZ. On the same machine,
[`tools/states_load.py`](../tools/states_load.py) asked each node for small things, its sync
status and the head's header, one after the other on new connections, while threads asked for
whole states. How far into its slot a block became the head is as the node's API told it, so
it includes the time of the request. For ours, with 30 or 60 seconds of each:

| Threads ask for | Small requests, median (99 %) | Head seen in its slot, median (latest) | States |
|---|---|---|---|
| Nothing | 10 ms (22 to 30 ms) | 138 to 305 ms (158 to 967 ms) | |
| 8, states of the last 64 slots, SSZ | 72 ms (142 ms) | 349 ms (604 ms) | 3,046 in 30 s, 77 ms each at the median |
| 8, the same as JSON | 125 ms (267 ms) | 503 ms (573 ms) | 1,581 of 6.2 MB, 143 ms |
| 8, one final state, again and again | 72 ms (164 ms) | 374 ms (427 ms) | 3,029, 77 ms |
| 8, final states at random, of slots 0 to 95 | 11 ms (33 ms) | 149 ms (491 ms) | 113, 2.3 s |
| 100, the same, of slots 0 to 127, before the change | 9,106 ms (10,669 ms), 8 in 60 s | 4,278 ms (5,966 ms) | 351, 24 s |
| 100, of slots 0 to 255, after it | 11 ms (33 ms) | 178 ms (416 ms) | 230, 45 s |
| 250, of slots 0 to 319 | 13 ms (26 ms) | 678 ms (837 ms) | 371, 55 s |
| 300, of slots 0 to 255 | 98 ms (269 ms) | 414 ms (679 ms) | 462, 61 s; 7,994 times told to ask again |

So different old states come about four a second, each made from the genesis, or from the diff of
slot 256, and up to 255 blocks, in about 0.27 s, and the others wait in line. The same final
state again comes from what the archive keeps, as fast as a recent one. Each answer is still
encoded on the chain's thread, as for recent states, which slows small requests to 72 ms at 100
states a second. With 250 waiting, the head came later. Each round of the chain's thread asks
again for all that wait, which may be the cost, but that wasn't measured apart. With 300, the
44 or so that were told to ask again came back five times a second each.

The same tool against the other nodes of that network, for final states at random:

| | Threads | Small requests, median (99 %) | Head seen in its slot, median | Old states, each at the median |
|---|---|---|---|---|
| Lighthouse | 8 | 2 ms (18 ms) | 162 ms | 2; 1,175 times 404, since it keeps no old states without `--reconstruct-historic-states` |
| Teku | 8 | 3 ms (18 ms) | 266 ms | 1,304, 97 ms |
| Prysm | 8 | 2 ms (6 ms) | 364 ms | 1,143, 211 ms |
| Teku | 100 | 28 ms (84 ms) | 1,020 ms | 1,519, 1,994 ms |
| Prysm | 100 | 7 ms (49 ms) | 3,613 ms, once in 30 s | 2,043, 848 ms |

Teku and Prysm make different old states about ten times as fast, several at once. Under 100
threads, their heads came later than ours, and Prysm's was 6 slots behind the others afterwards.
In [`archive.rs`](../bin/beacon/src/tests/archive.rs), four clients ask a server that takes two
others, and lets three wait, for old states that never come. Three wait, the fourth is told to
ask again, and a fifth, which asks for the version, gets its answer. Before the change, all four
wait, and the fifth gets no place.

## Light clients

`beacon node` serves light clients, as [NETWORKS.md](NETWORKS.md#for-light-clients) says.
Its tests make 80 slots of Altair with real keys and sync committees. A light client starts
from each final epoch and takes each period's best update and the latest finality update.
The node is then started again from its disk and gives the same answers. Gossip messages go
out once, when the sync messages of their slot are due, and old or early ones are ignored.

**Following public networks.** On December 22, 2026, the light client of `crates/light`
followed Sepolia and Hoodi from what Lighthouse v8.4.0-rc.2 and Lodestar v2.1.0 gave. Each
run had a start in Gloas three periods back, four best updates and the latest finality update,
and every signature was checked. Changed copies were refused: one flipped byte in a
signature, one flipped bit of who signed, and a trusted root that wasn't the start's.

| Network | From | Start, in period | Final slot at the end |
|---|---|---|---|
| Sepolia | Lighthouse | 11,821,056, in 1443 | 11,848,352 |
| | Lodestar | the same | 11,848,352 |
| Hoodi | Lighthouse | 4,612,096, in 563 | 4,641,696 |
| | Lodestar | the same | 4,641,696 |

On Sepolia, `tools/check_light.py compare` found that Lighthouse and Lodestar gave the same
bytes for a start and for the best updates of periods 1444 to 1446.

**In a private network.** On December 22, 2026, [`devnet/light.yaml`](../devnet/light.yaml)
ran Lighthouse v8.4.0-rc.2, Lodestar v2.0.0, Nimbus v26.12.0 and Prysm v7.4.1-rc.0, which
serve light clients, and Teku, from Fulu to Gloas at epoch 12. The proved `beacon node`, with
no execution client, started from the final state at slot 272, in Gloas. Twice, at 05:22
and 05:37 UTC, geth stopped itself because the machine's disk had less than 2 GB free, and
the chain stood still. What was measured around those times isn't counted here. After the
execution clients were started again, `tools/check_light.py compare` asked all five the same:

| What | Same bytes as ours |
|---|---|
| The start at the final epoch 53, in Gloas | All four |
| Best updates of periods 5 and 6, the first that the node saw whole | All four |
| The latest optimistic update | All four |
| The latest finality update | Lighthouse, Nimbus and Prysm. Lodestar's was two slots older. |
| The JSON of all four routes | Lighthouse's, after parsing |

Period 4 began before the node's first state, and for it the node didn't know the final
block of the update that the others chose. In period 0, before the node joined, Prysm chose
an update other than the three other clients did, against the specs' rule to prefer the
older one. After the node was started again on its folder, the best updates of periods 4 to 7
were the same bytes as before.

**Lodestar's light client** followed the node, and nothing else. `tools/lodestar_light.mjs`
took the start, the best updates and the latest updates from the node once a slot, from slot
528 for 100 slots into period 9. It took 327 updates and refused none. Its final header at
the end, at slot 616, was the block that Lighthouse had there.

**`debug/fork_choice` and `node/version`.** For the same 18 blocks, version 1 gave the same
slots, payload hashes and parents as all five clients. Nimbus and Prysm give a zero parent for
the oldest block. The justified and final epochs were those of Lighthouse and Lodestar, while
Nimbus, Prysm and Teku give the newer ones for 4 blocks. Version 2 gave all fields of all 60
nodes as Lodestar did, and the weights as all four. Lighthouse doesn't have version 2, and
Prysm's leaves out the payload votes. Validity was always `optimistic`, as the node had no
execution client. `node/version` v2 has the same fields as Lighthouse's.

**Time.** `speed light` applies saved blocks and then does what a node does for light
clients after each one. On a Mac with a build of Cargo:

| Network | Blocks | Applying a block, median | For light clients, median and range |
|---|---|---|---|
| Sepolia | 422 | 4,659 µs | 327 µs, from 280 to 432 µs |
| Hoodi, 1,737,025 validators | 402 | 40,756 µs | 629 µs, from 454 to 1,213 µs |

## How soon the Beacon API answers

On December 25, 2026, an answer of this node took 100 ms where other clients took 2 to 4. Since
v0.2.0, the chain's thread sleeps until something rings. It gave the head of an answer to the
client's connection, went to sleep, and gave the body only after the next ring or its next
moment. Now all of an answer goes out at once, and so do those to requests that came together, and a
client that waits for room is let in as soon as there is some.

100 requests to each of seven nodes in turns, on one machine on the public `hegota-devnet-0`, in JSON, with
a new connection for each, at 05:05 UTC. The middle one, and what 90 % stayed within, in ms:

| Node | Version | Newest block | Vote data | One validator |
|---|---|---|---|---|
| This one before, as in v0.2.0 | 101.8, 102.2 | 101.9, 102.3 | 101.9, 102.4 | 101.9, 102.3 |
| This one now | 2.0, 2.2 | 2.0, 2.2 | 2.1, 2.5 | 2.1, 2.5 |
| Nimbus 26.12.0 | 1.8, 2.3 | 2.1, 2.4 | 2.0, 2.6 | 2.1, 2.6 |
| Lighthouse 8.4.0-rc.2 | 2.1, 2.3 | 2.2, 2.6 | 2.7, 3.0 | 2.6, 3.0 |
| ethlambda 2.0.1 | 2.6, 3.0 | 2.8, 3.2 | 3.0, 3.4 | 3.5, 3.9 |
| Lodestar 2.0.0 | 2.8, 3.2 | 3.4, 3.8 | 3.1, 3.6 | 3.1, 3.8 |
| Teku 26.11.1 | 2.8, 3.4 | 3.2, 3.6 | 4.0, 4.8 | 3.4, 3.9 |

The slowest answer of this node took 120 ms, and Teku's slowest 51 ms. The chain's thread gives the
answers, so a request waits while that applies a block, which is probably why. The tests hadn't noticed, as their server looked for work every
millisecond. `tests/answers.rs` now has one that sleeps as the node does. All three of its tests, and
the one of the API over TLS, fail with the server as it was.

### While others ask for much

On December 27, 2026, seven clients followed Hoodi on one machine, and an eighth node was this client with the API of
v0.5.0. Hoodi has about 1.7 million validators. In v0.5.0, threads beside the chain's make the answers about
states. Now the API's clients have a thread of their own too (85ffb1d), which gives small answers by itself,
and the threads for states take the chain's committees along.

After 15 minutes at the head, a connection asked one node for its newest block and whether it is synced, with
a pause of 50 ms after each pair, for 90 seconds. The nodes had their turn one after another. Then the same was
done while two more connections asked again and again for all validators of the newest state, 833 MB of JSON,
then for the whole state, 248 MB of SSZ, and then for an epoch's committees, 10 MB of JSON. The times of the
first connection's answers are in ms, as the median and as what 99 of 100 stayed within:

| Node | Alone | While all validators are asked for | While the state is asked for | While committees are asked for |
|---|---|---|---|---|
| This node, v0.5.0 | 2 / 50 | 2 / 76 | 2 / 61 | 2 / 58 |
| **This node now** | **1 / 4** | **1 / 13** | **1 / 25** | **1 / 4** |
| ethlambda 2.0.1 | 2 / 6 | 2 / 34 | 2 / 27 | 2 / 8 |
| Grandine | 2 / 7 | 1 / 9 | 1 / 75 | 2 / 239 |
| Lighthouse | 3 / 27 | 2 / 49 | 3 / 51 | 2 / 18 |
| Teku | 4 / 8 | 2 / 27 | 2 / 6 | 2 / 5 |
| Lodestar | 4 / 25 | 2 answers in 90 s | 119 / 1,018 | 221 / 628 |
| Nimbus | 3 / 860 | 15,717 / 27,061 | 1,010 / 1,525 | 737 / 1,692 |

The large answers themselves, as the median in ms:

| Node | All validators | The state | Committees |
|---|---|---|---|
| This node, v0.5.0 | 5,151 | 770 | 686 |
| **This node now** | 5,300 | 777 | **80** |
| ethlambda 2.0.1 | 2,297 | 823 | 33 |
| Grandine | 5,681 | 612 | 289 |
| Lighthouse | 5,895 | 1,165 | 122 |
| Teku | 14,498 | 3,763 | 128 |
| Lodestar | Refused, status 500 | 199 | 403 |
| Nimbus | 15,941 | 1,029 | 757 |

- **What it changes:** a small answer no longer waits while the chain's thread applies a block.
- **Still behind then:** Grandine's small answers came sooner while all validators were asked for, and Teku's while the
  state was. ethlambda gave all validators and committees faster, and Lodestar and Grandine the state. Since then, this has
  changed, as [the next part](#large-answers-in-parts) says.
- **Before v0.5.0,** the chain's thread made all answers. While all validators were asked for, 99 of 100 small answers
  took up to 3,106 ms then, in a run of the same kind on the same day.
- **Only 90 seconds for each,** once, with at most eight new blocks in them. So a few ms more or less say little.

Tests of these threads are in `tests/reception.rs`, `tests/beside.rs` and `tests/answers.rs`.

#### Large answers in parts

On December 29, 2026, the same was measured once more, in the same way and with the same versions of the others, after large
answers were changed. One thread used to make each as a whole, and copied it to the thread that has the clients. Now an
answer is planned first, which gives its exact length. Then the thread that writes to the client's socket makes
it part by part, half a megabyte at most at a time. It takes them from a copy of the state, which shares its memory
with the node's own state and stays as it was when the node moves on.

The small answers, in ms, as the median and as what 99 of 100 stayed within:

| Node | Alone | While all validators are asked for | While the state is asked for | While committees are asked for |
|---|---|---|---|---|
| This node before | 1 / 4 | 1 / 28 | 1 / 25 | 1 / 4 |
| **This node now** | **1 / 3** | **1 / 5** | **1 / 5** | **1 / 4** |
| ethlambda 2.0.1 | 2 / 5 | 2 / 22 | 2 / 27 | 2 / 8 |
| Grandine | 1 / 4 | 1 / 7 | 1 / 65 | 2 / 232 |
| Lighthouse | 2 / 10 | 2 / 31 | 2 / 39 | 2 / 20 |
| Teku | 2 / 6 | 2 / 40 | 2 / 6 | 2 / 5 |
| Lodestar | 2 / 9 | 2 answers in 90 s | 116 / 1,098 | 205 / 523 |
| Nimbus | 3 / 603 | 16,222 / 16,850 | 1,011 / 5,345 | 810 / 3,206 |

The large ones, as the median in ms:

| Node | All validators | The state | Committees |
|---|---|---|---|
| This node before | 5,075 | 768 | 78 |
| **This node now** | **748** | **156** | **30** |
| ethlambda 2.0.1 | 2,433 | 810 | 33 |
| Grandine | 5,521 | 717 | 269 |
| Lighthouse | 5,712 | 1,158 | 124 |
| Teku | 12,082 | 3,921 | 125 |
| Lodestar | Refused, status 500 | 193 | 380 |
| Nimbus | 16,399 | 1,040 | 821 |

By itself, without other nodes on the machine, each build answered 1, 2 and 8 clients that asked again and again. The times
are in ms, as the mean of the medians of two runs. The memory is the most that the node took of its own, in MB:

| Clients | Validators, before | Now | The state, before | Now | Memory, before | Now |
|---|---|---|---|---|---|---|
| 1 | 3,023 | 634 | 565 | 138 | 1,640 | 836 |
| 2 | 4,744 | 653 | 769 | 142 | 1,812 | 837 |
| 8 | 17,720 | 971 | 3,102 | 257 | 1,809 | 845 |

- **Where the time went:** most of it into numbers, hex and SSZ that were written byte by byte. The rest went into
  zeroing new memory for hundreds of megabytes, into copying them, and into waiting, as one thread made everybody's answers.
- **Small answers** were also asked for by a process of its own, while 8 others asked one node for its state. 99 of 100 came
  within 1.8 ms, and within 34 ms before.
- **More cores at once:** 8 clients keep 7 cores busy, and 1.5 before. A quarter of the cores and at most four
  make parts at the same time. The others send what is made.
- **The same answers:** 34 kinds of requests about a state of Hoodi, such as all validators, some by index, key or status, and
  the state as SSZ and JSON, gave the same bytes and heads before and now. So did 2,640 requests about 120 states of the
  official tests, twelve for each fork from Phase 0 to Izar.
- **One state in each:** three large answers about the head were read so slowly that two slots went by meanwhile. Each
  was the same as what the node then gave at once for the root of that state, and not the same as the new head's.
- **Clients that don't read** hold no text any more, only the state, and all who ask for one state hold the same copy.
  A client that takes less than one part in half a minute is ended. Past a gigabyte of
  states and answers that wait, others get status 503.
- **Over TLS,** the thread that writes also seals each part, in the same turn. The table is below.
- **Mistakes on purpose:** the tests notice all 29. Two of them they notice only since there are tests for them:
  a list that ends exactly where a step does, and a request that is there already when a large answer ends.
- **What didn't help:** larger buffers in the socket, and parts of a megabyte. With parts of an eighth
  of a megabyte, it was slower.
- **Not measured:** machines with few cores, and clients on other machines.

Over TLS, the thread that has the clients made and sealed the parts at first, a quarter of a megabyte for each client before
the others had their turn. Now the thread that writes to a client does both, with the TLS session, which it has until all is
sent. Both builds ran beside each other on a node with a state of Hoodi (248 MB and 1.7 million validators, which are 832 MB
of JSON) and were asked by turns. The small answers each had a TLS connection of their own. Their times are in ms, as the
median and as what 99 of 100 stayed within, and those of the large ones are medians in seconds:

| Clients that ask for large answers | Small ones, before | Now | Large ones, before | Now |
|---|---|---|---|---|
| None | 4.3 / 5.7 | 4.3 / 5.5 | | |
| 1, for the state | 7.4 / 8.5 | 4.6 / 5.7 | 1.7 | 1.7 |
| 2 | 12.7 / 16.0 | 4.8 / 6.3 | 3.4 | 1.7 |
| 4 | 20.8 / 29.0 | 4.7 / 6.3 | 7.1 | 1.7 |
| 8 | 33.7 / 48.5 | 4.7 / 6.3 | 13.4 | 3.6 |
| 1, for all validators | 11.7 / 15.5 | 4.6 / 6.0 | 6.1 | 5.8 |
| 2 | 18.1 / 28.9 | 4.3 / 5.6 | 12.4 | 5.9 |
| 4 | 31.4 / 50.9 | 4.7 / 6.3 | 22.9 | 6.1 |
| 8 | 76.0 / 164.6 | 5.5 / 8.9 | 48.1 | 13.9 |

The machine has 32 cores, and other work gave it a load of 3 to 9 meanwhile. Two more rounds with more other work gave larger
times and about the same ratios. A single large answer takes as long as before, since one core seals about
150 MB in a second. The node took 0.8 GB of its own, and 0.9 before.

A client that reads slowly was ended as soon over TLS as without, and that was so before, too: 20 to 50 seconds after
it had slowed down to 0.5 to 8 KB in a second, also if it had read 32 KB in each second for five minutes. Of 12 mistakes put
into this on purpose, the tests notice all.

The tests are in `tests/parts.rs` of `beacon_api`, and in `tests/answers.rs`, `tests/states.rs`, `tests/turns.rs` and
`tests/secure.rs` of `beacon`.

### What a client of the events costs

`beacon node` makes an event only if a client [listens to its topic](../crates/beacon_api/README.md#events), and
only then runs the fast confirmation rule. On December 28, 2026, two nodes at a time followed Hoodi from one
machine, without validators and without an execution client. In each run, a client of one or both began to listen
at the head. CPU is in % of a core and memory in MB. A slot's start is what the chain's thread does at once
when a slot begins, outside the first slot of an epoch, as the median and what nine of ten stayed within, in ms.
Blocks came at the median of so many seconds into their slot.

| Run | Slots | A client listens to | Chain's thread | All | Memory | A slot's start | Blocks |
|---|---|---|---|---|---|---|---|
| 1 | 48 | Nothing | 21.1 | 69.7 | 1,523 | 19 / 24 | 0.93 |
| 1 | 48 | `fast_confirmation`, before | 21.1 | 59.6 | 1,550 | 110 / 135 | 0.94 |
| 2 | 74 | Nothing | 20.1 | 50.0 | 1,535 | 21 / 29 | 0.93 |
| 2 | 74 | All 23 other topics | 20.9 | 57.0 | 1,502 | 22 / 30 | 0.94 |
| 3 | 91 | `fast_confirmation`, before | 17.1 | 39.0 | 1,541 | 108 / 316 | 1.00 |
| 3 | 91 | **`fast_confirmation`, now** | **15.4** | **35.1** | **1,531** | **22 / 47** | **0.99** |

- **Events of messages cost little.** 110,000 of them went to the client of run 2 in 15 minutes, most of them votes.
  Equal nodes differ by about 3 points of CPU, so less than that says nothing here.
- **The rule kept the chain's thread too long**, though no block came later for it. It looked at each of 1.7
  million validators twice in each slot, and at the start of an epoch added up the same committees again for each
  of about 30 blocks.
- **Now it keeps what stays the same**, as [CLIENTS.md](CLIENTS.md#when-they-run-the-fast-confirmation-rule) says,
  and adds up each slot once.

What the rule alone took in run 3, in ms:

| Slot | Before | Now |
|---|---|---|
| First of an epoch, three times | 801, 1,025, 1,053 | 31, 60, 54 |
| Second | 349, 199, 184 | 13, 14, 14 |
| Third | 270, 291, 196 | 18, 25, 18 |
| 82 others: median, nine of ten, worst | 88, 299, 376 | 2.7, 32, 63 |

The long ones among the others follow the third slot, for as long as no block of the new epoch is confirmed. Until
then, the rule also asks how many of the epoch's voters are for its first block. In the worst one, the thread only
worked for 8 ms, and otherwise waited for a core. In both nodes the rule confirmed the same block in each of 105
slots, and all 1,686 official tests of it pass as before.

The rule also made a state for each new head for as long as it asked that. The node before had up to ten of them,
and the one now five at most, as those that votes are counted by are among them. They stayed for about 40 slots
after the client had left, until newer epochs were final. Now the rule only makes one if the head is from an
earlier epoch. What it keeps for itself goes with the next slot after the client has left.

## Validators

For seven epochs, `bin/validator` stood in for the validator clients of Lighthouse, Teku and
Prysm in a private network of six clients, with 384 of the 768 validators. In a quiet epoch, all
their votes, sync messages and blocks came into the chain. It was killed 74 times with
`kill -9`, and lost its nodes for a while. Nothing slashable was signed.
[Its README](../bin/validator/README.md#what-is-tested) has the numbers, and what went wrong.

### With Web3Signer and the key manager

On December 22, 2026, in a private network of [`devnet/signer.yaml`](../devnet/signer.yaml) with the
minimal preset, Gloas at epoch 2, and three nodes of Lighthouse and Teku with 32 validators each,
`bin/validator` stood in for the third node's validator client from the genesis on. 16 of its keys
were keystores of its own, and 16 were in Web3Signer 26.9.0. Until slot 297 it was built by Cargo
from earlier sources, which asked the signers on threads in the same way but through a generic
function that the proofs couldn't follow. From then on, it was the proved program, with the SHA-256
hash `c7d758153b2c99ba0c2a36155c150746a899aa369cf74742b9b9d250e4a9aaa3`. In percent of the due votes
and sync messages, and in blocks:

| Validators | Source | Target | Head | Sync | Blocks | Payloads | Payload committee |
|---|---|---|---|---|---|---|---|
| Ours, half in Web3Signer | 100 | 100 | 94.4 | 97.4 | 27 of 27 | 26 of 26 | 223 of 226 |
| Lighthouse's | 99.7 | 99.7 | 93.1 | 97.4 | 23 of 24 | 23 of 23 | 211 of 214 |
| Teku's | 100 | 100 | 93.8 | 94.8 | 27 of 29 | 27 of 27 | 214 of 216 |

Those are epochs 2 to 11. The blocks of keys in the signer came into the chain like the others, from
Gloas on with their payloads, and so did their payload votes. In epochs 18 to 35, after a restart,
all three had 100 percent of everything, ours with 42 of 42 blocks and 421 of 421 payload votes. So
had they in epochs 38 to 46 with the proved program: 26 of 26 blocks, 25 of 25 payloads and 217 of
217 payload votes.

- **Turns:** in 90 slots, the votes of the keys in the signer left 8 to 61 ms after those of the
  local keys, 18 in the median. Those left 82 ms after the head in the median.
- **A key moved** from Lighthouse's validator client to ours in slot 28, with the key managers of
  both: Lighthouse's `DELETE` took 8.6 seconds and ours took the key 79 ms later. Of four keys
  moved, three had all their votes in epochs 2 to 11. The fourth missed one, that of slot 28: after
  Lighthouse had stopped, before ours had the key.
- **The signer away:** Web3Signer was stopped for 20 slots, from slot 116. In epochs 14 to 16, the
  local keys had 100 percent of their votes and sync messages, 2 of 2 blocks and 25 of 25 payload
  votes. Those in the signer had 25 percent of their votes, 24 of their sync messages, 2 of 6 blocks
  and 7 of 26 payload votes. Docker gave the signer another port when it came back, so the program
  had to be started again with it. It found its 4 imported keystores again.
- **Slashings:** a [script](../tools/check_validators.py) that listened to the nodes heard nothing
  slashable, no validator was slashed, and the chain became final.

The two key managers got the same 26 requests. 15 answers had the same shape and status. Of the
others, 4 were error bodies, where Lighthouse adds `code` and `stacktraces` to the `message` that
the spec wants. Our command-line keys of the signer are `readonly`, which changes 2. A fee
recipient of zero is refused by ours and taken by Lighthouse. For graffiti that was never set,
Lighthouse answers 500 and ours the default. An unknown key gets `error` from Lighthouse and
`not_found` from ours, as the spec says, twice. Lighthouse also listed a key twice in an export when
the request named it twice, and ours took that.

The small tests of [its README](../bin/validator/README.md#what-is-tested) cover a signer that is slow
or gives wrong signatures, and kills while keys come and go.

### Distributed validators

On December 22, 2026, in a private network of [`devnet/distributed.yaml`](../devnet/distributed.yaml)
with the mainnet preset, Fulu from the start and Gloas at epoch 10, three Charon clusters of four
operators each had the 32 validators of a node each, as [NETWORKS.md](NETWORKS.md#distributed-validators)
describes. Charon was v2.0.0-rc7, which knows Gloas; v1.11.5, the newest stable one, knows only Fulu
and wasn't tried. In cluster c1, all four operators had `validator --distributed`, with Charon on two
of `beacon node`. In c2, ours was beside the validator clients of Lighthouse, Teku and Lodestar, with
Charon on their nodes. In c3, ours, ethlambda's, Lighthouse's and Teku's, with Charon on two of
`beacon node` and those of Teku and Lodestar. Four nodes kept their validators: Lighthouse, Teku and
Lodestar, and `beacon node` with `validator`. The execution clients were geth.

In percent of the due votes with the right target, and of sync messages, and in blocks:

| Validators | Epochs 1 to 3 | 4 and 5, one of four stopped | 6 and 7, two stopped | 8 and 9 | 10 to 12, Gloas | 13 and 14, one stopped | 15 and 16 |
|---|---|---|---|---|---|---|---|
| Lighthouse | 100, 96.9; 14 of 14 | 100, 96.8; 13 of 13 | 100, 99.6; 18 of 18 | 100, 98.4; 8 of 8 | 100, 100; 17 of 17 | 100, 100; 11 of 11 | 100, 98.8; 7 of 7 |
| Teku | 100, 100; 14 of 14 | 100, 100; 8 of 8 | 100, 97.8; 11 of 11 | 100, 98.4; 7 of 7 | 100, 100; 10 of 10 | 100, 100; 9 of 9 | 100, 98.4; 6 of 6 |
| Lodestar | 100, 95.8; 17 of 17 | 100, 96.8; 10 of 10 | 100, 91.3; 10 of 10 | 100, 95.3; 7 of 7 | 100, 100; 13 of 13 | 100, 100; 7 of 7 | 100, 98.5; 10 of 10 |
| Ours, on our node | 100, 84.4; 16 of 16 | 100, 82.5; 7 of 7 | 100, 82.6; 5 of 5 | 100, 87.5; 9 of 9 | 100, 100; 12 of 12 | 100, 100; 7 of 7 | 100, 100; 9 of 9 |
| **c1**: ours four times | 100, 79.5; 14 of 14 | 100, 81.0; 13 of 13 | **0, 4.4; 0 of 5** | 98.4, 84.4; 13 of 13 | 100, 100; 16 of 16 | 100, 100; 10 of 10 | 100, 98.4; 6 of 6 |
| **c2**: ours, Lighthouse, Teku, Lodestar | 100, 100; 7 of 7 | 100, 84.1; 4 of 5 | **4.7, 6.5; 0 of 8** | 96.9, 92.2; 8 of 8 | 100, 100; 18 of 18 | 100, 95.2; 7 of 8 | 100, 98.4; 14 of 14 |
| **c3**: ours, ethlambda, Lighthouse, Teku | 100, 96.6; 14 of 14 | 100, 84.1; 8 of 8 | **3.1, 6.5; 2 of 7** | 98.4, 92.2; 12 of 12 | 100, 100; 10 of 10 | 100, 100; 12 of 12 | 100, 100; 11 of 12 |

Votes with the right source were as many as with the right target. In epochs 10 to 12 of Gloas,
all blocks of the clusters had their payloads in the chain, and so had all their payload votes, 94 to
95 for each, as those of the other four. In epochs 13 and 14, c2 lost one block, and 7 of its 59
payload votes, since its Charon nodes didn't agree in time; its node, Lighthouse's, was behind then.
In epochs 15 and 16, with all operators back, the clusters' blocks all had their payloads, and the
clusters had all their payload votes, 57 to 61 each. c3 lost the block of slot 527: Charon couldn't
share the payload among its nodes in time, and so gave our client the block without it, which
our client doesn't take. In Gloas, the first operator's client of each cluster, ours, asked its
Charon node for 122 proposals, and got the block without its payload that once.

- **One of four stopped:** operator 3 of each cluster, with its Charon node and its validator client:
  ours in c1, Lodestar's in c2, Teku's in c3. The other three went on, as they should. One block of c2
  was lost because Charon's operators didn't agree on it in time.
- **Two of four stopped:** the clusters signed nothing more after it. What they had in epochs 6
  and 7 was signed in its first two slots, before the second stop, and so was c3's block of slot 194, in
  the 3.7 seconds between the start of that slot and the second stop in c3.
  The chain didn't justify those epochs, since three of seven nodes' validators were gone.
- **Back:** at the start of epoch 8, the two came back. In epochs 8 and 9, the clusters missed 1
  or 2 of their 64 votes. In c2, Charon called Teku's and Lodestar's operators absent from the
  aggregations of epoch 8, which hadn't parts enough: it broadcast aggregates in 1 slot of epoch 8,
  and in 21 of epoch 9. Why those two gave no parts wasn't found.
- **Aggregates:** Charon broadcast aggregates of each cluster in 62 to 67 slots of the three epochs
  1 to 3 in Fulu, and as many of the epochs 10 to 12 in Gloas, and in 39 to 47 of epochs 4 and 5,
  with one operator stopped. From
  epoch 9 on, whose logs were kept, our clients took combined proofs in each epoch, for 29 to 32 of
  the 32 validators, the rest of an epoch included. The committees
  had about 7 members, so every proof chooses its validator, and the network can't show that the
  combined proof chose otherwise than a partial one would have. The small tests show that.
- **Sync committee contributions** need the combined proofs of three operators. In c2, with Lodestar
  stopped, the third was Teku's, which sends its part only when contributions are due. Then c2 made 7
  broadcasts of contributions in epochs 4 and 5, against 191 to 356 of the clusters in two epochs
  otherwise. Ours gave up at that moment, and now waits until the end of the slot, as Teku does. With
  that, in epochs 13 and 14, it got the combined proofs in 61 of 64 slots, but Charon mostly couldn't
  give it the contributions in the rest of the slot. It handed some in, in 9 slots, and Charon made 4
  broadcasts, against 229 and 234 of c1 and c3.
- **Slashings:** a [script](../tools/check_validators.py) that listened to all seven nodes to
  epoch 18, heard votes of 224 validators for 3,900 targets and blocks of 563 slots. It heard
  nothing slashable and no two blocks of a slot, and no validator was slashed. The chain was final again up to epoch 16.

What Charon needed of `beacon node` and didn't get, it said in its log: bodies of requests in chunks,
which the node refused with 501, and a block that it handed in after the node had heard it by gossip,
which the node refused with 400. Both are fixed, and have tests. The second fix came after this run.
Charon also hands a node votes for blocks that only another operator's node knows yet; our node refuses
those with 400 while it lacks the block, and the votes come into the chain through the other nodes.

The machine was shared and overloaded, with loads of 216 to 231 on 32 processors, mostly from proofs
being checked. Our node 4 then often logged that it was late, and its validators and c1, on our
nodes, have fewer head votes and sync messages in Fulu than the others. Until slot 1 of epoch 9, our
validator clients in the clusters were the program before the change for sync committees; then
they were replaced by the program with it. The nodes were the program before the change for
blocks, which came after the run.
In the small tests, made-up middleware combines real shares of BLS keys, three of four, and answers
well, late, wrongly or not at all. [The README of `bin/validator`](../bin/validator/README.md#distributed-validators)
says what the program does differently with `--distributed`.

### On our own node

On December 21, 2026, three of `beacon node` served 32 validators each, beside nightly builds of
five other clients with as many, as [NETWORKS.md](NETWORKS.md#with-validators) describes. The
validator clients were our own, Lighthouse's and Teku's. The network used the minimal preset, and
Fulu from the start. In percent of the due votes (right source and target) and sync messages, and
in blocks:

| Validators | Epochs 2 to 6 | 7 and 8, the first node killed | 9 | 10, the second without its execution client | 11 to 13 |
|---|---|---|---|---|---|
| Ours, on our node | 100, 100; 5 of 5 | **25, 30; 0 of 4** | 100, 100; 1 of 1 | 100, 100; 3 of 3 | 100, 100; 2 of 2 |
| Lighthouse's, on our node | 100, 100; 2 of 2 | 100, 100; 1 of 1 | 100, 100; 2 of 2 | **34, 25; 0 of 0** | 100, 100; 0 of 0 |
| Teku's, on our node | 100, 100; 2 of 2 | 100, 100; 2 of 2 | 100, 100; 1 of 1 | 100, 100; 1 of 1 | 100, 100; 6 of 6 |
| The five other clients | 100, 100; 31 of 31 | 100, 100; 9 of 9 | 100, 100; 4 of 4 | 100, 100; 4 of 4 | 100, 100; 16 of 16 |

- **Votes for the right head** were at 100 percent too, except in the epochs with a loss. In epochs
  7 and 8, they were at 70 to 81 percent for all nodes that ran.
- **Killed:** the node was off for a minute, which is ten slots. Three of the four blocks were due
  in that time. The fourth was due as the node came back, and nobody had told it yet who gets the
  fees. Our validator client now says that before it asks for a block.
- **Without an execution client** for a minute, a later version of the node went on. It answered
  644 requests, none of which failed, in 11 milliseconds in the median and 129 at most, and said
  that its client is away. In a run where a node of Lighthouse lost its geth at the same moment,
  ours was at the newest block again 5 seconds after the client came back, and Lighthouse's
  about 26.
- **A wrong answer:** in one of those runs, geth had lost its state when it was killed, and then
  called good blocks invalid. The node believed it and stayed behind.
- **Slashings:** a [script](../tools/check_validators.py) that listened to the nodes heard nothing
  slashable. No validator was slashed, and the chain went on
  becoming final.

**Forks:** the same nodes also went from Electra to Fulu at epoch 1, and allowed more blobs at epochs 3
and 5. From epoch 1 to 7, the validators on this node had 100 percent of all votes and sync
messages in the chain and missed no block, as had those of the other clients.

The first run of that network found two mistakes, which are fixed and have tests now. Both
mattered only until a new chain had its first block:

- Votes named the genesis block as justified, where the rules want zeros. No block could take them.
- The execution client was asked to build on a payload with the hash zero, and built none.

After that, only votes of slot 0 were missing through this node: six that Teku's validator client
never sent, and two of Lighthouse's. Lighthouse's own node lacked three of that slot. Nimbus's
validators only began in epoch 1.

**Gloas:** with the fork at epoch 2, on the same kind of network, all 9 blocks of epochs 3 to 6 that
were due from the validators on this node were in the chain, with their payloads, and so were all of
their votes and sync messages, and what the payload committee said: 100 percent, as for the five other
clients. In
other runs, the payloads that the node gave out were the same bytes as those of six clients, in 44 of
44 cases, also with Gloas from the genesis on.

**Public networks:** without validators or an execution client, the node joined Sepolia and Hoodi, which
are in Gloas, and once it had caught up, had the same head as a public node there each time that both
answered, for less than an hour. Hoodi has 1.7 million validators.

The machine was shared. Not tried: the mainnet preset with validators on this
node, and more than 32 validators for each node.

### Custody of validators

On December 22, 2026, the network of [NETWORKS.md](NETWORKS.md#custody-of-validators) ran with
three of `beacon node`, none of them a supernode, each with 32 validators, which have 1024 ETH.
Gloas began at epoch 3. The machine was shared and overloaded: Lodestar and Prysm fell behind,
the chain stopped becoming final after epoch 7, and many slots had no block.

- **The count:** each of our nodes began with 8 custody groups. As soon as its validators had
  been heard of, it logged that it keeps 32, and its record and metadata said 32, whether it
  served our own validator client, Lighthouse's or Teku's. Lighthouse had 32 in the metadata of
  all three, and the earliest slots 11, 12 and 14 in their status.
- **The subnets:** for the two nodes that had connected to Lighthouse after the fork, Lighthouse
  listed exactly the 32 column subnets that their records name. For the third, it listed none,
  as for Lodestar, because Lighthouse forgets a subnet when a peer leaves the old fork's topic
  (see [NETWORKS.md](NETWORKS.md#custody-of-validators)).
- **The columns:** from slot 24 to the head, the three nodes had columns for 80, 69 and 90
  blocks, each time exactly the 32 that their records name. 9, 13 and 9 blocks had no blobs.
- **A restart:** one node was stopped and started. It kept 32 groups, from `custody.txt`, and
  said so. Its status then named slot 109 as the earliest. That was a mistake, which is fixed and
  has a test: the beginning of its folder still had the columns of 8 groups.
- **EIP-8070:** from Gloas on, geth and reth were told the columns in each
  `engine_forkchoiceUpdatedV4`. Neither refused a call, and 74 to 88 payloads were valid on each
  of our nodes.

**Searches by subnet on Hoodi:** on December 22, 2026, main (before) and this branch (after)
joined Hoodi at the same time on the same machine, without validators, from the same final state
and with an address that nobody could dial, for two hours. Each minute,
`check_custody.py subnets` read the number of peers in each subnet. The after node began a minute
later. Minutes from the first sample until no subnet had fewer than 3 peers:

| Subnets | Before | After |
|---|---|---|
| 64 for votes | 11 | 5 |
| 4 for sync messages | 8 | 4 |
| 128 for columns | 4 | 1 |

In the medians of 20 minutes, with the smallest number of peers in a subnet, then the median:

| Subnets | | 0 to 20 | 20 to 40 | 40 to 60 | 60 to 120 |
|---|---|---|---|---|---|
| Votes | before | 1.5, 4 | 4, 7 | 7, 10 | 5 to 7, 9 to 10 |
| | after | 3, 5 | 6, 10 | 5, 9 | 7 to 8, 10 to 11 |
| Sync messages | before | 2.5, 4 | 7, 9 | 9, 11 | 7 to 8, 10 to 11 |
| | after | 5, 8 | 11, 13 | 11, 12 | 11 to 12, 12 |
| Columns | before | 12, 13 | 27.5, 30 | 36, 39.5 | 35 to 38, 37 to 40 |
| | after | 21.5, 24 | 32, 35 | 35, 39 | 35 to 37, 39 to 40 |

So the searches help most in the first half hour. After that, Hoodi has enough nodes that random
lookups find them as well. Each node had a subnet for votes with fewer than 3 peers again in 4 of
about 110 later samples. Sepolia wasn't measured.

### Late blocks

On December 22, 2026, blocks were made to come late in the same kind of network, with Fulu from
the start and Gloas from epoch 14 on. In 49 slots, the validator client of another client's
proposer was paused until the votes were due. Teku's and Nimbus's blocks came in time anyway, so
32 blocks were late. One of them had to stay, since its votes were the first to justify an epoch,
and Lodestar kept it. The slot after each of the others was due to:

| Next proposer | Before Gloas | From Gloas on |
|---|---|---|
| Our node, with our validator client or those of Lighthouse and Teku | 3 of 3 replaced | 4 of 4 |
| Lighthouse | 2 of 2 | 3 of 3 |
| Teku | 1 of 1 | 4 of 4 |
| Lodestar | 3 of 3 | 3 of 3 |
| Prysm | 3 of 3 | 2 of 2 |
| Nimbus | 0 of 1 | 0 of 2 |

- **The 17 blocks that came in time** were all kept.
- **In ten more epochs of Gloas,** 11 blocks were late. Five were replaced, by Lighthouse,
  Teku, Lodestar and Prysm. Four had to stay for the same reason, and did, one of them before a
  slot of ours. Nimbus kept the other two.
- **Execution clients:** ours were geth and Reth. Each built on the older payload.
- **The chain** went on becoming final, and all of our 24 blocks and payloads in epochs 15 to 22
  are in it.

[NETWORKS.md](NETWORKS.md#late-blocks) says how to repeat this. The rule itself is also in the
official tests, as `get_proposer_head`. When to keep a late block from the execution client is not,
so that has only tests of our own.

### Voluntary exits

`validator exit` and the key manager's `POST /eth/v1/validator/{pubkey}/voluntary_exit` were tested
in three ways.

- **Small tests,** in `cargo test --release -p validator_core -p validator`. Each reason to refuse
  has one: a node that is syncing, optimistic, without its execution client or of another network
  or settings, and a validator that is unknown, not active yet, too young, slashed, leaving, or
  waiting for a partial withdrawal, and an exit for later without `--presign`. Exits signed as the
  command signs them are taken by the state transition before Deneb and in Deneb, Electra, Fulu,
  Gloas and Heze. The program itself exited validators through a made-up node, with keystores and
  a made-up remote signer, and wanting the phrase. Its key manager signed for local and remote keys
  and refused what it should.
- **The specs' vectors.** For every case of `operations/voluntary_exit` in the consensus tests
  v1.7.0, from Phase 0 to Heze, with both presets, the exit was signed again with the case's key, as
  the command signs it. All 118 valid exits came out the same, byte for byte, and all 90 that are
  invalid for their version or signature came out otherwise:

  ```sh
  EXIT_VECTORS=../vectors/consensus/tests cargo test --release -p validator_core --test exit_vectors -- --nocapture
  ```

- **A private network** of [`devnet/exits.yaml`](../devnet/exits.yaml), on December 22, 2026, with
  the minimal preset, `SHARD_COMMITTEE_PERIOD` of 1, Gloas from epoch 4 and Heze from epoch 8. It had
  Lighthouse's and Teku's nodes and validator clients, two of our nodes, our validator client, and
  Web3Signer 26.9.0 beside them. Our programs were built with proofs: `beacon` was the one named
  above, and `validator` had the SHA-256 hash `26a54cdc24a1e45bb7cd6993d763e6a06efa5c7dee940b8675a15cfe960f60ed`.
  For the last test, one node got the `beacon` with the change to `crates/gossip` below,
  `3d1ad3e56a8a311a043118d119cb41e7954654edcb114c2b62fdea88d9959d1f`.

In epoch 0, our command refused, since the validators had to be active for an epoch first. Then 16
validators left:

| Fork | What signed | Through the node of | Validators |
|---|---|---|---|
| Fulu | Our command, keystores | Ours, Lighthouse | 64, 65 |
| Fulu | Lighthouse's `account validator exit` | Ours | 0 |
| Gloas | Our command, a keystore and a Web3Signer key | Teku, ours | 66, 96 |
| Gloas | Teku's `voluntary-exit`, a keystore and a Web3Signer key | Ours, ours | 34, 98 |
| Heze | Our command, with two keystores and a Web3Signer key at once | Ours | 67, 68, 97 |
| Heze | Our command, `--no-confirmation` | Lighthouse | 72 |
| Heze | Lighthouse's and Teku's commands | Ours | 1, 35 |
| Heze | Our key manager | Teku | 71 |
| Heze | Our command with `--presign` in Gloas, for epoch 10, sent in epoch 10 | Teku, ours | 7 |
| Heze | Our command with `--presign` | Ours | 73 |

- **Signatures.** For the same keys and epochs (2, 5, 10 and 1000), our `--presign` gave the same
  signed exits as the key managers of Lighthouse, Teku and our validator client, 32 of 32, and the
  same through Web3Signer as with the keystore, 8 of 8. The specs' vectors cover the forks before
  Deneb, which the network didn't have.
- **When.** Our command and Lighthouse's said the same epochs for leaving and for withdrawal: 6 and
  14 for exits sent in epoch 1, and 13 and 21 for exits sent in epoch 8.
- **Blocks.** Each exit was in a block of the epoch in which it was sent. Our nodes passed on what they were sent:
  validator 0's exit came only to ours, and a block of Lighthouse's node took it. Blocks of our
  node took the exits of 34 and 98, 7, and 73.
- **Refused** by our node, as by Lighthouse's: an exit for epoch 10 in epoch 4, one with another
  key's signature, one for another validator, and one for a validator that nobody knows. To an exit
  of validator 0 after a block had its exit, our node first answered 200, since it had seen one
  before. It neither kept it nor passed it on, but Lighthouse and Teku answer 400. Since the change
  in `crates/gossip`, our node refuses it too ("a validator is leaving already"), which a node with
  the new program showed for validator 73.
- **The state.** In epoch 11, all four nodes had the same final state and the same head, and the
  same status, balance and epochs for 30 validators, those that left and others.

- **Withdrawals.** In epoch 23, the final state of slot 168 and the head had the same roots at all
  four nodes. Each of the 15 validators whose withdrawable epoch had come (14, 17, 21 or 23) had been
  paid out at the head, and 14 of them had a balance of 0. Validator 35 had 29,580 gwei again. The
  four nodes had the same balances and epochs for all 31 validators that were compared. Only the Beacon API's names differed, for two validators that had just been
  paid out: ours says `withdrawal_done` once the balance is 0, while Lighthouse and Teku go by the
  effective balance, which is lowered only at the epoch's end.

[NETWORKS.md](NETWORKS.md#voluntary-exits) says how to repeat this. Not tried: `validator exit`
against Prysm's, Nimbus's, Lodestar's or Grandine's nodes, Prysm's, Nimbus's and Lodestar's exit
commands, ethdo, and forks before Electra in a network.

## Slasher

`beacon node --slasher` was tested in two ways, and what it costs was measured.

- **Small tests,** in `cargo test --release -p slasher` and `cargo test --release -p beacon slashing`.
  Each history has 24 validators, with random sizes of the files (1 to 32 validators, 1 to 4 epochs,
  and 1 to 16 epochs in all), and it starts at genesis, a little later, or where the files' rounds
  start over. Its votes come up to three epochs late or one early, some with their validators out of
  order, and some with sources from 12 epochs back to one after the target or for other blocks.
  Some epochs are skipped, also by more than the window, and some proposers sign two headers for one
  slot. Every slashing that the slasher makes has to be made of two votes or two headers that were
  given, and they have to be slashable by the state transition's rules.
  - In 300 histories of 30 epochs, it found the same validators as a slow checker that compares
    every vote that it was given with every other one.
  - In 300 more, it was started again from its files at random steps, and found the same.
  - In 40 histories, the disk failed at each of its writes, one at a time: 22,437 crashes. After
    each, the slasher started again from what was on the disk. It accused nobody that the slow
    checker didn't, and it found all that the slow checker finds in the votes that were written.
  - In 100 histories, bytes of its files were changed at random, and some files of cells were made
    up with the right checksums. It missed some, but accused nobody falsely.
  - Files of another setup are refused, as `beacon node` refuses them with a message.
  - The thread of `beacon node` found a double vote, kept it over a restart, and found a surrounding
    vote after it.
- **A private network** of [`devnet/slasher.yaml`](../devnet/slasher.yaml), on December 22, 2026,
  at Fulu with the minimal preset: nodes of Lighthouse (two), Teku and ours (two), with eth-rattle,
  reth and geth, and 160 validators. Only our third node had `--slasher`. The fifth node's validator
  client was stopped, and `tools/check_slasher.py` signed with its keys, through `tests/conflicts`.
  The second message of each pair was sent only to the slasher's node.

  | What was signed, in the order in which the slasher got it | Validator | In the block of slot, by |
  |---|---|---|
  | Two votes from epoch 3 to 4, for other blocks | 128 | 39, Teku |
  | A vote from 3 to 4, and then one from 2 to 5 that surrounds it | 129 | 44, Lighthouse |
  | A vote from 2 to 5, and then one from 3 to 4 that it surrounds | 130 | 42, Teku |
  | Two blocks for slot 80 | 158 | 83, Teku |

  The slasher's node logged each, such as "The slasher found two blocks of proposer 158 for slot 80",
  put the slashing into its pool and sent it to the other nodes. All five nodes then had the four
  validators slashed. Its metrics counted one of each kind, 2,664 votes and 255 blocks looked at,
  and 467 votes kept. That network ran a build without proofs, of the sources before the last
  changes to the slasher's loops.

  A second network of the same file ran the programs built with proofs, with the `beacon` whose
  SHA-256 hash is `780cd459c3e5d054249985c31fda25edfae42b185fe8edd911f0688cd9298565`. Its slasher
  found validators 128, 129 and 130 the same way, and two blocks of 156 for slot 50, and all five
  nodes had them slashed. Blocks of our fourth node, which has no slasher, took the three attester
  slashings, and one of Lighthouse's the proposer slashing. The second block came to the slasher's
  node after the first one had come by gossip, so its Beacon API refused it ("a proposer has made
  another block"), but the slasher had its header. Then that node was killed with SIGKILL six
  times, 11 to 42 seconds apart, and started again with its files. It found nothing more, and so
  accused nobody falsely. After that, the script signed the same for validators 131, 132 and 133
  and for 142's blocks of slot 147. The slasher found all four, and all five nodes had the eight
  validators slashed. Our nodes' blocks took all four slashings.
- **What it costs,** in the first network, where our third and fourth nodes are alike but for
  `--slasher`. Their containers' cgroups were read every 30 seconds for 52 minutes, from epoch 17
  to 81, after the slashings:

  | | With the slasher | Without |
  |---|---|---|
  | CPU time | 371.8 s, 12.0% of a core | 365.4 s, 11.8% of a core |
  | Anonymous memory, median and most | 13.6 and 14.1 MiB | 12.7 and 12.9 MiB |
  | Data on disk at the end | 4,344 KiB | 2,780 KiB |

  The slasher used 1.8% more CPU and about 1 MiB more memory, and its folder grew from 368 to
  1,564 KiB, by about 18 KiB an epoch, with 160 validators. Its cells would take at most 5 MiB at
  that size, and the votes are kept for the whole window of 4096 epochs. The execution clients
  weren't measured.

The slasher also found all of these in a network [at Gloas and at Heze](#with-a-slasher-an-archive-and-builders).
[NETWORKS.md](NETWORKS.md#slashings) says how to repeat this. Not tried: a slasher with as many
validators as mainnet's, whose cells take 8 bytes for each validator and epoch (32 GiB for a million
validators and 4096 epochs), and other clients' slashers beside ours.

## Builders

On December 22, 2026, two of `beacon node` took part in a private network beside Lighthouse
and Teku, with ethereum-package's builder (rbuilder), relay (mev-boost-relay) and an MEV-Boost
in front of each node, as [NETWORKS.md](NETWORKS.md#with-a-builder) describes. One node served
our validator client, and the other Lighthouse's, with 32 validators each. The network used the
mainnet preset, with Electra from the genesis and Fulu from epoch 3. The builder had a subsidy, so
that each of its bids was worth more than the node's own payload.

| Validators | Asked for a bid | Got one | Blocks with the builder's payload | In the chain |
|---|---|---|---|---|
| Ours, on our node | 30 | 10 | 6 in Electra, 4 in Fulu | 10 of 10 |
| Lighthouse's, on our node | 33 | 10 | 4 in Electra, 6 in Fulu | 10 of 10 |

- **Each bid that came was taken**, and each such block was in Lighthouse's chain with the
  builder's payload, the hash of which the node had logged. In Electra the node got the payload
  back from the relay and published the block, 1.25 to 1.94 seconds into the slot. In Fulu the
  relay published it.
- **No bid** came for the other asks, and the node made the block with its own payload. In the
  relay's log of a first run, most asks came 5 to 14 ms into the slot, ours among them, and
  mostly found no bid yet. Lighthouse's own node asked about 80 ms in.
- **The relay stopped** at slot 129, killed with exit code 137, while the builder sent it bids
  of 2.6 MB several times a second. From then on MEV-Boost said that no relay was there, and the nodes asked for
  no bids and made all blocks with their own payloads.
- **In epochs 1 to 3**, the validators of all four kinds had 100 percent of their votes and sync
  messages in the chain, and all their 96 blocks. The chain was final at epoch 3. None of our
  validators' blocks was missed, and no blinded block was signed without being published.
- **The first run** found a mistake: our validator client had signed its registrations before
  the genesis, and the relay refuses those. It now never gives a time before the genesis.
  ethereum-package's made-up builder couldn't read the configuration of today's clients, in both of
  its images, so the runs used rbuilder.

The tests do the rest, with a made-up builder and execution client over HTTP:

- **A node of Electra** asks a builder that answers late, signs with a wrong key, builds on
  another payload, bids too little, has no bid, or doesn't give the payload back. In each case but
  the last it makes the block with its own payload, the late answer in less than 1.2 seconds.
  With a good bid it makes a blinded block, which the builder unblinds, and the node publishes the
  block and has it as its head. Once a blinded block is signed whose payload the builder doesn't
  give, the node refuses another block for the slot. A validator that hasn't registered gets no
  bid asked for, and a wrong registration is refused.
- **`crates/builder`** has ten tests: bids of all kinds, the boost factor, amounts of wei, the
  gas limit, the circuit breaker, the registrations, the addresses of relays and their answers.
- **A blinded block** has the same root as the full one, and the same state after it.
- **From Gloas on**, a block with a builder's bid comes through the whole state transition, and
  the builder owes the proposer what it bid. Wrong bids make no such block. A node whose state
  has no such builder makes the block with its own payload. The pool keeps the highest bid for a
  slot and parent. The validator client tells its node what its validators want of builders, once
  for each of their blocks, and signs a block with a bid only if it is the right one and pays the
  validator's address.
- **Builders that the validators name**, from Gloas on: `crates/builder` reads their addresses
  as the builder specs have them, with the specs' table of auth data and their examples of
  requests in JSON and SSZ, writes IPv6 as RFC 5952 does, and tells addresses of the internet
  from the others. Made-up builders over HTTP take preferences, refuse them, say nothing, answer a
  byte at a time, send garbage or 100 MB, hang up, or answer too late. All are asked at once, and
  each that doesn't take them in two seconds fails alone, in less than 3.5 seconds in all. A
  builder on this machine isn't reached without `--allow-private-builder-urls`. Through the
  Beacon API of a node in Gloas, entries for a slot that is over, of a key that isn't the
  proposer's, of a slot whose proposer isn't known yet and with a wrong address fail, and the
  builder gets the others. `validator_core` reads `builder_definitions.yml`, refuses what is
  wrong in it, and signs for a remote signer as Lighthouse and ethlambda do.
- **Bids of the builders that the validators name**, from Gloas on: a proposer names 25
  made-up builders over HTTP. Their bids are signed by another key, or are for another slot,
  parent block or payload, have the wrong randomness, fee recipient or gas limit, build on their
  own payload, are of a builder that isn't known, can't pay or isn't of the keys that the
  proposer named, are less than the entry's least bid or for another fork, or count for nothing
  with a boost factor of 0. Others have no bid, refuse, say nothing, answer a byte at a time,
  send garbage or 100 MB, hang up, or answer too late. Each of these would pay more than an honest
  one, whose bid goes into the block, with `Eth-Builder-Url`, and comes through the whole state
  transition. One whose payment outside the chain counts only up to the entry's cap loses to it.
  The Beacon API answers in less than 0.9 seconds, though some builders never do. Without the
  honest one, the next block has the node's own payload. A builder named twice is asked once,
  and entries with a wrong address or slot aren't asked. Once the block is published with
  `Eth-Builder-Url`, the builder gets it in SSZ, and also without the header, from the node that
  asked it, but not with a wrong address or with the node's own payload. Through the Beacon API,
  a block of Gloas goes to the builder that the header names, but not before Gloas, not if the
  node had it, and not with two such headers. The validator client names the builder again when
  it publishes a block with a bid. If a node's block takes a bid that pays somebody else, the
  validator client doesn't sign it, asks again without builders, and publishes the block with the
  node's own payload in the same slot. The same holds before Gloas for a wrong blinded block.

On December 22, 2026, [`bids.yaml`](../devnet/bids.yaml) ran as
[NETWORKS.md](NETWORKS.md#with-a-builder) says, once as it is and once with Gloas from the genesis,
`builder_count: 1` and Heze from epoch 8. Our node and validator client had 64 validators, and Lighthouse, Teku and
Lodestar 32 each. buildoor (`main-19987e3`) was the honest builder, beside the made-up ones of
[`hostile_builder.sh`](../devnet/hostile_builder.sh). The image had the proved programs of commit
31e03d5. In slots 1 to 110 of each network, all four nodes had the same block in each slot, and
each block's payload is in the chain, but perhaps the last one's, which the check can't see.

| Gloas from | Blocks in Gloas | With buildoor's payload | Blocks in Heze | Empty slots | Final |
|---|---|---|---|---|---|
| Epoch 1 (slot 8), Heze from slot 80 | 72 of 72 | 17 | 31 of 31 | Slot 1 | Epoch 12, at slot 116 |
| The genesis, Heze from slot 64 | 62 of 63 | 11 | 47 of 47 | Slot 1 | Epoch 12, at slot 117 |

- **buildoor** bid only when our node asked it, and each of its 17 and 11 bids went into a block.
  Each such block also went to buildoor, which took it. Its other answers had no bid: before its
  deposit was active (19 and 14 times), or without a payload for the parent that was asked (24
  and 29). It took the proposers' preferences 63 and 58 times.
- **The made-up builders:** at each of the 60 and 56 proposals from Gloas on, the node refused
  the bid with the wrong randomness, the answer that came too late, the one that never came, and
  the name that no machine has. Our validators proposed in each slot that was theirs but slot 1 of
  both networks, where the node had no payload of eth-rattle in time. In the first network, slot 1
  is before Gloas, when no builder is asked. From Gloas on, their blocks were out after 543 and
  544 ms on average and at most 600 ms, since the node waits up to 500 ms for builders. Before
  Gloas, after 214 ms.
- **Heze:** buildoor built no payload from the first slot of Heze on. Reth doesn't know its call
  of `engine_forkchoiceUpdated` (-32601), and it can't read Lighthouse's state of Heze.
- **Found:** before the first block of an epoch, the node refused preferences for the next epoch
  as of proposers that aren't known yet. Commit 31e03d5 fixed it, with a test.
- **Earlier runs:** each network ran twice before with Cargo builds, the first time without
  31e03d5. In both runs with Gloas from epoch 1, Teku lost its peers and stopped, at slot 8 and at
  slot 4, so its 32 validators missed their slots. In the second, it refused its peers for their
  score and never handed the block of slot 5 to Besu. Why wasn't found. There, the circuit breaker
  refused three of buildoor's bids, since the chain hadn't been final for too long.
- **Not tested:** a real builder that bids by gossip in Gloas, since only buildoor does, bids in
  Heze, since buildoor makes no payloads there, a builder's payload with blobs before Fulu, which
  the node refuses, and v1 of handing in a blinded block in Fulu.

## Hegota

Heze and Bogota together, on December 22, 2026 (UTC), in three networks. [NETWORKS.md](NETWORKS.md#hegota)
says how to start the first two.

| Network | Consensus clients | Execution clients | Slots | Result |
|---|---|---|---|---|
| [`hegota.yaml`](../devnet/hegota.yaml), rules of `hegota-devnet-1` | Four of this node, with our validator client | Four of eth-rattle | 1 to 272, Heze from 32 | A block in every slot, all payloads used, the same block at all four nodes |
| [`hegota-clients.yaml`](../devnet/hegota-clients.yaml), the same rules | ethlambda, Lighthouse, Teku, Lodestar, Prysm, Nimbus, and four of this node | ethrex, eth-rattle, Besu, Reth, Nethermind | 1 to 169, Heze from 32 | A block in every slot, the same one at all ten nodes, and all payloads used but one |
| The public `hegota-devnet-0`, rules of v1.7.0-beta.6 | This node, without validators | eth-rattle | 56,579 to 56,802, all in Heze | The public node's head, or the one of a slot or two before |
| The same, for four hours | Two of this node, without validators | Two of eth-rattle | 60,064 to 61,376 and 60,345 to 61,312, all in Heze | The public node's head, or the one of a slot before |

- **Validators:** in epochs 5 to 19 of the second network, those of all ten nodes were at 100 percent
  for source, target, head and sync messages, and all of their 120 blocks are in the chain. Two of our
  nodes had our validator client, one had Lighthouse's and one had Teku's.
- **The payload that wasn't used** was ethlambda's in slot 5, before Heze. Its log says that it published
  the block without it.
- **Transactions:** 27,349 and 3,291 blobs in the first network, and 20,320 and 2,154 in the second.
- **The public devnet:** in 204 comparisons over 44 minutes, the heads were the same in 177. In 22, ours was
  one slot older, and in 5 two slots. eth-rattle's answers left no payload unchecked.
- **The four hours:** one node started from the public node's final state, and one again from its own
  folder. A script compared their heads with the public node's about every 13 seconds. Of 1,130
  comparisons for the first, 1,094 were the same, and in 36 ours was one slot older. Of 948 for the
  second, those were 923 and 24, and once it was still 30 slots behind, right after its start.
- **Their costs:** the first took 28 percent of a CPU core on average, with 60,064 slots of older blocks
  that it fetched in the first 80 minutes, and at most 234 MB of memory. The second took 13 percent and
  278 MB.
- **Slow answers:** while the first fetched older blocks, 11 of its answers to the script took more than
  a second, and the longest 8.2 seconds. The second, on the same machine, had one, of 1.1 seconds.
  Older blocks are saved in groups on the thread of the chain, and each file is synced to the disk.
  Files written in the same way took 0.24 seconds for 32 blocks on the quiet disk, and 11 seconds
  beside four other writers. That is most likely the cause, and it isn't fixed yet.
- **Two faults in restarts** came up there, both fixed, with a test for each. If the first slot of the
  epoch of the saved state was empty, the node refused all later blocks after a restart. And the sync
  committees that it had saved for light clients couldn't be read any more. With the fixes, the node
  that stood still went on from the same folder.
- **Builds:** the second network ran the programs with proofs of commit 0e556d1. The first ran a
  Cargo build of nearly the same code, and the third one with
  [`heze-beta6.patch`](../devnet/heze-beta6.patch). Neither of those two has proofs. The programs of
  the four hours have proofs: those of 4da2ee5 and e61002d, each with that patch.

What wasn't tried on a live network: registrations of post-quantum keys, frame transactions, and
an honest bid of an outside builder in Heze. The official tests cover the consensus rules for registrations.

### With most of the validators

On December 23, 2026 (UTC), [`hegota-clients.yaml`](../devnet/hegota-clients.yaml) ran with 288 of its
480 validators, 60 percent, on our four nodes: `validator_count: 72` for each of them and 32 for each of
the six others, all of ours with our own validator client. The programs were those named at the top, with
their proofs. So this node's blocks were those that the six other clients had to build on.

- **The chain:** a block in each of slots 1 to 173, 142 of them in Heze, and the same one at all ten nodes
  and execution clients. All payloads were used, with 19,944 transactions and 2,024 blobs. Epoch 19 was
  final in slot 173.
- **Whose blocks:** 109 were ours, 63 percent. The others were Prysm's (19), Lodestar's (13), Nimbus' (10),
  ethlambda's and Teku's (9 each) and Lighthouse's (4).
- **Memory:** 207 to 243 MiB for each of our nodes, 257 for Prysm, 273 for Nimbus, 527 for ethlambda, 805
  for Lighthouse, 1,015 for Teku and 2,158 for Lodestar. That is one look at `docker stats` at the end.

It takes two thirds of the validators to make a block final. With 60 percent, a mistake in our node alone
couldn't have done that, which is why it wasn't more.

**Again with a node that announces before it saves,** c0e9161, on the evening of the same day. A second
Teku took Prysm's place, and our nodes were built by Cargo with the
[patch for v1.7.0](../devnet/heze-1.7.0.patch), so without proofs:

- **The chain:** a block in 243 of the slots 1 to 244, 213 of them in Heze, 152 of them ours. All ten nodes
  and execution clients had the same one, and used all payloads, with 28,413 transactions and 2,317 blobs.
  Epoch 28 was final. The missing block, that of slot 9, was one of ethlambda's validators.
- **Votes of ours that are missing:** 66 of 8,963 were never sent, in 7 slots, since our node didn't answer
  its validator client in time. Each time it had a block of its own with 15 to 20 blobs, and was busy with
  them on the same thread as the answers for 2.0 to 2.9 s. In these slots, the 98,184 official
  tests ran on the same machine, on all of its 32 vCPUs, as in 189 of the 244. In the others it took up to
  1.7 s, and no vote was missing. The other clients missed none. v0.1.0 does the same work on that
  thread, and wasn't run under such a load.
- **Memory:** 114 to 162 MiB for each of our nodes, 241 for Nimbus, 623 for ethlambda, 891 for Lighthouse,
  933 and 1,063 for Teku and 2,302 for Lodestar.

**Twice more with own blobs off that thread,** on the same evening, with the same clients and built in
the same way. After 70 slots, the official tests ran twice on the same machine:

| Our nodes | Slots | Blocks, ours | Votes of ours, missed | Own payload after its block, 13 to 21 blobs: quiet | Under load |
|---|---|---|---|---|---|
| c5705a2: a thread of its own makes the columns | 255 | 255, 144 | 9,123, 21 | 742 ms / 1,002 | 1,176 / 1,854 |
| 1335678: and own blobs aren't proved again | 237 | 236, 146 | 8,740, 0 | 39 ms / 217 | 58 / 191 |

- **What was left to fix after the first:** the 21 votes were in two slots, with 19 and 12 blobs. A
  validator client sends the blobs back with the signed payload, and the node proved all of them again,
  though it had just got them from its own execution client. Now it compares them with those that it gave
  out, and proves only others, on all of its threads.
- **The times** are those that our validator client logs, as the median and the time that nine of ten had,
  over 20 to 36 payloads each.
- **The chain:** all ten nodes and execution clients had the same blocks at the end, and used all payloads,
  with 2,446 and 2,345 blobs. The missing block of the second run, that of slot 95, was due from another
  client. That run went on without a load, and by slot 404 none of 14,579 votes of ours was missed. In its
  epochs 1 to 26, 99.4 to 99.7 percent of our validators' votes were for the right
  head, and 98.5 and 99.4 percent of the others'.
- **Memory:** 133 to 167 MiB for each of our nodes at the end of the second run, 270 for Nimbus, 670 for
  ethlambda, 993 and 1,575 for Teku, 1,174 for Lighthouse and 2,176 for Lodestar.

### With a slasher, an archive and builders

Two networks on December 23, 2026 (UTC), with the rules of `hegota-devnet-1` and a Cargo build of
ffab070, which has no proofs.

**All options beside five other nodes:** [`hegota-times.yaml`](../devnet/hegota-times.yaml), Heze
from slot 32, with `--slasher` on our first and fourth node and `--archive` on our second and fourth.

- **The chain:** a block in each of slots 1 to 100, all payloads used, and the same head at all nine
  nodes and execution clients, with 11,884 transactions and 1,273 blobs.
- **Validators:** in epochs 1 and 2, those of all nine nodes were at 100 percent for source, target, head
  and sync messages, and all of their 71 blocks are in the chain.
- **Old states:** our second and fourth node were asked for the states of slots 0 to 64, in Gloas and
  Heze. All 65 of each were byte for byte Teku's. Lighthouse had only two of them.
- **The slashers** accused nobody.
- **Costs,** over ten minutes in Heze: our nodes took 29 to 33 percent of a CPU core and 235 to 378 MB of
  memory, and the others 18 to 33 percent and 889 to 2,465 MB.
- [How soon a payload is there](#how-soon-a-payload-is-there) has the delays.

**Slashings and lying builders:** [`hegota-extras.yaml`](../devnet/hegota-extras.yaml), with the
minimal preset, Gloas from slot 8 and Heze from slot 80. Our first node had `--slasher`, `--archive`
and five builders to ask, and our second none of that. The fifth node's validator client was stopped.

| What was signed with the fifth node's keys | In Gloas, validator | In the block of slot | In Heze, validator | In the block of slot |
|---|---|---|---|---|
| Two votes for one target | 160 | 38 | 163 | 90 |
| A vote, and then one that surrounds it | 161 | 46 | 164 | 104 |
| A vote, and then an older one that it surrounds | 162 | 44 | 165 | 98 |
| Two blocks for one slot | 189, slot 47 | 48 | 182, slot 123 | Not looked up |

- **The slasher** found all eight, and nothing else. All five nodes, two of Lighthouse, one of Teku and
  two of ours, had the eight validators slashed. That was before v1.7.1 of the specs, with
  [EIP-8560](https://eips.ethereum.org/EIPS/eip-8560): votes couldn't lead to slashings in Gloas from then on. Since
  v1.7.3, that depends on the network's settings, and these have no such epoch.
- **With that rule,** later the same day and with a Cargo build of 57fba06: validators 160, 161 and 162
  signed such votes in Gloas and again in Heze, and 178 and 163 made two blocks for one slot. The two
  proposers were slashed in the blocks of slots 49 and 110. The slasher only logged the votes, and those
  of Heze not even that, since it names each validator once while it runs. At slot 142, all five nodes
  had slashed the two proposers and nobody else.
- **Missing blocks:** 22 of slots 1 to 123, all of the validators whose client was stopped.
- **The made-up builders:** the node refused each bid with the wrong randomness, each that came too
  late or never, and the name that no machine has, in Gloas and in Heze. Up to slot 122, that node's
  validators proposed 22 blocks in Gloas and 11 in Heze, and the payloads of all are in the chain.
- **buildoor's** payload was in 8 of those 22 blocks, and in none in Heze, where it makes none.
- **Old states:** those of slots 0 to 104 from our archive were byte for byte Teku's.

### Hegota over QUIC

The second network again, on December 22, 2026, with this node's connections over QUIC. Four runs
found two faults of quic-rattle:

| Run | Slots | Without a block | What was wrong |
|---|---|---|---|
| 1 | 1 to 135 | 21 | Our nodes agreed on AES-GCM with each other, which tls-rattle does at about 5 MB/s. They fell behind, left each other for a bad score, and went on over TCP. |
| 2, with ChaCha20-Poly1305 first | 1 to 124 | 2 | Slots 97 and 123. A build with proofs kept the machine busy from about slot 97 on. Whether that was the cause or the fault of run 3 wasn't looked into. |
| 3, with a thread that takes in the datagrams | 1 to 144 | 1 | A block of our own node came 6.7 seconds late. Each acknowledgement moved all bytes that still waited: with 8 MiB on one connection, that took 0.8 seconds on an Apple M1 Pro. |
| 4, with that changed | 1 to 245 | 0 | |

- **The changes:** ChaCha20-Poly1305 is the first choice on both sides, and acknowledged bytes are
  dropped only now and then. quic-rattle has a test for each, which fails without the change.
- **The fourth run:** all ten nodes had the same block in each slot, and all payloads were used, with
  3,157 blobs. In epochs 25 to 29, the validators of all ten nodes were at 100 percent for source, target,
  head and sync messages, and all of their 40 blocks are in the chain.
- **Delays:** in the fourth run, each of our four nodes had every block within 0.65 seconds of the start
  of its slot. In the third, the worst was 6 seconds.
- **Transport:** at the end of the fourth run, each of our nodes had nine connections, and 34 of these 36
  were over QUIC, with all six other clients among them. Lighthouse had dialed two of our nodes over TCP.
- **Builds:** these were Cargo builds, which have no proofs. The fourth run had the sources of
  commit b7a47db.

### How soon a payload is there

From Gloas on, a block comes without its payload. A node can vote for the payload once it has it and
its columns and has checked both. The Beacon API tells of that with the event
`execution_payload_available`. This is how many seconds after the start of the slot it came, as the
median and as the time that nine of ten blocks had, in networks of
[`hegota-times.yaml`](../devnet/hegota-times.yaml), A to C on December 22, 2026, and D on December 23:

| Node | A, 35 blocks | B, 28 blocks | C, 35 blocks | D, 50 blocks |
|---|---|---|---|---|
| ethlambda, all columns | 0.71 / 0.87 | 0.81 / 1.25 | 0.51 / 1.00 | 0.75 / 1.14 |
| Lighthouse, all columns | 0.66 / 0.86 | 0.76 / 1.20 | 0.42 / 0.77 | 0.68 / 0.97 |
| Lighthouse | 0.60 / 0.74 | 0.67 / 1.23 | 0.38 / 0.75 | 0.67 / 0.88 |
| Teku | 0.46 / 0.71 | – | 0.32 / 0.67 | 0.45 / 0.72 |
| Lodestar | 0.53 / 0.67 | 0.66 / 0.87 | 0.37 / 0.65 | 0.59 / 0.72 |
| This node, all columns, with eth-rattle | 1.22 / 1.53 | 0.76 / 1.10 | 0.49 / 0.94 | 0.79 / 1.19 |
| This node, all columns, with ethrex | 1.17 / 1.50 | 0.74 / 0.98 | 0.46 / 0.89 | 0.77 / 1.15 |
| This node, with Nethermind | 0.95 / 1.21 | 0.63 / 0.92 | 0.40 / 0.85 | 0.73 / 1.10 |
| An older version of this node, with eth-rattle | 1.07 / 1.31 | 0.90 / 1.13 | 0.63 / 0.99 | – |

- **Versions:** the first three of our nodes had bd058ec in A, and 4da2ee5 in B and C. The older one was
  1003553 in A, and bd058ec in B and C. In A they were Cargo builds, and in B and C Rattle's, with
  proofs. The first three also logged when each step was done, which the committed code doesn't.
  In D, all four had ffab070 as a Cargo build, with a slasher on the first, an archive on the second,
  and both on the fourth, which isn't in the table: 0.71 / 0.92.
- **What made the difference:** in A, the payloads had been run at 0.61 to 0.64 seconds, and then each
  column was written to a file of its own, one after the other. Since 4da2ee5, all columns of a
  block [are one file](../crates/store/README.md). On this machine's disk, 128 columns took 347 ms
  before and 11 ms after (medians of nine).
- **Blobs from the execution client:** since 52b17dd, the node asks for them with
  `engine_getBlobsV2`, as the others do, and makes the columns itself. In A, eth-rattle and
  Nethermind answered 59 of 59 requests each, and ethrex 61 of 61.
- **CPU** over the seven minutes of B, in percent of one core: our nodes 17 to 19, the others 32 and 33, without
  Teku, which had no peers.
- **Runs differ:** the blocks themselves came later in B than in C, so compare within a run.
- **Validators in C:** in epochs 1 and 2, the votes and sync messages of all nine nodes' validators
  counted in full, with the validator clients of ethlambda, Lighthouse, Teku and Lodestar and our own.
  No block was missing in slots 1 to 131, all nine nodes and execution clients had the same head,
  and epoch 2 was final.
- **Teku lost all its peers** by slot 15 of B. In the first epoch, a vote's target is the genesis
  block. If such a vote comes before its block, Teku asks a peer for both, and takes the genesis block
  for a wrong one since nobody has signed it. One such answer is enough for a goodbye. Its log
  showed that for each of the three nodes that it dropped in two more networks: Lighthouse twice, and
  ours once. In one of them, our nodes had 1003553. After the first epoch, votes have other
  targets.

```sh
tools/time_payloads.py 420 cl-1=$(kurtosis port print times cl-1-ethlambda-ethrex http) NAME=URL...
```

### A payload sooner, step by step

On December 23, 2026, each step below ran in networks of
[`hegota-clients.yaml`](../devnet/hegota-clients.yaml) on one machine with 32 cores (AMD EPYC 7B12):
ethlambda, Lighthouse, Teku, Lodestar, Prysm, Nimbus and four of this node, with ethrex, eth-rattle,
Besu, Reth and Nethermind, in Gloas from genesis and in Heze from slot 32, with about 13 blobs in
each block. Each run was a network of its own, timed for the 64 slots from slot 8. Our four nodes
were Cargo builds of the version, in place of the image `eth-cl-rattle:hegota`. For each payload, a
node's time to say that it was there (`execution_payload_available`) and to have it in its fork
choice (`execution_payload`) is taken in two ways: minus the median of Teku, Lodestar and Prysm in
the same slot, and minus the node's own `block` event. In seconds, the median over our four nodes
for each run, then the worst 5 % of all runs of the version together:

| Version | Available, behind | Available, after the block | In fork choice, behind | In fork choice, after the block |
|---|---|---|---|---|
| main, 9f04381 | 0.14, 0.15; 0.35 | 0.42, 0.37; 0.88 | 0.10, 0.09; 0.30 | 0.42, 0.37; 0.88 |
| A, 60919db | 0.01; 0.13 | 0.21; 0.74 | 0.10; 0.35 | 0.38; 0.86 |
| B, c69b829 | 0.03; 0.14 | 0.25; 0.86 | 0.10; 0.30 | 0.39; 1.00 |
| C, 771b4c2 | 0.13; 0.32 | 0.33; 0.79 | 0.11; 0.32 | 0.35; 0.80 |
| D, 31a23a2 | 0.09, 0.10; 0.28 | 0.31, 0.30; 0.78 | 0.07, 0.08; 0.27 | 0.34, 0.34; 0.82 |
| E, 30b37ce | 0.10, 0.09; 0.27 | 0.30, 0.29; 0.72 | 0.08, 0.06; 0.29 | 0.33, 0.31; 0.80 |
| F, 5193bb4 | 0.09, 0.08; 0.28 | 0.30, 0.32; 0.71 | 0.07, 0.07; 0.29 | 0.34, 0.35; 0.79 |
| G, ad13ace | 0.13, 0.10; 0.29 | 0.31, 0.31; 0.71 | 0.09, 0.08; 0.30 | 0.34, 0.34; 0.82 |
| H, c0ae43e | 0.08, 0.11; 0.29 | 0.30, 0.30; 0.77 | 0.05, 0.06; 0.29 | 0.34, 0.34; 0.83 |
| H without E | 0.11, 0.10; 0.27 | 0.29, 0.29; 0.77 | 0.06, 0.06; 0.27 | 0.31, 0.31; 0.80 |
| D and I, daa4cb0 | 0.07, 0.08; 0.28 | 0.29, 0.29; 0.77 | 0.06, 0.08; 0.30 | 0.34, 0.34; 0.81 |

From main to the end of the branch, our nodes said that a payload was there 0.06 to 0.08 s sooner
beside Teku, Lodestar and Prysm, and 0.08 to 0.13 s sooner after their own blocks. The median of
our four nodes went from 0.60 to 0.50 s after the start of the slot, and that of Teku, Lodestar and
Prysm was 0.42 and 0.38 s in the same runs. They had it in their fork choice 0.01 to 0.04 s sooner
beside the others, and 0.03 to 0.08 s after their own blocks.

- **What each does:** A says that a payload is there once it passed the checks of the gossip and its
  columns are here, before the execution client answers, as the payload committee needs no more. B
  hands payloads to the execution client on a thread of its own. C writes new blocks, payloads and
  the pointers to the head on a thread of its own, and says that a payload is there only once the
  envelope and the columns are on disk, so that what was announced outlasts a kill: that took back
  what A won, and is [no longer so](#announced-before-it-is-saved). D hands a payload to the
  execution client as soon as it passed its checks or its block was added, instead of at the end of
  the loop's turn. I (b3b88ae) reads the digits of `engine_getBlobsV2`'s answer many at a time. Both
  runs with it were 0.01 to 0.02 s ahead of both runs of D alone, about as much as runs differ, and
  it saves 12 ms of each answer, as below.
- **Dropped,** since none was ahead of D by more than two runs of one version differ: E wrote a
  payload's columns as soon as all were there, but in these networks the payload always came first.
  F took blocks, payloads and the execution client's blobs between batches of votes. G made the
  columns into a record on the saver's thread, and the payload's envelope then waited behind it. H
  hashed them there on up to 8 threads. Their commits are reverted on the branch.
- **Where the rest goes,** in builds that logged each step, medians of two of our nodes: asking the
  execution client for the blobs, which begins as the block comes, took 81 to 98 ms, making the
  cells and columns of them 70 to 78 ms, and the chain's thread took them 19 to 39 ms later. Making
  the columns into one record, which hashes each, took 70 and 27 ms on the chain's thread (in E,
  which does that as D does). Writing the columns took 18 and 11 ms, the envelope 7 and 8, and the
  chain's thread knew 21 and 22 ms later that they were written. Without the other nodes, on an idle
  machine of the same kind, the cells of 13 blobs take 37.5 ms on one thread and 4.4 ms on 13, so in
  the network the ten nodes that make cells at the same moment slow each other down. The answer of
  `engine_getBlobsV2` with 13 blobs has 3.6 MB of JSON. Reading it took 18 to 19 ms there before I,
  and 6.8 ms after (14.2 and 3.5 ms on a laptop).
- **On main,** a node said `execution_payload_available` only once the payload was in its fork
  choice, and nothing of `execution_payload`, so both are that time.
- **Votes and blocks:** in every run, all votes of the payload committee counted and were for the
  payload, all votes and sync messages counted in full, and no block was missing.
- **CPU and memory** of our nodes didn't change: 36 to 45 % of one core on average, and at most
  17 to 47 MiB each.
- **Runs differ:** two runs of one version had medians up to 0.03 s apart behind the others, and
  up to 0.05 s after their own blocks, so compare more than one run.

```sh
tools/time_payloads.py --save times.json 384 NAME=URL...
tools/compare_payloads.py 6 8 71 cl-03-teku-besu,cl-04-lodestar-reth,cl-05-prysm-nethermind times.json
```

`time_payloads.py` starts at slot 8 here, with each NAME the service's name in the enclave and URL
its Beacon API, as `kurtosis port print ENCLAVE NAME http` gives it.

### Announced before it is saved

A node of c91ad36, with a line in its log for each step, followed the public `hegota-devnet-0` for 27
slots on December 23, 2026. Half of its blocks took it more than 77 ms from their arrival until it said
that they were there, and half of its payloads more than 51 ms after their last piece.
Three things took most of that, and are changed since:

- **The disk.** It wrote and synced a block or a payload before it announced it, which took 31 ms for
  half of the payloads and more than 84 ms for one in ten. Now it announces them when the thread that
  writes them gets them, and whoever asks gets them from memory until they are on the disk.
- **Signatures checked twice.** The votes of the payload committee and the payloads had passed the
  gossip's checks, but fork choice checked their signatures once more. For a vote that was most of
  4.7 ms, on the chain's thread.
- **Older blocks.** Checking the columns of older blocks took 6 to 8 ms for each message, and several
  went one after the other. Now a block or a payload that comes meanwhile is next.

With these changes, and on another machine, half of the blocks took more than 17 ms and half of the
payloads more than 8 ms, over 74 slots. [Below](#beside-five-clients-on-a-public-devnet) are the two
versions side by side.

**What this gives up:** before, what a node had announced outlasted a kill. Now a kill can lose the
newest block or payload that it had announced, if it wasn't on the disk yet. The node then starts from
what it has and gets the rest from others. A payload is still in fork choice, with the event
`execution_payload`, only once it is on the disk, and the pointers to the head name only what is
there. `a_kill_before_and_after_a_payload_is_saved`, in
[arrival.rs](../bin/beacon/src/tests/arrival.rs), kills a node at both moments, and
`a_slow_disk_holds_up_no_news` has a disk that doesn't write at all for a while. Blocks that wait to
be written are in memory, so a node adds no more while 32 or more jobs aren't done.

### Beside five clients on a public devnet

On December 23, 2026 (UTC), this node, ethlambda, Lighthouse, Teku, Lodestar and Nimbus followed the
public `hegota-devnet-0` from one machine with 32 vCPUs. None had validators, and each had an
eth-rattle of its own as execution client, all with copies of the same data. The others' images are
those that ethPandaOps has for this devnet. Prysm is missing, since it asks for its terms of use to be
accepted.

**From a checkpoint to the head**, one client at a time with an empty folder, in three rounds after
one that wasn't counted:

| Node | Seconds | Median | Memory then, MB |
|---|---|---|---|
| This node | 8.3, 6.8, 7.2 | 7.2 | 43 to 49 |
| ethlambda | 9.6, 9.5, 9.3 | 9.5 | 268 to 274 |
| Lodestar | 13.1, 15.3, 11.4 | 13.1 | 1,770 to 1,786 |
| Lighthouse | 24.1, 25.9, 22.6 | 24.1 | 259 to 329 |
| Teku | 29.5, 28.5, 27.4 | 28.5 | 1,012 to 1,235 |
| Nimbus | 40.2, 62.2, 80.0 | 62.2 | 174 to 184 |

An older version of this node, 7a4982d, took 17.8, 18.7 and 13.8 seconds in three rounds of two hours
before.

**Two hours at the head**, all six at the same time, over 273 and 288 blocks. All had the same blocks.
In seconds after the start of the slot, as the median and as the time that nine of ten had:

| Node | Block, first hour | Second hour | Payload, first hour | Second hour |
|---|---|---|---|---|
| This node | 0.22 / 0.71 | 0.25 / 0.70 | 0.71 / 1.16 | 0.74 / 1.15 |
| Lighthouse | 0.18 / 0.66 | 0.18 / 0.65 | 0.52 / 0.93 | 0.54 / 0.88 |
| ethlambda | 0.17 / 0.64 | 0.18 / 0.65 | 0.53 / 0.90 | 0.54 / 0.83 |
| Teku | 0.19 / 0.66 | 0.19 / 0.67 | 0.58 / 0.98 | 0.57 / 0.98 |
| Lodestar | 0.18 / 0.66 | 0.18 / 0.67 | 0.53 / 0.89 | 0.57 / 0.92 |
| Nimbus | 0.18 / 0.66 | 0.18 / 0.68 | 0.67 / 1.07 | 0.69 / 1.04 |

| Node | CPU, % of a core, first and second hour | Memory, MB |
|---|---|---|
| This node | 51, 29 | 144, 129 |
| Nimbus | 5, 5 | 257, 304 |
| ethlambda | 46, 41 | 376, 368 |
| Lighthouse | 14, 13 | 520, 631 |
| Teku | 19, 19 | 1,348, 1,420 |
| Lodestar | 20, 21 | 1,626, 1,649 |

- **It was the last of the six in these hours:** by the medians, it has a block 35 to 70 ms after the others, and
  a payload 50 to 210 ms after. It takes the least memory. It took the most CPU in the first hour, and
  the most after ethlambda in the second.
- **Older blocks:** it still fetched them in the first hour, but not in the second. That took CPU, but
  without it blocks came no sooner.
- **An older version**, 7a4982d, had an hour of its own before, over 288 blocks: 0.26 / 0.80 for blocks,
  0.69 / 1.93 for payloads, 53 % of a core and 181 MB. For much of it, that version had only 7 or 8 peers,
  because it had sent others away for answers that never came.
  [That was its own fault](#answers-without-end), which is fixed since.
- **Version:** this node was 6a98b01. v0.1.0 differs from it only in the option `--version` and in the
  version that it names.
- **Builds:** ours were built by Cargo with both patches for this devnet's
  [older rules](NETWORKS.md#public-networks), so they have no proofs.

**An hour with the new version,** 8dfb302, from 18:56 UTC on the same day, beside 6a98b01 and the five
others, over the same 285 blocks. The times are as above:

| Node | Block | Payload | CPU, % of a core | Memory, MB |
|---|---|---|---|---|
| This node, 8dfb302 | 0.17 / 0.63 | 0.53 / 0.96 | 29 | 247 |
| This node, 6a98b01 | 0.57 / 0.98 | 0.87 / 1.42 | 27 | 138 |
| Lighthouse | 0.18 / 0.63 | 0.53 / 0.90 | 12 | 859 |
| ethlambda | 0.17 / 0.63 | 0.54 / 0.86 | 49 | 377 |
| Teku | 0.19 / 0.66 | 0.55 / 1.06 | 10 | 1,504 |
| Lodestar | 0.17 / 0.64 | 0.55 / 0.94 | 22 | 1,677 |
| Nimbus | 0.17 / 0.63 | 0.64 / 0.97 | 5 | 307 |

- **It is level with the others now:** slot by slot, it had a block as early as the median of the five,
  and a payload 31 ms before it. For one slot in ten, it was more than 26 ms later with the block, and
  more than 113 ms with the payload.
- **CPU:** it still takes more than all others but ethlambda. Most of that is threads that look for work
  every few milliseconds.
- **Memory:** the new version had just started again from its own folder and applied 991 saved blocks,
  and kept the memory that it needed for this. [Since b23bb1d](#starting-again), a start needs much less.
- **6a98b01 was much slower in this hour** than in the two above, 0.57 instead of 0.22 and 0.25 s for
  blocks, and we don't know why. So how much the changes save should be read from the times of the steps,
  and not from this table.
- **Builds:** as above, without proofs.

**An hour with [threads that sleep](#threads-that-sleep-until-there-is-work)**, 2b4a846, from 21:11 UTC,
beside the same others, over 282 blocks that all had:

| Node | Block | Payload | CPU, % of a core | Memory, MB |
|---|---|---|---|---|
| This node, 2b4a846 | 0.17 / 0.63 | 0.61 / 0.99 | 7 | 452 |
| This node, 6a98b01 | 0.57 / 0.98 | 0.98 / 1.50 | 30 | 138 |
| Lighthouse | 0.18 / 0.64 | 0.57 / 0.98 | 15 | 950 |
| ethlambda | 0.17 / 0.63 | 0.54 / 0.98 | 50 | 364 |
| Teku | 0.18 / 0.65 | 0.56 / 1.03 | 11 | 1,547 |
| Lodestar | 0.17 / 0.64 | 0.56 / 1.00 | 23 | 1,640 |
| Nimbus | 0.17 / 0.65 | 0.59 / 1.05 | 5 | 307 |

- **CPU:** 6.7 %, where 8dfb302 took 28.6 % in the hour before. Of the others, only Nimbus takes less, with 5.4 %.
- **Blocks:** 5 ms before the median of the five others, slot by slot, and more than 15 ms after it for one
  slot in ten.
- **Payloads were later than those of the others:** 25 ms after their median, slot by slot, and more than
  149 ms for one slot in ten. In the first 100 slots it was about 30 ms ahead, and in the last 100 about
  75 ms behind.
- **Memory:** it had applied 1,290 saved blocks at its start. That it kept so much is
  [fixed since](#starting-again).

**An hour with a line in the log for each step**, to see where that delay comes from. This was 6325e9c with
those lines, from 22:26 UTC, over 278 blocks that all had. It had applied 424 saved blocks at its start:

| Node | Block | Payload | CPU, % of a core | Memory, MB |
|---|---|---|---|---|
| This node, 6325e9c | 0.17 / 0.63 | 0.55 / 0.92 | 7 | 181 |
| This node, 6a98b01 | 0.46 / 0.97 | 0.98 / 1.47 | 29 | 140 |
| Lighthouse | 0.18 / 0.64 | 0.59 / 0.88 | 13 | 990 |
| ethlambda | 0.17 / 0.64 | 0.57 / 0.94 | 47 | 432 |
| Teku | 0.19 / 0.67 | 0.55 / 1.04 | 11 | 1,566 |
| Lodestar | 0.18 / 0.66 | 0.57 / 0.94 | 23 | 1,664 |
| Nimbus | 0.17 / 0.65 | 0.63 / 1.01 | 5 | 307 |

- **The delay wasn't in the node:** the payload itself was nearly always the last piece to come, and half
  of the payloads were announced within 6 ms of their last byte, nine of ten within 9 ms. So a payload that
  is late here came late from the node's peers.
- **It wasn't behind in this hour:** slot by slot, it had a payload 23 ms before the median of the five
  others, and more than 30 ms after it for one slot in ten. Nothing between 2b4a846 and 6325e9c changes how
  payloads come in, so the hour before shows how much this depends on the peers and the hour. Which of the six
  is first by a few milliseconds says little.

**An hour with the version that was merged,** b23bb1d, from 23:36 UTC, beside the same others, over 286 blocks
that all had. It had applied 751 saved blocks at its start:

| Node | Block | Payload | CPU, % of a core | Memory, MB |
|---|---|---|---|---|
| This node, b23bb1d | 0.16 / 0.63 | 0.53 / 0.91 | 7 | 133 |
| This node, 6a98b01 | 0.37 / 0.70 | 0.99 / 1.44 | 28 | 145 |
| Lighthouse | 0.17 / 0.64 | 0.56 / 0.94 | 13 | 999 |
| ethlambda | 0.17 / 0.64 | 0.59 / 0.96 | 48 | 380 |
| Teku | 0.19 / 0.67 | 0.58 / 1.09 | 10 | 1,580 |
| Lodestar | 0.17 / 0.64 | 0.58 / 0.98 | 22 | 1,657 |
| Nimbus | 0.16 / 0.63 | 0.61 / 0.99 | 5 | 307 |

- **Slot by slot,** it had a block 4 ms before the median of the five others, and a payload 40 ms before it.
  For one slot in ten, it was more than 9 ms later with the block, and more than 52 ms with the payload.
  Nimbus was first with blocks, by 3 ms.
- **CPU and memory:** 6.8 % of a core, where Nimbus takes 5.3 %, and the least memory of the six. It had 17
  peers, and the others 18 to 23.
- **States on the disk:** about 50 minutes into the hour it saved a newer final state and the pointers that
  name it, so [the state that got lost](#starting-again) before b23bb1d is there now.
- **Builds:** as above, without proofs. Built by Rattle, b23bb1d has them.

**An hour on December 24, 2026,** from 17:58 UTC, with a build from the branch of [pull request
52](https://github.com/alt-research/eth-cl-rattle/pull/52), in two nodes with folders of their own, beside the same
others. Over 286 blocks and 284 payloads that all had:

| Node | Block | Payload | CPU, % of a core | Memory, MB | Folder, GB |
|---|---|---|---|---|---|
| This node, first | 0.16 / 0.64 | 0.57 / 1.06 | 4.5 | 101 | 2.7 |
| This node, second | 0.17 / 0.64 | 0.58 / 1.05 | 4.3 | 84 | 2.7 |
| Nimbus | 0.17 / 0.64 | 0.65 / 1.13 | 5.1 | 341 | 9.2 |
| Teku | 0.18 / 0.66 | 0.58 / 1.13 | 10.5 | 1,701 | 1.0 |
| Lighthouse | 0.19 / 0.65 | 0.61 / 1.09 | 13.1 | 1,693 | 0.9 |
| Lodestar | 0.17 / 0.68 | 0.58 / 1.07 | 21.9 | 1,690 | 0.4 |
| ethlambda | 0.17 / 0.65 | 0.59 / 1.09 | 47.8 | 450 | 1.3 |

- **CPU and memory:** the least of the six in this hour. In the next one, below, Nimbus took about as little
  CPU. Since b23bb1d, the chain's thread [sleeps until something is due](#less-cpu-at-the-head), and votes
  wait up to 10 ms for others, to be checked together, as in Nimbus and Lodestar. In 20 minutes side by side before this hour, a node without that wait took 6.7 %, one with
  it 5.5 %, and Nimbus 5.1 %.
- **Blocks and payloads:** level with the others. Slot by slot, the first node had a block 8 ms before the
  median of the five others, and the second one 6 ms. For one slot in ten, they were more than 5 and 16 ms
  after it. With payloads they were 23 and 8 ms before it, and for one slot in ten more than 38 and 92 ms
  after it. Which peers a node has can matter more here than the program: our two nodes run the same one.
- **Disk:** Teku needs less, since it keeps no old payloads. Lighthouse, Lodestar and ethlambda don't have
  the blocks from before their checkpoint, and Nimbus keeps all payloads whole. This node has all blocks and
  can give all payloads, but [asks its execution client](#old-payloads-without-their-bodies) for the bodies of
  old ones. The folder was still one with the columns of 8 custody groups, [not 4](#half-the-columns).
- **Builds:** as above, without proofs. None had validators.

**Another hour,** from 20:32 UTC on the same day. The first node went on as it was, and the second one had the code
of [pull request 53](https://github.com/alt-research/eth-cl-rattle/pull/53) since 19:43. Over 284 blocks that all had:

| Node | Block | Payload | CPU, % of a core | Memory, MB, median and most | Folder, GB |
|---|---|---|---|---|---|
| This node, first | 0.16 / 0.65 | 0.58 / 1.04 | 4.9 | 156, 158 | 2.7 |
| This node, second | 0.16 / 0.65 | 0.55 / 1.03 | 5.4 | 140, 178 | 2.7 |
| Nimbus | 0.17 / 0.65 | 0.64 / 1.09 | 5.1 | 342, 342 | 9.3 |
| Teku | 0.19 / 0.71 | 0.59 / 1.13 | 10.0 | 1,711, 1,778 | 1.0 |
| Lighthouse | 0.24 / 0.69 | 0.60 / 1.10 | 14.8 | 1,733, 1,773 | 1.0 |
| Lodestar | 0.17 / 0.68 | 0.59 / 1.08 | 21.7 | 1,710, 1,848 | 0.4 |
| ethlambda | 0.17 / 0.66 | 0.59 / 1.05 | 45.2 | 439, 469 | 1.4 |

- **CPU:** over both hours, this node is level with Nimbus. The second node took more than the first one, whose
  code is older. It also got 161 KB/s from others, and the first one 98, but we haven't measured whether that is why.
- **Memory:** more than in the hour before, and about half of Nimbus's at most. In the 40 minutes after this
  hour, it grew by 0.4 and 1.3 %, so it doesn't keep growing. What made it grow between the two hours, we haven't
  looked into.
- **Blocks and payloads:** slot by slot, both nodes had a block 9 ms before the median of the five others, and a
  payload 29 and 41 ms before it. For one slot in ten, they were more than 2 ms after it with the block, and more than
  29 and 21 ms with the payload.
- **Disk:** the second node's folder still has the columns of 8 custody groups from before.

```sh
tools/side_by_side.py FOLDER sync OUT.json
tools/side_by_side.py FOLDER start
tools/side_by_side.py FOLDER measure 3600 OUT.json
```

**An hour on December 25, 2026,** from 05:28 UTC, over the same 286 blocks. One of our nodes had the code
of [pull request 52](https://github.com/alt-research/eth-cl-rattle/pull/52), and the other 54b3ce7, which answers the Beacon API at once and packs old blocks. The
times are the median and what nine of ten had, in seconds:

| Node | Block | Payload | CPU, % of a core | Memory, MB | Folder, MB |
|---|---|---|---|---|---|
| This node, 54b3ce7 | 0.165 / 0.648 | 0.555 / 1.048 | 4.5 | 115 | 2,330 |
| This node, pull request 52 | 0.163 / 0.647 | 0.534 / 1.020 | 4.9 | 164 | 2,905 |
| Nimbus | 0.167 / 0.650 | 0.634 / 1.137 | 5.0 | 386 | 9,590 |
| ethlambda | 0.169 / 0.657 | 0.565 / 1.065 | 46.8 | 459 | 1,652 |
| Lodestar | 0.176 / 0.681 | 0.567 / 1.072 | 21.5 | 1,708 | 566 |
| Teku | 0.190 / 0.707 | 0.585 / 1.145 | 10.1 | 1,738 | 1,012 |
| Lighthouse | 0.198 / 0.672 | 0.568 / 1.063 | 11.9 | 1,884 | 1,003 |

- **The folders don't hold the same.** Only this node, Teku and Nimbus gave the blocks of slots 700 to
  60,001 when asked at 07:35 UTC. Lodestar, Lighthouse and ethlambda had none of them, but did have slot
  70,000. Nimbus has been running since December 23, and 876 MiB of Lighthouse's folder are logs.
- **This node keeps too much:** most of its older columns are of 8 groups, from before
  [it kept 4](#half-the-columns). They stay in an old folder, though nobody needs them.

**Another hour on that day,** from 09:14 UTC, over the same 284 blocks, with the code of [pull request
60](https://github.com/alt-research/eth-cl-rattle/pull/60) in this node. Its folder was new: it had begun at a checkpoint an hour
before and [fetched all older blocks](#the-whole-chain-in-a-new-folder) since. In MiB, as `du` gave them at the end:

| Node | Block | Payload | CPU, % of a core | Memory, MB | Folder, MiB |
|---|---|---|---|---|---|
| This node | 0.183 / 0.657 | 0.563 / 1.023 | 4.2 | 219 | 1,052 |
| Nimbus | 0.173 / 0.638 | 0.608 / 1.073 | 5.3 | 386 | 9,282 |
| ethlambda | 0.171 / 0.641 | 0.534 / 1.013 | 41.5 | 431 | 1,707 |
| Lodestar | 0.175 / 0.642 | 0.567 / 1.036 | 22.9 | 1,683 | 583 |
| Teku | 0.185 / 0.662 | 0.532 / 1.089 | 10.9 | 1,745 | 978 |
| Lighthouse | 0.179 / 0.641 | 0.555 / 1.011 | 14.1 | 1,908 | 996 |

- **Least CPU and memory** of the six. It took more memory than in the hour before, and why it differs so much between
  hours, we don't know yet.
- **Not first with blocks:** by the medians, it is fifth with blocks, 12 ms after the first, and fourth with payloads, 31 ms
  after the first.
- **The folders don't hold the same.** Asked for eight slots from 5,000 to 78,540, this node and Nimbus gave all blocks and
  payloads. Teku gave all blocks, but no payload of slot 60,001 or older. Lighthouse, Lodestar and ethlambda had none of those
  blocks. This node gets the transactions of old payloads from its execution client, and Nimbus stores them.

**From a checkpoint to the head** again, from 10:25 UTC with the same build, one client at a time with an empty folder, in three rounds after
one that wasn't counted:

| Node | Seconds | Median | Memory then, MB |
|---|---|---|---|
| This node | 7.7, 9.4, 8.4 | 8.4 | 47 to 58 |
| ethlambda | 9.8, 12.2, 13.0 | 12.2 | 267 to 278 |
| Lodestar | 12.3, 19.7, 19.2 | 19.2 | 1,785 to 1,799 |
| Lighthouse | 23.7, 28.1, 28.2 | 28.1 | 280 to 318 |
| Teku | 38.8, 46.3, 45.1 | 45.1 | 1,302 to 1,331 |
| Nimbus | 71.5, 66.9, 103.7 | 71.5 | 170 to 174 |

In the round that wasn't counted, this node took 23.4 s, and ethlambda 10.5.

### Seven clients at Hoodi's head

On December 25, 2026 (UTC), this node and six others started at the same moment from the same
checkpoint of Hoodi, a public network with more than a million validators, on one machine with 32
vCPUs. Each had a geth of its own without peers, so all of them followed the head without running
its payloads, and kept its data in memory in place of a disk. Ours was 72ce56c as Rattle builds it,
with proofs. The others were Lighthouse v8.4.0-rc.2, Teku 26.12.0, Lodestar v2.0.0, Nimbus 26.12.0,
Grandine 3.0.0-rc.5, and the image `unstable` of ethlambda.

**To the head** it took this node 30 s, Lodestar 67, Lighthouse 209, Teku 225, Grandine 363, Nimbus
378 and ethlambda 565. That is one start, with all seven at work at the same time.

**An hour at the head,** from 18:52, over the same 277 blocks. In seconds after the start of the
slot, as the median and as the time that nine of ten had:

| Node | Block | Payload | CPU, % of a core | Memory, MB | Received, KB/s |
|---|---|---|---|---|---|
| This node | 1.00 / 1.74 | 1.76 / 3.23 | 70 | 1,993 | 1,389 |
| Lodestar | 1.07 / 1.82 | 1.70 / 3.17 | 82 | 3,671 | 573 |
| ethlambda | 1.12 / 1.90 | 1.75 / 3.20 | 126 | 1,828 | 399 |
| Grandine | 1.16 / 1.96 | 1.83 / 3.20 | 80 | 4,793 | 478 |
| Lighthouse | 1.37 / 2.16 | 1.79 / 3.19 | 164 | 4,610 | 1,189 |
| Nimbus | 1.95 / 2.89 | 2.64 / 3.82 | 101 | 3,352 | 13,481 |
| Teku | 2.36 / 3.23 | – | 35 | 9,526 | 31 |

- **Blocks:** this node was the first of all with 275 of 296 blocks, and 48 ms ahead of Lodestar by
  the median, slot by slot.
- **Payloads: behind.** It was the first with only 7 of them, and by the median 27 ms after Lodestar
  and 28 ms after ethlambda in the same slot. Little of that is its own work: in another run, which
  logged each step, it announced half of 44 payloads within 7 ms of their last piece, and nine of ten
  within 20 ms. So the payloads came to it later, from slow peers, which are
  [swapped now](#slow-peers-swapped).
- **CPU:** the clients also fetched older blocks in that hour, some much more than others, as the
  last column shows. So this isn't the cost of the head alone.
- **Memory:** ethlambda took 165 MB less.
- **Teku** had 17 peers and got next to nothing from them by gossip, so its row doesn't show what it
  takes to follow the head.
- **One hour on one machine:** which peers a node finds decides much of when a block comes.

[Below](#seven-clients-again) is the same comparison a day later.

### Slow peers swapped

A node gets each block, payload and column from a mesh of about eight peers. It chose them by
chance and kept them, also if they were slow. Take the five peers that were longest in the mesh for
blocks of the node without the change, in the second hour below: one never sent a block, and two had
half of them more than 100 ms after one of our three nodes. Now the slowest peer of such a mesh is
swapped about once a minute, if it is 40 ms slower on average than the fastest.
[libp2p-rattle's design](https://github.com/jiayaoqijia/libp2p-rattle/blob/main/docs/DESIGN.md)
has the rules, and whose idea it was.

On December 26, 2026 (UTC), five nodes followed Hoodi's head on one machine, started together as
[above](#seven-clients-at-hoodis-head): three of this one, Lodestar and ethlambda. After 40 minutes, an hour
was measured. This was done three times, each time with one more step of the change. This is how
much later than Lodestar a node had a block or a payload in the same slot, as the median with its
95 % interval, in ms. Less than zero is sooner:

| Hour | Node | Blocks | Payloads | CPU, % of a core | Received, KB/s |
|---|---|---|---|---|---|
| 1, 16:59 | As before | +1 [-7, 11] | -7 [-14, 1] | 42 | 943 |
| | Swaps, new peers by chance | -29 [-34, -26] | -20 [-25, -16] | 44 | 1,063 |
| | The same | -27 [-31, -24] | -14 [-19, -10] | 37 | 772 |
| | ethlambda | +77 [73, 81] | -1 [-5, 3] | 114 | 423 |
| 2, 18:52 | As before | +21 [1, 30] | -3 [-9, 5] | 38 | 770 |
| | Swaps, new peers by chance | -19 [-23, -15] | -12 [-17, -7] | 38 | 769 |
| | Swaps, half of the new peers known to be fast | -24 [-25, -21] | -17 [-21, -14] | 37 | 727 |
| | ethlambda | +78 [75, 83] | -3 [-10, 3] | 116 | 401 |
| 3, 20:40 | As before | -1 [-9, 7] | +35 [28, 43] | 44 | 1,073 |
| | Swaps, half of the new peers known to be fast | -38 [-43, -34] | -47 [-53, -39] | 50 | 1,263 |
| | **Swaps, the library's code** | **-39 [-44, -35]** | **-53 [-60, -49]** | 46 | 1,093 |
| | ethlambda | +62 [58, 64] | -33 [-44, -25] | 118 | 451 |

- **In each hour,** all of our nodes that swapped were ahead of the one that didn't, of Lodestar and of
  ethlambda, with blocks and with payloads. With the library's code, the median block came 0.98 s
  after the start of its slot, and Lodestar's 1.03 s. For payloads it was 1.75 and 1.86 s.
- **Hours differ:** the node without the change was 7 ms before Lodestar with payloads in the first hour
  and 35 ms after it in the third. So compare within an hour.
- **CPU and memory:** swapping made no difference beyond what equal nodes differ by. Lodestar took 76 to
  79 % of a core and 3,690 to 3,770 MB. Our nodes had 1,860 to 2,000 MB, and ethlambda 1,809 to
  1,845 MB, which is still less.
- **Traffic:** our nodes received 727 to 1,263 KB/s, Lodestar 485 to 507 and ethlambda 401 to 451. Ours
  also fetched the columns of older blocks in these hours.
- **What ran:** all of ours were Cargo builds that also log each step. The
  library's code is that of [its pull request 4](https://github.com/jiayaoqijia/libp2p-rattle/pull/4).
  Between 284 and 292 blocks were compared in each hour.
- **What it can't do:** a peer that says that it has a block and never sends one still looks fast.

### Seven clients again

The [comparison of December 25](#seven-clients-at-hoodis-head) was repeated a day later on the same
machine, with the same versions of the other clients and with 86ac04e of this one, as Rattle builds it,
with proofs. All seven started at the same moment. The hour began at 22:55 UTC on December 26, 2026, and
the times are over the same 279 blocks, in seconds after the start of the slot, as the median and as the
time that nine of ten had:

| Node | Block | Payload | CPU, % of a core | Memory, MB | Received, KB/s | To the head, s |
|---|---|---|---|---|---|---|
| This node | **0.94 / 1.58** | **1.57 / 3.18** | 39 | **1,391** | 1,065 | **24** |
| Lodestar | 1.02 / 1.70 | 1.62 / 3.21 | 75 | 3,548 | 409 | 73 |
| ethlambda | 1.08 / 1.73 | 1.63 / 3.20 | 122 | 1,816 | 387 | 512 |
| Grandine | 1.13 / 1.81 | 1.76 / 3.21 | 75 | 5,077 | 355 | 427 |
| Lighthouse | 1.25 / 2.00 | 1.74 / 3.20 | 147 | 4,625 | 957 | 173 |
| Nimbus | 1.81 / 2.79 | 2.62 / 3.90 | 100 | 3,293 | 14,013 | 373 |
| Teku | 2.45 / 6.90 | – | 37 | 9,531 | 37 | 224 |

- **First:** this node was the first of all with 285 of 293 blocks and with 185 of 290 payloads. The day
  before, it was the first with 7 payloads. Grandine was next with 39.
- **Slot by slot,** the others had a block later than this node by these medians: Lodestar 65 ms,
  ethlambda 129, Grandine 166, Lighthouse 282, Nimbus 757 and Teku 1,253. With payloads it was
  ethlambda 24 ms, Lodestar and Grandine 25, Lighthouse 45 and Nimbus 982.
- **What changed in between:** [slow peers are swapped](#slow-peers-swapped), and [older columns are
  checked and epochs started with less work](#less-cpu-at-the-head). Freed memory goes back to Linux,
  and of each decoded key only half is kept.
- **Not first:** Teku took 2 % of a core less. It had 29 peers and got little from them, and its
  blocks and payloads came late. Among
  the late payloads, nine of ten were with the first five nodes within about 20 ms of each other.
- **Disk:** at the end, this node's folder had 4.9 GB, more than all but Nimbus's with 8.2. Lodestar's had
  0.2, Grandine's and ethlambda's 1.0 to 1.1, Teku's 2.0 and Lighthouse's 2.9. The clients fetched very
  different amounts of older blocks, so this says little about what they need in the long run.
- **One hour on one machine,** in one place. Which peers a node finds still matters.

**What it receives.** On December 27, 2026, a node of this version (78f6346) counted for 21 minutes at Hoodi's head
what came in, beside Lodestar on the same machine:

| Kind | KB/s |
|---|---|
| Older blocks, payloads and columns that it asked for | 600 |
| Gossip that it had already | 183 |
| Gossip that was new | 64 |
| All the rest | 43 |

So two thirds are older data. The specs want a node to have and to serve the columns of the last 18 days and the
blocks of about five months, and it fetches them after it began at a checkpoint. By the counters of their containers
over 15 of these minutes, this node received 1,043 KB/s and Lodestar 333. Lodestar's newest source (88c64c3)
has nothing that fetches older blocks. Without them, this node's share would be about 340, so at the head itself,
both receive about the same. By size, gossip that the node had already is about three times as much as what was new.

### Two builds and three versions

On December 27, 2026, from 16:50 UTC, the comparison above was repeated for an hour with the same six clients, and with
02d2b62 of this one. This time ours was a Cargo build and not the program with proofs. The times are over the same 286
blocks, in seconds, as the median and as the time that nine of ten had:

| Node | Block | Payload | CPU, % of a core | Memory, MB | Received, KB/s |
|---|---|---|---|---|---|
| This node, built by Cargo | **0.98 / 1.61** | **1.62 / 3.16** | 53 | **1,743** | 1,396 |
| Lodestar | 1.03 / 1.67 | 1.63 / 3.18 | 75 | 3,789 | 406 |
| ethlambda | 1.09 / 1.75 | 1.66 / 3.16 | 124 | 1,823 | 402 |
| Grandine | 1.14 / 1.83 | 1.78 / 3.19 | 75 | 4,935 | 342 |
| Lighthouse | 1.28 / 1.95 | 1.72 / 3.19 | 154 | 4,668 | 1,047 |
| Nimbus | 1.80 / 2.80 | 2.78 / 4.02 | 97 | 3,519 | 12,185 |
| Teku | 2.70 / 4.35 | – | **31** | 9,624 | 30 |

- **First:** beside the six, this node was the first with 286 of 295 blocks and with 175 of 296 payloads. Slot by slot,
  Lodestar had a block 42 ms later by the median, and ethlambda a payload 15 ms later.
- **Not first:** Teku took the least CPU. It had 19 peers, and its blocks came late.
- **Points checked together save nothing that can be seen here.** A second node of ours ran without
  [that change](#the-points-of-many-proofs) and took 52.1 % of a core, where this one took 52.8.

The 53 % are more than the 39 % of the day before, so two more runs looked for the reason, without other clients
beside ours.

**The build.** The same code ran for 20 minutes as both builds:

| 02d2b62 | CPU, % of a core | Memory, MB | Received, KB/s |
|---|---|---|---|
| With proofs, as in releases | 29.1 | 1,232 | 810 |
| Built by Cargo, with frame pointers and glibc's allocator | 36.3 | 1,651 | 933 |

So a Cargo build takes about a quarter more CPU and a third more memory. Some of that may be since it received 15 % more. If the
same share held in the hour above, the program with proofs would have taken about 42 %, but that wasn't measured.

**The version.** Three versions, all with proofs, ran for half an hour:

| | CPU, % of a core | Memory, MB | Received, KB/s | Folder, MB |
|---|---|---|---|---|
| v0.4.0 | 37.9 | 1,311 | 1,167 | 3,206 |
| v0.5.0 | 36.3 | 1,295 | 1,120 | 2,797 |
| 02d2b62 | 38.9 | 1,258 | 1,336 | 3,573 |

They are close, and the one that took the most CPU also fetched the most older data. How much of that a node gets depends
on its peers, so compare the CPU of two nodes only together with what they received.

### Once the older data is there

The hours on Hoodi above are a node's first ones, while it still fetches older blocks and columns. On December 27, 2026, from
23:28 UTC, this node and Teku 26.12.0 started from the same state at Hoodi's head and ran beside each other for nine hours.
Ours was the program with proofs of a7f6f1d, which is v0.5.1 but for the version. It had its older data after
a little under seven hours. The averages before and after that, from notes each quarter of an hour:

| | CPU, % of a core | Received, KB/s | Sent, KB/s | Folder at the end, MB |
|---|---|---|---|---|
| This node, 6.5 hours with older data | 35.5 | 1,040 | 536 | 16,646 |
| Teku, the same hours | **28.6** | **32** | 8 | **1,985** |
| This node, 1.25 hours after | **23.0** | 395 | 964 | 16,656 |
| Teku, the same hours | 27.7 | **32** | 10 | **2,162** |

The last hour was measured like those above, over 278 blocks:

| | Block, median / nine of ten | Payload | CPU, % of a core | Memory, MB | Received, KB/s | Sent, KB/s | Peers |
|---|---|---|---|---|---|---|---|
| This node | **0.97 / 1.69 s** | 1.66 / 3.15 s | **23.8** | **1,459** | 410 | 972 | 64 |
| Teku | 2.19 / 3.07 s | – | 32.7 | 9,954 | **43** | 11 | 47 |

- **CPU:** after the older data, this node takes about a third less than before, and less than Teku in each of the five quarters
  and in the hour. Before that, it took more in most quarters: 26 to 40 % of a core, and Teku 25 to 36.
- **Blocks:** of the 289 that both announced, this node had each one first, 1.09 s sooner by the median.
- **Traffic:** without older data, this node receives about as much as Lodestar and ethlambda did in the hour above. Teku gets
  little by gossip in this setup, so the two don't do the same work. Ours sent more once it had the older data. We didn't
  look at what that was.
- **The folder** of ours is nearly eight times as large. It holds the older blocks and the columns of this node's custody groups.
- **What this doesn't show:** the other clients weren't there, and some of them also fetch older data for hours. It is one run on one
  machine.

### Seven clients, all settled

On December 28, 2026, v0.5.1 of this client and six others followed Hoodi on the same machine again, this time for eight and
a half hours, so that nearly all had their older data before the hour that counts. Ours was the released program, built
with proofs. Six started together at 08:40 UTC. Nimbus joined at 14:49, since its
older data would have needed more room than there was. The hour began at 16:13, and the times are over the same
281 blocks, in seconds after the start of the slot, as the median and as the time that nine of ten had:

| Node | Block | Payload | CPU, % of a core | Memory, MB | Received, KB/s | Sent, KB/s | Folder, MB | Peers |
|---|---|---|---|---|---|---|---|---|
| This node | **0.98 / 1.67** | 1.69 / 3.20 | **26.5** | **1,464** | 394 | 422 | 16,558 | 64 |
| Lodestar | 1.03 / 1.74 | **1.67 / 3.19** | 93.7 | 4,251 | 719 | 688 | **866** | 196 |
| ethlambda | 1.14 / 1.84 | 1.74 / 3.22 | 131.0 | 2,018 | 386 | 380 | 1,135 | 60 |
| Grandine | 1.15 / 1.84 | 1.77 / 3.20 | 87.1 | 5,009 | 566 | 610 | 1,439 | 197 |
| Lighthouse | 1.38 / 2.08 | 1.87 / 3.22 | 168.8 | 6,195 | 1,230 | 544 | 11,110 | 172 |
| Nimbus, still with older data | 1.87 / 2.71 | 2.77 / 3.81 | 99.9 | 3,988 | 20,988 | 278 | 9,088 | 23 |
| Teku | 2.66 / 7.24 | – | 32.1 | 9,934 | **39** | **10** | 2,158 | 52 |

- **Blocks:** this node was the first of the seven with 282 of 294, and Lodestar with the other 12. Slot by slot, the others
  had a block later by these medians: Lodestar 52 ms, Grandine 154, ethlambda 159, Lighthouse 322, Nimbus 740 and Teku 1,362.
- **Payloads are a tie at the top.** Lodestar's median is 13 ms better over all, and ours is 8 ms better slot by slot. This node
  was the first with 118 of 289, Grandine with 85, Lodestar with 50, ethlambda with 22 and Lighthouse with 14.
- **CPU:** this node took the least, also beside Teku, which gets little by gossip in this setup. Over all eight and a half
  hours, with the older data, it was different: Teku took 33 % of a core, this node 37, Grandine 84,
  Lodestar 88, ethlambda 129 and Lighthouse 162.
- **The folder** of ours is the largest, and that is its weakest point here. It has the older blocks and the columns of its custody
  groups for the time that the specs ask for. The clients keep and fetch different amounts, and we didn't compare
  what each could serve at the end. Lighthouse was still fetching: its folder grew by 2.5 GB in the last two hours.
- **What fills the folder:** another settled node of ours, v0.5.2 on the same day, had 16.0 GB. Of that, 8.2 were the columns of 4 custody
  groups for 18 days, 3.4 packs with older blocks, 2.6 blocks and 1.2 payloads with files of their own, and 0.7 the rest. Without
  an execution client, payloads stay whole, and then blocks since Gloas didn't go into packs. Neither did blocks of more than 64 KiB.
  Now [both do](#large-old-blocks), which takes 1.7 GB off this folder. The columns don't get smaller.
- **What this doesn't show:** it is one run on one machine in one place. No client had an execution client that runs payloads,
  and none had validators. Prysm isn't there.

### Validators on a public devnet

Since December 23, 2026, validators of our own vote and propose on the public `hegota-devnet-0`: 4219 and 4220 at
first, and 4221 to 4229 since December 24. They used `validator` and `beacon node` of v0.1.0 until 16:13 UTC
that day, then those of [pull request 51](https://github.com/alt-research/eth-cl-rattle/pull/51), and since
20:31 UTC those of [pull request 53](https://github.com/alt-research/eth-cl-rattle/pull/53), with the patches for
this devnet's [older rules](NETWORKS.md#public-networks), over an eth-rattle.

- **Blocks:** by 21:30 UTC on December 24, they had made 15, and the devnet's own node has all of them in its
  chain. The first ones were at slots [68970](https://dora.hegota-devnet-0.ethpandaops.io/slot/68970),
  [68981](https://dora.hegota-devnet-0.ethpandaops.io/slot/68981) and
  [69099](https://dora.hegota-devnet-0.ethpandaops.io/slot/69099), and the newest at
  [74838](https://dora.hegota-devnet-0.ethpandaops.io/slot/74838) and
  [75066](https://dora.hegota-devnet-0.ethpandaops.io/slot/75066). The 8 of v0.1.0 were sent 31 to 57 ms after
  their slot began, and their payloads after 95 to 154 ms. For the 7 since then it was 24 to 39 ms, and 36 to
  53 ms for the payloads.
- **Votes:** by 13:00 UTC on December 24, 338 of the first 339 votes named the block that ended up in the
  chain for that slot. The other was for the newest slot when this was counted. No epoch went by without a
  vote.
- **False alarms:** about 5 % of this devnet's slots stay empty, and at such slots the validator client called its
  node late and then ready again, 283 times in 19 hours. It lost no vote by this, as it had no other node to
  turn to. Now a node is late only if its head is more than a slot behind the newest that the validator
  client has heard of, or if its execution client is behind or away.

### Threads that sleep until there is work

In 92aec5d and before, most threads of `beacon node` looked for work every few milliseconds:
those that take jobs from a queue slept 1 or 5 ms when it was empty, the network's thread 2 ms,
and the sockets were tried on each pass. From 70ec3c9 on, a thread sleeps until something is put
in its queue or comes over its socket, or until its next timer is due. On December 23, 2026
(UTC), both versions followed the public `hegota-devnet-0` from one machine with 8 vCPUs,
without validators, with eth-rattle as their execution client, one at a time, in the order
below. Each run started from a copy of one folder, made once the node had all blocks back to
slot 0, ran for 5 minutes, and was then measured for 25. Calls were counted for 120 s in the
middle of each.

| Run, at the head over about 124 slots | CPU, % of a core | Threads | Calls a second | `clock_nanosleep` | `recvfrom` | `accept4` | `futex` |
|---|---|---|---|---|---|---|---|
| 92aec5d | 34.7 | 50 | 13,559 | 9,954 | 2,485 | 889 | 12 |
| 70ec3c9 | 8.5 | 64 | 824 | 0 | 125 | 12 | 438 |
| 92aec5d, with stamps | 33.4 | 51 | 13,554 | 9,909 | 2,491 | 878 | 12 |
| 70ec3c9, with stamps | 9.9 | 65 | 912 | 0 | 139 | 12 | 461 |
| 70ec3c9, again | 9.3 | 64 | 832 | 0 | 133 | 12 | 436 |
| 92aec5d, again | 31.9 | 50 | 13,674 | 9,964 | 2,527 | 892 | 10 |

- **Beside the others:** 8.5 % is less than Lighthouse's 13 to 14 % and more than Nimbus's 5 %
  [above](#beside-five-clients-on-a-public-devnet), but those were measured on another machine,
  in other hours, so this compares only roughly.
- **Where it went:** 33 threads of 92aec5d slept 195 times a second each, 0.46 % of a core each
  and 15 % in all. The reader of the QUIC socket, the saver and the executor slept about 885
  times a second each, 2.2 to 3 % each. In 70ec3c9, 61 of the 64 threads took less than 0.05 %.
- **What is left:** the chain's thread, 5.3 % of a core, still wakes every 5 ms when nothing
  comes, as some of what it does is due at times that only its loop knows: about 200 of the 438
  `futex` calls a second. In a profile of it over 60 s, 59 % of its time went to the arithmetic
  of BLS, checking signatures, and about 21 % to the steps that each of its rounds takes. So
  waking it only when something is due would save about 1 % of a core. The network's thread
  took 2.1 % and made 104 of the `futex` calls.
- **More threads:** each TCP connection now has a thread that reads and one that writes, and
  each listener one that accepts. They sleep in the kernel, with a timeout of 250 ms to see
  whether the connection is still used: the 12 `accept4` calls a second are three listeners,
  each looking four times a second. With the 76 connections at most that the default of
  `--discovery.target-peers` allows, that is about 150 threads, where QUIC needs none of them.

**Sooner:** in the runs with stamps, the build stamps each item as it is put in a queue and
counts how long it waited until it was taken, in steps of a quarter of a power of two, so to
about 10 %. Those builds are only for measuring. Over the 25 minutes, in microseconds, as the
median, the time that nine of ten waited at most, and the mean:

| Queue | 92aec5d | 70ec3c9 |
|---|---|---|
| Datagrams of QUIC, to the network's thread, 100 a second | 959, 1,919; 1,049 | 87, 207; 121 |
| Orders of the chain's thread, to the network's | 959, 1,919; 1,028 | 87, 175; 102 |
| News from the network, to the chain's thread | 3,839, 22,527; 8,540 | 1,407, 22,527; 7,706 |
| Jobs of the saver | 575, 959; 576 | 119, 207; 125 |
| What the saver saved, to the chain's thread | 3,839, 13,311; 5,766 | 119, 9,215; 2,680 |
| Jobs of the executor, which hands payloads to the execution client | 575, 1,151; 549 | 119, 207; 124 |
| What the executor did, to the chain's thread | 4,607, 13,311; 6,130 | 175, 15,359; 4,722 |
| Wishes for blobs, to the fetcher | 2,303, 4,607; 2,470 | 143, 175; 133 |
| Blobs that the fetcher found, to the chain's thread | 4,607, 13,311; 8,117 | 6,655, 11,263; 10,776 |
| Datagrams of discovery, to the network's thread, 4 a second | read on each pass | 119, 207; 148 |

- An item that waits for a thread that sleeps is taken within about 0.1 ms, where it waited up
  to the length of the pause before. What waits longer waits for the chain's thread while it
  works: nine of ten news waited 22.5 ms or less in both versions.
- **Worse:** blobs that the fetcher found waited longer for the chain's thread, 6.7 ms against
  4.6 by the median, over about 110 of them in each run. The fetcher now takes the wish at once,
  so its answer likely comes while the chain's thread still works on the same block. The time
  from a wish to its answer being used wasn't measured as a whole.
- **Blocks and payloads**, in seconds after the start of the slot, by the median and the time
  that nine of ten had, for the three pairs of runs in their order:

  | Pair | Blocks, 92aec5d | Blocks, 70ec3c9 | Payloads there, 92aec5d | Payloads there, 70ec3c9 |
  |---|---|---|---|---|
  | First | 0.187 / 0.69 | 0.182 / 0.65 | 0.638 / 1.15 | 0.634 / 0.99 |
  | With stamps | 0.190 / 0.64 | 0.171 / 0.63 | 0.514 / 0.84 | 0.503 / 0.93 |
  | Again | 0.179 / 0.65 | 0.172 / 0.64 | 0.584 / 0.91 | 0.515 / 0.91 |

  In each pair, 70ec3c9 was ahead by the median, by 5 to 19 ms for blocks and by 4 to 69 ms for
  payloads (`execution_payload_available`), but not always by the time that nine of ten had.
  The three runs of 92aec5d, in different slots, were up to 0.12 s apart, so three pairs don't
  show that this is more than chance.
- **Builds:** both were built by Cargo with both patches for this devnet's
  [older rules](NETWORKS.md#public-networks), so they have no proofs. Built by Rattle,
  70ec3c9 has them.

```sh
tools/node_load.py measure PID 1500 OUT.json http://127.0.0.1:PORT
tools/node_load.py compare BEFORE.json AFTER.json
```

### Less CPU at the head

b23bb1d took 6.8 % of a core [beside five clients](#beside-five-clients-on-a-public-devnet), where
Nimbus took 5.3 %, and d056e2e, which came after it, 6.5 to 7.0 % in the runs below. Three
changes on it:

- **The chain's thread sleeps until something is due** (f898794). It waited 5 ms at most for
  news, as [above](#threads-that-sleep-until-there-is-work). Now it sleeps until news come or
  until the next moment that its loop knows of, and looks again after 100 ms at most for what it
  can't foresee, such as the pool's requests.
- **Votes use the hashes of messages that others signed just before** (fe932be). Most votes of
  a slot sign the same message. Nimbus, Lodestar and Lighthouse check the votes that wait at the
  same time in one batch, Nimbus with one hash for those that sign the same message, but none
  keeps a hash from one batch to the next. This node keeps the last 16, ready for the pairing,
  so that a vote that comes alone needn't hash its message again: on a laptop, a signature
  alone takes 698 µs with a kept hash and 940 to 990 µs without.
- **The news for the API looks up a head's state root only for a new head** (52f002b), and not
  each time the chain's thread wakes.

And two changes to the libraries, which this repository has used since [pull request
48](https://github.com/alt-research/eth-cl-rattle/pull/48), and which were on branches of their
own in these runs: in discv5-rattle, the round keys of AES made from 16 bytes and not from batches of 128 (on
a laptop, a header is masked in 3.6 µs in place of 12.0), and the records in answers checked
once while they are kept; in quic-rattle, `deadline()` without a vector (8 to 11 ns a call in
place of 32 to 36).

On December 24, 2026 (UTC), the builds followed the public `hegota-devnet-0` at the same time
from one machine with 32 vCPUs, each with an eth-rattle of its own, without validators, and were
measured once they had followed the head for 5 minutes. Most of them asked for no older blocks,
by a change only for measuring, so that nodes that started from a checkpoint did no backfill.
For the first 11 minutes of run 1, nodes of another test still caught up on another network on
the same machine, whose load was up to 74 then; in runs 2 to 5 it was 23 at most. Blocks and
payloads (`execution_payload_available`) are in seconds after the start of the slot, by the
median and the time that nine of ten had, over the same slots for all nodes of a run.

**Each change alone**, in two runs of 25 minutes over 118 slots each:

| Run | Build | CPU, % of a core | Chain's thread | Network's thread | Block | Payload |
|---|---|---|---|---|---|---|
| 1 | d056e2e | 6.86 | 3.68 | 2.35 | 0.19 / 0.66 | 0.63 / 1.17 |
| 1 | With the sleep | 5.88 | 2.36 | 2.64 | 0.18 / 0.68 | 0.63 / 1.16 |
| 1 | With the kept hashes | 6.87 | 3.42 | 2.57 | 0.18 / 0.65 | 0.60 / 1.17 |
| 1 | With both | 5.52 | 2.23 | 2.40 | 0.18 / 0.65 | 0.58 / 1.15 |
| 2 | d056e2e | 6.53 | 3.55 | 2.23 | 0.16 / 0.65 | 0.54 / 1.03 |
| 2 | With the discv5 branch | 6.78 | 3.48 | 2.47 | 0.17 / 0.65 | 0.55 / 0.96 |
| 2 | With fewer lookups | 6.98 | 3.55 | 2.60 | 0.16 / 0.65 | 0.54 / 0.95 |
| 2 | The three, fewer lookups and the discv5 branch | 5.10 | 2.12 | 2.21 | 0.16 / 0.64 | 0.55 / 0.96 |

**All together**, in two runs of 30 minutes over 142 slots each, the last one with the three
changes as they are on this branch:

| Run | Build | CPU, % of a core | Chain's thread | Network's thread | Block | Payload |
|---|---|---|---|---|---|---|
| 4 | d056e2e | 6.95 | 3.60 | 2.48 | 0.17 / 0.65 | 0.57 / 1.05 |
| 4 | d056e2e | 6.77 | 3.55 | 2.37 | 0.17 / 0.64 | 0.58 / 1.01 |
| 4 | The three, with fewer lookups | 5.39 | 2.00 | 2.50 | 0.16 / 0.65 | 0.57 / 1.04 |
| 4 | The same, with both library branches | 5.19 | 2.06 | 2.24 | 0.17 / 0.65 | 0.58 / 1.00 |
| 5 | d056e2e | 6.66 | 3.47 | 2.34 | 0.17 / 0.64 | 0.60 / 0.99 |
| 5 | d056e2e | 6.85 | 3.42 | 2.55 | 0.17 / 0.64 | 0.58 / 1.06 |
| 5 | The three | 5.04 | 1.93 | 2.26 | 0.17 / 0.65 | 0.60 / 1.03 |
| 5 | The three, with both library branches | 4.94 | 1.97 | 2.10 | 0.17 / 0.65 | 0.58 / 1.06 |

**With all blocks back to slot 0**, and with backfill as it is, one build at a time in the
folder of the node that had fetched them, with its own key, in the same runs:

| Run | Build | CPU, % of a core | Chain's thread | Network's thread | Memory, MB |
|---|---|---|---|---|---|
| 3 | The three, fewer lookups, both library branches | 5.56 | 2.13 | 2.52 | 73 |
| 4 | d056e2e | 7.28 | 3.66 | 2.69 | 73 |
| 5 | The three | 5.51 | 1.95 | 2.65 | 72 |

- **What helped:** the sleep, by 1.0 % of a core in run 1, and 1.3 % in the chain's thread.
  The kept hashes, by 0.26 % in the chain's thread alone, and by 0.36 % of a core on top of the
  sleep. The news for the API wasn't measured alone: it saves two lookups each time the chain's
  thread wakes. Together, the three took 1.6 to 1.8 % of a core less than d056e2e in run 5,
  about a quarter, and 1.4 to 1.6 % in run 4 with the lookups. With both library branches, the
  node took 4.94 %, and with backfill 5.51 %, where d056e2e took 7.28 % in run 4.
- **What didn't:** a lookup every 30 s after one that found only known nodes, as Lighthouse
  waits for its heartbeat then. Its node took 0.45 % more than d056e2e in run 2, and over 10
  minutes of run 4 the two nodes with it sent and got 6,174 and 6,483 packets of discovery, and
  the three without it 5,409 to 6,048. So the lookups weren't what discovery spent its time on,
  and that change isn't in. The discv5 branch didn't show alone either: in profiles of a minute,
  AES took 5.8 % of the network's thread before and 1.8 % after, about 0.1 % of a core.
- **Worse, or not measured:** in run 5, nine of ten blocks had come by 0.652 and 0.654 s with
  the changes, and by 0.641 and 0.644 s with d056e2e, but not so in run 4 (0.647 against 0.644
  and 0.648), and slot by slot their blocks and payloads came within 1 ms of d056e2e's by the
  median, as d056e2e's two nodes did of each other. In run 1, the node with the sleep alone had
  payloads 8.9 ms later than d056e2e by the median, slot by slot. The node on port 26200, where it
  ran, had the busiest network's thread of runs 1 and 2 whatever it ran, so a difference of 0.3 %
  of a core between nodes of one run can be the ports. What the chain's thread can't foresee,
  such as the pool's requests, now waits up to 100 ms and not 5 when no news come: at the head
  that didn't show, and while catching up it wasn't measured. The 16 kept hashes take about
  20 KB each, 0.3 MB in all: at the end of run 1, the two nodes with them had 55.2 and 55.3 MB,
  and the two without 55.0.
- **Copies with other keys** of the full folder fetched the columns of their own custody back to
  slot 0, which took 33 to 36 % of a core and 1.8 to 1.9 GB, so only the node with the folder's
  own key could run a build with backfill.
- **What is left,** in profiles of a minute of the build with both library branches: the
  chain's thread spent 60 % of its time on the arithmetic of BLS and 8 % on SHA-256; the
  network's thread spent 19 % in `malloc` and `free`, 15 % in QUIC, 3.7 % on secp256k1 and 3.1
  % on ChaCha20.
- **Builds:** all were built by Cargo with both patches for this devnet's
  [older rules](NETWORKS.md#public-networks), so they have no proofs. Built by Rattle, f898794,
  fe932be and 52f002b have them.

**Timers and random bytes only when something needs them.** The network's thread worked out the timer of
each QUIC connection twice in each of its turns, and read 32 bytes from the system's random device for each
datagram. Now a connection's timer is worked out again only after something came or went, a timer ran,
or the connection ended, and new random bytes are read only after an answer had some of them in it. Two
nodes on the public `hegota-devnet-0` on December 25, 2026, from 06:30 UTC, one with each version, 20 minutes
each way:

| | Before | Now |
|---|---|---|
| First round, CPU in % of a core, and per packet | 4.49, 167 µs | 4.21, 159 µs |
| Second round, with the nodes swapped | 4.72, 172 µs | 4.53, 189 µs |
| The two functions alone, in 120 s of each round | 0.14, 0.19 | 0.02, 0.01 |

So the two functions are nearly free now. The whole node took less in both rounds, but the packets
that peers send make as much of a difference, and per packet the second round doesn't show it.

`round_quic` in the tests of `crates/link` compares the timer that is kept with a new one before and
after each flight. With the update left out in any one of its five places, tests fail.

**Nothing twice.** Four changes from December 25, 2026, each for work that the profile of a node on
the public `hegota-devnet-0` showed twice or for nothing:

- **Connections with nothing to send** (quic-rattle 6c57b49). The network's thread asks each QUIC
  connection for datagrams in each of its turns, 400 times a second for each of 24 connections, to
  send 275 datagrams a second in all. Now one with nothing to send says so at once.
- **A vote's signature is decoded once** (a7eea2b). The check of the gossip decoded it, and the pool
  from which blocks are made did so again.
- **The final block is looked for once** when a head is chosen, and not again for each block
  (a7eea2b).
- **A node that dials again while it is here** gets no answer (554c285). Two nodes of the devnet did
  so, together about four times a second. Each time, both sides did a full handshake, about 2 ms of
  CPU for this node, only to find that they were connected. Now, once a node was turned away, new
  connections from its address get no answer for a minute, unless the node may come in again. In 14 minutes with that, 12 were turned away, where 150 had been in 40 seconds.

Two nodes without validators on the same devnet, one with 63b3590, the older version, and one with
the first three changes, for 20 minutes, and then the other way round. The parts are from profiles
of two minutes of each round, in % of a core:

| | Before | Now |
|---|---|---|
| First round: CPU, packets in and out a second | 3.86, 135 and 135 | 3.50, 119 and 114 |
| Second round | 3.84, 138 and 137 | 5.33, 388 and 239 |
| Asking connections for datagrams, both rounds | 0.24, 0.19 | 0.06, 0.16 |
| Choosing the head, both rounds | 0.035, 0.037 | 0.012, 0.010 |

- **The second round** went against the new version: it got almost three times the packets of the
  other node, for no more gossip and nothing more on its disk. The reason isn't known. A third run,
  with all four changes, was made to catch that again, with the packets by peer. In 41 minutes there
  was nothing like it: the new version took 3.62 % and the older one 3.81 %, with 122 and 128
  packets in a second, and the new one took less in 35 of the 41 minutes.
- **Decoding once** doesn't show here, as only a node with validators has that pool. In the profile
  of one with eleven, the second decoding was 2.7 % of its CPU.

`a_decoded_signature_only_counts_for_its_own_bytes`, `a_checkpoint_is_found_for_all_blocks_at_once`,
`the_head_builds_on_the_final_block` and `a_node_that_is_here_cannot_make_work_by_dialing_again`
test the new rules. Of thirteen mistakes made in the new rules on purpose, the tests notice twelve.
The last one looks for the final block also before any epoch is final, which neither our own nor the
official tests notice. That rule is the specification's and as it was.

**Older columns and payloads beside the chain.** A new node takes part at the head within a minute, and
then fetches weeks of older blocks, columns and payloads. In a profile of 17 minutes on Hoodi, the proofs of
these older columns took 67 % of the time that the chain's thread spent in steps of over 3 ms, since it checked them
one at a time. Now:

- The columns of all blocks of an answer are proved together, on a thread of their own. If that fails,
  each block is checked alone, and then each column, so that only the node that sent a wrong one
  is blamed, and the right ones are kept.
- The signatures of an answer's older payloads are checked together on that thread too.
- An older block isn't hashed again for its signature, nor are columns that were checked when they were
  read from the disk, which leaves three of four times that the packing of columns hashed each one.

One thread of an AMD EPYC 7B12, with 16 blocks of 6 blobs, in ms for each column:

| Columns of each block | One at a time | Those of a block together | Those of all 16 blocks together |
|---|---|---|---|
| 1 | 4.78 | the same | 1.63 |
| 4 | 4.80 | 1.93 | 1.07 |
| 8 | 4.82 | 1.42 | 0.94 |

Then the version before, one with the first of the changes, and Lodestar, on one machine on Hoodi on December 25,
2026, for 30 minutes from 21:54 UTC. All three had started new 5 minutes before. The times are after the start
of a slot, by the median and for nine of ten:

| | Before | Columns beside the chain | Lodestar |
|---|---|---|---|
| CPU, % of a core | 67.6 | 53.1 | 69.3 |
| Memory, MB | 2,194 | 2,195 | 3,317 |
| Size of its folder at the end, MB | 2,412 | 2,956 | 198 |
| New head, s | 1.001 / 1.820 | 0.981 / 1.810 | 1.038 / 1.946 |
| Block, ms after Lodestar's, by the median of 144 | -37.5 | -51.0 | |
| Payload, ms after Lodestar's, by the median of 143 | -40.0 | -26.0 | |

- **What it brings:** a fifth less CPU, while the node fetched more older data in the same time. In the first
  minutes, when it fetches the most, the chain's thread took 93 s of CPU where it had taken 163 s.
- **What it doesn't:** a node that has all older data does nothing of this, so its CPU at the head is as
  it was. Payloads came 10 ms later than with the version before, by the median (3 to 22 ms with 95 %
  confidence), and blocks 11 ms sooner (9 to 14 ms). Two nodes with the same program differed by 13 and
  7.5 ms in a run before, as each has its own peers.
- **Not measured alone:** the signatures of payloads, and the hashes that are left out. In the profile of
  the second node while it fetched, those signatures took 5.2 % of a core on the chain's thread, the
  hashes of blocks 0.6 %, and one hash of each column up to 1 % on the thread that packs them.

`columns_of_several_blocks_at_once`, `wrong_columns_are_found_in_each_block`,
`an_answer_ends_after_its_columns`, `columns_are_checked_beside_the_chain`,
`late_columns_belong_to_nobody`, `payloads_of_older_blocks_come_from_others` and
`a_wrong_payload_leaves_the_others` test the new rules, with nodes that lie about columns, their
paths, or payloads. Of nineteen mistakes made in the new rules on purpose, the tests notice all.

**Less memory with large states.** The hash tree of a long list kept all of its hashes, from those of two chunks on. For
lists of numbers, such as balances, the lowest four levels took almost as much memory as the numbers. Now the tree of such
a list keeps its hashes from the fifth level on, one for each kilobyte of numbers, and works out those below
again where a number changes. Lists of validators and of other items are as before.

With 110 blocks of Hoodi and all 111 states kept, as [above](#the-states-of-many-blocks), on an Intel Xeon at 2.2 GHz. Two
runs of each gave the same memory:

| | Before | Now |
|---|---|---|
| Memory with one state, MB | 678 | 646 |
| Memory with all 111, MB | 1,544 | 1,149 |
| Applying a block, by the median of three runs, ms | 6.9, 6.7, 7.0 | 7.1, 6.5, 6.9 |
| Checking a block, by the median of three runs, ms | 16.4, 16.7, 16.4 | 16.5, 16.4, 16.0 |

Then the version before, this one, Lodestar and ethlambda, on one machine on Hoodi on December 26, 2026, for 30
minutes from 00:03 UTC, 15 minutes after the last of them had reached the head. The times are after the start of a
slot, by the median and for nine of ten:

| | Before | Now | Lodestar | ethlambda |
|---|---|---|---|---|
| Memory, MB, by the median and at most | 2,402 / 2,525 | 1,899 / 1,922 | 3,631 / 3,698 | 1,797 / 2,371 |
| CPU, % of a core | 42.6 | 42.1 | 73.6 | 115.7 |
| New head, s | 1.079 / 1.789 | 1.129 / 1.788 | 1.147 / 1.808 | 1.202 / 1.857 |
| Block, ms after Lodestar's, by the median of 141 | -19 | -14 | | 56 |
| Payload, ms after Lodestar's, by the median of 141 | 15 | -2 | | 1 |

- **What it brings:** 503 MB less, a fifth, for the same CPU.
- **What it doesn't:** ethlambda still took 102 MB less by the median. At most, it took 449 MB more.
- **Arrival times** say nothing about the change. Between the two versions of this node, blocks differ by 4 ms and
  payloads by 9 ms. Two nodes with the same program differed by 13 and 7.5 ms in a run before.

A third version of this node gathered votes for up to 50 ms instead of 10, to check more signatures together. Its
chain's thread took 4 % less CPU, but the whole node took 46.4 % of a core and also received more data, and
payloads came 42 ms later than with 10 ms. So it stays at 10.

`updates_agree_with_roots_from_scratch`, `whole_trees_can_be_changed_later` and `parts_with_other_levels_are_refused`
test trees that keep their hashes from each of the eight levels on. Of eight mistakes made on purpose, the tests notice
six. The other two change no result, only the memory or the time.

**Memory that was freed.** All numbers for Hoodi above are of Cargo's builds, whose allocator is that of glibc. The
programs with proofs have Rattle's. Both keep much of what the node has freed: of about 1,900 MB that a Cargo build took,
1,193 were in use. The program with proofs now gives freed memory back to Linux once an epoch, on the chain's thread,
late in a slot after the epoch's first. For Cargo's builds, `MALLOC_ARENA_MAX=2` in the environment does more.

Three runs on one machine on Hoodi on December 26, 2026, each for 30 minutes, from 07:23, 09:13 and 10:02 UTC. Memory in MB,
by the median and at most:

| Node | First run | Second run | Third run |
|---|---|---|---|
| With proofs, before | 1,580 / 1,622 | 1,568 / 1,600 | 1,522 / 1,570 and 1,548 / 1,640 |
| With proofs, now | – | 1,399 / 1,506 | 1,378 / 1,454 |
| Cargo's build | 1,864 / 1,885 | – | – |
| Cargo's build with `MALLOC_ARENA_MAX=2` | 1,125 / 1,184 | 1,151 / 1,168 | – |
| ethlambda | 1,811 / 2,410 | 1,778 / 2,369 | – |
| Lodestar | 3,791 / 3,818 | 3,561 / 3,647 | 3,422 / 3,718 |

The version in the second run did the same as this one, but had no test yet. The one in the third run also noted how
long it took to give memory back.

- **What it brings:** 144 to 170 MB less, about a tenth.
- **What it costs:** 19 to 32 ms on the chain's thread, seven times in the third run and the 10 minutes before it, once in each
  epoch. The whole node took 39.3 % of a core there, and the two with the version before took 38.8 and 40.2.
- **What it doesn't:** it still takes about 250 MB more than Cargo's build with that setting. Only the chain's thread
  gives back what it freed itself, and small pieces that are in use keep whole blocks of 2 MiB.
- **Time:** by the median, blocks came 37 and 28.5 ms before Lodestar's in the two runs, and with the version before
  46, 41.5 and 26 ms. Payloads came 11 ms before Lodestar's and 5.5 ms after, and with the version before 15 and 1 ms
  before, and 7 ms after. That is within what nodes with the same program differ by.

`memory_is_given_back_once_an_epoch` tests when that happens, and notices all three mistakes made in it on purpose.

**Half of each decoded key.** A node keeps the public keys of all validators as points, since decompressing one takes a
square root. Hoodi has about 1.74 million. For each, the table held the key's 48 bytes and both coordinates of its point,
152 bytes in all. But x is in the key's bytes already, and takes one multiplication to get from there. So now only y is
kept beside them, which makes 96 bytes. The table's places take four bytes each and not eight. That should save
about 110 MB on Hoodi.

Two runs on one machine on Hoodi on December 26, 2026, each for 30 minutes: from 11:11 UTC with this version beside two nodes
with the version before, and from 12:24 UTC with two nodes beside one with the version before. All are programs with
proofs. Those of the second run also noted the steps of each payload:

| | Before, first run | Now, first run | Before, second run | Now, second run |
|---|---|---|---|---|
| Memory, MB, by the median | 1,422 and 1,399 | 1,303 | 1,432 | 1,361 and 1,364 |
| Memory, MB, at most | 1,508 and 1,515 | 1,387 | 1,528 | 1,420 and 1,458 |
| CPU, % of a core | 46.9 and 47.3 | 42.2 | 44.4 | 40.0 and 39.6 |
| Received, KB/s | 1,263 and 1,325 | 1,098 | 1,438 | 1,171 and 1,159 |
| Block, ms after Lodestar's | -23.5 and -34 | 1 | -28 | -31 and -3 |
| Payload, ms after Lodestar's | 23 and 13.5 | 109 | -3 | -38 and -4 |
| From a payload's last piece to its announcement, ms | – | – | 5.8 | 5.8 and 6.1 |

- **What it brings:** 68 to 119 MB less. ethlambda took 1,778 and 1,801 MB in these runs, and Lodestar 3,699 and 3,869.
- **What it costs:** in four runs each over 109 blocks of Hoodi, one after the other, checking a block's signatures took 16.6 to
  18.7 ms by the median, and 16.2 to 16.9 with the version before. Applying one took the same.
- **CPU:** the nodes with this version also received less data, so the lower numbers don't show that it takes less.
- **Late payloads in the first run** weren't this program's doing, as the second run shows: there, both nodes with this
  version had them no later, and all three took the same time from the last piece to the announcement. The three nodes got a
  payload's message 23 to 28 ms apart by the median, on the same machine. Each has its own peers.

`keys_come_back_from_their_half` tests that, also with bytes that are no valid key. Of five mistakes made on purpose in the
half keys and in the table's places, the tests notice all.

**A node that hangs up at once.** A node of the public `hegota-devnet-0` dialed ours again and again over QUIC, and
hung up itself after about 68 ms, one round trip: 364 times in 28 minutes. Each time costs both sides a full
handshake. Now, once a node has left three times in a row within a second, new connections from its address get
no answer for a minute. `a_node_that_hangs_up_at_once_gets_a_rest` tests that, and notices all four mistakes made in it on
purpose.

**Payloads only for this node's own validators.** From Gloas on, all proposers tell by gossip what they want of their
payloads, on Hoodi for 31 slots at once. This node took each of them for a validator of its own. So in every
slot it moved a state on and had the execution client begin a payload that nobody would ask for, and it could hold back
a late head to build on the one before. Now only validators count that were handed in over the Beacon API, with their fee
recipient or their preferences.

**An epoch started once.** At the end of each epoch, the chain's thread worked out the next epoch twice: 8 s into the last
slot for such a payload, and again for the first bid. In between, votes and blocks waited. Now it does that once, at
three quarters of the slot, or sooner if a bid or a validator of this node needs it.

**Weak heads.** To see whether a late head is weak, the node looked through its slot's committees for validators who had
signed twice, in each count of the votes, which took 1.6 % of a core in a profile. Those can only make a head stronger, so
now it only looks for them if the head is weak without them.

The version before, an earlier version of these changes (its commits up to 144b0e8) and Lodestar, on one machine (an
Intel Xeon at 2.2 GHz) on Hoodi on December 26, 2026, for 30 minutes from 05:22 UTC, 15 minutes after the last of them had
reached the head. The version before also wrote down its long steps:

| | Before | Now | Lodestar |
|---|---|---|---|
| The next epoch, ms on the chain's thread, by the median of 5 epochs | 1,919 (1,780 to 2,090) | 594 (589 to 676) | |
| CPU, % of a core | 54.1 | 50.5 | 71.3 |
| Memory, MB, by the median and at most | 1,793 / 1,860 | 1,784 / 1,873 | 3,502 / 3,726 |
| New head, s, by the median and for nine of ten | 1.009 / 1.611 | 1.000 / 1.642 | 1.014 / 1.634 |
| Block, ms after Lodestar's, by the median of 144 | -19 | -10.5 | |
| Payload, ms after Lodestar's, by the median of 144 | 15.5 | 6 | |

- **The next epoch's times** in the second column are those of a version that wrote down its long steps, too, and lacked
  only the change for weak heads. It ran beside the others and took 53.1 % of a core.
- **Both versions were still fetching older data**, which is most of the difference to the 42 % above.
- **Arrival times** are as before: these differences are no larger than those between two nodes with the same program.

`a_late_block_stays_for_the_proposers_of_others`, `who_hands_in_preferences_works_here`,
`a_proposer_that_the_head_does_not_know_may_be_ours` and `an_epoch_is_started_once` test the new rules. Of six mistakes
made in them on purpose, the tests notice all.

**Older blocks' signatures beside the chain.** A node that starts new checks the proposers' signatures of all older blocks
that it fetches, which took 3.9 % of a core on the chain's thread. Now the thread that proves their columns checks
them, all those of an answer together, and only if that fails one by one, up to the first bad one. Blocks are saved
once they are checked, and one batch waits at a time.

**Votes without a state of their own.** A few validators miss an epoch's first block, and vote for the one before it as the
epoch's start. To find their committees, the chain's thread worked out the epoch again from that block: 799 and 809 ms at the
start of a slot in two nodes on Hoodi, and one more large state in memory. Now it asks the state after
that block for its committees, which knows them one epoch ahead. Only votes for a block from two epochs before or
more, or from before a fork, still need a state of their own.

Two runs on one machine on Hoodi on December 26, 2026, each for 30 minutes with nodes that had started new about 25 minutes
before, from 06:23 UTC beside one node with the version before, and from 08:19 UTC beside two of them. These are Cargo's
builds. The times are by the median, and those after Lodestar's are of the same blocks:

| | Before, first run | Now, first run | Before, second run | Now, second run |
|---|---|---|---|---|
| CPU of the chain's thread, s | 311 | 305 | 368 and 360 | 329 |
| CPU, % of a core | 33.9 | 36.0 | 49.9 and 48.4 | 47.6 |
| Received, KB/s | 620 | 772 | 1,320 and 1,284 | 1,234 |
| Block, ms after Lodestar's | -8 | -24 | -50 and -36 | -50 |
| Payload, ms after Lodestar's | 65 | 91.5 | 41.5 and 55.5 | 1.5 |

- **What it brings:** the chain's thread did 9 % less in the second run, and 2 % less in the first one, in which the node
  with this version fetched a quarter more older data.
- **What it doesn't:** the whole node takes about as much CPU as before, since the work moved to another thread. It is
  no faster with payloads either. They came 33 ms later than with the version before in the first run, and 41 ms
  sooner than with one of the two in the second. Three nodes with the same code differed by 35 ms in a run between these two.
- **Not measured:** how long the long steps are now, since none of these nodes noted them.

`older_blocks_wait_for_their_signatures`, `checked_blocks_wait_for_the_writer`, `blocks_count_until_one_is_not_signed`,
`signatures_count_up_to_an_unknown_proposer`, `a_checked_vote_seldom_needs_its_checkpoint_s_state` and
`a_checked_vote_across_izar_needs_its_checkpoint_s_state` test the new rules, with nodes that send blocks with wrong
signatures. Of nine mistakes made on purpose in the signatures, the
tests notice eight. The ninth doesn't wake the thread for new blocks, so that they only wait longer. They notice all six
made in the votes.

### A vote that comes again

From Electra on, a single vote names its validator. Once a vote has passed all checks,
the node can ignore another from that validator for the same target epoch before looking
up the block or committee. Two votes in one batch still have to be compared when their
signatures are known. A node with a slasher keeps checking possible conflicts as before.
When the committee is needed, the node now reads it without making a copy.

On December 30, 2026, we timed the mainnet preset's `gossip_beacon_attestation__valid`
case of each fork below, with Cargo release builds of 783aaee and this change. One thread
called `single_attestation_unsettled` 200 times to warm up and 200 more to time the checks
before signature verification. Then it accepted the vote once. After 1,024 repeats it timed
50,000 calls of `single_attestation` on the same vote. Each had to say it was known. The
slasher was off.

Medians per call on one core of each shared machine. The two builds took turns going first,
in six pairs on the Xeon and 24 on the EPYC.

| CPU and fork | Known before, ns | Known now, ns | Fresh before, µs | Fresh now, µs |
|---|---:|---:|---:|---:|
| Xeon, Electra | 3,152 | 76 | 475.10 | 506.02 |
| Xeon, Gloas | 3,195 | 71 | 488.53 | 490.80 |
| Xeon, Izar | 3,505 | 75 | 35.16 | 33.80 |
| EPYC, Electra | 1,885 | 53 | 280.81 | 297.73 |
| EPYC, Gloas | 1,919 | 53 | 293.28 | 295.50 |
| EPYC, Izar | 1,906 | 52 | 21.29 | 21.15 |

Recognizing the duplicate was about 35 to 47 times faster. The first checks on a fresh
Electra vote took about 6% longer on both machines. After the workspace tests ended, we ran
another 16 rounds per fork on the EPYC, twice per build in each round, reversing the order
each time. The duplicate was faster in all 48 rounds. The medians for fresh votes went from
181.02 to 180.66 µs on Electra, 179.02 to 180.06 µs on Gloas, and 12.41 to 12.98 µs on
Izar. We see no consistent gain on fresh votes.

These times are for one vote with its data still in memory. How often a live node gets a
duplicate and how much CPU it saves there remain unmeasured.

## The pause of attester slashings

From January 7, 2027, blocks of mainnet, Sepolia and Hoodi can't slash attesters until Izar
([EIP-8560](https://eips.ethereum.org/EIPS/eip-8560)). The epoch comes from the network's
`config.yaml`, or is filled in for these three if their file is from before the change. Tests of our own
cover the epoch before, the first one and Izar's first, in fork choice, gossip, the pools for blocks and the
reading of settings, and `--disable-eip-8560` in `beacon node` and `beacon follow`. We made 17 mistakes
there on purpose, such as going by the clock instead of the block's slot, and seven in what else v1.7.3
changed. The tests notice all 24. No public network has had the pause yet, so it wasn't seen on one.

## Izar

Izar is the draft of the fork after Heze. The specs have tests for it since v1.7.2. All 9,320 of
v1.7.3 pass, with the program built with proofs, and they are counted [above](#results)
too:

```sh
bazel-bin/tests/conformance/conformance consensus VECTORS/consensus/tests '*/izar'
```

| Suite | Minimal | Mainnet |
|---|---|---|
| `ssz_static` | 6,603 | 349 |
| `operations` | 394 | 353 |
| `epoch_processing` | 159 | 148 |
| `sanity`, `finality`, `random` | 102 | 93 |
| `rewards` | 46 | 46 |
| `fork`, `transition` | 77 | 72 |
| `fork_choice` | 96 | 66 |
| `fast_confirmation` | 196 | – |
| `networking` | 260 | 260 |

- **What such cases don't notice:** before the release, we made 8,185 with the specs' own generator,
  for the minimal preset. Then we broke twelve rules of Izar's fork choice on purpose, one at a time,
  and seven of those got past all cases. Tests of our own in
  [fork choice](../crates/fork_choice/src/tests.rs) now find them. Of 21 broken rules for gossip,
  each is found by a case or by a test of [our own](../crates/gossip/src/tests/izar.rs).
- **Signatures and secrets of proposers** were also checked against some that the library behind the
  specs made ([signatures.txt](../crates/xmss/src/signatures.txt)).
- **How a validator makes** its keys, signatures and secrets for RANDAO isn't in these cases. That is
  compared with what the specs' own code makes, in
  [xmss](../crates/xmss/README.md#what-is-tested) and [vrf](../crates/vrf/README.md#what-is-tested).

### Validators in Izar

`a_validator_goes_into_izar`, in [izar.rs](../bin/validator/src/tests/izar.rs), runs the validator
client with a made-up node, whose chain goes from Heze to Izar. The client signs with its BLS key
before the fork and with its post-quantum key after it: blocks, votes, votes on payloads, preferences
for builders, and the payloads of its own blocks. The test checks each signature against the registered
key, and that no leaf comes twice. When it ended, 74 leaves were used, and the file on the disk
said 137, since it is up to 64 ahead.

`make-key` was tried as a program, with keys of 2^21 and 2^22 signatures instead of 2^32. While it
made the larger one, it was killed eight times at random moments. It went on each time from the parts
that were on the disk, and in the end the two caches were, byte for byte, those of a run that nothing
stopped. [The README](../crates/xmss/README.md#how-fast) of `xmss` has the times: a whole
key would take one core of an M1 Pro about 82 hours.

Not tried: a whole key of 2^32 signatures, and validators in a network with other consensus clients.

### A network with Izar

On December 23, 2026, [a private network](NETWORKS.md#izar) of four of our nodes and validator clients
went from Heze to Izar at slot 80, over eth-rattle (twice), ethrex and Nethermind, with 32
validators each and the specs' minimal preset. It is only a test of our program with itself: no other
consensus client has checked these blocks. The keys had 2^12 signatures.

- **Registering.** The contract took 126 of 126 registrations within 31 seconds, in blocks that all
  three execution clients found valid. Two validators had been left without a new key.
- **The fork.** All 112 slots until the end had a block, 33 of them with Izar's rules, and all four
  nodes and execution clients had the same ones. Finality went on: epoch 12 was final in slot 112.
- **The two without a key** left at epoch 10, as the specs want. The other 126 stayed.
- **The validator clients** signed 131 rounds of votes and 112 of votes on payloads with the new keys
  in these 33 slots, without an error in their logs.
- **What it took.** Between 79 and 110 MB of memory for each node, and 21 to 29 % of a processor.

In the first try, all four nodes stopped at slot 80. The store read a block's slot and parent at fixed
places of its file, which are right only as long as signatures have 96 bytes. The official tests don't
use the store, so none had shown it. Now it reads where the block starts, and
`blocks_of_all_forks_are_known_by_their_bytes` in
[serve.rs](../bin/beacon/src/tests/serve.rs) saves and reads a block of each fork.

### A public network with Izar

Since December 28, 2026, ethPandaOps has run `orb-devnet-1`, a public devnet that has Izar's rules
from its first slot on. It is there to measure what post-quantum signatures cost. Lighthouse, Prysm,
Teku, Lodestar, Nimbus, Grandine, ethlambda and Silver make its blocks, with 45,216 validators, all
over Geth. On that day, v0.5.2 [followed it](NETWORKS.md#a-devnet-with-izar) without validators and
without an execution client:

- **The first state** has the root that the network names.
- **All 600 blocks of slots 1 to 640 are valid** by our rules, with the right roots. They are 350 MB in
  all, 1.6 MB the largest. `beacon blocks` took 21 s for them on one thread of an
  AMD EPYC 7B12, 35 ms each. More threads made it no faster, since it checks these signatures one after
  another.
- **From slot 0 to the head**, 630 slots, it took about a minute over the network, with 48 peers. At
  the head, it needed up to 265 MB of memory.
- **The same head.** For 70 moments in slots 635 to 689, we asked a public node for the block in the slot
  of our head. It was the same 62 times. The other 8 times, at 7 slots, that node had none yet. Later
  it had the same one for 6 of these slots. The block of the seventh, slot 674, was left out of the chain,
  which both nodes said later.

**It found a fault.** In these slots, our head went back to an earlier block three times. A node put only
aggregates into its fork choice, and single votes just into the pool for its own blocks. That hardly
shows until Heze, as aggregates bring nearly all votes in time. From Izar on there are none, so the
newest votes counted only once the next block had brought them. Now each checked vote counts
from the slot after its own on, wherever it came from, as the specs say and as Lighthouse and Lodestar do.
The official tests hand their votes to the fork choice itself, so none had shown it.
`single_votes_count_in_the_next_slot` in [arrival.rs](../bin/beacon/src/tests/arrival.rs) goes the whole
way from the gossip to the weights.

This is what the newest block weighed 0.35 s after the next slot had begun, in ETH, by the
`/eth/v1/debug/fork_choice` of both nodes:

| | Block of slot | Ours | The public node |
|---|---|---|---|
| Before | 735 | 0 | 31,213 |
| | 736 | 0 | 33,168 |
| | 737 | 0 | 23,045 |
| | 748 | 0 | 414,524 |
| After | 770 | 266,538 | 284,142 |
| | 771 | 309,651 | 323,271 |
| | 772 | 412,799 | 412,799 |
| | 773 | 148,049 | 148,049 |

The public address has several nodes behind it, and not each had counted all votes by then. For
older blocks, ours still weighed up to a third less until the next blocks brought the votes: some say
that a payload was there, and those only count once an execution client has found it valid.

**With an execution client**, we followed it again from slot 0 on the same day, with this change and
[eth-rattle](https://github.com/alt-research/eth-rattle) (its main branch with
[one more fix](https://github.com/alt-research/eth-rattle/pull/65)). It found all payloads up to block 794
valid, most in 4 to 20 ms, and both nodes had the same block in slot 859. The block before the newest one
then weighed 95 to 100% of what the public node said.

Not tested there yet: validators of ours.

### What Izar costs before it

Izar gives validators other keys and more fields, which networks before it shouldn't pay for. So
[a validator](../crates/types/src/validator.rs) still takes up 128 bytes: what is new sits behind a
pointer. The programs before (9f04381) and after, both built with proofs, ran in turns, three times
each, on 32 vCPUs. The state with a million validators is made up, and the blocks of Hoodi are 63
real ones, on 8 threads. These are the medians:

| | Before | With Izar |
|---|---|---|
| A million validators: a block whose committees are new | 189 ms | 193 ms |
| A block whose committees were seen before | 61 ms | 66 ms |
| The last slot of an epoch | 153 ms | 161 ms |
| Memory, at most | 673 MB | 674 MB |
| 63 blocks of Hoodi | 16.5 s | 16.6 s |
| Memory for them, at most | 773 MB | 774 MB |

The programs named [at the top](#tests) also ran in a private network without Izar, with the clients of
[`devnet/hegota-clients.yaml`](../devnet/hegota-clients.yaml) on December 23, 2026 (UTC): four of
our nodes beside ethlambda, Lighthouse, Teku, Lodestar, Prysm and Nimbus, and eth-rattle, ethrex,
Besu, Reth and Nethermind below them. Two of our nodes had our validator client, and the others
Lighthouse's and Teku's. We looked at slots 1 to 225, with Heze from slot 32 on. Each had a
block, all ten nodes and all execution clients had the same ones, and each payload was used, with
27,379 transactions and 2,893 blobs in all. In epochs 6 to 25, all votes, sync messages, blocks and
votes on payloads that were due came into the chain, for the validators of each of the ten nodes.

### The time that a block of Izar takes

From Izar on, each vote in a block has a post-quantum signature of 2,264 bytes, and checking one
takes 126 permutations of Keccak. The devnet `orb-devnet-1` of ethPandaOps has run the fork since
December 28, 2026, with eight clients. `beacon blocks` applied its first 600 blocks from the genesis
state on, with about 265 signatures in each. v0.5.2 and the version after it, both built with proofs,
ran in turns on that day (UTC), three times each, on a 2.25 GHz EPYC 7B12 with 32 vCPUs and a load of
3 to 6. These are medians:

| | v0.5.2 | After it |
|---|---|---|
| 600 blocks, one thread | 18.5 s | 6.0 s |
| 600 blocks, 8 threads | 18.2 s | 3.8 s |
| So a block, without the start, one thread | 30.4 ms | 9.4 ms |
| A block, 8 threads | 30.2 ms | 6.3 ms |

All runs found all blocks valid, with the same roots. What brought how much, by the first 200
blocks on one thread, by the median of nine runs:

| | Seconds |
|---|---|
| v0.5.2 | 6.31 |
| Signatures side by side, with [Keccak on four lanes](../crates/hashes/src/wide_keccak.rs) | 4.48 |
| The trees of a block's signatures, and the last pairs of a level, side by side | 3.68 |
| The sets of who votes keep their root | 3.38 |
| [A block's root](../crates/transition/src/rooted.rs) is worked out once | 2.45 |
| The draws of proposers and of who votes, eight at a time | 2.23 |

On 2, 4, 8 and 16 threads, the 200 blocks then took 2.07, 1.53, 1.33 and 1.45 s, by the median of
seven runs. So more than 8 don't help: the thread that applies the blocks is busy all the time, and
about half of that is SHA-256, for the most part for the block's root.

A signature alone takes 0.034 ms instead of 0.054, and 0.020 ms each with many others, by `speed xmss`
(the median of five runs). So 32 votes from gossip take 0.6 ms on one thread, and 256 take 5 ms, where
they took 1.7 and 14 ms. Cargo's build has no vectors, and with numbers in lists four side by side took
longer, so it still hashes one message after the other. Its 200 blocks went from 12.4 to 7.0 s, by the
rest.

Blocks from before Izar take as long as before. 63 of Hoodi and 81 of Sepolia had the same results with
both programs, five times each on 1 and on 8 threads. Applying one of Hoodi and checking it took 94 ms
with both on one thread, by the median of `speed apart`.

In 108 runs, blocks with one changed bit in a signature were refused: four of the first 60
blocks, at nine places each, on 1, 4 and 8 threads. Thirty-one mistakes were put in on purpose, one at a
time, such as two lanes mixed up, or a signature that nobody checks. One wasn't noticed at first: a
signature left out where the work is split between two threads. So there is now a test with a wrong one
at each place among up to 45, and each of the 31 is noticed.

Cargo's tests use the lists. The vectors are tested by the runs above, and by `speed xmss`, which also
checks nine signatures with each of them wrong in turn.

## Over QUIC

On December 22, 2026 (UTC), in the private network of [`devnet/quic.yaml`](../devnet/quic.yaml):
Lighthouse, Prysm, Teku, Nimbus, Lodestar, Grandine and ethlambda, each with geth, and two of this
node with eth-rattle. Lighthouse and our first node keep all columns. The network has the mainnet
preset, Fulu from the start, and spamoor's transactions and blobs all along. All nine nodes ran on
one machine, which was busy with other work too. [NETWORKS.md](NETWORKS.md#over-quic) says how to
start it.

The programs were built with proofs by Rattle 3237c14, with quic-rattle 77abb89 and tls-rattle
43f523e. That was before two changes of quic-rattle in 66c0d72. Since then, our connections put
ChaCha20-Poly1305 first, where AES-128-GCM could win before, and it is about 75 times slower here.
And an acknowledgement no longer moves all the bytes that wait to be sent. In [another
network](#hegota-over-quic), the old code made our nodes miss blocks and send their own late. So the times
below are those of the old code, and they haven't been measured again:

| Runs | Commit | Hash of the sources, as above | `beacon` |
|---|---|---|---|
| C, D, E, and Hoodi | 8ce51db | `6e1880c2069dc0e71037c0b8eb2d2f84e6c58e6fb21e9d1fc9ca5b69060ac714` | `8310583952fa211cf67c7f2425da32ff218ca17aee6594fac419bd567e324629` |
| H, I, G | 326e9df | `16d2a52326dd0ecf8feaaf96ae131b97314eee651b2ef8656d82c766eced8ab9` | `c03e38c82323c6ad1dd691defe0c56929dfe33f339e3f8f57c1e0d1b0cc1f73a` |

Each run lasted 15 minutes, 75 slots. The first time is from the start of a slot until the node
had imported its block, and so had its columns too. The second is from the start of a slot until
the block of one of our nodes reached each of the seven other clients.

| Run | Our nodes speak | Our blocks, p50 / p90 | The others', p50 | Our blocks at the others, p50 / p90 | CPU, mean | Memory, most |
|---|---|---|---|---|---|---|
| C | QUIC | 3,355 / 4,434 and 3,208 / 4,107 ms | 410 to 933 ms | 540 / 835 and 576 / 844 ms | 67 and 68 % | 306 and 305 MiB |
| D | TCP | 2,770 / 3,997 and 2,877 / 4,631 ms | 484 to 1,014 ms | 717 / 3,180 and 676 / 977 ms | 71 and 69 % | 305 and 277 MiB |
| H | QUIC | 2,436 / 3,191 and 2,455 / 3,070 ms | 367 to 898 ms | 595 / 879 and 582 / 915 ms | 65 and 55 % | 328 and 355 MiB |
| I | TCP | 2,841 / 3,803 and 2,753 / 3,949 ms | 547 to 1,220 ms | 764 / 1,474 and 697 / 1,424 ms | 66 and 60 % | 344 and 342 MiB |

- **Over either transport**, our blocks reach the others in the median as fast as theirs reach each other.
  The p50 of the others' blocks was 522 to 1,217 ms in C, 556 to 1,581 in D, 552 to 1,180 in H
  and 718 to 1,336 in I. But our nodes import a block two to three seconds after the others do.
  eth-rattle checks the payloads in 57 to 256 ms, so the rest is in this node: the busiest of
  its threads spends most of its time in the arithmetic of BLS.
- **QUIC against TCP.** QUIC was the slower of C and D, and the faster of H and I, where the
  others were slower over TCP as well. So these runs show no difference that is due to the
  transport.
- **Datagrams dropped in the socket.** In C to E, the network's own thread read the UDP socket,
  which holds about 90 datagrams. From the start of E until 14 minutes later, our nodes dropped
  3.9 and 4.0 datagrams for each 100 that they read, because it was full. Since 326e9df a thread
  of its own reads them. Over 90 seconds just before H, with its program, 1.1 and 2.0 were dropped for each 100, and 0.0
  and 1.4 over 90 seconds of a run with a Cargo build of that commit. Linux counts them in
  `/proc/net/udp` and `/proc/net/snmp`, in the node's namespace.
- **Memory and CPU**: about the same over both, a mean of 55 to 71 % of one core and at most 355 MiB.
- **With TCP refused**, in G: the TCP port of our first node refused every connection, and that
  node could send no QUIC datagram that opened a flow, so others could only reach it by dialing it
  over QUIC. Our second node could only dial out, also over QUIC. For 12 minutes, all peers of both
  were over QUIC. Lighthouse, Teku, Nimbus, Lodestar, Grandine and our second node dialed the first,
  and the second dialed Lighthouse, Teku, Nimbus, Lodestar, Grandine, ethlambda and the first.
  Nimbus dials over TCP first, and went on to QUIC.
- **Not seen**: ethlambda or Prysm dialing us over QUIC. In G, our first node was connected with
  ethlambda, but as the one that dialed, after ethlambda's datagrams had opened the flow, since both
  send from port 9001. Before E, both of our nodes had dialed Prysm over QUIC. At the start of E,
  after our nodes' fifth restart, Prysm sent both a goodbye that said they were banned, and from
  then on a goodbye for a fault each time that they dialed it again, every ten minutes, over TCP
  in I as well. Why is not known yet. Prysm was restarted before G, and found no peers after it,
  since its execution client answered "Too deep reorg".

### Hoodi

From 13:17 to 14:55 the same day, the `beacon` of 8ce51db above followed Hoodi from a recent final
state, without an execution client. Its record had an address that nobody can reach, so all its
peers were those that it dialed. It had 64 peers, its most, from 13:48 on. Over the
whole run, 66 % of them were over QUIC, and so the rest over TCP. In each quarter of an hour that
share was between 59 and 76 %, and it rose over the second hour.

### Answers without end

Until quic-rattle 1bd14cc, each answer over QUIC took a little of what the other side may send on
the connection, for good: its last bytes were never counted as read, and neither were those of an
answer that was given up. After enough of them, the other side could send nothing more. This node took it for a bad one
and sent it away. On `hegota-devnet-0`, that began after six and a half minutes.

With the fix, the same node blamed no peer in twelve minutes there, and had 19 or 20 of them, while it fetched older
blocks. quic-rattle has three tests for this. With the old code, one of them stopped after 1,048 small
answers. `a_connection_over_quic_carries_answers_without_end` in [link](../crates/link/src/tests.rs)
does the same with this node's own requests.

## Slow and silent nodes

What other nodes don't take, or don't finish, is in this node's memory. Until December 28, 2026, only
each stream had a limit for that. Now [there are more](NETWORKS.md#addresses-and-peers). A test
measured the node's memory before and after that change. The network of `beacon` ran in a process of
its own, with a made-up chain that gave answers of up to 16 MiB. The other nodes were in a second process.
The memory is the most that the node's process had, of which it had 7 MiB at the start.

| Other nodes | Before | After |
|---|---|---|
| One over QUIC that asks and takes nothing | 2,103 MiB, for as long as it stayed | 98 MiB, and 128 MiB after the next answers |
| One over TCP that does the same | 2,077 MiB | 116 and 132 MiB |
| 40 of them over QUIC | Not run | 778 MiB, with 529 MiB of answers |
| 70 that send 12.2 MB of gossip each, but for the end | 864 MiB, and all stayed | 189 MiB, and 11 stayed |
| Four in the topic of blocks that stop reading, with 25 blocks of 1 MiB | About 120 MiB, until they left after 35 s | The same |

The last row shows no difference, since a node that reads nothing doesn't answer pings either, and
had to leave for that before. One that answers and leaves only its gossip has to leave now, too.

**Nodes that take all** get it as fast as before. One node fetched answers from the old and the new
network in turns. These are the medians of six rounds, and of 14 for the small answers:

| | Before | After |
|---|---|---|
| 1 GiB over TCP, 16 MiB at a time | 8.22 s, with 8.66 s of CPU | 8.24 s, with 8.66 s |
| 384 MiB over QUIC, 16 MiB at a time | 5.60 s, with 6.82 s | 4.90 s, with 6.26 s |
| 3,000 answers of 128 KiB over TCP, two at a time | 6.24 s, with 3.10 s | 6.24 s, with 3.34 s |
| 1,500 answers of 128 KiB over QUIC, two at a time | 3.29 s, with 3.37 s | 3.32 s, with 3.46 s |

For the small answers, the differences are smaller than those between rounds: the CPU time over TCP was
between 2.9 and 3.9 s before, and between 3.0 and 4.0 s after. Nobody has looked into why QUIC got faster
with the longest answers.

The first version of the change made the last row more than four times slower, which only this comparison showed.
A node that has read an answer asks for the next one before it has confirmed the last bytes, and those
still counted as an open answer. `requests_of_fast_nodes_do_not_wait` tests that now.

[`waiting.rs`](../bin/beacon/src/tests/waiting.rs) has these tests, with nodes that the tests drive over
real sockets, and [`room.rs`](../bin/beacon/src/tests/room.rs) those of how memory and places are shared out.
Of the first ones, eight fail with the old code. Of 29 mistakes made on purpose, one at a time, the
tests notice all.

## Nodes that want too much

A few nodes could take what all others need: handshakes, places in the book of known nodes, and places for
what waits. Since December 29, 2026, [each of these has a limit](../crates/peers/README.md#what-others-can-take)
for a node or an address, for a network and for all.

**Calls.** The network of `beacon` ran in one program, and those that called it in a second one, both on
127.0.0.1 in a container without a network. The first program treated its machine's addresses like those of the
internet. The callers made as many connections as they could within 20 to 32 seconds. Meanwhile 20 others came,
one each second, from addresses and networks of their own:

| Who calls | Handshakes before | After | CPU time of the node before | After | Others that got in, before and after |
|---|---|---|---|---|---|
| One address, 2,000 times over QUIC | 1,984 | 19 | 12.8 s | 0.6 s | 20 and 20 |
| One address, 2,000 times over TCP | 2,000 | 19 | 11.5 s | 0.8 s | 20 and 20 |
| 40 addresses of as many networks, 4,000 times over QUIC | 3,999 | 800 | 24.2 s | 5.7 s | 20 and 20 |
| 40 addresses of one network, 4,000 times over QUIC | 3,999 | 124 | 26.3 s | 1.5 s | 20 and 20 |

Other jobs ran on the same machine of 32 cores, whose load was between 50 and 85, so the times are
rough. To see it again, run `a_node_for_crowds` and `crowds_call_a_node` in
[`calls.rs`](../bin/beacon/src/tests/calls.rs), each in a program of its own. For an honest node, all this costs
0.1 µs for each connection that begins.

**Memory of QUIC.** Here, each connection left out the first byte of four streams and sent the rest, as far as the
windows let it. With 200 connections and a target of 200, the node's memory was 834 MiB at most before, and 307 MiB
after. With 100 connections and the usual target of 64, it was 323 and 326 MiB, as the windows stay the same there.

**Places.** Each of these tests fails with the old code:

| What a few nodes did | Before | After |
|---|---|---|
| Named 12,288 made-up nodes to a node that knew 200 honest ones | None of the 200 was left, and none of the next 400 that it dialed was honest | All 200 are left, and are among the 400 |
| Eight nodes sent 16 blocks each without a parent | A ninth had no place, and neither had this node's own block | Both have |
| 128 nodes sent blocks for as many slots, all signed by one validator | Blocks of others had no place | They have |
| 16 nodes sent two made-up payloads each | A real one that came before its block had no place | It has |
| Five nodes sent 200 made-up columns each | The real ones that came before their block were lost | They are used |
| Blocks on 12 old states that are far away | One on a state that is near had to wait | It goes first |
| One node asked for eight answers at once | Another one's request came after all of them | It is the second one |
| 18 others filled all places of a node with a target of 1 | It couldn't dial anybody over TCP | It can |

**Messages of gossip.** Each topic now has the largest size of its type under the rules of each fork, and as many
blobs as the schedule ever allows. A message of zeros packs very well. This is what one costs until its id is known,
and what others cost:

| Message | Before | After |
|---|---|---|
| 10 MiB of zeros as a vote, 492 kB packed | 64 ms | 2.0 ms |
| 8 MiB of zeros as a column, 393 kB packed | 51 ms | 1.6 ms |
| A vote | 1.5 µs | 1.6 µs |
| A block of 100 kB | 0.40 ms | 0.41 ms |

A test makes the largest message of each topic for each fork and both presets, and checks that its size is just
the limit. 35 nodes that connect from one private address, as if this node were in a container, are all heard now.
Before, many at one address lost so much score that gossip took nothing from them.

**Folders.** A new data folder can be in folders that are new themselves. The names of all of them are on the disk
now before the node or the validator client goes on, and not only the last two.

Of 50 mistakes made on purpose, one at a time, the tests notice all.

## Behind a home router

`cargo test --release -p beacon -- mapping` runs a made-up router on 127.0.0.1 that answers
searches, descriptions and SOAP over UPnP, and NAT-PMP. The node maps its three ports over UPnP
with leases of an hour, and takes them away when it stops. A router that wants leases for good
gets them, and one that speaks only NAT-PMP gives other ports outside, which the node then uses.
Four routers that lie or stall are each left within 12 seconds: one whose description is at
another address, one that sends a byte every 100 ms, one that never stops sending, and one that
sends what isn't XML. `cargo test --release -p portmap` reads answers that are cut off or too
long.

On December 22, 2026 (UTC), the `beacon` that Rattle had built and proved ran in a container
beside [`tools/fake_router.py`](../tools/fake_router.py), on a network of Docker without a way
out (`--internal`). The node's default route went to the router, and it had the genesis of an
older private network, with `--ignore-ws-check` and no execution client:

```sh
docker network create --internal --subnet 172.31.250.0/24 NET
docker run -d --network NET --ip 172.31.250.2 -v $PWD:/w IMAGE_WITH_PYTHON \
    python3 -u /w/tools/fake_router.py 172.31.250.2 [OPTIONS]
docker run -d --network NET --ip 172.31.250.3 --cap-add NET_ADMIN -v $PWD:/w alpine:3.24 sh -c \
    'ip route add default via 172.31.250.2 && exec /w/beacon node --network /w/net ...'
docker stop -t 20 CONTAINER
```

| Router | What the node did |
|---|---|
| UPnP | Searched, read the description, asked for the address outside, and mapped TCP 9001, UDP 9000 and UDP 9001 with leases of 3,600 s. Its record changed to have the address outside. SIGTERM: three DeletePortMapping, and the program ended with 0 after 0.46 s. |
| NAT-PMP alone, `--lifetime 30` | Found no UPnP after 3 s, then got the address outside and ports 39001, 39000 and 39001, which its record then had. It renewed them after 57 and 117 s with the same ports, and on SIGTERM asked for lifetime 0 for each. |
| Only leases for good, `--only-permanent` | Each mapping was refused with 725 and asked again with lease 0, and all were taken away at the end. |
| A description elsewhere, `--location-host` | The node didn't follow it, asked nothing else, and logged that no router maps ports. |
| Any, with `--disable-upnp` | The router got nothing at all. |

With `--disable-upnp`, the node doesn't catch SIGTERM, as before, so as the first process of a
container it doesn't end before Docker kills it.

## Over IPv6

On December 22, 2026 (UTC), in the private network of [`devnet/ipv6.yaml`](../devnet/ipv6.yaml):
Lighthouse v8.4.0-rc.2 and Lodestar v2.0.0, each with geth, and two of our nodes with eth-rattle,
with the mainnet preset, Fulu from the start, and spamoor's transactions and blobs.
[`devnet/ipv6.sh`](../devnet/ipv6.sh) put the four on a network of IPv6 alone, `fd42:6::/64`,
without a way out, and started a third of our nodes there, which had no IPv4 at all, from the
genesis and without an execution client. The `beacon` was built and proved by Rattle 3237c14 on
the sources of this change. [NETWORKS.md](NETWORKS.md#over-ipv6) says how to start it.

- **Records.** All four in the package had `ip`, `ip6`, `tcp6`, `udp6` and `quic6`. Ours said that
  they listen and dial over both families, though the machine had no route to the internet over
  IPv6, since `--discovery.advertise-ip` gave an address of IPv6.
- **Over QUIC**, for its first 13 minutes: the node with IPv6 alone found all four by discv5 over
  IPv6, dialed each over QUIC on IPv6, and followed the head with them, as close as the others.
  Each of the four had it as a peer over IPv6, and each other over IPv4. After six minutes its
  socket had read 11,922 datagrams and lost none.
- **Over TCP**, with `--disable-quic`, for a minute and a half: started again from the genesis, the
  node with IPv6 alone had the head of slot 74, the newest, 45 seconds later, from blocks by range
  over TCP on IPv6. It dialed Lighthouse and Lodestar, and our two nodes dialed it, over TCP on
  IPv6, since its record had only `ip6`.
- **Beyond the target**, with `--discovery.target-peers 1`, started again: it dialed all four over
  QUIC and then said goodbye to one of them with "too many peers", which didn't come back in the
  next eleven minutes. It kept
  three, since each of its subnets of columns had no more. Eleven minutes after it had started from
  the genesis, it had epoch 2 as final and 3 as justified, as Lighthouse did.
- **Dialed by others**: started once more with the same key and no bootnodes, so it knew nobody
  and others had its old record. Lighthouse dialed it over QUIC on IPv6 from that record's
  `quic6`, and then it found and dialed Lodestar and our two nodes. Lodestar wasn't seen dialing
  it.
- **The receive buffer**: with `net.core.rmem_max` at 4 MiB there, our nodes gave no warning, so
  Linux gave each socket of QUIC at least 7 MiB. Over the half hour, our two nodes in the package read about
  400,000 datagrams over IPv4 and 12,000 over IPv6 each, and lost none for want of room. This is a
  smaller network than [over QUIC](#over-quic), so it isn't a comparison.

## Mainnet

On December 22, 2026, `beacon node` followed mainnet from a recent final state, on Fulu, with an
earlier build than the one above and without an execution client. So nobody checked its payloads. A public
node was asked for its head every 12 seconds. After the first half minute, in which ours caught up,
the heads were the same in 1,009 of 1,025 comparisons over three and a half hours. In 13, ours was
one slot newer, and in 3 one slot older. It had up to 67 peers, used 1.9 GB of memory, and answered
in 15 milliseconds in the median.

## HTTPS

TLS 1.3 comes from [tls-rattle](https://github.com/jiayaoqijia/tls-rattle) b692359, whose own tests are in its
README: the traces of RFC 8448, Wycheproof, damaged messages, and talks with OpenSSL, curl and
rustls. Rattle accepts the proofs of its 17 crates. In this repository, on December 22, 2026:

- **Proofs.** `beacon`, `validator` and `produce_check` are proved with it, HTTPS and the
  serving with TLS included: each equals its `.verdict`. The six new faults above were refused.
- **The validator client** (`tests/secure.rs` of `bin/validator`) asks a server of tls-rattle on
  a thread. It gets its answer with a roots file. It is refused with the wrong name
  (`WrongName`), with another root, with a roots file that is missing or empty, and when the
  connection ends without `close_notify` in the middle of a body. A server that asks for a client
  certificate gets ours, and refuses the client without one. The key manager with
  `--http-tls-cert` answers our client, refuses another name, and sends plain HTTP an alert.
- **The beacon node** (`tests/secure.rs` of `bin/beacon`): the same refusals for `--checkpoint-sync-url`.
  Files that can't be read stop the start, for `https://` only. The Beacon API with TLS gives the
  same four answers as without, a state of 1,131,125 bytes among them, and an alert to plain HTTP.
- **Other clients against our Beacon API with TLS**, from macOS: with a P-256 certificate that
  OpenSSL made, curl 8.14.1 (LibreSSL 3.3.6) and OpenSSL 4.1.1 `s_client` both got the state of 1,131,125 bytes.
  With an Ed25519 certificate, OpenSSL did too, and curl refused the handshake, since LibreSSL
  doesn't offer Ed25519.
- **A private network** of [`devnet/signer.yaml`](../devnet/signer.yaml), Gloas from epoch 2,
  all over HTTPS. The third node's keys were in Web3Signer 26.9.0 with TLS, which took only the
  client certificate in its `--tls-known-clients-file`. The node's API was behind a TLS proxy in
  Python. `validator` had all 32 keys in that signer, with `--beacon-nodes https://...`,
  `--beacon-nodes-tls-certs` and the signer's options for its CA, certificate and key. Over
  epochs 2 to 27, as Teku's API counted:

  | Validators | Source | Target | Head | Sync | Blocks | Payloads | Payload votes |
  |---|---|---|---|---|---|---|---|
  | Lighthouse | 100.00 % | 100.00 % | 100.00 % | 88.27 % | 62 of 62 | 62 of 62 | 620 of 620 |
  | Teku | 100.00 % | 100.00 % | 100.00 % | 100.00 % | 75 of 75 | 74 of 74 | 639 of 639 |
  | Ours | 100.00 % | 100.00 % | 100.00 % | 100.00 % | 71 of 71 | 71 of 71 | 623 of 623 |

  That run found that the stream of events went over plain TCP, and the proxy refused it; the
  duties went by the clock. That was fixed, and the tests above check it.
- **Refusals in that network**, each with what our program said:

  | Case | Error |
  |---|---|
  | The node's certificate from another CA, or only the system's roots | `TLS: the certificate: UnknownIssuer` |
  | A certificate for `wrong.example` | `TLS: the certificate: WrongName` |
  | A certificate valid only in January 2024 | `TLS: the certificate: Expired` |
  | The proxy cuts after 300 bytes | `TLS: the server ended the connection without close_notify` |
  | It cuts at 20,000 bytes of the state of 28 KB, for `beacon follow` | the same, then `Trying again`; nothing was taken |
  | A roots file that isn't there | the file's name and `No such file or directory`, at the start |
  | No client certificate for Web3Signer | `TLS: the server sent alert 116`: nothing signed |
  | A client certificate that Web3Signer doesn't know | alert 46: nothing signed |
  | An RSA key of our own | `Unsupported, and only P-256 and Ed25519 keys work`, at the start |
  | TLS 1.2 to our Beacon API (`openssl s_client -tls1_2`) | alert 70, protocol_version |

- **`beacon follow` over HTTPS** in that network, through the proxy, from slot 0: all of its 486
  heads were in the chains of Lighthouse and Teku, and its 28 final checkpoints the same as
  theirs.
- **Hoodi**, from `https://checkpoint-sync.hoodi.ethpandaops.io` with the system's roots: `beacon
  node` got the final state, 248.5 MB with what TLS adds, Gloas with 1,737,090 validators, started at
  slot 4,643,776, and reached the network's head. That was with AES-128-GCM, at 1.3 MB/s, on a
  machine with a load of over 100.
- **Speed.** tls-rattle seals and opens about 5 MB/s with AES-GCM and 400 MB/s with
  ChaCha20-Poly1305 (on an Apple M1 Pro, in memory). So both programs offer and prefer
  ChaCha20-Poly1305. A file of 64 MiB from OpenSSL took 0.24 s with it and 12.68 s with
  AES-128-GCM; curl took 0.22 s. Hoodi's final state from the same provider took 35.6 s, and
  39.2 s with curl. From our Beacon API with TLS, curl and `s_client` got a state of 27.8 MB in
  0.27 s and 0.29 s.
- **Public servers**, with macOS's roots in `/etc/ssl/cert.pem`: tls-rattle's example client got
  `200 OK` from the checkpoint providers of attestant.io and beaconcha.in for mainnet and of
  ethPandaOps for Hoodi, and from two other sites.

## The parts of a node

`beacon` uses the database, the requests, the Beacon API, as [above](#as-a-node-of-a-network),
`crates/pools` and `crates/produce`, and `validator` uses the keystores. Each
has a README with the commands and the details.

- **[`crates/store`](../crates/store/README.md), the database.** Its tests have a disk that
  loses power before, during and after each step, and loses, zeroes or cuts what wasn't
  synced. After each of 59,602 such crashes, and 3,036 more in runs that go on after each,
  the last pointers were there with all that they need. `store_check`, built with proofs,
  also wrote the saved chains of five networks and was killed 726 times at random moments,
  with nothing lost. These kills stop the program, and not the machine.
- **[`crates/beacon_api`](../crates/beacon_api/README.md).** The JSON of 43,392 official
  `ssz_static` values, of all forks and both presets, is as it should be. On a Kurtosis
  network, 1,167 answers matched those of Lighthouse v8.4.0-rc.2, apart from the differences
  that its README lists. 262 answers fit the schemas of beacon-APIs v5.0.0.
- **[`crates/produce`](../crates/produce/README.md), making blocks.** 6,038 blocks of the official
  tests and 212 of a private network come out the same, byte for byte, when they are made again
  from their parts. In a private network, 19 blocks of ours, with payloads from eth-rattle and geth,
  came into the chains of all six other clients. [Its README](../crates/produce/README.md#what-is-tested)
  has the details, and [that of the pools](../crates/pools/README.md#what-is-tested) has theirs.
- **[`crates/reqresp`](../crates/reqresp/README.md), requests between nodes**, with the
  frames in `crates/snappy`. They read Google's test files and messages from Lighthouse and
  Lodestar, and streams cut at every byte. 4,000,000 damaged messages gave no panic.
- **[`crates/keystore`](../crates/keystore/README.md), keys and duties.** The examples in the
  EIPs, RFCs and NIST standards pass. 128 keystores of ethereum-package and 6 of Lighthouse
  open, and Lighthouse imports 4 of its own. For 69 states from Electra to Gloas, every duty
  that both gave was the same as Lighthouse's.

## What the tests don't cover

- **Weeks without a final block.** [An hour and a half](#while-nothing-becomes-final) on Hoodi was the most.
- **Mainnet for long.** The node [followed it](#mainnet) for three hours, but without an execution
  client or validators.
- **The files that a user gives**, such as a network's settings. They weren't fuzzed. That
  they can't stop the program is proved, but not that odd settings are read as meant.
- **The next forks' final rules.** Heze and [Izar](#izar) are drafts, and Gloas isn't live on mainnet yet.
- **[ethlambda and Prysm](#over-quic) dialing it over QUIC**, and Lodestar dialing it over
  [IPv6](#over-ipv6).
- **Real home routers.** The port mapping was only tried with [a made-up one](#behind-a-home-router).
- **Pruning among many nodes.** It was seen only in [a network of five](#over-ipv6).

## Other tests

`cargo test --release` runs the small tests in the crates. Those of `crates/bls` and
`crates/kzg` also read the vectors, if `VECTORS` names the folder above. The one of
`crates/config` compares the settings that are built in for mainnet with the files of the
consensus specs, if `SPECS` names a checkout of them:

```sh
SPECS=../consensus-specs cargo test --release -p config --test settings -- --nocapture
```

### With the files of other clients

Other clients keep blocks, states, messages and keys in their own repositories: what once
fooled them, recordings of public networks, and what their fuzzers start from. The tests in
`tests/others_chain` and one module of `bin/beacon` read them from there, if `OTHERS` names a
folder with a checkout of each client under its name in small letters. No file of theirs is
in this repository. What to expect comes from each client's own tests, or from the consensus
specs where a file doesn't say it:

```sh
OTHERS=folder cargo test --release -p others_chain -- --nocapture
OTHERS=folder cargo test --release -p beacon others -- --nocapture
```

| Client, at | What is read from it | Cases |
|---|---|---|
| Teku 476abe6 | 32 chains for the fork choice, blocks, operations, a slashing that fooled it, first states, an envelope of Sepolia, blobs and a column of a devnet | 62 |
| Prysm 5363985 | What Beaconfuzz found, the state and block of its benchmark, first states | 9 |
| Lodestar 3b3cafb | What its fuzzers of SSZ and BLS start from, tables of roots, raw Snappy, recorded messages, subnets of nodes, cells, an envelope of Sepolia | 371 |
| Lighthouse b31bb4e | A blob with its cells and columns in Fulu and Gloas, numbers as bytes | 416 |
| Nimbus 51b25eb | Mainnet's updates for light clients from period 800 on | 27 |
| Grandine bb4cec4 | Mainnet's first state, an envelope of a devnet | 2 |
| ethlambda 899e4be | What its fuzzers of gossip, answers and SSZ start from, and the vectors of EthLib: columns, ranks of updates, places in states, nodes' records | 145 |

All of them pass. Where another client only has a few bytes in the source of a test, they
stand in ours, written anew, with where they are learned from. Those tests also run without
`OTHERS`.

### The rules that Nimbus has for the Beacon API

Nimbus keeps 442 rules in `ncli/resttest-rules.json`: what to ask a node, and which status, headers and
form of JSON have to come. They don't depend on the client, so `tools/api_rules.py` asks several clients at
once:

```sh
tools/api_rules.py nimbus/ncli/resttest-rules.json ours=http://127.0.0.1:5052 teku=http://127.0.0.1:5152 \
    --skip slow --show ours
```

On December 27, 2026, seven clients at the head of Hoodi, started from a checkpoint and without a synced execution
client, answered 436 of them. Nimbus leaves out the other six by default too. The rules are of Nimbus 51b25eb:

| | Kept | Broken | Broken without the header |
|---|---|---|---|
| Nimbus, whose rules they are | 412 | 24 | 24 |
| Lighthouse | 337 | 99 | 99 |
| **This client** | 320 | 116 | 116 |
| Grandine | 320 | 116 | 116 |
| Teku | 277 | 159 | 159 |
| ethlambda | 108 | 328 | 97 |
| Lodestar | 84 | 352 | 168 |

The last column leaves out rules that are broken only by `; charset=utf-8` in the content type, which is right as well.

- **39 rules** are kept by no client but Nimbus, such as status 400 for a validator that is named twice, and 500 for one
  with a number from 2,147,483,648 on.
- **105 of ours** are broken by at least three others too, these 39 among them. Others need the network's first state or
  block, which a node that starts from a checkpoint doesn't have.
- **The other 11** are fine by the [official description](https://github.com/ethereum/beacon-APIs): `enr` may be null for a
  peer that has called, status 415 is for a body without a content type, and 503 for a node that isn't synced.
- **Two were mistakes** of this client in the first run, and are fixed: a wrong peer ID is refused with status 400, and
  `config/spec` has all constants.

Of the 92 routes in the official description, this client knows all. It also takes 26 request bodies of Prysm's tests.
