# Tests

What the program was run on, how to do that again, and what came out. These are tests and
not proofs: see [the README](../README.md#formal-verification) for what is proved.

The program is `tests/conformance`, built with proofs by Rattle 3237c14 on x86-64 Linux,
from the sources with these SHA-256 hashes:

```sh
find crates bin tests -name '*.rs' -o -name '*.rt' -o -name '*.antt' | LC_ALL=C sort | xargs sha256sum | sha256sum
# 5c2c60d43b10e4baa0fc45a0844926d4c66cd445a914970ee56fcd0c02a8f630
sha256sum bazel-bin/tests/conformance/conformance bazel-bin/bin/beacon/beacon \
    bazel-bin/tests/speed/speed
# 7566337ea09cf2414cc61c209650f1a2aa6896c4937b3a2ad14c752fef04bef2
# 768a9307e43088d2292c8aa9f9249b025a6a6fbb7cfcb8081141a46a81ba9717
# 9f560b1fb201f8f51fd2b34b497caccc3b93e861affede2dc8e38009214f0bb8
```

## The vectors

None of them are in this repository. Each archive goes into a folder of its own:

| Folder | Archive | SHA-256 |
|---|---|---|
| `consensus` | `general.tar.gz` of the [consensus specs, v1.7.0](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.0) | `3bb36a4b261a117ef69367dce45b5f143125e5491b98317d8ce45ca364026f02` |
| `consensus` | `minimal.tar.gz` | `54a3df7b4cb2849a2d978d1ce2dda02ba9677d6ea6b1ec0ec0df45b0f3394d21` |
| `consensus` | `mainnet.tar.gz` | `cfeef216c5e7a6cf65ceb4bfb8149f8344e02e70bbcd5031a21b74a4c922e3e7` |
| `compliance` | `comptests.tar.gz` | `8153a2e4fb9bc87753ba26b6d6197d56d6cb44e2a7c55a7bd9338aed52445fd7` |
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
# 284 suites: 88511 passed, 0 failed, 0 not run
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
| `ssz_static` | 56,879 | 2,481 | Encoding and root of each container |
| `operations` | 2,812 | 2,652 | The state after one operation |
| `epoch_processing` | 1,086 | 969 | The state after one step of an epoch |
| `sanity`, `finality`, `random` | 963 | 882 | The state after slots and blocks |
| `rewards` | 417 | 417 | Each validator's rewards |
| `fork`, `transition` | 413 | 355 | The step from one fork to the next |
| `genesis`, `shuffling` | 310 | 300 | |
| `fork_choice`, `sync` | 524 | 274 | The head, checkpoints and more after each step |
| `fast_confirmation` | 1,490 | – | |
| `networking` | 1,608 | 1,605 | Accept, ignore or reject for each message, and the custody of columns |
| `light_client`, `merkle_proof` | 123 | 39 | |
| `fork_choice_compliance` | 10,304 | – | As `fork_choice`, for chains that were made at random |

A dash means that the archive has none. Beside these, 575 cases are for SSZ, 344 for KZG,
139 for BLS, 38 for slashing protection and 512 for the deposit tree.

### By fork

Of `minimal`, `mainnet` and the compliance tests:

| Fork | Passed |
|---|---|
| Phase 0 | 4,855 |
| Altair | 7,646 |
| Bellatrix | 8,257 |
| Capella | 8,806 |
| Deneb | 9,205 |
| Electra | 10,662 |
| Fulu | 11,335 |
| Gloas | 13,698 |
| Heze | 12,439 |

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
| Altered | 6,541 | 0 | 6,541 |
| The same, not altered | 6,541 | 6,541 | 0 |

```sh
tools/alter_vectors.py VECTORS/consensus/tests ALTERED/consensus/tests 20
tools/alter_vectors.py VECTORS/compliance/tests ALTERED/compliance/tests 20
tools/run_suites.sh bazel-bin/tests/conformance/conformance ALTERED LOGS '^(consensus|compliance)'
```

## Broken code

The proofs could be empty, too. As a control, `tools/break_proofs.py` makes 181 changes to the
code, one at a time, that can cause a panic or an endless loop: it takes out a check, or
starts a loop one too far. Each crate has some, and so have `beacon` and `validator`. The build has to refuse
each, and to name the place. Six more changes look alike but do no harm, since another check
makes up for them, and those have to be accepted.

| | Changes | Refused | Accepted |
|---|---|---|---|
| Faults in the earlier run | 163 | 163 | 0 |
| Harmless changes in that run | 5 | 0 | 5 |
| Additional faults in the Gloas run | 12 | 12 | 0 |
| Faults in the light client server's code | 6 | 6 | 0 |
| A harmless change there | 1 | 0 | 1 |

The Gloas run checked just the 12 additions. Six cover the network and execution
client. The other six cover vote totals, the payload committee, the Beacon API,
rewards and the look ahead in `beacon blocks`. The run for the light client server checked
its seven, in gossip, the Beacon API and `bin/beacon/src/light.rs`. The command below checks
all 187 changes together.

```sh
tools/break_proofs.py ../eth-cl-rattle-broken
# Expected for the complete list: 181 refused, 6 accepted, 0 not as expected
```

Three of the harmless ones were on the list of faults at first, until the proofs accepted them.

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

The results are in [the README](../README.md#real-blocks). This program's time is that of
the block within the run of all blocks. That run has one thread. `BEACON_THREADS=32` in
front of the command gives it 32 for the public keys. Lighthouse's is the fastest of three runs of that
one block, with its caches built before. Teku and Nimbus got two blocks of each network
with their `transition` commands, as above, and reach the same states.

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
| [eth-rattle](https://github.com/jiayaoqijia/eth-rattle) | 212 | 212 |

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

What wasn't tried: a public network, more than a few nodes, nodes that lie in clever ways, and
a network that is split.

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
no execution client, started from the final state at slot 272, in Gloas.
`tools/check_light.py compare` asked all five the same:

| What | Same bytes as ours |
|---|---|
| Starts at the final epochs 45 and 53, in Gloas | All four |
| Best updates of periods 5 and 6, the first that the node saw whole | All four |
| The latest optimistic update, three times | All four |
| The latest finality update | Lighthouse, Nimbus and Prysm. Lodestar's was two slots older. |
| The JSON of all four routes | Lighthouse's, after parsing |

Period 4 began before the node's first state, and for it the node didn't know the final
block of the update that the others chose. In period 0, which the node didn't see, Prysm
chose an update other than the three other clients did, against the specs' rule to prefer the
older one. After the node was started again on its folder, the best updates of periods 4 to 7
were the same bytes as before. Lighthouse counted the node among the five on both topics of
light clients and gave it a gossip score of 5.8.

Two light clients followed the node, and nothing else:

- **Ours.** `speed client` started at slot 292 and took the best updates of periods 4 to 6
  and the latest finality update, with all signatures checked. It did the same with what
  each of the four other clients gave.
- **Lodestar's.** `tools/lodestar_light.mjs` took the start, the best updates and the latest
  updates from the node once a slot. A first run went for 134 slots from period 5 into
  period 8, and refused none of the node's updates. It ended at slot 512 on a mistake in the
  script, which handed back an update of a period whose committee Lodestar no longer kept.
  After that was fixed, and the node was started again with the fix for the fork choice
  below, a second run went from slot 528 for 100 slots into period 9. It took 327 updates
  and refused none. Its final header at the end, at slot 616, was the block that Lighthouse
  had there.

During the run, another test on the same machine stopped all execution clients of that name
twice. The chain stood still for ten and then for five minutes, and became final again after
each.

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

## Validators

For seven epochs, `bin/validator` stood in for the validator clients of Lighthouse, Teku and
Prysm in a private network of six clients, with 384 of the 768 validators. In a quiet epoch, all
their votes, sync messages and blocks came into the chain. It was killed 74 times with
`kill -9`, and lost its nodes for a while. Nothing slashable was signed.
[Its README](../bin/validator/README.md#what-is-tested) has the numbers, and what went wrong.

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

## The parts of a node

`beacon` uses the database, the requests, the Beacon API, as [above](#as-a-node-of-a-network),
`crates/pools` and `crates/produce`, and `validator` uses the keystores. Each
has a README with the commands and the details.

- **[`crates/store`](../crates/store/README.md), the database.** Its tests have a disk that
  loses power before, during and after each step, and loses, zeroes or cuts what wasn't
  synced. After each of 38,302 such crashes, and 1,995 more in runs that go on after each,
  the last pointers were there with all that they need. `store_check`, built with proofs,
  also wrote the saved chains of four networks and was killed 322 times at random moments,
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

- **Mainnet itself.** Blocks of test networks were run, as [NETWORKS.md](NETWORKS.md) says,
  but none of mainnet's.
- **The files that a user gives**, such as a network's settings. They weren't fuzzed. That
  they can't stop the program is proved, but not that odd settings are read as meant.
- **The next forks' final rules.** Heze is a draft, and Gloas isn't live on mainnet yet.

## Other tests

`cargo test --release` runs the small tests in the crates. Those of `crates/bls` and
`crates/kzg` also read the vectors, if `VECTORS` names the folder above. The one of
`crates/config` compares the settings that are built in for mainnet with the files of the
consensus specs, if `SPECS` names a checkout of them:

```sh
SPECS=../consensus-specs cargo test --release -p config --test settings -- --nocapture
```
