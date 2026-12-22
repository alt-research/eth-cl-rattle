---
name: apply-blocks
description: Look at a beacon state or apply beacon blocks to one with eth-cl-rattle, to check a block with a second, independent consensus core. Use when asked whether a beacon block is valid, what a state contains, or why a block is refused.
---

# Apply beacon blocks

`beacon` reads files in SSZ, as the Beacon API gives them, or with Snappy (`.ssz_snappy`).

## Get the files

From the user's own node, or one that they name, as a state is hundreds of megabytes on
mainnet. Ask before you download. `SLOT` is the slot of the block *before* the first one to
check:

```sh
N=http://localhost:5052
curl -fH 'Accept: application/octet-stream' $N/eth/v2/debug/beacon/states/SLOT -o state.ssz
curl -fH 'Accept: application/octet-stream' $N/eth/v2/beacon/blocks/NEXT -o block.ssz
```

## Run it

```sh
cargo build --release
target/release/beacon state state.ssz
target/release/beacon blocks state.ssz block.ssz [MORE_BLOCKS...]
target/release/beacon blocks --out after.ssz state.ssz block.ssz
target/release/beacon blocks --threads 1 state.ssz block.ssz [MORE_BLOCKS...]   # no threads
target/release/beacon diff after.ssz other.ssz      # each field in which two states differ
```

From Gloas on, `--payload-dir FOLDER` checks the signed envelopes saved as
`FOLDER/SLOT.ssz` (decimal slot, no padding). A payload skipped by the next block
needs no file. The last block needs one. This option is required from Gloas on when
using `--execution-endpoint`. See [Networks](../../docs/NETWORKS.md#with-an-execution-client).

With four or more blocks, `beacon blocks` first decompresses the active validators' public
keys on all cores. That changes the time and nothing else.

To check many blocks of a network, or find out why one is refused, use
`tools/check_network.py`, as [docs/NETWORKS.md](../../docs/NETWORKS.md) says. It only needs the
URL of a node's Beacon API.

- It takes mainnet's settings. For another network, give its `config.yaml` with `--config`.
- It finds the fork from the slot, so a wrong network shows as a file that can't be read.
- `state` prints the state's root. Compare it with a source that the user trusts, since a
  block is only judged by the state that you give.
- The exit code is 1 if a block is refused, with the first rule that it breaks.

## What to say

- *Valid* means that the block follows from that state by the consensus rules, with all
  signatures and the state root. From Gloas on, only `--payload-dir` also checks the signed
  payload envelope. Blob availability is outside these checks.
- It doesn't mean that the transactions are right. That is up to an execution client.
- It is research that nobody has audited. It was tested on blocks of Hoodi and Sepolia, but
  not on mainnet's own. If it and an established client differ, the mistake is more likely here. Tell
  the user, and offer to report it as [SECURITY.md](../../SECURITY.md) says.
