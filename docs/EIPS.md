# EIPs

Each EIP that the [consensus specs v1.7.1](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.1)
name for the forks up to Heze, with where it is in the code. The official tests are sorted
by fork and not by EIP, so [TESTS.md](TESTS.md#by-fork) counts them that way. Passing tests
are evidence, and not a proof, that an EIP is done right.

| Fork | EIP | What it adds | Code |
|---|---|---|---|
| Bellatrix | [3675](https://eips.ethereum.org/EIPS/eip-3675) | The merge | `process_execution_payload` in [payload.rs](../crates/transition/src/payload.rs), `check_merge` in [blocks.rs](../crates/fork_choice/src/blocks.rs) |
| Capella | [4895](https://eips.ethereum.org/EIPS/eip-4895) | Withdrawals | [withdrawals.rs](../crates/transition/src/withdrawals.rs) |
| Deneb | [4788](https://eips.ethereum.org/EIPS/eip-4788) | The parent's root for the execution layer | `process_execution_payload` in [payload.rs](../crates/transition/src/payload.rs), `block_hash` in [payload_hash](../crates/payload_hash/src/header.rs) |
| Deneb | [4844](https://eips.ethereum.org/EIPS/eip-4844) | Blobs | [sidecars](../crates/sidecars/src), [kzg](../crates/kzg/src) |
| Deneb | [7044](https://eips.ethereum.org/EIPS/eip-7044) | Exits that stay valid | `check_exit_now` in [slashings.rs](../crates/transition/src/slashings.rs) |
| Deneb | [7045](https://eips.ethereum.org/EIPS/eip-7045) | Attestations can be included for longer | `process_attestation` in [attestations.rs](../crates/transition/src/attestations.rs) |
| Deneb | [7514](https://eips.ethereum.org/EIPS/eip-7514) | Limit of new validators | `activation_churn` in [exits.rs](../crates/transition/src/exits.rs) |
| Electra | [6110](https://eips.ethereum.org/EIPS/eip-6110) | Deposits from payloads | `process_deposit_request` in [requests.rs](../crates/transition/src/requests.rs) |
| Electra | [7002](https://eips.ethereum.org/EIPS/eip-7002) | Exits from the execution layer | `process_withdrawal_request` in [requests.rs](../crates/transition/src/requests.rs) |
| Electra | [7251](https://eips.ethereum.org/EIPS/eip-7251) | Validators with up to 2,048 ETH | `process_consolidation_request` in [requests.rs](../crates/transition/src/requests.rs), `process_pending_consolidations` in [registry.rs](../crates/transition/src/registry.rs) |
| Electra | [7549](https://eips.ethereum.org/EIPS/eip-7549) | Attestations of several committees | `attesters` in [attestations.rs](../crates/transition/src/attestations.rs) |
| Electra | [7685](https://eips.ethereum.org/EIPS/eip-7685) | Requests | `requests_list` in [payload.rs](../crates/transition/src/payload.rs) |
| Electra | [7691](https://eips.ethereum.org/EIPS/eip-7691) | More blobs | `max_blobs` in [spec.rs](../crates/types/src/spec.rs) |
| Fulu | [7594](https://eips.ethereum.org/EIPS/eip-7594) | Columns of data, of which each node keeps a few | [sidecars](../crates/sidecars/src), [kzg](../crates/kzg/src) |
| Fulu | [7892](https://eips.ethereum.org/EIPS/eip-7892) | Forks that only change blobs (BPO) | `blob_parameters` in [spec.rs](../crates/types/src/spec.rs), `fork_digest` in [signing.rs](../crates/transition/src/signing.rs) |
| Fulu | [7917](https://eips.ethereum.org/EIPS/eip-7917) | Proposers known ahead of time | `process_proposer_lookahead` in [epoch.rs](../crates/transition/src/epoch.rs) |
| Gloas | [7688](https://eips.ethereum.org/EIPS/eip-7688), [7916](https://eips.ethereum.org/EIPS/eip-7916) | Containers and lists that can grow | `merkleize_progressive` in [merkle.rs](../crates/ssz/src/merkle.rs) |
| Gloas | [7732](https://eips.ethereum.org/EIPS/eip-7732) | Builders, and payloads apart from their blocks | [builders.rs](../crates/transition/src/builders.rs), [payloads.rs](../crates/fork_choice/src/payloads.rs) in fork choice and [in gossip](../crates/gossip/src/payloads.rs), [block.rs](../crates/produce/src/block.rs) for making blocks, and [payload_committee.rs](../bin/validator/src/payload_committee.rs) |
| Gloas | [7843](https://eips.ethereum.org/EIPS/eip-7843) | The slot's number in payloads | `block_hash` in [payload_hash](../crates/payload_hash/src/header.rs) |
| Gloas | [8045](https://eips.ethereum.org/EIPS/eip-8045) | No slashed proposers | `find_proposers` in [committees.rs](../crates/transition/src/committees.rs) |
| Gloas | [8061](https://eips.ethereum.org/EIPS/eip-8061) | Faster exits and consolidations | `exit_churn`, `consolidation_churn` in [exits.rs](../crates/transition/src/exits.rs) |
| Gloas | [8261](https://eips.ethereum.org/EIPS/eip-8261) | A schedule of gas limits | `scheduled_gas_limit` in [spec.rs](../crates/types/src/spec.rs) |
| Gloas | [8282](https://eips.ethereum.org/EIPS/eip-8282) | Requests of builders | `process_builder_deposit_request`, `process_builder_exit_request` in [builders.rs](../crates/transition/src/builders.rs) |
| Gloas | [8560](https://eips.ethereum.org/EIPS/eip-8560) | No slashings of attesters until Izar | `slashes_attesters` in [spec.rs](../crates/types/src/spec.rs), for blocks, gossip and the making of blocks |
| Heze | [8015](https://github.com/ethereum/EIPs/blob/0ebff04bf89b696d51ebf2ff9d029940ef3ed693/EIPS/eip-8015.md) | No more `eth1_data` and deposits in blocks | `process_epoch` in [epoch.rs](../crates/transition/src/epoch.rs), [upgrade.rs](../crates/transition/src/upgrade.rs) |
| Heze | [8365](https://github.com/ethereum/EIPs/blob/718595d75a86eafcf6f005c2b79e23ef941381e5/EIPS/eip-8365.md) | No new validators without a withdrawal address | `apply_pending_deposit` in [deposits.rs](../crates/transition/src/deposits.rs) |
| Heze | [8483](https://github.com/ethereum/EIPs/blob/03b1c726e1f3c8a2a3ad3a9793e7253c110bb811/EIPS/eip-8483.md) | Registering keys for after quantum computers | [registrations.rs](../crates/transition/src/registrations.rs) |

What is here is as in v1.7.1 of the specs. They plan Gloas for mainnet at epoch 505,600, on
January 26, 2027. Heze has no date, and its EIPs are drafts that can still change.

## Beside the forks

| EIP | What it is about | Code |
|---|---|---|
| [2333](https://eips.ethereum.org/EIPS/eip-2333), [2334](https://eips.ethereum.org/EIPS/eip-2334), [2335](https://eips.ethereum.org/EIPS/eip-2335) | Deriving and storing validators' keys | [derive.rs](../crates/keystore/src/derive.rs), [path.rs](../crates/keystore/src/path.rs), [keystore.rs](../crates/keystore/src/keystore.rs) |
| [3076](https://eips.ethereum.org/EIPS/eip-3076) | Files for slashing protection | [slashing_protection](../crates/slashing_protection/src) |
| [4881](https://eips.ethereum.org/EIPS/eip-4881) | Snapshots of the deposit tree | [deposits](../crates/deposits/src) |
| [8070](https://eips.ethereum.org/EIPS/eip-8070) | Blobs in the transaction pool. From Gloas on, the execution client hears which columns the node keeps, in `engine_forkchoiceUpdatedV4` | [calls.rs](../crates/engine/src/calls.rs), [execution.rs](../bin/beacon/src/execution.rs) |

## Not here

| EIP | What it is about | Why |
|---|---|---|
| [7805](https://eips.ethereum.org/EIPS/eip-7805), [8025](https://eips.ethereum.org/EIPS/eip-8025) and others in `specs/_features` | Not planned for a fork yet, as of v1.7.1 | The fork choice of the specs may still change for them |
| [8148](https://github.com/ethereum/EIPs/blob/fdb2d92d73d8118920889f6d0afa47169879a06f/EIPS/eip-8148.md), [8205](https://github.com/ethereum/EIPs/blob/26eb9245919439fad389fc6802a34f9589aa1929/EIPS/eip-8205.md), [8530](https://github.com/ethereum/EIPs/blob/94433ac718cc93de3a0cc1ce674c019ccd4d1d5f/EIPS/eip-8530.md), [8558](https://eips.ethereum.org/EIPS/eip-8558) and others in `specs/izar` | The fork after Heze | Its specification is a draft, and v1.7.1 has no official tests for it |
