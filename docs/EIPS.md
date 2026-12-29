# EIPs

Each EIP that the [consensus specs v1.7.3](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3)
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
| Fulu | [8560](https://eips.ethereum.org/EIPS/eip-8560) | No slashings of attesters from an epoch that each network names until Izar | `slashes_attesters` in [spec.rs](../crates/types/src/spec.rs), for blocks, gossip and the making of blocks, `end_of_attester_slashings` in [file.rs](../crates/config/src/file.rs) |
| Gloas | [7688](https://eips.ethereum.org/EIPS/eip-7688), [7916](https://eips.ethereum.org/EIPS/eip-7916) | Containers and lists that can grow | `merkleize_progressive` in [merkle.rs](../crates/ssz/src/merkle.rs) |
| Gloas | [7732](https://eips.ethereum.org/EIPS/eip-7732) | Builders, and payloads apart from their blocks | [builders.rs](../crates/transition/src/builders.rs), [payloads.rs](../crates/fork_choice/src/payloads.rs) in fork choice and [in gossip](../crates/gossip/src/payloads.rs), [block.rs](../crates/produce/src/block.rs) for making blocks, and [payload_committee.rs](../bin/validator/src/payload_committee.rs) |
| Gloas | [7843](https://eips.ethereum.org/EIPS/eip-7843) | The slot's number in payloads | `block_hash` in [payload_hash](../crates/payload_hash/src/header.rs) |
| Gloas | [8045](https://eips.ethereum.org/EIPS/eip-8045) | No slashed proposers | `find_proposers` in [committees.rs](../crates/transition/src/committees.rs) |
| Gloas | [8061](https://eips.ethereum.org/EIPS/eip-8061) | Faster exits and consolidations | `exit_churn`, `consolidation_churn` in [exits.rs](../crates/transition/src/exits.rs) |
| Gloas | [8261](https://eips.ethereum.org/EIPS/eip-8261) | A schedule of gas limits | `scheduled_gas_limit` in [spec.rs](../crates/types/src/spec.rs) |
| Gloas | [8282](https://eips.ethereum.org/EIPS/eip-8282) | Requests of builders | `process_builder_deposit_request`, `process_builder_exit_request` in [builders.rs](../crates/transition/src/builders.rs) |
| Heze | [8015](https://github.com/ethereum/EIPs/blob/0ebff04bf89b696d51ebf2ff9d029940ef3ed693/EIPS/eip-8015.md) | No more `eth1_data` and deposits in blocks | `process_epoch` in [epoch.rs](../crates/transition/src/epoch.rs), [upgrade.rs](../crates/transition/src/upgrade.rs) |
| Heze | [8365](https://github.com/ethereum/EIPs/blob/718595d75a86eafcf6f005c2b79e23ef941381e5/EIPS/eip-8365.md) | No new validators without a withdrawal address | `apply_pending_deposit` in [deposits.rs](../crates/transition/src/deposits.rs) |
| Heze | [8483](https://github.com/ethereum/EIPs/blob/113fd3392a07ea82caefceed53ace32b2ae64f8f/EIPS/eip-8483.md) | Registering keys for after quantum computers | [registrations.rs](../crates/transition/src/registrations.rs) |

What is here is as in v1.7.3 of the specs. They plan Gloas for mainnet at epoch 505,600, on
January 26, 2027. EIP-8560 comes before it, on January 7, at epoch 501,248 on mainnet, 373,880 on
Sepolia and 148,672 on Hoodi. A network whose `config.yaml` has no
`ATTESTER_SLASHINGS_DISABLED_EPOCH` doesn't have the rule, but for those three, whose older files
lack it. `--disable-eip-8560` turns it off in `beacon node` and `beacon follow`, as the EIP wants
it to be possible. Heze has no date, and its EIPs are drafts that can still change.

## EIP-8288 on experimental Heze networks

All nodes on a chain must agree on the payload layout and fork version.
The default schedule leaves the feature disabled. Two configurations are supported.

- For the separate upgrade in the draft, set `EIP8288_FORK_EPOCH` and
  `EIP8288_FORK_VERSION`. The epoch must be at or after Heze and before Izar.
  The default versions are `0xe8288000` on the mainnet preset and `0xe8288001`
  on minimal. The version must be distinct from all regular fork versions.
  The new fork changes the state's fork record, signing domain and network digest.
- For existing test chains that added the field directly to Heze, keep
  `EIP8288: true` and leave the separate fork unscheduled. These chains retain
  their Heze signing domain. Switching modes changes consensus history.

Align the first proof-enabled slot with the execution client's proof fork.
Both modes keep the field through Izar. A `VALID` answer to `newPayloadV7`
must identify the submitted payload in `latestValidHash` and carry no error.
An inconsistent answer counts as an engine failure.

The [consensus draft](https://github.com/ethereum/consensus-specs/pull/5858)
adds `dependency_proof` after `slot_number` in the signed payload envelope.
The limit is 1 MiB. The [Engine draft](https://github.com/ethereum/execution-apis/pull/1028)
uses `forkchoiceUpdatedV4`, `getPayloadV8`, `newPayloadV7` and both V3 body
methods. A body can have a pruned proof (`null`) or an available empty one
(`"0x"`). The beacon node keeps its signed proof when blinding an envelope.

[Header checks](../crates/payload_hash/src/header.rs) commit to the proof bytes
and to the distinct [message and key pairs](../crates/payload_hash/src/dependencies.rs)
for omitted leanSPHINCS signatures. The execution client checks the aggregate
and runs the transactions. To allow time to aggregate, a local proposer can
order a build two thirds of a slot ahead, subject to parent availability.
The time to fetch and the deadline to give up are unchanged. See the
[interoperability test](TESTS.md#eip-8288-interoperability).

### Optional P13 proposer hint

[EIP-8288](https://eips.ethereum.org/EIPS/eip-8288) only needs the proof
transport described above. The private `P13_FOCIL: true` experiment used
a different signed bid. The node rejects that configuration to prevent
signing under the wrong layout. Keep old chains on their original software.

Complete public transactions propagate over execution peers.
To share local scheduling information, set
`RATTLE_P13_DIR` to a private directory shared by the two local processes.
For slot 1 the directory's `region` file supplies the 32-byte EL genesis
hash if the anchor has no execution payload.

The beacon node publishes a local scheduling hint named `builder`
by atomic rename for a known next proposer on a contiguous head. The
53-byte record contains `BLD1`, the next slot and its start time in Unix
milliseconds (two little-endian u64 values), the 32-byte parent execution
hash and one local-proposer byte (0 or 1). On a genesis anchor without
a payload the parent comes from `region`. Changing local fee registrations
can update the hint. The hint has no effect on fork choice, signatures,
inclusion checks or the validity of an Engine order.

For local BLS keys, the validator now snapshots registration handles for a
batch under the key table lock and signs under each registration's lock.
Removing a registration waits for that key's current signature and
disables old handles. Retaining the slashing journal's durable write
before signing is independent of this scheduling change. `PROPOSE13`
logs cumulative milliseconds from slot start for a local payload.

For an isolated test on synchronized hosts, the Cargo beacon and validator
binaries can opt into `RATTLE_P13_STEADY=1` alongside `RATTLE_P13_DIR`.
Each process anchors to the wall clock at startup and advances from a
monotonic clock. Corrections are limited to 1 ms per second and 5 ms
per observation. This does not synchronize hosts or change the gossip
clock tolerance. A persistent initial offset or a long suspend needs
operator attention. The validator ignores already attempted slots even
after a wall clock rollback.

## Izar

The draft of the fork after Heze, as in v1.7.3 of the consensus specs.
[TESTS.md](TESTS.md#izar) says what was tested, and [the README](../README.md#izar) what is
missing.

| EIP | What it adds | Code |
|---|---|---|
| [8148](https://github.com/ethereum/EIPs/blob/fdb2d92d73d8118920889f6d0afa47169879a06f/EIPS/eip-8148.md) | Validators choose from which balance on they are paid out, with their deposit or when they register a key | `new_pq_validator` in [validators.rs](../crates/transition/src/validators.rs), [izar.rs](../crates/transition/src/izar.rs) |
| [8390](https://github.com/ethereum/EIPs/blob/432053151fc6498519e0f118b38bac4f07b6b5ae/EIPS/eip-8390.md) | No more sync committees | [izar.rs](../crates/transition/src/izar.rs) |
| [8530](https://github.com/ethereum/EIPs/blob/94433ac718cc93de3a0cc1ce674c019ccd4d1d5f/EIPS/eip-8530.md) | Signatures and randomness made of hashes | [xmss](../crates/xmss/src), [vrf](../crates/vrf/src), [post_quantum.rs](../crates/transition/src/post_quantum.rs), [signed_votes.rs](../crates/pools/src/signed_votes.rs), and for validators [leaves.rs](../crates/validator_core/src/leaves.rs) |
| [8558](https://github.com/ethereum/EIPs/blob/92808c5065daa5690cd46c1e6973bd30e8ae6be2/EIPS/eip-8558.md) | Not everyone votes in each epoch, but a core and an orbit | [orbit.rs](../crates/transition/src/orbit.rs), [payloads.rs](../crates/fork_choice/src/payloads.rs) in fork choice |
| [8561](https://github.com/ethereum/EIPs/blob/7dcb5d6f9035d9b0316f1c62680096a52b712fac/EIPS/eip-8561.md) | Validators with up to 8,192 ETH | `largest_balance` in [validators.rs](../crates/transition/src/validators.rs) |

v1.7.3 took out the requests with which a validator leaves (EIP-8531) and with which it changes its
threshold (a part of EIP-8148). Blocks still have no exits in Izar, so a validator leaves with a
withdrawal request (EIP-7002).

Since v1.7.2, a registered key stays when its validator or builder leaves, in Heze too. Before,
it was dropped. [NETWORKS.md](NETWORKS.md#public-networks) says how to go back to that for older devnets.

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
| [7805](https://eips.ethereum.org/EIPS/eip-7805), [8025](https://eips.ethereum.org/EIPS/eip-8025) and others in `specs/_features` | Not planned for a fork yet, as of v1.7.3 | The fork choice of the specs may still change for them |
| [8205](https://github.com/ethereum/EIPs/blob/26eb9245919439fad389fc6802a34f9589aa1929/EIPS/eip-8205.md) | Registering withdrawal credentials ahead of deposits | The specs took it out of Izar |
