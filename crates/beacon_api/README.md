# beacon_api

The server side of the [Beacon API](https://github.com/ethereum/beacon-APIs), as of its
version 5.0.0. It has no sockets, threads or clock. It is total, so it is proved that no
request makes it panic or run forever.

## How to use it

- `Node` is what the API needs from a node: where a block or state is, the value itself
  (in memory, or as SSZ from a database), and how syncing goes.
- `Validating` is what it needs to serve validators: duties, what to sign, and taking what
  they sign. A node that serves none implements it with nothing in it, and these endpoints
  answer 501.
- `Exploring` is what block explorers ask for on top: rewards, committees, blobs, and the
  operations that wait for a block. What a node leaves out is answered with 501.
- Answers about states can take seconds, such as one with all validators of a large network. A
  node can make them on another thread: `take_over` hands it such a question with what it is
  about and about how long the answer takes, and `respond` makes the answer from any `Node`,
  such as one that has just that state. A node that doesn't take them over has them answered
  in `serve`, from its `find_state` and `state`.
- `Connection` is one client. `receive` takes its bytes, `serve` answers from a `Node`,
  and `to_send` and `sent` hand out the answer. One client can send several requests, one
  after the other.
- A long answer is never in memory as a whole. It holds a copy of its state, which shares its
  memory with the node's own, and `sent` makes the next part of at most half a megabyte once the
  last one is sent. The node may move on meanwhile, as the copy stays as it was. `take_parts`
  leaves the parts to another thread, which can make and send them while the connection waits.
  `Parts::source` tells the caller about how much memory the state takes, and lets several
  answers share one copy.
- `Event` is something that happened. `publish` gives it to a connection, which passes it
  on if its client asked for that topic.
- `to_json` writes any container of `types` as JSON, with the members that its fork has.
  `FromJson` reads it again, and says which member is wrong if it can't.

[examples/folder/src/server.rs](examples/folder/src/server.rs) is a whole server with one thread
in about 200 lines. The caller has to do these things, since they need a clock or a
socket:

- Close a connection that sends or reads nothing for some time. The example allows 30
  seconds.
- Call `keep_alive` about every 15 seconds while a client waits for events.
- Limit how many connections there are. Each can fill 32 MiB with a block that it sends,
  and up to twice as much is set aside for it while it grows. 64 clients who all do so take
  2 to 4 GiB. A body in JSON can take some times its size once more while it is answered,
  but only one is at a time.
- Call `limit_hosts` for a server on `127.0.0.1` without TLS, so that web pages in a browser
  there can't use it, neither under a name of their own nor from their own servers. For a server
  without a `Connection`, `refuses` says the same of a request.
- Listen on `127.0.0.1` unless the user asks for more. There is no password, and any
  client can ask for whole states.

## What it answers

| Path after `/eth` | Answer |
|---|---|
| `/v1/node/health` | 200, 206 or 503, and `?syncing_status=` instead of 206 |
| `/v1/node/identity`, `/v1/node/syncing`, `/v1/node/version` | JSON |
| `/v2/node/version` | JSON, with the execution client if the node knows it |
| `/v1/node/peers`, with `?state=` and `?direction=`, `/v1/node/peers/{peer_id}`, `/v1/node/peer_count` | JSON. Only connected nodes are known. |
| `/v1/config/spec` | JSON: configuration, preset and constants |
| `/v1/beacon/genesis` | JSON |
| `/v1/beacon/headers`, with `?slot=` and `?parent_root=` | JSON |
| `/v1/beacon/headers/{block_id}` | JSON |
| `/v1/beacon/blocks/{block_id}/root` | JSON |
| `/v2/beacon/blocks/{block_id}` | JSON or SSZ. An old one waits for the execution client, which keeps its transactions, and is 503 if that has them no more |
| `/v1/beacon/blinded_blocks/{block_id}` | JSON or SSZ, up to Fulu |
| `/v1/beacon/execution_payload_envelopes/{block_id}` | JSON or SSZ |
| `/v2/debug/beacon/states/{state_id}` | JSON or SSZ |
| `/v1/beacon/states/{state_id}/finality_checkpoints`, `/v1/beacon/states/{state_id}/fork` | JSON |
| `/v1/beacon/states/{state_id}/validators`, with `?id=` and `?status=`, or as POST with both in the body | JSON |
| `/v1/beacon/states/{state_id}/validators/{validator_id}` | JSON |
| `/v1/events?topics=` | Server-sent events, as [below](#events) |
| `/v1/config/fork_schedule`, `/v1/config/deposit_contract` | JSON |
| `/v1/beacon/states/{state_id}/root`, `/v1/beacon/states/{state_id}/randao` | JSON |
| `/v1/beacon/states/{state_id}/committees`, `/v1/beacon/states/{state_id}/sync_committees` | JSON |
| `/v1/beacon/states/{state_id}/ptc` | JSON or SSZ |
| `/v1/beacon/states/{state_id}/validator_balances`, also as POST | JSON or SSZ |
| `/v1/beacon/states/{state_id}/pending_deposits`, `pending_partial_withdrawals`, `pending_consolidations`, `proposer_lookahead`, `builder_pending_payments` and `builder_pending_withdrawals` | JSON or SSZ |
| `/v2/beacon/blocks/{block_id}/attestations` | JSON |
| `/v1/beacon/blobs/{block_id}` | JSON or SSZ |
| `/v1/debug/beacon/data_column_sidecars/{block_id}` | JSON or SSZ |
| `/v2/debug/beacon/heads` | JSON |
| `/v1/beacon/rewards/blocks/{block_id}` | JSON |
| `/v2/beacon/pool/attestations`, with `?slot=` and `?committee_index=` | JSON |
| `/v2/beacon/pool/attester_slashings`, `/v1/beacon/pool/attester_slashings`, `/v1/beacon/pool/proposer_slashings`, `/v1/beacon/pool/voluntary_exits`, `/v1/beacon/pool/bls_to_execution_changes` | JSON |

For validators, there are these as well. A node that is behind the chain can refuse them
with 503:

| Path after `/eth` | Answer |
|---|---|
| `/v1/validator/duties/proposer/{epoch}`, `/v2/validator/duties/proposer/{epoch}` | JSON |
| `/v1/validator/attestation_data` | JSON or SSZ |
| `/v2/validator/aggregate_attestation` | JSON or SSZ |
| `/v1/validator/sync_committee_contribution` | JSON |
| `/v3/validator/blocks/{slot}` | JSON or SSZ, up to Fulu. With a builder's payload, a blinded block and `Eth-Execution-Payload-Blinded: true`. `builder_boost_factor` says how much that payload counts. |
| `/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}` | JSON or SSZ, from Gloas on, if the block was made here |
| `/v1/validator/payload_attestation_data` | JSON or SSZ, or 204 if the slot has no block |
| `/v1/beacon/pool/payload_attestations`, with `?slot=` | JSON |
| `/v1/beacon/proposer_preferences`, with `?slot=` and `?dependent_root=` | JSON |

And these are POST requests:

| Path after `/eth` | Body | Answer |
|---|---|---|
| `/v1/validator/duties/attester/{epoch}`, `/v1/validator/duties/sync/{epoch}` | JSON | JSON |
| `/v1/validator/duties/ptc/{epoch}` | JSON | JSON |
| `/v4/validator/blocks/{slot}`, from Gloas on | What builders may do: the boost factor and the least bid, and the builders that the node asks for bids, each with what the proposer signed for it. The node answers once they have bid or their time is over. | JSON or SSZ, with the payload and its blobs if `include_payload` is true. `Eth-Builder-Url` names the builder whose bid the block has, if the node asked it. |
| `/v1/validator/liveness/{epoch}` | JSON | JSON |
| `/v2/beacon/blocks`, `/v1/beacon/blocks` | JSON or SSZ. From Gloas on, `Eth-Builder-Url` names the builder whose bid the block takes. | 200, or 202 if the node published the block but can't use it. A block of Gloas with a builder's bid goes to that builder too, or to the one that the node asked for it. |
| `/v1/beacon/execution_payload_envelopes` | JSON or SSZ, with blobs if `Eth-Blob-Data-Included` is true | 200, or 202 as for blocks |
| `/v1/beacon/pool/payload_attestations` | JSON or SSZ | A status |
| `/v1/validator/proposer_preferences` | JSON or SSZ | A status |
| `/v1/validator/builder_preferences`, from Gloas on | JSON or SSZ, a list of at most 64 for each slot of two epochs, with `Eth-Consensus-Version` | 200 once each builder has taken its entry, or 400 with those it didn't take or that the node refused. The node checks that an entry is for a slot to come, from its proposer, and hands it to the builder at its `url`, which has two seconds. |
| `/v2/beacon/pool/attestations` | JSON or SSZ, as votes are since Electra | A status |
| `/v2/validator/aggregate_and_proofs` | JSON or SSZ | A status |
| `/v1/beacon/pool/sync_committees`, `/v1/validator/contribution_and_proofs` | JSON | A status |
| `/v1/beacon/pool/voluntary_exits` | JSON | A status |
| `/v2/beacon/pool/attester_slashings`, `/v1/beacon/pool/attester_slashings`, `/v1/beacon/pool/proposer_slashings` | JSON | A status |
| `/v1/beacon/pool/bls_to_execution_changes` | JSON, as a list | A status |
| `/v1/beacon/rewards/attestations/{epoch}`, `/v1/beacon/rewards/sync_committee/{block_id}` | A list of validators, or nothing for all of them | JSON |
| `/v1/beacon/states/{state_id}/validator_identities` | A list of validators | JSON or SSZ |
| `/v1/beacon/states/{state_id}/builders` | `ids` and `statuses`, or nothing | JSON |
| `/v1/validator/beacon_committee_subscriptions`, `/v1/validator/sync_committee_subscriptions` | JSON | A status |
| `/v1/validator/prepare_beacon_proposer` | JSON | A status |
| `/v1/validator/register_validator` | JSON or SSZ, a list | 200, or 400 if one can't be read or is refused. The node hands them on to its builder. |
| `/v1/beacon/execution_payload_bids`, from Gloas on | JSON or SSZ, with `Eth-Consensus-Version` | 200 once the bid is published, or 400 if it fails the checks of gossip |
| `/v2/beacon/blinded_blocks`, `/v1/beacon/blinded_blocks`, from Bellatrix to Fulu | JSON or SSZ; v2 needs `Eth-Consensus-Version` | 200 once the block is published, by the node or from Fulu on by the builder, or 202 as for blocks |

`Accept` chooses between JSON and SSZ, and JSON wins if both are equally welcome. Where
nothing on offer is accepted, the answer is 406.

`Content-Type` has to say what a body is, or the answer is 415. This also keeps web pages
from sending anything here, since a browser doesn't let them say `application/json` to
another server without asking it first.

`?broadcast_validation=` says what the node has to check of a block or a payload before it
publishes it: what gossip needs, everything that can be checked without an execution client, or
also that the proposer hasn't signed another block of the slot, as far as the node knows. A block
that a builder publishes from Fulu on is left to the builder.

If some items of a list fail, the others are used all the same. The answer is then 400 and
names the bad ones, or 500 if the node itself is at fault for one of them, so that the
client tries again. If the node is behind, the answer is 503 at the first item.

| Limit | |
|---|---|
| Headers | 16 KiB |
| Body with a block | 32 MiB |
| Body of other POST requests | 8 MiB |
| Body of other requests, which isn't looked at | 64 KiB |
| Events that wait for a client | 4 MiB, then it is cut off |
| Events that wait for the thread with the clients | 16 MiB, then the streams that lack some end |

Longer bodies get 413, compressed ones 415 and chunked ones 501. A client that sends
`Expect: 100-continue`, as curl does for large bodies, is told to go on once its headers
are fine.

## Events

`/v1/events` takes 24 topics, and `beacon node` sends all of them.

These say what a message on gossip said. Each message is one event, once it has passed the checks
of its gossip topic, whether it came by gossip or a client handed it in here, such as the node's
own validators. One that is refused, or was here before, is none.

| Topic | Message |
|---|---|
| `block_gossip` | A block. One that came before its parent gives none, as it couldn't be checked when it came. |
| `attestation` | An aggregate, without its proof, and before Electra also the vote of a single validator |
| `single_attestation` | The vote of a single validator from Electra on |
| `contribution_and_proof` | A contribution of a sync committee |
| `voluntary_exit` | A voluntary exit |
| `bls_to_execution_change` | A validator's change to a withdrawal address |
| `proposer_slashing`, `attester_slashing` | A slashing. Those that the node finds itself are none, as they were never received. |
| `execution_payload_gossip` | A payload, from Gloas on. If it came before its block, once the block is here, too. |
| `execution_payload_bid` | A builder's bid |
| `payload_attestation_message` | The vote of a member of the payload committee |
| `proposer_preferences` | What a proposer wants to have in its payload |

These say what has become of the chain:

| Topic | When |
|---|---|
| `block` | A block is in fork choice. From Gloas on, it names the builder and the payload of the block's bid. |
| `head` | The head is another block |
| `head_v2` | The same, or from Gloas on the head's payload has become part of the chain, or no longer is. Up to Fulu, a head is always `full`. |
| `chain_reorg` | The head is another block, and the old one isn't in its chain |
| `finalized_checkpoint` | A newer epoch is final |
| `execution_payload_available` | A payload and its columns are here, from Gloas on |
| `execution_payload` | A payload is in fork choice, from Gloas on |
| `data_column_sidecar` | A column is here that passes the checks of its gossip topic, whoever it is from: gossip, an answer to a request, the execution client's blobs, or a block or a payload that was handed in. Each once. |
| `payload_attributes` | The execution client is asked to build a payload for a validator that works through this node, up to a third of a slot before that begins. Again if the head or its payload changes. |
| `light_client_finality_update`, `light_client_optimistic_update` | There is a newer update for light clients, if the node makes them |
| `fast_confirmation` | The fast confirmation rule has run, at the start of each slot, also if the block is the same as before. `slot` is the block's. |

The rule for `fast_confirmation` only runs as long as somebody listens and the node follows the
chain. It then begins with the final block, and knows of newer ones once an epoch has begun since. With the 1.7
million validators of Hoodi, it [takes the chain's thread](../../docs/TESTS.md#what-a-client-of-the-events-costs)
about 3 ms in most slots, and up to 60 ms in the first ones of an epoch.

No event of a topic is made without a client that wants it. Else the JSON of all votes would keep
the chain waiting. Events go to the thread that has the clients, and up to 16 MiB of them may wait
for it. If there are more, no client gets a stream with a gap that it can't see: the streams that
lack an event end after those before it, and their clients can ask anew.

## What it learns from others

The code is written anew. These ideas come from the other clients:

| From | Idea |
|---|---|
| Nimbus | JSON is written straight from the value into the answer, without a tree between them. Answers with events tell proxies not to hold them back. |
| Teku | The most specific range in `Accept` decides, as RFC 9110 says. What waits for a client is limited. A long answer is made while it is sent. |
| ethlambda | The validators of a state are written as text straight from the state, with several digits at once. |
| Prysm | A client that reads events too slowly is cut off, so others don't wait for it. Comments keep a quiet connection open, and the first comes at once. One bad item doesn't stop the rest of a list, and a fault of the node's own gives 500 with the same list. |
| Lighthouse | How names such as `head` and `finalized` lead to a block, and when an answer is `execution_optimistic` or `finalized`. Names such as `active` stand for several statuses of a validator. Events of messages are the same whether these came by gossip or were handed in, and no more than so many events wait. |
| Lodestar | Weights in `Accept`, and `topics` both repeated and with commas. |
| Grandine | One function for each endpoint, whether the answer is JSON or SSZ. As Lighthouse and Lodestar do, it asks whether anybody listens before it makes an event. |
| beacon-APIs | The schemas, the statuses, and when to answer 406. |

## Where it differs from Lighthouse

- `/v1/beacon/headers` with a slot or parent that has no block gives an empty list.
  Lighthouse gives 404.
- An unknown path gives 404. Lighthouse gives 400.
- The numbers in a state's `ptc_window` have quotes, as the schema says and Teku does.
  Lighthouse v8.4.0-rc.2 leaves them out.
- `/v1/config/spec` has the constants of the specification such as domains, request types,
  flags and weights, but not places in Merkle trees, states within the fork choice, or a few
  settings that only Lighthouse adds. What the network's `config.yaml` has is always there.
- `/v1/beacon/rewards/attestations/{epoch}` leaves out validators that the state doesn't
  know. Lighthouse gives them zeros. Those who had no duty in the epoch get zeros from both.

## Testing it

```sh
cargo test --release -p beacon_api

# The JSON of all containers, there and back, against the official consensus tests.
cargo run --release -p beacon_api --example vectors -- VECTORS/consensus/tests \
    mainnet/{phase0,altair,bellatrix,capella,deneb,electra,fulu,gloas,heze} \
    minimal/{phase0,altair,bellatrix,capella,deneb,electra,fulu,gloas,heze}

# The answers, against those of a running node. EVENTS is what it sent since some slots.
T=crates/beacon_api/tools/compare_api.py
E=execution_payload
curl -sN "$NODE/eth/v1/events?topics=block,block_gossip,$E,${E}_gossip,${E}_available" > EVENTS &
$T record $NODE config.yaml FOLDER
cargo run --release -p beacon_api --example folder -- FOLDER 127.0.0.1:5052
$T compare http://127.0.0.1:5052 FOLDER EVENTS

# The answers, against a checkout of ethereum/beacon-APIs.
uv run --with 'jsonschema<4.18' --with pyyaml $T schemas http://127.0.0.1:5052 FOLDER BEACON_APIS
```

`bazel build //crates/beacon_api/...` proves the crate and both examples, and puts them in
`bazel-bin/crates/beacon_api/examples`. Of `folder`, it proves that it never panics.

`compare` expects what Lighthouse does. Against Teku, it lists some answers to wrong or
unusual requests, such as 404 instead of 400 for the ID `0x12`.

## What is missing

- Selections, which only middleware for distributed validators has to answer.
- Rewards of single blocks in Phase 0, where a proposer gets them at the end of an epoch.
- `Access-Control-Allow-Origin`, so web pages can't use the API. A proxy can add it, but needs a server without
  `limit_hosts`, or with the name `*`.
- Compressed answers. A state of mainnet has several hundred megabytes.
