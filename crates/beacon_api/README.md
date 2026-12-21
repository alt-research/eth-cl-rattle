# beacon_api

The server side of the [Beacon API](https://github.com/ethereum/beacon-APIs), as of its
version 5.0.0. It has no sockets, threads or clock. It is total, so it is proved that no
request makes it panic or run forever.

## How to use it

- `Node` is what the API needs from a node: where a block or state is, the value itself
  (in memory, or as SSZ from a database), and how syncing goes.
- `Connection` is one client. `receive` takes its bytes, `serve` answers from a `Node`,
  and `to_send` and `sent` hand out the answer. One client can send several requests, one
  after the other.
- `Event` is something that happened. `publish` gives it to a connection, which passes it
  on if its client asked for that topic.
- `to_json` writes any container of `types` as JSON, with the members that its fork has.

[examples/folder/src/server.rs](examples/folder/src/server.rs) is a whole server with one thread
in about 200 lines. The caller has to do these things, since they need a clock or a
socket:

- Close a connection that sends or reads nothing for some time. The example allows 30
  seconds.
- Call `keep_alive` about every 15 seconds while a client waits for events.
- Limit how many connections there are.
- Listen on `127.0.0.1` unless the user asks for more. There is no password, and any
  client can ask for whole states.

## What it answers

| Path after `/eth` | Answer |
|---|---|
| `/v1/node/health` | 200, 206 or 503, and `?syncing_status=` instead of 206 |
| `/v1/node/identity`, `/v1/node/syncing`, `/v1/node/version` | JSON |
| `/v1/node/peers`, with `?state=` and `?direction=`, `/v1/node/peers/{peer_id}`, `/v1/node/peer_count` | JSON. Only connected nodes are known. |
| `/v1/config/spec` | JSON: configuration, preset and constants |
| `/v1/beacon/genesis` | JSON |
| `/v1/beacon/headers`, with `?slot=` and `?parent_root=` | JSON |
| `/v1/beacon/headers/{block_id}` | JSON |
| `/v2/beacon/blocks/{block_id}` | JSON or SSZ |
| `/v1/beacon/execution_payload_envelopes/{block_id}` | JSON or SSZ |
| `/v2/debug/beacon/states/{state_id}` | JSON or SSZ |
| `/v1/beacon/states/{state_id}/finality_checkpoints` | JSON |
| `/v1/events?topics=` | Server-sent events of 24 topics |

`Accept` chooses between JSON and SSZ, and JSON wins if both are equally welcome. Where
nothing on offer is accepted, the answer is 406.

A request may have 16 KiB of headers and 64 KiB of body. Chunked bodies get 501. A client
that lets 4 MiB of events pile up is cut off.

## What it learns from others

The code is written anew. These ideas come from the other clients:

| From | Idea |
|---|---|
| Nimbus | JSON is written straight from the value into the answer, without a tree between them. Answers with events tell proxies not to hold them back. |
| Teku | The most specific range in `Accept` decides, as RFC 9110 says. What waits for a client is limited. |
| Prysm | A client that reads events too slowly is cut off, so others don't wait for it. Comments keep a quiet connection open, and the first comes at once. |
| Lighthouse | How names such as `head` and `finalized` lead to a block, and when an answer is `execution_optimistic` or `finalized`. |
| Lodestar | Weights in `Accept`, and `topics` both repeated and with commas. |
| Grandine | One function for each endpoint, whether the answer is JSON or SSZ. |
| beacon-APIs | The schemas, the statuses, and when to answer 406. |

## Where it differs from Lighthouse

- `/v1/beacon/headers` with a slot or parent that has no block gives an empty list.
  Lighthouse gives 404.
- An unknown path gives 404. Lighthouse gives 400.
- The numbers in a state's `ptc_window` have quotes, as the schema says and Teku does.
  Lighthouse v8.4.0-rc.2 leaves them out.
- `/v1/config/spec` has all constants of the specification, but not a few settings that
  only Lighthouse adds. What the network's `config.yaml` has is always there.

## Testing it

```sh
cargo test --release -p beacon_api

# The JSON of all containers, against the official consensus tests.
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

- All other endpoints. A validator client needs those for duties, blocks, attestations
  and pools first, and they take POST requests with JSON or SSZ in them.
- Reading JSON back into containers.
- `Access-Control-Allow-Origin`, so web pages can't use the API.
- Any check of `Host`, which matters if a browser runs on the same machine.
- Compressed answers. A state of mainnet has several hundred megabytes, and the whole
  answer is in memory while it is sent.
