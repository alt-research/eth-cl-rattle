# Networks

The official tests are made by one program, the specs. Blocks of networks are made by
others: clients of many teams, with real signatures, deposits, builders and mistakes. This
page says how to check them with `beacon`, how to run a private network that does unusual
things, and how to find a mistake. It builds on the tools of
[ethPandaOps](https://ethpandaops.io).

| For | Use |
|---|---|
| Each rule and corner case | The [official tests](TESTS.md) |
| Real blocks and large states | [Public networks](#public-networks) |
| Slashings, exits, consolidations, builders and reorgs, when you want them | [Private networks](#private-networks) |
| The next fork before it's live | The devnets of ethPandaOps, or a private network with their images |
| Input that stops the program | [Fuzzing](TESTS.md#fuzzing) |

## Checking a network

`tools/check_network.py` needs only Python and a node's Beacon API. It asks the node for its
settings, a state and blocks, and checks each block with `beacon`: all rules of the state
transition, all signatures, and the state root.

```sh
B=bazel-bin/bin/beacon/beacon
tools/check_network.py replay $B URL FOLDER                  # from the finalized state to the head
tools/check_network.py replay $B URL FOLDER genesis          # everything, if the node kept it
tools/check_network.py replay $B URL FOLDER state.ssz 3000   # from a state up to slot 3000
tools/check_network.py follow $B URL FOLDER 180              # what comes in the next 3 hours
```

`follow` takes the blocks from the node's fork choice. So it also gets those that lose, and
applies each to the state of its own parent.

It doesn't check the transactions, which needs an execution client, and neither whether
blobs are available. It doesn't compare the head of the chain either.

## Public networks

| Network | Beacon API | Why |
|---|---|---|
| Hoodi | `https://beacon.hoodi.ethpandaops.io` | 1.7 million validators, and Gloas since December 15, 2026 |
| Sepolia | `https://beacon.sepolia.ethpandaops.io` | Small states, and Gloas since October 6, 2026 |
| A devnet | `https://beacon.NAME.ethpandaops.io` | The next fork, and often only for weeks |

These are open to all, so go easy on them. Use `replay`, which asks for each block once, and
not `follow`, which asks for the whole fork choice four times per slot. Their nodes keep old
blocks but mostly no old states, so keep a state if you want to go on from it later. For
mainnet, use a node of your own.

A devnet follows a draft of the specs, and its page on `notes.ethereum.org/@ethpandaops`
says which. If that isn't v1.7.3, check what has changed since. Two patches take this code
back to older rules:

| Devnet | Specs | Patches |
|---|---|---|
| `hegota-devnet-1` | v1.7.0: a registered post-quantum key goes when its validator leaves | `devnet/heze-1.7.0.patch` |
| `hegota-devnet-0` | v1.7.0-beta.6: the registrations of post-quantum keys are shorter, too | `devnet/heze-1.7.0.patch`, then `devnet/heze-beta6.patch` |

With the first patch, all 88,511 [test vectors](TESTS.md#the-vectors) of v1.7.0 pass, and with
both, all 12,738 for Heze of v1.7.0-beta.6. They change this code's own tests along with the rules,
so `cargo test --release --workspace` passes with them, too. With both, 11 tests of Izar are ignored
and those of `gossip` and `produce` are left out, since v1.7.0-beta.6 has no Izar. The patches leave
the proofs aside: with them, build with Cargo. For `hegota-devnet-0`:

```sh
git apply devnet/heze-1.7.0.patch devnet/heze-beta6.patch     # and afterwards: git checkout crates
R=https://raw.githubusercontent.com/ethpandaops/hegota-devnets/master/network-configs/devnet-0
curl -O $R/metadata/genesis.ssz
tools/check_network.py replay $B https://beacon.hegota-devnet-0.ethpandaops.io FOLDER genesis.ssz 3000
```

`beacon node` with these patches can also join that network, as [any other](#as-a-node), with the
`config.yaml` and `bootstrap_nodes.txt` of the same folder, and
[eth-rattle](https://github.com/alt-research/eth-rattle) or another execution client with its
`genesis.json` and `enodes.txt`. `tools/side_by_side.py` compares it there
[with other clients](TESTS.md#beside-five-clients-on-a-public-devnet).

### A devnet with Izar

`orb-devnet-1` has Izar's rules from its first slot on, and needs no patch.
[TESTS.md](TESTS.md#a-public-network-with-izar) has what came out there. To follow it from its first
block on, without an execution client:

```sh
C=https://config.orb-devnet-1.ethpandaops.io/cl
mkdir orb && (cd orb && curl -O $C/config.yaml -O $C/genesis.ssz -O $C/bootstrap_nodes.txt)
N=$(curl -s https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/node/identity | grep -oE 'enr:[^"]+')
beacon node --network orb --start genesis --data-dir orb-data \
    --trusted-setup trusted_setup_4096.json \
    --bootnodes "$(grep -h enr orb/bootstrap_nodes.txt | paste -sd, -),$N"
```

The first nodes alone, in `bootstrap_nodes.txt`, named no others within a minute when we tried, so
this adds a node behind the public Beacon API.

An execution client takes the network's `genesis.json`, from the folder `el` beside `cl`. eth-rattle found no
peers there, but starting from slot 0 hands it all blocks in order.

## Private networks

[`ethereum-package`](https://github.com/ethpandaops/ethereum-package) starts a network of
real clients in Docker, with [Kurtosis](https://docs.kurtosis.com/install).
[Assertoor](https://github.com/ethpandaops/assertoor) then makes it do unusual things,
which its playbooks describe. With 32 vCPUs, it takes three minutes to start.

| File | What it is |
|---|---|
| [`devnet/gloas.yaml`](../devnet/gloas.yaml) | Released versions of six clients, which go from Fulu to Gloas. Builders come and go, and validators are slashed, exit and withdraw. |
| [`devnet/minimal.yaml`](../devnet/minimal.yaml) | The same with the minimal preset and the clients' development versions, where validators can consolidate too. Their nodes sometimes lose each other, and then many blocks lose too. |
| [`devnet/splits.yaml`](../devnet/splits.yaml) | Four clients in a network that is split in halves three times, for 12, 24 and 40 slots |
| [`devnet/engine.yaml`](../devnet/engine.yaml) | Three clients that stay at Fulu, with many transactions and blobs, for [execution clients](#with-an-execution-client) |
| [`devnet/follow.yaml`](../devnet/follow.yaml) | All six clients at Fulu, for [following a chain](#following-a-chain) |
| [`devnet/node.yaml`](../devnet/node.yaml) | Three clients at Fulu with detailed logs, for [a node](#as-a-node) that joins them |
| [`devnet/node-forks.yaml`](../devnet/node-forks.yaml) | Three clients with the minimal preset that go from Electra to Fulu, and then allow more blobs twice, for the same |
| [`devnet/electra.yaml`](../devnet/electra.yaml) | Three clients that stay at Electra, with nine blobs in most blocks, for [older blocks](#older-blocks) and their blobs |
| [`devnet/backfill.yaml`](../devnet/backfill.yaml) | Three clients that go from Electra to Fulu at epoch 6 and to Gloas at epoch 10, for the same with columns and payloads |
| [`devnet/archive.yaml`](../devnet/archive.yaml) | Lighthouse, Teku and Prysm with the mainnet preset and slots of 6 seconds, from Electra to Gloas at epoch 1, for [old states under load](TESTS.md#under-load) |
| [`devnet/builders.yaml`](../devnet/builders.yaml) | Two of this node beside Lighthouse and Teku, from Electra to Fulu, with a builder and a relay, for [builders](#with-a-builder) |
| [`devnet/hegota.yaml`](../devnet/hegota.yaml) | Four pairs of this node and eth-rattle alone, from Gloas to Heze at epoch 4, for [Hegota](#hegota) |
| [`devnet/hegota-clients.yaml`](../devnet/hegota-clients.yaml) | Six other consensus clients and four of this node, with five execution clients, for the same |
| [`devnet/hegota-times.yaml`](../devnet/hegota-times.yaml) | Five nodes of four other consensus clients and four of this one, with the mainnet preset, for how soon each has a payload |
| [`devnet/hegota-extras.yaml`](../devnet/hegota-extras.yaml) | Two of this node beside Lighthouse and Teku, one with builders that it asks itself, a slasher and an archive, for [all of these in Gloas and Heze](#hegota) |
| [`devnet/requests.yaml`](../devnet/requests.yaml) | A playbook of our own: withdrawals, exits and consolidations that the execution layer asks for, with some that have to be ignored |

```sh
kurtosis run --enclave gloas github.com/ethpandaops/ethereum-package --args-file devnet/gloas.yaml
tools/check_network.py follow $B $(kurtosis port print gloas cl-1-lighthouse-geth http) FOLDER 180
kurtosis port print gloas dora http          # an explorer for the browser
kurtosis port print gloas assertoor http     # how the playbooks are doing
kurtosis enclave rm -f gloas
```

`splits.yaml` also needs `--privileged`, since it changes Docker's networks. Run it on a
machine that has nothing else of value. `gloas.yaml` names fixed versions of the clients. The
other two name images that change every day, so they may need a fix before they start again.

The playbooks of `gloas.yaml` wait for each other, and at 12 seconds a slot they take hours.
A script starts others beside them, from a file or an address:

```sh
tools/start_playbook.py $(kurtosis port print gloas assertoor http) devnet/requests.yaml
```

It also gives the requests of a playbook more gas, as by default they run out of it since
Gloas. That goes for Assertoor's own
[`eip7002-all`](https://github.com/ethpandaops/assertoor/blob/master/playbooks/pectra-dev/eip7002-all.yaml)
and `eip7251-all` too. Those are thorough, but wait more than an hour for new validators.

To see validators consolidate, use `minimal.yaml`. With the mainnet preset, the limit of
EIP-8061 is zero below 2.1 million staked ETH, and these networks have 24,576. So there a
validator can only ask to compound, which needs no room under that limit.

## With an execution client

`beacon blocks` can hand the payloads to an execution client that has no other source of
blocks. Up to Fulu they are in the blocks. This saves the blocks of a private network and
gives them to geth:

```sh
kurtosis run --enclave engine github.com/ethpandaops/ethereum-package --args-file devnet/engine.yaml
tools/start_playbook.py $(kurtosis port print engine assertoor http) devnet/requests.yaml
# after 40 minutes
kurtosis files download engine el_cl_genesis_data genesis
tools/check_network.py replay $B $(kurtosis port print engine cl-1-lighthouse-geth http) FOLDER genesis/genesis.ssz
openssl rand -hex 32 > jwt.hex
geth init --datadir data genesis/genesis.json
geth --datadir data --networkid 3151908 --authrpc.jwtsecret jwt.hex --nodiscover --maxpeers 0 --syncmode full &
$B blocks --config FOLDER/config.yaml \
    --execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret jwt.hex \
    genesis/genesis.ssz FOLDER/blocks/*.ssz
```

Reth and Nethermind take the same `genesis.json`, with `--chain` and
`--Init.ChainSpecPath`.

From Gloas on, each payload comes in a separate signed envelope. Save it as
`SLOT.ssz`, with the decimal slot number and no leading zeros. For example, for a
block in slot 9 on a private network with Gloas from epoch 1 and eight slots per epoch,
set `N` to the Beacon API address of a node that has its payload.

```sh
mkdir -p envelopes
curl -fH 'Accept: application/octet-stream' "$N/eth/v1/beacon/execution_payload_envelopes/9" -o envelopes/9.ssz
$B blocks --config config.yaml --payload-dir envelopes before.ssz block-9.ssz
$B blocks --config config.yaml --payload-dir envelopes \
    --execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret jwt.hex \
    before.ssz block-9.ssz
```

The first command with `blocks` checks the envelope against the block and its state,
including the signature and payload hash. The second also sends the payload to an
execution client, which needs the execution history up to its parent. Neither checks
blob availability. Without either option, `blocks` still checks the blocks alone.

To save a whole range, use a fresh folder and add `--save-envelopes` to the replay
command. It asks for each envelope by block root and reports missing ones. Check
the saved files together so the next block can tell which payloads to skip.

```sh
tools/check_network.py replay "$B" "$N" FOLDER finalized --save-envelopes
$B blocks --config FOLDER/config.yaml --payload-dir FOLDER/envelopes \
    FOLDER/states/start.ssz FOLDER/blocks/*.ssz
```

In a run of several blocks, the next block's bid tells whether to use the current
payload. If it skips the payload, `blocks` skips the file too. With `--payload-dir`,
the last Gloas block always needs its file. A missing or invalid envelope stops the run.
Blocks through Fulu still carry their own payloads and need no extra files.

## Following a chain

`beacon follow` gets the blocks itself, from the Beacon API of one node:

```sh
kurtosis run --enclave follow github.com/ethpandaops/ethereum-package --args-file devnet/follow.yaml
kurtosis files download follow el_cl_genesis_data gen
openssl rand -hex 32 > jwt.hex
client --genesis gen/genesis.json --data el --jwt jwt.hex --engine 127.0.0.1:8551 &   # eth-rattle
$B follow --config gen/config.yaml --start genesis --data-dir data \
    --checkpoint-sync-url $(kurtosis port print follow cl-1-lighthouse-geth http) \
    --execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret jwt.hex | tee heads.txt
```

`--start genesis` hands every payload to the execution client, which then needs no peers.
Without it, `follow` starts from the last final state, and the execution client has to get
the blocks before that from its own peers. Once it has the head, `follow` fetches the blocks
and payloads from before that state too, walking back by the parents that blocks name, and
checks the proposers' signatures. `tools/check_backfill.py data URL --blocks-only` compares
them with another client's. This compares the heads and what is final with
what other clients say:

```sh
tools/check_follow.py heads.txt lighthouse=URL teku=URL
```

And this lets `follow` meet a node and an execution client that break off, send wrong blocks,
or change their minds:

```sh
tools/follow_faults.py $B FOLDER        # config.yaml, genesis.ssz, and blocks/*.ssz from slot 1 on
```

[TESTS.md](TESTS.md#following-a-chain) has the results.

### A start that is safe

Validators that have left can sign another chain without losing anything, and nothing in that
chain shows it to a node that was away too long. So `follow` and `node` don't go on from a last
block, or start from a state, that is older than the specification's
[weak subjectivity period](https://github.com/ethereum/consensus-specs/blob/master/specs/gloas/weak-subjectivity.md).
`--ignore-ws-check` takes that risk, as in Lighthouse, for example for old private networks.
`--wss-checkpoint ROOT:EPOCH` names a block that you trust. Once its epoch is final, the program
stops if the chain has another one there.

### As a node

`beacon node` joins the same network by itself. It has to know where the others are, and to
say where it can be reached. In Docker that is the address at which the containers see it, the
gateway of their network:

```sh
curl -s http://$(kurtosis port print follow cl-1-lighthouse-geth http)/eth/v1/node/identity   # its enr
$B node --config gen/config.yaml --start genesis --data-dir data \
    --checkpoint-sync-url $(kurtosis port print follow cl-1-lighthouse-geth http) \
    --trusted-setup crates/kzg/trusted_setup_4096.json \
    --bootnodes ENR,ENR --discovery.advertise-ip GATEWAY \
    --execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret jwt.hex | tee heads.txt
```

With another address it still works, but nodes that it hasn't called don't find it.
`tools/check_follow.py` compares its heads as well. [TESTS.md](TESTS.md#as-a-node-of-a-network)
has the results.

### Addresses and peers

**IPv4 and IPv6.** The node listens on one socket each for discovery, TCP and QUIC, bound to
`::`, which takes both families, as Nimbus does by default and Teku does with `::`. Where that
fails, or the system makes such sockets take IPv6 alone (`net.ipv6.bindv6only`), it listens over
IPv4. `--listen-address` names one address instead: `0.0.0.0` is IPv4 alone, and an address of
IPv6 is IPv6 alone. The record has `ip`, `tcp`, `udp` and `quic` for IPv4 and `ip6`, `tcp6`, `udp6`
and `quic6` for IPv6, with the same ports. `--discovery.advertise-ip` takes one address of each
family, as in `IP4,IP6`, also on a private network. Without one of IPv6, the node takes this
machine's own public address of IPv6, if it has a route to the internet over IPv6, and looks for
it again every ten minutes. A node whose record has both families is dialed over IPv4, and over
IPv6 if that fails; a node that reaches nobody over IPv4 tries IPv6 first. Addresses of IPv4 in
IPv6 (`::ffff:a.b.c.d`) count as IPv4, and are never put into a record or sent to, since they
could pass the checks for private addresses.

discv5 learns the node's address from what others see. discv5-rattle counts the votes of both
families together, as nim-eth does, where sigp's and ChainSafe's discv5 count them apart. So with
few voters of one family, the node may not learn its address of that family. With
`--discovery.advertise-ip` it doesn't need to.

**Behind a home router.** At the start, unless `--disable-upnp`, the node asks its router to pass
three ports on to it over IPv4: the TCP port, the UDP port of discovery and that of QUIC. It asks
over UPnP first, as Lighthouse does, and then over NAT-PMP (RFC 6886), as Nimbus and Prysm do. The
router is the default gateway in `/proc/net/route`. The UPnP services are WANIPConnection 2 and 1
and WANPPPConnection 1 of an InternetGatewayDevice. Leases last an hour and are renewed at half
their time. A router that takes only leases for good (error 725) gets one, which is renewed every
half hour. The mappings are taken away when the node stops on SIGINT or SIGTERM. The router's
address outside and its ports go into the record, unless `--discovery.advertise-ip` gives an
address of IPv4. A node whose own address is public doesn't ask.

The router isn't trusted. Only the gateway's answers count, its description has to be at the
address that answered, and the control URL there too. Answers are limited in size, 2 KiB for a
search, 64 KiB for the description and 16 KiB for an action, and in time: three seconds for each,
however slowly the bytes come. No other consensus client speaks PCP (RFC 6887), and neither does
this one. Many routers speak only UPnP, and others NAT-PMP as well. Never let a test search on a
real network: [`tools/fake_router.py`](../tools/fake_router.py) is a router for a
network of containers without a way out, and [TESTS.md](TESTS.md#behind-a-home-router) says how it
was used.

**The receive buffer.** QUIC's UDP socket asks Linux to keep 7 MiB of datagrams that wait to be
read, as quic-go does, where the default of 208 KiB holds about 90 datagrams. Linux gives at most
twice `net.core.rmem_max`, and the node says so at the start if that is less than 7 MiB:

```sh
sudo sysctl -w net.core.rmem_max=7340032
```

Builds of Cargo don't ask, since Rust's library has no way to. Discovery's socket keeps the default.

**Too many peers.** The node wants 64 peers, or `--discovery.target-peers`, and dials more while a
subnet that it needs has fewer than three. Every 30 seconds, once it follows the chain, it says
goodbye to those beyond the target, with the reason "too many peers", and doesn't dial them for
five minutes. It keeps at least three peers in each subnet that it needs: those of the columns
that it keeps, of its validators' duties, its two long-lived subnets of votes, and the sync
committee's. First go those with a bad score, then those in none of these subnets, and then those
whose subnets have the most others, the newest first, as in Lighthouse and Lodestar. A fifth of
the target stay of those that it dialed itself, and it dials more until there are so many, also if
others have taken all places. A peer stays for its first minute, until its subnets are known.

**Slow and silent peers.** What a peer doesn't take stays in this node's memory, so it has limits. For
one peer, up to four answers of the longest kind may be prepared or wait, 64 MiB, and for all peers
together 512 MiB. Each may have a quarter of what is left of that, but at least 1 MiB, so there
is always something for those that come later. Of each kind of request, a peer gets two answers at a
time, and the next ones wait. If it takes less than 64 KiB in half a minute, its answer is cut off, and
if that is gossip, it has to go. RPCs of gossip that have begun may have 128 MiB together, and the
one that began first makes room. [`crates/link`](../crates/link/README.md) gives the reasons for these numbers.

From one address of the internet, at most eight connections may come in, or from one /64 of IPv6.
Private addresses have no such limit, since all containers of a machine can have the same one. At
most 32 connections may be here on which nobody has said yet who they are. With more, the oldest one
of the address that has the most of them makes room. Over QUIC, the new one first has to prove its address.
At most a fourth of the target, but at least 16, may be connections that others opened from one /24, or
from one /48 of IPv6. When so many others are here that there is no place left, a fifth of the target,
but at least eight, still are for nodes that this one dials.

**Peers that want too much.** How often others may connect is limited in time, for each address, each
network and all, before any handshake. The book of known nodes has room for few of each address, and
keeps those that have answered. Where things wait that others have sent, such as blocks without a parent,
whoever has the most gives way. What peers ask for is answered in turns, one request of each. All
connections over QUIC may have 640 MiB together on their way. With the usual target that is 4 MiB for each,
and with 200 peers it is 1.4 MiB. In 12 seconds, the log has at most 16 lines about blocks that are wrong,
and 32 about nodes that come and go, and then says how many it left out. A message of gossip is only
unpacked if it isn't longer than its type allows, so a vote has at most 240 bytes from Electra to Heze.
[`crates/peers`](../crates/peers/README.md#what-others-can-take) has these numbers and the reasons for them.

### Older blocks

A node that starts from a final state fetches the blocks before it from other nodes, with
their blobs before Fulu, the columns that it keeps from Fulu on and the payloads from Gloas
on, as far back as the specs want them kept. This compares what it saved with what another
client serves, byte for byte, once its log says that the blocks from some slot on are here:

```sh
kurtosis run --enclave electra github.com/ethpandaops/ethereum-package --args-file devnet/electra.yaml
# $B node as above, once a state after the first blobs is final, and then
tools/check_backfill.py data $(kurtosis port print electra cl-2-teku-reth http)
```

Kill it on the way, and it goes on from what it had saved. Lighthouse's
`/lighthouse/peers` shows the `earliest_available_slot` that the node tells others.
[TESTS.md](TESTS.md#older-blocks) has the results.
### For light clients

`beacon node` serves light clients unless `--light-client-server false` is given: on the
two gossip topics, by request, and on the Beacon API. In
[`devnet/light.yaml`](../devnet/light.yaml), Lighthouse, Lodestar, Nimbus and Prysm do so as
well. This compares what they all give for the same periods and blocks, with the node's
address as `N`:

```sh
kurtosis run --enclave light github.com/ethpandaops/ethereum-package --args-file devnet/light.yaml
tools/check_light.py compare ours=$N lighthouse=URL lodestar=URL nimbus=URL prysm=URL --periods 8
```

The light client of `crates/light` follows what one node gives, with every signature
checked. This works on public networks too:

```sh
tools/check_light.py fetch https://lodestar-sepolia.chainsafe.io FOLDER --periods 3
speed client CONFIG FOLDER          # tests/speed, with the network's config.yaml
```

And Lodestar's light client follows the node, with nothing else to ask. Lodestar 2 has no
command for it any more, but its image still has the code. `tools/lodestar_light.mjs` uses
it for 100 slots, once a slot:

```sh
docker run --rm --network host -e LODESTAR_PRESET=minimal \
    -v $PWD/tools/lodestar_light.mjs:/usr/app/packages/cli/light.mjs \
    --entrypoint node ethpandaops/lodestar:unstable packages/cli/light.mjs $N ROOT 100
```

`ROOT` is the root of a final checkpoint. Other enclaves on the same machine use the same
names for their containers, so pick yours with `--filter network=kt-light`. Geth stops itself
when the disk has less than 2 GB free, and then the chain stands still: check `df -h` first.

## Validators

`bin/validator` can take the place of any validator client. Here it does that for the first
three of six nodes, each with 128 keys. The keys of these networks are public:

```sh
kurtosis run --enclave validator github.com/ethpandaops/ethereum-package --args-file devnet/validator.yaml
# at once, since the network starts four minutes after its genesis was made
kurtosis service stop validator vc-1-geth-lighthouse
kurtosis files download validator 1-lighthouse-geth-0-127 keys-1
validator run --beacon-nodes $(kurtosis port print validator cl-1-lighthouse-geth http) \
    --data-dir data-1 --validators-dir keys-1/keys --secrets-dir keys-1/secrets \
    --suggested-fee-recipient 0x0000000000000000000000000000000000000001 --init-slashing-protection
# the same for nodes 2 and 3, and then
tools/check_validators.py watch heard.json URL1 URL2 URL3 &
tools/check_validators.py rates URL6 1 3 128 ours-1 ours-2 ours-3 nimbus lodestar lighthouse
```

If the old validator client has already signed something, export its slashing protection and
import that first. [The README of `bin/validator`](../bin/validator/README.md#what-is-tested)
has the results.

### With a remote signer and the key manager

[`devnet/signer.yaml`](../devnet/signer.yaml) has three nodes with 32 validators each, and goes to
Gloas at epoch 2. The third node's keys are in Web3Signer 26.9.0, which the package starts.
`bin/validator` takes the place of that node's validator client, with half of the keys in the
signer and the other half as keystores of its own. Then keys move to it from the first node's
Lighthouse, through both key managers:

```sh
kurtosis run --enclave signer github.com/ethpandaops/ethereum-package@676b35b7ba2948121387b3793fb0464d76c5b5c1 \
    --args-file devnet/signer.yaml
# within two minutes, before the genesis
kurtosis service stop signer vc-3-geth-lighthouse-teku
kurtosis files download signer 3-lighthouse-geth-64-95 keys-3
SIGNER=$(kurtosis port print signer signer-3-geth-lighthouse-teku http)
validator run --beacon-nodes $(kurtosis port print signer cl-3-lighthouse-geth http) \
    --data-dir data --validators-dir local/keys --secrets-dir local/secrets \
    --validators-external-signer-url $SIGNER --validators-external-signer-public-keys KEYS \
    --suggested-fee-recipient 0x0000000000000000000000000000000000000001 --init-slashing-protection \
    --http --http-port 15062
```

`local` has the first 16 keystores of `keys-3`, and `KEYS` are the other 16 public keys. To move
a key, `DELETE /eth/v1/keystores` on Lighthouse's key manager gives its slashing protection, and
`POST /eth/v1/keystores` on ours takes that with the keystore from the first node's files.
`tools/check_validators.py rates` and `watch` work as above. If the signer's service is stopped
and started again, it gets another port, and `validator` has to be started again with it. The
token of Lighthouse's key manager is in `/validator-keys/keys/api-token.txt` of its container.

### Distributed validators

[`devnet/distributed.yaml`](../devnet/distributed.yaml) has seven nodes with 32 validators each, the
mainnet preset, Fulu from the start and Gloas at epoch 10. The execution clients are geth, as in the
other networks of validators here; eth-rattle wasn't tried in this one. The last three nodes give
their keys to Charon clusters of four operators each, which
[`devnet/charon.sh`](../devnet/charon.sh) starts beside the network with Charon's own image,
v2.0.0-rc7, since ethereum-package can't start Charon. Each operator has a Charon node and a
validator client:

| Cluster | Keys of | Charon on the nodes of | Validator clients |
|---|---|---|---|
| c1 | node 5 | ours, ours, ours, ours | ours, four times |
| c2 | node 6 | Lighthouse, Teku, Lodestar, Lighthouse | ours, Lighthouse, Teku, Lodestar |
| c3 | node 7 | ours, ours, Teku, Lodestar | ours, ethlambda, Lighthouse, Teku |

Build the image `eth-cl-rattle:dvt` as [below](#as-a-participant-of-ethereum-package), and then:

```sh
kurtosis run --enclave dvt github.com/ethpandaops/ethereum-package@676b35b7ba2948121387b3793fb0464d76c5b5c1 \
    --args-file devnet/distributed.yaml
# at once, before the genesis: stops the validator clients of nodes 5 to 7, splits their keys
# into four shares each with `charon create cluster`, and starts the clusters and a relay
devnet/charon.sh up dvt dvt-files
devnet/charon.sh stop dvt c2 3      # an operator of a cluster stops, and later
devnet/charon.sh start dvt c2 3
devnet/charon.sh down dvt           # the clusters go
kurtosis enclave rm -f dvt
```

`tools/check_validators.py rates` and `watch` work as above, with the names `lighthouse teku lodestar
ours c1 c2 c3`. Charon's counters of the duties are on port 3620 of each of its containers, at
`/metrics`. Doppelganger protection has to be off in all validator clients of a cluster, and the
nodes need the mainnet preset, which is all that Charon knows. The other images are named at the top
of the script; ethlambda's `unstable` was of commit b2628dc in the run of
[TESTS.md](TESTS.md#distributed-validators). Save the logs of the validator clients before you
replace one: `docker rm` takes them with it.

## Finding a mistake

If `beacon` refuses a block that the network has, or takes one that the node calls invalid,
the script stores all that shows it in `FOLDER/disagreements/SLOT`: the state before it,
the block, our state after it, the node's state, and where these differ. Here one reward
was made too large by one gwei, as a test:

```text
11833921 0xa7e68903…fc881f isn't valid: a block has the wrong state root

Ours, and theirs:
balances[576]
    1000089044739859
    1000089044739380
```

1. Repeat it with `beacon blocks before.ssz block.ssz`, and compare any two states with
   `beacon diff`. Both need `--config FOLDER/config.yaml`.
2. Look the field up in the specs, and find the rule that changes it.
3. See what the other clients say. [Tracoor](https://github.com/ethpandaops/tracoor) keeps
   states and blocks of all nodes in a network, at `https://tracoor.NAME.ethpandaops.io`. If
   they don't agree, then the mistake may be theirs.
4. Check that all follow the same version of the specs. In an early run of `gloas.yaml`,
   Lighthouse v8.3.3 took a path of its own at the switch to Gloas, and its state differed
   from ours in one bit of `execution_payload_availability`. The specs had changed that bit
   [three days after](https://github.com/ethereum/consensus-specs/pull/5808) its release. With
   v8.4.0-rc.2, which is made for Gloas, all six clients agree.
5. Add a test that fails before the fix.

## What was checked

On December 20, 2026, with the program that [TESTS.md](TESTS.md) names:

| Network | Validators | Blocks | Lost to a fork | Forks | Valid |
|---|---|---|---|---|---|
| Hoodi | 1,737,025 | 403 | – | Gloas | All |
| Sepolia | 2,089 | 423 | – | Gloas | All |
| `hegota-devnet-0`, from genesis | 4,200 | 2,992 | – | Gloas, and Heze as in beta.6 from slot 640 on | All |
| `hegota-devnet-0`, later | 4,212 | 94 | – | Heze as in beta.6 | All |
| `hegota-devnet-0`, December 21, from slot 48,096 | 4,212 | 75 | – | Heze as in beta.6 | All |
| `devnet/gloas.yaml` | 768 | 498 | 1 | Fulu, and Gloas from slot 32 on | All |
| The same, an earlier run with other playbooks | 768 | 1,361 | 0 | Fulu, and Gloas from slot 32 on | All |
| `devnet/minimal.yaml` | 768 | 415 | 7 | Fulu, and Gloas from slot 32 on | All |
| The same, an earlier run with other playbooks | 768 | 566 | 225 | Fulu, and Gloas from slot 32 on | All |
| `devnet/splits.yaml` | 512 | 268 | 48 | Fulu, and Gloas from slot 16 on | All |

The three lines of `hegota-devnet-0` are from a build by Cargo, with the patch above.

A block is lost if the last block that was seen doesn't build on it. Two or three nodes of
each private network were followed, and afterwards all their blocks were applied once more,
from genesis.

Beside attestations, the blocks of the first three private runs in the table held 33 attester
and 30 proposer slashings, 61 voluntary exits, 39 changes of withdrawal credentials and 2,008
payload attestations. From the execution layer came 115 deposits, 58 requests for withdrawals
and 36 for consolidations, and 20 deposits and 30 exits of builders. In `minimal.yaml`, six
validators were consolidated into one, which then had 224 ETH.

On `minimal.yaml`, a transaction of a playbook sometimes gets lost. Then start it again.

## As a participant of ethereum-package

`ethereum-package` can start `beacon node` itself, wait for its Beacon API, and show it to
[Dora](https://github.com/ethpandaops/dora) and
[Assertoor](https://github.com/ethpandaops/assertoor) like any other client. The package has no
launcher for this node. But its one for `ethlambda` gives options with the same names, so
[`devnet/image`](../devnet/image) makes an image with a script where that launcher looks for its
program. That is why the package calls the node `ethlambda`.

```sh
mkdir image && cp devnet/image/* crates/kzg/trusted_setup_4096.json image
cp bazel-bin/bin/beacon/beacon bazel-bin/bin/validator/validator image
docker build -t eth-cl-rattle:local image
kurtosis run --enclave panda --args-file devnet/package.yaml \
    github.com/ethpandaops/ethereum-package@676b35b7ba2948121387b3793fb0464d76c5b5c1
kurtosis port print panda dora http
kurtosis port print panda assertoor http
```

[`devnet/package.yaml`](../devnet/package.yaml) has nightly builds of the six other clients, and
two of this node. One keeps all 128 custody groups. The network begins at Electra, changes to
Fulu, and allows more blobs twice.

### With validators

[`devnet/serving.yaml`](../devnet/serving.yaml) has three of this node beside five other clients,
with 32 validators each. One serves our own validator client, one Lighthouse's and one Teku's:

```sh
kurtosis run --enclave serving --args-file devnet/serving.yaml \
    github.com/ethpandaops/ethereum-package@676b35b7ba2948121387b3793fb0464d76c5b5c1
tools/check_validators.py rates $(kurtosis port print serving cl-2-teku-nethermind http) 2 6 32 \
    lighthouse teku lodestar nimbus prysm ours+ours ours+lighthouse ours+teku
```

The second command says what part of the due votes, sync messages and blocks came into the
chain in epochs 2 to 6. It asks Teku, since Lighthouse and Lodestar soon forget old states. An
epoch's numbers are there two epochs later. `check_validators.py watch` listens to the nodes for
anything slashable.

To repeat the [Gloas replay test](TESTS.md#replaying-gloas-envelopes), add
`gloas_fork_epoch: 2` under `network_params` in a copy of `devnet/serving.yaml`
and use that copy as the argument file. Once the head is past slot 39, save
the chain from Lighthouse and the genesis files from the same network.

```sh
N=$(kurtosis port print serving cl-1-lighthouse-geth http)
kurtosis files download serving el_cl_genesis_data genesis
tools/check_network.py replay "$B" "$N" saved genesis/genesis.ssz 39 --save-envelopes
```

Start each fresh execution client with `genesis/genesis.json` and its own data
directory as in [With an execution client](#with-an-execution-client). Run this
once per client with its Engine API address and shared secret.

```sh
"$B" blocks --config saved/config.yaml --payload-dir saved/envelopes \
    --execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret jwt.hex \
    --out replay.ssz genesis/genesis.ssz saved/blocks/*.ssz
cmp replay.ssz saved/states/before.ssz
```

By default, geth fetches only some of the blobs as a whole. A node that has to publish them
needs all, so its geth gets `--blobpool.fetchprobability=100`.

### Late blocks

`check_late_blocks.py` pauses the validator clients of others through Docker, so that their
blocks come late, and says whether the next proposer replaces them. It needs the network above,
with `gloas_fork_epoch: 14` to see both kinds of slots. A block can only be replaced while the
chain becomes final, so begin at epoch 4:

```sh
tools/check_late_blocks.py $(kurtosis port print serving cl-2-teku-nethermind http) 4 26 32 \
    lighthouse teku lodestar nimbus prysm ours+ours ours+lighthouse ours+teku
```

### Custody of validators

A node without validators keeps the columns of 4 custody groups, unless
`--custody-group-count` asks for more. It checks those of 8 for each block, as `das-core.md`
wants, and only the kept ones go to its disk. The more balance a node's validators have, the
more custody groups it keeps: one for each 32 ETH, at least 8 and at most 128, as
`get_validators_custody_requirement` in Fulu's `validator.md` says. The node counts the effective balances of the validators that it has heard
of in the last three epochs, through `prepare_beacon_proposer` or the subnet routes, in the
last final state. A higher count goes at once into its record (`cgc`) and metadata, it joins
the new column subnets, and it notes the count in `custody.txt` in its folder, so that it keeps
as many after a restart. The count never goes down. Its status tells other nodes the first slot
from which it has all of these columns.
[`devnet/custody.yaml`](../devnet/custody.yaml) is `serving.yaml` without the supernode among
our nodes, and with Gloas from epoch 3, from when on the execution clients hear which columns
are kept (EIP-8070):

```sh
kurtosis run --enclave custody --args-file devnet/custody.yaml \
    github.com/ethpandaops/ethereum-package@676b35b7ba2948121387b3793fb0464d76c5b5c1
O="$(for n in 6-ethlambda-geth 7-ethlambda-geth 8-ethlambda-reth; do
    kurtosis port print custody cl-$n http; done)"
tools/check_custody.py nodes $O
tools/check_custody.py peers $(kurtosis port print custody cl-1-lighthouse-geth http) $O
tools/check_custody.py columns $(kurtosis port print custody cl-6-ethlambda-geth http) 40 41 42
```

`nodes` prints the count in each record and metadata, and the columns that other clients take
the node to keep. `peers` asks Lighthouse what it knows of our nodes: the count in their
metadata, the column subnets that they have joined, and their earliest slot. Lighthouse keeps
the subnets of a peer without the fork's digest. When the peer leaves the old fork's topics a
few epochs after a fork, Lighthouse forgets the new ones too, until the peer connects again. So
`peers` is only to be trusted for a connection made after the fork. `columns` says whether
the node has exactly the columns of its record, for each slot.

After a higher count, the older blocks lack the columns of the new groups. Once the block from
which the node has them all is final, and the blocks before its first state are all here, it
fetches those columns from other nodes by range, the newest first, back to where the specs want
columns kept. Each block gets a second file with them. The earliest slot of its status goes
back only as they are saved, and `beginning.txt` in its folder notes it, so that a restart goes
on from there. In [`devnet/backfill.yaml`](../devnet/backfill.yaml), with the node outside
Kurtosis [as above](#as-a-node):

```sh
$B node ... --start genesis                      # 4 groups, until a slot after Fulu
$B node ... --start genesis --custody-group-count 128
# once its log says "The new columns of older blocks are here":
tools/check_backfill.py data $(kurtosis port print backfill cl-1-lighthouse-geth http) 48 90 --columns 128
```

`--columns 128` wants that many in each block with blobs, byte for byte the same as the other
client's. [TESTS.md](TESTS.md#columns-of-new-custody-groups) has the results.

When a subnet that it needs has fewer than 3 nodes, the node looks for nodes of that subnet.
It does up to 4 lookups at once, and if there are still too few, waits 30 seconds, then twice
as long each time, up to 8 minutes. Its metrics have `network_subnet_peer_count`, with the
same labels as Teku's, and `tools/check_custody.py subnets URL...` sums them up once:

```sh
"$B" node --config hoodi/config.yaml --data-dir data --checkpoint-sync-url "$URL" \
    --bootnodes "$ENRS" --metrics-port 5054
tools/check_custody.py subnets http://127.0.0.1:5054
```

### With a builder

`beacon node --builder URL` asks a builder, or an MEV-Boost in front of relays, for payloads up
to Fulu. `validator run --builder-proposals` registers its validators with the builder once an
epoch, through the node, and lets the node take a builder's payload. `--builder-boost-factor`
says how much a builder's payload counts against the node's own, in percent, 100 by default:
the node's own wins if it is worth at least as much. `--gas-limit` is what the validators want,
60,000,000 by default. Both programs leave builders alone without these options.

For each block, the node asks the builder and its own execution client at once. It takes the
builder's payload only if it came within 950 ms and at most two seconds into the slot, is
signed by the key in the builder's address, builds on the right payload with the right number,
randomness, time and withdrawals, moves the gas limit towards the validator's, has transactions
and no more blobs than allowed, and is worth more than the node's own and at least what the
validator wants. The fee recipient isn't checked, since a builder may pay the proposer by a
transaction. It doesn't ask while the
chain has missed more than three slots in a row or eight in the last epoch, or hasn't finalized
for more than three epochs, nor for a validator that isn't registered. Whenever in doubt, the
node makes the block with its own payload.

The validator then signs a blinded block, with only the payload's header, and the node gives it
to the builder. Up to Electra the builder gives the payload back, which the node checks against
the header and publishes with the block. From Fulu on the node asks the builder to publish the
block itself, and asks for the payload back as before if the builder doesn't know that.
**Once a blinded block is signed, the slot is lost if the builder doesn't give the payload back
or publish the block.** No other block can be signed for that slot without being slashable, and
both the node and the validator client refuse to. Each other failure costs nothing but the
builder's payload: no answer in time, a wrong bid, a builder that is away or a chain that missed
slots. If the block that a node gives with a builder's payload is wrong, the validator client
asks again for one with the node's own payload, also from Gloas on.

From Gloas on, builders send their bids to all nodes by gossip, and the node keeps the highest
for each slot and parent. A block takes the best bid when the validator lets it, the bid pays the
validator's fee recipient and is worth more than the node's own payload, and the chain is
healthy. The builder publishes the payload after the block. If it doesn't, the block stays
without a payload, and the circuit breaker counts that slot as missed. The validator client tells
the nodes what its validators want of the bids for their next blocks, from the epoch before
Gloas on.

#### Builders that the validators name

From Gloas on, a validator client can also name builders that its proposers ask themselves,
through the node, as the builder API of Gloas has it. `validator run --builder-proposals` reads
them from `builder_definitions.yml` in `--data-dir`, as Lighthouse has it: for each builder its
`url` and `max_execution_payment`, and maybe its own `min_bid`, `builder_boost_factor`,
`builder_pubkeys` and `auth_data`, and the same for single keys under `validator_configs`.
`--builder-min-bid` and `--builder-boost-factor` count where the file says nothing. What a key
has for `min_bid` and `builder_boost_factor` comes before what the file has for a builder that the
key inherits. A builder in a key's own list may leave out `max_execution_payment`: it is that of the
file's enabled builder with the same `url` and `auth_data` then, and otherwise 0. No list may have
the same `url` twice. For each
block of its validators in this epoch and the next, the validator client signs a request for
each builder, and hands the node the builder's preferences through
`POST /eth/v1/validator/builder_preferences`. The node checks that each is for a slot to come
and signed for its proposer, and passes it on to the builder.

When the validator client asks for a block, it names the same builders in the body, each with
the request that the proposer signed for the slot. The node asks them all for bids at once,
while its execution client finishes its own payload, and checks each bid as gossip checks bids:
the builder's signature, the slot, the parent block and payload, the randomness, the fee
recipient and gas limit that the validator wants, a builder that is known, active, not about to
leave and able to pay, and one of the `builder_pubkeys` if the entry names any. A bid counts with
its `execution_payment` up to the entry's `max_execution_payment`, has to reach the entry's
`min_bid`, and is weighed by the entry's `builder_boost_factor`. The bid that weighs most, of
these and of gossip's, goes into the block if it is worth more than the node's own payload,
weighed as 100, and the circuit breaker lets builders in. Otherwise, or if the block can't take
it, the node's own payload does. The answer to the validator client names the builder in
`Eth-Builder-Url`. The validator client names it again when it publishes the signed block, and
the node then hands the block to that builder too, in SSZ, so that it publishes its payload at
once, as Lighthouse does. A node that wasn't told the builder hands the block to the one whose bid
it put in. Nothing waits for that, and a builder that doesn't take it is only logged.

**The node connects to each `url` that a validator client names.** Whoever can reach the Beacon
API can name one. So the node connects only to addresses of the internet: never to this machine,
to private or shared networks, to links, or to the addresses for documents and tests, such as
127.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, ::1,
fc00::/7 and fe80::/10, and also not through an address of IPv6 that holds one of those.
`beacon node --allow-private-builder-urls` allows them, as a private network needs. The node
looks up a name once for each connection and checks each address that it gets, follows no
redirect, and sends a builder only the requests of the builder API, with what the validator
signed. A `url` has no user, query or fragment. https:// is checked as for `--builder`, with
`--builder-tls-certs` if given.

Couriers on threads of their own talk to the builders, so the chain never waits for one. Each
builder has two seconds to take preferences, and the validator client gets its answer once all
have answered or failed, within about twelve seconds. At most four such requests are under way
at once. An answer is read up to 64 KiB, and one that doesn't come in time, can't be read or is
longer counts as a refusal. For a block, each builder has 500 ms, as `X-Timeout-Ms` tells it, and
a bid is read up to 1 MiB. Builders aren't asked any more once a sixth of the slot is over. The
request for the block waits for them, but the chain goes on meanwhile, and the bids of a head that
has moved on don't count.

[`devnet/bids.yaml`](../devnet/bids.yaml) has a network that goes into Gloas at epoch 1 and Heze
at 10, with eth-rattle under our node and validator client, beside Lighthouse, Teku and Lodestar,
and buildoor as the builder that the validators name. buildoor follows Lighthouse, joins as a
builder by a deposit once Gloas is there, and bids only when it is asked, not on gossip. It adds
0.1 ether to what its payloads are worth, so that its bids beat the node's own. The image's
`start.sh` copies `builder_definitions.yml` from where the package mounts it into the validator
client's folder, and the node is started with `--allow-private-builder-urls`.
[`devnet/hostile_builder.sh`](../devnet/hostile_builder.sh) adds three made-up builders in a
container of their own: one bids a lot with a wrong signature and made-up fields, one answers too
late, and one never answers. A fourth address names no machine. The container has to be in the
enclave's network before Gloas, so the enclave is made first. Its address is fixed and high in
the enclave's network, since Kurtosis gives the low ones to its services. The package is a copy
with eth-rattle, as for [Hegota](#hegota):

```sh
kurtosis enclave add --name bids
docker network inspect kt-bids --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'  # 172.16.4.0/22
docker run -d --name bids-hostile --network kt-bids --ip 172.16.7.250 \
    -v "$PWD/devnet/hostile_builder.sh:/hostile_builder.sh:ro" alpine:3.24 sh /hostile_builder.sh
kurtosis run --enclave bids --args-file devnet/bids.yaml PACKAGE
```

`PACKAGE` is the copy of ethereum-package at 676b35b that eth-rattle's `tools/devnet/package.py`
made, and the image is `eth-cl-rattle:bids`, made as
[above](#as-a-participant-of-ethereum-package). [TESTS.md](TESTS.md#builders) has the results.

[`devnet/builders.yaml`](../devnet/builders.yaml) has ethereum-package's builder (rbuilder), its
relay and an MEV-Boost for each node, as in ethereum-package's own test of Fulu with builders. Its
made-up builder can't read the configuration of today's clients. ethereum-package gives each
`beacon node` `--builder` and each validator client `--builder-proposals` by itself. The relay
knows the validators only some minutes after the genesis, and refuses their registrations until
then. A registration that a builder refused goes again in the next epoch. Use only made-up builders and private networks
for tests: registering with a public relay tells it about real validators.

```sh
kurtosis run --enclave builders --args-file devnet/builders.yaml \
    github.com/ethpandaops/ethereum-package@676b35b7ba2948121387b3793fb0464d76c5b5c1
```

### Hegota

Hegota is Heze and Bogota together. [`devnet/hegota.yaml`](../devnet/hegota.yaml) has only
eth-rattle and eth-cl-rattle, and [`devnet/hegota-clients.yaml`](../devnet/hegota-clients.yaml)
puts them beside other clients. Both have the rules of `hegota-devnet-1`, which are those of
v1.7.0. Without [the patch](#public-networks) for them, our nodes go by v1.7.3 there. That makes a
difference only once a validator with a registered key leaves. ethereum-package doesn't know
eth-rattle, so its `tools/devnet/package.py` adds it to a copy of the package. eth-rattle has to be at
d9e87e6 or later, which also knows the name `ethlambda` that this node goes by there:

```sh
# the image as above, with the name eth-cl-rattle:hegota, and in eth-rattle:
tools/devnet/up.sh CLIENT hegota ../eth-cl-rattle/devnet/hegota.yaml
tools/check_validators.py rates $(kurtosis port print hegota cl-03-teku-besu http) 5 14 32 NAME...
```

`CLIENT` is eth-rattle's program, built from a version with the rules of `hegota-devnet-1`.
[TESTS.md](TESTS.md#hegota) has the results.

[`devnet/hegota-times.yaml`](../devnet/hegota-times.yaml) starts in the same way.
`tools/time_payloads.py SECONDS NAME=URL...` then listens to all Beacon APIs and prints how late in
its slot each node had the blocks and their payloads. In the first epoch, Teku can [say goodbye to its
peers](TESTS.md#how-soon-a-payload-is-there) for the genesis block, so look at its peers before.

[`devnet/hegota-extras.yaml`](../devnet/hegota-extras.yaml) has a node with `--slasher`, `--archive`
and builders to ask, in Gloas from epoch 1 and in Heze from epoch 10. It starts as
[the network for builders](#builders-that-the-validators-name) does, with an enclave of its own and
a container named `extras-hostile`, and the validator client of its fifth node is stopped as for
[slashings](#slashings). Votes can lead to slashings there in all forks, unless its `config.yaml`
names an `ATTESTER_SLASHINGS_DISABLED_EPOCH` ([EIP-8560](https://eips.ethereum.org/EIPS/eip-8560)).

### Voluntary exits

[`devnet/exits.yaml`](../devnet/exits.yaml) has Lighthouse's and Teku's nodes and validator clients
and two of our nodes, with the rules of `hegota-devnet-1`, `SHARD_COMMITTEE_PERIOD` of 1, Gloas from
epoch 4 and Heze from epoch 8. Its image is the one above, named `eth-cl-rattle:exit`, and the
package is a copy with eth-rattle, as for Hegota. Exits can't be taken back, so use only a private
network like this one.

```sh
kurtosis run --enclave exits --args-file devnet/exits.yaml PACKAGE
mkdir art && for a in 3-ethlambda-eth-rattle-64-95 el_cl_genesis_data; do kurtosis files download exits $a art/$a; done
docker cp art CONTAINER:/art    # of cl-3, which has `validator`
docker exec -i CONTAINER validator exit --beacon-node http://127.0.0.1:5052 \
    --keystore /art/3-ethlambda-eth-rattle-64-95/keys/0xKEY/voting-keystore.json \
    --password-file /art/3-ethlambda-eth-rattle-64-95/secrets/0xKEY \
    --config /art/el_cl_genesis_data/config.yaml --genesis-validators-root ROOT
tools/check_exits.py agree 0-7,64-72 URL...     # of all nodes' Beacon APIs
```

The validators can leave from epoch 1 on. Web3Signer 26.9.0 doesn't start with the network's
`config.yaml`, since it wants three constants of an older draft of Heze, so it isn't in the
package's list. For exits, it runs beside it, with a copy of the file that has them
(`MAX_REQUEST_INCLUSION_LIST: 16`, `MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST: 8192`,
`INCLUSION_LIST_DUE_BPS: 6667`), and with keys that a validator client has too. That is safe only
because exits can't be slashed: never let it sign anything else for them.

```sh
docker run -d --network kt-exits -v $PWD/w3s:/w3s consensys/web3signer:26.9.0 --http-listen-port=9000 \
    --http-host-allowlist='*' eth2 --network=/w3s/config.yaml --keystores-path=/w3s/keys \
    --keystores-passwords-path=/w3s/pass --slashing-protection-enabled=false
```

[TESTS.md](TESTS.md#voluntary-exits) has the results.

### Slashings

[`devnet/slasher.yaml`](../devnet/slasher.yaml) has Lighthouse's and Teku's nodes and two of ours,
at Fulu with the minimal preset. They are alike but for `--slasher` on the third, so that the
fourth shows what the slasher costs. Their image is the one above, named `eth-cl-rattle:slasher`,
and the package is a copy with eth-rattle, as for Hegota. The validator client of the fifth node,
Lighthouse's, is stopped as soon as the network runs, and
[`tools/check_slasher.py`](../tools/check_slasher.py) signs with its keys what is slashable: two
votes for one target, a vote that surrounds an older one, one that an older one surrounds, and two
blocks for one slot. The second message of each pair goes only to the slasher's node. The
signatures come from [`tests/conflicts`](../tests/conflicts), which has no slashing protection. It
and the script refuse the genesis roots and chain ids of the public networks. Make these messages
only in a private network like this one.

```sh
kurtosis run --enclave slasher --args-file devnet/slasher.yaml PACKAGE
kurtosis service stop slasher vc-5-geth-lighthouse      # at once
kurtosis files download slasher 5-lighthouse-geth-128-159 validators
kurtosis files download slasher el_cl_genesis_data genesis
cargo build --release -p conflicts
S=$(kurtosis port print slasher cl-3-ethlambda-eth-rattle http)
O=$(kurtosis port print slasher cl-4-ethlambda-eth-rattle http)
tools/check_slasher.py make target/release/conflicts genesis/config.yaml validators "$S" "$O"
tools/check_slasher.py slashed 128-130,158 URL...       # the Beacon APIs of all nodes
tools/check_slasher.py blocks 30 URL
```

`make` waits until an epoch is justified, since one of its votes needs a source before the honest
one, and takes about three epochs. The last two commands say which validators each node has
slashed, and which blocks have the slashings. The slasher's node says what it found in its log and
in its metrics, which start with `slasher_`. [TESTS.md](TESTS.md#slasher) has the results.

### Over QUIC

`beacon node` speaks libp2p over QUIC as well as over TCP, with
[quic-rattle](https://github.com/jiayaoqijia/quic-rattle). It listens for QUIC on the UDP port
of the same number as its TCP port, as ethlambda and Prysm do, or on `--quic-port`, and puts
that port in its record as `quic`. `--disable-quic` turns QUIC off. A node whose record has
`quic` is dialed over QUIC first, and over TCP if it hasn't said who it is after 2 seconds;
then it is dialed over TCP only, for an hour. `libp2p_peers_multi` counts the peers by
direction and transport, as in Lighthouse.

[`devnet/quic.yaml`](../devnet/quic.yaml) has the six other clients and ethlambda, all of which
speak QUIC, and two of this node with eth-rattle. It needs eth-rattle's image, as in
[Hegota](#hegota), and the image of this node as above with the name eth-cl-rattle:quic:

```sh
kurtosis run --enclave quicnet --args-file ../eth-cl-rattle/devnet/quic.yaml PACKAGE
```

`PACKAGE` is the copy of the package that eth-rattle's `tools/devnet/package.py` made.
[TESTS.md](TESTS.md#over-quic) has the results, also with TCP or QUIC blocked.

### Over IPv6

Kurtosis's networks have only IPv4. [`devnet/ipv6.yaml`](../devnet/ipv6.yaml) has Lighthouse,
Lodestar and two of our nodes with eth-rattle, all of which listen over both families and put an
address of IPv6 into their records. [`devnet/ipv6.sh`](../devnet/ipv6.sh) makes a network of IPv6
alone, without a way out, and puts each of them on it as soon as the package makes it. Once the
chain has started, it starts a third node of ours that is only on that network, so it has no IPv4
at all, and it shows over which family each node has its peers:

```sh
devnet/ipv6.sh attach net6 &      # before the package starts the nodes
kurtosis run --enclave net6 --args-file devnet/ipv6.yaml PACKAGE
devnet/ipv6.sh alone net6 eth-cl-rattle:v6
devnet/ipv6.sh peers net6
```

`PACKAGE` is the copy of the package with eth-rattle, as [over QUIC](#over-quic), and
`eth-cl-rattle:v6` the image of this node as above. [TESTS.md](TESTS.md#over-ipv6) has the
results.

### Izar

Izar begins only on a network whose `config.yaml` has `IZAR_FORK_EPOCH`. Of the public networks, only
[`orb-devnet-1`](#a-devnet-with-izar) has it. On all others, such as `hegota-devnet-0`, a node never
uses Izar's rules.

[`devnet/izar.yaml`](../devnet/izar.yaml) goes on from Heze to Izar at epoch 10. No other consensus
client had Izar's rules when it was made, so all four nodes are ours, over eth-rattle, ethrex and Nethermind,
which have nothing new to do there. ethereum-package doesn't know Izar either, so the image of
[`devnet/izar`](../devnet/izar) adds the fork to the network's settings. It also makes a small
post-quantum key for each validator but the last two before their client starts, and prints
what registers it. For Izar's first state, a registration has to be in a block that is final at the
fork, so send them soon after the start:

```sh
docker build -t eth-cl-rattle:izar-net FOLDER    # with beacon, validator, trusted_setup_4096.json,
                                                 # devnet/image/start.sh and devnet/izar/izar.sh
tools/devnet/up.sh CLIENT izarnet ../eth-cl-rattle/devnet/izar.yaml       # in eth-rattle
for i in 1 2 3 4; do kurtosis service logs -a izarnet vc-$i-...; done | grep -o 'register 0x.*' |
    tools/register_keys.py RPC_URL KEY_FILE
```

`KEY_FILE` has the secret key of the account that the settings name, which is one of the package's own
test accounts. The script refuses any other network than the package's. [TESTS.md](TESTS.md#a-network-with-izar)
has the results.

### What the node can't do

`--network` takes the folder with the network's `config.yaml` and `genesis.ssz`. `--api-port`
and `--metrics-port` turn the Beacon API and the metrics for Prometheus on. Both listen on
127.0.0.1, unless `--http-address` says otherwise, and have no password. On 127.0.0.1, the API without
TLS and the metrics only answer clients that call this machine `localhost` or by an address, since a web
page in a browser there could use them under a name of its own otherwise. Requests that such a browser
sends for pages of other servers are refused, too, as it says in `Sec-Fetch-Site` or `Origin`. The status
is 403 for both. Behind a proxy that passes another name on, `--http-host-allowlist` adds that name. With
`--http-host-allowlist='*'`, any name and any page will do. This is what a proxy needs that lets pages from
elsewhere read the answers, with `Access-Control-Allow-Origin`: the node itself never allows that. On
other addresses, such as in a container, there are no such limits unless this option is given.

Answers about states are made on two threads beside the chain, one for those that can take long, such
as all validators or a whole state, and one for the others. What the API can't do:

- No blocks with blobs from before Fulu, also from builders. While the execution client puts some into its
  payloads, the node makes no block of its own there.
- Only states since the last final one are there, and those of empty slots only by their
  number. If nothing becomes final for long, older ones among them [aren't, either](CLIENTS.md#how-many-states-fit-in-memory).
- While the execution client is away, the node answers and says so, but adds no blocks.

TESTS.md has the results [without validators](TESTS.md#in-ethereum-package) and
[with them](TESTS.md#on-our-own-node).
