# validator

A validator client. It has the keys of validators and does what they have to do, through the
standard [Beacon API](https://github.com/ethereum/beacon-APIs) of any node: it votes,
aggregates votes, signs and aggregates for sync committees, and makes blocks. It works from
Electra to Izar. From Gloas on, it also signs the payloads of its blocks, and says in payload
committees whether those of others came in time. From Izar on, it signs with
[post-quantum keys](#post-quantum-keys).

> [!WARNING]
> Nobody has audited this. Use it only on test networks, with keys that are worth nothing.

```sh
cargo build --release -p validator
target/release/validator run \
    --beacon-nodes http://127.0.0.1:5052,http://127.0.0.1:5053 \
    --data-dir data --validators-dir keys --secrets-dir secrets \
    --suggested-fee-recipient 0x0000000000000000000000000000000000000001 \
    --init-slashing-protection
```

| Option | What it does |
|---|---|
| `--beacon-nodes` | The nodes, all of the same network. The best one is asked first, and the others when it fails. |
| `--data-dir` | Where it keeps what was signed. Two programs can't use one folder. |
| `--validators-dir`, `--secrets-dir` | Keystores (EIP-2335) as `NAME/voting-keystore.json` or `NAME.json`, and the password of each as `NAME` or `NAME.txt`. A key in two of them stops the program, since the key manager would delete only one. |
| `--suggested-fee-recipient` | Who gets the fees, unless the key manager chose another for a key. A block that pays someone else isn't signed. |
| `--init-slashing-protection` | The data folder may be new. Without this, a folder that is missing stops the program, since what was signed is then unknown. |
| `--enable-doppelganger-protection` | Signs nothing for two to three epochs, and stops if anyone else signs with one of the keys. A key that the key manager adds waits as long, from when it comes. |
| `--graffiti` | Up to 32 bytes for the blocks, unless the key manager chose other ones for a key |
| `--validators-external-signer-url` | A remote signer with the [Remote Signing API](https://github.com/ethereum/remote-signing-api), such as Web3Signer |
| `--validators-external-signer-public-keys` | Its keys that are used, comma-separated, or `external-signer` for all that it has. Without this, none are, unless the key manager adds them. |
| `--validators-external-signer-timeout` | How long a signer has for one signature, in milliseconds: 5000 unless given |
| `--beacon-nodes-tls-certs` | For `https://` nodes: PEM files of the roots to trust, comma-separated, instead of the system's |
| `--validators-external-signer-tls-certs` | The same for an `https://` signer |
| `--validators-external-signer-tls-cert-file`, `--validators-external-signer-tls-key-file` | A certificate of our own for the signer, with its key, both PEM: for a signer that asks for one |
| `--http` | Starts the [key manager](#the-key-manager) |
| `--http-address`, `--http-port` | Where it listens: 127.0.0.1 and 5062 unless given |
| `--http-host-allowlist` | More names that its clients may call this machine, with commas between them, or `*` for any. See [below](#the-key-manager). |
| `--http-tls-cert`, `--http-tls-key` | A certificate and its key, both PEM, for the key manager to serve with TLS 1.3 |
| `--http-token-path` | The file of its token: `api-token.txt` in the data folder unless given. If there is none, one is made. |
| `--builder-proposals` | Registers the validators with the node's builder once an epoch, and lets the node give blocks a builder's payload. From the epoch before Gloas on, it tells the nodes what the validators want of builders' bids. Off by default. |
| `--builder-boost-factor` | How much a builder's payload counts against the node's own, in percent; 100 by default |
| `--builder-min-bid` | From Gloas on, the least bid, in Gwei, that a block takes; 0 by default |
| `builder_definitions.yml` in `--data-dir` | From Gloas on, the builders that the proposers ask themselves, through the node, as Lighthouse has it: [NETWORKS.md](../../docs/NETWORKS.md#builders-that-the-validators-name). The validator client signs their preferences and the requests for bids, and names them when it asks for a block. The node connects to each `url`. |
| `--gas-limit` | The gas limit that the validators want of builders, unless the key manager chose another for a key: 60,000,000 by default |
| `--config` | The network's `config.yaml`. Without it, the node says what the settings are. |
| `--threads` | How many keystores are opened at once |
| `--distributed` | The keys are shares of distributed validators, and the nodes are middleware such as Charon. See [below](#distributed-validators). Off by default. |

To move keys from another client, stop it for good, export its slashing protection
(EIP-3076), and then:

```sh
validator import --data-dir data slashing-protection.json
validator export --data-dir data slashing-protection.json    # and back
```

If the import fails, nothing has changed, and `validator run` refuses a new folder. When it starts, it says how
many keys have nothing in the record of what was signed.

## What keeps it from signing twice

- A key signs a block or a vote only with an `Approved`, which nothing but
  `Keeper::approve` in [keeper.rs](src/keeper.rs) makes. That notes the message in a journal
  and waits until it is on the disk (`fsync`). Only then can a signature leave, so a program
  or a machine that dies at any moment knows of it when it starts again.
- All votes of a slot are one entry in the journal, so they need one `fsync` together.
- Each entry has a number and a checksum. If the last one was cut off, then its signatures
  never left. It is dropped, and nothing is signed until the next epoch. If anything before
  it is broken, nothing is signed at all.
- The data folder and the folder of the keystores are locked while it runs.
- A node's answers are checked before they are signed. Otherwise, a bad node could have a vote
  signed for an epoch that is far ahead, after which no vote would be allowed any more.
- Once a block is signed, only that block is sent, again if need be. No second one is made.

None of this helps if the same keys run in a second place, or if an old copy of the data folder
is put back.

## Post-quantum keys

From Izar on, validators sign with leanXMSS, whose signatures are made of hashes. Until then they
need their BLS keys, so a validator has both. Only [a private network](../../docs/TESTS.md#a-network-with-izar)
of our own has run this, and leanXMSS is still being audited.

```sh
validator make-key --data-dir data --validators-dir keys --secrets-dir secrets NAME
```

- **Making a key** takes a core about a hundred hours, so the program uses all of them (`--threads`).
  It can be stopped at any time and goes on when it runs again. `NAME.parts` holds what is done.
- **In the end** there are `NAME.json`, a keystore with a password of its own in the secrets folder,
  and two caches, `NAME.xmss-cache` and `NAME.vrf-cache`. The caches aren't secret, and `make-key` makes
  them again if they are lost. `run` has to be stopped for a moment then, since the new key is counted
  in the data folder.
- **To register the key** ([EIP-8483](https://github.com/ethereum/EIPs/blob/113fd3392a07ea82caefceed53ace32b2ae64f8f/EIPS/eip-8483.md)),
  `make-registration` prints what the validator's withdrawal address has to send to the contract, with a
  fee: the validator's BLS key, the new key, and a signature that shows that whoever registers it has
  it. That takes one of the key's leaves. The program doesn't send it itself. `--chain-id` is that of
  the execution layer.

  ```sh
  validator make-registration --data-dir data --validators-dir keys --secrets-dir secrets \
      --chain-id N NAME 0xVALIDATOR
  ```
- **A new validator after Izar** needs no BLS key. `make-deposit` prints the call of the deposit
  contract that starts it, with the new key and without a signature. Whoever sends it pays the stake, 32
  ETH unless `--amount` says otherwise. **Send it only once Izar is there: before that, the stake is
  lost.** All that is paid out goes to `0xADDRESS`, which nothing can change later. The program doesn't send
  it itself.

  ```sh
  validator make-deposit --validators-dir keys --secrets-dir secrets --amount 32 NAME 0xADDRESS
  ```
- **For test networks**, `--height N` makes a smaller key with 2^N signatures and secrets for the first
  slots only.

A key has 2^32 leaves, and whoever signs two messages with the same leaf gives part of the key away.
So `leaves.journal` in the data folder counts them. The count is on the disk before a signature
leaves, and is up to 64 ahead: a crash loses a few leaves, but uses none twice. `run` doesn't start
with such a key if its count is lost. To move a key, stop the program for good, then take the data
folder along, or both of its files:

```sh
validator export --data-dir data slashing-protection.json
validator export-leaves --data-dir data leaves.json
validator import --data-dir new slashing-protection.json     # in this order
validator import --data-dir new leaves.json
```

## Remote signers

A key can also be in a remote signer that speaks the
[Remote Signing API](https://github.com/ethereum/remote-signing-api) (v1.4.0), such as
[Web3Signer](https://github.com/Consensys/web3signer). The program sends what it wants signed,
with the fork and the root, for every message from Electra to Gloas: blocks (`BLOCK_V2`, with the
block's header), votes, randao, selection proofs, aggregates, sync committee messages, selection
proofs and contributions, payloads (`EXECUTION_PAYLOAD_ENVELOPE`) and payload votes.

- **Slashing protection stays here.** A remote key gets an `Approved` like a local one, so the
  journal has the message on the disk before the signer is even asked. The signer's own slashing
  protection, if it has any, comes on top.
- **Each signature is checked** against the key and the root before it is used. A signer that
  answers with another key's signature, or with garbage, gets nothing published.
- **No key waits for a signer.** The local keys sign first, and their messages leave at once.
  Each signer is then asked on threads of its own, up to eight requests at a time, and each
  signature is handed over within 5 ms of its coming. A signer has until the timeout, or the end
  of the duty if that is sooner; then the program gives up, says so, and goes on. A signer that
  is away costs one refused connection.
- A key that the key manager removes signs nothing more, even if its signer answers later.

A signature that came too late is lost, but its message stays in the journal. That is safe: the
message can only be signed again as it was.

## Leaving the network

`validator exit` makes validators leave for good. They stop earning, their stake goes to their
withdrawal address some days later, and nothing undoes it, not even the same keys.

```sh
validator exit --beacon-node http://127.0.0.1:5052 \
    --keystore keys/0xab12.../voting-keystore.json --password-file secrets/0xab12...
```

| Option | What it does |
|---|---|
| `--beacon-node` | The node that is asked and sent the exits: `http://localhost:5052` unless given |
| `--keystore`, `--password-file` | A keystore, and its password. Each can be given more than once: one password for all keystores, or one for each. |
| `--validators-external-signer-url`, `--validators-external-signer-public-keys` | Keys in a remote signer such as Web3Signer, comma-separated |
| `--beacon-nodes-tls-certs`, `--validators-external-signer-tls-certs`, `--validators-external-signer-tls-cert-file`, `--validators-external-signer-tls-key-file` | For `https://` addresses, as [below](#https) |
| `--epoch` | The first epoch in which the exit is valid: the current one unless given |
| `--presign` | Only signs, and writes the exits to the standard output, one in JSON on each line, for `POST /eth/v1/beacon/pool/voluntary_exits` |
| `--no-confirmation` | Sends without asking for `Exit my validator` to be typed |
| `--no-wait` | Doesn't wait until the chain has the exits |
| `--config`, `--genesis-validators-root` | The network's `config.yaml` and its root. If the node's are others, nothing is signed. |

Before it signs anything, it asks the node for the network, the time and each validator, and
refuses all exits unless each one can be valid:

- **The node** has to be synced, have checked its head's payload, and have its execution client.
  Its head may be at most an epoch behind the clock.
- **The network** has to be the one of `--config` and `--genesis-validators-root`, if they are
  given: the root, each fork's version and epoch, and `SHARD_COMMITTEE_PERIOD`.
- **Each validator** has to be known, active, not slashed and not leaving yet, and active for
  `SHARD_COMMITTEE_PERIOD` epochs. From Electra on, no partial withdrawal of it may wait. An exit
  for a later epoch is only signed with `--presign`.

Each refusal says why, and when the exit could be valid if it can. Then the program says what an
exit means, lists the validators, and sends only once `Exit my validator` is typed, as with
Lighthouse and ethlambda. Afterwards it waits up to three epochs until the node's state has the
exits, and says for each validator in which epoch it leaves and from which it can withdraw, and
about how long that is from now. A validator has to keep running until it has left.

- **The version** that an exit is signed for is the one of the fork at the later of its epoch and
  now, since a block of now or later takes it. From Deneb on, that is always Capella's (EIP-7044),
  so an exit signed once stays valid. Before Deneb, an epoch before the fork's start gets the
  version before it, as `get_domain` gives.
- **Remote keys** are signed with `VOLUNTARY_EXIT`. The fork that the signer is sent has the
  signing version as both of its versions, so a signer that computes its own root gets the same
  one. Every signature is checked against the key before it is sent.
- Exits aren't slashable, so they don't go through slashing protection, and no journal is needed.

The key manager signs exits too, with `POST /eth/v1/validator/{pubkey}/voluntary_exit`, for local
and remote keys, and with `?epoch=N` for another epoch than the current one. It asks the node only
for the validator's index, checks nothing else, since the exit may be meant for later, and answers
with the signed exit. It never sends it. A key that it doesn't have gets 404, and so does one that
the chain doesn't know.

## HTTPS

The nodes and the signer can be at `https://` addresses, with TLS 1.3 from
[tls-rattle](https://github.com/jiayaoqijia/tls-rattle). Their certificates are always checked:
the chain up to a root, the name, the dates and the key's use. There is no option to turn that
off.

- The roots are those of the files that `--beacon-nodes-tls-certs` or
  `--validators-external-signer-tls-certs` name. These **replace** the system's roots, so that
  a node with a certificate of its own CA can't be stood in for by anyone with a public
  certificate. (Lighthouse adds them to the system's instead.) Without the option, the roots are
  those of `SSL_CERT_FILE`, or of the system's usual file, such as
  `/etc/ssl/certs/ca-certificates.crt`.
- The files are read at the start, so a missing or empty one stops the program then.
- A certificate of our own, for a signer that asks for one, has a P-256 or Ed25519 key, in PKCS#8
  or SEC 1. Web3Signer's `--tls-known-clients-file` or `--tls-allow-ca-clients` takes it. The
  signer's own certificate can have any key that TLS 1.3 allows on the web.
- A server that ends a connection without `close_notify` gets its answer refused, since it may
  have been cut off.
- TLS 1.2 and older aren't spoken: a server has to offer TLS 1.3.
- ChaCha20-Poly1305 is offered first, then AES-128-GCM and AES-256-GCM: tls-rattle is about 75
  times as fast with the first. A server that insists on AES-GCM gets a few MB/s.
- The key manager serves with TLS when `--http-tls-cert` and `--http-tls-key` name a certificate
  and its key, as Teku's does with a keystore of its own. A P-256 key works with more clients
  than Ed25519: macOS's curl doesn't take Ed25519. If the files can't be read when it starts,
  the key manager doesn't start, rather than serve without TLS.

## The key manager

With `--http`, the program serves the [key manager API](https://github.com/ethereum/keymanager-APIs)
while it runs: only on 127.0.0.1 unless told otherwise, and only to requests with the token
(`Authorization: Bearer TOKEN`), which is compared in constant time.

On 127.0.0.1 without TLS, clients also have to call this machine `localhost` or by an address, and a
request that a browser sends for a web page from elsewhere is refused, with status 403. That is as for
the [Beacon API](../../docs/NETWORKS.md#what-the-node-cant-do), and so is `--http-host-allowlist`.

| Route | What it does |
|---|---|
| `GET`, `POST`, `DELETE /eth/v1/keystores` | Lists the local keys, imports keystores with their slashing protection (EIP-3076), and deletes keys, giving theirs |
| `GET`, `POST`, `DELETE /eth/v1/remotekeys` | The same for keys in remote signers |
| `GET`, `POST`, `DELETE /eth/v1/validator/{pubkey}/feerecipient`, `gas_limit`, `graffiti` | What each key uses instead of the options |
| `POST /eth/v1/validator/{pubkey}/voluntary_exit` | Signs an exit and gives it, without sending it. See [Leaving the network](#leaving-the-network). |

- **Importing:** all keystores are opened first. Then the slashing protection goes into the
  journal and onto the disk, then each password, and then each keystore as
  `VALIDATORS_DIR/0xPUBKEY/voting-keystore.json`, written to a new file, synced with its folder and
  only then named. Only after that does a key sign. So a key that is there after a crash always
  has its history.
- **Deleting:** the key is removed first, and from then on it signs nothing. Then its slashing
  protection is taken from the journal, then its keystore and password are deleted, and only then
  does the answer go out. So what it gives has every message that the key could still sign, and
  the key can't sign in two places.
- With `--enable-doppelganger-protection`, a key that comes, local or remote, signs nothing for
  two to three epochs, like those that were there at the start, even if it was deleted a moment
  before.
- Remote keys that the key manager added are in `remote-keys.json`, and the choices for each key
  in `per-key.json`, both in the data folder. Remote keys given on the command line can't be
  deleted through it.
- A remote key is only deleted once `remote-keys.json` without it is on the disk. If that file
  can't be written, the key stays and signs on, and the answer is `error`, since it would sign
  again after a restart.
- **Rights:** every file that the program writes, the token, the passwords, the keystores and
  the lists, is made with the rights 0600 from the start, so other users of the machine can't
  read it. The token is made in `--http-token-path`, or `api-token.txt` in the data folder, if it
  isn't there. A token file that all users may read or write is refused, and the program doesn't
  start: `chmod 600 FILE`, or 640 for a group that has to read it.

## Distributed validators

In a distributed validator, several operators each have a share of the validator's key, and 3 of 4
shares, for instance, make a signature. Middleware such as [Charon](https://github.com/ObolNetwork/charon)
sits between each operator's validator client and its node, agrees with the others on what to
sign, and combines the signatures of the shares. With `--distributed`, the program is such a
validator client: its keystores have shares, and `--beacon-nodes` are the middleware. It then
differs in this:

- **Who aggregates.** A share's selection proof is only a part, and says nothing about whether its
  validator aggregates. So the program sends the partial proofs of its votes to the middleware,
  `POST /eth/v1/validator/beacon_committee_selections`, and takes the combined proofs that come
  back: in each slot, for the rest of the epoch, and once per epoch for the next one, until it has
  them all. For sync committees, it does the same in each slot, with
  `/eth/v1/validator/sync_committee_selections`, before contributions are due. Answers are matched by
  validator, slot and subcommittee, not by their place, since Charon gives them in any order. A proof
  that comes back as it went counts as none. Without a combined proof, it doesn't aggregate: a
  partial one would choose other aggregators than those of the other operators.
- **Its aggregates** carry the combined proof, which the middleware checks against the validator's
  key.
- **Blocks** come from Charon in JSON only, and with the RANDAO reveal of the whole validator, not
  of the share. The program reads them as JSON and checks them as any other block, except that the
  reveal is the block's own.
- **Doppelganger protection** can't be used, and the program refuses to start with both: the
  other operators sign with the same validators all the time.
- **Fees, graffiti and builders:** Charon takes the fee recipients from its cluster's lock, and
  drops what the validator client says of them, of graffiti, and of builder registrations. The
  program sends them as ever.
- **Slashing protection** is kept for each share, as for any key. It can't see what the other
  operators sign, but neither can the middleware sign without three of them.

Without the option, nothing of this happens, and no request goes to the two routes. A node that is
no middleware answers them with 501, and so does `beacon node`.

## How it works

The parts that need no clock, socket or file are in
[crates/validator_core](../../crates/validator_core). The program has six threads, so that a slow
answer for one thing holds up nothing else:

| Thread | What it does |
|---|---|
| [planning](src/planning.rs) | In each slot, asks the nodes how they are, who makes the blocks, and whether committees have changed. Tells the nodes in which committees we are, and who gets the fees. |
| [listening](src/listening.rs) | Hears of new heads, and of payloads that have come |
| [voting](src/voting.rs) | Votes as soon as the slot's block is the head, or after a third of the slot. Aggregates after two thirds. From Gloas on, a quarter and a half. |
| [sync_committee](src/sync_committee.rs) | The same for sync committees |
| [payload_committee](src/payload_committee.rs) | From Gloas on, says whether the slot's payload came: as soon as the node has it with its blobs, or after three quarters of the slot |
| [proposing](src/proposing.rs) | Has a node make a block, checks and signs it, and sends it. From Gloas on, it does the same with the payload right after that. |

A head that the node hasn't checked itself (`execution_optimistic`) is never signed.

## What is proved

Rattle proves that this program never panics and has no undefined behavior, and that all of
`validator_core` also always ends. **That it never signs twice is not proved.** It is built to
be easy to see, and [tested](#what-is-tested). On x86-64 Linux, set up as the
[README](../../README.md#checking-the-proofs) says:

```sh
bazel build //bin/validator/... //crates/validator_core/...
cmp bazel-bin/bin/validator/validator bazel-bin/bin/validator/validator.verdict
```

### Signing and time

No proof is about time, so this is weaker. [signing.rs](../../crates/bls/src/signing.rs) multiplies
by the key with the same steps and the same memory accesses for every key: formulas without
exceptions, tables that are read as a whole, and an inverse by a fixed power. Two checks of
what the compilers made of it, on December 21, 2026:

- [even_time.rs](../../crates/bls/tests/even_time.rs) signs with a very simple key and with random
  ones in turns, 40,000 times, and compares the times. Beyond 4.5, `t` says that they differ.

  | Machine, both with rustc | Signing | The multiplication for public numbers, as a control |
  |---|---|---|
  | ARM (Mac) | `t` = 0.40 | -3113 |
  | x86-64 | `t` = -0.56 | -305 |

  Before this, rustc had made jumps of an `if` in the field's arithmetic, and `t` was -309.
  Now there is a mask.
- In the program that Rattle built, [jumps.py](../../crates/bls/tools/jumps.py) lists the jumps
  in all code that `SecretKey::sign` can reach. The multiplication has only those of loop
  counters, of the fixed exponent, and of the check of the stack.

That says nothing about power, about other processors, or about differences that are too
small for this test. What `crates/keystore` does with a password hasn't been looked at.

## What is tested

`cargo test --release -p validator -p validator_core` runs the small tests. Among them:

- **Killed at any time:** a program that signs as fast as it can is killed 200 times with
  `kill -9`. Whatever it said that it had signed, it knew afterwards.
- **Broken journals:** cut at any byte, changed, emptied, or of another network.
- **A hostile node** asks for two votes in one epoch, votes around others, votes for epochs that
  are far ahead, and wrong blocks. Another node is out of order. Nothing slashable is signed.

- **Remote signers:** a made-up signer has one key that it signs well, one slowly, and one with
  another key, and the signer of a fourth isn't there. The local key votes at a third of the slot,
  as without a signer, and the good one 8 ms later, though the slow one takes longer than the
  timeout. Only good signatures are published. A second vote for the same target is refused before
  the signer hears of it.
- **The key manager:** a key moves from one running program to another with its slashing
  protection, through HTTP. Afterwards the first signs nothing, and the second never signs for the
  targets of the first, though its node asks it to vote for other blocks. Tokens, statuses,
  remote keys and fee recipients are checked too.
- **Killed while keys come and go:** a program is killed 60 times at random moments while it
  imports or deletes a key. Afterwards a keystore that is there always has its password and its
  slashing protection, and one whose deletion was answered is gone.
- **The fork Gloas:** a made-up node goes from Fulu to Gloas while the program runs, with payloads that
  aren't the block's or pay others, a builder's bid, and slots without a block.
- **Distributed validators:** made-up middleware has shares of four keys, three of four of which make a
  signature, and combines the program's partial signatures with those of two other operators. For
  four epochs, it answers the selection routes well, late, wrongly and not at all. Only the combined
  proofs choose who aggregates, and they choose others than the partial ones would. Votes and sync
  messages are never late for it, and blocks come in JSON with the combined RANDAO reveal. Without
  `--distributed`, nothing goes to the two routes.

Slashing protection also went to Lighthouse and back, for 128 keys, with nothing lost.

- **Exits:** each reason to refuse has a test. Exits are signed through a made-up node, with
  keystores and a made-up remote signer, and the key manager signs for both. Exits signed as the
  command signs them are taken by the state transition before Deneb and in each fork from Deneb to
  Heze, and 118 of the consensus tests' exits come out the same, byte for byte.

### Exits in a network

In a private network on December 22, 2026, 16 validators left in Fulu, Gloas and Heze: through our
command, its key manager and the commands of Lighthouse and Teku, through our nodes and theirs,
with keystores and Web3Signer. Our signed exits were the same as those of Lighthouse's and Teku's
key managers, 32 of 32, and the same through Web3Signer as with the keystore. All nodes agreed on
the state afterwards, and each validator was paid out once its withdrawable epoch had come. [TESTS.md](../../docs/TESTS.md#voluntary-exits) has the details.

### Behind Charon

In a private network that went from Fulu to Gloas, it was the validator client of all four operators of
a Charon cluster, and of one of four in two clusters beside Lighthouse, Teku, Lodestar and ethlambda.
With three of four operators, the clusters had all their votes with the right target, and with two
they signed nothing. In Gloas, they had 100 percent of their votes, sync messages, blocks, payloads
and payload votes. [TESTS.md](../../docs/TESTS.md#distributed-validators) has the numbers, and what
went wrong.

### With Web3Signer

In a private network that went to Gloas, it had half of its keys in Web3Signer 26.9.0. All their
votes, blocks and payloads came into the chain, and their votes left 18 ms after those of the local
keys in the median. A key moved to it from Lighthouse with both key managers, and while the signer
was away, the local keys missed nothing. [TESTS.md](../../docs/TESTS.md#with-web3signer-and-the-key-manager)
has the numbers, and how its key manager's answers compare with Lighthouse's.

### In a network

On December 21, 2026, it ran in a private network of [`devnet/validator.yaml`](../../devnet/validator.yaml),
at Fulu, with transactions and blobs. From the first slot, it stood in for the validator clients
of Lighthouse, Teku and Prysm, with 128 keys each. Three other nodes kept theirs. The machine was
shared, and often overloaded. This is how much of what was due came into the chain, in percent
of the votes and sync messages, and in blocks:

| Validators | Quiet (epoch 1) | Overloaded (epoch 2) | Killed (epoch 3) | Without nodes (epoch 4) | Quiet again (epoch 7) |
|---|---|---|---|---|---|
| **Ours**, with Lighthouse's node | 100, 100; 8 of 8 | 100, 70; 7 of 7 | 90, 90; 6 of 6 | 100, 100; 2 of 2 | 100, 84; 3 of 3 |
| **Ours**, with Teku's node | 100, 100; 4 of 4 | 100, 77; 3 of 3 | 95, 97; 7 of 8 | 52, 70; 5 of 8 | 100, 100; 7 of 7 |
| **Ours**, with Prysm's node | 100, 100; 8 of 8 | 100, 80; 3 of 3 | 96, 90; 4 of 4 | 62, 74; 4 of 6 | 100, 100; 7 of 7 |
| Nimbus | 100, 100; 3 of 3 | 100, 87; 8 of 8 | 98, 100; 6 of 6 | 100, 100; 5 of 5 | 100, 100; 4 of 4 |
| Lodestar | 100, 100; 5 of 5 | 88, 43; 5 of 6 | 95, 87; 5 of 5 | 100, 100; 4 of 4 | 100, 94; 4 of 4 |
| Lighthouse, with Grandine's node | 100, 100; 4 of 4 | 100, 71; 4 of 5 | 99, 94; 3 of 3 | 100, 100; 7 of 7 | 100, 100; 7 of 7 |

Votes count if their target is right. Only ours were killed or lost their nodes.
The program was improved twice on the way, in its log and in how it shares out the time of a slot. Since
then, only the calculation of the sync committee's period has moved, and has a test now.

Votes for the right head were fewer in the later epochs. In epoch 7, the first program had 81
percent of those, and the others at least 97. In the five slots that it missed, its node got the
block's blobs after three to thirteen seconds, so it voted for the block before, as it should.

- **Killed:** `kill -9` hit the three 60 times at random moments, and each started again at once.
  60 times, a second program on a folder in use was refused.
- **Killed right after a block**, 14 times, and started again in the same slot. Ten times it sent
  a block for that slot again, always the very same one, as the journals show. Four times,
  Prysm's node had no second one to give.
- **Without a node:** for two and a half minutes, Teku's node was stopped and Prysm's hung. Their
  validators waited, said so, and went on by themselves. The first program had two nodes. When one
  stopped, it went on with the other.
- **After that,** three blocks of ours aren't in the chain. Two were made by nodes that had only just
  come back, and called themselves ready while they were on a side that the network dropped. The
  third one came too late, since Teku's node took too long.
- **Overloaded:** one block was lost since Teku's node took almost five seconds to make it, and
  as long to take it.
- **Doppelgangers:** a fourth program got the keys that Nimbus was using. It saw that in time,
  stopped, and had signed nothing.
- **Payloads** came from geth, and for the first program also from eth-rattle.

Nothing slashable was heard on the network by a [script](../../tools/check_validators.py) that knows
nothing of the journals, which had no contradiction either. No validator was slashed, and the chain
became final again after the outage. [NETWORKS.md](../../docs/NETWORKS.md#validators) says how to
repeat this.

Not tried in a network: signing through the nodes of Nimbus, Lodestar and Grandine, runs of more than
a few hours, a move to another sync committee, and doppelganger protection that ends with
signing, since nobody else has the keys. The last two have only small tests.

## What was learned from whom

The code is written anew. These clients were read first:

| Client | What it taught |
|---|---|
| [Lighthouse](https://github.com/sigp/lighthouse) `57c2abc` | Asking for the duties of one validator in each slot, to see whether the chain has changed. Voting at the first head of the slot. One vote for all committees since Electra. Wanting a flag for a new data folder. Trying syncing nodes last instead of never. That a signed block is sent again, and never made again. That the last slot of a period belongs to the next sync committee. Saying that a payload has come as soon as the node tells so, and asking again when it's due if that was too early. The names of most options, and the layout of the folders. |
| [Prysm](https://github.com/OffchainLabs/prysm) `b469a26` | Telling the nodes in each slot who gets the fees. That files have to be synced, and that an empty file must not count as no history. |
| [Teku](https://github.com/Consensys/teku) `eb69e9a` | Checking a vote before slashing protection notes it. Writing to a new file, syncing it and its folder, and only then giving it its name. That a node can keep a stream open and say nothing. |
| [Nimbus](https://github.com/status-im/nimbus-eth2) `51b25eb` | Noting all votes of a slot at once. Not signing heads that the node hasn't checked. That an empty list of validators asks for all of them. |
| [Lodestar](https://github.com/ChainSafe/lodestar) `02a513b` | Storing before signing. Telling the nodes of the committees again in each epoch, in case they have started anew. Refusing a block whose fees go elsewhere. That a missing answer about a validator doesn't mean that it was silent. |

For remote signers and the key manager, the same clients and Grandine were read in December 2026,
with the [Remote Signing API](https://github.com/ethereum/remote-signing-api) (v1.4.0) and the
[key manager API](https://github.com/ethereum/keymanager-APIs):

| Client | What it taught |
|---|---|
| Lighthouse | The key manager's options, its port 5062 and its token file. A default gas limit of 60,000,000. The statuses when one deletion names a key twice. Testing with a pinned Web3Signer, Gloas included. |
| Teku | The names of the options for a signer, `external-signer` for all of its keys, and a timeout of 5 seconds. That the fork of a request is the one of the message's epoch. |
| Prysm | That `signingRoot` is always sent, and the same names for the options |
| Nimbus | Asking for each key with a deadline of its own, so that a slow key holds up no other. Keeping a message in the slashing protection when its signer fails. |
| Lodestar | What not to do: there, one slow signer holds up the votes of all keys of the slot, local ones too |

None of them checks the signature that a signer gives back. This program does.

For exits, these and ethdo were read in December 2026, with the consensus specs v1.7.1 and
EIP-7044:

| Client | What it taught |
|---|---|
| ethlambda | The command's options, the phrase to type, an epoch ahead only for exits that are kept, and a wait with an end |
| Lighthouse | Checking the status and `SHARD_COMMITTEE_PERIOD` first. Saying when the validator leaves and can withdraw. What not to do: its key manager signs for the fork of the exit's epoch alone, which on a chain past Deneb can be a version that blocks no longer take. |
| Teku | Several keys in one command, and exits through a remote signer |
| Prysm, Nimbus, Lodestar | Writing exits to keep instead of sending them |
| ethlambda, Lighthouse, Nimbus, Lodestar | Sending a remote signer the signing version as both of the fork's versions, which works with any signer's rule |

None of them checks for partial withdrawals that wait, though all their nodes say which do. This
program does, since from Electra on an exit isn't valid while one waits.

## What is missing

- **Forks.** It signs nothing before Electra, and ends at Izar, which is still a draft.
- **Post-quantum keys** can't be in a remote signer, the key manager API doesn't list them, and
  `--distributed` refuses them. No network has run them yet.
- **TLS 1.2**, and client certificates with RSA keys or in PKCS#12 files.
- **The key manager's** token can't be changed while it runs.
- **Builders.** One gas limit for all validators, and up to Fulu one boost factor. From Gloas
  on, `builder_definitions.yml` gives single keys their own builders, least bid and boost factor,
  but the key manager API can't change it while the program runs. A blinded block is
  signed like any other block: once it is, no other block of the slot can be, and the slot is lost
  if the builder doesn't publish it. [NETWORKS.md](../../docs/NETWORKS.md#with-a-builder) has the
  rest.
- Messages go to the first node that takes them, and not to all.
- Slashing protection knows only the newest messages, so it can refuse one that would be safe. It never
  lets one through that isn't.
- Secrets aren't wiped from memory.
- **Distributed validators** were tried only behind Charon v2.0.0-rc7, not behind its stable version
  or other middleware. A combined proof that the middleware gets wrong can't be found out, since
  Charon shows the keys of the shares in place of the validators' keys. From Gloas on, a block
  that comes without its own payload is given up: the program doesn't fetch the payload afterwards
  from `/eth/v1/validator/execution_payload_envelopes`, which Charon prefers in distributed
  validators, and `beacon node` doesn't serve that route.
