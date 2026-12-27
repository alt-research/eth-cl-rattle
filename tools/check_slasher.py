#!/usr/bin/env python3
"""Makes validators of a private network slashable, and sees whether they are slashed.

    tools/check_slasher.py make SIGNER CONFIG FOLDER SLASHER OTHER [votes|blocks]

signs with the keys in FOLDER, which has Kurtosis's `keys` and `secrets` of a node whose
validator client is stopped: two votes for one target, a vote that surrounds an older one,
one that an older one surrounds, and two blocks for one slot. SIGNER is the program of
tests/conflicts and CONFIG the network's config.yaml. SLASHER and OTHER are Beacon APIs: the
node with --slasher gets the second of each pair, and the other node the first. It refuses
the public networks, and so does SIGNER. It prints the validators that it made slashable.
With `votes` or `blocks`, it makes only those. It can run again, as in a later fork, and
then takes other validators. If the network's config.yaml has an epoch as
ATTESTER_SLASHINGS_DISABLED_EPOCH, only `blocks` leads to slashings from then on (EIP-8560).

    tools/check_slasher.py slashed INDICES URL...

waits until each node says that the validators of INDICES (such as 160,161-163) are
slashed, for at most ten minutes, and prints which are, by node.

    tools/check_slasher.py blocks FIRST URL

prints the slashings in the blocks of the chain from slot FIRST on, with the graffiti of
the blocks that have them.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

# The genesis validators roots of public networks: mainnet, Sepolia, Holesky, Hoodi, Gnosis,
# Chiado and LUKSO, and their chain ids.
PUBLIC_ROOTS = {
    "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
    "0xd8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078",
    "0x9143aa7c615a7f7115e2b6aac319c03529df8242ae705fba9df39b79c59fa8b1",
    "0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f",
    "0xf5dcb5564e829aab27264b9becd5dfaa017085611224cb3036f573368dbb9d47",
    "0x9d642dac73058fbf39c0ae41ab1e34e4d889043cb199851ded7095bc99eb4c1e",
    "0xa27edd68cde5c396f499157945d062a010308ce5ed5719a6b1e12ad2a51b97e6",
}
PUBLIC_CHAINS = {1, 11155111, 17000, 560048, 100, 10200, 42}

FORKS = ("altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas", "heze")

# The forks in which a new block comes with its blobs and their proofs.
WITH_CONTENTS = ("deneb", "electra", "fulu")


def request(url, path, body=None, headers=None, raw=False):
    """The answer, its headers and its status. JSON unless raw."""
    data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
    fields = {"Accept": "application/json", "Content-Type": "application/json"}
    fields.update(headers or {})
    try:
        with urllib.request.urlopen(urllib.request.Request(url + path, data, fields), timeout=60) as answer:
            content = answer.read()
            return (content if raw else json.loads(content or b"null")), answer.headers, answer.status
    except urllib.error.HTTPError as error:
        return error.read().decode(errors="replace"), error.headers, error.code


def ask(url, path, body=None):
    found, _, status = request(url, path, body)
    if status != 200:
        sys.exit("%s%s: %s %s" % (url, path, status, found))
    return found["data"]


class Network:
    def __init__(self, signer, config, slasher, other):
        self.signer, self.config, self.slasher, self.other = signer, config, slasher, other
        genesis = ask(other, "/eth/v1/beacon/genesis")
        self.root = genesis["genesis_validators_root"]
        self.time = int(genesis["genesis_time"])
        spec = ask(other, "/eth/v1/config/spec")
        chain = int(spec.get("DEPOSIT_CHAIN_ID", "1"))
        if self.root in PUBLIC_ROOTS or chain in PUBLIC_CHAINS:
            sys.exit("this is a public network: nothing is signed")
        if ask(slasher, "/eth/v1/beacon/genesis")["genesis_validators_root"] != self.root:
            sys.exit("the two nodes are of different networks")
        self.slots = int(spec["SLOTS_PER_EPOCH"])
        if "SLOT_DURATION_MS" in spec:
            self.seconds = int(spec["SLOT_DURATION_MS"]) / 1000
        else:
            self.seconds = int(spec["SECONDS_PER_SLOT"])
        self.forks = [(int(spec.get(fork.upper() + "_FORK_EPOCH", 2 ** 64 - 1)), fork) for fork in FORKS]

    def slot(self):
        return int((time.time() - self.time) // self.seconds)

    def wait(self, slot, part=0.0):
        """Waits until a part of a slot has gone by."""
        until = self.time + (slot + part) * self.seconds
        while time.time() < until:
            time.sleep(min(0.2, until - time.time()))

    def sign(self, key, *what):
        keystore, password = key
        done = subprocess.run([self.signer, self.config, self.root, keystore, password, *what],
                              capture_output=True, text=True)
        if done.returncode != 0:
            sys.exit("the signer: %s" % done.stderr.strip())
        return done.stdout.strip()

    def version(self, slot):
        """The name of the fork that a slot is in."""
        begun = [fork for epoch, fork in self.forks if epoch <= slot // self.slots]
        return begun[-1] if begun else "phase0"


def keys(folder):
    """The keystores and password files of the folder, by public key."""
    found = {}
    for name in sorted(os.listdir(os.path.join(folder, "keys"))):
        keystore = os.path.join(folder, "keys", name, "voting-keystore.json")
        password = os.path.join(folder, "secrets", name)
        if os.path.exists(keystore) and os.path.exists(password):
            found[name.lower()] = (keystore, password)
    return found


def vote_args(data):
    return [data["slot"], data["index"], data["beacon_block_root"], data["source"]["epoch"],
            data["source"]["root"], data["target"]["epoch"], data["target"]["root"]]


def send_vote(network, url, key, duty, data):
    """Signs a vote and gives it to a node. Says whether the node took it."""
    signature = network.sign(key, "vote", *vote_args(data))
    single = {"committee_index": duty["committee_index"], "attester_index": duty["validator_index"],
              "data": data, "signature": signature}
    version = network.version(int(data["slot"]))
    answer, _, status = request(url, "/eth/v2/beacon/pool/attestations", [single],
                                {"Eth-Consensus-Version": version})
    print("  vote of %s for slot %s, source %s, target %s, block %s... to %s: %s %s" % (
        duty["validator_index"], data["slot"], data["source"]["epoch"], data["target"]["epoch"],
        data["beacon_block_root"][:10], url, status, "" if status == 200 else answer))
    return status == 200


def other_head(network, data):
    """The same vote for the block before the head."""
    header = ask(network.other, "/eth/v1/beacon/headers/%s" % data["beacon_block_root"])
    parent = header["header"]["message"]["parent_root"]
    changed = json.loads(json.dumps(data))
    changed["beacon_block_root"] = parent
    if data["target"]["root"] == data["beacon_block_root"]:
        # The block before is before the target's epoch, so it is its own checkpoint.
        changed["target"]["root"] = parent
    return changed


def older_source(data, source):
    """The vote with a source one epoch before another."""
    changed = json.loads(json.dumps(data))
    changed["source"] = {"epoch": str(int(source["epoch"]) - 1), "root": source["root"]}
    return changed


def attestation_data(network, slot):
    return ask(network.other, "/eth/v1/validator/attestation_data?slot=%d&committee_index=0" % slot)


def duties(network, epoch, indices):
    found = ask(network.other, "/eth/v1/validator/duties/attester/%d" % epoch, [str(i) for i in indices])
    return {int(duty["validator_index"]): duty for duty in found}


def parts(ssz):
    """The block, the proofs and the blobs in the SSZ of a block's contents."""
    offsets = [int.from_bytes(ssz[at:at + 4], "little") for at in (0, 4, 8)]
    return ssz[offsets[0]:offsets[1]], ssz[offsets[1]:offsets[2]], ssz[offsets[2]:]


def signed_contents(block, signature, proofs, blobs, has_contents):
    """A signed block, with its proofs and blobs if it has contents."""
    signed = (100).to_bytes(4, "little") + bytes.fromhex(signature[2:]) + block
    if not has_contents:
        return signed
    offsets = [12, 12 + len(signed), 12 + len(signed) + len(proofs)]
    return b"".join(offset.to_bytes(4, "little") for offset in offsets) + signed + proofs + blobs


def two_blocks(network, proposer, slot):
    """Two blocks of one proposer for a slot, the first to the other node and the second to the
    slasher's."""
    index, key = proposer
    randao = network.sign(key, "randao", str(slot))
    # A node makes blocks only for proposers that said who gets the fees.
    ask_ok(network.other, "/eth/v1/validator/prepare_beacon_proposer",
           [{"validator_index": str(index), "fee_recipient": "0x" + "ab" * 20}])
    network.wait(slot, 0.1)
    # Both are made before either is sent, since a node makes no block for a slot that it has.
    made = []
    fork = network.version(slot)
    for number in (1, 2):
        graffiti = "0x" + ("slashable block %d" % number).encode().hex().ljust(64, "0")
        path = "/validator/blocks/%d?randao_reveal=%s&graffiti=%s" % (slot, randao, graffiti)
        fields, body = {"Accept": "application/octet-stream"}, None
        if fork in WITH_CONTENTS:
            path = "/eth/v3" + path
        else:
            # From Gloas on, the payload isn't in the block. It is never sent here, so the
            # slot stays without one.
            path = "/eth/v4" + path + "&include_payload=false"
            fields["Eth-Consensus-Version"] = fork
            body = {"min_bid": "0", "builder_boost_factor": "0", "builders": []}
        ssz, headers, status = request(network.other, path, body, fields, raw=True)
        if status != 200:
            sys.exit("no block for slot %d: %s %s" % (slot, status, ssz))
        if headers.get("Eth-Execution-Payload-Blinded", "false") == "true":
            sys.exit("the block is blinded")
        made.append((ssz, headers.get("Eth-Consensus-Version")))
    for number, url, (ssz, version) in zip((1, 2), (network.other, network.slasher), made):
        has_contents = version in WITH_CONTENTS
        block, proofs, blobs = parts(ssz) if has_contents else (ssz, b"", b"")
        with tempfile.NamedTemporaryFile(suffix=".ssz") as file:
            file.write(block)
            file.flush()
            signature = network.sign(key, "block", file.name)
        body = signed_contents(block, signature, proofs, blobs, has_contents)
        answer, _, status = request(url, "/eth/v2/beacon/blocks", body, {
            "Content-Type": "application/octet-stream", "Eth-Consensus-Version": version})
        print("  block %d for slot %d to %s: %s %s" % (number, slot, url, status, "" if status == 200 else answer))


def ask_ok(url, path, body):
    answer, _, status = request(url, path, body)
    if status != 200:
        sys.exit("%s%s: %s %s" % (url, path, status, answer))


def make(signer, config, folder, slasher, other, what="all"):
    network = Network(signer, config, slasher, other)
    by_key = keys(folder)
    found = ask(other, "/eth/v1/beacon/states/head/validators", {"ids": list(by_key)})
    # Those that an earlier run made slashable can't be slashed again.
    index_of = {item["validator"]["pubkey"].lower(): int(item["index"]) for item in found
                if item["status"] == "active_ongoing"}
    ours = sorted((index_of[pubkey], key) for pubkey, key in by_key.items() if pubkey in index_of)
    if len(ours) < 4:
        sys.exit("FOLDER has %d active validators of the network, and 4 are needed" % len(ours))
    key_of = dict(ours)
    double, surrounding, surrounded = ours[0][0], ours[1][0], ours[2][0]
    others = [index for index, _ in ours[3:]]
    if what != "blocks":
        votes(network, key_of, double, surrounding, surrounded)
    if what != "votes":
        proposer = blocks_of(network, key_of, others)
        print("two blocks of %d" % proposer)


def votes(network, key_of, double, surrounding, surrounded):
    other, slasher = network.other, network.slasher
    # A vote that surrounds another needs a source one epoch before the honest one.
    while int(ask(other, "/eth/v1/beacon/states/head/finality_checkpoints")["current_justified"]["epoch"]) < 1:
        time.sleep(network.seconds)
    epoch = network.slot() // network.slots + 1
    network.wait(epoch * network.slots)
    print("epoch %d: validators %d, %d and %d vote" % (epoch, double, surrounding, surrounded))
    chosen = [double, surrounding, surrounded]
    first, second = duties(network, epoch, chosen), duties(network, epoch + 1, chosen)
    kept = {}
    for slot, index in sorted((int(first[i]["slot"]), i) for i in chosen):
        network.wait(slot, 0.4)
        data = attestation_data(network, slot)
        if index == double:
            send_vote(network, other, key_of[index], first[index], data)
            send_vote(network, slasher, key_of[index], first[index], other_head(network, data))
        elif index == surrounding:
            send_vote(network, other, key_of[index], first[index], data)
            kept[index] = data
        else:
            # Signed after the vote that surrounds it.
            kept[index] = data
    for slot, index in sorted((int(second[i]["slot"]), i) for i in chosen if i != double):
        network.wait(slot, 0.4)
        data = older_source(attestation_data(network, slot), kept[index]["source"])
        send_vote(network, slasher, key_of[index], second[index], data)
        if index == surrounded:
            send_vote(network, slasher, key_of[index], first[index], kept[index])
    print("slashable votes: two for one target %d, surrounding %d, surrounded %d" % (
        double, surrounding, surrounded))


def blocks_of(network, key_of, others):
    """Two blocks of the next of others that proposes."""
    epoch = network.slot() // network.slots
    proposer = None
    for later in range(epoch, epoch + 8):
        # The proposers are known up to the end of the next epoch.
        network.wait((later - 1) * network.slots, 0.5)
        for duty in ask(network.other, "/eth/v1/validator/duties/proposer/%d" % later):
            if int(duty["validator_index"]) in others and int(duty["slot"]) > network.slot() + 1:
                proposer = int(duty["validator_index"]), int(duty["slot"])
                break
        if proposer:
            break
    if proposer is None:
        sys.exit("none of FOLDER's validators proposes in eight epochs")
    two_blocks(network, (proposer[0], key_of[proposer[0]]), proposer[1])
    return proposer[0]


def indices(text):
    found = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        found.extend(range(int(first), int(last or first) + 1))
    return found


def slashed(chosen, urls):
    until = time.time() + 600
    while True:
        seen = {}
        for url in urls:
            found, _, status = request(url, "/eth/v1/beacon/states/head/validators",
                                       {"ids": [str(i) for i in chosen]})
            if status != 200:
                seen[url] = set()
                continue
            seen[url] = {int(item["index"]) for item in found["data"] if item["validator"]["slashed"]}
        if all(seen[url] == set(chosen) for url in urls) or time.time() > until:
            break
        time.sleep(6)
    for url in urls:
        print("%s: slashed %s of %s" % (url, sorted(seen[url]), chosen))
    if not all(seen[url] == set(chosen) for url in urls):
        sys.exit("not all are slashed")


def blocks(first, url):
    head = int(ask(url, "/eth/v1/beacon/headers/head")["header"]["message"]["slot"])
    for slot in range(first, head + 1):
        found, _, status = request(url, "/eth/v2/beacon/blocks/%d" % slot)
        if status != 200:
            continue
        message = found["data"]["message"]
        body = message["body"]
        graffiti = bytes.fromhex(body["graffiti"][2:]).rstrip(b"\0").decode(errors="replace")
        for slashing in body["proposer_slashings"]:
            print("slot %d (%s): proposer slashing of %s" % (
                slot, graffiti, slashing["signed_header_1"]["message"]["proposer_index"]))
        for slashing in body["attester_slashings"]:
            one = set(slashing["attestation_1"]["attesting_indices"])
            both = sorted(int(i) for i in one & set(slashing["attestation_2"]["attesting_indices"]))
            print("slot %d (%s): attester slashing of %s, targets %s and %s" % (
                slot, graffiti, both, slashing["attestation_1"]["data"]["target"]["epoch"],
                slashing["attestation_2"]["data"]["target"]["epoch"]))


def main():
    arguments = sys.argv[1:]
    if arguments[:1] == ["make"] and len(arguments) in (6, 7):
        make(*arguments[1:])
    elif arguments[:1] == ["slashed"] and len(arguments) >= 3:
        slashed(indices(arguments[1]), arguments[2:])
    elif arguments[:1] == ["blocks"] and len(arguments) == 3:
        blocks(int(arguments[1]), arguments[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
