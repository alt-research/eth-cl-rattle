#!/usr/bin/env python3
"""Compares what nodes give light clients, and saves it for our own light client:

    tools/check_light.py compare NAME=URL... [--periods N]
    tools/check_light.py fetch URL FOLDER [--periods N]

`compare` asks every node the same: the starting point at the first node's last final
block, the best updates of the current period and the N before it (2 if not given), and
the latest finality and optimistic updates. For each, it says whether the nodes give the
same bytes, and if not, how their answers differ. It ends with 1 if a starting point or
the best update of a period that is over differs, or if a node fails to answer.

`fetch` saves one node's answers in FOLDER, as `speed client CONFIG FOLDER` reads them:
the starting point at the first final block of the period N periods ago, the best updates
of that period and those after it, and the latest finality update. Then our light client
can follow from there, with all signatures checked.
"""

import hashlib
import json
import os
import struct
import sys
import urllib.error
import urllib.request

SSZ = "application/octet-stream"


class Node:
    def __init__(self, text):
        self.name, _, self.url = text.rpartition("=") if "=" in text else ("", "", text)
        if not self.url.startswith("http"):
            self.url = f"http://{self.url}"
        self.name = self.name or self.url
        self.spec = None

    def get(self, path, accept="application/json"):
        """The status, the fork and the body of an answer."""
        headers = {"Accept": accept, "User-Agent": "curl/8"}
        request = urllib.request.Request(self.url + path, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                return answer.status, answer.headers.get("Eth-Consensus-Version"), answer.read()
        except urllib.error.HTTPError as error:
            return error.code, None, error.read()

    def json(self, path):
        status, _, body = self.get(path)
        if status != 200:
            raise RuntimeError(f"{self.name}{path}: {status} {body[:200]!r}")
        return json.loads(body)

    def number(self, name):
        if self.spec is None:
            self.spec = self.json("/eth/v1/config/spec")["data"]
        return int(self.spec[name])

    def period_of(self, slot):
        per_period = self.number("SLOTS_PER_EPOCH") * self.number("EPOCHS_PER_SYNC_COMMITTEE_PERIOD")
        return slot // per_period

    def head_slot(self):
        return int(self.json("/eth/v1/beacon/headers/head")["data"]["header"]["message"]["slot"])

    def finalized(self):
        data = self.json("/eth/v1/beacon/states/head/finality_checkpoints")["data"]
        return int(data["finalized"]["epoch"]), data["finalized"]["root"]

    def checkpoint_root(self, epoch):
        """The last block up to an epoch's first slot."""
        slot = epoch * self.number("SLOTS_PER_EPOCH")
        while slot >= 0:
            status, _, body = self.get(f"/eth/v1/beacon/headers/{slot}")
            if status == 200:
                return json.loads(body)["data"]["root"]
            slot -= 1
        return None

    def bootstrap(self, root):
        status, fork, body = self.get(f"/eth/v1/beacon/light_client/bootstrap/{root}", SSZ)
        return (fork, body) if status == 200 else (None, f"{status} {body[:120]!r}")

    def updates(self, start, count):
        """The best updates of periods, with their forks and SSZ."""
        path = f"/eth/v1/beacon/light_client/updates?start_period={start}&count={count}"
        status, _, body = self.get(path, SSZ)
        if status != 200:
            return None
        found = []
        while body:
            (length,) = struct.unpack("<Q", body[:8])
            found.append((body[8:12], body[12 : 8 + length]))
            body = body[8 + length :]
        versions = [item["version"] for item in self.json(path)]
        return [(fork, ssz) for fork, (_, ssz) in zip(versions, found)]

    def latest(self, kind):
        status, fork, body = self.get(f"/eth/v1/beacon/light_client/{kind}_update", SSZ)
        if status != 200:
            return None
        status, _, text = self.get(f"/eth/v1/beacon/light_client/{kind}_update")
        return fork, body, json.loads(text)["data"] if status == 200 else None


def bits(hex_text):
    return bin(int(hex_text, 16)).count("1") if hex_text not in ("0x", "") else 0


def describe(data):
    """What tells updates apart: the slots, and how many signed."""
    if data is None:
        return "nothing"
    parts = [f"attested {data['attested_header']['beacon']['slot']}"]
    if "finalized_header" in data:
        parts.append(f"final {data['finalized_header']['beacon']['slot']}")
    parts.append(f"signed in {data['signature_slot']}")
    parts.append(f"by {bits(data['sync_aggregate']['sync_committee_bits'])}")
    if "next_sync_committee_branch" in data:
        has_next = any(int(root, 16) for root in data["next_sync_committee_branch"])
        parts.append("with the next committee" if has_next else "without the next committee")
    return ", ".join(parts)


def periods_option(arguments):
    if "--periods" in arguments:
        at = arguments.index("--periods")
        count = int(arguments[at + 1])
        del arguments[at : at + 2]
        return count
    return 2


def compare(arguments):
    periods = periods_option(arguments)
    nodes = [Node(text) for text in arguments]
    if len(nodes) < 2:
        sys.exit("compare needs two nodes or more")
    differences = 0
    for node in nodes:
        status, _, body = node.get("/eth/v1/node/version")
        version = json.loads(body)["data"]["version"] if status == 200 else "?"
        print(f"{node.name}: {version}")
    epoch, root = nodes[0].finalized()
    print(f"\nstarting point at {root}, final in epoch {epoch}")
    # Before the first final checkpoint, the root is zero.
    answers = [(node, *node.bootstrap(root)) for node in nodes] if epoch else []
    for node, fork, body in answers:
        if fork is None:
            print(f"  {node.name}: {body}")
    given = [(fork, body) for _, fork, body in answers if fork is not None]
    if not epoch:
        print("  nothing is final yet")
    elif len(given) < 2:
        differences += 1
    elif all(answer == given[0] for answer in given):
        print(f"  the same {len(given[0][1])} bytes of {given[0][0]} from {len(given)} nodes")
    else:
        differences += 1
        for node, fork, body in answers:
            print(f"  {node.name}: {fork}, {len(body)} bytes, {hashlib.sha256(body).hexdigest()[:16]}")

    current = nodes[0].period_of(nodes[0].head_slot())
    first = max(current - periods, 0)
    print(f"\nbest updates of periods {first} to {current}")
    # One period at a time, as a node answers for periods in a row from the first it has.
    for period in range(first, current + 1):
        found = {}
        for node in nodes:
            updates = node.updates(period, 1)
            found[node.name] = updates[0] if updates else None
        values = [value for value in found.values() if value is not None]
        is_over = period < current
        if len(values) == len(nodes) and all(value == values[0] for value in values):
            print(f"  {period}: the same {len(values[0][1])} bytes from all")
            continue
        if is_over:
            differences += 1
        print(f"  {period}: they differ" + ("" if is_over else ", as the period isn't over"))
        for name, value in found.items():
            if value is not None:
                print(f"    {name}: {len(value[1])} bytes, {hashlib.sha256(value[1]).hexdigest()[:16]}")
        path = f"/eth/v1/beacon/light_client/updates?start_period={period}&count=1"
        for node in nodes:
            status, _, text = node.get(path)
            items = json.loads(text) if status == 200 else []
            print(f"    {node.name}: {describe(items[0]['data']) if items else 'nothing'}")

    for kind in ["finality", "optimistic"]:
        print(f"\nlatest {kind} update")
        found = [(node, node.latest(kind)) for node in nodes]
        bodies = [answer[1] for _, answer in found if answer is not None]
        if len(bodies) == len(nodes) and all(body == bodies[0] for body in bodies):
            print(f"  the same {len(bodies[0])} bytes from all: {describe(found[0][1][2])}")
            continue
        for node, answer in found:
            text = describe(answer[2]) if answer else "nothing"
            print(f"  {node.name}: {text}")
    print(f"\n{differences} differences that count")
    return 1 if differences else 0


def fetch(arguments):
    periods = periods_option(arguments)
    if len(arguments) != 2:
        sys.exit(__doc__)
    node, folder = Node(arguments[0]), arguments[1]
    os.makedirs(folder, exist_ok=True)
    validators_root = node.json("/eth/v1/beacon/genesis")["data"]["genesis_validators_root"]
    per_period = node.number("EPOCHS_PER_SYNC_COMMITTEE_PERIOD")
    epoch, _ = node.finalized()
    current = epoch // per_period
    # From the first final epoch of an older period on, if the node still has it.
    for start in range(max(current - periods, 0), current + 1):
        first_epoch = max(start * per_period, 1)
        if first_epoch > epoch:
            first_epoch = epoch
        root = node.checkpoint_root(first_epoch)
        fork, body = node.bootstrap(root) if root else (None, "no block")
        if fork is not None:
            break
        print(f"no starting point in period {start}: {body}")
    else:
        sys.exit("the node gives no starting point")
    with open(f"{folder}/network.txt", "w") as file:
        file.write(f"{validators_root}\n{root}\n")
    with open(f"{folder}/bootstrap-{fork}.ssz", "wb") as file:
        file.write(body)
    # An empty slot at the start of the epoch leaves an older block, maybe of a period before.
    header = node.json(f"/eth/v1/beacon/headers/{root}")["data"]["header"]["message"]
    start = node.period_of(int(header["slot"]))
    print(f"starting point at {root}, slot {header['slot']}, epoch {first_epoch}, in period {start}")
    head = node.period_of(node.head_slot())
    updates = node.updates(start, head - start + 1) or []
    for at, (fork, ssz) in enumerate(updates):
        with open(f"{folder}/update-{start + at:020}-{fork}.ssz", "wb") as file:
            file.write(ssz)
    print(f"{len(updates)} best updates from period {start} on")
    latest = node.latest("finality")
    if latest is not None:
        with open(f"{folder}/finality-{latest[0]}.ssz", "wb") as file:
            file.write(latest[1])
        print(f"finality update: {describe(latest[2])}")
    return 0


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("compare", "fetch"):
        sys.exit(__doc__)
    command, arguments = sys.argv[1], sys.argv[2:]
    sys.exit(compare(arguments) if command == "compare" else fetch(arguments))


if __name__ == "__main__":
    main()
