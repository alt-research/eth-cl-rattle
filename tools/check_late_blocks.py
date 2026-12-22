#!/usr/bin/env python3
"""Makes blocks of a private network come late, and says which proposers replace them.

    check_late_blocks.py URL FIRST_EPOCH LAST_EPOCH KEYS_PER_NODE NAME...

The network is one of ethereum-package on this machine, as in docs/NETWORKS.md. URL is the
Beacon API of a node, and the names are those of the nodes in their order, each with
KEYS_PER_NODE validators. Before a slot begins, the validator client of its proposer is
paused, and it goes on once the votes are due. So its block comes late, and few vote for it.
A late block whose votes are the first to justify an epoch has to stay, and is counted apart.
That takes a node that serves the states of the last blocks, such as Teku.
Nodes whose name begins with `ours` are never paused. A client whose validators are part of
its node has nothing to pause, and its blocks stay in time.
"""

import collections
import json
import subprocess
import sys
import threading
import time
import urllib.request

FAR_FUTURE = 2**64 - 1


class Network:
    def __init__(self, url):
        self.url = url
        spec = self.get("/eth/v1/config/spec")
        self.slot_time = int(spec.get("SLOT_DURATION_MS", int(spec["SECONDS_PER_SLOT"]) * 1000)) / 1000
        self.per_epoch = int(spec["SLOTS_PER_EPOCH"])
        self.gloas = int(spec.get("GLOAS_FORK_EPOCH", FAR_FUTURE))
        self.genesis = int(self.get("/eth/v1/beacon/genesis")["genesis_time"])
        self.arrivals = {}
        threading.Thread(target=self.listen, daemon=True).start()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.url + path, timeout=20) as answer:
                return json.load(answer)["data"]
        except (OSError, ValueError, KeyError):
            return None

    def listen(self):
        """Notes how far into its slot each block came."""
        request = urllib.request.Request(
            self.url + "/eth/v1/events?topics=block", headers={"Accept": "text/event-stream"})
        while True:
            try:
                for line in urllib.request.urlopen(request, timeout=60):
                    if line.startswith(b"data:"):
                        event = json.loads(line[5:])
                        late = time.time() - self.start_of(int(event["slot"]))
                        self.arrivals.setdefault(event["block"], late)
            except (OSError, ValueError):
                time.sleep(0.2)

    def start_of(self, slot):
        return self.genesis + slot * self.slot_time

    def votes_due(self, slot):
        """A third of the slot, or a quarter from Gloas on."""
        return self.slot_time * (1 / 4 if slot // self.per_epoch >= self.gloas else 1 / 3)

    def share_of_target(self, slot):
        """How much of the stake has voted for the epoch's target, after the block of a slot."""
        state = self.get(f"/eth/v2/debug/beacon/states/{slot}")
        if not state:
            return None
        balances = [int(validator["effective_balance"]) for validator in state["validators"]]
        flags = state["current_epoch_participation"]
        voted = sum(balance for balance, flag in zip(balances, flags) if int(flag) & 2)
        return voted / sum(balances)

    def justifies(self, slot):
        before, after = self.share_of_target(slot - 1), self.share_of_target(slot)
        return None not in (before, after) and before < 2 / 3 <= after

    def judge(self, slot):
        """What became of the block of a slot, two slots later, and when it came."""
        time.sleep(max(0, self.start_of(slot + 2) + 1 - time.time()))
        blocks = [block["root"] for block in self.get(f"/eth/v1/beacon/headers?slot={slot}") or []]
        if not blocks:
            return "no block", None
        late = self.arrivals.get(blocks[0])
        if late is None or late <= self.votes_due(slot):
            return "in time", late
        after = self.get(f"/eth/v1/beacon/headers/{slot + 1}")
        if not after:
            return "nothing after it", late
        is_kept = after["header"]["message"]["parent_root"] in blocks
        if is_kept and slot % self.per_epoch != 0 and self.justifies(slot):
            return "kept since it justifies an epoch", late
        return "kept" if is_kept else "replaced", late


def main():
    if len(sys.argv) < 7:
        sys.exit(__doc__)
    network = Network(sys.argv[1])
    first, last, keys = (int(text) for text in sys.argv[2:5])
    names = sys.argv[5:]
    listing = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, check=True)
    clients = {i: [name for name in listing.stdout.split() if name.startswith(f"vc-{i + 1}-")]
               for i in range(len(names))}
    count = collections.Counter()

    def report(slot, proposer, after):
        fate, late = network.judge(slot)
        when = "" if late is None else f", {late:.1f} s into the slot"
        print(f"slot {slot}: {names[proposer]}'s block{when}; next is {names[after]}: {fate}", flush=True)
        if fate.startswith("kept") or fate == "replaced":
            is_gloas = slot // network.per_epoch >= network.gloas
            count[names[after], "Gloas" if is_gloas else "before Gloas", fate] += 1

    reports = []
    paused = -3
    for epoch in range(first, last + 1):
        time.sleep(max(0, network.start_of(epoch * network.per_epoch - 1) - time.time()))
        duties = None
        while duties is None:
            duties = network.get(f"/eth/v1/validator/duties/proposer/{epoch}")
            time.sleep(0.1)
        proposers = {int(duty["slot"]): int(duty["validator_index"]) // keys for duty in duties}
        for slot in sorted(proposers)[:-1]:
            proposer = proposers[slot]
            start = network.start_of(slot)
            # Each block needs two good ones before it.
            if names[proposer].startswith("ours") or slot < paused + 3 or time.time() > start - 0.4:
                continue
            paused = slot
            time.sleep(max(0, start - 0.3 - time.time()))
            subprocess.run(["docker", "pause", *clients[proposer]], capture_output=True, check=False)
            time.sleep(max(0, start + network.votes_due(slot) + 0.5 - time.time()))
            subprocess.run(["docker", "unpause", *clients[proposer]], capture_output=True, check=False)
            thread = threading.Thread(target=report, args=(slot, proposer, proposers[slot + 1]))
            thread.start()
            reports.append(thread)
    for thread in reports:
        thread.join()
    for (name, fork, fate), number in sorted(count.items()):
        print(f"{name}, {fork}: {number} late blocks {fate}")


if __name__ == "__main__":
    main()
