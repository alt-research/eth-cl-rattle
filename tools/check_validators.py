#!/usr/bin/env python3
"""Checks what validators do in a private network of Kurtosis's ethereum-package.

    tools/check_validators.py rates URL FIRST LAST SIZE NAME...

says for some epochs how many of the votes, sync messages and blocks that were due have come
into the chain, for each node's validators. URL is the Beacon API of any node, NAMEs are the
nodes in their order, and each has SIZE validators.

    tools/check_validators.py watch FILE URL...

listens to nodes until it is stopped, and writes to FILE what they have heard: how many votes
and blocks, and all that is slashable. It knows nothing of the records of the validator
clients. A node also reports what its own validator client hands it.
"""

import json
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor


def ask(url, path, body=None, *, required=False):
    """The data of an answer, or None if there is none."""
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    try:
        with urllib.request.urlopen(urllib.request.Request(url + path, data, headers), timeout=30) as answer:
            return json.load(answer)["data"]
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        if not required:
            return None
        try:
            reason = json.load(error).get("message")
        except (ValueError, AttributeError):
            reason = None
        sys.exit(f"{path}: {reason or 'the node has no data for this request'}")


def percent(part, whole):
    return "%8.2f" % (100 * part / whole) if whole else "       -"


def count_timely(url, body, slot, size, timely):
    """Counts what a block says of the committee that watched for the payload before it."""
    members = ask(url, "/eth/v1/beacon/states/%d/ptc?slot=%d" % (slot, slot))
    members = [int(index) for index in members["validators"]]
    seen, positive = set(), set()
    for vote in body["payload_attestations"]:
        bits = bytes.fromhex(vote["aggregation_bits"][2:])
        for i, index in enumerate(members):
            if bits[i // 8] >> (i % 8) & 1:
                seen.add(index)
                if vote["data"]["payload_present"] and vote["data"]["blob_data_available"]:
                    positive.add(index)
    for index in set(members):
        timely[index // size][0] += index in seen
        timely[index // size][1] += index in positive
        timely[index // size][2] += 1


def rates(url, first, last, size, names):
    votes = [[0, 0, 0, 0] for _ in names]
    sync = [[0, 0] for _ in names]
    blocks = [[0, 0] for _ in names]
    blobs = [0] * len(names)
    payloads = [[0, 0] for _ in names]
    timely = [[0, 0, 0] for _ in names]
    before = None
    slashings, missed, seats = 0, [], {}
    spec = ask(url, "/eth/v1/config/spec")
    per_epoch, per_period = int(spec["SLOTS_PER_EPOCH"]), int(spec["EPOCHS_PER_SYNC_COMMITTEE_PERIOD"])
    epochs = range(first, last + 1)
    with ThreadPoolExecutor(8) as pool:
        # A 404 can mean that the node pruned an old state or that the epoch is too recent.
        def rewards(epoch):
            return ask(url, f"/eth/v1/beacon/rewards/attestations/{epoch}", [], required=True)

        for answer in pool.map(rewards, epochs):
            for one in answer["total_rewards"]:
                row = votes[int(one["validator_index"]) // size]
                row[3] += 1
                for i, kind in enumerate(("source", "target", "head")):
                    row[i] += int(one[kind]) > 0
        for epoch in epochs:
            period = epoch // per_period
            if period not in seats:
                path = "/eth/v1/beacon/states/%d/sync_committees?epoch=%d" % (epoch * per_epoch, epoch)
                seats[period] = [int(index) for index in ask(url, path)["validators"]]
            duties = [duty for duty in ask(url, "/eth/v1/validator/duties/proposer/%d" % epoch) if duty["slot"] != "0"]
            found = pool.map(lambda duty: ask(url, "/eth/v2/beacon/blocks/" + duty["slot"]), duties)
            for duty, block in zip(duties, found):
                node = int(duty["validator_index"]) // size
                blocks[node][1] += 1
                if block is None:
                    missed.append("%s by %s" % (duty["slot"], names[node]))
                    continue
                blocks[node][0] += 1
                body = block["message"]["body"]
                bid = body.get("signed_execution_payload_bid", {}).get("message")
                blobs[node] += len((bid or body)["blob_kzg_commitments"])
                if bid:
                    if before:
                        slot, maker, block_hash = before
                        payloads[maker][0] += bid["parent_block_hash"] == block_hash
                        payloads[maker][1] += 1
                        if slot + 1 == int(duty["slot"]):
                            count_timely(url, body, slot, size, timely)
                    before = int(duty["slot"]), node, bid["block_hash"]
                slashings += len(body["attester_slashings"]) + len(body["proposer_slashings"])
                bits = bytes.fromhex(body["sync_aggregate"]["sync_committee_bits"][2:])
                for i, index in enumerate(seats[period]):
                    sync[index // size][0] += bits[i // 8] >> (i % 8) & 1
                    sync[index // size][1] += 1
    print("epochs %d to %d, in percent of what was due" % (first, last))
    print("%-14s%8s%8s%8s%8s  blocks, blobs in them" % ("node", "source", "target", "head", "sync"))
    for name, vote, message, block, count in zip(names, votes, sync, blocks, blobs):
        shown = "".join(percent(vote[i], vote[3]) for i in range(3)) + percent(*message)
        print("%-14s%s  %d of %d, %d" % (name, shown, *block, count))
    if before:
        print("%-14s  payloads in the chain; votes of the payload committee, those for it" % "from Gloas on")
        for name, own, votes in zip(names, payloads, timely):
            print("%-14s  %d of %d; %d of %d, %d" % (name, *own, votes[0], votes[2], votes[1]))
    slashed = sum(one["validator"]["slashed"] for one in ask(url, "/eth/v1/beacon/states/head/validators"))
    print("missed blocks: %s" % (", ".join(missed) or "none"))
    print("slashings in blocks: %d, slashed validators: %d" % (slashings, slashed))
    print("final epoch: %s" % ask(url, "/eth/v1/beacon/states/head/finality_checkpoints")["finalized"]["epoch"])


class Watch:
    def __init__(self):
        self.lock = threading.Lock()
        self.votes, self.blocks = {}, {}
        self.slashable, self.errors, self.events = [], {}, 0

    def take_vote(self, index, data):
        source, target = int(data["source"]["epoch"]), int(data["target"]["epoch"])
        text = json.dumps(data, sort_keys=True)
        known = self.votes.setdefault(index, {})
        if target in known:
            if known[target][1] != text:
                self.slashable.append(["two votes", index, known[target][1], text])
            return
        for other, (other_source, other_text) in known.items():
            if (source < other_source and other < target) or (other_source < source and target < other):
                self.slashable.append(["one vote around another", index, other_text, text])
        known[target] = (source, text)

    def listen(self, url):
        path = url + "/eth/v1/events?topics=single_attestation,block"
        while True:
            try:
                request = urllib.request.Request(path, headers={"Accept": "text/event-stream"})
                with urllib.request.urlopen(request, timeout=60) as stream:
                    kind = ""
                    for line in stream:
                        name, _, value = line.decode().strip().partition(":")
                        if name == "event":
                            kind = value.strip()
                        elif name == "data":
                            self.take(kind, json.loads(value))
            except (OSError, ValueError) as error:
                self.errors[url] = repr(error)
            time.sleep(1)

    def take(self, kind, event):
        with self.lock:
            self.events += 1
            if kind == "single_attestation":
                self.take_vote(int(event["attester_index"]), event["data"])
            elif kind == "block":
                self.blocks.setdefault(int(event["slot"]), set()).add(event["block"])

    def summary(self):
        with self.lock:
            return {
                "events": self.events,
                "votes": sum(len(votes) for votes in self.votes.values()),
                "validators": len(self.votes),
                "last epoch": max((max(votes) for votes in self.votes.values()), default=None),
                "blocks": len(self.blocks),
                # Each slot has one proposer, so two blocks are always slashable.
                "slots with two blocks": [slot for slot, blocks in self.blocks.items() if len(blocks) > 1],
                "slashable votes": self.slashable,
                "last errors": dict(self.errors),
            }


def watch(path, urls):
    state = Watch()
    for url in urls:
        threading.Thread(target=state.listen, args=(url,), daemon=True).start()
    while True:
        time.sleep(10)
        with open(path, "w", encoding="utf-8") as file:
            json.dump(state.summary(), file, indent=1)


def main():
    arguments = sys.argv[1:]
    if len(arguments) > 5 and arguments[0] == "rates":
        first, last, size = (int(argument) for argument in arguments[2:5])
        rates(arguments[1], first, last, size, arguments[5:])
    elif len(arguments) > 2 and arguments[0] == "watch":
        watch(arguments[1], arguments[2:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
