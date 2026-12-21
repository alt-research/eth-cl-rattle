#!/usr/bin/env python3
"""Records states of a network and what a node says of the duties in them.

    tools/record_duties.py http://127.0.0.1:PORT FOLDER LAST_EPOCH

Takes the first, a middle and the last slot of each epoch, once the next epoch has begun.
For each slot it writes SLOT.ssz, the state, and SLOT.json, the node's answers for the
epoch before, the state's own and the one after. tests/duties.rs compares them. It needs
only Python's standard library.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request


def ask(url, body=None, accept="application/json"):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Accept": accept, "Content-Type": "application/json"}
    with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=60) as answer:
        return answer.read()


def try_ask(url, body=None):
    """The answer, or why there is none."""
    try:
        return json.loads(ask(url, body))
    except urllib.error.HTTPError as error:
        return {"refused": error.read().decode(errors="replace")[:300]}


def main():
    node, folder, last_epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
    os.makedirs(folder, exist_ok=True)
    spec = json.loads(ask(f"{node}/eth/v1/config/spec"))["data"]
    length = int(spec["SLOTS_PER_EPOCH"])
    validators = json.loads(ask(f"{node}/eth/v1/beacon/states/genesis/validators"))["data"]
    indices = [validator["index"] for validator in validators]
    version = json.loads(ask(f"{node}/eth/v1/node/version"))["data"]["version"]
    genesis = json.loads(ask(f"{node}/eth/v1/beacon/headers/0"))["data"]["root"]
    for epoch in range(last_epoch + 1):
        while True:
            head = json.loads(ask(f"{node}/eth/v1/beacon/headers/head"))
            if int(head["data"]["header"]["message"]["slot"]) >= (epoch + 1) * length:
                break
            time.sleep(3)
        for slot in (epoch * length, epoch * length + 5, (epoch + 1) * length - 1):
            state = ask(f"{node}/eth/v2/debug/beacon/states/{slot}", accept="application/octet-stream")
            answers = {}
            for about in range(max(epoch - 1, 0), epoch + 2):
                base = f"{node}/eth/v1/validator/duties"
                answers[about] = {
                    "attester": try_ask(f"{base}/attester/{about}", indices),
                    "proposer": try_ask(f"{base}/proposer/{about}"),
                    "proposer_v2": try_ask(f"{base.replace('v1', 'v2')}/proposer/{about}"),
                    "sync": try_ask(f"{base}/sync/{about}", indices),
                    "ptc": try_ask(f"{base}/ptc/{about}", indices),
                }
            # The sync committees of the next period too.
            period = int(spec["EPOCHS_PER_SYNC_COMMITTEE_PERIOD"])
            later = (epoch // period + 1) * period
            next_sync = {"epoch": later, "sync": try_ask(f"{node}/eth/v1/validator/duties/sync/{later}", indices)}
            record = {"node": version, "slot": slot, "genesis_block_root": genesis,
                      "epochs": answers, "next_period": next_sync}
            with open(f"{folder}/{slot}.ssz", "wb") as file:
                file.write(state)
            with open(f"{folder}/{slot}.json", "w") as file:
                json.dump(record, file)
            print(slot, len(state), {about: [kind for kind, answer in kinds.items() if "refused" in answer]
                                     for about, kinds in answers.items()}, flush=True)


main()
