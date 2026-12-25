#!/usr/bin/env python3
"""Saves the newest part of a network's chain, for `store_check`.

    crates/store/check/fetch_chain.py URL FOLDER [STATES [SLOTS]]

URL is a node's Beacon API. FOLDER gets the settings, the blocks from the finalized one
up to the head, their payload envelopes and data columns, and up to STATES states: the
finalized one, and then one for every 32nd block. With SLOTS, it starts so many slots before
the finalized block, if the node still has the states. Public nodes are for all, so go easy.
"""

import os
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../tools"))
from check_network import Node, write_settings  # noqa: E402


def main():
    url, folder = sys.argv[1:3]
    most = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    node = Node(url)
    for name in ("blocks", "states", "envelopes", "columns"):
        os.makedirs(f"{folder}/{name}")
    with open(f"{folder}/config.yaml", "w") as file:
        file.write(write_settings(node.json("/eth/v1/config/spec")["data"]))

    def header(block):
        answer = node.json(f"/eth/v1/beacon/headers/{block}")
        return answer and (int(answer["data"]["header"]["message"]["slot"]), answer["data"]["root"])

    def save(path, name):
        body = node.get(path, as_ssz=True)
        if body is not None:
            with open(f"{folder}/{name}", "wb") as file:
                file.write(body)
        return body is not None

    def save_block(entry):
        slot, root = entry
        if not save(f"/eth/v2/beacon/blocks/{root}", f"blocks/{slot:08}.ssz"):
            sys.exit(f"the node lost block {slot}")
        save(f"/eth/v1/beacon/execution_payload_envelopes/{root}", f"envelopes/{slot:08}.ssz")
        save(f"/eth/v1/debug/beacon/data_column_sidecars/{root}", f"columns/{slot:08}.ssz")

    first, last = header("finalized"), header("head")
    before = int(sys.argv[4]) if len(sys.argv) > 4 else 0
    # The slot itself may be empty.
    for slot in range(first[0] - before, first[0]):
        found = header(slot)
        if found:
            first = found
            break
    with ThreadPoolExecutor(4) as pool:
        blocks = [found for found in pool.map(header, range(first[0], last[0] + 1)) if found]
        list(pool.map(save_block, blocks[1:]))
    for slot, root in blocks[::32][:most]:
        save(f"/eth/v2/debug/beacon/states/{slot}", f"states/{root}.ssz")
    print(f"{len(blocks) - 1} blocks after slot {first[0]}, {len(os.listdir(folder + '/states'))} "
          f"states, {len(os.listdir(folder + '/envelopes'))} envelopes")


main()
