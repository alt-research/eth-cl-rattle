#!/usr/bin/env python3
"""Compares what `beacon follow` prints with what other consensus clients say:

    tools/check_follow.py OUTPUT NAME=URL...

OUTPUT has the lines that `beacon follow` printed. Each URL is the Beacon API of a node
of the same network. Every head has to be in each node's chain, unless a newer head of
`follow` replaced it, and each final checkpoint has to be final there as well. It ends
with 1 if there is a difference.
"""

import json
import re
import sys
import urllib.error
import urllib.request

LINE = re.compile(
    r"(\d+) (0x\w{64}) is the head, justified (\d+) (0x\w{64}), final (\d+) (0x\w{64}), (.*)"
)


class Node:
    def __init__(self, text):
        self.name, _, self.url = text.partition("=")
        if not self.url.startswith("http"):
            self.url = f"http://{self.url}"
        self.known = {}

    def get(self, path):
        if path not in self.known:
            try:
                with urllib.request.urlopen(self.url + path, timeout=20) as answer:
                    self.known[path] = json.load(answer)["data"]
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    raise
                self.known[path] = None
        return self.known[path]

    def root(self, slot):
        header = self.get(f"/eth/v1/beacon/headers/{slot}")
        return header and header["root"]


def main():
    with open(sys.argv[1]) as file:
        heads = [LINE.fullmatch(line.strip()) for line in file]
    heads = [match.groups() for match in heads if match]
    nodes = [Node(text) for text in sys.argv[2:]]
    if not heads or not nodes:
        sys.exit("there is nothing to compare")
    differences = 0
    finals = sorted({(int(head[4]), head[5]) for head in heads})
    for node in nodes:
        missing = []
        for slot, root, *_ in heads:
            theirs = node.root(slot)
            if theirs != root:
                missing.append((int(slot), root, theirs))
        # The last head can be so new that the node doesn't have it yet.
        lost = [slot for slot, _, _ in missing if slot < int(heads[-1][0])]
        per_epoch = int(node.get("/eth/v1/config/spec")["SLOTS_PER_EPOCH"])
        checkpoints = node.get("/eth/v1/beacon/states/head/finality_checkpoints")
        final = int(checkpoints["finalized"]["epoch"])
        wrong = []
        compared = 0
        for epoch, root in finals:
            # The genesis is final from the start, but the clients say so with a zero root.
            if epoch == 0:
                continue
            # The epoch's first slot can be empty, and then an older block is final.
            slot = epoch * per_epoch
            theirs = node.root(slot)
            while theirs is None and slot > 0:
                slot -= 1
                theirs = node.root(slot)
            # After a reorganization, a node may still give a block by its slot that isn't in
            # its chain. What it says about its last final checkpoint is surer.
            if epoch == final:
                theirs = checkpoints["finalized"]["root"]
            compared += epoch <= final
            if epoch <= final and theirs != root:
                wrong.append(epoch)
        behind = finals[-1][0] - final
        print(
            f"{node.name}: {len(heads) - len(missing)} of {len(heads)} heads in its chain"
            f"{f', not those of {lost}' if lost else ''}; {compared - len(wrong)} of"
            f" {compared} final checkpoints the same, its last is {final}"
            f" ({behind:+d} epochs for ours)"
        )
        differences += len(lost) + len(wrong)
    print(f"{differences} differences")
    sys.exit(1 if differences else 0)


if __name__ == "__main__":
    main()
