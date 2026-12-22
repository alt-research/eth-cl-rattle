#!/usr/bin/env python3
"""Checks the blocks of a running network with `beacon`, through the Beacon API of
one of its nodes.

    tools/check_network.py replay BEACON URL FOLDER [START [LAST]] [--save-envelopes]
    tools/check_network.py follow BEACON URL FOLDER [MINUTES]

`replay` takes the blocks of the node's chain after START, which is `finalized`,
`genesis`, a slot, or a file with a state. Without LAST, it goes up to the head.
With `--save-envelopes`, it also saves available Gloas payload envelopes by slot for
a later run of `beacon blocks --payload-dir FOLDER/envelopes`.
`follow` takes all blocks in the node's fork choice, also those that lose, and waits
for more.

FOLDER gets the settings, states and blocks. If `beacon` refuses a block, or takes
one that the node calls invalid, `FOLDER/disagreements` gets the state before it,
the block, our state, the node's state, and where these differ.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

BATCH = 64


class NoAnswer(Exception):
    pass


class Node:
    def __init__(self, url):
        self.url = url.rstrip("/")

    def get(self, path, as_ssz=False, tries=8):
        """The body of an answer, or None if the node doesn't have it."""
        accept = "application/octet-stream" if as_ssz else "application/json"
        headers = {"Accept": accept, "User-Agent": "curl/8"}
        request = urllib.request.Request(self.url + path, headers=headers)
        reason = ""
        for attempt in range(tries):
            try:
                with urllib.request.urlopen(request, timeout=600) as answer:
                    kind = answer.headers.get("Content-Type", "")
                    if as_ssz and "octet-stream" not in kind:
                        raise SystemExit(f"{path} isn't offered as SSZ")
                    return answer.read()
            except urllib.error.HTTPError as error:
                if error.code in (400, 404):
                    return None
                reason = str(error)
            except OSError as error:
                reason = str(error)
            time.sleep(1 + attempt)
        raise NoAnswer(f"{self.url}{path}: {reason}")

    def json(self, path):
        body = self.get(path)
        return None if body is None else json.loads(body)


def write_settings(values):
    """Turns a node's settings into a configuration file."""
    lines = []
    for name, value in sorted(values.items()):
        if isinstance(value, list):
            if not value:
                lines.append(f"{name}: []")
                continue
            lines.append(f"{name}:")
            for entry in value:
                members = [f"{key}: {member}" for key, member in entry.items()]
                lines.append("  - " + "\n    ".join(members))
        elif re.fullmatch(r"[\w.:-]+", str(value)):
            lines.append(f"{name}: {value}")
    return "\n".join(lines) + "\n"


class Checker:
    def __init__(self, program, url, folder):
        self.program, self.node, self.folder = program, Node(url), folder
        for name in ("blocks", "states"):
            os.makedirs(f"{folder}/{name}", exist_ok=True)
        self.config = f"{folder}/config.yaml"
        settings = self.node.json("/eth/v1/config/spec")["data"]
        with open(self.config, "w") as file:
            file.write(write_settings(settings))
        # A block comes at most once in a slot, or twice if a proposer cheats.
        self.pause = int(settings.get("SLOT_DURATION_MS", 12000)) / 4000
        self.settings = settings
        self.valid = self.refused = self.disagreements = 0

    def run(self, *arguments):
        command = [self.program, arguments[0], "--config", self.config, *arguments[1:]]
        return subprocess.run(command, capture_output=True, text=True)

    def fetch(self, path, name):
        body = self.node.get(path, as_ssz=True)
        if body is None:
            return None
        with open(f"{self.folder}/{name}", "wb") as file:
            file.write(body)
        return f"{self.folder}/{name}"

    def slot_of(self, state):
        with open(state, "rb") as file:
            return int.from_bytes(file.read(48)[40:], "little")

    def is_parent_missing(self, block, slot):
        """Whether a block's parent comes after `slot`, so that the node left it out."""
        with open(block, "rb") as file:
            # Past an offset, a signature, the slot and the proposer.
            parent = file.read(148)[116:]
        header = self.node.json(f"/eth/v1/beacon/headers/0x{parent.hex()}")
        return header is None or int(header["data"]["header"]["message"]["slot"]) > slot

    def keep(self, before, block, reason, state_id):
        """Puts all that shows a disagreement into a folder of its own."""
        print(f"DISAGREEMENT: {reason}", flush=True)
        self.disagreements += 1
        name = os.path.basename(block).removesuffix(".ssz")
        place = f"{self.folder}/disagreements/{name}"
        os.makedirs(place, exist_ok=True)
        shutil.copy(before, f"{place}/before.ssz")
        shutil.copy(block, f"{place}/block.ssz")
        self.run("blocks", "--out", f"{place}/ours.ssz", before, block)
        path = f"/eth/v2/debug/beacon/states/{state_id}"
        try:
            theirs = self.fetch(path, f"disagreements/{name}/theirs.ssz")
        except NoAnswer:
            theirs = None
        text = reason + "\n"
        if theirs and os.path.exists(f"{place}/ours.ssz"):
            found = self.run("diff", f"{place}/ours.ssz", theirs)
            text += "\nOurs, and theirs:\n" + found.stdout + found.stderr
        elif theirs is None:
            text += "\nThe node doesn't have its state of that slot any more.\n"
        with open(f"{place}/README", "w") as file:
            file.write(text)
        print(f"See {place}", flush=True)

    def save_envelopes(self, lines):
        """Ask by root so a change of head can't give us another block's payload."""
        if "GLOAS_FORK_EPOCH" not in self.settings:
            return
        first = int(self.settings["GLOAS_FORK_EPOCH"]) * int(self.settings["SLOTS_PER_EPOCH"])
        os.makedirs(f"{self.folder}/envelopes", exist_ok=True)
        for line in lines:
            match = re.fullmatch(r"(\d+) (0x[0-9a-f]{64}) is valid", line)
            if not match or int(match[1]) < first:
                continue
            slot, root = match.groups()
            name = f"envelopes/{slot}.ssz"
            if not self.fetch(f"/eth/v1/beacon/execution_payload_envelopes/{root}", name):
                print(f"slot {slot}: the node has no payload envelope", flush=True)

    def replay(self, start="finalized", last=None, *, save_envelopes=False):
        state = start
        if not os.path.exists(start):
            path = f"/eth/v2/debug/beacon/states/{start}"
            state = self.fetch(path, "states/start.ssz")
        if state is None:
            raise SystemExit("the node doesn't have the first state")
        about = self.run("state", state)
        print(about.stdout + about.stderr, flush=True)
        if about.returncode != 0:
            raise SystemExit(1)
        slot = self.slot_of(state)
        if last is not None:
            last = int(last)
        else:
            last = int(self.node.json("/eth/v1/node/syncing")["data"]["head_slot"])
        empty = 0
        while slot < last and self.disagreements == 0:
            blocks = []
            end = min(last, slot + BATCH)
            for at in range(slot + 1, end + 1):
                name = f"blocks/{at:08}.ssz"
                block = f"{self.folder}/{name}"
                if not os.path.exists(block):
                    block = self.fetch(f"/eth/v2/beacon/blocks/{at}", name)
                if block is None:
                    empty += 1
                else:
                    blocks.append(block)
            slot = end
            if not blocks:
                continue
            after = f"{self.folder}/states/after.ssz"
            result = self.run("blocks", "--out", after, state, *blocks)
            lines = result.stdout.splitlines()
            count = sum(line.endswith(" is valid") for line in lines)
            self.valid += count
            if count == len(blocks):
                if save_envelopes:
                    self.save_envelopes(lines)
                state = f"{self.folder}/states/before.ssz"
                os.replace(after, state)
                print(f"slot {slot}: {self.valid} valid, {empty} empty slots", flush=True)
                continue
            # Finds the state right before the block that was refused.
            if count > 0:
                before = f"{self.folder}/states/last.ssz"
                self.run("blocks", "--out", before, state, *blocks[:count])
                state = before
            reason = lines[-1] if lines else result.stderr.strip()
            bad = blocks[count]
            last_slot = self.slot_of(state)
            if self.is_parent_missing(bad, last_slot):
                name = int(os.path.basename(bad)[:8])
                raise SystemExit(f"the node doesn't have all blocks from {last_slot} to {name}")
            self.keep(state, bad, reason, int(os.path.basename(bad)[:8]))

    def follow(self, minutes=60):
        end = time.time() + 60 * int(minutes)
        states = {}
        waiting = set()
        while time.time() < end:
            dump = self.node.json("/eth/v1/debug/fork_choice")
            nodes = {}
            for entry in dump["fork_choice_nodes"]:
                # From Gloas on, a block has several nodes, one for each payload status.
                nodes.setdefault(entry["block_root"], entry)
            order = sorted(nodes.values(), key=lambda entry: int(entry["slot"]))
            if not states and order:
                root = order[0]["block_root"]
                slot = order[0]["slot"]
                path = f"/eth/v2/debug/beacon/states/{slot}"
                states[root] = self.fetch(path, f"states/{root}.ssz")
                print(f"starts at slot {slot}", flush=True)
            for entry in order:
                root, parent = entry["block_root"], entry["parent_root"]
                if root in states or parent not in states or states[parent] is None:
                    continue
                name = f"blocks/{int(entry['slot']):08}-{root[2:10]}.ssz"
                block = self.fetch(f"/eth/v2/beacon/blocks/{root}", name)
                if block is None:
                    if root not in waiting:
                        print(f"{entry['slot']} {root}: the node doesn't give it", flush=True)
                        waiting.add(root)
                    continue
                after = f"{self.folder}/states/{root}.ssz"
                result = self.run("blocks", "--out", after, states[parent], block)
                says_invalid = entry.get("validity", "").lower() == "invalid"
                is_valid = result.returncode == 0
                states[root] = after if is_valid else None
                self.valid += is_valid
                self.refused += not is_valid
                reason = (result.stdout + result.stderr).strip()
                if is_valid == says_invalid:
                    self.keep(states[parent], block, reason, entry["slot"])
                else:
                    print(reason, flush=True)
            # States from before the finalized block aren't needed any more.
            for root in [root for root in states if root not in nodes]:
                if states[root] and os.path.exists(states[root]):
                    os.remove(states[root])
                del states[root]
            time.sleep(self.pause)


def main():
    if len(sys.argv) < 5 or sys.argv[1] not in ("replay", "follow"):
        raise SystemExit(__doc__)
    checker = Checker(*sys.argv[2:5])
    if sys.argv[1] == "replay":
        arguments = sys.argv[5:]
        save = arguments[-1:] == ["--save-envelopes"]
        checker.replay(*(arguments[:-1] if save else arguments), save_envelopes=save)
    else:
        checker.follow(*sys.argv[5:])
    print(
        f"{checker.valid} blocks valid, {checker.refused} refused, "
        f"{checker.disagreements} disagreements"
    )
    raise SystemExit(checker.disagreements > 0)


if __name__ == "__main__":
    try:
        main()
    except NoAnswer as error:
        raise SystemExit(str(error))
