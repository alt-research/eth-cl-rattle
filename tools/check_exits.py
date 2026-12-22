#!/usr/bin/env python3
"""Checks that the nodes of a private network agree after voluntary exits.

    tools/check_exits.py agree INDICES URL...

asks each node for the last state that all of them call final, and for its root, and for what
each validator of INDICES (such as 0,32,64-66) is in it: its status, balance, and the epochs in
which it leaves and can withdraw. Then the same for the head, if all nodes have the same one.
It prints a line for each, and ends with an error if any two nodes differ.

    tools/check_exits.py pool URL...

lists the exits that each node has in its pool, as validator@epoch.
"""

import json
import sys
import urllib.error
import urllib.request


def ask(url, path):
    """The data of an answer, or None if there is none."""
    request = urllib.request.Request(url + path, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return json.load(answer)["data"]
    except (urllib.error.URLError, OSError, ValueError, KeyError):
        return None


def indices(text):
    found = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        found.extend(range(int(first), int(last or first) + 1))
    return found


def standing(url, state, index):
    data = ask(url, "/eth/v1/beacon/states/%s/validators/%d" % (state, index))
    if data is None:
        return None
    validator = data["validator"]
    return (data["status"], data["balance"], validator["exit_epoch"], validator["withdrawable_epoch"])


def compare(urls, state, chosen):
    """Whether all nodes have the same at a state. Prints what they have."""
    same = True
    roots = [(ask(url, "/eth/v1/beacon/states/%s/root" % state) or {}).get("root") for url in urls]
    print("state %s: %s" % (state, "the same root %s" % roots[0] if len(set(roots)) == 1 else roots))
    same = same and len(set(roots)) == 1 and roots[0] is not None
    for index in chosen:
        seen = [standing(url, state, index) for url in urls]
        line = seen[0] if len(set(seen)) == 1 else seen
        print("  validator %d: %s" % (index, line))
        same = same and len(set(seen)) == 1 and seen[0] is not None
    return same


def agree(chosen, urls):
    finals = []
    for url in urls:
        checkpoints = ask(url, "/eth/v1/beacon/states/head/finality_checkpoints")
        finals.append(int(checkpoints["finalized"]["epoch"]) if checkpoints else -1)
    print("final epochs: %s" % finals)
    spec = ask(urls[0], "/eth/v1/config/spec")
    slots = int(spec["SLOTS_PER_EPOCH"])
    final = min(finals)
    same = compare(urls, str(final * slots), chosen)
    heads = [(ask(url, "/eth/v1/beacon/headers/head") or {}).get("root") for url in urls]
    if len(set(heads)) == 1:
        same = compare(urls, "head", chosen) and same
    else:
        print("the heads differ, so they aren't compared: %s" % heads)
    if not same:
        sys.exit("the nodes don't agree")
    print("all %d nodes agree" % len(urls))


def pool(urls):
    for url in urls:
        exits = ask(url, "/eth/v1/beacon/pool/voluntary_exits")
        if exits is None:
            print("%s: no answer" % url)
            continue
        found = ["%s@%s" % (one["message"]["validator_index"], one["message"]["epoch"]) for one in exits]
        print("%s: %s" % (url, " ".join(found) or "none"))


def main():
    if len(sys.argv) > 3 and sys.argv[1] == "agree":
        agree(indices(sys.argv[2]), sys.argv[3:])
    elif len(sys.argv) > 2 and sys.argv[1] == "pool":
        pool(sys.argv[2:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
