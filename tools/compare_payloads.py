#!/usr/bin/env python3
"""Compares the times that `time_payloads.py --save` wrote, slot by slot.

Usage: compare_payloads.py SECONDS FIRST LAST REFERENCES FILE...

For each FILE, and each node in it, it prints how many seconds after the start of the slot the
node said that a payload was there (`execution_payload_available`) and had it in its fork choice
(`execution_payload`), in the slots FIRST to LAST: the median, the times that nine of ten and 19 of
20 slots had, and the longest. A node that says nothing of the second has it with the first. As in
`time_payloads.py`, times that aren't within a slot of SECONDS are left out, since a node also
reports older blocks when it catches up.
Then, for each node that isn't one of REFERENCES (names, with commas between them), the same of
its time minus the median of those nodes in the same slot. Runs differ in when the blocks come, so
that is what to compare between runs. Last, for each node, the time from its own `block` event to
each of the two, which doesn't depend on how fast the other nodes were in that run.
"""

import json
import statistics
import sys

TOPICS = ["execution_payload_available", "execution_payload"]


def figures(values):
    values = sorted(values)
    if not values:
        return "-"
    n = len(values)
    return "%.2f / %.2f / %.2f / %.2f (%d)" % (
        statistics.median(values),
        values[n * 9 // 10],
        values[n * 19 // 20],
        values[-1],
        n,
    )


def main():
    words = sys.argv[1:]
    if len(words) < 5 or not all(word.isdigit() for word in words[:3]):
        sys.exit(__doc__)
    seconds, first, last = int(words[0]), int(words[1]), int(words[2])
    references = words[3].split(",")
    for path in words[4:]:
        with open(path) as file:
            saved = json.load(file)
        times = {}
        for key, by_slot in saved.items():
            name, topic = key.rsplit(" ", 1)
            found = {
                int(slot): t
                for slot, t in by_slot.items()
                if first <= int(slot) <= last and -1 < t < seconds
            }
            times.setdefault(name, {})[topic] = found
        for by_topic in times.values():
            if not by_topic.get("execution_payload"):
                by_topic["execution_payload"] = by_topic.get("execution_payload_available", {})
        print(path)
        missing = [name for name in references if name not in times]
        if missing:
            sys.exit(f"{path} has no {', '.join(missing)}")
        for topic in TOPICS:
            print(f"  {topic}")
            for name in sorted(times):
                print(f"    {name:32} {figures(times[name][topic].values())}")
            ahead = {}
            for slot in range(first, last + 1):
                found = [times[name][topic].get(slot) for name in references]
                if None not in found:
                    ahead[slot] = statistics.median(found)
            print(f"  {topic}, minus the median of {', '.join(references)}")
            for name in sorted(times):
                if name in references:
                    continue
                late = [t - ahead[slot] for slot, t in times[name][topic].items() if slot in ahead]
                print(f"    {name:32} {figures(late)}")
        for topic in TOPICS:
            print(f"  {topic}, minus the node's own block")
            for name in sorted(times):
                blocks = times[name].get("block", {})
                after = [t - blocks[slot] for slot, t in times[name][topic].items() if slot in blocks]
                print(f"    {name:32} {figures(after)}")


if __name__ == "__main__":
    main()
