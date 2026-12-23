#!/usr/bin/env python3
"""Measures how late in its slot each node reports a block, and that its payload is there.

Usage: time_payloads.py [--save FILE] SECONDS NAME=URL...

It listens to the events `block`, `execution_payload_available` and `execution_payload` of each
node's Beacon API, which there are from Gloas on. The second says that a node has the payload and
the columns that it needs, and that they are right, so that the payload committee can vote. The
third says that the payload is in the node's fork choice, which some clients only say after the
execution client has checked it. For each node and event it prints the median, the times that nine
of ten and 19 of 20 blocks had, the longest time, and how many there were. With `--save`, it also
writes each node's times by slot to FILE, as JSON.
"""

import collections
import json
import statistics
import sys
import threading
import time
import urllib.request

TOPICS = ["block", "execution_payload_available", "execution_payload"]


def ask(url):
    with urllib.request.urlopen(url, timeout=10) as answer:
        return json.load(answer)["data"]


def listen(url, topic, start, late):
    request = urllib.request.Request(f"{url}/eth/v1/events?topics={topic}")
    request.add_header("Accept", "text/event-stream")
    genesis, seconds = start
    for line in urllib.request.urlopen(request, timeout=600):
        now = time.time()
        if line.startswith(b"data:"):
            event = json.loads(line[5:])
            slot = int(event.get("data", event)["slot"])
            late.setdefault(slot, now - genesis - seconds * slot)


def main():
    words = sys.argv[1:]
    save = None
    if words[:1] == ["--save"] and len(words) > 1:
        save, words = words[1], words[2:]
    if len(words) < 2 or not all("=" in word for word in words[1:]):
        sys.exit(__doc__)
    nodes = dict(word.rstrip("/").split("=", 1) for word in words[1:])
    first = next(iter(nodes.values()))
    genesis = int(ask(f"{first}/eth/v1/beacon/genesis")["genesis_time"])
    seconds = int(ask(f"{first}/eth/v1/config/spec")["SECONDS_PER_SLOT"])
    late = collections.defaultdict(dict)
    for name, url in nodes.items():
        for topic in TOPICS:
            work = (url, topic, (genesis, seconds), late[name, topic])
            threading.Thread(target=listen, args=work, daemon=True).start()
    time.sleep(int(words[0]))
    for name in nodes:
        shown = []
        for topic in TOPICS:
            # A node also reports older blocks when it catches up.
            times = sorted(t for t in list(late[name, topic].values()) if -1 < t < seconds)
            if times:
                nine, worst = times[len(times) * 9 // 10], times[len(times) * 19 // 20]
                shown.append(
                    f"{topic} {statistics.median(times):.2f} / {nine:.2f} / {worst:.2f} / {times[-1]:.2f} ({len(times)})"
                )
            else:
                shown.append(f"{topic} never")
        print(f"{name:20}", " | ".join(shown))
    if save:
        found = {f"{name} {topic}": dict(times) for (name, topic), times in list(late.items())}
        with open(save, "w") as file:
            json.dump(found, file)


if __name__ == "__main__":
    main()
