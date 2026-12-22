#!/usr/bin/env python3
"""Measures how late in its slot each node reports a block, and that its payload is there.

Usage: time_payloads.py SECONDS NAME=URL...

It listens to the events `block` and `execution_payload_available` of each node's Beacon API,
which there are from Gloas on. The second says that a node has the payload and the columns that it
needs, and that they are right. For each node it prints the median, the time that nine of ten
blocks had, the longest time, and how many there were.
"""

import collections
import json
import statistics
import sys
import threading
import time
import urllib.request

TOPICS = ["block", "execution_payload_available"]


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
    if len(sys.argv) < 3 or not all("=" in word for word in sys.argv[2:]):
        sys.exit(__doc__)
    nodes = dict(word.rstrip("/").split("=", 1) for word in sys.argv[2:])
    first = next(iter(nodes.values()))
    genesis = int(ask(f"{first}/eth/v1/beacon/genesis")["genesis_time"])
    seconds = int(ask(f"{first}/eth/v1/config/spec")["SECONDS_PER_SLOT"])
    late = collections.defaultdict(dict)
    for name, url in nodes.items():
        for topic in TOPICS:
            work = (url, topic, (genesis, seconds), late[name, topic])
            threading.Thread(target=listen, args=work, daemon=True).start()
    time.sleep(int(sys.argv[1]))
    for name in nodes:
        words = []
        for topic in TOPICS:
            # A node also reports older blocks when it catches up.
            times = sorted(t for t in list(late[name, topic].values()) if -1 < t < seconds)
            if times:
                most = times[len(times) * 9 // 10]
                words.append(
                    f"{topic} {statistics.median(times):.2f} / {most:.2f} / {times[-1]:.2f} ({len(times)})"
                )
            else:
                words.append(f"{topic} never")
        print(f"{name:20}", " | ".join(words))


if __name__ == "__main__":
    main()
