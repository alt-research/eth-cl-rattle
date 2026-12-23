#!/usr/bin/env python3
"""How beacon nodes answer small requests and keep up with the head while other programs
write to the same disk:

    tools/disk_load.py FOLDER SECONDS WRITERS URL[=DATA]...

There are three parts of SECONDS each. In the first and the last, only the nodes write. In the
second, WRITERS threads write files of 256 MB in FOLDER, each again and again, and sync each
one. It writes in a folder of its own in FOLDER, and removes only that. Meanwhile each URL, a Beacon API, gets small requests: the sync status and the head's
header, one after the other, each on a new connection, as from a validator client that starts.
With DATA, the node's folder, the blocks that it saved meanwhile are counted. Every ten seconds
a group of files as large as 32 blocks with their payloads and columns is written in FOLDER, and
each file and then the folder synced, as the nodes' databases do, to tell how busy the disk is.

For each part and node it prints the times of the small requests, how many took more than a
second, how far into its slot each block became the head that the node gives, and how many
blocks it saved. Then how long the groups took.
"""

import json
import os
import shutil
import sys
import threading
import time
import urllib.request

PAUSE = 0.05
PROBE_EVERY = 10
# A block, its payload and its columns, as their files are at the most.
PROBE_SIZES = (4_000, 45_000, 100_000)
PROBE_BLOCKS = 32
WRITE_MB = 256


def get(url, timeout=60):
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    start = time.time()
    with urllib.request.urlopen(request, timeout=timeout) as answer:
        return answer.read(), time.time() - start


def slot_ms(url):
    spec = json.loads(get(f"{url}/eth/v1/config/spec")[0])["data"]
    ms = spec.get("SLOT_DURATION_MS")
    return int(ms) if ms else int(spec["SECONDS_PER_SLOT"]) * 1000


def blocks_in(data):
    try:
        return sum(1 for _ in os.scandir(os.path.join(data, "blocks")))
    except OSError:
        return 0


def summary(times):
    if not times:
        return "none"
    times = sorted(times)
    middle = times[len(times) // 2]
    high = times[min(len(times) - 1, len(times) * 99 // 100)]
    slow = sum(1 for took in times if took > 1)
    return "median %.0f ms, 99%% %.0f ms, longest %.0f ms, %d over 1 s (%d)" % (
        middle * 1e3,
        high * 1e3,
        times[-1] * 1e3,
        slow,
        len(times),
    )


class Node:
    def __init__(self, text):
        url, _, data = text.partition("=")
        self.url = url.rstrip("/")
        self.data = data
        genesis = json.loads(get(f"{self.url}/eth/v1/beacon/genesis")[0])["data"]
        self.genesis_ms = int(genesis["genesis_time"]) * 1000
        self.per_slot_ms = slot_ms(self.url)

    def small(self, seconds, out):
        """Small requests for a while: their times, and for each slot whose block became the
        head meanwhile, how many milliseconds into the slot that was seen."""
        times, seen, failed = [], {}, []
        before = blocks_in(self.data) if self.data else None
        end = time.time() + seconds
        while time.time() < end:
            try:
                times.append(get(f"{self.url}/eth/v1/node/syncing")[1])
                body, took = get(f"{self.url}/eth/v1/beacon/headers/head")
                times.append(took)
                slot = int(json.loads(body)["data"]["header"]["message"]["slot"])
                if slot not in seen:
                    seen[slot] = time.time() * 1e3 - (self.genesis_ms + slot * self.per_slot_ms)
            except (OSError, ValueError, KeyError) as error:
                failed.append(str(error)[:80])
            time.sleep(PAUSE)
        saved = blocks_in(self.data) - before if self.data else None
        # The first slot seen may have begun long before.
        late = [ms for _, ms in sorted(seen.items())[1:]]
        out.append((times, late, failed, saved))


def report(part, url, times, late, failed, saved, seconds):
    print(f"{part}, {url}: small requests {summary(times)}", flush=True)
    if late:
        late = sorted(late)
        print(
            "   head seen %.0f ms into its slot at the median, latest %.0f ms (%d slots)"
            % (late[len(late) // 2], late[-1], len(late)),
            flush=True,
        )
    if saved is not None:
        print("   %d blocks saved, %.1f a second" % (saved, saved / seconds), flush=True)
    if failed:
        print(f"   {len(failed)} small requests failed: {failed[0]}", flush=True)


def probe(folder, stop, took):
    """Writes groups of files as a database does, and notes how long each took."""
    number = 0
    while not stop.is_set():
        start = time.time()
        for block in range(PROBE_BLOCKS):
            for kind, size in enumerate(PROBE_SIZES):
                path = os.path.join(folder, f"probe-{number}-{block}-{kind}")
                with open(path + ".part", "wb") as file:
                    file.write(os.urandom(size))
                    file.flush()
                    os.fsync(file.fileno())
                os.rename(path + ".part", path)
        handle = os.open(folder, os.O_RDONLY)
        os.fsync(handle)
        os.close(handle)
        took.append(time.time() - start)
        for name in os.listdir(folder):
            if name.startswith(f"probe-{number}-"):
                os.remove(os.path.join(folder, name))
        number += 1
        stop.wait(PROBE_EVERY)


def write(folder, index, stop):
    chunk = bytes(4 << 20)
    while not stop.is_set():
        with open(os.path.join(folder, f"busy-{index}"), "wb") as file:
            for _ in range(WRITE_MB // 4):
                file.write(chunk)
            file.flush()
            os.fsync(file.fileno())


def part(name, nodes, seconds, folder, writers):
    stop, took = threading.Event(), []
    threads = [threading.Thread(target=probe, args=(folder, stop, took))]
    for index in range(writers):
        threads.append(threading.Thread(target=write, args=(folder, index, stop)))
    for thread in threads:
        thread.start()
    outs = [[] for _ in nodes]
    samplers = [
        threading.Thread(target=node.small, args=(seconds, out)) for node, out in zip(nodes, outs)
    ]
    for sampler in samplers:
        sampler.start()
    for sampler in samplers:
        sampler.join()
    stop.set()
    for thread in threads:
        thread.join()
    for node, out in zip(nodes, outs):
        report(name, node.url, *out[0], seconds)
    if took:
        took = sorted(took)
        print(
            "   %d blocks of files took %.2f s at the median, %.2f s at the longest (%d)"
            % (PROBE_BLOCKS, took[len(took) // 2], took[-1], len(took)),
            flush=True,
        )


def main():
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    seconds, writers = int(sys.argv[2]), int(sys.argv[3])
    nodes = [Node(text) for text in sys.argv[4:]]
    folder = os.path.join(sys.argv[1], f"disk_load-{os.getpid()}")
    os.makedirs(folder)
    try:
        part("quiet", nodes, seconds, folder, 0)
        part(f"{writers} writers", nodes, seconds, folder, writers)
        part("quiet again", nodes, seconds, folder, 0)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    main()
