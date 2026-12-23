#!/usr/bin/env python3
"""How a beacon node answers small requests and keeps up with the head, while others ask it
for whole states:

    tools/states_load.py URL SECONDS THREADS [--same | --recent] [--json]

URL is a Beacon API. First, for SECONDS, only small requests come: the sync status and the
head's header, one after the other, each on a new connection, as from a validator client
that starts. Then THREADS threads ask for whole states as SSZ meanwhile, each again and again
for SECONDS, and the small requests go on. By default each asks for the state of another final
slot each time, at random, as an explorer that looks back does. With --same all ask for the
state of one final slot, and with --recent for those of the 64 slots before the head, which a
node keeps in memory. With --json the states come as JSON.

It prints, for each part, the times of the small requests, and how far into its slot each
block became the head that the node gives, as long as a block came. Then how many states came,
their size and times, and how many requests were refused or failed.
"""

import json
import random
import sys
import threading
import time
import urllib.error
import urllib.request

PAUSE = 0.05


def get(url, accept="application/json", timeout=60):
    request = urllib.request.Request(url, headers={"Accept": accept})
    start = time.time()
    with urllib.request.urlopen(request, timeout=timeout) as answer:
        return answer.read(), time.time() - start


def number(value):
    return int(value) if value is not None else None


def slot_ms(url):
    spec = json.loads(get(f"{url}/eth/v1/config/spec")[0])["data"]
    ms = number(spec.get("SLOT_DURATION_MS"))
    return ms if ms else int(spec["SECONDS_PER_SLOT"]) * 1000


def head_slot(url):
    body, seconds = get(f"{url}/eth/v1/beacon/headers/head")
    return int(json.loads(body)["data"]["header"]["message"]["slot"]), seconds


def final_slot(url):
    body = get(f"{url}/eth/v1/beacon/states/head/finality_checkpoints")[0]
    epoch = int(json.loads(body)["data"]["finalized"]["epoch"])
    per_epoch = int(json.loads(get(f"{url}/eth/v1/config/spec")[0])["data"]["SLOTS_PER_EPOCH"])
    return epoch * per_epoch


def summary(times):
    if not times:
        return "none"
    times = sorted(times)
    middle = times[len(times) // 2]
    high = times[min(len(times) - 1, len(times) * 99 // 100)]
    return "median %.0f ms, 99%% %.0f ms, longest %.0f ms (%d)" % (
        middle * 1e3,
        high * 1e3,
        times[-1] * 1e3,
        len(times),
    )


def small(url, seconds, genesis_ms, per_slot_ms):
    """Small requests for a while. Gives their times, and for each slot whose block became the
    head meanwhile, how many milliseconds into the slot that was seen."""
    times, seen, failed = [], {}, []
    end = time.time() + seconds
    while time.time() < end:
        try:
            times.append(get(f"{url}/eth/v1/node/syncing")[1])
            slot, took = head_slot(url)
            times.append(took)
            now_ms = time.time() * 1e3
            if slot not in seen:
                seen[slot] = now_ms - (genesis_ms + slot * per_slot_ms)
        except (OSError, ValueError, KeyError) as error:
            failed.append(str(error)[:80])
        time.sleep(PAUSE)
    # The first slot seen may have begun long before.
    late = [ms for slot, ms in sorted(seen.items())[1:]]
    return times, late, failed


def report(name, times, late, failed):
    print(f"{name}: small requests {summary(times)}", flush=True)
    if late:
        late = sorted(late)
        print(
            "   head seen %.0f ms into its slot at the median, latest %.0f ms (%d slots)"
            % (late[len(late) // 2], late[-1], len(late)),
            flush=True,
        )
    if failed:
        print(f"   {len(failed)} small requests failed: {failed[0]}", flush=True)


def main():
    args = [arg for arg in sys.argv[1:] if not arg.startswith("--")]
    flags = {arg for arg in sys.argv[1:] if arg.startswith("--")}
    if len(args) != 3:
        sys.exit(__doc__)
    url, seconds, threads = args[0].rstrip("/"), int(args[1]), int(args[2])
    accept = "application/json" if "--json" in flags else "application/octet-stream"
    genesis = json.loads(get(f"{url}/eth/v1/beacon/genesis")[0])["data"]
    genesis_ms = int(genesis["genesis_time"]) * 1000
    per_slot_ms = slot_ms(url)
    head = head_slot(url)[0]
    final = final_slot(url)
    if "--recent" in flags:
        slots = list(range(max(0, head - 64), head))
        kind = f"the 64 slots before the head, {head}"
    elif "--same" in flags:
        slots = [random.randrange(1, max(2, final))]
        kind = f"slot {slots[0]}"
    else:
        slots = list(range(0, final))
        kind = f"final slots 0 to {final - 1}, at random"
    print(f"{threads} threads ask for states of {kind}", flush=True)

    report("quiet", *small(url, seconds, genesis_ms, per_slot_ms))

    end = time.time() + seconds
    got, refused, lock = [], [], threading.Lock()

    def ask():
        while time.time() < end:
            slot = random.choice(slots)
            try:
                body, took = get(f"{url}/eth/v2/debug/beacon/states/{slot}", accept, 900)
                with lock:
                    got.append((took, len(body)))
            except urllib.error.HTTPError as error:
                with lock:
                    refused.append(f"{error.code} {error.read()[:80]!r}")
                time.sleep(0.2)
            except OSError as error:
                with lock:
                    refused.append(str(error)[:80])
                time.sleep(0.2)

    askers = [threading.Thread(target=ask) for _ in range(threads)]
    for asker in askers:
        asker.start()
    report("with states", *small(url, seconds, genesis_ms, per_slot_ms))
    for asker in askers:
        asker.join()
    if got:
        sizes = sorted(size for _, size in got)
        print(
            "   %d states of %.2f to %.2f MB, %s"
            % (len(got), sizes[0] / 1e6, sizes[-1] / 1e6, summary([took for took, _ in got])),
            flush=True,
        )
    if refused:
        print(f"   {len(refused)} refused or failed: {refused[0]}", flush=True)


if __name__ == "__main__":
    main()
