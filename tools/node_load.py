#!/usr/bin/env python3
"""What a running `beacon node` uses, and how late its blocks and payloads are:

    tools/node_load.py measure PID SECONDS OUT.json [API]
    tools/node_load.py compare A.json B.json...

`measure` reads, over SECONDS, the processor time of the process and of each of its threads
(from /proc), the system calls of each thread per second (with `sudo perf stat`, for 120 s in
the middle of the time), and how far into their slots the Beacon API's events came (API, on
this machine, by default http://127.0.0.1:5052). Threads are numbered in the order that Linux
made them: 0 is the process's first. Linux only.

`compare` prints the totals of several such files side by side, then each run's busiest
threads, with their calls and sleeps per second.
"""

import json
import os
import statistics
import subprocess
import sys
import threading
import time
import urllib.request

TOPICS = ["block", "block_gossip", "head", "execution_payload_available", "execution_payload"]
CALLS = [
    "clock_nanosleep", "futex", "recvfrom", "recvmsg", "recvmmsg", "read", "sendto", "sendmsg",
    "write", "writev", "accept4", "epoll_wait", "poll", "ppoll", "connect", "pread64", "pwrite64",
    "openat", "sched_yield", "nanosleep",
]
# The calls that `compare` shows, as `perf` names them, and "all" for every call.
SHOWN = [
    "all", "clock_nanosleep", "futex", "recvfrom", "read", "write", "sendto", "accept4",
    "epoll_wait", "poll", "sched_yield", "nanosleep", "openat",
]
TICKS = os.sysconf("SC_CLK_TCK")


def ask(api, path):
    with urllib.request.urlopen(f"{api}{path}", timeout=10) as answer:
        return json.load(answer)["data"]


def ticks(path):
    with open(path) as file:
        words = file.read().rsplit(")", 1)[1].split()
    return int(words[11]) + int(words[12])


def tasks(pid):
    found = {}
    for tid in os.listdir(f"/proc/{pid}/task"):
        try:
            found[int(tid)] = ticks(f"/proc/{pid}/task/{tid}/stat")
        except OSError:
            pass
    return found


def listen(api, topic, start, late):
    genesis, slot_s = start
    while True:
        try:
            request = urllib.request.Request(
                f"{api}/eth/v1/events?topics={topic}", headers={"Accept": "text/event-stream"}
            )
            for line in urllib.request.urlopen(request, timeout=60):
                now = time.time()
                if line.startswith(b"data:"):
                    event = json.loads(line[5:])
                    event = event.get("data", event)
                    slot = int(event["slot"])
                    late.setdefault(slot, round(now - genesis - slot_s * slot, 4))
        except (OSError, ValueError, KeyError):
            time.sleep(1)


def count_calls(pid, seconds, found):
    events = ["raw_syscalls:sys_enter"] + [f"syscalls:sys_enter_{c}" for c in CALLS]
    done = subprocess.run(
        ["sudo", "perf", "stat", "--per-thread", "-x", ";", "-e", ",".join(events),
         "-p", str(pid), "--", "sleep", str(seconds)],
        capture_output=True, text=True,
    )
    for line in done.stderr.splitlines():
        words = line.split(";")
        if len(words) < 4 or not words[1].strip().isdigit():
            continue
        thread, count, event = words[0], int(words[1]), words[3]
        tid = int(thread.rsplit("-", 1)[1])
        name = event.split(":")[1].replace("sys_enter_", "").replace("sys_enter", "all")
        found.setdefault(tid, {})[name] = round(count / seconds, 1)


def measure(arguments):
    pid, seconds, out = int(arguments[0]), int(arguments[1]), arguments[2]
    api = arguments[3] if len(arguments) > 3 else "http://127.0.0.1:5052"
    genesis = int(ask(api, "/eth/v1/beacon/genesis")["genesis_time"])
    spec = ask(api, "/eth/v1/config/spec")
    slot_s = int(spec.get("SLOT_DURATION_MS", 0)) / 1000 or int(spec["SECONDS_PER_SLOT"])
    late = {topic: {} for topic in TOPICS}
    for topic in TOPICS:
        threading.Thread(target=listen, args=(api, topic, (genesis, slot_s), late[topic]),
                         daemon=True).start()
    begin = time.time()
    before, before_all = tasks(pid), ticks(f"/proc/{pid}/stat")
    calls = {}
    sample = min(120, seconds // 2)
    time.sleep(max(0, seconds / 2 - sample / 2))
    count_calls(pid, sample, calls)
    time.sleep(max(0, begin + seconds - time.time()))
    after, after_all = tasks(pid), ticks(f"/proc/{pid}/stat")
    passed = time.time() - begin
    first = int((begin - genesis) / slot_s) + 1
    last = int((time.time() - genesis) / slot_s) - 1
    order = sorted(set(before) | set(after))
    threads = []
    for place, tid in enumerate(order):
        used = after.get(tid, before.get(tid, 0)) - before.get(tid, 0)
        threads.append({
            "place": place, "tid": tid,
            "cpu_percent": round(100 * used / TICKS / passed, 2),
            "calls_per_s": calls.get(tid, {}),
        })
    found = {
        "seconds": round(passed), "slots": [first, last],
        "cpu_percent": round(100 * (after_all - before_all) / TICKS / passed, 2),
        "threads": len(order),
        "calls_per_s": {
            name: round(sum(t["calls_per_s"].get(name, 0) for t in threads), 1)
            for name in ["all"] + CALLS
        },
    }
    for topic in TOPICS:
        times = sorted(
            t for slot, t in late[topic].items() if first <= slot <= last and t < slot_s
        )
        if times:
            found[topic] = {
                "median_s": round(statistics.median(times), 3),
                "ninth_of_ten_s": times[len(times) * 9 // 10],
                "count": len(times),
            }
    found["by_thread"] = threads
    found["late"] = late
    with open(out, "w") as file:
        json.dump(found, file, indent=1)
    short = {k: v for k, v in found.items() if k not in ("by_thread", "late")}
    print(json.dumps(short, indent=1))


def row(label, values):
    print(f"{label:38s}" + "".join(f"{value:>14}" for value in values))


def compare(paths):
    runs = [(os.path.basename(path).removesuffix(".json"), json.load(open(path))) for path in paths]
    row("", [name for name, _ in runs])
    row("seconds", [run["seconds"] for _, run in runs])
    row("slots", [f'{run["slots"][0]}-{run["slots"][1]}' for _, run in runs])
    row("CPU, % of a core", [run["cpu_percent"] for _, run in runs])
    row("threads", [run["threads"] for _, run in runs])
    for call in SHOWN:
        row(f"{call} per second", [run["calls_per_s"].get(call, 0) for _, run in runs])
    for topic in TOPICS:
        for field, label in [("median_s", "median"), ("ninth_of_ten_s", "nine of ten"),
                             ("count", "count")]:
            row(f"{topic}, {label}", [run.get(topic, {}).get(field, "-") for _, run in runs])
    for name, run in runs:
        print(f"\n{name}, the busiest threads: place, CPU %, calls, sleeps and futex per second")
        for thread in sorted(run["by_thread"], key=lambda thread: -thread["cpu_percent"])[:12]:
            calls = thread["calls_per_s"]
            print(f'{thread["place"]:5d} {thread["cpu_percent"]:7.2f} {calls.get("all", 0):9.1f}'
                  f' {calls.get("clock_nanosleep", 0):9.1f} {calls.get("futex", 0):9.1f}')
        idle = sum(1 for thread in run["by_thread"] if thread["cpu_percent"] < 0.05)
        sleepy = sum(1 for thread in run["by_thread"]
                     if thread["calls_per_s"].get("clock_nanosleep", 0) > 50)
        print(f"  {idle} threads under 0.05 %, {sleepy} that sleep more than 50 times a second")


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "measure":
        measure(sys.argv[2:])
    elif len(sys.argv) >= 3 and sys.argv[1] == "compare":
        compare(sys.argv[2:])
    else:
        sys.exit(__doc__)
