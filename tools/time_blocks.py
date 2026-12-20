#!/usr/bin/env python3
"""Times saved blocks of a network, and compares some of them with Lighthouse:

    tools/time_blocks.py BEACON CONFIG STATE FOLDER [--lighthouse NAME_OR_FOLDER] [--work FOLDER]

BEACON is the program `beacon`, CONFIG the network's config.yaml, STATE the state before
the first block, and FOLDER has the blocks as SLOT....ssz, as tools/check_network.py saves
them. All blocks are applied in one run, and the time of each is the time until its line.
That run has one thread, or as many as BEACON_THREADS says.

With --lighthouse, twelve of the blocks also go through Lighthouse's `lcli` from the image
sigp/lcli (set LCLI_IMAGE for another tag), which needs Docker. Give the network's name, or
a folder with its config.yaml and a deposit_contract_block.txt if the release doesn't know
the network's newest fork. Its time is the fastest of three runs with its caches built,
on all cores and on one, and the states after the block have to be the same.
"""

import os
import re
import subprocess
import sys
import time

IMAGE = os.environ.get("LCLI_IMAGE", "sigp/lcli:v8.3.3")
# The threads for the run of all blocks. A single block gets no threads anyway.
THREADS = os.environ.get("BEACON_THREADS", "1")


def run(command):
    return subprocess.run(command, capture_output=True, text=True)


def replay(beacon, config, state, paths):
    """Applies the blocks in one run, and gives the seconds until each line."""
    command = [beacon, "blocks", "--threads", THREADS, "--config", config, state] + paths
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    times, last = [], time.monotonic()
    for line in process.stdout:
        now = time.monotonic()
        if not line.strip().endswith("is valid"):
            sys.exit("not valid: " + line.strip())
        times.append(now - last)
        last = now
    if process.wait() != 0 or len(times) != len(paths):
        sys.exit("beacon stopped early")
    return times


def lcli(where, folders, cpus, arguments):
    """The milliseconds of each run."""
    command = ["docker", "run", "--rm"] + cpus
    for folder in folders:
        command += ["-v", f"{folder}:{folder}"]
    answer = run(command + [IMAGE, "lcli"] + where + arguments)
    text = re.sub(r"\x1b\[[0-9;]*m", "", answer.stdout + answer.stderr)
    scale = {"s": 1000, "ms": 1, "µs": 0.001}
    runs = [float(m.group(1)) * scale[m.group(2)] for m in re.finditer(r"Run \d+: ([0-9.]+)(ms|µs|s)\b", text)]
    if answer.returncode != 0 or not runs:
        sys.exit("lcli failed: " + " | ".join(text.strip().splitlines()[-3:]))
    return min(runs)


def middle(values):
    values = sorted(values)
    return f"median {1000 * values[len(values) // 2]:.0f} ms, from {1000 * values[0]:.0f} to {1000 * values[-1]:.0f} ms"


def main():
    arguments = sys.argv[1:]
    options = {}
    for name in ("--lighthouse", "--work"):
        if name in arguments:
            at = arguments.index(name)
            options[name] = arguments[at + 1]
            del arguments[at:at + 2]
    if len(arguments) != 4:
        sys.exit(__doc__)
    beacon, config, state, folder = [os.path.abspath(path) for path in arguments]
    names = sorted((name for name in os.listdir(folder) if name.endswith(".ssz")), key=lambda name: int(name.split(".")[0]))
    slots = [int(name.split(".")[0]) for name in names]
    paths = [os.path.join(folder, name) for name in names]

    times = replay(beacon, config, state, paths)
    first = [i for i in range(32, len(slots)) if slots[i] // 32 != slots[i - 1] // 32]
    others = [i for i in range(32, len(slots)) if i not in first]
    print(f"{len(paths)} blocks, all valid, in {sum(times):.1f} s. The first 32 took {sum(times[:32]):.1f} s.")
    print(f"after those, the {len(first)} that begin an epoch: {middle([times[i] for i in first])}")
    print(f"after those, the {len(others)} others: {middle([times[i] for i in others])}")
    if "--lighthouse" not in options:
        return

    work = os.path.abspath(options.get("--work", "timing"))
    os.makedirs(work, exist_ok=True)
    where = options["--lighthouse"]
    folders = [work, folder]
    if os.path.isdir(where):
        where = os.path.abspath(where)
        folders.append(where)
        where = ["--testnet-dir", where]
    else:
        where = ["--network", where]
    chosen = sorted(first[1:10:3] + others[40::max(1, (len(others) - 40) // 9)][:9])
    at, before = 0, state
    pre, ours, theirs = [os.path.join(work, name) for name in ("pre.ssz", "ours.ssz", "lighthouse.ssz")]
    for index in chosen:
        # The state before the block, from the last one that was made.
        if index > at:
            if run([beacon, "blocks", "--config", config, "--out", pre + ".next", before] + paths[at:index]).returncode != 0:
                sys.exit("beacon stopped early")
            os.replace(pre + ".next", pre)
            at, before = index, pre
        if run([beacon, "blocks", "--config", config, "--out", ours, before, paths[index]]).returncode != 0:
            sys.exit("beacon stopped early")
        shared = ["transition-blocks", "--pre-state-path", before, "--block-path", paths[index], "--runs", "3", "--exclude-cache-builds"]
        all_cores = lcli(where, folders, [], shared + ["--post-state-output-path", theirs])
        one_core = lcli(where, folders, ["--cpuset-cpus", "2", "-e", "RAYON_NUM_THREADS=1"], shared)
        same = run([beacon, "diff", "--config", config, ours, theirs]).returncode == 0
        kind = "begins an epoch" if index in first else "another"
        print(f"{slots[index]}, {kind}: {1000 * times[index]:.0f} ms here, {one_core:.0f} ms in Lighthouse on one core, "
              f"{all_cores:.0f} ms on all. The states are {'the same' if same else 'DIFFERENT'}.")
        if not same:
            sys.exit(1)
        # Docker writes the file as root.
        run(["docker", "run", "--rm", "-v", f"{work}:{work}", "--entrypoint", "rm", IMAGE, "-f", theirs])


main()
