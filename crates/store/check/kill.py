#!/usr/bin/env python3
"""Kills `store_check` again and again while it writes, and starts it once more.

    crates/store/check/kill.py STORE_CHECK CHAIN FOLDER [SECONDS]

Each start compares what it finds with CHAIN, byte for byte. This also checks that the
head is never older than the last one that was done. FOLDER has to be new, and each time
that the chain is through, the next one starts in a new folder in it. A killed program
loses nothing that it gave to the system, so this says nothing about a power failure:
the tests of `crates/store` do that.
"""

import os
import random
import shutil
import subprocess
import sys
import time


def main():
    program, chain, folder = sys.argv[1:4]
    seconds = float(sys.argv[4]) if len(sys.argv) > 4 else 50
    os.makedirs(folder)
    end = time.monotonic() + seconds
    pick = random.Random(1)
    kills = rounds = done = longest = 0
    path = f"{folder}/0"
    while time.monotonic() < end:
        process = subprocess.Popen([program, chain, path], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True)
        # It is killed a moment after some line, so that this doesn't hang on its speed.
        lines, stop = [], pick.randrange(1, 40)
        for line in process.stdout:
            lines.append(line.split())
            if len(lines) == stop:
                time.sleep(pick.random() * 0.02)
                process.kill()
        code = process.wait()
        for words in lines:
            if words[0] == "found":
                if int(words[1]) < done:
                    sys.exit(f"WRONG: found {words[1]} after {done} was done")
                longest = max(longest, int(words[3]))
            elif words[0] == "done":
                done = int(words[1])
            elif words[0] == "new:" and done:
                sys.exit("WRONG: nothing was found")
            elif words[0] not in ("new:", "finished:"):
                sys.exit(" ".join(words))
        if code == 0:
            rounds += 1
            shutil.rmtree(path)
            path, done = f"{folder}/{rounds}", 0
        elif code == -9:
            kills += 1
        else:
            sys.exit(f"it ended with {code}: {lines[-1:]}")
    print(f"{kills} kills, {rounds} times through the chain, nothing lost. "
          f"The slowest start took {longest} ms")


main()
