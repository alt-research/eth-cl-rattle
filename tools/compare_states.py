#!/usr/bin/env python3
"""Compares the old states that `beacon node --archive` makes with those of other clients:

    tools/compare_states.py OURS OTHER[,OTHER...] FIRST LAST

OURS and each OTHER are Beacon APIs of nodes of the same network. For each slot from FIRST
to LAST, each is asked for the state as SSZ and for its root. The states have to be the
same byte for byte, and the roots the same among those who give one: Prysm gives none for a
slot without a block, or for one with blocks of two forks. It prints a line for each slot,
and then how many were the same and how long ours took, and ends with 1 if any differ.
"""

import json
import sys
import time
import urllib.error
import urllib.request


def get(url, accept):
    request = urllib.request.Request(url, headers={"Accept": accept})
    start = time.time()
    try:
        with urllib.request.urlopen(request, timeout=900) as answer:
            return answer.status, answer.read(), time.time() - start
    except urllib.error.HTTPError as error:
        return error.code, error.read(), time.time() - start
    except OSError as error:
        return 0, str(error).encode(), time.time() - start


def root(url, slot):
    """The root of the state of a slot, or None."""
    status, body, seconds = get(f"{url}/eth/v1/beacon/states/{slot}/root", "application/json")
    try:
        return json.loads(body)["data"]["root"], seconds
    except (ValueError, KeyError, TypeError):
        return None, seconds


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    ours, others = sys.argv[1], sys.argv[2].split(",")
    first, last = int(sys.argv[3]), int(sys.argv[4])
    same, different, times, compared = 0, [], [], 0
    for slot in range(first, last + 1):
        path = f"/eth/v2/debug/beacon/states/{slot}"
        status, body, seconds = get(ours + path, "application/octet-stream")
        our_root, _ = root(ours, slot)
        answers = [get(other + path, "application/octet-stream") for other in others]
        roots = [root(other, slot)[0] for other in others]
        given = [other for other in roots if other is not None]
        compared += len(given)
        is_same = (
            status == 200
            and our_root is not None
            and all(answer[0] == 200 and answer[1] == body for answer in answers)
            and all(other == our_root for other in given)
        )
        times.append(seconds)
        if is_same:
            same += 1
        else:
            different.append(slot)
        print(
            f"slot {slot}: {status}, {len(body)} bytes in {seconds:.3f} s, {our_root};"
            f" the others {[answer[0] for answer in answers]}, {len(given)} roots:"
            f" {'the same' if is_same else 'DIFFERENT'}",
            flush=True,
        )
    times.sort()
    print(
        f"{same} the same, {len(different)} different {different[:20]}, {compared} roots of"
        f" others; ours took {times[0]:.3f} s at least, {times[len(times) // 2]:.3f} s in the"
        f" median and {times[-1]:.3f} s at most"
    )
    sys.exit(1 if different else 0)


if __name__ == "__main__":
    main()
