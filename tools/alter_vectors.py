#!/usr/bin/env python3
"""Makes altered copies of the consensus layer's vectors, all of which have to fail.

    tools/alter_vectors.py TESTS NEW_FOLDER [EVERY]

takes every EVERYth case (20 if it isn't given) of each folder of cases below
TESTS, and changes one thing in its expected result:

- A bit of the state that has to come out, or of the expected rewards.
- For an input that has to be refused, the state before it becomes the result.
- A digit of a root, or a number, in the files that list what to expect.
- "valid", "ignore" or "reject" of a message, or whether a step is valid.

Then run the conformance program on NEW_FOLDER. Nothing may pass.

With --same as the last argument, it packs the same files again but changes none.
Then everything has to pass, which shows that the failures are due to the changes.
"""

import os
import random
import re
import shutil
import sys

SAME = sys.argv[-1] == "--same"
if SAME:
    sys.argv.pop()


def unpack(data):
    """Decompresses a snappy block."""
    size = shift = at = 0
    while True:
        byte = data[at]
        at += 1
        size |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            break
    out = bytearray()
    while at < len(data):
        tag = data[at]
        at += 1
        kind = tag & 3
        if kind == 0:
            length = tag >> 2
            if length >= 60:
                extra = length - 59
                length = int.from_bytes(data[at:at + extra], "little")
                at += extra
            length += 1
            out += data[at:at + length]
            at += length
            continue
        if kind == 1:
            length = (tag >> 2 & 7) + 4
            offset = tag >> 5 << 8 | data[at]
            at += 1
        else:
            width = 2 if kind == 2 else 4
            length = (tag >> 2) + 1
            offset = int.from_bytes(data[at:at + width], "little")
            at += width
        start = len(out) - offset
        for i in range(length):
            out.append(out[start + i])
    assert len(out) == size
    return out


def pack(data):
    """Compresses nothing, but is in snappy's format."""
    out = bytearray()
    size = len(data)
    while size > 127:
        out.append(size & 127 | 128)
        size >>= 7
    out.append(size)
    for at in range(0, len(data), 1 << 16):
        piece = data[at:at + (1 << 16)]
        out.append(61 << 2)
        out += (len(piece) - 1).to_bytes(2, "little")
        out += piece
    return bytes(out)


def flip_bit(path):
    with open(path, "rb") as file:
        data = unpack(file.read())
    if not SAME:
        data[random.randrange(len(data))] ^= 1 << random.randrange(8)
    with open(path, "wb") as file:
        file.write(pack(data))


def change_text(path, pattern, change):
    """Changes the last match, which no later step can hide."""
    with open(path) as file:
        text = file.read()
    found = list(re.finditer(pattern, text))
    if not found:
        return False
    if SAME:
        return True
    last = found[-1]
    with open(path, "w") as file:
        file.write(text[:last.start(1)] + change(last.group(1)) + text[last.end(1):])
    return True


def other_digit(digits):
    last = digits[-1]
    return digits[:-1] + ("1" if last != "1" else "2")


def other_verdict(verdict):
    return {"valid": "reject", "reject": "ignore", "ignore": "valid"}[verdict]


def alter(folder, runner):
    """Changes a copied case. Gives false if there is nothing to change."""
    def has(name):
        return os.path.exists(f"{folder}/{name}")

    if has("post.ssz_snappy"):
        flip_bit(f"{folder}/post.ssz_snappy")
        return True
    if runner == "rewards":
        names = sorted(name for name in os.listdir(folder) if name.endswith("_deltas.ssz_snappy"))
        flip_bit(f"{folder}/{random.choice(names)}")
        return True
    if runner == "genesis" and has("state.ssz_snappy"):
        flip_bit(f"{folder}/state.ssz_snappy")
        return True
    if has("updates_1.ssz_snappy"):
        if not SAME:
            os.rename(f"{folder}/updates_0.ssz_snappy", f"{folder}/other")
            os.rename(f"{folder}/updates_1.ssz_snappy", f"{folder}/updates_0.ssz_snappy")
            os.rename(f"{folder}/other", f"{folder}/updates_1.ssz_snappy")
        return True
    if has("pre.ssz_snappy"):
        if SAME:
            return True
        shutil.copy(f"{folder}/pre.ssz_snappy", f"{folder}/post.ssz_snappy")
        return True
    if has("roots.yaml"):
        return change_text(f"{folder}/roots.yaml", r"(0x[0-9a-f]{64})", other_digit)
    if runner == "networking" and has("meta.yaml"):
        return (
            change_text(f"{folder}/meta.yaml", r"expected: (\w+)", other_verdict)
            or change_text(f"{folder}/meta.yaml", r"result: \[(?:\d+, )*(\d+)", other_digit)
        )
    if has("steps.yaml"):
        return change_text(f"{folder}/steps.yaml", r"root: '?(0x[0-9a-f]{64})", other_digit)
    if has("mapping.yaml"):
        return change_text(f"{folder}/mapping.yaml", r"(\d+)\]?\s*\}?\s*$", other_digit)
    if has("proof.yaml"):
        return change_text(f"{folder}/proof.yaml", r"(0x[0-9a-f]{64})", other_digit)
    if has("is_valid.yaml"):
        return change_text(
            f"{folder}/is_valid.yaml", r"(true|false)",
            lambda word: "false" if word == "true" else "true")
    return False


def main():
    source, target = sys.argv[1], sys.argv[2]
    every = int(sys.argv[3]) if len(sys.argv) > 3 else 20
    random.seed(1)
    # The same cases get picked whatever the changes are.
    pick = random.Random(1)
    changed = unchanged = 0
    for folder, folders, _ in os.walk(source, followlinks=True):
        folders.sort()
        parts = os.path.relpath(folder, source).split("/")
        # PRESET/FORK/RUNNER/HANDLER/SUITE
        if len(parts) != 5:
            continue
        cases = folders[pick.randrange(every)::every] or folders[:1]
        folders.clear()
        for case in cases:
            copy = "/".join([target, *parts, case])
            shutil.copytree(f"{folder}/{case}", copy)
            if alter(copy, parts[2]):
                changed += 1
            else:
                shutil.rmtree(copy)
                unchanged += 1
                print("nothing to change in", "/".join([*parts, case]))
    print(changed, "cases changed,", unchanged, "left out")


main()
