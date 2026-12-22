#!/usr/bin/env python3
"""Compares the blocks, blobs and columns that `beacon node` fetched from before its first
state with what another consensus client has:

    tools/check_backfill.py DATA URL [FIRST LAST]

DATA is the node's `--data-dir`, and URL the Beacon API of another node of the same
network. Each block from slot FIRST to LAST (by default all below the anchor, from the
oldest on) has to be on the disk byte for byte as the other client sends it, and so do its
blobs, or the columns that the node keeps. Every block of the other client's chain in those
slots has to be there too, with a blob for each of its commitments before Fulu, and some
columns from Fulu on if it has any. From Gloas on, so does each payload envelope that is here, if
the other client serves envelopes. It prints what it compared, and ends with 1 if anything differs.
"""

import json
import os
import re
import struct
import sys
import urllib.error
import urllib.request

HEAD = 136
NAME = re.compile(r"(\d{12})-(?:0x)?([0-9a-f]{64})(?:-(\d{3}))?\.(\w+)$")


def content(path):
    """A record's content, without its head. The store checks the rest when it starts."""
    with open(path, "rb") as file:
        data = file.read()
    if data[:8] != b"ethstore":
        raise ValueError(f"{path} isn't a record")
    (length,) = struct.unpack_from("<Q", data, 96)
    if len(data) != HEAD + length:
        raise ValueError(f"{path} has another length")
    return data[HEAD:]


def files(data, folder):
    """The records in a folder, by slot and root (and number)."""
    found = {}
    place = os.path.join(data, folder)
    if not os.path.isdir(place):
        return found
    for name in os.listdir(place):
        match = NAME.match(name)
        if match:
            slot, root, number, _ = match.groups()
            key = (int(slot), root, None if number is None else int(number))
            found[key] = os.path.join(place, name)
    return found


def get(url, path, ssz=True):
    request = urllib.request.Request(url + path)
    if ssz:
        request.add_header("Accept", "application/octet-stream")
    try:
        with urllib.request.urlopen(request, timeout=60) as answer:
            return answer.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def variable_list(data):
    """The items of an SSZ list of items of variable size."""
    if not data:
        return []
    (first,) = struct.unpack_from("<I", data, 0)
    offsets = [struct.unpack_from("<I", data, i)[0] for i in range(0, first, 4)]
    offsets.append(len(data))
    return [data[offsets[i] : offsets[i + 1]] for i in range(len(offsets) - 1)]


def anchor_slot(data):
    """The slot of the oldest state on the disk, which the node started from."""
    states = files(data, "states")
    return min(slot for slot, _, _ in states) if states else None


def main(arguments):
    if len(arguments) not in (2, 4):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    data, url = arguments[0], arguments[1].rstrip("/")
    if not url.startswith("http"):
        url = f"http://{url}"
    blocks = files(data, "blocks")
    blobs = files(data, "blobs")
    columns = files(data, "columns")
    envelopes = files(data, "envelopes")
    if len(arguments) == 4:
        first, last = int(arguments[2]), int(arguments[3])
    else:
        anchor = anchor_slot(data)
        older = [slot for slot, _, _ in blocks if anchor is None or slot < anchor]
        if not older:
            print("no blocks from before the first state")
            return 1
        first, last = min(older), max(older)
    wrong = 0
    counts = {"blocks": 0, "blobs": 0, "columns": 0, "envelopes": 0, "empty slots": 0}
    unserved = 0
    ours = {slot: root for slot, root, _ in blocks if first <= slot <= last}
    for slot in range(first, last + 1):
        header = get(url, f"/eth/v1/beacon/headers/{slot}", ssz=False)
        theirs = None
        if header is not None:
            match = re.search(rb'"root":"0x([0-9a-f]{64})"', header)
            theirs = match.group(1).decode() if match else None
        if theirs is None:
            counts["empty slots"] += 1
            if slot in ours:
                print(f"slot {slot}: the other client has no block, this one has {ours[slot]}")
                wrong += 1
            continue
        if ours.get(slot) != theirs:
            print(f"slot {slot}: the other client's block {theirs} isn't here")
            wrong += 1
            continue
        mine = content(blocks[(slot, theirs, None)])
        if get(url, f"/eth/v2/beacon/blocks/0x{theirs}") != mine:
            print(f"slot {slot}: the block differs")
            wrong += 1
        counts["blocks"] += 1
        told = json.loads(get(url, f"/eth/v2/beacon/blocks/0x{theirs}", ssz=False))
        body = told["data"]["message"]["body"]
        bid = body.get("signed_execution_payload_bid", {}).get("message", {})
        commitments = len(body.get("blob_kzg_commitments", bid.get("blob_kzg_commitments", [])))
        has_columns = told["version"] not in ("deneb", "electra")
        here = {n: path for (s, r, n), path in blobs.items() if s == slot and r == theirs}
        if here:
            answer = get(url, f"/eth/v1/beacon/blob_sidecars/0x{theirs}") or b""
            # All sidecars have one size, which the preset decides.
            size = len(content(next(iter(here.values()))))
            sidecars = [answer[i : i + size] for i in range(0, len(answer), size)]
            by_index = {struct.unpack_from("<Q", one, 0)[0]: one for one in sidecars}
            for index, path in sorted(here.items()):
                if by_index.get(index) != content(path):
                    print(f"slot {slot}: blob {index} differs")
                    wrong += 1
                counts["blobs"] += 1
            if len(here) != len(by_index):
                print(f"slot {slot}: {len(here)} blobs here, {len(by_index)} there")
                wrong += 1
        envelope = envelopes.get((slot, theirs, None))
        if envelope is not None:
            answer = None
            # Lighthouse has the plural, the Beacon API's draft the singular.
            for route in ("execution_payload_envelopes", "execution_payload_envelope"):
                try:
                    answer = get(url, f"/eth/v1/beacon/{route}/0x{theirs}")
                except urllib.error.HTTPError:
                    continue
                if answer is not None:
                    break
            if answer is not None:
                if answer != content(envelope):
                    print(f"slot {slot}: the payload envelope differs")
                    wrong += 1
                counts["envelopes"] += 1
        kept = {n: path for (s, r, n), path in columns.items() if s == slot and r == theirs}
        if not has_columns and len(here) != commitments:
            print(f"slot {slot}: {len(here)} blobs here for {commitments} commitments")
            wrong += 1
        if has_columns and commitments and not kept:
            print(f"slot {slot}: no columns here for {commitments} commitments")
            wrong += 1
        if kept:
            indices = ",".join(str(n) for n in sorted(kept))
            path = f"/eth/v1/debug/beacon/data_column_sidecars/0x{theirs}?indices={indices}"
            try:
                answer = variable_list(get(url, path) or b"")
            except urllib.error.HTTPError:
                # Teku sends them as JSON, but fails with SSZ.
                unserved += len(kept)
                continue
            by_index = {struct.unpack_from("<Q", one, 0)[0]: one for one in answer}
            for index, path in sorted(kept.items()):
                if by_index.get(index) != content(path):
                    print(f"slot {slot}: column {index} differs")
                    wrong += 1
                counts["columns"] += 1
    summary = ", ".join(f"{count} {what}" for what, count in counts.items())
    if unserved:
        summary += f", {unserved} columns that it doesn't send as SSZ"
    print(f"slots {first} to {last}: {summary}, {wrong} differences")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
