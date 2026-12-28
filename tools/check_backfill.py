#!/usr/bin/env python3
"""Compares the blocks, blobs and columns that `beacon node` fetched from before its first
state with what another consensus client has:

    tools/check_backfill.py DATA URL [FIRST LAST] [--columns COUNT] [--blocks-only]

DATA is the node's `--data-dir`, and URL the Beacon API of another node of the same
network. Each block from slot FIRST to LAST (by default all below the anchor, from the
oldest on) has to be on the disk byte for byte as the other client sends it, and so do its
blobs, or the columns that the node keeps. Every block of the other client's chain in those
slots has to be there too, with a blob for each of its commitments before Fulu, and some
columns from Fulu on if it has any, or COUNT of them. From Gloas on, those are wanted only
if its payload envelope is here, since the next block can leave the payload out, and each
envelope that is here has to be the same, if the other client serves envelopes. Each payload
that the next block builds on has to be here. Columns may be in files of their own, as older
versions saved them, or several in one file, and old blocks and columns may be in packs. A
payload that is here without its transactions counts as here. An old block without them has the
SHA-256 of the whole one, which is compared instead. With --blocks-only, as for `beacon follow`,
no blobs or columns are wanted. It prints what it compared, and ends with 1 if anything differs.
"""

import hashlib
import json
import os
import re
import struct
import sys
import urllib.error
import urllib.request

HEAD = 136
# The numbers of kinds of records, as a pack has them.
BLOCK = 2
ENVELOPE = 3
BLINDED = 13
BLINDED_BLOCK = 20
NAME = re.compile(r"(\d{12})-(?:0x)?([0-9a-f]{64})(?:-(\d{3}))?\.(\w+)$")
SET = re.compile(r"(\d{12})-(?:0x)?([0-9a-f]{64})-(?:0x)?([0-9a-f]{32})\.columns$")


def content(path):
    """A record's content, without its head. The store checks the rest when it starts. What
    came from a pack is the content already."""
    if isinstance(path, bytes):
        return path
    with open(path, "rb") as file:
        data = file.read()
    if data[:8] != b"ethstore":
        raise ValueError(f"{path} isn't a record")
    (length,) = struct.unpack_from("<Q", data, 96)
    if len(data) != HEAD + length:
        raise ValueError(f"{path} has another length")
    return data[HEAD:]


def unsnappy(data):
    """Decompresses Snappy's raw format."""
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
        if tag & 3 == 0:
            length = tag >> 2
            if length >= 60:
                extra = length - 59
                length = int.from_bytes(data[at : at + extra], "little")
                at += extra
            out += data[at : at + length + 1]
            at += length + 1
            continue
        length = (tag >> 2) + 1
        extra = (0, 1, 2, 4)[tag & 3]
        back = int.from_bytes(data[at : at + extra], "little")
        at += extra
        if tag & 3 == 1:
            length = (tag >> 2 & 7) + 4
            back |= tag >> 5 << 8
        if not 0 < back <= len(out):
            raise ValueError("a copy from before the start")
        for _ in range(length):
            out.append(out[-back])
    if len(out) != size:
        raise ValueError("another length")
    return bytes(out)


def packed(data, wanted):
    """The contents of one kind of records in the packs, by slot and root, as `files` gives
    paths. `crates/store/src/pack.rs` describes the format."""
    found = {}
    place = os.path.join(data, "packs")
    for name in sorted(os.listdir(place)) if os.path.isdir(place) else []:
        if not name.endswith(".pack"):
            continue
        body = content(os.path.join(place, name))
        groups, records = struct.unpack_from("<QQ", body)
        row = 16 + 56 * groups
        start = row + 48 * records
        for group in range(groups):
            kind, count, size = struct.unpack_from("<QQQ", body, 16 + 56 * group)
            bytes_of = body[start : start + size]
            start += size
            if hashlib.sha256(bytes_of).digest() != body[40 + 56 * group : 72 + 56 * group]:
                raise ValueError(f"{name}: group {group} is damaged")
            whole = unsnappy(bytes_of) if kind == wanted else b""
            at = 0
            for _ in range(count):
                slot, root, length = struct.unpack_from("<Q32sQ", body, row)
                row += 48
                if kind == wanted:
                    found[(slot, root.hex(), None)] = whole[at : at + length]
                    at += length
    return found


def packed_columns(data, first, last):
    """The columns of the packs that have a slot from `first` to `last`, by slot, root and number.
    Each pack has those of 64 slots, and each column in it is compressed by itself."""
    found = {}
    place = os.path.join(data, "column_packs")
    for name in sorted(os.listdir(place)) if os.path.isdir(place) else []:
        if not name.endswith(".columnpack") or not first // 64 <= int(name.split(".")[0]) <= last // 64:
            continue
        body = content(os.path.join(place, name))
        (groups,) = struct.unpack_from("<Q", body)
        start = 8 + 64 * groups
        for group in range(groups):
            slot, root, mask, size = struct.unpack_from("<Q32s16sQ", body, 8 + 64 * group)
            one = body[start : start + size]
            start += size
            if one[:16] != mask:
                raise ValueError(f"{name}: slot {slot} has other columns than its table says")
            for number, column in columns_of(one, f"{name}, slot {slot}").items():
                found[(slot, root.hex(), number)] = unsnappy(column)
        if start != len(body):
            raise ValueError(f"{name} has another length")
    return found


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


def columns_of(body, name):
    """Several columns of a block, by number. A bit for each column that is there comes first,
    then the size and SHA-256 of each, and the columns in the order of their numbers."""
    found = {}
    mask = int.from_bytes(body[:16], "little")
    numbers = [n for n in range(128) if mask >> n & 1]
    start = 16 + 40 * len(numbers)
    for row, number in enumerate(numbers):
        (size,) = struct.unpack_from("<Q", body, 16 + 40 * row)
        column = body[start : start + size]
        if hashlib.sha256(column).digest() != body[24 + 40 * row : 56 + 40 * row]:
            raise ValueError(f"{name}: column {number} isn't what its table says")
        found[number] = column
        start += size
    return found


def column_sets(data):
    """The columns in files that hold several of a block, by slot, root and number."""
    found = {}
    place = os.path.join(data, "column_sets")
    if not os.path.isdir(place):
        return found
    for name in os.listdir(place):
        match = SET.match(name)
        if not match:
            continue
        slot, root = int(match.group(1)), match.group(2)
        for number, column in columns_of(content(os.path.join(place, name)), name).items():
            found[(slot, root, number)] = column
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
    count = None
    blocks_only = "--blocks-only" in arguments
    arguments = [one for one in arguments if one != "--blocks-only"]
    if len(arguments) >= 2 and arguments[-2] == "--columns":
        count = int(arguments[-1])
        arguments = arguments[:-2]
    if len(arguments) not in (2, 4):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    data, url = arguments[0], arguments[1].rstrip("/")
    if not url.startswith("http"):
        url = f"http://{url}"
    # As in the store, a file of its own counts before a pack.
    blocks = {**packed(data, BLOCK), **files(data, "blocks")}
    blinded_blocks = packed(data, BLINDED_BLOCK)
    blinded = {**packed(data, BLINDED), **files(data, "blinded_envelopes")}
    blobs = files(data, "blobs")
    envelopes = {**packed(data, ENVELOPE), **files(data, "envelopes")}
    if len(arguments) == 4:
        first, last = int(arguments[2]), int(arguments[3])
    else:
        anchor = anchor_slot(data)
        older = [slot for slot, _, _ in [*blocks, *blinded_blocks] if anchor is None or slot < anchor]
        if not older:
            print("no blocks from before the first state")
            return 1
        first, last = min(older), max(older)
    columns = packed_columns(data, first, last)
    columns.update({key: content(path) for key, path in files(data, "columns").items()})
    columns.update(column_sets(data))
    wrong = 0
    counts = {"blocks": 0, "blobs": 0, "columns": 0, "envelopes": 0, "empty slots": 0}
    unserved = 0
    ours = {slot: root for slot, root, _ in [*blocks, *blinded_blocks] if first <= slot <= last}
    # From Gloas on, the slot, the hash that the bid promises, the one that it builds on, and
    # whether the envelope is here.
    bids = []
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
        whole = get(url, f"/eth/v2/beacon/blocks/0x{theirs}")
        if (slot, theirs, None) in blocks:
            is_same = whole == content(blocks[(slot, theirs, None)])
        else:
            mine = blinded_blocks[(slot, theirs, None)][:40]
            is_same = whole is not None and mine == hashlib.sha256(whole).digest() + struct.pack("<Q", len(whole))
        if not is_same:
            print(f"slot {slot}: the block differs")
            wrong += 1
        counts["blocks"] += 1
        told = json.loads(get(url, f"/eth/v2/beacon/blocks/0x{theirs}", ssz=False))
        body = told["data"]["message"]["body"]
        bid = body.get("signed_execution_payload_bid", {}).get("message", {})
        commitments = len(body.get("blob_kzg_commitments", bid.get("blob_kzg_commitments", [])))
        has_columns = told["version"] not in ("deneb", "electra")
        # From Gloas on, the blobs belong to the payload, which the next block may leave out.
        # Then no columns are needed, and nor is its envelope.
        if bid:
            is_here = (slot, theirs, None) in envelopes or (slot, theirs, None) in blinded
            bids.append((slot, bid["block_hash"], bid["parent_block_hash"], is_here))
        if bid and not is_here:
            commitments = 0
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
        kept = {n: column for (s, r, n), column in columns.items() if s == slot and r == theirs}
        if blocks_only:
            continue
        if not has_columns and len(here) != commitments:
            print(f"slot {slot}: {len(here)} blobs here for {commitments} commitments")
            wrong += 1
        if has_columns and commitments and not kept:
            print(f"slot {slot}: no columns here for {commitments} commitments")
            wrong += 1
        if has_columns and commitments and kept and count is not None and len(kept) != count:
            print(f"slot {slot}: {len(kept)} columns here, not {count}")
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
            for index, column in sorted(kept.items()):
                if by_index.get(index) != column:
                    print(f"slot {slot}: column {index} differs")
                    wrong += 1
                counts["columns"] += 1
    for (slot, promised, _, is_here), (_, _, built_on, _) in zip(bids, bids[1:]):
        if built_on == promised and not is_here:
            print(f"slot {slot}: the next block builds on its payload, which isn't here")
            wrong += 1
    summary = ", ".join(f"{count} {what}" for what, count in counts.items())
    if unserved:
        summary += f", {unserved} columns that it doesn't send as SSZ"
    print(f"slots {first} to {last}: {summary}, {wrong} differences")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
