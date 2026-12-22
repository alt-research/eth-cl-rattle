#!/usr/bin/env python3
"""Checks what nodes say about the columns that they keep, and whether they have them.

    tools/check_custody.py nodes URL...
    tools/check_custody.py columns URL SLOT...
    tools/check_custody.py peers URL OUR_URL...
    tools/check_custody.py subnets URL...

`nodes` asks each node's Beacon API for its record and metadata, and prints the number of
custody groups in both, and the columns that other clients take it to keep: those of
`get_custody_groups` for the name in its record. `columns` asks a node for the columns of
blocks and says whether it has exactly those. `peers` asks a Lighthouse node at URL what it
knows of the nodes at OUR_URL..., and compares it with what their records say. `subnets` reads
`network_subnet_peer_count` from metrics and prints the smallest, median and largest count
for each kind of subnet, with the time. Only Python's own library is needed.
"""

import base64
import hashlib
import json
import sys
import time
import urllib.request

NUMBER_OF_CUSTODY_GROUPS = 128
NUMBER_OF_COLUMNS = 128

# secp256k1
P = 2**256 - 2**32 - 977


def ask(url, path):
    with urllib.request.urlopen(url.rstrip("/") + path, timeout=30) as answer:
        return json.loads(answer.read())


def keccak256(data):
    """Keccak with the padding of Ethereum, which hashlib doesn't have."""
    rounds = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    turns = [
        [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
    ]
    mask = 2**64 - 1
    rate = 136
    padded = bytearray(data) + b"\x01"
    padded += b"\x00" * (-len(padded) % rate)
    padded[-1] |= 0x80
    state = [[0] * 5 for _ in range(5)]

    def rot(value, by):
        return ((value << by) | (value >> (64 - by))) & mask if by else value

    for start in range(0, len(padded), rate):
        block = padded[start:start + rate]
        for i in range(rate // 8):
            state[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        for constant in rounds:
            c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
            state = [[state[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rot(state[x][y], turns[x][y])
            state = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            state[0][0] ^= constant
    out = b""
    for i in range(4):
        out += state[i % 5][i // 5].to_bytes(8, "little")
    return out


def rlp_items(data):
    """The items of an RLP list of byte strings."""
    def length(at, short, long):
        first = data[at]
        if first < short + 56:
            return at + 1, first - short
        size = first - short - 55
        return at + 1 + size, int.from_bytes(data[at + 1:at + 1 + size], "big")

    start, total = length(0, 0xC0, 0xF7)
    items, at = [], start
    while at < start + total:
        first = data[at]
        if first < 0x80:
            items.append(data[at:at + 1])
            at += 1
            continue
        begin, size = length(at, 0x80, 0xB7)
        items.append(data[begin:begin + size])
        at = begin + size
    return items


def record(text):
    """The pairs of a node record, from its text."""
    body = text[4:] if text.startswith("enr:") else text
    items = rlp_items(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    return {items[i].decode(): items[i + 1] for i in range(2, len(items) - 1, 2)}


def node_id(pairs):
    """keccak256 of the public key, without the byte in front."""
    short = pairs["secp256k1"]
    x = int.from_bytes(short[1:], "big")
    y = pow((x ** 3 + 7) % P, (P + 1) // 4, P)
    if y % 2 != short[0] % 2:
        y = P - y
    return keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))


def custody_groups(node, count):
    """`get_custody_groups` of the specs."""
    if count == NUMBER_OF_CUSTODY_GROUPS:
        return list(range(count))
    current, groups = int.from_bytes(node, "big"), set()
    while len(groups) < count:
        digest = hashlib.sha256(current.to_bytes(32, "little")).digest()
        groups.add(int.from_bytes(digest[:8], "little") % NUMBER_OF_CUSTODY_GROUPS)
        current = (current + 1) % 2**256
    return sorted(groups)


def columns_of(groups):
    per_group = NUMBER_OF_COLUMNS // NUMBER_OF_CUSTODY_GROUPS
    return sorted(NUMBER_OF_CUSTODY_GROUPS * i + group for group in groups for i in range(per_group))


def expected(url):
    identity = ask(url, "/eth/v1/node/identity")["data"]
    pairs = record(identity["enr"])
    cgc = int.from_bytes(pairs.get("cgc", b""), "big")
    return identity, cgc, columns_of(custody_groups(node_id(pairs), cgc))


def nodes(urls):
    for url in urls:
        identity, cgc, columns = expected(url)
        metadata = identity["metadata"]
        print(json.dumps({
            "node": url,
            "peer_id": identity["peer_id"],
            "record_cgc": cgc,
            "metadata_cgc": int(metadata.get("custody_group_count", 0)),
            "seq_number": int(metadata["seq_number"]),
            "columns": columns,
        }))


def columns(url, slots):
    _, cgc, wanted = expected(url)
    for slot in slots:
        try:
            sidecars = ask(url, "/eth/v1/debug/beacon/data_column_sidecars/%s" % slot)["data"]
        except urllib.error.HTTPError as error:
            print("slot %s: %s" % (slot, error.code))
            continue
        have = sorted(int(sidecar["index"]) for sidecar in sidecars)
        if not have:
            print("slot %s: no columns, as for a block without blobs" % slot)
            continue
        verdict = "as told" if have == wanted else "NOT as told"
        print("slot %s: %d columns, %s for %d groups" % (slot, len(have), verdict, cgc))


def peers(url, ours):
    """What the Lighthouse node at URL knows of the nodes at OURS: the groups in their
    metadata, the subnets of columns that they have joined, and the earliest slot of their
    status, beside what their own records say."""
    found = {peer["peer_id"]: peer["peer_info"] for peer in ask(url, "/lighthouse/peers")}
    for our in ours:
        identity, cgc, columns = expected(our)
        info = found.get(identity["peer_id"])
        if info is None:
            print(json.dumps({"node": our, "known": False}))
            continue
        metadata = (info.get("meta_data") or {}).get("V3", {})
        joined = sorted(int(s["DataColumn"]) for s in info.get("subnets", []) if "DataColumn" in s)
        wanted = sorted({column % NUMBER_OF_COLUMNS for column in columns})
        status = (info.get("sync_status") or {})
        status = next(iter(status.values()), {}) if isinstance(status, dict) else {}
        print(json.dumps({
            "node": our,
            "record_cgc": cgc,
            "metadata_cgc": metadata.get("custody_group_count"),
            "column_subnets": len(joined),
            "subnets_as_told": joined == wanted,
            "earliest_available_slot": (status.get("info") or {}).get("earliest_available_slot"),
            "connected": info["connection_status"]["status"],
        }))


def subnets(urls):
    for url in urls:
        with urllib.request.urlopen(url.rstrip("/") + "/metrics", timeout=30) as answer:
            text = answer.read().decode()
        counts = {}
        for line in text.splitlines():
            if line.startswith("network_subnet_peer_count{"):
                name, value = line.split("} ")
                kind = name.split('subnet="')[1].rsplit("_", 1)[0]
                counts.setdefault(kind, []).append(int(value))
        line = {"time": int(time.time()), "node": url}
        for kind, values in sorted(counts.items()):
            values.sort()
            line[kind] = [values[0], values[len(values) // 2], values[-1], sum(1 for v in values if v < 3)]
        print(json.dumps(line), flush=True)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    command, rest = sys.argv[1], sys.argv[2:]
    if command == "nodes":
        nodes(rest)
    elif command == "columns":
        columns(rest[0], rest[1:])
    elif command == "peers":
        peers(rest[0], rest[1:])
    elif command == "subnets":
        subnets(rest)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
