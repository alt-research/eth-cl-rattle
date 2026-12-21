#!/usr/bin/env python3
"""Writes src/nfkd_tables.rs from the Unicode Character Database.

    tools/nfkd_tables.py UnicodeData.txt > src/nfkd_tables.rs

The file is https://www.unicode.org/Public/17.0.0/ucd/UnicodeData.txt. Unicode never
changes how an assigned character decomposes, so a later version only adds some.
"""

import hashlib
import sys

VERSION = "17.0.0"
SHA256 = "2e1efc1dcb59c575eedf5ccae60f95229f706ee6d031835247d843c11d96470c"
CODE_BITS = 18


def main():
    data = open(sys.argv[1], "rb").read()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit(f"this isn't UnicodeData.txt of Unicode {VERSION}")
    steps, classes = {}, {}
    for line in data.decode().splitlines():
        fields = line.split(";")
        code = int(fields[0], 16)
        if fields[3] != "0":
            classes[code] = int(fields[3])
        if fields[5]:
            # A tag like <compat> comes first where it isn't a canonical one.
            parts = [part for part in fields[5].split() if not part.startswith("<")]
            steps[code] = [int(part, 16) for part in parts]

    def expand(code):
        if code not in steps:
            return [code]
        return [last for part in steps[code] for last in expand(part)]

    rows, pool = [], []
    for code in sorted(steps):
        rows.append(code | len(pool) << CODE_BITS)
        pool.extend(expand(code))
    # The end of the last one.
    rows.append((1 << CODE_BITS) - 1 | len(pool) << CODE_BITS)
    assert max(steps) < (1 << CODE_BITS) - 1 and max(rows) < 1 << 32

    runs = []
    for code in sorted(classes):
        if runs and runs[-1][1] == code - 1 and runs[-1][2] == classes[code]:
            runs[-1][1] = code
        else:
            runs.append([code, code, classes[code]])

    print("// How characters decompose (NFKD), and which marks come first after a letter.")
    print(f"// Written by tools/nfkd_tables.py from UnicodeData.txt of Unicode {VERSION}.")
    print("//")
    print("// Copyright 1991-2025 Unicode, Inc. Unicode License v3, see LICENSE-UNICODE.")
    print()
    print(f"/// The lower {CODE_BITS} bits are a character that decomposes, in ascending order. The upper")
    print("/// ones are where its parts start in `PARTS`, which end where the next one's start.")
    put("ROWS", "u32", [f"{row:#x}" for row in rows])
    print()
    put("PARTS", "u32", [f"{part:#x}" for part in pool])
    print()
    print("/// The first and the last of some marks, and their combining class.")
    put("MARKS", "(u32, u32, u8)", [f"({a:#x}, {b:#x}, {c})" for a, b, c in runs])


def put(name, kind, items):
    print("#[rustfmt::skip]")
    print(f"pub const {name}: &[{kind}] = &[")
    line = "   "
    for item in items:
        if len(line) + len(item) + 2 > 100:
            print(line)
            line = "   "
        line += f" {item},"
    print(line)
    print("];")


main()
