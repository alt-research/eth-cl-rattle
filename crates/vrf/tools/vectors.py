#!/usr/bin/env python3
"""Writes secrets and nodes of VRF trees that the consensus specs' own functions make.

    tools/vectors.py > src/vrf.txt

It needs the Python of consensus-specs at Izar. Each line is `secret SEED SLOT SECRET`, or
`node SEED HEIGHT INDEX NODE`, in hexadecimal but for the numbers. The seeds are test seeds,
from a fixed seed, so the file is always the same.
"""

import random

from eth_consensus_specs.izar import minimal as spec

rng = random.Random(8530)
seeds = [bytes([1] * 32), bytes(range(32))] + [rng.randbytes(32) for _ in range(3)]
print("# Made by tools/vectors.py, with the consensus specs' compute_vrf_secret and")
print("# compute_vrf_node, from test seeds.")
for seed in seeds:
    key = spec.Bytes32(seed)
    slots = [0, 1, 2, 1023, 1024, 1025, 2047, 2048, 2**20 + 5, 2**31, 2**32 - 1]
    for slot in slots + [rng.randrange(2**32) for _ in range(4)]:
        value = spec.compute_vrf_secret(key, spec.Uint64(slot))
        print("secret", seed.hex(), slot, bytes(value).hex())
    for height in list(range(0, 11)) + [12]:
        top = 2 ** (32 - height)
        indices = {0, 1, top - 1, rng.randrange(top)} if height <= 10 else {0}
        for index in sorted(indices):
            value = spec.compute_vrf_node(key, spec.Uint64(height), spec.Uint64(index))
            print("node", seed.hex(), height, index, bytes(value).hex())
