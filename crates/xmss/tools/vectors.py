#!/usr/bin/env python3
"""Writes the public keys and signatures that the consensus specs' own XMSS code makes.

    tools/vectors.py [SEED] > src/keys.txt

It needs the Python of consensus-specs at Izar, with py-lean-pq 0.26.0. Each line is a kind,
the tree's height, the seed, the leaf, the message, the public key, and the SHA-256 of the
signature and of the key's cache, in hexadecimal. The keys of the specs' tests are made from
their numbers; the others come from a fixed seed, so the file is always the same. All seeds
are test seeds.
"""

import hashlib
import random
import sys

import py_lean_pq as lpq
from eth_consensus_specs.utils import xmss

random.seed(int(sys.argv[1]) if len(sys.argv) > 1 else 8530)
out = []


def line(kind, height, seed, leaf, message, pk, sig, cache=b""):
    out.append(" ".join([kind, str(height), seed.hex(), str(leaf), message.hex(), pk.hex(),
                         hashlib.sha256(sig).hexdigest(), hashlib.sha256(cache).hexdigest()]))


# The specs' test keys: a number for a seed, a tree of height 10, a leaf taken modulo 1024.
for n in list(range(1, 21)) + [513, 1024, 2**31, 2**255 + 12345]:
    seed = xmss._sk_to_seed(n)
    pk = xmss.SkToPk(n)
    cache = xmss._secret_key(seed).cache_to_bytes()
    for leaf in [0, 1, 2, 511, 512, 1023, random.randrange(1024), 1024 + 5]:
        message = random.randbytes(32) + bytes(8) if leaf % 2 == 0 else random.randbytes(40)
        sig = xmss.Sign(n, leaf, message)
        assert xmss.Verify(pk, message, sig)
        line("spec", 10, seed, leaf % 1024, message, pk, sig, cache)

# Other heights, from py-lean-pq itself.
for height in [0, 1, 2, 3, 5, 9, 11, 12, 13]:
    for _ in range(3):
        seed = random.randbytes(32)
        key = lpq.XmssSecretKey.from_seed_pruned(seed, height)
        cache = key.cache_to_bytes()
        last = 2**height - 1
        for leaf in sorted({0, last, random.randrange(2**height), last // 2, min(1, last)}):
            message = random.randbytes(40)
            sig = key.sign(message, leaf)
            lpq.xmss_verify(key.public_key, message, sig)
            line("lean", height, seed, leaf, message, key.public_key, sig, cache)

# A few whole signatures, to look at.
for n in [3, 7]:
    message = random.randbytes(40)
    sig = xmss.Sign(n, 100 + n, message)
    out.append(" ".join(["whole", str(n), message.hex(), xmss.SkToPk(n).hex(), sig.hex()]))
print("\n".join(out))
