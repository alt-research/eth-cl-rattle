#!/usr/bin/env python3
"""Writes keys that OpenSSL derives, to compare ours with.

    tools/oracle.py COUNT > FILE

Each line is a function, its numbers, the password, the salt and the result, in
hexadecimal. The inputs come from a fixed seed, so the file is always the same. It needs
only Python's standard library, whose hashlib and hmac use OpenSSL.
"""

import hashlib
import hmac
import random
import sys

rng = random.Random(2335)


def some(most):
    return rng.randbytes(rng.randrange(most + 1))


def hexed(data):
    return data.hex() or "-"


for _ in range(int(sys.argv[1])):
    password, salt = some(150), some(150)
    size = rng.randrange(1, 200)
    print("hmac", 0, 0, 0, hexed(password), hexed(salt), hmac.digest(password, salt, "sha256").hex())
    rounds = rng.randrange(1, 300)
    out = hashlib.pbkdf2_hmac("sha256", password, salt, rounds, size)
    print("pbkdf2", rounds, 0, 0, hexed(password), hexed(salt), out.hex())
    n, r, p = 1 << rng.randrange(1, 11), rng.randrange(1, 10), rng.randrange(1, 5)
    out = hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=1 << 28, dklen=size)
    print("scrypt", n, r, p, hexed(password), hexed(salt), out.hex())
