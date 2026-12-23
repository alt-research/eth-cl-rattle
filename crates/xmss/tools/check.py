#!/usr/bin/env python3
"""Checks signatures of eth-cl-rattle with the consensus specs' verifier and py-lean-pq's.

    XMSS_OUT=FILE cargo test --release -p xmss -- --ignored write_signatures
    tools/check.py FILE

It needs the Python of consensus-specs at Izar, with py-lean-pq 0.26.0. A line is `good`
or `changed`, the height, the leaf, the message, the public key and the signature. Good ones
have to be accepted by both, changed ones refused, and a good one for another message too.
"""

import sys

import py_lean_pq as lpq
from eth_consensus_specs.izar import minimal as spec

good = changed = 0
for line in open(sys.argv[1]):
    kind, height, leaf, message, pk, sig = line.split()
    message, pk, sig = bytes.fromhex(message), bytes.fromhex(pk), bytes.fromhex(sig)
    by_spec = spec.xmss_verify(spec.XMSSPubkey(pk), spec.Bytes40(message), spec.XMSSSignature(sig))
    try:
        lpq.xmss_verify(pk, message, sig)
        by_lean = True
    except lpq.LeanPqError:
        by_lean = False
    expected = kind == "good"
    assert by_spec == expected and by_lean == expected, line[:80]
    if expected:
        other = bytes([message[0] ^ 1]) + message[1:]
        assert not spec.xmss_verify(spec.XMSSPubkey(pk), spec.Bytes40(other), spec.XMSSSignature(sig))
        good += 1
    else:
        changed += 1
print(f"{good} good signatures accepted and {changed} changed ones refused, by the specs and py-lean-pq")
