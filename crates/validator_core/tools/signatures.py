#!/usr/bin/env python3
"""Writes what the consensus specs sign for a validator or a builder from Izar on.

    tools/signatures.py > src/signatures.txt

It needs the Python of consensus-specs at Izar, with py-lean-pq 0.26.0. Each line is a kind,
the number of a test key of the specs, the leaf, the object in SSZ, its signing root and the
SHA-256 of its signature, in hexadecimal but for the numbers. The objects are random, from a
fixed seed, and signed for the minimal network's Izar with a genesis validators root of the
bytes 0 to 31.
"""

import hashlib
import random

from eth_consensus_specs.debug.random_value import RandomizationMode, get_random_ssz_object
from eth_consensus_specs.izar import minimal as spec
from eth_consensus_specs.utils import xmss

rng = random.Random(8530)
version = spec.config.IZAR_FORK_VERSION
genesis_validators_root = spec.Root(bytes(range(32)))
kinds = [
    ("block", spec.BeaconBlock, spec.DOMAIN_BEACON_PROPOSER),
    ("vote", spec.AttestationData, spec.DOMAIN_BEACON_ATTESTER),
    ("payload_vote", spec.PayloadAttestationData, spec.DOMAIN_PTC_ATTESTER),
    ("preferences", spec.ProposerPreferences, spec.DOMAIN_PROPOSER_PREFERENCES),
    ("bid", spec.ExecutionPayloadBid, spec.DOMAIN_BEACON_BUILDER),
    ("envelope", spec.ExecutionPayloadEnvelope, spec.DOMAIN_BEACON_BUILDER),
]
print("# Made by tools/signatures.py, with the consensus specs' compute_signing_root and the")
print("# signer of their tests, py-lean-pq 0.26.0: kind key leaf ssz signing-root sha256-of-signature")
for kind, typ, domain_type in kinds:
    for _ in range(6):
        # A block's lists hold signatures of 2264 bytes, so one of each is enough.
        lists = 1 if kind == "block" else 3
        value = get_random_ssz_object(rng, typ, 300, lists, RandomizationMode.mode_random, False)
        key = rng.randrange(1, 40)
        leaf = rng.randrange(1024)
        domain = spec.compute_domain(domain_type, version, genesis_validators_root)
        root = spec.compute_signing_root(value, domain)
        signature = xmss.Sign(key, leaf, bytes(root))
        assert spec.xmss_verify(spec.XMSSPubkey(xmss.SkToPk(key)), root, spec.XMSSSignature(signature))
        print(kind, key, leaf, value.encode_bytes().hex(), bytes(root).hex(),
              hashlib.sha256(bytes(signature)).hexdigest())
