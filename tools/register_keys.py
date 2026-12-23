#!/usr/bin/env python3
"""Registers post-quantum keys for validators of a private network (EIP-8483).

    tools/register_keys.py RPC_URL KEY_FILE < LINES

Each line `register DATA` has what `validator make-registration` prints for one validator. The
account whose secret key KEY_FILE has sends it to the contract, with the contract's fee. For the
registration to count, that has to be the validator's withdrawal address. devnet/izar.yaml uses
an account of ethereum-package, whose secret keys everybody knows: this is for test networks.

It asks the contract about each one first and sends only those that it would take. It needs
Foundry's `cast`, or Docker for its image.
"""

import json
import shutil
import subprocess
import sys

CONTRACT = "0x8874C93c00294137fc7f76089058d1cdf40A8483"
IMAGE = "ghcr.io/foundry-rs/foundry:stable"
# What ethereum-package calls its networks. Others are refused.
CHAINS = {3151908}


def cast(*arguments):
    program = ["cast"]
    if not shutil.which("cast"):
        program = ["docker", "run", "--rm", "--network=host", "--entrypoint=cast", IMAGE]
    done = subprocess.run([*program, *arguments], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(done.stderr.strip()[:300])
    return done.stdout.strip()


def main():
    url, key_file = sys.argv[1:]
    with open(key_file) as file:
        key = file.read().strip()
    if int(cast("chain-id", "--rpc-url", url)) not in CHAINS:
        sys.exit("this isn't a private network of ethereum-package")
    sender = cast("wallet", "address", key)
    fee = str(int(cast("call", CONTRACT, "--rpc-url", url), 16))
    nonce = int(cast("nonce", sender, "--rpc-url", url))
    lines = [line.split()[1] for line in sys.stdin if line.startswith("register ")]
    sent = []
    for data in lines:
        validator = data[2:98]
        options = ["--from", sender, "--value", fee, "--rpc-url", url]
        try:
            cast("call", CONTRACT, "--data", data, *options)
        except RuntimeError as error:
            print("refused", validator[:16], error)
            continue
        options = ["--value", fee, "--rpc-url", url, "--private-key", key]
        hash = cast("send", CONTRACT, data, *options, "--nonce", str(nonce), "--async")
        nonce += 1
        sent.append((validator, hash))
    count = 0
    for validator, hash in sent:
        receipt = json.loads(cast("receipt", hash, "--rpc-url", url, "--json"))
        good = int(receipt["status"], 16) == 1
        count += good
        block = int(receipt["blockNumber"], 16)
        gas = int(receipt["gasUsed"], 16)
        print("registered" if good else "FAILED", validator[:16], "block", block, "gas", gas)
    print(f"{count} of {len(lines)} registered by {sender}")


if __name__ == "__main__":
    main()
