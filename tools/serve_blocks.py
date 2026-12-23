#!/usr/bin/env python3
"""Serves a saved chain over the Beacon API, as much as `beacon follow` asks for:

    tools/serve_blocks.py PORT STATE DATA [--flip-signature SLOT] [--flip-envelope SLOT]

STATE is the state after the newest block, as SSZ, which is served as the final one. DATA is
the `--data-dir` of a `beacon` that saved the blocks and their payload envelopes. The newest
block is the head. Blocks come by root or slot, and envelopes by their block's root.
`--flip-signature` sends the block of a slot with a byte of its signature flipped, and
`--flip-envelope` the envelope of a slot with a bit of its payload's parent hash flipped, to see
that they are refused. It serves on 127.0.0.1 until it is stopped.
"""

import http.server
import os
import re
import sys

HEAD = 136
NAME = re.compile(r"^(\d{12})-([0-9a-f]{64})\.(block|envelope)$")


def saved(data, folder):
    """The contents of the records in a folder, by slot and root."""
    found = {}
    path = os.path.join(data, folder)
    for name in os.listdir(path):
        match = NAME.match(name)
        if match:
            with open(os.path.join(path, name), "rb") as file:
                found[(int(match.group(1)), match.group(2))] = file.read()[HEAD:]
    return found


def flipped(bytes_, at):
    changed = bytearray(bytes_)
    changed[at] ^= 1
    return bytes(changed)


def main(arguments):
    flips = {}
    while len(arguments) > 3 and arguments[-2].startswith("--flip-"):
        flips[arguments[-2]] = int(arguments[-1])
        arguments = arguments[:-2]
    if len(arguments) != 3:
        sys.exit(__doc__)
    port = int(arguments[0])
    with open(arguments[1], "rb") as file:
        state = file.read()
    blocks = saved(arguments[2], "blocks")
    envelopes = saved(arguments[2], "envelopes")
    roots = {slot: root for slot, root in blocks}
    by_root = {root: (slot, ssz) for (slot, root), ssz in blocks.items()}
    newest = max(roots)
    genesis = (
        '{"data":{"genesis_time":"%d","genesis_validators_root":"0x%s",'
        '"genesis_fork_version":"0x00000000"}}'
        % (int.from_bytes(state[0:8], "little"), state[8:40].hex())
    )

    class Answer(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def send(self, status, body, kind):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def json(self, text):
            self.send(200, text.encode(), "application/json")

        def ssz(self, body):
            self.send(200, body, "application/octet-stream")

        def missing(self):
            self.send(404, b'{"code":404,"message":"not found"}', "application/json")

        def block(self, name):
            root = name[2:] if name.startswith("0x") else roots.get(int(name)) if name.isdigit() else None
            return (root, *by_root[root]) if root in by_root else None

        def do_GET(self):
            path = self.path.split("?")[0]
            parts = path.strip("/").split("/")
            if path == "/eth/v1/beacon/genesis":
                return self.json(genesis)
            if path.startswith("/eth/v2/debug/beacon/states/"):
                return self.ssz(state)
            if path.startswith("/eth/v1/beacon/headers/"):
                name = parts[-1]
                found = self.block(f"{newest}" if name == "head" else name)
                if found is None:
                    return self.missing()
                root, slot, _ = found
                return self.json(
                    '{"data":{"root":"0x%s","canonical":true,"header":{"message":{"slot":"%d"}}}}'
                    % (root, slot)
                )
            if path.startswith("/eth/v2/beacon/blocks/"):
                found = self.block(parts[-1])
                if found is None:
                    return self.missing()
                _, slot, ssz = found
                if flips.get("--flip-signature") == slot:
                    ssz = flipped(ssz, 4 + 10)
                return self.ssz(ssz)
            if path.startswith("/eth/v1/beacon/execution_payload_envelopes/"):
                found = self.block(parts[-1])
                envelope = found and envelopes.get((found[1], found[0]))
                if envelope is None:
                    return self.missing()
                if flips.get("--flip-envelope") == found[1]:
                    # After the offset of the message and the signature, the message begins
                    # with the offset of the payload, which begins with its parent hash.
                    payload = int.from_bytes(envelope[100:104], "little")
                    envelope = flipped(envelope, 100 + payload)
                return self.ssz(envelope)
            return self.missing()

        def log_message(self, *_):
            pass

    print(f"{len(blocks)} blocks up to slot {newest}, {len(envelopes)} envelopes", flush=True)
    http.server.ThreadingHTTPServer(("127.0.0.1", port), Answer).serve_forever()


if __name__ == "__main__":
    main(sys.argv[1:])
