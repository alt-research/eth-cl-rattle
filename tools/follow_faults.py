#!/usr/bin/env python3
"""Lets `beacon follow` follow a node and use an execution client that misbehave:

    tools/follow_faults.py PROGRAM FOLDER

FOLDER has `config.yaml`, `genesis.ssz` and `blocks/*.ssz`, a chain from the genesis on
without forks, whose blocks have payloads. Both sides are played by this script. Each case
says how `follow` has to end up. It ends with 1 if one of them doesn't.
"""

import concurrent.futures
import glob
import hashlib
import http.server
import json
import re
import subprocess
import sys
import tempfile
import threading
import time



def number(data, at):
    return int.from_bytes(data[at : at + 8], "little")


class Chain:
    def __init__(self, folder):
        self.config = f"{folder}/config.yaml"
        with open(f"{folder}/genesis.ssz", "rb") as file:
            self.genesis = file.read()
        blocks = []
        for name in glob.glob(f"{folder}/blocks/*.ssz"):
            with open(name, "rb") as file:
                blocks.append(file.read())
        self.blocks = sorted(blocks, key=lambda block: number(block, 100))
        # A block's root is in the next one. Of the last one, nobody says it.
        self.roots = [after[116:148] for after in self.blocks[1:]]
        self.blocks.pop()
        self.slots = [number(block, 100) for block in self.blocks]


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def serve(answer):
    """Starts a server. `answer` gets a handler and the body of a request."""

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *arguments):
            pass

        def do_GET(self):
            answer(self, b"")

        def do_POST(self):
            answer(self, self.rfile.read(int(self.headers["Content-Length"])))

    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def send(handler, status, body, how="length"):
    handler.send_response(status)
    if how == "length":
        handler.send_header("Content-Length", str(len(body)))
    elif how == "chunked":
        handler.send_header("Transfer-Encoding", "chunked")
        pieces = [body[at : at + 1000] for at in range(0, len(body), 1000)] + [b""]
        body = b"".join(b"%x\r\n%s\r\n" % (len(piece), piece) for piece in pieces)
    elif how == "close":
        handler.send_header("Connection", "close")
        handler.close_connection = True
    elif how == "cut":
        handler.send_header("Content-Length", str(len(body)))
        body = body[: len(body) // 2]
        handler.close_connection = True
    handler.end_headers()
    handler.wfile.write(body)


class FakeNode:
    """Serves a chain. `fault` can change an answer: it gets the number of the request,
    the path and the body, and gives a status, a body and how to send it."""

    def __init__(self, chain, fault=None):
        self.chain, self.fault, self.count = chain, fault, 0
        self.server = serve(self.answer)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def find(self, path):
        chain = self.chain
        name = path.rsplit("/", 1)[1]
        if path == "/eth/v1/beacon/genesis":
            data = {
                "genesis_time": str(number(chain.genesis, 0)),
                "genesis_validators_root": "0x" + chain.genesis[8:40].hex(),
            }
            return json.dumps({"data": data}).encode()
        if path == "/eth/v1/beacon/headers/head":
            header = {"message": {"slot": str(chain.slots[-1])}}
            data = {"root": "0x" + chain.roots[-1].hex(), "header": header}
            return json.dumps({"data": data}).encode()
        if path == "/eth/v2/debug/beacon/states/genesis":
            return chain.genesis
        if path.startswith("/eth/v2/beacon/blocks/0x"):
            root = bytes.fromhex(name[2:])
            return chain.blocks[chain.roots.index(root)] if root in chain.roots else None
        if path.startswith("/eth/v2/beacon/blocks/"):
            slot = int(name)
            return chain.blocks[chain.slots.index(slot)] if slot in chain.slots else None
        return None

    def answer(self, handler, _):
        self.count += 1
        body = self.find(handler.path)
        status, how = (404, "length") if body is None else (200, "length")
        body = body or b"{}"
        if self.fault:
            status, body, how = self.fault(self.count, handler.path, body, status)
        send(handler, status, body, how)


class FakeEngine:
    """Answers calls of the Engine API. `say` gets the method and the payload's place in
    the chain, and gives a status and the last valid hash, or bytes to send as they are."""

    def __init__(self, say):
        self.say, self.hashes, self.heads = say, [], []
        self.server = serve(self.answer)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def answer(self, handler, body):
        call = json.loads(body)
        method, parameters = call["method"], call["params"]
        if "exchange" in method:
            result = ["engine_newPayloadV4"]
        else:
            if "newPayload" in method:
                name = parameters[0]["blockHash"]
                if name not in self.hashes:
                    self.hashes.append(name)
            else:
                name = parameters[0]["headBlockHash"]
                self.heads.append(self.hashes.index(name))
            said = self.say(method, self.hashes.index(name))
            if isinstance(said, bytes):
                return send(handler, 200, said)
            if isinstance(said, int):
                return send(handler, said, b"no")
            status, last_valid = said
            if last_valid is not None:
                last_valid = self.hashes[last_valid]
            result = {"status": status, "latestValidHash": last_valid, "validationError": None}
            if "forkchoice" in method:
                result = {"payloadStatus": result, "payloadId": None}
        send(handler, 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode())


def run(program, chain, node, engine, seconds, expected):
    """Runs `follow` until the output has what is expected, or for some time. Gives the
    output and whether it ended by itself."""
    with tempfile.TemporaryDirectory() as folder:
        command = [program, "follow", "--config", chain.config, "--start", "genesis"]
        command += ["--checkpoint-sync-url", node.url, "--data-dir", f"{folder}/data"]
        if engine:
            with open(f"{folder}/jwt", "w") as file:
                file.write(hashlib.sha256(b"test").hexdigest())
            command += ["--execution-endpoint", engine.url]
            command += ["--execution-jwt-secret", f"{folder}/jwt"]
        with open(f"{folder}/out", "w") as out:
            process = subprocess.Popen(command, stdout=out, stderr=out)
        text, end = "", time.monotonic() + seconds
        while time.monotonic() < end:
            code = process.poll()
            with open(f"{folder}/out") as out:
                text = out.read()
            if code is not None or re.search(expected, text):
                break
            time.sleep(0.1)
        code = process.poll()
        process.kill()
        process.wait()
        return text, code


def cases(chain):
    """The name, the node's fault, what the engine says, what the output has to have, what
    it must not have, and whether `follow` has to end by itself."""
    last = len(chain.blocks) - 1
    slot = chain.slots[-1]
    head = f"{slot} 0x{chain.roots[-1].hex()} is the head"
    third = f"/eth/v2/beacon/blocks/{chain.slots[2]}"
    third_root = "/eth/v2/beacon/blocks/0x" + chain.roots[2].hex()
    valid = lambda method, place: ("VALID", place)

    def every(count, status, how):
        def fault(request, path, body, usual):
            return (status or usual, body, how) if request % count == 0 else (usual, body, "length")
        return fault

    def sent(how):
        return lambda request, path, body, usual: (usual, body, how)

    def swap(change):
        def fault(request, path, body, usual):
            return (usual, change(body) if path in (third, third_root) else body, "length")
        return fault

    def flip(at):
        return lambda body: body[:at] + bytes([body[at] ^ 1]) + body[at + 1 :]

    yield "a good node", None, valid, head + ".*payload valid", None, False
    yield "no execution client", None, None, head + ".*payload not checked", None, False
    yield "chunked answers", sent("chunked"), valid, head, None, False
    yield "answers that end with the connection", sent("close"), valid, head, None, False
    yield "each fourth answer is cut", every(4, 0, "cut"), valid, head, None, False
    yield "each fourth answer is 503", every(4, 503, "length"), valid, head, None, False
    yield "the signature of a block is wrong", swap(flip(50)), valid, "isn't valid", head, True
    yield "a block has another state root", swap(flip(150)), valid, "another block|isn't valid", head, None
    yield "another block than asked for", swap(lambda _: chain.blocks[5]), valid, "another block", head, False
    yield "a block isn't one", swap(lambda _: b"\1" * 300), valid, "isn't of", head, False
    yield "a block is empty", swap(lambda _: b""), valid, "too short", head, False

    def foreign(request, path, body, usual):
        if path.endswith("states/genesis"):
            body = flip(20)(body)
        return usual, body, "length"
    yield "a state of another network", foreign, valid, "another network", "is the head", True

    syncing = lambda method, place: ("SYNCING", None)
    yield "the execution client syncs", None, syncing, head + ".*not checked yet", head + ".*payload valid", False

    def late(method, place):
        return ("VALID", place) if place == last else ("SYNCING", None)
    yield "it is done at the end", None, late, head + ".*payload valid", None, False

    def bad(method, place):
        return ("INVALID", 3) if place == 4 else ("VALID", place)
    yield "a payload isn't valid", None, bad, f"{chain.slots[4]} 0x.*payload is invalid", head, True

    def bad_later(method, place):
        if "newPayload" in method:
            return "SYNCING", None
        return ("INVALID", last - 3) if place > last - 3 else ("VALID", place)
    before = f"{chain.slots[last - 3]} 0x{chain.roots[last - 3].hex()} is the head"
    yield "payloads turn out not to be valid", None, bad_later, before + ".*payload valid", head, False

    count = [0]
    def moody(method, place):
        count[0] += 1
        faults = {3: 500, 5: b"not JSON", 7: b"{}", 9: 401}
        return faults.get(count[0], ("VALID", place))
    yield "an execution client with moods", None, moody, head + ".*payload valid", None, False


def check(program, chain, case):
    name, fault, say, expected, unexpected, has_to_end = case
    node = FakeNode(chain, fault)
    engine = FakeEngine(say) if say else None
    text, code = run(program, chain, node, engine, 40, expected)
    problem = ""
    if not re.search(expected, text):
        problem = "it doesn't say what it has to"
    elif unexpected and re.search(unexpected, text):
        problem = "it says what it must not"
    elif code not in (None, 1):
        problem = f"it ended with {code}"
    elif has_to_end is not None and not has_to_end and code is not None:
        problem = "it ended"
    return name, problem, text


def main():
    program, folder = sys.argv[1:]
    chain = Chain(folder)
    failures = 0
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        found = pool.map(lambda case: check(program, chain, case), list(cases(chain)))
        for name, problem, text in found:
            print(f"{'FAILED' if problem else 'ok'}: {name}{': ' + problem if problem else ''}")
            if problem:
                failures += 1
                print("    " + "\n    ".join(text.strip().splitlines()[-6:]))
    print(f"{failures} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
