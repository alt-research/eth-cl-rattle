#!/usr/bin/env python3
"""Compares consensus clients that follow the same public devnet on one machine.

    tools/side_by_side.py FOLDER sync OUT.json [NAME...]
    tools/side_by_side.py FOLDER start [NAME...]
    tools/side_by_side.py FOLDER measure SECONDS OUT.json
    tools/side_by_side.py FOLDER stop

Each client runs in Docker, without validators, over an execution client of its own. All of these
are the same program and start from copies of the same data. `sync` starts one client after the
other, each alone and with an empty folder, and says how long it takes from the checkpoint to
the head. `start` starts all at the same time with empty folders, and `measure` then says what
each one used in that time, and how late in its slot it had each block and payload.

FOLDER has:

    net/        config.yaml, genesis.ssz, bootstrap_nodes.txt, bootstrap_nodes.yaml and
                deposit_contract_block.txt, as ethPandaOps publishes them
    genesis.json, enodes.txt
    el/         the data of eth-rattle's client, stopped near the head
    settings.json   {"checkpoint": URL, "reference": URL, "images": {NAME: IMAGE, ...}}

Memory is what a client has for itself (`anon` in its cgroup), without the files that the system
keeps in memory for it. Processor time is that of all its processes.
"""

import json
import os
import shutil
import statistics
import subprocess
import sys
import threading
import time
import urllib.request

NETWORK = "side-by-side"
API = 5052
FIRST_PORT = 15000
TOPICS = ["head", "block", "execution_payload_available"]


def run(*words):
    done = subprocess.run(words, capture_output=True, text=True)
    if done.returncode != 0:
        sys.exit(f"{' '.join(words[:6])}: {done.stderr.strip()[-600:]}")
    return done.stdout.strip()


def ask(url, seconds=10):
    """The answer of a Beacon API. Some servers refuse the name that Python gives itself."""
    request = urllib.request.Request(url, headers={"User-Agent": "side-by-side/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=seconds) as answer:
            return json.load(answer)["data"]
    except (OSError, ValueError, KeyError):
        return None


def commands(name, checkpoint, nodes):
    """How each client is started: as in ethereum-package, but with its own defaults for all that
    a public network doesn't need. Nimbus gets its state with a command of its own first."""
    engine, secret = f"http://side-el-{name}:8551", "/el/jwt.hex"
    several = ",".join(nodes)
    if name.startswith("ours"):
        return [
            "beacon", "node", "--network=/net", "--data-dir=/data",
            "--trusted-setup=/trusted_setup_4096.json", f"--checkpoint-sync-url={checkpoint}",
            f"--bootnodes={several}", "--disable-upnp", "--http-address=0.0.0.0",
            f"--api-port={API}", f"--execution-endpoint={engine}",
            f"--execution-jwt-secret={secret}",
        ]
    return {
        "lighthouse": [
            "lighthouse", "beacon_node", "--testnet-dir=/net", "--datadir=/data", "--http",
            "--http-address=0.0.0.0", f"--http-port={API}", f"--execution-endpoints={engine}",
            f"--jwt-secrets={secret}", f"--checkpoint-sync-url={checkpoint}",
            f"--boot-nodes={several}",
        ],
        "teku": [
            "/opt/teku/bin/teku", "--network=/net/config.yaml", "--genesis-state=/net/genesis.ssz",
            "--data-path=/data", f"--checkpoint-sync-url={checkpoint}", f"--ee-endpoint={engine}",
            f"--ee-jwt-secret-file={secret}", f"--p2p-discovery-bootnodes={several}",
            "--rest-api-enabled=true", "--rest-api-interface=0.0.0.0", f"--rest-api-port={API}",
            "--rest-api-host-allowlist=*",
        ],
        "lodestar": [
            "node", "./packages/cli/bin/lodestar", "beacon", "--dataDir=/data",
            "--paramsFile=/net/config.yaml", "--genesisStateFile=/net/genesis.ssz",
            f"--execution.urls={engine}", f"--jwt-secret={secret}",
            f"--checkpointSyncUrl={checkpoint}", f"--bootnodes={several}", "--rest=true",
            "--rest.address=0.0.0.0", "--rest.namespace=*", f"--rest.port={API}",
        ],
        "nimbus": [
            "sh", "-c",
            "nimbus_beacon_node trustedNodeSync --data-dir=/data --network=/net --backfill=false "
            f"--trusted-node-url={checkpoint} && exec nimbus_beacon_node --non-interactive=true "
            "--network=/net --data-dir=/data --bootstrap-file=/net/bootstrap_nodes.txt --rest "
            f"--rest-address=0.0.0.0 --rest-port={API} --rest-allow-origin=* "
            f"--web3-url={engine} --jwt-secret={secret}",
        ],
        "ethlambda": [
            "ethlambda", "beacon", "--network=/net", "--data-dir=/data", "--http-address=0.0.0.0",
            f"--api-port={API}", f"--execution-endpoint={engine}",
            f"--execution-jwt-secret={secret}", f"--checkpoint-sync-url={checkpoint}",
            f"--bootnodes={several}",
        ],
    }[name]


class Clients:
    def __init__(self, folder):
        self.folder = os.path.abspath(folder)
        with open(f"{self.folder}/settings.json") as file:
            settings = json.load(file)
        self.images = settings["images"]
        self.checkpoint = settings["checkpoint"]
        self.reference = settings["reference"].rstrip("/")
        self.execution = settings.get("execution", "eth-rattle:local")
        self.nodes = self.words("net/bootstrap_nodes.txt", "enr:")
        self.enodes = [w.split("?")[0] for w in self.words("enodes.txt", "enode://")]
        self.ports = {name: FIRST_PORT + i for i, name in enumerate(self.images)}

    def words(self, file, start):
        with open(f"{self.folder}/{file}") as text:
            words = [word.strip("\",'") for word in text.read().split()]
        return [word for word in words if word.startswith(start)]

    def url(self, name):
        return f"http://127.0.0.1:{self.ports[name]}"

    def execute(self, name):
        """Starts the execution client of a consensus client, with a copy of the data."""
        data = f"{self.folder}/run/el-{name}"
        if not os.path.exists(data):
            shutil.copytree(f"{self.folder}/el", data)
            # Each needs a name of its own in the network.
            for own in ("nodekey.hex", "lock"):
                if os.path.exists(f"{data}/{own}"):
                    os.remove(f"{data}/{own}")
        run("docker", "rm", "-f", f"side-el-{name}")
        run(
            "docker", "run", "-d", "--name", f"side-el-{name}", "--network", NETWORK,
            "-u", f"{os.getuid()}:{os.getgid()}", "-v", f"{data}:/data",
            "-v", f"{self.folder}/genesis.json:/genesis.json:ro",
            "--entrypoint", "/usr/local/bin/client", self.execution, "--genesis", "/genesis.json",
            "--data", "/data", "--engine", "0.0.0.0:8551", "--rpc", "0.0.0.0:8545",
            "--hosts", f"side-el-{name}", "--listen", "0.0.0.0:30303",
            "--peers", ",".join(self.enodes),
        )

    def prepare(self, names):
        have = run("docker", "network", "ls", "--format", "{{.Name}}").split()
        if NETWORK not in have:
            run("docker", "network", "create", NETWORK)
        for name in names:
            self.execute(name)
        # They get the blocks since the copy was made, and then wait for their consensus client.
        time.sleep(20)

    def begin(self, name):
        """Starts a consensus client with an empty folder."""
        run("docker", "rm", "-f", f"side-cl-{name}")
        volume = f"side-{name}"
        subprocess.run(["docker", "volume", "rm", "-f", volume], capture_output=True)
        command = commands(name, self.checkpoint, self.nodes)
        run(
            "docker", "run", "-d", "--name", f"side-cl-{name}", "--network", NETWORK, "-u", "0",
            "-p", f"127.0.0.1:{self.ports[name]}:{API}", "-v", f"{volume}:/data",
            "-v", f"{self.folder}/net:/net:ro", "-v", f"{self.folder}/run/el-{name}:/el:ro",
            # What Teku's documents give it at least. Without it, Java takes a quarter of all.
            "-e", "JAVA_OPTS=-Xmx5g",
            "--entrypoint", command[0], self.images[name], *command[1:],
        )

    def is_there(self, name):
        """Whether a client has the block that the devnet's own node has as its head, with a
        payload that the execution client found valid."""
        status = ask(f"{self.url(name)}/eth/v1/node/syncing", 3)
        if not status or status.get("is_syncing") or status.get("is_optimistic"):
            return False
        there = ask(f"{self.reference}/eth/v1/beacon/headers/head")
        own = ask(f"{self.url(name)}/eth/v1/beacon/headers/head", 3)
        if not there or not own:
            return False
        ahead = int(there["header"]["message"]["slot"]) - int(own["header"]["message"]["slot"])
        return own["root"] == there["root"] or ahead <= 0

    def sync(self, names, limit=1200):
        found = {}
        self.prepare(names)
        for name in names:
            start = time.time()
            self.begin(name)
            answered = None
            while time.time() - start < limit:
                if answered is None and ask(f"{self.url(name)}/eth/v1/node/syncing", 3):
                    answered = time.time() - start
                if answered is not None and self.is_there(name):
                    break
                time.sleep(0.5)
            else:
                start = None
            taken = None if start is None else round(time.time() - start, 1)
            found[name] = {"seconds_to_head": taken, **self.usage(name)}
            print(name, found[name], flush=True)
            run("docker", "stop", "-t", "20", f"side-cl-{name}")
        return found

    def usage(self, name):
        which = f"side-cl-{name}"
        full = run("docker", "inspect", "-f", "{{.Id}} {{.State.Pid}} {{.State.Running}}", which)
        number, pid, running = full.split()
        if running != "true":
            return {"running": False}
        group = f"/sys/fs/cgroup/system.slice/docker-{number}.scope"
        memory = dict(line.split() for line in open(f"{group}/memory.stat"))
        processor = dict(line.split() for line in open(f"{group}/cpu.stat"))
        received = sent = 0
        with open(f"/proc/{pid}/net/dev") as file:
            for line in file:
                if ":" in line and "lo:" not in line:
                    numbers = line.split(":")[1].split()
                    received, sent = received + int(numbers[0]), sent + int(numbers[8])
        return {
            "running": True,
            "memory_mb": round(int(memory["anon"]) / 1e6, 1),
            "processor_s": round(int(processor["usage_usec"]) / 1e6, 2),
            "received_mb": round(received / 1e6, 2),
            "sent_mb": round(sent / 1e6, 2),
        }

    def disk(self, name):
        words = ["docker", "run", "--rm", "-v", f"side-{name}:/data:ro", "alpine:3.24"]
        return round(int(run(*words, "du", "-sk", "/data").split()[0]) * 1024 / 1e6, 1)

    def listen(self, name, topic, start, late):
        genesis, seconds = start
        while True:
            try:
                url = f"{self.url(name)}/eth/v1/events?topics={topic}"
                request = urllib.request.Request(url, headers={"Accept": "text/event-stream"})
                for line in urllib.request.urlopen(request, timeout=60):
                    now = time.time()
                    if line.startswith(b"data:"):
                        event = json.loads(line[5:])
                        event = event.get("data", event)
                        slot = int(event["slot"])
                        root = event.get("block") or event.get("block_root")
                        late.setdefault(slot, (round(now - genesis - seconds * slot, 3), root))
            except (OSError, ValueError, KeyError):
                time.sleep(1)

    def measure(self, length):
        names = [name for name in self.images if self.usage(name)["running"]]
        genesis = int(ask(f"{self.reference}/eth/v1/beacon/genesis")["genesis_time"])
        spec = ask(f"{self.reference}/eth/v1/config/spec")
        start = (genesis, int(spec["SECONDS_PER_SLOT"]))
        late = {name: {topic: {} for topic in TOPICS} for name in names}
        for name in names:
            for topic in TOPICS:
                work = (name, topic, start, late[name][topic])
                threading.Thread(target=self.listen, args=work, daemon=True).start()
        before = {name: self.usage(name) for name in names}
        memory = {name: [] for name in names}
        begin = time.time()
        while time.time() - begin < length:
            time.sleep(10)
            for name in names:
                memory[name].append(self.usage(name).get("memory_mb", 0))
        passed = time.time() - begin
        first = int((begin - genesis) / start[1]) + 1
        last = int((time.time() - genesis) / start[1]) - 2
        blocks = {}
        for slot in range(first, last + 1):
            header = ask(f"{self.reference}/eth/v1/beacon/headers/{slot}")
            if header:
                blocks[slot] = header[0]["root"] if isinstance(header, list) else header["root"]
        found = {"seconds": round(passed), "slots": [first, last], "blocks": len(blocks)}
        for name in names:
            after = self.usage(name)
            peers = ask(f"{self.url(name)}/eth/v1/node/peer_count") or {}
            entry = {
                "processor_percent": round(
                    100 * (after["processor_s"] - before[name]["processor_s"]) / passed, 1
                ),
                "memory_mb": statistics.median(memory[name]),
                "memory_most_mb": max(memory[name]),
                "received_kb_s": round(
                    1000 * (after["received_mb"] - before[name]["received_mb"]) / passed, 1
                ),
                "sent_kb_s": round(1000 * (after["sent_mb"] - before[name]["sent_mb"]) / passed, 1),
                "disk_mb": self.disk(name),
                "peers": peers.get("connected"),
            }
            same = 0
            for slot, root in blocks.items():
                own = ask(f"{self.url(name)}/eth/v1/beacon/headers/{root}", 5)
                same += bool(own and own.get("canonical"))
            entry["blocks_the_same"] = same
            for topic in TOPICS:
                times = [t for slot, (t, _) in late[name][topic].items() if slot in blocks]
                times = sorted(t for t in times if t < start[1])
                if times:
                    entry[topic] = {
                        "median_s": round(statistics.median(times), 3),
                        "ninth_of_ten_s": times[len(times) * 9 // 10],
                        "last_s": times[-1],
                        "count": len(times),
                    }
            found[name] = entry
            print(name, json.dumps(entry), flush=True)
        found["late"] = late
        return found


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    clients, what, rest = Clients(sys.argv[1]), sys.argv[2], sys.argv[3:]
    if what == "sync" and rest:
        found = clients.sync(rest[1:] or list(clients.images))
        with open(rest[0], "w") as file:
            json.dump(found, file, indent=1)
    elif what == "start":
        names = rest or list(clients.images)
        clients.prepare(names)
        for name in names:
            clients.begin(name)
    elif what == "measure" and len(rest) == 2:
        found = clients.measure(int(rest[0]))
        with open(rest[1], "w") as file:
            json.dump(found, file, indent=1)
    elif what == "stop":
        for name in clients.images:
            run("docker", "rm", "-f", f"side-cl-{name}", f"side-el-{name}")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
