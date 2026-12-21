#!/usr/bin/env python3
"""Compares the answers of `beacon_api` with those of a running node.

    compare_api.py record URL CONFIG FOLDER
    compare_api.py compare URL FOLDER [EVENTS]
    compare_api.py schemas URL FOLDER BEACON_APIS

`record` takes blocks, payload envelopes and some states of a node, and what the node
answers to many requests, all within one epoch. CONFIG is the network's `config.yaml`.
The example `folder` then serves FOLDER, and URL is its address for the rest.

`compare` wants the same answers: JSON as values, and SSZ byte for byte. EVENTS is a
file with the node's own events, as `curl -N` has them.

`schemas` checks the answers against a checkout of ethereum/beacon-APIs. It needs
Python's `jsonschema` and `yaml`.
"""

import concurrent.futures
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request

JSON, SSZ = "application/json", "application/octet-stream"
UNKNOWN = "0x" + "77" * 32



def is_other_status(path, theirs, ours):
    """Whether an answer may have another status than Lighthouse's."""
    # No header is an empty list here, as beacon-APIs has it.
    if path.startswith("/eth/v1/beacon/headers?"):
        return (theirs, ours) == (404, 200)
    # Lighthouse says that no request has this path.
    return path in ("/", "/eth/v1/nothing") and (theirs, ours) == (400, 404)


def quote_numbers(answer):
    """Lighthouse writes these numbers without quotes, unlike the specification and
    unlike all its other numbers."""
    data = answer["data"]
    if isinstance(data, dict) and "ptc_window" in data:
        data["ptc_window"] = [[str(i) for i in one] for one in data["ptc_window"]]


def get(url, accept=JSON):
    request = urllib.request.Request(url, headers={"Accept": accept} if accept else {})
    try:
        answer = urllib.request.urlopen(request, timeout=60)
    except urllib.error.HTTPError as error:
        answer = error
    with answer:
        return answer.status, dict((k.lower(), v) for k, v in answer.headers.items()), answer.read()


def fetch(url, path, accept=JSON):
    status, _, body = get(url + path, accept)
    if status != 200:
        raise SystemExit(f"{path}: status {status}")
    return json.loads(body)["data"] if accept == JSON else body


def save(folder, name, body):
    path = os.path.join(folder, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as file:
        file.write(body)


def in_parallel(work, items):
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return list(pool.map(work, items))


# Recording


def record(url, config, folder):
    os.makedirs(folder)
    shutil.copy(config, os.path.join(folder, "config.yaml"))
    settings = fetch(url, "/eth/v1/config/spec")
    epoch_length = int(settings["SLOTS_PER_EPOCH"])
    seconds = int(settings["SECONDS_PER_SLOT"])
    genesis = int(fetch(url, "/eth/v1/beacon/genesis")["genesis_time"])
    gloas = int(settings.get("GLOAS_FORK_EPOCH", 2**64 - 1)) * epoch_length

    # All that has to do with the head is taken in the last quarter of a slot, when its
    # payload is there. It is done again if the head changes meanwhile.
    while True:
        while not 0.7 < (time.time() - genesis) / seconds % 1 < 0.8:
            time.sleep(0.05)
        head = fetch(url, "/eth/v1/beacon/headers/head")
        checkpoints = fetch(url, "/eth/v1/beacon/states/head/finality_checkpoints")
        moving = [
            (path, accept)
            for name in ("head", "finalized", "justified")
            for path, accept in about(name)
        ]
        moving += [("/eth/v1/beacon/headers", JSON), ("/eth/v1/node/syncing", JSON)]
        answers = in_parallel(lambda one: (*one, *get(url + one[0], one[1])), moving)
        updates = [
            (name, get(f"{url}/eth/v1/beacon/light_client/{name}", accept), accept)
            for name in ("finality_update", "optimistic_update")
            for accept in (SSZ, JSON)
        ]
        if fetch(url, "/eth/v1/beacon/headers/head")["root"] == head["root"]:
            break
    for name, (status, _, body), accept in updates:
        if status == 200:
            save(folder, f"{name}.{'ssz' if accept == SSZ else 'json'}", body)
    save(folder, "identity.json", get(url + "/eth/v1/node/identity")[2])

    last = int(head["header"]["message"]["slot"])
    final = int(checkpoints["finalized"]["epoch"]) * epoch_length
    justified = int(checkpoints["current_justified"]["epoch"]) * epoch_length
    blocks = {}

    def fetch_block(slot):
        status, _, body = get(f"{url}/eth/v2/beacon/blocks/{slot}", SSZ)
        if status == 200:
            save(folder, f"blocks/{slot}.ssz", body)
            blocks[slot] = fetch(url, f"/eth/v1/beacon/headers/{slot}")["root"]
            status, _, body = get(
                f"{url}/eth/v1/beacon/execution_payload_envelopes/{slot}", SSZ
            )
            if status == 200:
                save(folder, f"envelopes/{slot}.ssz", body)

    in_parallel(fetch_block, range(last + 1))
    some = {0, 1, gloas - 1, gloas, gloas + 1, final, final + 1, justified, last}
    some = sorted(slot for slot in some if 0 <= slot <= last)
    roots = {}

    def fetch_state(slot):
        status, _, body = get(f"{url}/eth/v2/debug/beacon/states/{slot}", SSZ)
        # Some nodes don't keep the states of slots that are final.
        if status == 200:
            save(folder, f"states/{slot}.ssz", body)
            roots[slot] = fetch(url, f"/eth/v1/beacon/states/{slot}/root")["root"]

    in_parallel(fetch_state, some)
    some = sorted(roots)

    paths = [
        ("/eth/v1/config/spec", JSON),
        ("/eth/v1/beacon/genesis", JSON),
        ("/eth/v1/node/identity", JSON),
        ("/eth/v1/node/health", JSON),
        ("/eth/v1/node/health", None),
    ]
    paths += about("genesis")
    for slot in range(last + 1):
        paths += about_block(slot) + [(f"/eth/v1/beacon/headers?slot={slot}", JSON)]
    for slot in some:
        paths += about_state(slot) + about_state(roots[slot])
        if slot in blocks:
            paths += about_block(blocks[slot])
        # The head can get a child at any time.
        if slot in blocks and slot != last:
            paths += [(f"/eth/v1/beacon/headers?parent_root={blocks[slot]}", JSON)]
    # Requests that are wrong, or ask for what isn't there.
    for bad in ("abc", "0x12", "-1", "99999999", UNKNOWN):
        paths += about(bad)
    for bad in ("slot=abc", "slot=99999999", "parent_root=0x12", f"parent_root={UNKNOWN}"):
        paths += [(f"/eth/v1/beacon/headers?{bad}", JSON)]
    paths += [
        ("/eth/v1/events", None),
        ("/eth/v1/events?topics=weather", None),
        ("/eth/v1/nothing", JSON),
        ("/", JSON),
    ]
    answers += in_parallel(lambda one: (*one, *get(url + one[0], one[1])), paths)
    listing = []
    for i, (path, accept, status, headers, body) in enumerate(answers):
        save(folder, f"answers/{i}", body)
        listing.append(
            {
                "path": path,
                "accept": accept,
                "status": status,
                "type": headers.get("content-type", ""),
                "version": headers.get("eth-consensus-version"),
            }
        )
    save(folder, "answers.json", json.dumps(listing, indent=1).encode())
    print(f"{len(blocks)} blocks up to slot {last}, {len(some)} states, {len(answers)} answers")
    print("finalized slot", final, "justified slot", justified, "Gloas from", gloas)


def about_block(name):
    paths = [(f"/eth/v1/beacon/headers/{name}", JSON)]
    for accept in (JSON, SSZ):
        paths.append((f"/eth/v2/beacon/blocks/{name}", accept))
        paths.append((f"/eth/v1/beacon/execution_payload_envelopes/{name}", accept))
    return paths


def about_state(name):
    paths = [(f"/eth/v1/beacon/states/{name}/finality_checkpoints", JSON)]
    for accept in (JSON, SSZ):
        paths.append((f"/eth/v2/debug/beacon/states/{name}", accept))
    return paths


def about(name):
    # Only states have this name.
    return about_state(name) + ([] if name == "justified" else about_block(name))


# Comparing


def difference(theirs, ours, at=""):
    """The first place where two JSON values differ, or None."""
    if isinstance(theirs, dict) and isinstance(ours, dict):
        if theirs.keys() != ours.keys():
            return f"{at}: names {sorted(theirs.keys() ^ ours.keys())} are only in one"
        parts = [(f"{at}.{name}", theirs[name], ours[name]) for name in theirs]
    elif isinstance(theirs, list) and isinstance(ours, list):
        if len(theirs) != len(ours):
            return f"{at}: {len(theirs)} items, and {len(ours)} here"
        parts = [(f"{at}[{i}]", a, b) for i, (a, b) in enumerate(zip(theirs, ours))]
    else:
        same = type(theirs) is type(ours) and theirs == ours
        return None if same else f"{at}: {json.dumps(theirs)[:90]}, and {json.dumps(ours)[:90]} here"
    for name, a, b in parts:
        # Most parts are equal, and this finds that out faster.
        if a != b or type(a) is not type(b):
            found = difference(a, b, name)
            if found:
                return found
    return None


def compare_settings(theirs, ours):
    """What both have has to be equal, but for the case of an address."""
    wrong = []
    for name in sorted(theirs.keys() & ours.keys()):
        a, b = theirs[name], ours[name]
        if name == "DEPOSIT_CONTRACT_ADDRESS":
            a, b = a.lower(), b.lower()
        if a != b:
            wrong.append(f"{name}: {a!r}, and {b!r} here")
    print("settings in both:", len(theirs.keys() & ours.keys()))
    print("  only there:", *sorted(theirs.keys() - ours.keys()))
    print("  only here:", *sorted(ours.keys() - theirs.keys()))
    return wrong


def compare(url, folder, events):
    with open(os.path.join(folder, "answers.json")) as file:
        listing = json.load(file)
    counts = {}

    def check(numbered):
        i, one = numbered
        path = one["path"]
        with open(os.path.join(folder, f"answers/{i}"), "rb") as file:
            theirs = file.read()
        status, headers, ours = get(url + path, one["accept"])
        if status != one["status"]:
            if is_other_status(path, one["status"], status):
                return "other status, as expected", None
            return "wrong", f"{path} ({one['accept']}): status {one['status']}, and {status} here"
        if status != 200:
            answer = json.loads(ours)
            is_right = answer["code"] == status and isinstance(answer["message"], str)
            return f"status {status}", None if is_right else f"{path}: {answer}"
        version = headers.get("eth-consensus-version")
        if version != one["version"]:
            return "wrong", f"{path}: version {one['version']}, and {version} here"
        if one["type"].split(";")[0] != headers.get("content-type", "").split(";")[0]:
            return "wrong", f"{path}: type {one['type']}, and {headers.get('content-type')} here"
        if one["accept"] == SSZ:
            return "SSZ", None if theirs == ours else f"{path}: other SSZ"
        if not theirs and not ours:
            return "empty", None
        theirs, ours = json.loads(theirs), json.loads(ours)
        if path == "/eth/v1/config/spec":
            wrong = compare_settings(theirs["data"], ours["data"])
            return "JSON", "\n".join(wrong) or None
        quote_numbers(theirs)
        found = difference(theirs, ours)
        return "JSON", found and f"{path}{found}"

    wrong = []
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        told = pool.submit(compare_events, url, folder, events)
        for kind, error in pool.map(check, enumerate(listing)):
            counts[kind] = counts.get(kind, 0) + 1
            if error:
                wrong.append(error)
        lines, more = told.result()
    wrong += more
    print(*(f"{kind}: {count}" for kind, count in sorted(counts.items())), sep="\n")
    print(*lines, sep="\n")
    return wrong


TOPICS = (
    "block",
    "block_gossip",
    "execution_payload",
    "execution_payload_gossip",
    "execution_payload_available",
)
OTHER_TOPICS = (
    "head head_v2 attestation single_attestation voluntary_exit bls_to_execution_change "
    "proposer_slashing attester_slashing finalized_checkpoint chain_reorg "
    "contribution_and_proof light_client_finality_update light_client_optimistic_update "
    "payload_attributes data_column_sidecar execution_payload_bid "
    "payload_attestation_message fast_confirmation proposer_preferences"
).split()


def parse_events(lines):
    topic = None
    for line in lines:
        name, _, value = line.rstrip("\r\n").partition(":")
        if name == "event":
            topic = value.strip()
        elif name == "data":
            yield topic, json.loads(value)


def our_events(url):
    """All events of one round through the blocks, which ends with the samples."""
    request = f"{url}/eth/v1/events?topics={','.join(TOPICS)}&topics={','.join(OTHER_TOPICS)}"
    found, ends = [], 0
    with urllib.request.urlopen(request, timeout=60) as stream:
        for topic, data in parse_events(line.decode() for line in stream):
            found.append((topic, data))
            # The samples begin with this one.
            ends += topic == "head"
            if ends == 2:
                return found


def compare_events(url, folder, events):
    ours = our_events(url)
    wrong, lines = [], []
    for name in ("finality_update", "optimistic_update"):
        path = os.path.join(folder, f"{name}.json")
        if os.path.exists(path):
            with open(path) as file:
                theirs = json.load(file)
            sent = [data for topic, data in ours if topic == f"light_client_{name}"]
            found = difference(theirs, sent[0]) if sent else ": no event"
            lines.append(f"light client {name}: compared")
            if found:
                wrong.append(f"{name}{found}")
    if not events:
        return lines, wrong
    with open(events) as file:
        # The last lines may be cut off.
        text = file.read().rpartition("\n\n")[0]
    theirs = list(parse_events(text.splitlines()))
    shapes = {}
    for topic, data in theirs:
        shapes.setdefault(topic, set()).add(shape(data))
    for topic in TOPICS:
        a = {int(data["slot"]): data for name, data in theirs if name == topic}
        b = {int(data["slot"]): data for name, data in ours if name == topic}
        both = a.keys() & b.keys()
        lines.append(f"events {topic}: {len(both)} slots compared")
        for slot in sorted(both):
            found = difference(a[slot], b[slot])
            if found:
                wrong.append(f"event {topic} at slot {slot}{found}")
        if not both:
            wrong.append(f"no event {topic} in both")
        missing = {slot for slot in range(min(a, default=0), max(b, default=0) + 1)}
        missing = {slot for slot in missing if (slot in a) != (slot in b)}
        if missing:
            wrong.append(f"events {topic} only in one: {sorted(missing)}")
    for topic in OTHER_TOPICS:
        sent = {shape(data) for name, data in ours if name == topic}
        if topic in shapes and topic != "payload_attributes":
            lines.append(f"events {topic}: same shape")
            if not sent <= shapes[topic]:
                wrong.append(f"event {topic}: {shapes[topic]}, and {sent} here")
    return lines, wrong


def shape(value):
    """The names and kinds in a JSON value."""
    if isinstance(value, dict):
        return "{" + ",".join(f"{name}:{shape(value[name])}" for name in sorted(value)) + "}"
    if isinstance(value, list):
        return "[" + "|".join(sorted({shape(item) for item in value})) + "]"
    if isinstance(value, str):
        return "hex" if value.startswith("0x") else "number" if value.isdigit() else "text"
    return type(value).__name__


# Schemas


class Schemas:
    def __init__(self, folder):
        import jsonschema
        import yaml

        self.folder = os.path.abspath(folder)
        self.yaml, self.jsonschema = yaml, jsonschema
        self.files = {}
        self.root = f"file://{self.folder}/beacon-node-oapi.yaml"
        self.paths = self.load(self.root)["paths"]

    def load(self, address):
        if address not in self.files:
            loader = getattr(self.yaml, "CSafeLoader", self.yaml.SafeLoader)
            with open(address.removeprefix("file://"), "rb") as file:
                self.files[address] = self.yaml.load(file, loader)
        return self.files[address]

    def follow(self, base, value):
        """Follows `$ref`s, and returns the address that the next ones start from."""
        from urllib.parse import urljoin

        while isinstance(value, dict) and "$ref" in value:
            base, _, place = urljoin(base, value["$ref"]).partition("#")
            value = self.load(base)
            for name in place.split("/")[1:]:
                value = value[name.replace("~1", "/").replace("~0", "~")]
        return base, value

    def answer(self, path, status):
        """What the specification says of an answer, by the pattern of its path."""
        parts = path.partition("?")[0].split("/")
        for pattern, value in self.paths.items():
            names = pattern.split("/")
            if len(names) == len(parts) and all(
                a == b or a.startswith("{") for a, b in zip(names, parts)
            ):
                base, value = self.follow(self.root, value)
                found = value["get"]["responses"].get(str(status))
                return self.follow(base, found) if found else (base, None)
        return None, None

    def check(self, base, schema, value):
        resolver = self.jsonschema.RefResolver(base, schema, handlers={"file": self.load})
        validator = self.jsonschema.Draft202012Validator(schema, resolver=resolver)
        for error in validator.iter_errors(value):
            place = ".".join(str(part) for part in error.absolute_path)
            return f"{place}: {error.message[:200]}"
        return self.unknown(base, schema, value, "")

    def members(self, base, schema):
        """The members of an object, by name, and what the items of a list are."""
        base, schema = self.follow(base, schema)
        names = {name: (base, part) for name, part in schema.get("properties", {}).items()}
        items = (base, schema["items"]) if "items" in schema else None
        is_open = "additionalProperties" in schema
        for kind in ("allOf", "anyOf", "oneOf"):
            for part in schema.get(kind, []):
                more, other, open_too = self.members(base, part)
                names.update(more)
                items, is_open = items or other, is_open or open_too
        return names, items, is_open

    def unknown(self, base, schema, value, at):
        """A member that the schema doesn't have, or None."""
        if not isinstance(value, (dict, list)):
            return None
        names, items, is_open = self.members(base, schema)
        if isinstance(value, dict):
            for name, part in value.items():
                if name in names:
                    found = self.unknown(*names[name], part, f"{at}.{name}")
                    if found:
                        return found
                elif names and not is_open:
                    return f"{at}.{name}: the schema doesn't have this"
        elif items:
            for i, part in enumerate(value):
                if not isinstance(part, (dict, list)):
                    break
                found = self.unknown(*items, part, f"{at}[{i}]")
                if found:
                    return found
        return None

    def with_fork(self, base, schema, version):
        """The schema with only one fork's data, where it allows those of all forks."""
        data = schema.get("properties", {}).get("data", {})
        if version is None or "anyOf" not in data:
            return schema
        # A fork without its own schema has that of the fork before.
        for fork in {"fulu": ("Fulu", "Electra")}.get(version, (version.capitalize(),)):
            for part in data["anyOf"]:
                if f"/{fork}." in part["$ref"]:
                    return {
                        **schema,
                        "properties": {**schema["properties"], "data": part},
                    }
        raise SystemExit(f"no schema for {version}")

    def event_shapes(self):
        base, value = self.follow(self.root, self.paths["/eth/v1/events"])
        content = value["get"]["responses"]["200"]["content"]["text/event-stream"]
        found = {}
        for example in content["examples"].values():
            for topic, data in parse_events(example["value"].splitlines()):
                found[topic] = data
        return found


def check_schemas(url, folder, checkout):
    schemas = Schemas(checkout)
    with open(os.path.join(folder, "answers.json")) as file:
        listing = json.load(file)
    # One answer for each kind of request, status, form and fork.
    chosen = {}
    for one in listing + [
        {"path": "/eth/v1/node/version", "accept": JSON, "version": None},
        {"path": "/eth/v2/beacon/blocks/head", "accept": "image/png", "version": None},
        {"path": "/eth/v2/debug/beacon/states/head", "accept": "text/html", "version": None},
        {"path": "/eth/v1/beacon/execution_payload_envelopes/head", "accept": "a/b", "version": None},
    ]:
        kind = [part for part in one["path"].split("/") if not part[:1].isdigit()]
        key = "/".join(kind), one["accept"], one["version"], one.get("status")
        chosen.setdefault(key, one)
    wrong, counts = [], {}
    for one in chosen.values():
        path = one["path"]
        status, headers, body = get(url + path, one["accept"])
        base, answer = schemas.answer(path, status)
        if base is None:
            continue
        if answer is None:
            wrong.append(f"{path}: the specification has no status {status}")
            continue
        media = headers.get("content-type", "").split(";")[0]
        for name, header in (answer.get("headers") or {}).items():
            value = headers.get(name.lower())
            _, header = schemas.follow(base, header)
            if value is None:
                wrong.append(f"{path}: no header {name}")
            elif value not in header["schema"].get("enum", [value]):
                wrong.append(f"{path}: {name} is {value}")
        content = answer.get("content")
        if not content:
            if body:
                wrong.append(f"{path}: a body, where the specification has none")
        elif media not in content:
            wrong.append(f"{path}: type {media}")
        elif media == JSON:
            value = json.loads(body)
            schema = schemas.with_fork(base, content[media]["schema"], value.get("version"))
            found = schemas.check(base, schema, value)
            if found:
                wrong.append(f"{path} ({status}): {found}")
        counts[status] = counts.get(status, 0) + 1
    print("answers checked, by status:", counts)
    examples = schemas.event_shapes()
    sent = {}
    for topic, data in our_events(url):
        sent.setdefault(topic, []).append(data)
    print("topics with an example:", len(examples), "and here:", len(sent))
    for topic, example in examples.items():
        if topic not in sent:
            wrong.append(f"no event {topic} here")
        elif topic != "payload_attributes":
            found = [shape(data) for data in sent[topic]]
            if shape(example) not in found:
                wrong.append(f"event {topic}: {shape(example)}, and {found[0]} here")
    return wrong


def main():
    arguments = sys.argv[1:]
    command, count = arguments[:1], len(arguments)
    if command == ["record"] and count == 4:
        return record(arguments[1].rstrip("/"), *arguments[2:])
    if command == ["compare"] and count in (3, 4):
        events = arguments[3] if count == 4 else None
        wrong = compare(arguments[1].rstrip("/"), arguments[2], events)
    elif command == ["schemas"] and count == 4:
        wrong = check_schemas(arguments[1].rstrip("/"), *arguments[2:])
    else:
        raise SystemExit(__doc__)
    for error in wrong[:40]:
        print("WRONG", error)
    print(len(wrong), "differences")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
