#!/usr/bin/env python3
"""Asks nodes what Nimbus's rules for the Beacon API ask, and says who answers as they want.

Nimbus keeps these rules in its repository (`ncli/resttest-rules.json`), for a program of its own
that runs them against a node. They don't depend on the client. This reads the same file, so that
several clients can be asked at once: a rule that only one of them breaks says more than one that
most of them break.

    tools/api_rules.py RULES ours=http://127.0.0.1:5052 lighthouse=http://127.0.0.1:5152
        [--skip TOPIC]... [--only TOPIC]... [--show NAME]... [--seconds N]

Each rule says what to ask, which status may come, which headers have to be there, and which
form the JSON has. For each node, this prints how many rules it kept and broke, then all rules
that somebody broke, with a letter for each node. With `--show`, it prints what that node
answered to those that it broke.
"""

import argparse
import http.client
import json
import sys
import time
import urllib.parse


def ask(url, rule, seconds):
    """Gives the status, the headers with small letters, and the body."""
    request = rule["request"]
    parts = urllib.parse.urlsplit(url)
    headers = dict(request.get("headers", {}))
    data = b""
    body = request.get("body")
    if body:
        kind = body["content-type"]
        headers.setdefault("Content-Type", kind)
        if kind.lower() == "application/octet-stream":
            data = bytes.fromhex(body["data"].removeprefix("0x"))
        else:
            data = body["data"].encode()
    headers["Content-Length"] = str(len(data))
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=seconds)
    try:
        method = request.get("method", "GET")
        connection.request(method, parts.path.rstrip("/") + request["url"], data, headers)
        answer = connection.getresponse()
        found = {name.lower(): value for name, value in answer.getheaders()}
        return answer.status, found, answer.read()
    finally:
        connection.close()


def listed(value):
    return value if isinstance(value, list) else [value]


def has_status(status, wanted):
    numbers = [int(number) for number in listed(wanted["value"])]
    kind = wanted["operator"]
    if kind == "equals":
        return status == numbers[0]
    if kind == "oneof":
        return status in numbers
    if kind == "insideoreq":
        return numbers[0] <= status and (len(numbers) < 2 or status <= numbers[1])
    if kind == "inside":
        return numbers[0] < status and (len(numbers) < 2 or status < numbers[1])
    raise ValueError(f"unknown: {kind}")


def has_header(headers, wanted):
    found = headers.get(wanted["key"].lower())
    kind = wanted["operator"]
    if kind == "exists":
        return found is not None
    if kind == "notexists":
        return found is None
    if found is None:
        return False
    values = [str(value) for value in listed(wanted["value"])]
    if kind == "equals":
        return found.lower() == values[0].lower()
    if kind == "oneof":
        return found.lower() in [value.lower() for value in values]
    if kind == "substr":
        return values[0] in found
    raise ValueError(f"unknown: {kind}")


def kind_of(value):
    if isinstance(value, bool):
        return "bool"
    return {dict: "object", list: "list", str: "text", int: "int", float: "float"}.get(
        type(value), "null"
    )


def difference(found, wanted, is_strict, compares, path="data"):
    """How the form of JSON differs from the wanted one, or nothing."""
    if kind_of(found) != kind_of(wanted):
        return f"{path}: {kind_of(found)} and not {kind_of(wanted)}"
    if isinstance(found, list):
        if found and not wanted:
            return f"{path}: has something"
        for place, one in enumerate(found):
            differs = difference(one, wanted[0], is_strict, compares, f"{path}[{place}]")
            if differs:
                return differs
        return None
    if isinstance(found, dict):
        for name in wanted:
            if name not in found:
                return f"{path}: no {name}"
        if is_strict and len(found) != len(wanted):
            return f"{path}: also {sorted(set(found) - set(wanted))}"
        for name, value in wanted.items():
            differs = difference(found[name], value, is_strict, compares, f"{path}.{name}")
            if differs:
                return differs
        return None
    if compares and found != wanted:
        return f"{path}: {found} and not {wanted}"
    return None


FORMS = {
    "jstructcmps": (True, False),
    "jstructcmpns": (False, False),
    "jstructcmpsav": (True, True),
    "jstructcmpnsav": (False, True),
}


def broken(rule, status, headers, body):
    """Why an answer isn't what the rule wants, or nothing."""
    wanted = rule["response"]
    if not has_status(status, wanted["status"]):
        return f"status {status} and not {wanted['status']['value']}"
    for header in wanted.get("headers", []):
        if not has_header(headers, header):
            found = headers.get(header["key"].lower())
            return f"header {header['key']}: {found} and not {header.get('value')}"
    for form in wanted.get("body", []):
        if form["operator"] == "exists":
            if not body:
                return "no body"
            continue
        try:
            found = json.loads(body)
        except ValueError:
            return "the body isn't JSON"
        for name in form.get("start", []):
            if not isinstance(found, dict) or name not in found:
                return f"no {name} in the body"
            found = found[name]
        differs = difference(found, form["value"], *FORMS[form["operator"]])
        if differs:
            return differs
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("rules")
    parser.add_argument("nodes", nargs="+", metavar="NAME=URL")
    parser.add_argument("--skip", action="append", default=[])
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--show", action="append", default=[])
    parser.add_argument("--seconds", type=float, default=60)
    options = parser.parse_args()
    nodes = [node.split("=", 1) for node in options.nodes]
    with open(options.rules, encoding="utf-8") as file:
        rules = json.load(file)
    chosen = []
    for number, rule in enumerate(rules):
        topics = listed(rule.get("topics", []))
        if any(topic in options.skip for topic in topics):
            continue
        if not options.only or any(topic in options.only for topic in topics):
            chosen.append((number, rule))
    kept = {name: 0 for name, _ in nodes}
    lines = []
    for number, rule in chosen:
        reasons = {}
        for name, url in nodes:
            begun = time.monotonic()
            try:
                status, headers, body = ask(url, rule, options.seconds)
                reason = broken(rule, status, headers, body)
            except (OSError, http.client.HTTPException) as error:
                body = b""
                reason = f"{type(error).__name__} after {time.monotonic() - begun:.0f} s"
            if reason is None:
                kept[name] += 1
            else:
                reasons[name] = (reason, body)
        if reasons:
            request = rule["request"]
            marks = "".join(name[0] if name in reasons else "." for name, _ in nodes)
            data = request.get("body", {}).get("data", "")
            line = f"{number:3} {marks} {request.get('method', 'GET')} {request['url'][:150]}"
            lines.append(line + (f" {data[:80]}" if data else ""))
            for name, (reason, body) in reasons.items():
                if name in options.show:
                    lines.append(f"      {name}: {reason}: {body[:160]!r}")
    print(f"{len(chosen)} of {len(rules)} rules")
    for name, _ in nodes:
        print(f"{name}: {kept[name]} kept, {len(chosen) - kept[name]} broken")
    print("\n".join(lines))
    return 0 if all(count == len(chosen) for count in kept.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
