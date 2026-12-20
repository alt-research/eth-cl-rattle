#!/usr/bin/env python3
"""Starts playbooks of Assertoor beside those that are running already.

    tools/start_playbook.py ASSERTOOR PLAYBOOK...

ASSERTOOR is its address, such as http://127.0.0.1:32972, and each PLAYBOOK a YAML file or
its address. Requests for withdrawals and consolidations get more gas than the 400,000 that
they have by default, since they take up to 700,000 in Gloas.
"""
import json
import re
import sys
import urllib.request

GAS = 2_000_000
TASKS = ("generate_withdrawal_requests", "generate_consolidations")


def read(playbook):
    if not playbook.startswith("http"):
        with open(playbook, encoding="utf-8") as file:
            return file.read()
    with urllib.request.urlopen(playbook, timeout=60) as answer:
        return answer.read().decode()


def send(url, body, kind):
    request = urllib.request.Request(url, body.encode(), {"content-type": kind})
    with urllib.request.urlopen(request, timeout=60) as answer:
        return json.load(answer)["data"]


def with_gas(text):
    """The playbook with a gas limit in the settings of each task that sends such requests."""
    lines, wanted = [], False
    for line in text.split("\n"):
        lines.append(line)
        name = re.match(r"\s*(?:- )?name: (\w+)\s*$", line)
        settings = re.match(r"(\s+)config:\s*$", line)
        if name:
            wanted = name.group(1) in TASKS
        elif settings and wanted:
            lines.append(f"{settings.group(1)}  txGasLimit: {GAS}")
            wanted = False
    return "\n".join(lines)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    api = sys.argv[1].rstrip("/") + "/api/v1"
    for playbook in sys.argv[2:]:
        text = with_gas(read(playbook))
        text = re.sub(r"(?m)^id: .*$", lambda found: found.group(0).strip('"') + "-with-gas", text, count=1)
        test = send(f"{api}/tests/register", text, "application/yaml")["test_id"]
        run = send(f"{api}/test_runs/schedule", json.dumps({"test_id": test, "skip_queue": True}), "application/json")
        print(f"{test} is run {run['run_id']}, with more gas in {text.count('txGasLimit: ' + str(GAS))} places")


if __name__ == "__main__":
    main()
