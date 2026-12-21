#!/usr/bin/env python3
"""Takes calls of engine_newPayload out of the execution specs' fixtures.

    tools/engine_fixtures.py FOLDER > payloads.jsonl

FOLDER is `fixtures/blockchain_tests_engine` of `fixtures_hegota-devnet.tar.gz`, from
the release tests-hegota-devnet@v0.1.0 of https://github.com/ethereum/execution-specs. Of each fork it takes some 150
files, and the first three calls of each test in them that are meant to be valid.
Each line has a call's network, version and parameters. See docs/TESTS.md.
"""
import json
import os
import sys

FORKS = ["paris", "shanghai", "cancun", "prague", "osaka", "amsterdam", "bogota"]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    for fork in FORKS:
        files = []
        for root, _, names in os.walk(os.path.join(sys.argv[1], "for_" + fork)):
            files += [os.path.join(root, name) for name in names if name.endswith(".json")]
        files.sort()
        for path in files[:: max(1, len(files) // 150)]:
            with open(path, encoding="utf-8") as file:
                tests = json.load(file)
            for test in tests.values():
                for call in test.get("engineNewPayloads", [])[:3]:
                    if "validationError" in call or "errorCode" in call:
                        continue
                    line = {"network": test["network"], "version": call["newPayloadVersion"], "params": call["params"]}
                    print(json.dumps(line))


if __name__ == "__main__":
    main()
