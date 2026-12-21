"""Regression tests for the suite runner and the validator report."""

import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import check_validators


class Reports(unittest.TestCase):
    def test_missing_rewards_keep_the_nodes_reason(self):
        path = "/eth/v1/beacon/rewards/attestations/2"
        for reason in ("the state is no longer kept", "the rewards aren't fixed yet"):
            body = io.BytesIO(json.dumps({"message": reason}).encode())
            error = urllib.error.HTTPError(path, 404, "Not Found", {}, body)
            with patch("urllib.request.urlopen", side_effect=error):
                with self.assertRaisesRegex(SystemExit, reason):
                    check_validators.ask("http://localhost", path, [], required=True)

    def test_missing_block_is_still_a_missed_proposal(self):
        path = "/eth/v2/beacon/blocks/12"
        error = urllib.error.HTTPError(path, 404, "Not Found", {}, io.BytesIO())
        with patch("urllib.request.urlopen", side_effect=error):
            self.assertIsNone(check_validators.ask("http://localhost", path))

    def test_suite_exit_status(self):
        script = Path(__file__).with_name("run_suites.sh")
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "conformance"
            binary.write_text('#!/bin/sh\necho "$SUMMARY"\nexit "$CODE"\n')
            binary.chmod(0o700)

            def run(summary, code=0, pattern="^ssz "):
                env = dict(os.environ, JOBS="1", SUMMARY=summary, CODE=str(code))
                return subprocess.run(
                    ["bash", script, binary, folder, f"{folder}/logs", pattern],
                    env=env, capture_output=True, text=True,
                )

            good = "all: 1 passed, 0 failed"
            self.assertEqual(run(good).returncode, 0)
            self.assertNotEqual(run(good, pattern="^no-such-suite$").returncode, 0)
            self.assertNotEqual(run(good, code=1).returncode, 0)
            self.assertNotEqual(run("interrupted").returncode, 0)
            self.assertNotEqual(run("all: 0 passed, 0 failed").returncode, 0)
            self.assertNotEqual(run("all: 1 passed, 1 failed").returncode, 0)
            self.assertNotEqual(run("all: 1 passed, 0 failed, 1 not run").returncode, 0)


if __name__ == "__main__":
    unittest.main()
