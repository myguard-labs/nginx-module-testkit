#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""CI Deep runs the scenario mutations once, on nginx, and calls no server twice.

They test the scenarios and take an hour, so a second server adds nothing. Without
this test a changed matrix could drop them, and nothing would be red.
"""

import pathlib
import re
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
CALLED = "./.github/workflows/build-test.yml"


def calls(jobs):
    """Return (server, mutation) for each server that CI Deep builds."""
    found = []
    for job in jobs.values():
        if job.get("uses") != CALLED:
            continue
        given = job.get("with", {})
        matrix = job.get("strategy", {}).get("matrix", {}).get("server")
        for server in matrix or [given.get("server")]:
            found.append((server, given.get("mutation", False)))
    return found


class Rows(unittest.TestCase):
    found = calls(
        yaml.safe_load((ROOT / ".github/workflows/ci-deep.yml").read_text())["jobs"]
    )

    def test_mutations_run_once_on_nginx(self):
        self.assertEqual([s for s, on in self.found if on], ["NGINX"])

    def test_every_pinned_server_is_built_once(self):
        pins = (ROOT / ".github/versions.env").read_text()
        self.assertEqual(
            sorted(s for s, _ in self.found),
            sorted(re.findall(r"^(\w+)_VERSION=", pins, re.MULTILINE)),
        )


if __name__ == "__main__":
    unittest.main()
