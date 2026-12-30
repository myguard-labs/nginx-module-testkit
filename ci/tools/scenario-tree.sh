#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/scenario-tree.sh FLAVOR VERSION [mutation] -- the scenarios against the
# server that build-server.sh made, and proof that they can fail.
#
#   (default)   every scenario, then conn-delta again with one wrong expectation
#   mutation    the mutate.sh rows whose suite boots a server (about 20 minutes)
#
# Needs a built prober (ci/prober/build.sh). Changes the rule file while it runs
# and puts it back.
# Exit: 0 all as expected, 1 a scenario failed or a wrong expectation passed.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
flavor="${1:?usage: scenario-tree.sh FLAVOR VERSION [mutation]}" version="${2:?missing VERSION}"
cd "$root"
# What a consumer supplies for its own module. Here t/module plays that part.
export PROBER_ROOT="$root"
export PROBER_MODULE=ngx_http_test_ref_module.so
export PROBER_DIRECTIVE=test_ref_probe
export PROBER_PROBE="test_ref_probe;"

if [ "${3:-}" = mutation ]; then
    # The default limit of 120 s is for the C suites: these boot servers, and a
    # timeout counts as a caught mutation.
    SRV_FLAVOR="$flavor" SRV_VERSION="$version" MUT_KIND=scenario MUT_SUITE_TIMEOUT=600 \
        exec ci/prober/mutate.sh
fi

ci/prober/test-scenarios.sh "$flavor" "$version"

rule=ci/prober/scenarios/conn-delta/conn-delta.rule
tmp="$(mktemp -d)"
cp "$rule" "$tmp/rule"
trap 'cp "$tmp/rule" "$rule"; rm -rf "${tmp:?}"' EXIT
sed -i 's/^expect  status=200$/expect  status=418/' "$rule"
grep -q 'status=418' "$rule" || { echo "scenario-tree: the rule format changed, nothing was mutated" >&2; exit 1; }
# con*: neighbours that pass and that skip must not hide the one that fails.
if PROBER_SCENARIOS='./scenarios/con*/' ci/prober/test-scenarios.sh "$flavor" "$version" >"$tmp/tap" 2>&1; then
    echo "scenario-tree: conn-delta passed while it expects status 418" >&2
    exit 1
fi
if [ "$(grep '^not ok ' "$tmp/tap" | sed 's/^not ok [0-9]* - //')" != conn-delta ]; then
    echo "scenario-tree: want exactly conn-delta to fail, got:" >&2
    sed -n '1,60p' "$tmp/tap" >&2
    exit 1
fi
echo "scenario-tree: ok, and a wrong expectation fails"
