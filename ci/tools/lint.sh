#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/lint.sh -- the checks that need no build: seconds, on every change.
#
#   shell         shellcheck on every script, info level too
#   generated     the consumer scenarios match tools/gen-consumer-scenarios.sh;
#                 a manual edit would be lost at the next run of it
#   mutations     every mutate.sh row still finds its text: a row that does not is
#                 off, and the sweep that would say so runs once a month
#   docs          the README names every directive, and its capability table is true
#   files         no compiled file is committed, every C file has its licence
#   workflows     actionlint and zizmor, when they are installed; CI sets
#                 LINT_WORKFLOWS=1, which makes them required
#
# Exit: 0 clean, 1 one or more findings.
# run() calls the functions, which shellcheck does not see.
# shellcheck disable=SC2317,SC2329
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
rc=0
# `set -e` is off inside the functions that run() calls, so they join commands
# with && or return themselves.
run() { # run NAME COMMAND...
    local name="$1"
    shift
    if "$@"; then echo "ok   $name"; else echo "FAIL $name" >&2; rc=1; fi
}

# Globs and not a list: a new script is then checked without an entry here.
# -x with a source path: the scripts source ./lib.sh from their own directory.
scripts() {
    shopt -s nullglob
    shellcheck -x --source-path=ci/prober ci/prober/*.sh ci/prober/fuzz/*.sh ci/prober/perf/*.sh \
        ci/prober/verify-impact ci/prober/pr-impact ci/prober/pr-memcheck \
        ci/prober/scenarios/*/driver.sh ci/prober/scenarios/*/mutate-suite.sh \
        ci/tools/*.sh ci/tests/tools/*.sh tools/*.sh
}

no_binaries() {
    local types
    types="$(git ls-files -z | xargs -0 -r file --separator ':' --)" && [ -n "$types" ] || return 1
    ! grep ' ELF ' <<<"$types" || { echo "these compiled files are committed" >&2; return 1; }
}

licences() {
    local f n=0 bad=0
    while IFS= read -r -d '' f; do
        n=$((n + 1))
        head -n 3 "$f" | grep -q 'SPDX-License-Identifier: BSD-2-Clause' \
            || { echo "no BSD-2-Clause header: $f" >&2; bad=1; }
    done < <(git ls-files -z '*.c' '*.h')
    [ "$n" -gt 0 ] && return "$bad"
}

workflows() {
    # On one line: a job that takes its runner from anything else can put a pull
    # request of a fork on our own machines.
    # shellcheck disable=SC2016
    local pool='${{ fromJSON(!github.event.pull_request.head.repo.fork && vars.POOL || '"'"'["ubuntu-latest"]'"'"') }}'
    # The whole value counts, so that a comment behind it cannot excuse another.
    if grep -nE "runs-on['\"]?[[:space:]]*:" .github/workflows/*.yml | pool="$pool" awk '
        { v = $0; sub(/^[^:]*:[0-9]+: *(- *)?runs-on: */, "", v) }
        v != "ubuntu-latest" && v != ENVIRON["pool"] { print; bad = 1 }
        END { exit !bad }'; then
        echo "runs-on must be ubuntu-latest or: $pool" >&2
        return 1
    fi
    actionlint -color .github/workflows/*.yml && zizmor --persona=regular .github/workflows/*.yml
}

run shellcheck scripts
run generated tools/gen-consumer-scenarios.sh --check
run mutations env MUT_CHECK=1 ci/prober/mutate.sh
run "docs: directives" ci/prober/docs_directives_test.sh
run "docs: capabilities" ci/prober/capability_inventory_test.sh
run "no binaries" no_binaries
run licences licences
if [ -n "${LINT_WORKFLOWS:-}" ] || { command -v actionlint && command -v zizmor; } >/dev/null; then
    run workflows workflows
else
    echo "skip workflows: actionlint or zizmor is not installed"
fi
exit "$rc"
