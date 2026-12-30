#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci-changes.sh decides which pull request checks are skipped, so the cases that
# matter are the ones that must NOT be: an unknown path, a deleted source, a
# source renamed to .md, and a base that does not exist.
set -euo pipefail
# A commit hook exports GIT_DIR: without this the fixture commits go to the real repository.
# shellcheck disable=SC2046 # one name for each word
unset $(git rev-parse --local-env-vars)

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
unset GITHUB_OUTPUT
export GITHUB_EVENT_NAME=pull_request
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@invalid

cd "$work"
git init -q
git config commit.gpgsign false
dirs() { mkdir -p src docs ci/prober/scenarios/a ci/prober/fuzz/corpus ci/tools .github/workflows; } # git drops empty ones
dirs
seq 1 40 >ci/prober/a.c
echo doc >README.md
git add . && git commit -qm base

# expect NAME CODE SOURCE: commit the work tree, compare, return to the base.
expect() {
    git add -A && git commit -qm change
    local got
    got="$("$root/ci/tools/ci-changes.sh" | tail -n 2 | tr '\n' ' ')"
    if [ "$got" != "code=$2 source=$3 " ]; then
        echo "FAIL $1: want code=$2 source=$3, got $got" >&2
        exit 1
    fi
    git reset -q --hard HEAD^
    dirs
}

echo x >>README.md;                          expect "documentation only" false false
echo x >>ci/prober/a.c;                            expect "source" true true
echo x >>ci/prober/a.c; echo x >>README.md;        expect "source and documentation" true true
git rm -q ci/prober/a.c;                           expect "deleted source" true true
git mv ci/prober/a.c docs/a.md;                    expect "source renamed to .md" true true
echo x >new.thing;                           expect "unknown path" true true
echo x >ci/prober/fuzz/corpus/seed;          expect "fuzz seed" true true
echo x >ci/prober/fuzz/fuzz.sh;              expect "fuzz runner" true true
echo x >ci/prober/build.sh.new;              expect "almost a script" true true
echo x >ci/prober/lib.sh;                    expect "library of the scenarios" true false
echo x >ci/prober/a_test.c;                  expect "unit test" true false
echo x >ci/prober/scenarios/a/a.rule;        expect "scenario" true false
echo x >src/probe.c;                         expect "the probe" true false
echo x >ci/tools/x.sh;                       expect "CI script" true false
echo x >.github/workflows/ci-deep.yml;       expect "CI Deep" true false
echo x >.github/workflows/fuzzing.yml;       expect "the fuzzing workflow" true true
echo x >.github/workflows/ci.yml;            expect "the pull request workflow" true true
mkdir many; (cd many && seq -f 'a-rather-long-file-name-%05g' 6000 | xargs touch)
                                             expect "thousands of files" true true
echo x >"ci/prober/with space.c";                  expect "path with a space" true true

[ "$(GITHUB_EVENT_NAME=workflow_dispatch "$root/ci/tools/ci-changes.sh" | tr '\n' ' ')" = "code=true source=true " ] \
    || { echo "FAIL: a manual run must select everything" >&2; exit 1; }

for bad in no-such-base --quiet; do
    if out="$("$root/ci/tools/ci-changes.sh" "$bad" 2>&1)"; then
        echo "FAIL: an unusable base was accepted: $bad: $out" >&2
        exit 1
    fi
done

GITHUB_OUTPUT="$work/out" "$root/ci/tools/ci-changes.sh" HEAD >/dev/null
[ "$(cat "$work/out")" = $'code=false\nsource=false' ] \
    || { echo "FAIL: GITHUB_OUTPUT is wrong" >&2; exit 1; }
echo "ci-changes: ok"
