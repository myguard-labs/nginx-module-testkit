#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/analyzers.sh -- gcc -fanalyzer, cppcheck and clang-tidy on the prober.
# Every finding fails.
#
# Not on src/: that needs the headers of a real server (check-probe.sh), and with
# the shim in t/ the result would be about the shim.
#
# Exit: 0 clean, 1 or more findings.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../prober"
tidy=(json.c http.c h2.c util.c rules.c assert.c prober.c)
files=("${tidy[@]}" backend.c)
# The tools disagree between releases, so the log has to say which one spoke.
gcc --version | sed -n 1p
cppcheck --version
clang-tidy --version | grep -i version

rc=0
echo "== gcc -fanalyzer"
for f in "${files[@]}"; do
    gcc -fanalyzer -Werror -c -O1 -std=c11 -I. "$f" -o /dev/null || rc=1
done

# Without --error-exitcode it prints findings and exits 0. `style` is off: it only
# wants const on pointers that share a declaration.
echo "== cppcheck"
cppcheck --enable=warning,performance,portability --std=c11 --check-level=exhaustive \
    --error-exitcode=2 --quiet --suppress=normalCheckLevelMaxBranches -I. "${files[@]}" || rc=1

# Off, each for a reason in this code:
#   DeprecatedOrUnsafeBufferHandling   wants memcpy_s and friends, which glibc lacks
#   cert-err33-c                       ignored snprintf results: truncated messages are fine
#   reserved-identifier, two aliases   _GNU_SOURCE has no other spelling
#   easily-swappable-parameters        an opinion about signatures
#   multi-level-implicit-pointer       T **p = realloc(...), every one is checked
#   implicit-widening                  (ms % 1000) * 1000 cannot overflow an int
# Without backend.c: ArrayBound calls the result of strcspn() on a line a tainted index.
echo "== clang-tidy"
checks='-*,bugprone-*,cert-*,clang-analyzer-*'
checks+=',-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling'
checks+=',-cert-err33-c,-bugprone-reserved-identifier,-cert-dcl37-c,-cert-dcl51-cpp'
checks+=',-bugprone-easily-swappable-parameters'
checks+=',-bugprone-multi-level-implicit-pointer-conversion'
checks+=',-bugprone-implicit-widening-of-multiplication-result'
clang-tidy --quiet --checks="$checks" --warnings-as-errors="$checks" "${tidy[@]}" -- -std=c11 -I. || rc=1
exit "$rc"
