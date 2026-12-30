#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/check-prober.sh -- properties of the build that no test run shows:
#
#   headers        every header compiles by itself, whatever was included before
#   hardening      every unit has a stack canary, and the bounded copies are
#                  fortified
#   reproducible   the same source in two directories gives the same binaries
#
# src/ngx_test_probe.h is not among the headers: it documents that it needs
# <ngx_core.h>, and check-probe.sh compiles it against the real one.
# Exit: 0 all hold, 1 one does not.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT
rc=0
fail() { echo "check-prober: $1" >&2; rc=1; }

for h in ci/prober/*.h t/ngx_core.h t/ngx_config.h t/ngx_shim.h; do
    gcc -fsyntax-only -std=c11 -Wall -Wextra -I "$(dirname "$h")" "$h" \
        || fail "$h does not compile by itself"
done

# An undefined reference is a call, so a flag that stopped working shows here.
# json.c and h2.c have no copy whose size the compiler can see.
for f in json.c http.c h2.c util.c rules.c assert.c backend.c prober.c; do
    gcc -c -O1 -std=c11 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -o "$tmp/o" "ci/prober/$f"
    nm --undefined-only "$tmp/o" >"$tmp/calls"
    grep -q ' __stack_chk_fail$' "$tmp/calls" || fail "$f has no stack canary"
    case "$f" in
        h2.c) ;;
        json.c)
            ! grep -q '_chk$' "$tmp/calls" || fail "$f has fortified calls now: check it like the others" ;;
        *) grep -q '_chk$' "$tmp/calls" || fail "$f has no fortified call" ;;
    esac
done

# The paths differ in length too. In one path the build directory could be inside
# the debug information of both and still compare equal.
export SOURCE_DATE_EPOCH=1
for d in "$tmp/a" "$tmp/b-in-a-longer-path"; do
    mkdir "$d"
    cp -a ci t src "$d"
    find "$d" -name '*_test' -type f -delete
    rm -f "$d/ci/prober/prober" "$d/ci/prober/fakesrv"
    CFLAGS="-O1 -g -std=c11 -Wall -Wextra -Werror -ffile-prefix-map=$d=." "$d/ci/prober/build.sh" >/dev/null
done
compared=0
for a in "$tmp"/a/ci/prober/{prober,fakesrv,*_test} "$tmp"/a/t/*_test; do
    f="${a#"$tmp/a/"}"
    [ -f "$a" ] || { fail "$f was not built"; continue; }
    cmp "$a" "$tmp/b-in-a-longer-path/$f" || fail "$f depends on the path, the time or the environment"
    compared=$((compared + 1))
done
echo "check-prober: compared $compared binaries"
[ "$compared" -ge 10 ] || fail "too few binaries to compare"
exit "$rc"
