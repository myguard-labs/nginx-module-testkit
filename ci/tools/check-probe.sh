#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/check-probe.sh BUILD_TREE FLAVOR -- the probe (src/) against the headers
# of a real, configured server. It is compiled into somebody else's worker, so:
#
#   - it compiles without warnings, with the harness on and off, and links;
#   - it detects the flavor by itself (angie defines NGINX_VERSION too);
#   - with the harness off, nothing of it is left in the object;
#   - it calls nothing that kills a worker or copies without a bound;
#   - every global has the ngx_test_ prefix: modules share one namespace;
#   - no stack frame is over 4 KB or without a known bound: such a buffer belongs
#     in the request pool;
#   - the object stays under 16 KB, three times its size today.
#
# Exit: 0 all hold, 1 one does not, 2 bad usage.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tree="${1:-}" flavor="${2:-}"
if [ ! -f "$tree/objs/ngx_auto_config.h" ] || [ -z "$flavor" ]; then
    echo "usage: check-probe.sh BUILD_TREE FLAVOR" >&2
    exit 2
fi
tree="$(cd "$tree" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "${out:?}"' EXIT
units=(ngx_test_probe ngx_test_probe_arm)
fail() { echo "check-probe: $1" >&2; exit 1; }

# The flavor macros are not passed: a consumer does not pass them either.
compile() { # compile SUFFIX [FLAG...]
    local unit suffix="$1"
    shift
    for unit in "${units[@]}"; do
        cc -c -o "$out/$unit$suffix.o" "$@" -O1 -Wall -Wextra -Werror -Wpointer-arith \
            -I"$tree/src/core" -I"$tree/src/event" -I"$tree/src/event/modules" \
            -I"$tree/src/event/quic" -I"$tree/src/os/unix" -I"$tree/src/http" \
            -I"$tree/src/http/modules" -I"$tree/src/http/v2" -I"$tree/objs" \
            "$root/src/$unit.c"
    done
}
compile "" -DNGX_TEST_HARNESS -fstack-usage
compile -off
# The renderer uses the hooks of the other unit. A symbol that is defined twice ends the
# link; a missing one stays undefined, so look for those below.
ld -r -o "$out/probe.o" "$out/ngx_test_probe.o" "$out/ngx_test_probe_arm.o"

strings "$out/ngx_test_probe.o" >"$out/strings"
grep -qx "$flavor" "$out/strings" || fail "the object does not say '$flavor': wrong flavor detected"

# -d: only what is loaded, because the symbol table has the name of the source file.
marks='ngx_test_probe|fault_slab'
strings -d "$out/ngx_test_probe-off.o" "$out/ngx_test_probe_arm-off.o" | grep -E "$marks" >"$out/hits" || true
[ ! -s "$out/hits" ] || fail "probe strings in a build without the harness: $(cat "$out/hits")"
# The same search finds them when the harness is on, so it can find them.
strings -d "$out/ngx_test_probe.o" "$out/ngx_test_probe_arm.o" | grep -E "$marks" >/dev/null \
    || fail "no probe strings in the harness build either: this check sees nothing"

banned='^(strcpy|sprintf|strcat|gets|system|exit|_exit|abort|assert|__assert_fail)$'
nm --undefined-only "$out/probe.o" | awk -v re="$banned" '$1 == "U" && $2 ~ re { print $2 }' >"$out/hits"
[ ! -s "$out/hits" ] || fail "the probe calls: $(tr '\n' ' ' <"$out/hits")"

# The canary and red zone functions are in units of their own.
nm --undefined-only "$out/probe.o" \
    | awk '$2 ~ /^ngx_test_/ && $2 !~ /_(canary|redzone)_/ { print $2 }' >"$out/hits"
[ ! -s "$out/hits" ] || fail "no definition of: $(tr '\n' ' ' <"$out/hits")"

nm --defined-only "$out/probe.o" | awk '$2 ~ /^[A-Z]$/ && $3 !~ /^ngx_test_/ { print $3 }' >"$out/hits"
[ ! -s "$out/hits" ] || fail "globals without the ngx_test_ prefix: $(tr '\n' ' ' <"$out/hits")"

cat "$out/ngx_test_probe.su" "$out/ngx_test_probe_arm.su" >"$out/su"
[ -s "$out/su" ] || fail "no stack usage was reported"
awk -F'\t' '
    $3 != "static" && $3 != "dynamic,bounded" { print $1 ": no known bound (" $3 ")"; next }
    $2 + 0 > 4096 { print $1 ": " $2 " bytes" }' "$out/su" >"$out/hits"
[ ! -s "$out/hits" ] || fail "stack frames over 4096 bytes: $(cat "$out/hits")"

size="$(size "$out/probe.o" | awk 'NR == 2 { print $4 }')"
if [ "$size" -le 0 ] || [ "$size" -gt 16384 ]; then
    fail "the probe is $size bytes, the limit is 16384"
fi
echo "check-probe: ok on $flavor, $size bytes"
