#!/usr/bin/env bash
#
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# TAP self-test for ci/prober/fuzz/fuzz.sh and its replay driver: a crash, a target
# that does not run and a seed that nothing replays must all be red.
#
# Runs copies of the two on a small target that aborts on an 'X'. Fuzz mode gets a
# stub for clang, so that it needs no libFuzzer and no seconds.
set -euo pipefail

cd "$(dirname "$0")"
work="$(mktemp -d "${TMPDIR:-/tmp}/fuzz_runner_test.XXXXXX")"
trap 'rm -rf "${work:?}"' EXIT
fuzz="$work/prober/fuzz"
export CC="${CC:-cc}"

PLANNED=14
echo "1..$PLANNED"
n=0 failures=0
expect() { # expect NAME STATUS TEXT COMMAND... -- TEXT is searched in the output
    local name="$1" want="$2" text="$3" got=0 out
    shift 3
    out="$("$@" 2>&1)" || got=$?
    n=$((n + 1))
    if [ "$got" -eq "$want" ] && [[ "$out" == *"$text"* ]]; then
        echo "ok $n - $name"
    else
        failures=$((failures + 1))
        echo "not ok $n - $name"
        printf 'want status %s and "%s", got %s:\n%s\n' "$want" "$text" "$got" "$out" | sed 's/^/# /'
    fi
}

# An emulator such as qemu-s390x cannot run a sanitized program, so nothing to replay.
echo 'int main(void) { return 0; }' >"$work/try.c"
# shellcheck disable=SC2086 # split into words, like in build.sh
$CC -fsanitize=address,undefined -o "$work/try" "$work/try.c"
sanitizer=true
if ! "$work/try" >"$work/try.log" 2>&1; then
    # These two run natively in CI, so there it is a broken toolchain.
    case "$(uname -m)" in x86_64 | aarch64) cat "$work/try.log" >&2; exit 1 ;; esac
    sanitizer=false
fi
replay() { # replay NAME STATUS TEXT
    if "$sanitizer"; then
        expect "$@" "$fuzz/fuzz.sh" replay
    else
        n=$((n + 1))
        echo "ok $n - $1 # SKIP a sanitized program does not run here"
    fi
}

fixture() { # a prober with two targets that are clean on their seeds
    rm -rf "$work/prober"
    mkdir -p "$fuzz"/corpus/{a,b}
    cp fuzz/fuzz.sh fuzz/fuzz_standalone.c "$fuzz"
    local f
    for f in json http h2 util rules assert backend; do
        echo "int unused_$f;" >"$work/prober/$f.c"
    done
    for f in a b; do
        cat >"$fuzz/fuzz_$f.c" <<'C'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 0 && data[0] == 'X') { abort(); }
    return 0;
}
C
        echo seed >"$fuzz/corpus/$f/seed"
    done
}

fixture
replay "replay of clean seeds passes" 0 "== replay b =="
echo X >"$fuzz/corpus/a/crash"
replay "a seed that crashes fails, and the next target still runs" 1 "== replay b =="

fixture
rm "$fuzz/corpus/a/seed"
replay "an empty corpus fails" 1 "replay a FAILED"

fixture
ln -s no-such-file "$fuzz/corpus/a/link"
replay "a symbolic link as a seed fails" 1 "is a symlink"

fixture
echo X >"$fuzz/corpus/crash-1"
expect "a seed beside the targets is refused" 2 "no target replays this" "$fuzz/fuzz.sh" replay

fixture
mkdir "$fuzz/corpus/jsn"
expect "a directory with a mistyped target is refused" 2 "corpus/jsn: no target" "$fuzz/fuzz.sh" replay

fixture
mkdir "$fuzz/corpus/standalone"
echo X >"$fuzz/corpus/standalone/crash"
expect "the replay driver is not a target" 2 "corpus/standalone: no target" "$fuzz/fuzz.sh" replay

# The stub makes a "target" that logs its name and ends as STUB_a / STUB_b say.
fixture
mkdir "$work/bin"
cat >"$work/bin/clang" <<'S'
#!/bin/sh
while [ "$1" != -o ]; do shift; done
printf '#!/bin/sh\necho "ran $0 $1"\ncase "$0" in *_a.bin) exit "${STUB_a:-0}";; *) exit "${STUB_b:-0}";; esac\n' >"$2"
chmod +x "$2"
S
chmod +x "$work/bin/clang"
export PATH="$work/bin:$PATH"
expect "fuzzing without a crash passes" 0 "ran ./fuzz_b.bin -max_total_time=5" "$fuzz/fuzz.sh" fuzz 5
# No file in crashes/: a leak at exit or a target that cannot start leaves none.
expect "a target that fails without an artifact fails the run" 1 "fuzz a FAILED" \
    env STUB_a=1 "$fuzz/fuzz.sh" fuzz 5
expect "and the next target still runs" 1 "ran ./fuzz_b.bin" env STUB_a=77 "$fuzz/fuzz.sh" fuzz 5
expect "the last target counts too" 1 "fuzz b FAILED" env STUB_b=1 "$fuzz/fuzz.sh" fuzz 5
expect "0 seconds, which is without end, is refused" 2 "usage" "$fuzz/fuzz.sh" fuzz 0
expect "a time that is not a number is refused" 2 "usage" "$fuzz/fuzz.sh" fuzz 5m
expect "an unknown mode is refused" 2 "usage" "$fuzz/fuzz.sh" repaly

if [ "$n" -ne "$PLANNED" ]; then
    echo "# ran $n of $PLANNED tests"
    exit 1
fi
[ "$failures" -eq 0 ]
