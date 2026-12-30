#!/usr/bin/env bash
#
# Build and run the prober's parser fuzz targets, in one of two modes.
#
#   ./fuzz.sh replay              corpus replay under gcc + ASan/UBSan (PR path)
#   ./fuzz.sh fuzz [SECONDS]      libFuzzer discovery under clang (scheduled)
#
# replay is deterministic and engine-free: it links each fuzz_<t>.c with the
# standalone driver, feeds the checked-in corpus/<t>/ once, and exits nonzero on
# the first crash or sanitizer abort. That is the vacuous-gate defence -- there
# is no "report and continue" path, only the process living or dying.
#
# fuzz needs clang (-fsanitize=fuzzer) and mutates unbounded, so it is a
# CI Deep job, never on the per-commit path. SECONDS (default 60) is per target.
# It writes new crashers to crashes/<t>/ for triage.
#
# A target is a fuzz_<t>.c with its seeds in corpus/<t>/. To keep a crasher, put
# it there: a seed anywhere else would look replayed and never be, so it is an
# error.
#
# Exit: 0 clean, 1 a target crashed or could not run, 2 bad usage or layout.
set -euo pipefail

cd "$(dirname "$0")"
here="$PWD"
proot="$here/.."          # ci/prober/ -- holds the library .c files

# The same library set build.sh links, minus prober.c/fakesrv.c (they hold
# main()). Fuzz targets bring their own entry point. h2.c is included because
# http.c calls h2_exchange() on ALPN-negotiated connections; without it the
# link fails on undefined nghttp2_* references (H2-2, SUPERVISOR D2).
LIB="json.c http.c h2.c util.c rules.c assert.c backend.c"
LIBPATHS=""
for f in $LIB; do
    LIBPATHS="$LIBPATHS $proot/$f"
done

# Match build.sh's link deps (OpenSSL for body_sha256, zlib for gunzip,
# libnghttp2 for the h2 arm added by H2-2 -- SUPERVISOR D2) so the whole
# library links even though these targets do not exercise those paths.
if command -v pkg-config >/dev/null 2>&1; then
    LDLIBS="$(pkg-config --libs openssl 2>/dev/null || echo '-lssl -lcrypto')"
    LDLIBS="$LDLIBS $(pkg-config --libs zlib 2>/dev/null || echo '-lz')"
    LDLIBS="$LDLIBS $(pkg-config --libs libnghttp2 2>/dev/null || echo '-lnghttp2')"
else
    LDLIBS="-lssl -lcrypto -lz -lnghttp2"
fi

TARGETS=""
for f in fuzz_*.c; do
    [ "$f" != fuzz_standalone.c ] || continue
    t="${f#fuzz_}"
    TARGETS="$TARGETS ${t%.c}"
done
for d in corpus/*; do
    if [ ! -d "$d" ] || [ -L "$d" ] || [[ " $TARGETS " != *" ${d#corpus/} "* ]]; then
        echo "$d: no target replays this, seeds belong in corpus/<target>/" >&2
        exit 2
    fi
done

SAN="-fsanitize=address,undefined -fno-omit-frame-pointer"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1:halt_on_error=1}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"

mode="${1:-replay}"

case "$mode" in
replay)
    CC="${CC:-cc}"
    rc=0
    for t in $TARGETS; do
        bin="replay_$t"
        # $CC is split into words, like in build.sh: the 32-bit job sets "gcc -m32".
        # shellcheck disable=SC2086
        $CC -O1 -g -std=c11 $SAN \
            -o "$bin" "fuzz_$t.c" fuzz_standalone.c $LIBPATHS $LDLIBS
        echo "== replay $t =="
        # A target with an empty corpus dir runs (the dir exists, readdir yields
        # nothing) but the driver counts files actually processed, not argv
        # entries, so 0 files handed to the target is treated as a failure and
        # exits nonzero -- an emptied corpus does not get to report clean. A
        # seed file that crashes also exits nonzero and fails the whole run via
        # set -e.
        if ! ./"$bin" "corpus/$t"; then
            echo "!! replay $t FAILED" >&2
            rc=1
        fi
    done
    exit "$rc"
    ;;
fuzz)
    secs="${2:-60}"
    # 0 would fuzz the first target forever.
    if ! [[ "$secs" =~ ^[1-9][0-9]{0,4}$ ]]; then
        echo "usage: $0 fuzz [seconds, 1 to 99999]" >&2
        exit 2
    fi
    if ! command -v clang >/dev/null 2>&1; then
        echo "fuzz mode needs clang (-fsanitize=fuzzer); not found" >&2
        exit 2
    fi
    rc=0
    for t in $TARGETS; do
        bin="fuzz_$t.bin"
        mkdir -p "crashes/$t"
        # shellcheck disable=SC2086
        clang -O1 -g -std=c11 -fsanitize=fuzzer,address,undefined \
            -fno-omit-frame-pointer \
            -o "$bin" "fuzz_$t.c" $LIBPATHS $LDLIBS
        echo "== fuzz $t (${secs}s) =="
        # -artifact_prefix routes any crasher into the per-target dir. A crash
        # returns nonzero; run every target rather than bailing on the first, so
        # that one crash does not hide the next.
        if ! ./"$bin" -max_total_time="$secs" -artifact_prefix="crashes/$t/" \
            "corpus/$t"; then
            echo "!! fuzz $t FAILED" >&2
            rc=1
        fi
    done
    exit "$rc"
    ;;
*)
    echo "usage: $0 {replay|fuzz [seconds]}" >&2
    exit 2
    ;;
esac
