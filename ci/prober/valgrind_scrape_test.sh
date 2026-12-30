#!/usr/bin/env bash
#
# TAP self-test: proves the valgrind gate is NOT vacuous.
#
# `valgrind --error-exitcode=N` is the belt: without it memcheck exits 0 by
# DEFAULT even when it reported errors -- exit status alone answers "did the
# child crash", not "did memcheck find anything". A gate that trusted only the
# exit code would therefore stay green on any build that forgot the flag, or
# on a log written by a valgrind process that was never told to fail the exit
# code at all. prober_scrape_valgrind (lib.sh) is the suspenders: it greps the
# log text regardless of what the exit code says, which is what makes the
# combination non-vacuous. This file proves BOTH halves, and proves them
# against the SAME planted error so neither claim is asserted in isolation:
#
#   1. --error-exitcode=99 DOES make a real memcheck finding fail the process.
#   2. Exit 0 WITHOUT that flag on the identical finding proves the flag was
#      necessary -- the vacuity this whole leg exists to rule out.
#   3. prober_scrape_valgrind() itself returns 1 on the error log, 0 on a
#      clean one -- the function the engine actually calls, not a proxy for it.
#
# No server, no nginx build: this compiles two tiny throwaway C programs and
# runs them under the system valgrind, so it costs seconds, not the minutes a
# real scenario run under memcheck costs, and runs on every `./test.sh`
# invocation rather than only in the weekly valgrind job.
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v valgrind >/dev/null 2>&1; then
    echo "1..0 # SKIP no valgrind on this box"
    exit 0
fi

CC="${CC:-cc}"

# valgrind on a 32-bit target needs glibc's 32-bit debuginfo (libc6-dbg:i386) to
# resolve ld-linux.so.2 symbols; without it memcheck aborts ("Cannot continue")
# rather than running. That debuginfo is an orthogonal dependency the 32-bit
# build leg does not carry, and this test's job -- proving prober_scrape_valgrind
# is non-vacuous -- is fully exercised on the native leg. SKIP under -m32.
case " $CC " in
    *" -m32 "*)
        echo "1..0 # SKIP valgrind gate proven on the native leg; -m32 needs libc6-dbg:i386"
        exit 0
        ;;
esac

export TMPDIR
TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/valgrind_scrape_test.XXXXXX")"
SCRATCH="$TMPDIR"
cleanup() {
    [ -n "${SCRATCH:-}" ] && rm -rf "$SCRATCH"
    return 0
}
trap cleanup EXIT

PLANNED=35
tests_run=0
failures=0

echo "1..$PLANNED"

ok() {
    tests_run=$((tests_run + 1))
    if [ "$1" -eq 0 ]; then
        echo "ok $tests_run - $2"
    else
        failures=$((failures + 1))
        echo "not ok $tests_run - $2"
    fi
}

diag() { printf '# %s\n' "$1"; }

# shellcheck source=lib.sh
. ./lib.sh

# --- fixtures -----------------------------------------------------------
#
# leaky.c: mallocs a buffer and never frees it, and reads its first byte back
# through a `volatile` pointer so the compiler cannot prove the block dead and
# fold the whole allocation away at -O1 (build.sh's floor). A never-freed,
# never-again-referenced block is exactly a "definitely lost" leak -- the
# deterministic finding class this test wants, unlike an uninitialised-read
# report whose exact wording can vary across memcheck versions.
cat > "$SCRATCH/leaky.c" <<'EOF'
#include <stdlib.h>
int main(void) {
    char *p = malloc(32);
    volatile char *vp = p;
    if (vp == NULL) { return 1; }
    /* WRITE through the volatile pointer (not read an uninit byte): the write
     * keeps the compiler from folding the never-freed block away at -O1, and
     * returning a constant 0 keeps the exit status deterministic. Reading
     * vp[0] instead would (a) add an uninitialised-read finding that muddies
     * the "definitely lost" isolation and (b) make the ungated run's exit
     * status depend on whether the uninit byte happened to be 42 -- a ~1/256
     * false failure of the exit-0 assertion. */
    vp[0] = 42;
    return 0;
}
EOF

# clean.c: the negative control for prober_scrape_valgrind itself -- a program
# valgrind has nothing to say about, so the function's "0 on a clean log"
# claim is checked against a REAL valgrind log, not a hand-written fixture.
cat > "$SCRATCH/clean.c" <<'EOF'
int main(void) { return 0; }
EOF

# shellcheck disable=SC2086  # CC may carry flags (e.g. "gcc -m32"); word-split like build.sh
$CC -O0 -g -o "$SCRATCH/leaky" "$SCRATCH/leaky.c"
# shellcheck disable=SC2086
$CC -O0 -g -o "$SCRATCH/clean" "$SCRATCH/clean.c"

# --- 1/2: --error-exitcode DOES turn a real finding into a failing exit -----
# `|| rc=$?` rather than a bare call: under `set -e` a plain nonzero-exit
# command not inside an if/while/&&/|| condition aborts the script on the
# spot, which would kill this test before it ever inspected the very exit
# code it exists to check.
rc=0
valgrind --error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite \
    --log-file="$SCRATCH/vg_gated.log" "$SCRATCH/leaky" >/dev/null 2>&1 || rc=$?

if [ "$rc" -eq 99 ]; then
    ok 0 "--error-exitcode=99 fails the exit status on a real leak"
else
    ok 1 "--error-exitcode=99 fails the exit status on a real leak (got rc=$rc)"
fi

if grep -qE 'ERROR SUMMARY: [1-9]|definitely lost: [1-9]' "$SCRATCH/vg_gated.log"; then
    ok 0 "the gated run's log carries the finding"
else
    ok 1 "the gated run's log carries the finding"
    diag "log contents:"
    sed 's/^/# /' "$SCRATCH/vg_gated.log"
fi

# --- 3/4: THE VACUITY PROOF -- the identical finding, WITHOUT the flag ------
#
# This is the load-bearing pair. memcheck's default behaviour is to report
# everything it finds and still exit 0 -- the finding does not fail the
# process unless something (here, --error-exitcode) says it should. A gate
# built on exit code alone is therefore vacuous by default: it is testing
# "did valgrind itself crash", not "did valgrind find anything". Any consumer
# who runs `valgrind ./server; echo $?` and trusts a 0 is reading a result
# that says nothing about leaks.
rc=0
valgrind --leak-check=full --errors-for-leak-kinds=definite \
    --log-file="$SCRATCH/vg_ungated.log" "$SCRATCH/leaky" >/dev/null 2>&1 || rc=$?

if [ "$rc" -eq 0 ]; then
    ok 0 "VACUITY PROOF: memcheck exits 0 by default even WITH a real leak"
else
    ok 1 "VACUITY PROOF: memcheck exits 0 by default even WITH a real leak (got rc=$rc)"
fi

if grep -qE 'ERROR SUMMARY: [1-9]|definitely lost: [1-9]' "$SCRATCH/vg_ungated.log"; then
    ok 0 "...yet the log STILL carries the finding (the belt-and-suspenders case)"
else
    ok 1 "...yet the log STILL carries the finding (the belt-and-suspenders case)"
    diag "log contents:"
    sed 's/^/# /' "$SCRATCH/vg_ungated.log"
fi

# --- 5/6: prober_scrape_valgrind() itself, against the ungated log's exit 0
#
# Reusing the exit-0 (ungated) log is deliberate: it is the exact shape a
# consumer's run would leave behind if they forgot --error-exitcode, and it
# is the log this function has to catch for the gate to be non-vacuous. The
# clean run is the negative control -- a real valgrind log with nothing to
# report, proving the function does not just always return 1.
PROBER_PREFIX="$SCRATCH/prefix1"
mkdir -p "$PROBER_PREFIX/logs"
cp "$SCRATCH/vg_ungated.log" "$PROBER_PREFIX/logs/valgrind.99999"

if prober_scrape_valgrind >"$SCRATCH/scrape.out" 2>&1; then
    ok 1 "prober_scrape_valgrind returns 1 on a log carrying a real leak"
else
    ok 0 "prober_scrape_valgrind returns 1 on a log carrying a real leak"
fi

PROBER_PREFIX="$SCRATCH/prefix2"
mkdir -p "$PROBER_PREFIX/logs"
valgrind --leak-check=full --errors-for-leak-kinds=definite \
    --log-file="$PROBER_PREFIX/logs/valgrind.%p" "$SCRATCH/clean" >/dev/null 2>&1

if prober_scrape_valgrind >/dev/null 2>&1; then
    ok 0 "prober_scrape_valgrind returns 0 on a clean valgrind log"
else
    ok 1 "prober_scrape_valgrind returns 0 on a clean valgrind log"
fi

# --- 7/8: --track-origins=yes turns an uninitialised READ into a failing exit
#
# The bare leak-check adapter caught only "definitely lost". This pair proves
# the --track-origins=yes half of valgrind-scenarios.sh's flag set is
# load-bearing: an uninitialised-value read is a distinct finding class a
# module owns (it read a struct field it forgot to zero), and --track-origins
# makes the report name WHERE the value came from rather than emitting a bare,
# unactionable "uninitialised value was created" line. Both flags together
# must (1) fail the exit status with --error-exitcode=99 and (2) leave the
# finding in the log for prober_scrape_valgrind's belt to catch.
#
# uninit.c: allocate a byte, never initialise it, and branch on it into a
# `volatile` sink so the compiler cannot fold the read away at -O0 (an
# unobservable branch WOULD be elided -- a no-op then/else lets gcc drop the
# conditional read entirely, and memcheck sees nothing). Writing the branch's
# outcome to a volatile global keeps the read observable, so memcheck reports a
# "Conditional jump or move depends on uninitialised value(s)" finding and
# --track-origins names the malloc above as its origin. Returning 0
# unconditionally keeps the exit status owned by --error-exitcode.
cat > "$SCRATCH/uninit.c" <<'EOF'
#include <stdlib.h>
volatile int sink;
int main(void) {
    char *p = malloc(1);
    if (p == NULL) { return 2; }
    /* branch on the uninitialised byte, storing the outcome in a volatile
     * global: the store is an observable side effect the compiler must keep,
     * which keeps the uninitialised read alive for memcheck to catch. */
    if (p[0] & 0x40) { sink = 1; } else { sink = 0; }
    free(p);
    return 0;
}
EOF
# shellcheck disable=SC2086
$CC -O0 -g -o "$SCRATCH/uninit" "$SCRATCH/uninit.c"

rc=0
valgrind --error-exitcode=99 --leak-check=full --track-origins=yes \
    --log-file="$SCRATCH/vg_uninit.log" "$SCRATCH/uninit" >/dev/null 2>&1 || rc=$?

if [ "$rc" -eq 99 ]; then
    ok 0 "--error-exitcode=99 fails the exit status on an uninitialised read"
else
    ok 1 "--error-exitcode=99 fails the exit status on an uninitialised read (got rc=$rc)"
fi

# The origin line (--track-origins) turns an unactionable report into one that
# names the allocation. Assert the finding AND its origin are both in the log.
if grep -qE 'depends on uninitialised value|uninitialised value' "$SCRATCH/vg_uninit.log" \
   && grep -qE 'Uninitialised value was created|by a heap allocation' "$SCRATCH/vg_uninit.log"; then
    ok 0 "--track-origins names the origin of the uninitialised value"
else
    ok 1 "--track-origins names the origin of the uninitialised value"
    diag "log contents:"
    sed 's/^/# /' "$SCRATCH/vg_uninit.log"
fi

# --- 9/10: --track-fds=all names a leaked FILE DESCRIPTOR in the log
#
# The --track-fds=all half. A leaked fd (module opens a socket/temp file, never
# closes it on the error path) is a real resource exhaustion under load and is
# invisible to leak-check -- the memory behind it is not "lost". --track-fds
# reports the still-open fd at exit with the open() site that created it.
#
# WHY THIS PAIR ASSERTS THE LOG, NOT THE EXIT CODE. Whether a leaked fd bumps
# memcheck's error count (and so trips --error-exitcode=99) is VERSION-
# DEPENDENT: valgrind 3.23 counts it as an error and exits 99, but other
# versions on the CI fleet report the open fd purely informationally and exit
# 0. The portable, version-independent guarantee --track-fds gives is the LOG
# LINE naming the leaked descriptor and its open site -- which is exactly what
# a weekly triage run reads. So this pair asserts the log content, and stays
# non-vacuous by requiring the descriptor for OUR /dev/null open specifically,
# not just any of valgrind's own always-open fds (0/1/2 and its log file).
#
# fdleak.c: open /dev/null and never close it. At exit --track-fds reports the
# open descriptor and its open() call site.
cat > "$SCRATCH/fdleak.c" <<'EOF'
#include <fcntl.h>
#include <unistd.h>
int main(void) {
    int fd = open("/dev/null", O_RDONLY);
    if (fd < 0) { return 2; }
    /* deliberately never close(fd): a leaked descriptor at exit. */
    return 0;
}
EOF
# shellcheck disable=SC2086
$CC -O0 -g -o "$SCRATCH/fdleak" "$SCRATCH/fdleak.c"

# WITH --track-fds: the leaked /dev/null fd must be named in the log.
valgrind --track-fds=all \
    --log-file="$SCRATCH/vg_fdleak.log" "$SCRATCH/fdleak" >/dev/null 2>&1 || true

if grep -qiE 'Open file descriptor [0-9]+: /dev/null' "$SCRATCH/vg_fdleak.log"; then
    ok 0 "--track-fds names the leaked /dev/null descriptor in the log"
else
    ok 1 "--track-fds names the leaked /dev/null descriptor in the log"
    diag "log contents:"
    sed 's/^/# /' "$SCRATCH/vg_fdleak.log"
fi

# VACUITY PROOF for the fd half: the SAME program WITHOUT --track-fds leaves no
# such line, so the flag is what surfaces it -- not something already in every
# valgrind log.
valgrind --log-file="$SCRATCH/vg_fdleak_off.log" "$SCRATCH/fdleak" >/dev/null 2>&1 || true

if grep -qiE 'Open file descriptor [0-9]+: /dev/null' "$SCRATCH/vg_fdleak_off.log"; then
    ok 1 "VACUITY PROOF: without --track-fds the /dev/null fd is NOT reported"
    diag "log contents:"
    sed 's/^/# /' "$SCRATCH/vg_fdleak_off.log"
else
    ok 0 "VACUITY PROOF: without --track-fds the /dev/null fd is NOT reported"
fi

# --- 11/12: still-open descriptors are DISCOUNTED from the error count
#
# The counterpart to 9/10. --track-fds=all is what makes an fd leak visible,
# but on a valgrind that counts each still-open descriptor as an error (3.23
# does; see the version note above) it also makes the ERROR SUMMARY figure
# non-zero on a perfectly clean run. nginx always exits holding several open
# descriptors -- the two logs, the stderr dup, the listening socket, the
# AF_UNIX master/worker channel -- so a scrape gating on a bare
# `ERROR SUMMARY: [1-9]` would red EVERY scenario for EVERY module, however
# clean, and stop being a signal at all. (Measured against a real consumer:
# nine such contexts, `definitely lost: 0`, every context an "Open ..."
# heading.)
#
# So prober_scrape_valgrind subtracts the open-fd contexts from the count and
# gates on the remainder. This pair proves BOTH directions against synthetic
# logs -- the discount happens, and it does not swallow a real finding that
# happens to share the log with open descriptors.
cat > "$SCRATCH/vg_fdonly.log" <<'EOF'
==1234== Memcheck, a memory error detector
==1234== Using Valgrind-3.24.0 and LibVEX; rerun with -h for copyright info
==1234== FILE DESCRIPTORS: 5 open (3 std) at exit.
==1234== Open AF_INET socket 6: 127.0.0.1:8080 <-> <unbound>
==1234== Open file descriptor 5: /tmp/prefix/logs/access.log
==1234== Open file descriptor 4: /tmp/prefix/logs/error.log
==1234==
==1234== LEAK SUMMARY:
==1234==    definitely lost: 0 bytes in 0 blocks
==1234== ERROR SUMMARY: 3 errors from 3 contexts (suppressed: 0 from 0)
EOF

PROBER_PREFIX="$SCRATCH/fdonly_prefix"
mkdir -p "$PROBER_PREFIX/logs"
cp "$SCRATCH/vg_fdonly.log" "$PROBER_PREFIX/logs/valgrind.1234"
export PROBER_PREFIX

if prober_scrape_valgrind >"$SCRATCH/fdonly.out" 2>&1; then
    ok 0 "open-fd-only contexts are discounted (clean run stays green under --track-fds)"
else
    ok 1 "open-fd-only contexts are discounted (clean run stays green under --track-fds)"
    diag "scrape output:"
    sed 's/^/# /' "$SCRATCH/fdonly.out"
fi

# VACUITY PROOF for the discount: the same log plus ONE non-fd error context
# must still be caught. Without this, "discount the fd contexts" could have
# been implemented as "ignore the count entirely", which would be a gate that
# cannot fail -- exactly what the rest of this file exists to rule out.
cat > "$SCRATCH/vg_fdplus.log" <<'EOF'
==1234== Memcheck, a memory error detector
==1234== Using Valgrind-3.24.0 and LibVEX; rerun with -h for copyright info
==1234== Invalid read of size 4
==1234==    at 0x400123: main (x.c:5)
==1234== FILE DESCRIPTORS: 5 open (3 std) at exit.
==1234== Open AF_INET socket 6: 127.0.0.1:8080 <-> <unbound>
==1234== Open file descriptor 5: /tmp/prefix/logs/access.log
==1234== Open file descriptor 4: /tmp/prefix/logs/error.log
==1234==
==1234== LEAK SUMMARY:
==1234==    definitely lost: 0 bytes in 0 blocks
==1234== ERROR SUMMARY: 4 errors from 4 contexts (suppressed: 0 from 0)
EOF

PROBER_PREFIX="$SCRATCH/fdplus_prefix"
mkdir -p "$PROBER_PREFIX/logs"
cp "$SCRATCH/vg_fdplus.log" "$PROBER_PREFIX/logs/valgrind.1234"
export PROBER_PREFIX

if prober_scrape_valgrind >"$SCRATCH/fdplus.out" 2>&1; then
    ok 1 "VACUITY PROOF: a real error sharing the log with open fds is STILL caught"
    diag "scrape output:"
    sed 's/^/# /' "$SCRATCH/fdplus.out"
else
    ok 0 "VACUITY PROOF: a real error sharing the log with open fds is STILL caught"
fi

# --- 13+: every process is judged by its own, complete report ---------------
#
# scrape NAME WANT TEXT: judge $PROBER_PREFIX as run.sh and run-scenario.sh do,
# want the exit status and the text in the output.
scrape() {
    local rc=0
    prober_scrape_valgrind >"$SCRATCH/out" 2>&1 || rc=$?
    if [ "$rc" -eq "$2" ] && { [ -z "$3" ] || grep -qF -- "$3" "$SCRATCH/out"; }; then
        ok 0 "$1"
    else
        ok 1 "$1 (got rc=$rc, want $2 and '$3')"
        sed 's/^/# /' "$SCRATCH/out"
    fi
}
# prefix NAME: a fresh run directory. report PID VERSION [LINE...]: one report.
prefix() {
    export PROBER_PREFIX="$SCRATCH/$1"
    mkdir -p "$PROBER_PREFIX/logs" "$PROBER_PREFIX/conf"
}
report() {
    local pid="$1" version="$2" line
    shift 2
    {
        echo "==$pid== Memcheck, a memory error detector"
        echo "==$pid== Using Valgrind-$version and LibVEX; rerun with -h for copyright info"
        for line in "$@"; do echo "==$pid== $line"; done
    } >"$PROBER_PREFIX/logs/valgrind.$pid"
}
none='ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)'
one='ERROR SUMMARY: 1 errors from 1 contexts (suppressed: 0 from 0)'
unset PROBER_ALLOW_LOG
export PROBER_VALGRIND=valgrind

prefix both-clean
report 10 3.24.0 "$none"; report 11 3.24.0 "$none"
echo '[notice] 10#0: start worker process 11' >"$PROBER_PREFIX/logs/error.log"
scrape "the master and a worker, both clean" 0 ""

report 11 3.24.0 "$one"
scrape "a clean master does not excuse an error in its worker" 1 "1 error(s) in valgrind.11"

report 11 3.24.0
scrape "a clean master does not excuse a worker that never wrote a summary" 1 "without an ERROR SUMMARY in valgrind.11"

report 11 3.24.0 "$one" "$none"
scrape "a clean summary does not excuse an earlier one in the same report" 1 "1 error(s) in valgrind.11"

report 11 3.24.0 "ERROR SUMMARY: 1,234 errors from 3 contexts (suppressed: 0 from 0)"
scrape "a count with a thousands separator is read" 1 "1234 error(s)"

# The leak of leaky.c again, under -q: exit 0 and an empty report.
prefix quiet
valgrind -q --log-file="$PROBER_PREFIX/logs/valgrind.%p" "$SCRATCH/leaky" >/dev/null 2>&1
valgrind -q --log-file="$PROBER_PREFIX/logs/valgrind.%p" "$SCRATCH/leaky" >/dev/null 2>&1
scrape "-q hides the summary, and that is not a clean run" 1 "without an ERROR SUMMARY"

prefix nothing
scrape "valgrind was asked for and left no report" 1 "nothing was checked"
PROBER_VALGRIND='' scrape "no valgrind run, no report: nothing to judge" 0 ""

prefix master-only
report 10 3.24.0 "$none"
scrape "only the master left a report" 1 "only 1 valgrind report"
echo 'master_process off;' >"$PROBER_PREFIX/conf/nginx.conf"
scrape "master_process off has one process and one report" 0 ""
echo 'daemon off; master_process off;' >"$PROBER_PREFIX/conf/nginx.conf"
scrape "master_process off behind another directive" 0 ""

prefix daemon-on
echo 'daemon on;' >"$PROBER_PREFIX/conf/nginx.conf"
report 9 3.24.0 "$none"; report 10 3.24.0 "$none"
scrape "the report of the launcher does not stand in for a worker" 1 "only 2 valgrind report"
report 11 3.24.0 "$none"
scrape "launcher, master and worker are complete" 0 ""

prefix two-workers
report 10 3.24.0 "$none"; report 11 3.24.0 "$none"
cat >"$PROBER_PREFIX/logs/error.log" <<'L'
2026/12/30 10:00:00 [notice] 10#10: start worker process 11
2026/12/30 10:00:00 [notice] 10#10: start worker process 12
2026/12/30 10:00:01 [notice] 20#20: start worker process 21
L
scrape "one clean worker does not stand in for another" 1 "worker process 12 left no valgrind report"
report 12 3.24.0 "$none"
scrape "workers of a new binary run without valgrind" 0 ""

# 3.23 is the first that counts an open descriptor.
prefix valgrind-3.23
report 10 3.23.0 "$none"
report 11 3.23.0 "Open file descriptor 5: /tmp/prefix/logs/access.log" "$one"
scrape "an open descriptor alone is no finding on 3.23" 0 ""
report 11 3.23.0 "Conditional jump or move depends on uninitialised value(s)" \
    "Open file descriptor 5: /tmp/prefix/logs/access.log" \
    "ERROR SUMMARY: 2 errors from 2 contexts (suppressed: 0 from 0)"
scrape "an error beside an open descriptor is found on 3.23" 1 "1 error(s) in valgrind.11"

# Valgrind 3.22 (Ubuntu 24.04) lists the open descriptors and does not count them.
prefix old-valgrind
report 10 3.22.0 "$none"
report 11 3.22.0 "Conditional jump or move depends on uninitialised value(s)" \
    "Open file descriptor 5: /tmp/prefix/logs/access.log" \
    "Open file descriptor 4: /tmp/prefix/logs/error.log" "$one"
scrape "open descriptors do not hide an error on a valgrind that does not count them" 1 "1 error(s) in valgrind.11"

# A scenario that kills a worker itself, or replaces the master with USR2.
prefix killed
report 10 3.24.0 "$none"; report 11 3.24.0
echo '2026/01/01 00:00:00 [alert] 10#0: worker process 11 exited on signal 9' >"$PROBER_PREFIX/logs/error.log"
scrape "a SIGKILL nobody declared is a failure" 1 "without an ERROR SUMMARY in valgrind.11"
PROBER_ALLOW_LOG='worker process [0-9]+ exited on signal 9' \
    scrape "a SIGKILL the scenario declares in PROBER_ALLOW_LOG is not" 0 "killed or replaced itself"
report 12 3.24.0
PROBER_ALLOW_LOG='worker process [0-9]+ exited on signal 9' \
    scrape "... and it excuses only the worker that was killed" 1 "without an ERROR SUMMARY in valgrind.12"

prefix upgraded
report 10 3.24.0 "$none"; report 11 3.24.0
echo '2026/01/01 00:00:00 [notice] 10#0: start new binary process 11' >"$PROBER_PREFIX/logs/error.log"
scrape "the child that became the new binary has no summary to write" 0 "killed or replaced itself"

# On TERM the master kills a slow worker, so prober_stop must ask with QUIT first.
prefix stop
python3 -c '
import os, signal, sys, time
def leave(sig, frame):
    open(sys.argv[1], "w").write(signal.Signals(sig).name)
    os._exit(0)
signal.signal(signal.SIGQUIT, leave)
signal.signal(signal.SIGTERM, leave)
open(sys.argv[1] + ".ready", "w").close()
time.sleep(60)' "$PROBER_PREFIX/signal" &
# shellcheck disable=SC2034  # read by prober_stop
PROBER_SERVER_PID=$!
for _ in $(seq 1 100); do [ ! -e "$PROBER_PREFIX/signal.ready" ] || break; sleep 0.1; done
prober_stop
ok "$([ "$(cat "$PROBER_PREFIX/signal")" = SIGQUIT ] && echo 0 || echo 1)" \
    "prober_stop asks a server under valgrind to leave with QUIT"

if [ "$tests_run" -ne "$PLANNED" ]; then
    diag "planned $PLANNED tests, ran $tests_run"
    exit 1
fi

[ "$failures" -eq 0 ]
