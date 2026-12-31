#!/usr/bin/env bash
#
# Shared engine for run.sh and run-scenario.sh: everything involved in booting
# a probe-enabled server, gating the run on things that would otherwise produce
# a green run that proves nothing, and tearing the server down again.
#
# This file is sourced, not executed. Functions communicate through the
# PROBER_* variables they set (documented per function) rather than through
# stdout, so callers can compose them without command substitution eating the
# TAP stream.
#
# Callers must run under `set -euo pipefail`; this file assumes it and does not
# re-assert it, because re-running `set -u` here would mask a caller that
# forgot it only until the first unset variable inside a function.

# prober_resolve FLAVOR VERSION
#
# Sets: PROBER_FLAVOR PROBER_VERSION PROBER_RESOLVED_ROOT PROBER_RESOLVED_BUILD
#       PROBER_SERVER_BIN PROBER_MODULE_PATH PROBER_RESOLVED_PORT
#
# Everything specific to the consuming module arrives through the environment,
# so these scripts are shared verbatim rather than forked per repo.
# prober_normalize_timeout_scale
#
# Validate PROBER_TIMEOUT_SCALE and canonicalize it to a base-10 integer in the
# 1..1000 range the C side (prober.c) also enforces. Called TWICE: once from
# prober_resolve, and again from run-scenario.sh AFTER the scenario's `env` file
# is sourced -- that file can set PROBER_TIMEOUT_SCALE to an unvalidated value
# after the first check, so the second call is what makes a scenario override
# safe rather than a way past the gate.
#
# Canonicalization is not cosmetic: every downstream use is a bash arithmetic
# expansion ($((50 * PROBER_TIMEOUT_SCALE))), which reads a leading-zero value
# as OCTAL -- "010" would silently become 8x the intended budget, and "008"
# would abort the expansion outright ("value too great for base") -- while
# prober.c's strtol(env, NULL, 10) reads the same string as base 10. Forcing
# base 10 with 10#... here makes the shell agree with the C, and clamps the
# shared 1..1000 contract in one place. A bad value bails loudly rather than
# defaulting to "no scaling", which would look identical to a healthy run right
# up until the valgrind timeout hits.
prober_normalize_timeout_scale() {
    local raw="${PROBER_TIMEOUT_SCALE:-1}"

    case "$raw" in
        ''|*[!0-9]*)
            echo "Bail out! PROBER_TIMEOUT_SCALE must be a positive integer"
            exit 1 ;;
    esac

    # 10#... forces base 10, so a leading-zero override cannot become octal and
    # "008" cannot abort the expansion; raw is already all-digits by the case above.
    raw=$((10#$raw))

    if [ "$raw" -lt 1 ] || [ "$raw" -gt 1000 ]; then
        echo "Bail out! PROBER_TIMEOUT_SCALE must be in 1..1000 (got $raw)"
        exit 1
    fi

    PROBER_TIMEOUT_SCALE="$raw"
}

prober_resolve() {
    PROBER_FLAVOR="${1:-nginx}"
    PROBER_VERSION="${2:-1.31.3}"
    PROBER_RESOLVED_PORT="${PROBER_PORT:-18099}"

    # PROBER_TIMEOUT_SCALE stretches every timing budget the engine owns: the
    # prober's own -t read timeout (run.sh/run-scenario.sh), the two boot
    # readiness loops just below, and prober.c's DELTA_SETTLE retry count.
    # Memcheck is 20-50x slower than a native run, so the weekly valgrind
    # consumer job sets this to ~40; missing ANY of those three spots means the
    # unscaled one times out under valgrind for harness reasons having nothing
    # to do with the module under test, and that leg gets disabled inside a
    # week -- which is the whole point of this knob existing at all.
    prober_normalize_timeout_scale

    # Rooted off this file's own location (ci/prober/lib.sh -> repo root),
    # not a cwd-relative climb: callers run from ci/prober/ but consumers
    # invoke run.sh by path, and the depth changed when ci/prober/ moved under
    # ci/. BASH_SOURCE survives both.
    PROBER_RESOLVED_ROOT="${PROBER_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
    PROBER_RESOLVED_BUILD="${PROBER_BUILD:-$PROBER_RESOLVED_ROOT/.build/${PROBER_FLAVOR}-${PROBER_VERSION}}"

    # angie names its server binary objs/angie, nginx names it objs/nginx.
    PROBER_SERVER_BIN="$PROBER_RESOLVED_BUILD/objs/nginx"
    [ "$PROBER_FLAVOR" = "angie" ] && PROBER_SERVER_BIN="$PROBER_RESOLVED_BUILD/objs/angie"

    if [ -z "${PROBER_MODULE:-}" ] || [ -z "${PROBER_DIRECTIVE:-}" ]; then
        echo "Bail out! PROBER_MODULE and PROBER_DIRECTIVE must be set --" \
             "see the header of ci/prober/run.sh"
        exit 1
    fi

    PROBER_MODULE_PATH="$PROBER_RESOLVED_BUILD/objs/$PROBER_MODULE"

    if [ ! -x "$PROBER_SERVER_BIN" ]; then
        echo "Bail out! no server binary at $PROBER_SERVER_BIN --" \
             "build $PROBER_FLAVOR $PROBER_VERSION with the test harness enabled first"
        exit 1
    fi
}

# prober_stale_so_check
#
# Bails when $PROBER_MODULE_PATH is older than any probe source under src/.
#
# Reads: PROBER_MODULE_PATH, PROBER_RESOLVED_ROOT, PROBER_ALLOW_STALE_SO.
#
# The comparison is mtime against the NEWEST src/ngx_test_probe*.{c,h}, not
# against one named file: the two s108/s140 incidents were a field added in
# ngx_test_probe.c and a pair added across the .c and .h, so pinning a single
# filename would have caught one and missed the other.
#
# PROBER_ALLOW_STALE_SO=1 lifts exactly this bail, for the deliberate case of
# driving a known-old artifact on purpose. Scoped to the literal value 1 -- one
# named gate, never a blanket off-switch, so a stray =0 cannot disable it.
#
# UNLIKE PROBER_ALLOW_LOG and PROBER_ALLOW_MULTIWORKER, this one must come from
# the CALLER'S environment, not a scenario `env` file. Those two are read by
# prober_check_conf and prober_scrape_log, which run AFTER run-scenario.sh
# sources the scenario env; this runs from prober_detect_load, which is several
# steps BEFORE it -- the load decision has to be made before anything is
# rendered or booted. A scenario cannot opt itself in, and should not want to:
# a stale artifact is a property of the developer's build tree, not of a
# scenario's requirements.
#
# Missing src/ is NOT a bail: a CONSUMER repo vendors this harness and builds
# its own module, so there is no probe source to compare against and nothing
# stale to detect. Silence there is correct, not a hole.
prober_stale_so_check() {
    if [ "${PROBER_ALLOW_STALE_SO:-0}" = "1" ]; then
        return 0
    fi

    local src_dir stale_src
    src_dir="$PROBER_RESOLVED_ROOT/src"
    [ -d "$src_dir" ] || return 0

    # ANY probe source newer than the artifact -- this is an existence test, not
    # a max-search. `-newer` already encodes the whole question ("is the .so out
    # of date?"), so the first hit settles it and the bail is identical whichever
    # match wins the traversal. Deliberately NOT sorted by mtime: naming the
    # single newest source would cost a full traversal plus a sort to change one
    # path in a diagnostic, and the multi-write pipeline that needs is the exact
    # SIGPIPE shape the -quit note below exists to avoid. The message says "is
    # older than <this source>", which is true of whichever one is reported.
    #
    # -maxdepth 1: src/ is flat, and a consumer tree underneath it must not vote
    # on this harness's artifact.
    #
    # `-print -quit`, NOT `-print | head -1`: every caller runs `set -euo
    # pipefail`, and `head -1` closes the pipe as soon as it has its line, so a
    # find with more matches still to write dies of SIGPIPE (141). pipefail
    # propagates that and `set -e` aborts the scenario, so the bail this
    # function exists to print never appears -- a guard that kills the run
    # silently instead of naming the stale artifact. -quit makes find stop after
    # the first hit itself, so nothing is ever written into a closed pipe.
    stale_src="$(find "$src_dir" -maxdepth 1 -name 'ngx_test_probe*.[ch]' \
              -newer "$PROBER_MODULE_PATH" -print -quit 2>/dev/null)"

    if [ -n "$stale_src" ]; then
        echo "Bail out! stale module artifact --" \
             "$PROBER_MODULE_PATH is older than $stale_src;" \
             "rebuild the reference module for $PROBER_FLAVOR $PROBER_VERSION" \
             "(a stale .so reports the absent-field sentinel and fails an oracle" \
             "closed, which reads as a flavor-specific bug in your diff)." \
             "Set PROBER_ALLOW_STALE_SO=1 to drive it anyway."
        exit 1
    fi
}

# prober_detect_load
#
# Sets: PROBER_LOAD -- the load_module line for the conf template, or empty.
#
# debug/module modes build a dynamic .so and need load_module; asan and
# coverage modes use --add-module and link the module into the binary, where a
# load_module line fails with "module is already loaded".
#
# Decide by looking inside the BINARY, not by whether a .so exists: switching
# build modes leaves the previous mode's .so behind in objs/, so a file-exists
# test picks the stale artifact and emits load_module for a static build.
#
# A .so that is present and carries the directive can still be STALE -- built
# before a probe field the scenario now asserts. That failure is silent and
# expensive: the probe emits the absent-field sentinel, the oracle fails closed,
# and the red lands on whichever flavor happens to hold the older artifact, so
# it reads as a flavor-specific bug in the diff under test. It cost a full
# session twice (s108: multi-worker on a .so predating `ppid`; s140:
# deploy-canary on an angie .so predating `smaps`/`fds_by_kind`), and CI never
# reproduces it -- CI rebuilds every flavor from source on every run.
# prober_stale_so_check closes that: only the DYNAMIC path needs it, because the
# static branch above reads the freshly-linked binary and never consults objs/.
prober_detect_load() {
    if grep -qa "$PROBER_DIRECTIVE" "$PROBER_SERVER_BIN"; then
        PROBER_LOAD=""                            # statically linked (asan/coverage)
    elif [ -f "$PROBER_MODULE_PATH" ] && grep -qa "$PROBER_DIRECTIVE" "$PROBER_MODULE_PATH"; then
        prober_stale_so_check
        PROBER_LOAD="load_module $PROBER_MODULE_PATH;"   # dynamic (debug/module)
    else
        echo "Bail out! neither $PROBER_SERVER_BIN nor $PROBER_MODULE_PATH carries" \
             "$PROBER_DIRECTIVE -- rebuild with the test harness enabled"
        exit 1
    fi
}

# prober_heap_env
#
# Exports ASAN_OPTIONS always, MALLOC_PERTURB_/MALLOC_CHECK_ on unsanitized
# builds.
#
# LeakSanitizer stays enabled for the real server. nginx never frees its
# configuration pool, though, so prober_boot overrides detect_leaks=0 for its
# `nginx -t` invocation only. Everything else ASan catches (use-after-free,
# overflow) stays on in both invocations.
#
# detect_odr_violation=0 is disabled for the same reason: a dynamic module and
# the nginx binary each carry their own generated *_modules.c defining the
# global `ngx_module_names`. dlopen registers both with ASan, which reports an
# ODR violation and aborts `nginx -t` before any case runs. This is inherent to
# building nginx modules dynamically under ASan, not a module defect; the two
# arrays are distinct objects and never aliased at runtime.
#
# MALLOC_PERTURB_/MALLOC_CHECK_ are glibc's own cheap heap checks, on every run
# that is NOT sanitized. They catch a class the suite otherwise cannot see:
# uninitialised reads and use-after-free get a garbage value instead of the
# zeroes a quiet heap usually hands back. Sanitizer builds are excluded rather
# than merely redundant: ASan replaces the allocator, ignores these variables,
# and MALLOC_CHECK_'s abort path can fire inside ASan's own bookkeeping.
# Decided by looking for the ASan runtime in the binary, not by the
# static/dynamic distinction -- the coverage build is also statically linked
# but is not sanitized, and would lose the check.
# Also exports PROBER_SANITIZED (1/0) so a driver can branch on it without
# repeating the detection. Scenarios need it for a different reason than the
# heap variables do: a sanitizer runtime keeps freed memory in quarantine and
# carries its own shadow bookkeeping, so any assertion about the PROCESS's
# resident size measures the sanitizer rather than the server (measured: a
# reload series that grows the master by 21 pages unsanitized grows it by 402
# under ASan). Such an assertion must be skipped there, visibly -- widening its
# band until the sanitizer fits would leave a gate that can no longer fail.
prober_heap_env() {
    export ASAN_OPTIONS="detect_leaks=1:detect_odr_violation=0:halt_on_error=1:abort_on_error=1${ASAN_OPTIONS:+:$ASAN_OPTIONS}"

    if grep -qa '__asan_\|__ubsan_' "$PROBER_SERVER_BIN"; then
        export PROBER_SANITIZED=1
    else
        export PROBER_SANITIZED=0
    fi

    if [ "$PROBER_SANITIZED" -eq 0 ]; then
        # 165 is arbitrary but deliberately odd and non-zero: as a pointer it
        # is unmapped, as a length it is implausible, as a byte it is not '\0'.
        export MALLOC_PERTURB_=165
        export MALLOC_CHECK_=3
    fi
}

# prober_gates
#
# The prober and json_test binaries are gitignored build products and this
# engine does NOT build them. An edit to prober.c that was never compiled would
# otherwise be "verified" by the binary from before the edit: a green run that
# proves nothing about the change in hand. Same failure mode as a dead harness.
#
# Then check the oracle before trusting anything it says: every rule assertion
# is evaluated against the JSON reader, so if that is broken the rules can all
# pass while proving nothing. Emitted as a bail-out rather than as extra TAP
# lines, so the plan the prober prints stays the plan the run reports.
#
# Expects to be called with CWD = the ci/prober/ directory.
prober_gates() {
    local artifact stale json_out

    # fakesrv is checked alongside the prober because a scenario's verdict
    # depends on the fake upstream behaving as its script says. A stale one
    # would be trusted forever: the faults a rebuilt script asks for would
    # silently not happen, and the scenario would pass by testing the happy
    # path under a name claiming otherwise.
    for artifact in ./prober ./json_test ./fakesrv; do
        if [ -x "$artifact" ]; then
            stale="$(find ./*.c ./*.h -newer "$artifact" 2>/dev/null || true)"

            if [ -n "$stale" ]; then
                echo "Bail out! $artifact is older than its sources --" \
                     "run ci/prober/build.sh:"
                printf '%s\n' "$stale" | sed 's/^/# /'
                exit 1
            fi
        fi
    done

    if [ -x ./json_test ]; then
        if ! json_out="$(./json_test 2>&1)"; then
            echo "Bail out! prober JSON self-test failed:"
            printf '%s\n' "$json_out" | sed 's/^/# /'
            exit 1
        fi
    else
        echo "Bail out! no json_test binary -- run ci/prober/build.sh first"
        exit 1
    fi
}

# prober_make_prefix
#
# Sets: PROBER_PREFIX -- fresh server prefix (mktemp), unless one already
# exists, in which case this is a no-op and the existing prefix is kept.
#
# Split out of prober_render_conf because the fake upstream needs the prefix
# BEFORE the conf is rendered: prober_backend_start writes its portfile,
# journal and errfile there, and the conf cannot be rendered until the backend
# has published the port that @BACKEND_PORT@ substitutes. Callers with no
# backend need not call this at all -- prober_render_conf still creates the
# prefix itself, so run.sh is unaffected.
#
# Reusing an existing prefix rather than replacing it is what makes the two
# call sites compose: a second call would otherwise strand the first prefix,
# leaking it past a cleanup that only knows the newer path.
prober_make_prefix() {
    [ -z "${PROBER_PREFIX:-}" ] || return 0

    PROBER_PREFIX="$(mktemp -d "${TMPDIR:-/tmp}/prober.XXXXXX")"
    mkdir -p "$PROBER_PREFIX/logs" "$PROBER_PREFIX/conf"

    # Ownership is recorded at creation, and ONLY here. prober_cleanup does an
    # `rm -rf` on the prefix, and the value can arrive from outside the
    # harness: run-scenario.sh exports PROBER_PREFIX to driver.sh, and a
    # scenario's `env` file is sourced into the same shell, so either can set
    # it to a directory the harness did not create and does not own. Deleting
    # that would be the harness destroying a caller's data on a normal exit.
    # A prefix we did not mktemp is used but never removed.
    PROBER_PREFIX_OWNED=1
}

# prober_render_conf TEMPLATE
#
# Sets: PROBER_PREFIX -- fresh server prefix (mktemp), conf rendered into it.
# The caller owns cleanup of $PROBER_PREFIX (run.sh and run-scenario.sh both
# install traps; a library installing its own trap would silently overwrite
# the caller's).
prober_render_conf() {
    local template="$1"

    if [ ! -f "$template" ]; then
        echo "Bail out! no conf template at $template -- a scenario needs its" \
             "own nginx.conf or a PROBER_CONF default"
        exit 1
    fi

    prober_make_prefix

    # @PREFIX@ resolves to the per-run temp prefix created just above. A
    # scenario conf needs it for pid/error_log/access_log paths: nginx resolves
    # a relative path against its compiled-in prefix, not against the rendered
    # conf, so an unsubstituted or relative path lands outside the sandbox --
    # or, as with a literal "@PREFIX@", fails open() and kills the config test.
    #
    # @PROBE@ and @PROBE_ZONE@ are the consumer's, because the probe directive
    # is module-specific: shield's is `shield_probe probezone;` and it needs a
    # `shield_ban_zone probezone:1m;` at http level to name that zone. A generic
    # scenario tree cannot hardcode either, so the consumer supplies them and
    # the scenarios only say WHERE they go. Empty is legitimate -- a module
    # whose probe needs no zone leaves PROBER_PROBE_ZONE unset.
    #
    # @BUILD_OBJS@ resolves to the build tree's objs/ dir -- the directory that
    # holds the probe .so (@LOAD@ already load_modules that one). A CONSUMER
    # scenario that must load a SECOND, module-under-test .so (e.g. an http-zstd
    # filter alongside the ref probe) references it here to write its own
    # load_module line, because the probe and the auxiliary module are built
    # into the same objs/ dir but only the probe has a dedicated macro. It is
    # empty-safe by construction: PROBER_RESOLVED_BUILD is always set by
    # prober_resolve before any conf is rendered. Scenarios that load no second
    # module simply never mention it.
    #
    # @BACKEND_PORT@ is the port a fake upstream bound, published by
    # prober_backend_start. It renders EMPTY when PROBER_BACKEND_PORT is unset,
    # and that is deliberate: a scenario with no backend is the normal case --
    # every scenario checked in today has none. Do NOT give this placeholder
    # @PROBE@'s bail-if-unset rule. @PROBE@ bails because an empty probe
    # location falls through to `location /` and the prober misreads that
    # handler's body as the probe document; an empty upstream port has no
    # equivalent silent-misdirection path, it simply fails nginx's config test
    # where the operator can read it.
    #
    # A conf that asks for @PROBE@ while the consumer supplied nothing must
    # bail, not render empty: an empty probe location falls through to
    # `location /`, the prober parses that handler's body as the probe document
    # and reports "malformed number". That misdirection is exactly the bug this
    # placeholder pair exists to end, so it fails loudly at render instead.
    if grep -q '@PROBE@' "$template" && [ -z "${PROBER_PROBE:-}" ]; then
        echo "Bail out! $template uses @PROBE@ but PROBER_PROBE is unset --" \
             "the consumer must supply its probe directive (e.g." \
             "PROBER_PROBE='shield_probe probezone;')"
        exit 1
    fi

    # Every value is escaped before it reaches sed's replacement side, where
    # `&` means "the whole matched text", `\` starts an escape and `#` closes
    # the s### expression. Unescaped, a probe directive containing `&` renders
    # the placeholder back into the output -- @PROBE@ would reach nginx as a
    # literal, which is the silent-failure mode this placeholder pair exists to
    # end. `#` is worse only in being loud. These are consumer-supplied values,
    # so the harness cannot assume they are tame.
    sed_repl() { printf '%s' "$1" | sed -e 's#[\\&/]#\\&#g' -e 's#\##\\\##g'; }

    sed -e "s#@LOAD@#$(sed_repl "$PROBER_LOAD")#" \
        -e "s#@BUILD_OBJS@#$(sed_repl "${PROBER_RESOLVED_BUILD:-}/objs")#" \
        -e "s#@PORT@#$(sed_repl "$PROBER_RESOLVED_PORT")#" \
        -e "s#@PREFIX@#$(sed_repl "$PROBER_PREFIX")#" \
        -e "s#@PROBE@#$(sed_repl "${PROBER_PROBE:-}")#" \
        -e "s#@PROBE_ZONE@#$(sed_repl "${PROBER_PROBE_ZONE:-}")#" \
        -e "s#@BACKEND_PORT@#$(sed_repl "${PROBER_BACKEND_PORT:-}")#" \
        "$template" > "$PROBER_PREFIX/conf/nginx.conf"
}

# prober_check_conf
#
# Two rendered-conf gates, each guarding an inference the engine relies on.
#
# The pid oracle compares the worker pid across each case and calls a change a
# crash. That inference only holds with ONE worker: with several, consecutive
# probe requests are answered by different live workers and every case fails on
# a server that is perfectly healthy. The conf comes from the consumer, so this
# cannot be enforced by shipping a conf -- check the rendered file instead, and
# bail rather than emit a wall of false failures. Trailing space is stripped
# separately: "worker_processes 1 ;" is valid nginx, and an untrimmed "1 "
# would not equal "1" and would bail a healthy conf.
#
# `daemon off;` is required because the engine backgrounds the binary itself
# and keeps $! as the master pid for teardown and for scenario drivers that
# send it signals. With daemon mode on, $! is a launcher that exits
# immediately: teardown kills nothing, the orphaned server keeps the port, and
# every later scenario fails on bind -- a confusing distance from the cause.
#
# PROBER_DAEMON_MODE=on inverts that one gate for the single scenario that
# CANNOT run under daemon off: a USR2 binary upgrade. nginx drops the
# NGX_CHANGEBIN signal when getppid()==ngx_parent (ngx_process.c), which always
# holds for a foreground master whose parent is prober_boot's `&` launcher, so
# the upgrade is silently ignored under daemon off. Opting in requires the
# conf to say `daemon on;` AND to write its pidfile to $PROBER_PREFIX/nginx.pid,
# because prober_boot then reads the master pid from that file instead of $!
# (the launcher exits and the master reparents away). Set it in the scenario's
# `env`, never globally: a daemonized server tracked by a stale $! is the
# orphaned-port failure this gate otherwise stops, and the scenario carries the
# pidfile-teardown contract in exchange.
# BAILING: `exit` by default, `return` under PROBER_BAIL_RETURN=1
#
# prober_check_conf and prober_boot below bail with `prober_bail_rc 1`, which
# is `exit 1` unless the caller set PROBER_BAIL_RETURN=1, in which case it is
# `return 1` from the helper.
#
# The `exit` default is the one run-scenario.sh and every scenario driver has
# always relied on, and it is the right default: a gate that fails has nothing
# left to assert, so aborting the run is the honest outcome and no caller has to
# remember to check a status.
#
# The opt-in exists for the one caller that must SURVIVE the failure in order to
# report it DIFFERENTLY: a driver arming its own negative control has to
# distinguish "the fixture could not be brought up" from "the assertion went
# red", and exit 125 rather than 1 (scenarios/fd-starve/driver.sh; mutate.sh
# maps 125 to BROKEN and any other nonzero to `caught`). Without it,
# `if ! prober_boot; then ...; fi` in such a driver is dead code -- the helper's
# own `exit 1` kills the driver before the guard body can run, and a fixture
# failure reaches mutate.sh indistinguishable from a red assertion.
#
# A shell variable and not a separate wrapper function, because there is no way
# to call a bash function in a status-tested context (`f || ...`, `if ! f`)
# without ALSO suppressing errexit for the whole of its body: a wrapper would
# silently change the execution semantics these bodies were written under. The
# helper still runs in the caller's own shell either way, so prober_boot's
# PROBER_SERVER_PID assignment still reaches the teardown that kills it -- which
# a subshell (`( prober_boot ) || ...`) would lose.
#
# Scoped, never global: the fd-starve driver sets it for exactly one call and
# unsets it immediately after, so every other gate in the same driver keeps the
# hard-bail default.
prober_bail_rc() {
    if [ "${PROBER_BAIL_RETURN:-0}" = "1" ]; then
        return "${1:-1}"
    fi
    exit "${1:-1}"
}

prober_check_conf() {
    local workers

    workers="$(sed -n 's/^[[:space:]]*worker_processes[[:space:]]\+\([^;]*\);.*/\1/p' \
        "$PROBER_PREFIX/conf/nginx.conf" | tail -n 1 | tr -d '[:space:]')"

    # PROBER_ALLOW_MULTIWORKER lets a scenario opt into worker_processes > 1.
    # It exists for exactly one shape: a scenario whose POINT is behaviour across
    # the worker set (multi-worker), where every case carries `pid_may_change` so
    # the oracle asserts "same master" (ppid) instead of "same worker" (pid) --
    # see eval_pid_stable / assert.h. Set it in the scenario's `env` file, never
    # globally: a scenario that leaves the default strict pid oracle on ITS cases
    # and also has several workers is the wall-of-false-failures this gate exists
    # to stop, and the opt-in must be a deliberate per-scenario act, not a run
    # default. The gate cannot itself verify every case uses pid_may_change (it
    # runs before any rule is parsed), so this is a contract the scenario keeps,
    # documented at its `env`; the burst of pid-mismatch failures is the loud
    # symptom if it is broken.
    if [ -n "$workers" ] && [ "$workers" != "1" ] \
       && [ "${PROBER_ALLOW_MULTIWORKER:-0}" != "1" ]; then
        echo "Bail out! worker_processes is \"$workers\", but the pid oracle" \
             "requires exactly 1 -- with several workers a healthy server reports" \
             "a different pid per request and every case fails (set" \
             "PROBER_ALLOW_MULTIWORKER=1 in the scenario env if every case uses" \
             "pid_may_change)"
        prober_bail_rc 1; return 1
    fi

    if [ "${PROBER_DAEMON_MODE:-off}" = "on" ]; then
        # The USR2 opt-in: require daemon ON, and require the pidfile at the
        # path prober_boot reads. A conf that opts in but stays daemon-off would
        # still ignore the binary upgrade; one with no pidfile leaves teardown
        # with no master to kill (the launcher's $! is gone). Both are bailed
        # rather than left to surface as a hung upgrade or a leaked process.
        if ! grep -qE '^[[:space:]]*daemon[[:space:]]+on[[:space:]]*;' \
            "$PROBER_PREFIX/conf/nginx.conf"; then
            echo "Bail out! PROBER_DAEMON_MODE=on but the conf lacks" \
                 "\"daemon on;\" -- USR2 binary upgrade is ignored under daemon" \
                 "off (getppid()==ngx_parent for a foregrounded master)"
            prober_bail_rc 1; return 1
        fi
        if ! grep -qE "^[[:space:]]*pid[[:space:]]+$PROBER_PREFIX/nginx\.pid[[:space:]]*;" \
            "$PROBER_PREFIX/conf/nginx.conf"; then
            echo "Bail out! PROBER_DAEMON_MODE=on but the conf does not set" \
                 "\"pid $PROBER_PREFIX/nginx.pid;\" -- a daemonized master is not" \
                 "\$! and teardown reads the master pid from that file"
            prober_bail_rc 1; return 1
        fi
        return 0
    fi

    if ! grep -qE '^[[:space:]]*daemon[[:space:]]+off[[:space:]]*;' \
        "$PROBER_PREFIX/conf/nginx.conf"; then
        echo "Bail out! conf lacks \"daemon off;\" -- the engine tracks the" \
             "master by \$! and a daemonized server orphans itself past teardown"
        prober_bail_rc 1; return 1
    fi
}

# prober_wait_listen HOST PORT TIMEOUT_MS
#
# Returns 0 as soon as a TCP connect to HOST:PORT succeeds, 1 if TIMEOUT_MS
# elapses first. Prints nothing: callers are inside a TAP stream.
#
# The client is bash's /dev/tcp rather than nc, for the reason recorded in
# fakesrv_test.sh's header -- nc is not installed everywhere and the
# openbsd/traditional/ncat variants differ in ways that would make a readiness
# check succeed or fail for reasons unrelated to the listener.
#
# The wait is counted in ITERATIONS of a fixed small sleep, never as a
# difference of two wall-clock readings. A clock-budget loop runs a different
# program on a loaded runner than on an idle one: the same code performs fewer
# probes when each one is slower, so a timeout becomes a property of the host
# rather than of the listener, and the resulting flake reproduces nowhere. A
# fixed step means every host performs the same number of attempts.
prober_wait_listen() {
    local host="$1" port="$2" timeout_ms="$3"
    local step_ms=50 attempts i

    # Round up, and always attempt at least once: a timeout shorter than one
    # step would otherwise report failure without ever having tried to connect,
    # which reads as "not listening" for a port that is.
    attempts=$(( (timeout_ms + step_ms - 1) / step_ms ))
    [ "$attempts" -lt 1 ] && attempts=1

    for ((i = 0; i < attempts; i++)); do
        if (exec 3<>"/dev/tcp/$host/$port") 2>/dev/null; then
            return 0
        fi
        sleep 0.05
    done

    return 1
}

# prober_probe_body HOST PORT
#
# Echo the raw response to a request to /__probe, or return 1 if no COMPLETE
# probe response could be read within the retry budget.
#
# The probe endpoint reports the state of the worker that served THAT request:
# its pid (the field eval_pid_stable, assert.c:543, compares across a case),
# its open descriptor count, and its cycle-pool counters. Reading them here
# rather than parsing `ps`, the pidfile, or /proc means a driver's notion of
# worker state is the assertion engine's notion: an oracle built on a different
# source could call a reload complete while the rule engine still disagrees
# about who answered.
#
# The completeness verdict is the presence of the `"pid"` field. It is the
# first field ngx_test_probe.c emits (:211) and every probe body carries it, so
# a body containing it is one whose emission began; the 124 branch below is what
# rejects a body whose emission did not FINISH. A partial read that stalled
# after `"pid"` therefore fails on the timeout, not here -- which is why the
# stalling-endpoint hazard documented in that branch is handled there and not by
# a second content check. Callers wanting a later field (fds, pool.*) must still
# treat a missing field as an error rather than as a zero.
#
# Deliberately hands back text rather than linking a JSON parser into shell: the
# probe body is emitted as flat one-level JSON, and a driver that needed real
# structure would be asking for the prober binary instead.
prober_probe_body() {
    local host="$1" port="$2" body pid read_rc attempt
    local attempts="${PROBER_PROBE_ATTEMPTS:-3}"

    # A single probe can lose a race the endpoint is not responsible for: the
    # connect succeeds but the peer RSTs before the GET is written (the write
    # takes SIGPIPE -> exit 141, empty body) or before the reply is read (empty
    # body, non-124). Against a real nginx under a reload this is a transient --
    # the worker IS answering, this one connection just lost the race -- and a
    # single empty read here would falsely certify "no new worker". Retry a
    # bounded number of times; each attempt is independently `timeout`-bounded,
    # so the AUD-09 finiteness property holds (worst case attempts * bound, and
    # the outer prober_signal_wait budget is still consulted between calls). A
    # 124 timeout is NOT retried within a call: it already consumed the full
    # per-attempt budget and retrying would multiply the wait; it returns to the
    # caller, whose counted budget advances and re-probes. Observed on the
    # qemu-s390x self-test leg, where the python3 stub's ghost/real accept
    # ordering makes the RST race fire deterministically.
    for (( attempt = 0; attempt < attempts; attempt++ )); do

    # The read's EXIT STATUS is deliberately ignored; only the bytes matter.
    # A server closing a `Connection: close` response commonly RSTs once it has
    # sent everything, and `cat` then exits non-zero having already delivered a
    # complete body. Gating on that status throws away good reads: it fails
    # here about half the time against a real nginx, and the symptom -- a wait
    # that never sees the new worker -- looks exactly like a reload that did
    # not happen.
    # AUD-09: the read is BOUNDED. A bare `cat <&3` blocks until the peer
    # closes, so a probe endpoint that trickles a byte at a time or holds the
    # connection open would hang this single call forever -- and because
    # prober_signal_wait's counted budget only advances between calls, the outer
    # timeout would never be consulted. A single failed reload would then eat the
    # whole CI job. `timeout` caps one probe; the 2 s bound is generous for a
    # healthy in-worker probe yet finite. The bound is `PROBER_PROBE_TIMEOUT`
    # (default 2), tunable ONLY to accommodate a slow host -- e.g. the
    # qemu-user s390x self-test leg, where an emulated python3 stub's
    # accept+reply cycle can exceed 2 s and starve the read into a false 124.
    # It stays finite on every path, so the AUD-09 property (bounded, the outer
    # budget is always eventually consulted) holds for any value.
    #
    # The read's EXIT STATUS is captured and a TIMED-OUT read is treated as a
    # failure even if a partial body arrived. A stalling endpoint can emit
    # `"pid":1234` and then hold the connection open; without this check the pid
    # would be extracted from that partial body and the probe would falsely
    # certify a reload landed. `timeout` exits 124 on expiry, so any non-zero
    # status here means the peer did not deliver a complete response in the
    # budget, which is "no answer" -- not a pid to trust.
        # `trap '' PIPE` is load-bearing: a probe endpoint that answers WITHOUT
        # reading the request (writes its reply and closes -- as the self-test
        # stub does, and as a real server legitimately may on a `Connection:
        # close` response) can close the socket before this `printf` finishes
        # writing the GET. The write then takes SIGPIPE and, unhandled, kills
        # this command-substitution subshell -- discarding the reply that had
        # already arrived in the socket buffer (observed as a deterministic
        # rc=141 empty body on the qemu-s390x leg). Ignoring SIGPIPE lets the
        # write fail quietly and the `cat` still drain the buffered body.
        body="$(trap '' PIPE; exec 3<>"/dev/tcp/$host/$port" 2>/dev/null && {
            printf 'GET /__probe HTTP/1.1\r\nHost: prober\r\nConnection: close\r\n\r\n' >&3 2>/dev/null
            timeout "${PROBER_PROBE_TIMEOUT:-2}" cat <&3
        } 2>/dev/null)"
        read_rc=$?

        # A non-zero status is only a "no answer" verdict when it is the TIMEOUT
        # (124). A clean `Connection: close` commonly RSTs after the full body
        # and cat exits non-zero HAVING delivered everything -- the case the
        # original code documents -- so that status must NOT reject a complete
        # body. On the timeout code, fail outright (see the no-retry-on-124 note
        # above); on any other non-zero, fall through and let the pid-extraction
        # be the verdict (a complete body still has its pid; a partial one does
        # not).
        if [ "$read_rc" -eq 124 ]; then
            return 1
        fi

        # `"pid": 1234` -- tolerate any spacing the emitter might use, though
        # ngx_test_probe.c:203 emits `"pid":%P` with none.
        pid="$(printf '%s' "$body" | grep -o '"pid"[[:space:]]*:[[:space:]]*[0-9]\+' \
               | grep -o '[0-9]\+$' | head -1)"

        # A pid was extracted -- that IS the success verdict, and the whole body
        # is what the caller gets (prober_probe_pid re-greps the pid from it).
        if [ -n "$pid" ]; then
            printf '%s\n' "$body"
            return 0
        fi
        # No pid this attempt: an unreachable port, a lost RST race (empty
        # body), or a complete body genuinely lacking the field. The first two
        # are transient and worth a retry; the last will fail every attempt and
        # correctly returns 1 once the retries are exhausted.
    done

    # Every attempt failed to yield a pid: no worker pid could be established.
    return 1
}

# prober_probe_pid HOST PORT
#
# Echo the worker pid that answered a request to /__probe, or return 1. Thin
# wrapper over prober_probe_body so that the retry/timeout discipline lives in
# exactly one place: a second copy of that loop is how the two halves of a
# harness drift apart.
prober_probe_pid() {
    local body
    body="$(prober_probe_body "$1" "$2")" || return 1
    prober_probe_field "$body" pid
}

# prober_probe_field BODY NAME
#
# Echo the value of the flat numeric probe field NAME, or return 1 if it is
# absent. Nested fields are addressed by their LEAF name (`cycle_used`, not
# `pool.cycle_used`): the emitted names are unique across the whole body, and a
# path-aware matcher in shell would be the JSON parser this deliberately is not.
#
# Returning 1 on absence rather than echoing an empty string is load-bearing.
# A caller doing arithmetic on a missing field would read it as 0, and a 0 is a
# perfectly plausible delta -- so a probe body that silently lost a field (an
# older module .so, a build without the counter) would certify "nothing grew"
# instead of failing. Absent must be distinguishable from zero.
prober_probe_field() {
    local body="$1" name="$2" val

    # Bounded to the field's own value: `"name" : 123`, tolerating any spacing,
    # and anchored on the quoted name so `cycle_used` cannot be matched by a
    # longer field that merely ends with it.
    val="$(printf '%s' "$body" \
           | grep -o "\"$name\"[[:space:]]*:[[:space:]]*[0-9]\+" \
           | grep -o '[0-9]\+$' | head -1)"

    [ -n "$val" ] || return 1
    printf '%s\n' "$val"
}

# prober_probe_normalize BODY
#
# Echo a normalized rendering of a probe BODY for the nginx-vs-angie flavor
# differential (scenarios/flavor-differential): every field that is legitimate
# to differ across flavor, across a flavor's own release line, or across an
# unrelated environment/run axis is replaced with a fixed placeholder token;
# every FLAVOR-INVARIANT field is passed through untouched. Two documents that
# agree on every invariant field become byte-identical after this, regardless
# of which flavor or which run produced them -- which is exactly the property
# a checked-in golden needs in order to be a real cross-flavor assertion
# rather than a coin flip on unrelated noise.
#
# MASKED (replaced with a fixed token -- legitimately differs, not a bug):
#   flavor             IS the axis under test: "nginx" vs "angie" by design.
#                       Structural presence/shape is asserted by the caller
#                       instead (a nonempty quoted string), never the literal
#                       value, or the golden could only ever match one flavor.
#   flavor_version     differs by construction between nginx 1.28.0/1.29.0 and
#                       angie 1.12.0, and again on the next release of any of
#                       them.
#   pid, ppid          OS-assigned; a different value every boot on either
#                       flavor.
#   config_generation   a process-global counter (see ngx_test_probe.h): its
#                       baseline depends on how many times THIS worker's
#                       master has loaded config before the probe fired, a
#                       run/harness artifact, not a flavor property.
#   pool.cycle_used,    MEASURED to differ (3 runs each, both stable but
#   pool.cycle_blocks,  disagreeing): nginx 1.29.0 and angie 1.12.0 allocate a
#   pool.cycle_large    different amount from the cycle pool during their own
#                       startup / module init on an otherwise-identical conf.
#                       A genuine per-flavor startup difference, not a leak.
#   fds,                ENVIRONMENT-fragile, not flavor-invariant. Locally both
#   connections.free    flavors read fds=10 / free=13, but the CI matrix legs
#                       (nginx 1.28.0/1.29.0/angie 1.12.0 + the ASan leg) all
#                       disagreed with a golden pinning those absolutes: the
#                       open-fd baseline at probe time depends on the runner's
#                       inherited fds, the build's own descriptors (ASan opens
#                       its own), and per-release listener/log fd handling --
#                       none of it a cross-flavor property. connections.free is
#                       total minus in-use, so it moves with the same fd noise.
#                       (An earlier note called both "MEASURED identical"; that
#                       was a single-host measurement mistaken for an invariant
#                       -- the CI legs are the wider sample that refuted it.)
#   fds_by_kind.*       the same fd total split by kind -- environment-fragile
#                       for the same reasons fds is, only more so: the runner's
#                       inherited descriptors, ASan's own fds, and per-release
#                       listener/log handling land in different buckets. Never a
#                       cross-flavor property.
#   smaps.pss,          RSS lineage. Depends on kernel version, page-cache
#   smaps.private_dirty  sharing, glibc arena chunking and ASLR -- an absolute
#                       differential over these is pure noise. The rss-slope
#                       scenario asserts their SLOPE (a property of the leak, not
#                       the absolute), which is the flavor-independent claim.
#   pool.cycle_cleanup   the cleanup-handler count is a per-flavor startup detail
#                       (nginx and angie register a different set of cycle-pool
#                       cleanups during module init), like cycle_used above.
#
# INVARIANT (passed through untouched -- both flavors must produce the exact
# same value on a freshly booted, request-free server, or the diff reds):
#   page_size           ngx_pagesize; same host/libc/getconf(_SC_PAGESIZE) for
#                       both binaries -- this is the "opposite" case the
#                       driver's mutation proof checks (host-dependent, not
#                       flavor-dependent; masking it would be wrong in the
#                       other direction).
#   connections.total   worker_connections from the shared conf template,
#                       echoed back structurally -- both flavors render the
#                       same template, so this must be identical or the
#                       config layer itself diverged. Unlike free/fds this is
#                       a pure config echo, not a runtime fd count.
#   zone.present        no zone is configured in this scenario's conf, so both
#                       flavors must report false.
#
# Deliberately no JSON parser: same discipline as prober_probe_field, and for
# the same reason -- the document is flat enough that a handful of sed
# substitutions is simpler and more auditable than linking a parser into
# shell.
prober_probe_normalize() {
    local body="$1"

    printf '%s' "$body" \
        | sed -E \
            -e 's/"flavor"[[:space:]]*:[[:space:]]*"[^"]*"/"flavor":"MASKED"/' \
            -e 's/"flavor_version"[[:space:]]*:[[:space:]]*"[^"]*"/"flavor_version":"MASKED"/' \
            -e 's/"pid"[[:space:]]*:[[:space:]]*[0-9]+/"pid":MASKED/' \
            -e 's/"ppid"[[:space:]]*:[[:space:]]*[0-9]+/"ppid":MASKED/' \
            -e 's/"config_generation"[[:space:]]*:[[:space:]]*[0-9]+/"config_generation":MASKED/' \
            -e 's/"cycle_used"[[:space:]]*:[[:space:]]*[0-9]+/"cycle_used":MASKED/' \
            -e 's/"cycle_blocks"[[:space:]]*:[[:space:]]*[0-9]+/"cycle_blocks":MASKED/' \
            -e 's/"cycle_large"[[:space:]]*:[[:space:]]*[0-9]+/"cycle_large":MASKED/' \
            -e 's/"cycle_cleanup"[[:space:]]*:[[:space:]]*-?[0-9]+/"cycle_cleanup":MASKED/' \
            -e 's/"free"[[:space:]]*:[[:space:]]*[0-9]+/"free":MASKED/' \
            -e 's/"fds"[[:space:]]*:[[:space:]]*-?[0-9]+/"fds":MASKED/' \
            -e 's/"socket"[[:space:]]*:[[:space:]]*-?[0-9]+/"socket":MASKED/' \
            -e 's/"file"[[:space:]]*:[[:space:]]*-?[0-9]+/"file":MASKED/' \
            -e 's/"anon"[[:space:]]*:[[:space:]]*-?[0-9]+/"anon":MASKED/' \
            -e 's/"other"[[:space:]]*:[[:space:]]*-?[0-9]+/"other":MASKED/' \
            -e 's/"pss"[[:space:]]*:[[:space:]]*-?[0-9]+/"pss":MASKED/' \
            -e 's/"private_dirty"[[:space:]]*:[[:space:]]*-?[0-9]+/"private_dirty":MASKED/'
}

# prober_stimulus_get HOST PORT PATH
#
# Issue one bounded GET to PATH and discard the body. The slope oracle's unit of
# "one operation": the thing whose repetition a resource is asserted NOT to grow
# with. Bounded by PROBER_PROBE_TIMEOUT like every other read here so a stalling
# server cannot hang the sweep, and SIGPIPE-ignored for the same reason
# prober_probe_body is (a Connection: close peer may close before the write
# finishes). The return status is ignored on purpose -- a stimulus request only
# has to REACH the worker to make it do the per-op work; whether it 200s or 404s
# is the scenario's concern, not the slope's.
prober_stimulus_get() {
    local host="$1" port="$2" path="$3"

    ( trap '' PIPE
      exec 3<>"/dev/tcp/$host/$port" 2>/dev/null && {
          printf 'GET %s HTTP/1.1\r\nHost: prober\r\nConnection: close\r\n\r\n' \
              "$path" >&3 2>/dev/null
          timeout "${PROBER_PROBE_TIMEOUT:-2}" cat <&3 >/dev/null 2>&1
      } ) 2>/dev/null
    return 0
}

# prober_slope_check HOST PORT FIELD PATH WARMUP SAMPLES MAX_PER_OP
#
# The third resource-scoreboard oracle (per plan.md P2-E, after per-operation
# delta = `delta` and suite-origin bound = `probe_baseline`): the POST-WARMUP
# SLOPE. A single request's delta can be zero by luck (an allocation freed by the
# next request, a page reclaimed) or hidden by a startup one-off; a slope over
# many operations after the server has warmed up is what a slow, steady leak
# actually looks like. This asserts that, once WARMUP operations have settled the
# server, FIELD grows by no more than MAX_PER_OP per operation across the next
# SAMPLES operations.
#
# Emits a `# `-prefixed TAP diagnostic on failure and returns 1; returns 0 on
# pass. Meant to be called from a scenario driver.sh (the slope/soak cadence is
# weekly per the plan, not the PR path), which prints the ok/not ok line itself.
#
# DESIGN NOTES, each guarding a way this oracle could measure nothing:
#
#  * FAIL CLOSED ON THE SENTINEL. FIELD is read with prober_probe_field, which
#    matches only [0-9]+ and so returns FAILURE (not -1) on the unavailable
#    sentinel the /proc fields render. A sample that cannot be read aborts the
#    sweep with a diagnostic rather than being treated as 0 -- a -1 read as 0
#    would flatten a real slope to nothing. Absent-vs-zero is the same hazard
#    prober_probe_field documents; here it is load-bearing twice over.
#
#  * WARMUP IS DISCARDED, NOT AVERAGED IN. The first allocations after boot are a
#    one-off (lazy zone init, first-request buffers); folding them into the slope
#    would show a leak on a healthy server (reload-soak's trap, in reverse). The
#    baseline is the field AFTER warmup, and the slope is measured from there.
#
#  * MEASURED PER OPERATION, NOT PER WALL-SECOND. SAMPLES is a fixed count and
#    every step is one stimulus GET, so the sweep runs the same program on a
#    loaded runner as an idle one -- the counted-iteration discipline the rest of
#    this file uses so a flake reproduces somewhere.
#
#  * SLOPE, NOT ENDPOINT DELTA. The bound is on growth per operation -- so a
#    single transient blip is amortised while a steady climb is not, which is the
#    difference between noise and a leak.
#
#  * ENFORCED AS TOTAL vs BUDGET, NOT AS A TRUNCATED AVERAGE. The check is
#    (last - baseline) <= MAX_PER_OP * SAMPLES. Dividing the growth by SAMPLES
#    first would truncate toward zero and floor any sub-SAMPLES growth to 0/op,
#    which made a "MAX_PER_OP=0, exactly flat" oracle accept up to SAMPLES-1
#    units of real growth. The per-op figure in the output is informational.
prober_slope_check() {
    local host="$1" port="$2" field="$3" path="$4"
    local warmup="$5" samples="$6" max_per_op="$7"
    local i body baseline last val slope growth budget
    local slope_q slope_r over growth_str

    if [ "$samples" -lt 1 ]; then
        echo "# slope: SAMPLES must be >= 1 (got $samples)"
        return 1
    fi

    # Warm the server: run the per-op stimulus WARMUP times and throw the
    # readings away. The baseline is taken after the last warmup op.
    for (( i = 0; i < warmup; i++ )); do
        prober_stimulus_get "$host" "$port" "$path"
    done

    body="$(prober_probe_body "$host" "$port")" || {
        echo "# slope: probe unreadable at baseline"
        return 1
    }
    baseline="$(prober_probe_field "$body" "$field")" || {
        echo "# slope: field \"$field\" unavailable at baseline" \
             "(sentinel or absent) -- cannot measure a slope over it"
        return 1
    }

    last="$baseline"

    # Post-warmup sweep: one operation, one sample, SAMPLES times.
    for (( i = 0; i < samples; i++ )); do
        prober_stimulus_get "$host" "$port" "$path"

        body="$(prober_probe_body "$host" "$port")" || {
            echo "# slope: probe unreadable at sample $((i + 1))"
            return 1
        }
        val="$(prober_probe_field "$body" "$field")" || {
            echo "# slope: field \"$field\" unavailable at sample" \
                 "$((i + 1)) (sentinel or absent)"
            return 1
        }
        last="$val"
    done

    # The assertion is on TOTAL growth against the budget the per-op bound
    # allows, NOT on a per-op average computed by integer division.
    #
    # WHY NOT (last - baseline) / samples: that division truncates toward zero,
    # so it floors any growth smaller than SAMPLES to 0/op. With the standard
    # SAMPLES=30 an oracle documented as "exactly flat" (MAX_PER_OP=0) silently
    # tolerated up to 29 bytes of total growth, and a MAX_PER_OP=4 bound
    # tolerated up to 4 + 29/30 per op -- a slow leak below one unit per op was
    # invisible to every consumer. Multiplying out instead keeps the bound
    # meaning exactly what the callers' comments claim: growth may not exceed
    # MAX_PER_OP for each of the SAMPLES operations.
    growth=$(( last - baseline ))

    # The verdict is `growth > max_per_op * samples`, but that product is NOT
    # computed: bash arithmetic wraps silently at intmax_t, and a wrapped
    # product flips the sense of the comparison. An absurd bound
    # (max_per_op=-307445734561825861, samples=30) mathematically means "must
    # shrink enormously" but multiplies out to a large POSITIVE budget, so a
    # flat field would pass a bound designed to be unsatisfiable. Nothing in
    # tree passes a value near that today -- both callers read a small integer
    # from the environment -- but a fail-open on a corrupted bound is precisely
    # the failure this helper exists to prevent, and the guard costs one
    # division.
    #
    # Compare via quotient and remainder instead, which stays in range for any
    # representable operands: with q and r from truncating division,
    # growth > max_per_op * samples  <=>  q > max_per_op, or q == max_per_op
    # with a remainder that pushes it over. r is exact and takes growth's sign
    # (bash truncates toward zero), so a positive remainder means "above q".
    slope_q=$(( growth / samples ))
    slope_r=$(( growth - slope_q * samples ))

    if [ "$slope_q" -gt "$max_per_op" ]; then
        over=1
    elif [ "$slope_q" -eq "$max_per_op" ] && [ "$slope_r" -gt 0 ]; then
        over=1
    else
        over=0
    fi

    # Reported per-op figure only. Rounded toward POSITIVE INFINITY (ceiling),
    # which is the rounding the `<=` bound implies: the printed number must
    # never read as satisfying a bound the exact average fails. Rounding away
    # from zero instead would render -5/10 as "-1/op" beside "want <= -1/op"
    # on a line that FAILED, since -0.5 does not satisfy <= -1. Ceiling gives
    # "0/op" there, which is above the bound and agrees with the verdict.
    if [ "$slope_r" -gt 0 ]; then
        slope=$(( slope_q + 1 ))
    else
        slope="$slope_q"
    fi

    # Sign is formatted rather than hardcoded: growth is negative whenever the
    # field shrank, and a literal "+" would render that as "+-5".
    if [ "$growth" -gt 0 ]; then
        growth_str="+${growth}"
    else
        growth_str="${growth}"
    fi

    # Only for the message -- the verdict above never forms this product. It
    # can still wrap on an absurd bound, so say what was asked for, not a
    # wrapped total.
    budget="${max_per_op}/op over ${samples} ops"

    if [ "$over" -eq 1 ]; then
        echo "# slope: \"$field\" $baseline -> $last over $samples ops" \
             "= ${growth_str} total (~${slope}/op)," \
             "want <= ${budget}"
        return 1
    fi

    echo "# slope: \"$field\" $baseline -> $last over $samples ops" \
         "= ${growth_str} total (~${slope}/op)," \
         "within ${budget}"
    return 0
}

# prober_signal_wait SIG PID HOST PORT TIMEOUT_MS
#
# Send SIG to the master, then wait until the reload has actually been ABSORBED
# -- a new worker is answering -- and return 0. Return 1 on timeout.
#
# Why this is not `kill -HUP $pid; sleep 1`:
#
# A signal is asynchronous. kill(1) returns as soon as the signal is queued,
# long before the master has forked a new worker, and well before the OLD
# worker has finished the requests it already had in flight. A scenario that
# asserts anything after a bare `kill` is asserting against whichever of the
# two workers happened to win a race, and it will pass on an idle box and fail
# on a loaded one -- the failure nobody can reproduce.
#
# The oracle is the probe endpoint's own pid field: before the signal we record
# which worker is serving, then poll until a DIFFERENT pid answers. That is the
# definition of "the reload landed" that agrees with the assertion engine, and
# it needs no new C and no pidfile parsing.
#
# Fixed 50 ms steps with a counted iteration budget, never a wall-clock diff.
# A clock-budget loop runs a different program on a loaded runner than on an
# idle one, so a timeout flake reproduces nowhere; prober_wait_listen above
# takes the same shape for the same reason.
#
# NOTE for scenario authors: after this returns, the worker pid HAS changed on
# purpose. The worker-survival oracle runs on every prober case and its strict
# form calls that a crash, so any case spanning this call must carry
# `pid_may_change`, which relaxes it to "still a child of the same master".
# Cases before and after the reload should NOT carry it -- the strict form is
# still the stronger assertion, and the directive is per-case so that the
# relaxation is scoped to the boundary itself.
#
# It does NOT catch a crash: a SIGKILLed worker's replacement has the same
# master as a reloaded one, so a segfault inside the spanning case reads as ok.
# If the scenario has to catch that too, assert it separately.
prober_signal_wait() {
    local sig="$1" pid="$2" host="$3" port="$4" timeout_ms="$5"
    local step_ms=50 attempts i before after

    # Record the serving worker BEFORE signalling. Failing here is fatal to the
    # wait rather than silently degrading to a sleep: without a `before` value
    # there is nothing for "a different pid answered" to be different from, and
    # returning 0 anyway would hand the caller a reload that may not have
    # happened -- the vacuous-gate shape this repo keeps re-learning.
    before="$(prober_probe_pid "$host" "$port")" || return 1

    kill -"$sig" "$pid" 2>/dev/null || return 1

    attempts=$(( (timeout_ms + step_ms - 1) / step_ms ))
    [ "$attempts" -lt 1 ] && attempts=1

    for ((i = 0; i < attempts; i++)); do
        sleep 0.05

        # A reloading master briefly has no worker able to answer; a failed
        # probe is "not yet", not a verdict. Only a SUCCESSFUL read of a
        # different pid ends the wait.
        after="$(prober_probe_pid "$host" "$port")" || continue

        if [ "$after" != "$before" ]; then
            return 0
        fi
    done

    return 1
}

# prober_drain_wait MASTER_PID WANT_WORKERS TIMEOUT_MS
#
# Wait until the master has exactly WANT_WORKERS direct children, i.e. every
# worker belonging to a previous cycle has finished shutting down. Return 0 when
# that holds, 1 on timeout, 2 when the child count cannot be observed on this
# host (no pgrep) -- which callers must surface as a VISIBLE skip rather than
# treat as drained.
#
# Why a reload is not finished when prober_signal_wait returns: that helper's
# verdict is "a NEW worker is answering", which becomes true the moment the new
# cycle's worker accepts. The OLD worker is still alive at that instant, draining
# whatever it had in flight, and while it lives the master still holds its
# channel socketpair and the new worker still holds the inherited channel fds of
# every other live worker. Any descriptor or memory measurement taken in that
# window therefore counts a transient that belongs to no cycle in particular:
# measured on this box, a post-reload worker read fds=10, 11 or 12 across
# repeated runs of the same series purely by how far the old worker had got.
# That is the classic shape of a scenario that "fails on a loaded runner only" --
# the reason this repo waits on falsifiable oracles instead of sleeping.
#
# Fixed 50 ms steps with a counted iteration budget, never a wall-clock diff --
# same discipline, and for the same reason, as prober_wait_listen and
# prober_signal_wait.
prober_drain_wait() {
    local master="$1" want="$2" timeout_ms="$3"
    local step_ms=50 attempts i n

    command -v pgrep >/dev/null 2>&1 || return 2

    attempts=$(( (timeout_ms + step_ms - 1) / step_ms ))
    [ "$attempts" -lt 1 ] && attempts=1

    for ((i = 0; i < attempts; i++)); do
        # `pgrep -P` lists direct children only, which for an nginx master is
        # exactly its worker/helper set. Counting lines rather than parsing pids
        # keeps this independent of process names, which differ between nginx
        # and angie and are localised in neither.
        n="$(pgrep -P "$master" 2>/dev/null | wc -l)"
        [ "$n" -eq "$want" ] && return 0
        sleep 0.05
    done

    return 1
}

# prober_config_wait HOST PORT WAS_GEN STREAK TIMEOUT_MS
#
# Wait until the probe reports a config_generation GREATER than WAS_GEN, and
# keeps reporting that same new value for STREAK consecutive reads. Echo the
# settled generation and return 0; return 1 on timeout, 2 when the probe body
# carries no config_generation field at all -- which callers must surface as a
# VISIBLE skip, never as agreement.
#
# WHAT THIS CATCHES THAT prober_signal_wait AND prober_drain_wait DO NOT.
# Those two answer "is a new worker answering" and "have the old cycle's
# workers gone". Neither one asks WHICH CONFIG the answering worker is running.
# A worker can satisfy both while still serving the OLD configuration: a reload
# that the master rejected (a config that fails to parse leaves the running
# cycle exactly as it was, and the old worker keeps answering), or a second
# reload arriving while the first is still being absorbed. A scenario that then
# asserts on "the new config's behaviour" is asserting against the old one, and
# it passes or fails on timing -- the race this gate exists to remove.
#
# WHY A STREAK RATHER THAN A SINGLE READ. During a reload two workers are
# briefly alive at once, from two different cycles, and the connection this
# helper opens is answered by whichever accepts first. A single read that
# happens to land on the new worker certifies the reload settled while the old
# worker is still taking traffic; the very next request can still reach the old
# config. Requiring the same new value STREAK times in a row makes that
# vanishingly unlikely without ever sleeping on a guess: each read is a fresh
# connection, so the streak samples the accept path repeatedly rather than
# re-reading one cached answer. The streak RESETS on any disagreeing read, so a
# flapping server can never accumulate one.
#
# The streak is a probabilistic argument, and deliberately paired with
# prober_drain_wait rather than offered as a replacement for it: drain is the
# deterministic half ("the old worker is gone, so no read CAN reach it"),
# generation is the half drain cannot supply ("the worker that remains is
# running the config we just loaded"). A caller wanting both properties calls
# both, which is what the reload-config-version scenario does.
#
# A counted iteration budget, never a wall-clock diff -- same discipline as
# prober_wait_listen, prober_signal_wait, prober_drain_wait. The 50 ms step is
# paid only by an iteration that did NOT advance the streak, so TIMEOUT_MS is a
# floor on the waiting time rather than an exact wall-clock bound: a run that
# spends its iterations on back-to-back streak reads takes longer than
# TIMEOUT_MS to exhaust them, each read being independently bounded by
# prober_probe_body's own timeout. Finiteness -- the property that matters and
# the one AUD-09 asks for -- holds either way, because every path through the
# loop consumes an iteration from a fixed budget.
prober_config_wait() {
    local host="$1" port="$2" was="$3" streak="$4" timeout_ms="$5"
    local step_ms=50 attempts i body gen seen=0 run=0 settled=

    attempts=$(( (timeout_ms + step_ms - 1) / step_ms ))
    [ "$attempts" -lt 1 ] && attempts=1

    for ((i = 0; i < attempts; i++)); do
        # A failed probe is NOT a disagreement: mid-reload the endpoint can
        # legitimately refuse a connection for an instant. Treat it as "no
        # sample" and retry, but do not let it extend the streak either --
        # otherwise an endpoint that answers once and then dies would settle.
        if body="$(prober_probe_body "$host" "$port" 2>/dev/null)" \
           && gen="$(prober_probe_field "$body" config_generation 2>/dev/null)"; then

            # An absent field is a different failure from a stale value, and
            # must not be retried into a timeout: the module .so predates the
            # counter, so no amount of waiting will produce one. Distinguish it
            # on the FIRST successful body read.
            seen=1

            if [ "$gen" -gt "$was" ]; then
                if [ "$run" -eq 0 ] || [ "$gen" -eq "$settled" ]; then
                    settled="$gen"
                    run=$((run + 1))
                else
                    # A different new generation than the one being counted:
                    # another reload landed mid-streak. Start counting THAT one.
                    settled="$gen"
                    run=1
                fi

                if [ "$run" -ge "$streak" ]; then
                    printf '%s\n' "$settled"
                    return 0
                fi

                # A read that ADVANCED the streak is not slept on. The streak
                # exists to sample the accept path repeatedly while both cycles
                # can still answer, and spacing those samples 50 ms apart would
                # make a STREAK of 20 cost a second of pure sleeping while
                # sampling the very window it is trying to catch less densely.
                # Back-to-back is both faster and a stronger test.
                continue
            fi

            run=0
        fi

        # Only a read that did not advance the streak waits: a stale generation
        # or an endpoint that would not answer. That is the case where there IS
        # something to wait for.
        sleep 0.05
    done

    # Distinguish "this build has no such field" (2, a visible skip) from "the
    # generation never advanced" (1, a real failure). `seen` is set only where a
    # body was read AND the field parsed out of it, so seen==0 means either the
    # endpoint never answered or it answered without the field. One final probe
    # separates those two: a body that reads but carries no config_generation is
    # the capability gap; anything else is a timeout.
    if [ "$seen" -eq 0 ] && body="$(prober_probe_body "$host" "$port" 2>/dev/null)"; then
        prober_probe_field "$body" config_generation >/dev/null 2>&1 || return 2
    fi

    return 1
}

# prober_port_owner_pids HOST PORT
#
# Print the pid(s) with a LISTEN socket on HOST:PORT, one per line; print
# nothing and return 1 if none is listening. Return 2 when ownership cannot be
# determined on this host (no working `ss`, and no readable /proc/net/tcp*) --
# callers must treat that as a VISIBLE skip, never as agreement, same contract
# as prober_drain_wait's pgrep gap.
#
# Why this exists: kill -0 on our own recorded pid proves our process is
# ALIVE, never that it is the process holding the port. nginx retries bind()
# on EADDRINUSE (logging [emerg]/[notice] and sleeping) instead of exiting, so
# a squatter already on the port answers every connect while our master sits
# in its retry sleep -- alive, correctly recorded, and not listening on
# anything. See memory/lessons/feedback-orphaned-server-on-test-port-silently-
# answers-your-experiment.md for the incident this closes.
#
# ss first: it names the pid directly and is what every human check in that
# lesson uses. Fall back to /proc/net/tcp[6] inode matching only when ss is
# absent or refuses -p (unprivileged callers can still read their OWN
# processes' inodes; a foreign listener owned by another uid would be invisible
# to the fallback too, but that case already returns "not ours" downstream --
# the fallback only needs to recognise OUR OWN pid).
prober_port_owner_pids() {
    local host="$1" port="$2" hex_port pids

    if command -v ss >/dev/null 2>&1; then
        # -H drops the header, -p asks for the owning process, -l/-t/-n restrict
        # to listening TCP sockets reported numerically. `sport = :PORT` matches
        # on port alone, deliberately: nginx binds the HOST this repo passes,
        # but a squatter is not obliged to bind the same address, and the whole
        # point of this check is to catch whatever already holds the port.
        # `|| true` on the whole pipeline is load-bearing under `set -e` +
        # `pipefail`, which every caller of this function runs: grep -o exits
        # 1 when the port is free (nothing to match), and an unguarded
        # assignment from a failing command substitution aborts the CALLING
        # SCRIPT right here rather than letting this function return 1 --
        # exactly backwards from the "port is free" case this branch exists to
        # report. Verified: without the guard, calling this on a free port
        # kills the caller outright instead of returning.
        pids="$(ss -lptnH "sport = :$port" 2>/dev/null \
            | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u)" || true
        if [ -n "$pids" ]; then
            printf '%s\n' "$pids"
            return 0
        fi
        # ss ran and found nothing: either the port is free, or ss lacks
        # permission to show the owning pid for a socket it can still see as
        # LISTEN. Distinguish those before falling back, or a permission gap
        # would silently read as "port is free".
        if ss -ltnH "sport = :$port" 2>/dev/null | grep -q .; then
            return 2
        fi
        return 1
    fi

    # No ss on this host: read /proc/net/tcp and /proc/net/tcp6 directly. Field
    # 2 is "local_address:local_port" in hex; field 4 is st (0A = TCP_LISTEN);
    # field 10 is the socket inode, which /proc/<pid>/fd/* symlinks back to
    # "socket:[inode]" for whichever pid holds it.
    [ -r /proc/net/tcp ] || return 2
    hex_port="$(printf '%04X' "$port")"
    local inode line st local_port fd link
    local inodes=""
    for f in /proc/net/tcp /proc/net/tcp6; do
        [ -r "$f" ] || continue
        while read -r line; do
            # Deliberately unquoted: /proc/net/tcp's fields are single-space
            # separated by the kernel, and this line is exactly what set --
            # is for -- splitting it into positionals to index by field number.
            # shellcheck disable=SC2086
            set -- $line
            local_port="${2#*:}"
            st="$4"
            inode="${10}"
            [ "$st" = "0A" ] || continue
            [ "$local_port" = "$hex_port" ] || continue
            [ -n "$inode" ] && inodes="$inodes $inode"
        done < <(tail -n +2 "$f" 2>/dev/null)
    done
    [ -n "$inodes" ] || return 1

    pids=""
    for d in /proc/[0-9]*; do
        [ -d "$d/fd" ] || continue
        for fd in "$d/fd"/*; do
            [ -e "$fd" ] || continue
            link="$(readlink "$fd" 2>/dev/null)" || continue
            case "$link" in
                socket:\[*\])
                    for inode in $inodes; do
                        if [ "$link" = "socket:[$inode]" ]; then
                            pids="$pids ${d#/proc/}"
                        fi
                    done
                    ;;
            esac
        done
    done
    [ -n "$pids" ] || return 2
    # Deliberately unquoted: $pids is a space-joined accumulator (possibly with
    # duplicate pids across tcp/tcp6), and this re-splits it into one pid per
    # line for sort -u -- quoting it would print the whole accumulator as one
    # line and sort -u would have nothing to dedupe.
    # shellcheck disable=SC2086
    printf '%s\n' $pids | sort -u
    return 0
}

# prober_assert_port_owned MASTER_PID
#
# Confirm the listener on $PROBER_RESOLVED_PORT belongs to MASTER_PID or one of
# its direct children (nginx workers are children of the master; the daemon-on
# adopted master pid is the one prober_boot already read from nginx.pid).
# Return 0 when ownership is confirmed, 1 when the port is owned by a DIFFERENT
# pid (the stale-listener case), 2 when ownership cannot be determined on this
# host (no ss, no /proc/net/tcp, or no pgrep to list children) -- a VISIBLE
# skip the caller must log, never a silent pass.
prober_assert_port_owned() {
    local master="$1" owners rc kids want

    # `|| rc=$?` (not a trailing `rc=$?` on its own line) is load-bearing:
    # prober_port_owner_pids legitimately returns 1 or 2, and every caller of
    # THIS function runs under `set -e` -- an unguarded assignment from a
    # nonzero return aborts the caller before `rc=$?` is ever reached, the same
    # class of bug this function's own helper just needed fixing for.
    owners="$(prober_port_owner_pids 127.0.0.1 "$PROBER_RESOLVED_PORT")" && rc=0 || rc=$?
    [ "$rc" -eq 2 ] && return 2
    if [ "$rc" -ne 0 ] || [ -z "$owners" ]; then
        # The readiness loop already required a successful connect before
        # calling here, so "nobody is listening" now means the listener went
        # away between that connect and this check -- report it the same as a
        # foreign owner rather than silently agreeing.
        echo "$owners"
        return 1
    fi

    want="$master"
    if command -v pgrep >/dev/null 2>&1; then
        # `|| true`: pgrep -P exits 1 when the master has no children yet
        # (the common daemon-off single-process shape before any worker
        # forks) -- a real, frequent case, not an error, and the same
        # set -e-abort-the-caller hazard as prober_port_owner_pids above.
        kids="$(pgrep -P "$master" 2>/dev/null)" || true
        [ -n "$kids" ] && want="$master
$kids"
    fi

    while read -r owner; do
        [ -z "$owner" ] && continue
        if printf '%s\n' "$want" | grep -qx "$owner"; then
            return 0
        fi
    done <<EOF
$owners
EOF

    printf '%s\n' "$owners"
    return 1
}

# prober_boot
#
# Sets: PROBER_SERVER_PID. Config-tests first so a broken conf is a bail-out
# with the actual error, not a connect timeout.
prober_boot() {
    # Refuse to spawn onto an already-bound port rather than let nginx retry
    # bind() into it. A pre-existing listener means EITHER outcome is a lie:
    # nginx's own retry loop might eventually win the race and evict it, or it
    # might not and every request in the scenario gets served by the squatter
    # -- see prober_port_owner_pids for the incident. Failing before the spawn
    # is strictly cheaper than the post-boot ownership check below and catches
    # the common case (a leaked process from a previous cycle) without ever
    # racing nginx's own bind().
    local _pre_owners _pre_rc
    # `|| _pre_rc=$?` (not a bare trailing assignment): the free-port case --
    # every ordinary scenario boot -- returns 1 here, and this whole function
    # runs under callers' `set -e`. An unguarded assignment from that nonzero
    # return would abort prober_boot itself on its single most common path
    # rather than let the "port is free, carry on" branch below ever run.
    _pre_owners="$(prober_port_owner_pids 127.0.0.1 "$PROBER_RESOLVED_PORT")" \
        && _pre_rc=0 || _pre_rc=$?
    if [ "$_pre_rc" -eq 0 ] && [ -n "$_pre_owners" ]; then
        echo "Bail out! port $PROBER_RESOLVED_PORT is already bound before" \
             "boot -- not starting a server onto it:"
        printf '%s\n' "$_pre_owners" | while read -r _op; do
            [ -z "$_op" ] && continue
            echo "#   pid $_op: $(readlink "/proc/$_op/exe" 2>/dev/null || echo "unknown (exe unreadable)")"
        done
        prober_bail_rc 1; return 1
    elif [ "$_pre_rc" -eq 2 ]; then
        echo "# pre-boot port-ownership check skipped: no ss and no" \
             "readable /proc/net/tcp on this host -- cannot confirm" \
             "$PROBER_RESOLVED_PORT is free before boot"
    fi

    # LeakSanitizer sees nginx's intentionally process-lifetime configuration
    # pool as leaked under -t. Append the override so it wins even when the
    # caller supplied a detect_leaks setting; the real launch below inherits
    # prober_heap_env's unchanged detect_leaks=1 default.
    if ! ASAN_OPTIONS="${ASAN_OPTIONS:-}:detect_leaks=0" \
        "$PROBER_SERVER_BIN" -t -p "$PROBER_PREFIX" -c conf/nginx.conf \
        >"$PROBER_PREFIX/logs/conftest" 2>&1; then
        echo "Bail out! config test failed:"
        sed 's/^/# /' "$PROBER_PREFIX/logs/conftest"
        prober_bail_rc 1; return 1
    fi

    # Capture the launcher's stderr to a file. After config load nginx redirects
    # fd 2 onto its error_log, so a worker's sanitizer report lands in error.log
    # and prober_scrape_log catches it there. But a sanitizer abort DURING
    # startup -- before that redirect -- writes to the inherited fd 2 and would
    # otherwise vanish into the TAP stream. This file is the pre-redirect window;
    # prober_scrape_log reads it too.
    #
    # PROBER_VALGRIND, when set, is a command-prefix STRING (e.g. "valgrind
    # --error-exitcode=99 --leak-check=full ..."), never an already-quoted
    # array -- the caller cannot know $PROBER_PREFIX (only known here, at
    # boot), so lib.sh appends --log-file itself rather than requiring every
    # caller to compute the prefix twice. Built as an array (not string
    # interpolation) so the word-split prefix and the appended --log-file both
    # reach the exec as distinct argv entries; the SC2206 disable is exactly
    # that intentional word-split. Only the REAL server launch runs under it --
    # the config test above stays bare, since instrumenting `-t` is slow and
    # catches nothing the render+check_conf gates do not already catch.
    #
    # nginx workers are fork()-without-exec, so this does NOT need
    # --trace-children: each worker inherits the same valgrinded image and
    # writes its own log via the %p (pid) expansion in --log-file, same as the
    # master's.
    local _vg=()
    if [ -n "${PROBER_VALGRIND:-}" ]; then
        # shellcheck disable=SC2206
        _vg=( ${PROBER_VALGRIND} --log-file="$PROBER_PREFIX/logs/valgrind.%p" )
    fi
    "${_vg[@]}" "$PROBER_SERVER_BIN" -p "$PROBER_PREFIX" -c conf/nginx.conf \
        2>"$PROBER_PREFIX/logs/server.err" &
    PROBER_SERVER_PID=$!

    # Under the daemon-on opt-in the process just backgrounded is the LAUNCHER,
    # not the master: it double-forks the real master and exits, so $! reaps in
    # a moment and the master reparents to init. Wait the launcher out (its exit
    # is normal, status ignored), then adopt the master pid from the pidfile the
    # conf was gated to write. Everything downstream -- the readiness loop, the
    # driver's signal target, teardown -- then tracks the master by that pid.
    if [ "${PROBER_DAEMON_MODE:-off}" = "on" ]; then
        wait "$PROBER_SERVER_PID" 2>/dev/null || true
        PROBER_SERVER_PID=""

        local _p _pid
        for _p in $(seq 1 $((50 * PROBER_TIMEOUT_SCALE))); do
            if [ -s "$PROBER_PREFIX/nginx.pid" ]; then
                _pid="$(tr -d '[:space:]' < "$PROBER_PREFIX/nginx.pid")"
                if [ -n "$_pid" ] && kill -0 "$_pid" 2>/dev/null; then
                    PROBER_SERVER_PID="$_pid"
                    break
                fi
            fi
            sleep 0.1
        done

        if [ -z "$PROBER_SERVER_PID" ]; then
            echo "Bail out! daemon-on master never wrote a live pid to" \
                 "$PROBER_PREFIX/nginx.pid"
            if [ -f "$PROBER_PREFIX/logs/error.log" ]; then
                sed 's/^/# /' "$PROBER_PREFIX/logs/error.log"
            fi
            # A sanitizer that aborts before the log is redirected leaves its
            # only trace in server.err; prober_scrape_log is never reached on a
            # boot failure, so emit it here or the CI trace is lost.
            if [ -f "$PROBER_PREFIX/logs/server.err" ]; then
                sed 's/^/# /' "$PROBER_PREFIX/logs/server.err"
            fi
            prober_bail_rc 1; return 1
        fi
    fi

    # Wait for the listener rather than sleeping a fixed interval: a fixed
    # sleep is either slow or flaky, and on a loaded CI box it is both. The
    # kill -0 re-check after each connect is a LIVENESS proof, not an IDENTITY
    # proof: nginx does not exit on EADDRINUSE, it logs
    # "[emerg] bind() ... failed (98: Address already in use)" and
    # "[notice] try again to bind() after 500ms", then stays alive through its
    # retry window. A pre-existing listener on the port answers the connect,
    # our own master is genuinely alive in its retry sleep, and this loop
    # breaks with the port owned by someone else's process -- kill -0 cannot
    # tell the difference, only prober_assert_port_owned below can. This loop
    # therefore stays a readiness gate only (is SOMETHING answering); ownership
    # is asserted once, after the break, rather than on every iteration, since
    # re-running ss/proc-scan 500 times per boot would slow every scenario for
    # a property that only needs checking once the port is confirmed live.
    local _i
    for _i in $(seq 1 $((50 * PROBER_TIMEOUT_SCALE))); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$PROBER_RESOLVED_PORT") 2>/dev/null; then
            if kill -0 "$PROBER_SERVER_PID" 2>/dev/null; then
                break
            fi
            # Server is dead but listener answered. Stale listener; retry.
        fi
        sleep 0.1
    done

    # Final check: server must still be alive.
    if ! kill -0 "$PROBER_SERVER_PID" 2>/dev/null; then
        echo "Bail out! server failed to start (pid $PROBER_SERVER_PID exited):"
        if [ -f "$PROBER_PREFIX/logs/error.log" ]; then
            sed 's/^/# /' "$PROBER_PREFIX/logs/error.log"
        fi
        # See the note above: server.err holds a pre-redirect sanitizer abort
        # that prober_scrape_log will never get to print on a boot failure.
        if [ -f "$PROBER_PREFIX/logs/server.err" ]; then
            sed 's/^/# /' "$PROBER_PREFIX/logs/server.err"
        fi
        prober_bail_rc 1; return 1
    fi

    # Positive identity: confirm the listener the readiness loop just found is
    # OURS -- our master pid, or (the common daemon-off shape) one of its
    # already-forked worker children -- not a leaked process from a previous
    # cycle that happened to be squatting the port when we tried to bind.
    # rc=2 means this host cannot answer the question at all (no ss, no
    # /proc/net/tcp); that is a visible skip, logged and NOT a bail, because
    # refusing to run every scenario on every such host would cost far more
    # than the (already reduced, thanks to the pre-spawn refusal above) residual
    # risk it is closing.
    local _owner_rc
    # `|| _owner_rc=$?`: prober_assert_port_owned returns 1 on a genuine
    # mismatch and 2 on a visible skip, both real outcomes this function must
    # go on to handle below -- not `set -e` aborting prober_boot mid-check on
    # exactly the cases the whole guard exists to report.
    prober_assert_port_owned "$PROBER_SERVER_PID" \
        >"$PROBER_PREFIX/logs/.port-owner-check" 2>&1 && _owner_rc=0 || _owner_rc=$?
    if [ "$_owner_rc" -eq 1 ]; then
        echo "Bail out! port $PROBER_RESOLVED_PORT answered readiness but is" \
             "NOT owned by our server (pid $PROBER_SERVER_PID or its" \
             "children) -- a stale listener from another process is serving" \
             "this scenario:"
        sed 's/^/# /' "$PROBER_PREFIX/logs/.port-owner-check"
        prober_bail_rc 1; return 1
    elif [ "$_owner_rc" -eq 2 ]; then
        echo "# port-ownership check skipped: no ss and no readable" \
             "/proc/net/tcp on this host -- cannot confirm $PROBER_RESOLVED_PORT" \
             "is served by our own process (pid $PROBER_SERVER_PID)"
    fi

    # "Address already in use" reaching the error log is fatal even when the
    # ownership check above passed: it proves OUR OWN master hit EADDRINUSE at
    # least once during this boot, which means it raced a squatter for the
    # port and only incidentally won (or is still mid-retry and about to lose
    # it later in the run). A run that started this way is not a degraded
    # pass -- the harness must never treat a bind race it happened to survive
    # as equivalent to a clean bind.
    #
    # PROBER_ALLOW_LOG must gate this exactly as it gates prober_scrape_log's
    # alert/crit/emerg scan: deploy-canary's env file already opts out of this
    # very line ('export PROBER_ALLOW_LOG=Address already in use') because a
    # shared CI runner can hand two concurrent jobs adjacent ports in the same
    # 1813x/1814x range, and that collision is not the fault the scenario
    # exists to detect. Without this check, the fix would turn an already-
    # accepted, already-documented tolerance into a hard scenario failure --
    # exactly the over-tightening this repo's own env file was written to
    # prevent.
    if [ -f "$PROBER_PREFIX/logs/error.log" ]; then
        local _addr_in_use
        _addr_in_use="$(grep 'Address already in use' \
            "$PROBER_PREFIX/logs/error.log" || true)"
        if [ -n "${PROBER_ALLOW_LOG:-}" ] && [ -n "$_addr_in_use" ]; then
            _addr_in_use="$(printf '%s\n' "$_addr_in_use" \
                | grep -vE "$PROBER_ALLOW_LOG" || true)"
        fi
        if [ -n "$_addr_in_use" ]; then
            echo "Bail out! error.log shows bind() Address already in use --" \
                 "the server raced a listener already on port" \
                 "$PROBER_RESOLVED_PORT for this run:"
            sed 's/^/# /' "$PROBER_PREFIX/logs/error.log"
            prober_bail_rc 1; return 1
        fi
    fi

    # The error log must EXIST once the server is up, and this is the only place
    # that can tell. Every log oracle in the tree reads this one path: the C
    # prober's no_error_log/grep_error_log, prober_scrape_log's alert/crit/emerg
    # gate, and the $ELOG crash check in 25 scenario drivers. All of them read a
    # missing file as "nothing was logged", which is indistinguishable from a
    # clean run -- so a conf that never opens this path disables the whole
    # log-oracle layer, greenly and permanently.
    #
    # A conf without an `error_log` directive is exactly that case: nginx falls
    # back to its COMPILED-IN prefix, outside this sandbox, and every crit line
    # the run was supposed to catch lands somewhere nobody reads. Nothing else
    # enforces the directive -- prober_check_conf gates daemon/worker_processes,
    # not this -- so gate it on the artefact rather than on parsing the conf,
    # which also covers an error_log pointed at some other path.
    #
    # Safe as a hard bail because the server always writes its startup lines
    # here before the listener answers, and the listener has answered by now.
    if [ ! -f "$PROBER_PREFIX/logs/error.log" ]; then
        echo "Bail out! server is up but $PROBER_PREFIX/logs/error.log does not" \
             "exist -- every log oracle would read as clean. The conf almost" \
             "certainly lacks 'error_log logs/error.log ...;'."
        if [ -f "$PROBER_PREFIX/logs/server.err" ]; then
            sed 's/^/# /' "$PROBER_PREFIX/logs/server.err"
        fi
        prober_bail_rc 1; return 1
    fi
}

# prober_stop
#
# Stop the server synchronously rather than leaving it to an EXIT trap. kill(1)
# only delivers TERM; without waiting for the process to actually go, the
# script can return while workers are still writing out their .gcda files, and
# the coverage job downstream then reads a partial profile. Waiting also means
# the error-log scrape reads a file nobody is still appending to.
prober_stop() {
    # On TERM the master gives its workers about 1.5 s and then sends SIGKILL.
    # Under valgrind an exit takes longer than that, and a killed worker leaves no
    # report. QUIT has no such deadline; TERM stays as the fallback.
    [ -z "${PROBER_VALGRIND:-}" ] || prober_quit_gracefully

    # A daemon-off master is our child: kill $! and `wait` reaps it.
    if [ "${PROBER_DAEMON_MODE:-off}" != "on" ]; then
        kill "$PROBER_SERVER_PID" 2>/dev/null || true
        wait "$PROBER_SERVER_PID" 2>/dev/null || true
        return 0
    fi

    # A daemon-on master reparented to init after the launcher exited, so `wait`
    # cannot reap it -- poll until it is actually gone (prober_backend_stop's
    # shape), so the log/journal scrape that follows reads a settled process.
    #
    # Crucially, the master to kill is read from the pidfile HERE, not taken
    # from PROBER_SERVER_PID. A USR2 scenario replaces the master mid-run: the
    # new generation writes a fresh nginx.pid and the old one moves to
    # nginx.pid.oldbin. A driver runs in a subprocess, so any PROBER_SERVER_PID
    # it re-adopted does not reach this teardown in the parent -- trusting the
    # variable would kill the retired master and LEAK the live one, holding the
    # port past the run. Killing every pid named by both files, plus the
    # variable, covers all three: the current master, a not-yet-retired oldbin,
    # and the daemon-off fallback value.
    local _p _pid _targets=""
    for _p in "$PROBER_PREFIX/nginx.pid" "$PROBER_PREFIX/nginx.pid.oldbin"; do
        [ -s "$_p" ] || continue
        _pid="$(tr -d '[:space:]' < "$_p" 2>/dev/null)"
        [ -n "$_pid" ] && _targets="$_targets $_pid"
    done
    [ -n "${PROBER_SERVER_PID:-}" ] && _targets="$_targets $PROBER_SERVER_PID"

    for _pid in $_targets; do
        kill "$_pid" 2>/dev/null || true
    done
    for _p in $(seq 1 50); do
        _pid=""
        for _pid in $_targets; do
            kill -0 "$_pid" 2>/dev/null && break
            _pid=""
        done
        [ -z "$_pid" ] && break
        sleep 0.1
    done
    for _pid in $_targets; do
        kill -9 "$_pid" 2>/dev/null || true
    done
}

# prober_quit_gracefully
#
# Send QUIT to every master prober_stop would stop, and wait at most 30 s for them
# to go. Always returns 0: prober_stop then deals with whatever is left.
prober_quit_gracefully() {
    local _i _pid _alive _pids="${PROBER_SERVER_PID:-}"

    if [ "${PROBER_DAEMON_MODE:-off}" = "on" ]; then
        _pids="$_pids $(cat "$PROBER_PREFIX/nginx.pid" \
            "$PROBER_PREFIX/nginx.pid.oldbin" 2>/dev/null || true)"
    fi
    for _pid in $_pids; do
        kill -QUIT "$_pid" 2>/dev/null || true
    done
    for _i in $(seq 1 300); do
        _alive=""
        for _pid in $_pids; do
            ! kill -0 "$_pid" 2>/dev/null || _alive=1
        done
        [ -n "$_alive" ] || return 0
        sleep 0.1
    done
    return 0
}

# prober_fail_status
#
# Raise the caller's STATUS to 1 only when it is still 0, preserving any
# DISTINGUISHED nonzero status a scenario driver already reported.
# run-scenario.sh captures the driver's exit with `|| STATUS=$?` and then runs
# three post-run scrapes; writing `scrape || STATUS=1` in those three places
# destroyed the distinction, so a driver that exited 125 ("the fixture could not
# be armed or exercised" -- scenarios/fd-starve/driver.sh) reached mutate.sh as a
# plain 1 and was credited `caught` for a mutation that never ran. Ordinary
# pass/fail is unchanged: STATUS 0 with a failing scrape still becomes 1, and a
# driver that failed an assertion with 1 stays 1.
#
# ALWAYS returns 0. Its callers run under `set -euo pipefail` in a bare
# statement position, so any nonzero return here would abort run-scenario.sh
# before the remaining scrapes and the final `exit $STATUS` -- turning the guard
# itself into the bug it was added to fix.
prober_fail_status() {
    [ "${STATUS:-0}" -eq 0 ] && STATUS=1
    return 0
}

# prober_scrape_log
#
# Returns 1 if the error log holds an unexempted alert/crit/emerg line.
#
# Surfaces what the HTTP responses cannot show. A worker that exits on a
# signal, finalizes a request twice or reuses a busy buffer logs at [alert] or
# [crit] and then carries on serving; the next request is answered by a
# respawned worker and every assertion in the run still passes. Without this
# the suite is green and the bug ships. It is a default, not an opt-in, because
# the failure mode it catches is precisely the one nobody thinks to enable a
# check for.
#
# [crit] is in the set deliberately: nginx logs slab exhaustion at [crit],
# which is the single most common real symptom of an unchecked shm allocation.
# Rules that provoke that ON PURPOSE -- a fault injector arming an allocation
# failure -- must therefore be able to exempt the line they expect, or the gate
# would fail every suite that tests its module's out-of-memory path.
# PROBER_ALLOW_LOG is that opt-out: an extended regex, matched per line, whose
# hits are reported but not fatal. Scoped to the pattern rather than a blanket
# off switch, so exempting "no memory" still leaves a segfault in the same run
# fatal.
# A sanitizer/UBSan report is fatal and NEVER exemptable. It is not an nginx
# severity line, so the alert/crit/emerg grep below cannot see it, and
# PROBER_ALLOW_LOG must not reach it: a use-after-free or overflow is never an
# "expected fault" the way a [crit] slab exhaustion is. Matched on both the
# error_log (nginx redirects fd 2 there after config load, so a worker report
# lands in it) and the launcher's server.err (the pre-redirect startup window).
# The AddressSanitizer/LeakSanitizer banners and the libubsan "runtime error:"
# prefix cover the sanitizers the build.sh SAN=1 build turns on.
PROBER_SANITIZER_RE='(AddressSanitizer|LeakSanitizer|ThreadSanitizer|UndefinedBehaviorSanitizer|SUMMARY: .*Sanitizer|runtime error:)'

prober_scrape_log() {
    local log="$PROBER_PREFIX/logs/error.log" scrape allowed san
    local serr="$PROBER_PREFIX/logs/server.err"

    san="$( { [ -f "$log" ] && grep -Ea "$PROBER_SANITIZER_RE" "$log"; \
             [ -f "$serr" ] && grep -Ea "$PROBER_SANITIZER_RE" "$serr"; } 2>/dev/null || true )"
    if [ -n "$san" ]; then
        echo "# server emitted a sanitizer report (never exemptable):"
        printf '%s\n' "$san" | sed 's/^/# /'
        return 1
    fi

    # An absent log is a BROKEN gate, not a clean one. This used to `return 0`,
    # which reported every run clean the moment the file was missing -- the same
    # fail-open the C prober's slice reader had. prober_boot now bails before any
    # case runs if the file is absent, so reaching this branch means the log
    # disappeared mid-run (a driver removing the prefix, a conf reload pointing
    # error_log elsewhere); either way this gate saw nothing and must say so.
    if [ ! -f "$log" ]; then
        echo "# error log $log is absent -- the alert/crit/emerg gate could not run"
        return 1
    fi

    scrape="$(grep -E '\[(alert|crit|emerg)\]' "$log" || true)"

    if [ -n "${PROBER_ALLOW_LOG:-}" ] && [ -n "$scrape" ]; then
        allowed="$(printf '%s\n' "$scrape" | grep -E "$PROBER_ALLOW_LOG" || true)"
        scrape="$(printf '%s\n' "$scrape" | grep -vE "$PROBER_ALLOW_LOG" || true)"

        if [ -n "$allowed" ]; then
            echo "# error-log lines exempted by PROBER_ALLOW_LOG:"
            printf '%s\n' "$allowed" | sed 's/^/# /'
        fi
    fi

    if [ -n "$scrape" ]; then
        echo "# server logged alert/crit/emerg:"
        printf '%s\n' "$scrape" | sed 's/^/# /'
        return 1
    fi

    return 0
}

# prober_scrape_valgrind
#
# Returns 1 unless every process that ran under valgrind left a clean report in
# $PROBER_PREFIX/logs/valgrind.<pid>.
#
# --error-exitcode reaches only the process valgrind launched, the master. An
# error in a worker shows in that worker's own report and nowhere else, so each
# report is judged by itself: a clean one never excuses another.
#
# A no-op, returning 0, when PROBER_VALGRIND is unset and no report exists (the
# normal case). With PROBER_VALGRIND set these are failures too:
#   - no report at all: valgrind did not run;
#   - only the master's: the workers were not checked. The launcher of a
#     "daemon on;" server leaves a report too, so there one more is needed;
#   - a report without an ERROR SUMMARY: the process was killed before it could
#     write one, or `-q` hides it. Its errors are unknown, which is not "none".
#     prober_valgrind_cut_expected names the two cases a scenario causes itself.
#
# STILL-OPEN DESCRIPTORS ARE NOT A FINDING. With --track-fds=all a healthy nginx
# worker always reports several (logs, listener, channel). Valgrind 3.23 and later
# count them in ERROR SUMMARY, so there the "Open ..." headings are subtracted.
# Older versions only list them; subtracting there would hide as many real errors
# as there are open descriptors.
prober_scrape_valgrind() {
    local log pid version total fdctx real reports=0 want=2 found=0
    local elog="$PROBER_PREFIX/logs/error.log" parent

    for log in "$PROBER_PREFIX"/logs/valgrind.*; do
        [ -f "$log" ] || continue

        # valgrind names a core dump after the report. Binary: never print it.
        case "${log##*/}" in
            *.core.*)
                found=1
                echo "# a process crashed under valgrind: $(basename "$log")"
                continue ;;
        esac

        reports=$((reports + 1))
        pid="${log##*/valgrind.}"

        if grep -qaE 'definitely lost: [1-9]' "$log"; then
            found=1
            echo "# valgrind reported a definite leak in $(basename "$log"):"
            sed 's/^/# /' "$log"
            continue
        fi

        # The largest one: -v prints the summary more than once.
        total="$(sed -n 's/.*ERROR SUMMARY: \([0-9][0-9,]*\) errors.*/\1/p' "$log" \
            | tr -d , | sort -n | tail -1)"
        if [ -z "$total" ]; then
            if prober_valgrind_cut_expected "$pid"; then
                echo "# valgrind: no summary from pid $pid, which this scenario" \
                     "killed or replaced itself"
                continue
            fi
            found=1
            echo "# valgrind report without an ERROR SUMMARY in $(basename "$log")" \
                 "-- the process was killed, or -q hides the result:"
            sed 's/^/# /' "$log"
            continue
        fi

        # [[:upper:]], NOT [A-Z]: under LC_ALL=tr_TR.UTF-8 the range leaves out
        # the I of "AF_INET" and the context counts as a real error.
        fdctx=0
        version="$(sed -n 's/.*Using Valgrind-\([0-9]*\)\.\([0-9]*\).*/\1 \2/p' \
            "$log" | head -1)"
        if [ -n "$version" ] \
            && [ $(( ${version% *} * 1000 + ${version#* } )) -ge 3023 ]; then
            fdctx="$(grep -caE '^==[0-9]+== Open (file descriptor|AF_[[:upper:]]+ socket)' \
                "$log" || true)"
        fi

        real=$(( total - fdctx ))
        [ "$real" -gt 0 ] || continue

        found=1
        echo "# valgrind reported $real error(s) in $(basename "$log")" \
             "(ERROR SUMMARY $total, less $fdctx still-open-descriptor context(s)):"
        sed 's/^/# /' "$log"
    done

    if [ -n "${PROBER_VALGRIND:-}" ]; then
        if [ "$reports" -eq 0 ]; then
            found=1
            echo "# PROBER_VALGRIND is set but there is no valgrind report -- nothing was checked"
        else
            log="$PROBER_PREFIX/conf/nginx.conf"
            ! grep -qsE '^([^#]*;)?[[:space:]]*master_process[[:space:]]+off' "$log" || want=1
            ! grep -qsE '^([^#]*;)?[[:space:]]*daemon[[:space:]]+on[[:space:]]*;' "$log" || want=$((want + 1))
            if [ "$reports" -lt "$want" ]; then
                found=1
                echo "# only $reports valgrind report(s), want $want or more: one of the master" \
                     "and one of each worker"
            fi
        fi
        # The count cannot see one worker of several. The error log names each, at
        # "notice" or lower. The new binary of a USR2 upgrade runs without
        # valgrind, and so do its workers.
        while read -r parent pid; do
            [ -f "$PROBER_PREFIX/logs/valgrind.$parent" ] || continue
            [ ! -f "$PROBER_PREFIX/logs/valgrind.$pid" ] || continue
            found=1
            echo "# worker process $pid left no valgrind report"
        done < <(sed -nE 's/.*\[notice\] ([0-9]+)#.*: start worker process ([0-9]+)$/\1 \2/p' "$elog" 2>/dev/null)
    fi

    return "$found"
}

# prober_valgrind_cut_expected PID
#
# True when the error log explains why PID could not finish its valgrind report:
#   - a worker killed with SIGKILL, and the scenario declares that very log line
#     expected in PROBER_ALLOW_LOG (as it must for prober_scrape_log);
#   - the master's child that became the new binary on USR2. valgrind does not
#     follow an exec, so the new generation runs without it.
prober_valgrind_cut_expected() {
    local pid="$1" elog="$PROBER_PREFIX/logs/error.log" line

    line="$(grep -asE "worker process $pid exited on signal 9( |\$)" "$elog" || true)"
    if [ -n "$line" ] && [ -n "${PROBER_ALLOW_LOG:-}" ] \
        && grep -qE "$PROBER_ALLOW_LOG" <<<"$line"; then
        return 0
    fi
    grep -qasE "start new binary process $pid\$" "$elog"
}

# prober_backend_start SCRIPT
#
# Sets: PROBER_BACKEND_PID PROBER_BACKEND_PORT PROBER_BACKEND_JOURNAL
#
# Boots fakesrv on an ephemeral port against SCRIPT and waits for it to accept.
# The caller owns teardown via prober_backend_stop.
#
# A missing SCRIPT is fatal. This is the load-bearing line in the function: the
# alternative -- carrying on with no backend -- produces a scenario that boots,
# serves, and passes every assertion that does not happen to need the upstream,
# under a name claiming the upstream was exercised. That is the vacuous-gate
# failure mode this repo keeps re-learning, and here it would be permanent,
# because nothing downstream can distinguish "the backend said nothing" from
# "there was no backend".
prober_backend_start() {
    local script="$1" portfile port

    if [ ! -f "$script" ]; then
        echo "Bail out! no backend script at $script -- a scenario that asks" \
             "for a backend must ship one; running on without it would pass" \
             "by testing the no-upstream path under the wrong name"
        exit 1
    fi

    if [ ! -x ./fakesrv ]; then
        echo "Bail out! no fakesrv binary -- run ci/prober/build.sh first"
        exit 1
    fi

    portfile="$PROBER_PREFIX/backend.port"
    PROBER_BACKEND_JOURNAL="$PROBER_PREFIX/backend.jsonl"

    # Port 0: the kernel picks a free one and fakesrv publishes it. Hardcoding
    # a port makes two scenarios running at once fail on bind, and the failure
    # surfaces as a connect error in whichever one lost.
    ./fakesrv -script "$script" -listen 127.0.0.1:0 \
              -portfile "$portfile" \
              -journal "$PROBER_BACKEND_JOURNAL" \
              -errfile "$PROBER_PREFIX/backend.err" &
    PROBER_BACKEND_PID=$!

    # Wait for the portfile to become NON-EMPTY, not merely to exist. fakesrv
    # writes it tmp+fsync+rename precisely so a reader never sees a partial
    # file, but a reader that accepts a zero-length one parses "" as a port and
    # then connects to port 0 -- the 1-in-20 flake fakesrv.c:37 documents.
    local _i
    for ((_i = 0; _i < 100; _i++)); do
        if [ -s "$portfile" ]; then
            break
        fi
        if ! kill -0 "$PROBER_BACKEND_PID" 2>/dev/null; then
            echo "Bail out! fakesrv exited before publishing a port:"
            [ -f "$PROBER_PREFIX/backend.err" ] &&
                sed 's/^/# /' "$PROBER_PREFIX/backend.err"
            exit 1
        fi
        sleep 0.05
    done

    port="$(cat "$portfile" 2>/dev/null || true)"

    case "$port" in
        ''|*[!0-9]*)
            echo "Bail out! fakesrv published no usable port (read \"$port\")"
            exit 1 ;;
    esac

    PROBER_BACKEND_PORT="$port"

    if ! prober_wait_listen 127.0.0.1 "$PROBER_BACKEND_PORT" 5000; then
        echo "Bail out! fakesrv published port $PROBER_BACKEND_PORT but is not" \
             "accepting connections"
        exit 1
    fi
}

# prober_backend_stop
#
# Mirrors prober_stop: TERM, then wait for the process to actually go, so the
# journal and errfile are complete before anything reads them. Tolerates an
# already-dead pid -- a scenario that kills the backend on purpose must not
# then fail in teardown.
prober_backend_stop() {
    [ -n "${PROBER_BACKEND_PID:-}" ] || return 0

    kill "$PROBER_BACKEND_PID" 2>/dev/null || true
    wait "$PROBER_BACKEND_PID" 2>/dev/null || true
}

# prober_backend_scrape
#
# Returns 1 if the backend reported an error or died during the scenario.
#
# Shaped like prober_scrape_log: `# `-prefixed TAP diagnostics, non-zero on a
# finding. It reads -errfile, which is where fakesrv's die() lands -- a script
# it could not parse, a fault action it did not recognise, a socket call that
# failed. Those are silent otherwise: the daemon is backgrounded, its stdout is
# barred by rule 1, and a scenario whose upstream died mid-run sees only
# connection errors from the module under test, which reads as a module bug.
#
# A backend that is no longer alive at scrape time is itself a finding, for the
# same reason. PROBER_BACKEND_ALLOW_EXIT is the opt-out for scenarios that
# terminate it deliberately; scoped to that one claim like PROBER_ALLOW_LOG,
# never a blanket off switch -- an exempted exit still leaves a parse error in
# the same run fatal.
prober_backend_scrape() {
    local errfile="$PROBER_PREFIX/backend.err" scrape rc=0

    if [ -n "${PROBER_BACKEND_PID:-}" ] &&
       ! kill -0 "$PROBER_BACKEND_PID" 2>/dev/null &&
       [ -z "${PROBER_BACKEND_ALLOW_EXIT:-}" ]; then
        echo "# fake upstream exited before teardown (pid $PROBER_BACKEND_PID)"
        rc=1
    fi

    if [ -f "$errfile" ]; then
        scrape="$(grep -v '^[[:space:]]*$' "$errfile" || true)"

        if [ -n "$scrape" ]; then
            echo "# fake upstream reported errors:"
            printf '%s\n' "$scrape" | sed 's/^/# /'
            rc=1
        fi
    fi

    return "$rc"
}

# prober_strace_counts FILE
#
# Parse an `strace -c` summary table on stdout as `NAME COUNT` pairs, one per
# data row. Lives here rather than inline in the syscall-allowlist driver for
# one reason: a parser that only ever runs inside a scenario can only be tested
# by booting a server, so the shapes that matter -- an errors row, a missing
# row, a duplicate name -- are exactly the ones CI never produces. Extracted, it
# takes committed fixtures in syscall_budget_test.sh and a mutation that must
# red.
#
# Take calls as $4, counting from the LEFT. Counting from the right ($(NF-1))
# is wrong and fails in the dangerous direction: the `errors` column is only
# PRESENT on rows that had errors, so a clean row is
#     % time  seconds  usecs/call  calls  syscall              (NF=5)
# while a row with failures is
#     % time  seconds  usecs/call  calls  errors  syscall      (NF=6)
# and $(NF-1) reads ERRORS, not calls, on exactly those rows. A budgeted openat
# that starts erroring would then be compared as (say) 7 instead of 200 and a
# ceiling would PASS while massively breached -- a vacuous gate, which is the
# failure class the scenario using this exists to catch. strace's leading four
# columns are present in both shapes, so $4 is stable for both.
prober_strace_counts() {
    awk '
        /^[[:space:]]*-+/ { next }
        /% time/          { next }
        /total/           { next }
        NF >= 5 && $NF ~ /^[a-z][a-z0-9_]*$/ && $4 ~ /^[0-9]+$/ { print $NF, $4 }
    ' "$1"
}

# prober_strace_family_sum COUNTS FAMILY
#
# Sum the call counts of a syscall FAMILY (a `+`-separated list of names, e.g.
# "openat+open") over the `NAME COUNT` pairs in COUNTS. Prints the sum on
# success and returns 0; prints nothing and returns 1 when the family is
# malformed or when NOT ONE of its members appears in the table.
#
# WHY A FAMILY, AND WHY MISSING-IS-AN-ERROR. Both properties come from the same
# defect (s171): budgeting a single NAME whose libc near-neighbours are each
# separately allowlisted closes nothing. A module calling syscall(SYS_open, ...)
# once per request leaves `openat` at its baseline, so a name-wise budget passes
# while the per-request file open it was built to catch sails through. Summing
# the family is what makes the ceiling attacker-relevant.
#
# And absent-means-zero is safe ONLY for one optional member of a family that
# was itself observed. If NO member appears, the table is not what the caller
# thinks it is -- a changed strace format, a truncated capture, a typo in the
# family string -- and returning 0 would report the most comfortable possible
# answer to a question that could not be evaluated. That is the vacuous-gate
# shape, so it is an error the caller must red on.
prober_strace_family_sum() {
    local counts="$1" family="$2"

    case "$family" in
        '' | *'++'* | '+'* | *'+') return 1 ;;
    esac

    # Split on `+` WITHOUT letting the shell glob the members. Unquoted `set --
    # $family` word-splits correctly but also pathname-expands, so a member
    # containing a glob metacharacter ("openat+open*") either expands against the
    # cwd or -- finding no match -- survives verbatim, and either way the caller's
    # typo becomes something other than what it wrote. `read -r -a` under IFS
    # splits with no expansion at all.
    local -a names=()
    IFS='+' read -r -a names <<<"$family"

    local name sum=0 seen=0 got
    for name in "${names[@]}"; do
        # Validate the WHOLE name, not its first character. `case "$name" in
        # [a-z]*)` accepted "opemat", "open!", "open_at" and "open*" alike: each
        # starts with a lowercase letter, so each passed, and family-wide `seen`
        # then let the one VALID member (openat) mask its typo'd sibling -- the
        # sum came back rc=0 at openat's count alone. That is the name-wise
        # bypass this function exists to close, silently recreated by any future
        # edit to a family string. A member must be syscall-shaped end to end, or
        # the family is unevaluable and the caller must red.
        case "$name" in
            '' | [!a-z]* | *[!a-z0-9_]*) return 1 ;;
        esac
        # Every matching row is summed, not just the first: a table carrying the
        # same name twice (an -f capture that did not fold two threads, a
        # concatenated summary) would otherwise be read at a fraction of its
        # real count -- again low, again in the passing direction.
        got="$(awk -v n="$name" '$1 == n { s += $2; f = 1 } END { if (f) print s }' <<<"$counts")"
        if [ -n "$got" ]; then
            seen=1
            sum=$((sum + got))
        fi
    done

    [ "$seen" -eq 1 ] || return 1
    printf '%s\n' "$sum"
}

# prober_served_by RESPONSE PID
#
# True when RESPONSE is a final 200 whose probe body reports it was answered by
# PID. This is the syscall budget's denominator predicate: it decides whether a
# response counts toward the SERVED figure the per-request ceilings scale with.
#
# WHY THE PID, NOT JUST A STATUS LINE. strace attaches to ONE pid. `-f` follows
# that tracee's children, but a replacement worker is forked by the MASTER, not
# by the tracee -- so if the traced worker retires mid-burst, its successor
# serves the remainder entirely off-tracee. Counting those responses inflates the
# denominator while the numerator still holds only the tracee's syscalls: the
# ceiling is then compared against a burst the traced worker never served, and a
# mutant's extra opens land on a pid nothing is counting. Every assertion passes
# on exactly the behaviour they exist to catch. `worker_processes 1` does not
# prevent this -- sequential replacement is still one worker at a time.
#
# WHY 200 AND NOT ANY THREE DIGITS. The status is matched as a final 200
# specifically. An interim `103`, a `500`, and the malformed `2000` all matched a
# bare `[0-9]{3}` pattern and each counted as a served response, none of which
# spent a served request's worth of syscalls.
#
# Absent or unparseable pid is NOT served for this purpose: prober_probe_field
# returns non-zero on a missing field precisely so absent cannot read as a value,
# and here that fails closed (uncounted) rather than crediting the denominator.
prober_served_by() {
    local resp="$1" want="$2" got status_line

    # ONLY the first line. `grep` anchors ^/$ per LINE, so feeding it the whole
    # document matches a status-shaped line ANYWHERE -- including one in the
    # body, which is attacker-influenced content in a scenario that echoes
    # request data back. A 500 whose body carried `HTTP/1.1 200 OK` on a line of
    # its own counted as served.
    status_line="${resp%%$'\n'*}"
    grep -qE '^HTTP/1\.[01] 200( |$)' <<<"${status_line%$'\r'}" || return 1
    got="$(prober_probe_field "$resp" pid 2>/dev/null)" || return 1
    [ "$got" = "$want" ]
}

# _journal_fsync FD_TARGET_PATH
#
# fsyncs a path so a record a caller has just counted is on disk rather than
# in a buffer a hard kill of the watcher would lose. python3 is a HARD
# REQUIREMENT of the journal, not a nicety: the durability claim above is the
# only reason a reader may treat "the record is not in the file" as "the
# server never emitted it", and a silently-skipped fsync on a runner without
# python3 would make that claim false while every assertion still read green.
# prober_journal_start bails if python3 is missing, so by the time this runs
# the interpreter is known to exist and a failure here is a real I/O failure
# worth surfacing rather than swallowing.
_journal_fsync() {
    local path="$1"
    exec 201<>"$path"
    python3 -c 'import os,sys; os.fsync(int(sys.argv[1]))' 201
    exec 201<&-
}

# prober_journal_start LOG JOURNAL
#
# Sets: PROBER_JOURNAL_PID, PROBER_JOURNAL_PATH
#
# Starts a background watcher that turns nginx's OWN lifecycle log lines --
# "gracefully shutting down" and "exiting" for a worker, bare "exit" for
# either -- into an append-only JSONL journal, one record per event:
#   {"role":"worker"|"master","pid":N,"gen":N,"ev":NAME,"seq":N}
# plus two records the watcher writes about ITSELF (ev "ready" and
# ev "unparsed"), described under HANDSHAKE and LOUD DISCARD below.
#
# WHY THIS IS THE ONLY POSSIBLE ORACLE. This tree has NO exit_process /
# init_process / exit_master module hooks anywhere (confirmed by grep over
# the whole tree), and the probe (ngx_test_probe.c / PROBE_HTTP_TEMPLATE.c) is
# a request-time renderer -- once a worker has exited there is nothing left
# inside the process to ask. nginx's own NOTICE line is the only externally
# observable record of a CLEAN exit, so the reader of it must survive the
# process it describes: it runs as an independent background loop tailing the
# error log by name, never as a request made to the server, and it keeps
# running after every worker and the master are gone.
#
# WHY THIS IS ALSO THE NEGATIVE CONTROL, BY CONSTRUCTION. nginx installs no
# handler for SIGKILL, so none of ngx_worker_process_cycle's exit-logging
# branches ever run for a killed process -- there is no line for this watcher
# to translate. A SIGKILLed process therefore leaves no terminal journal
# record for its pid, not because the watcher was told to ignore one, but
# because nginx itself never wrote one.
#
# ...WHICH IS EXACTLY WHY ABSENCE MUST NEVER BE FREE. An oracle whose PASS
# condition is "no record appeared" scores a dead reader, an unattached
# reader and a never-created journal identically to the truth it means to
# assert. That is the same fail-open prober_scrape_log was fixed for (an
# absent log used to return 0 and report every run clean), and it is closed
# here the same way -- with positive evidence -- by the HANDSHAKE below and by
# the ev:"ready" record it leaves behind, which a caller asserting an absence
# is expected to require for the phase it is asserting over.
#
# HANDSHAKE. This function does NOT return when the watcher subshell has been
# spawned; it returns when the watcher has PROVABLY attached to the log and is
# translating lines from it. `tail -F -n0` starts reading at the current end of
# file and there is a real window -- measured at 10 misses in 10 attempts with
# no delay -- between `&` returning a pid and tail's own open()+seek. Anything
# nginx logged inside that window is lost. So after spawning, this appends a
# unique sentinel line to the LOG, and polls the journal for the ev:"ready"
# record the watcher emits on seeing it; each retry appends a fresh sentinel,
# because the first ones are what land in the unattached window. It bails
# loudly if the watcher dies or never acknowledges, exactly as
# prober_backend_start bails when fakesrv exits before publishing its port.
# A sleep would not be a fix: it trades a certain race for a probabilistic
# one and still reports the loss as a pass.
#
# The sentinel is a plain nginx-shaped notice line appended to the error log.
# It carries no pid#tid: contract text, so neither case arm below can match it
# and it can never be mistaken for a lifecycle event.
#
# ROLE, FROM THE STREAM'S OWN WORKER SET. ngx_process_cycle.c logs the SAME
# bare "exit" for both roles -- ngx_master_process_exit() at :662 and
# ngx_worker_process_exit() at :994 -- and both lines carry only the logging
# process's own pid in the standard "<pid>#<tid>: " prefix. There is no
# textual difference to key on, so "the text has no pid, therefore master"
# credits every worker's own exit to the master and, with the increment below,
# advances gen roughly twice per real generation.
#
# Role is decided instead against the set of worker pids THIS SAME LOG STREAM
# announced: the master logs "start worker process <pid>" for every worker it
# forks, strictly before that worker can log anything of its own. A bare
# "exit" from a pid in that set is a worker; any other is the master.
#
# The pidfile cannot serve for this, which is why this helper no longer takes
# one -- a third argument would be a parameter nothing reads. This watcher
# reads the log
# ASYNCHRONOUSLY and is routinely still translating a worker's exit line after
# the master has already exited and called ngx_delete_pidfile -- at that
# moment a live pidfile read returns nothing, and every such worker exit is
# attributed to the master. Observed, not theorised: it is what the role
# assertion in scenarios/lifecycle-journal reds on. Keying on the stream makes
# the classification depend only on log ORDER, which nginx guarantees,
# rather than on when this loop happens to be scheduled.
#
# The set is seeded on start from the log's existing "start worker process"
# lines, so a watcher restarted mid-run still classifies a worker forked by
# the generation before it -- those exits legitimately arrive after a restart.
#
# GEN increments once, right after each MASTER exit record is emitted, so the
# retiring master's own exit is tagged with the generation it belonged to and
# only the next master's exit is tagged higher. A worker exit never touches
# gen. On a restart gen is recomputed as the COUNT of master exits already in
# the journal, not read off the last line's gen field: that field holds the
# pre-increment value for a master record, so seeding from it would replay the
# same generation and gen would never advance across the restarts this helper
# exists to span.
#
# LOUD DISCARD. Both case arms are anchored on the full
# "<pid>#<tid>: <word>" line shape, so a line that merely CONTAINS a keyword
# -- "signal 15 (SIGTERM) received from N, exiting", or any message ending in
# the word "exit" -- does not reach the extraction. A line that matches the
# arm's glob but fails the anchored extraction is not silently dropped: it is
# written as an ev:"unparsed" record. Silence there is the worst available
# behaviour, because per the fail-open note above a journal that emits nothing
# is scored as a pass; format drift across the pinned matrix would degrade
# this oracle to "asserts nothing" while staying green. An ev:"unparsed"
# record makes the drift red on the caller's own record-shape assertion.
#
# tail -F (capital F): follows the log BY NAME, not by the currently-open
# inode, so a log path replaced out from under the watcher is still tracked.
#
# DURABILITY. JOURNAL is created via tmp+fsync+rename the FIRST time this is
# called for a given path, mirroring prober_backend_start's documented reason
# for fakesrv's portfile: a reader must never observe a torn write. Every
# record append happens under `flock -x` on the journal path itself so a
# reader polling with `wc -l`/`tail` never observes a half-written JSON line,
# and the journal is fsync'd after each append (see _journal_fsync, and the
# python3 requirement enforced below).
#
# SPANS RESTARTS. A caller that stops this watcher (prober_journal_stop) and
# starts a fresh one against the SAME journal path -- lifecycle-journal's
# driver does this once per phase -- gets ONE continuous journal: an existing
# file at JOURNAL is left alone (never truncated), and SEQ/GEN are seeded from
# its own last recorded values rather than restarting at 0/0.
#
# The seed is taken only from a last line matching the FULL record shape. A
# torn or partial last line does not silently reseed to 0/0: that would
# manufacture a duplicate or backwards seq and report it as a defect of the
# server being watched, when it is a defect of this reader. It bails instead.
prober_journal_start() {
    local log="$1" journal="$2"

    # python3 backs the fsync that the durability claim above rests on. Without
    # it every append would be buffered and "the record is absent" would stop
    # meaning "the server never emitted it" -- the exact fail-open this whole
    # helper is shaped to avoid. Fail here, loudly, rather than run an oracle
    # whose documented guarantee is silently false.
    if ! command -v python3 >/dev/null 2>&1; then
        echo "Bail out! prober_journal_start needs python3 for the per-append" \
             "fsync its durability contract rests on; without it an absent" \
             "record cannot be distinguished from an unflushed one"
        exit 1
    fi

    if [ ! -e "$journal" ]; then
        : > "$journal.tmp"
        # fsync the empty placeholder before the rename, same discipline as
        # write_portfile() in fakesrv.c: a reader must never see a torn file.
        _journal_fsync "$journal.tmp"
        mv -f "$journal.tmp" "$journal"
    fi

    # Seed SEQ/GEN from the journal's own last line rather than 0/0, so a
    # restart against an existing journal continues its sequence. Only a line
    # matching the full record shape may seed: see the header on why a partial
    # line must not quietly reset the counters.
    local _last _seed_seq _seed_gen
    _last="$(tail -n1 "$journal" 2>/dev/null || true)"
    if [ -z "$_last" ]; then
        _seed_seq=0
        _seed_gen=0
    else
        _seed_seq="$(printf '%s\n' "$_last" | sed -nE \
            's/^\{"role":"(worker|master|watcher)","pid":[0-9]+,"gen":[0-9]+,"ev":"[a-z_]+","seq":([0-9]+)\}$/\2/p')"
        # GEN is NOT read off the last line's own "gen" field. That field
        # carries the PRE-increment value for a master record (the retiring
        # master is tagged with the generation it belonged to), so seeding
        # from it replays the same generation and gen never advances across a
        # restart -- which is the whole point of spanning them. gen is instead
        # recomputed as the count of master exits already recorded, which is
        # exactly the invariant the counter maintains: after N master exits,
        # gen reads N.
        _seed_gen="$(grep -cE '^\{"role":"master",.*"ev":"exit",' "$journal" 2>/dev/null || true)"
        [ -n "$_seed_gen" ] || _seed_gen=0
        if [ -z "$_seed_seq" ]; then
            echo "Bail out! prober_journal_start cannot seed from the last" \
                 "line of $journal -- it does not match the record shape," \
                 "so continuing would reset seq/gen to 0 and report the" \
                 "reset as a sequence defect of the server. Last line was:"
            printf '# %s\n' "$_last"
            exit 1
        fi
    fi

    PROBER_JOURNAL_PATH="$journal"

    # Baseline for THIS start, read off THIS journal: only a ready record
    # beyond the count already present proves the watcher below attached,
    # rather than a previous watcher's leftover. Local, so it cannot go
    # stale against a different journal path the way a global would.
    local _ready_base
    _ready_base="$(grep -c '"ev":"ready"' "$journal" 2>/dev/null)" || _ready_base=0
    _ready_base="${_ready_base:-0}"

    # SEED/ATTACH SEAM. `workers` is seeded by scanning $log's existing
    # content, and the tail below must start reading EXACTLY where that scan
    # stopped -- not "the current end of file" as read a moment later. Taking
    # the mark here, once, before either operation runs, is what makes the
    # two continuous: the seed covers every line up to and including
    # $_mark, the stream covers every line from $_mark on, and there is no
    # line position that belongs to neither (a worker whose "start worker
    # process" line lands between a `sed` seed and a `tail -F -n0` attach
    # falls in exactly that gap: the seed already read past it, `-n0`
    # attaches at a later end-of-file and skips it, so it is announced
    # nowhere and its later bare "exit" gets classified as a MASTER exit by
    # the case-arm below, corrupting gen). $log may not exist yet on a fresh
    # boot, hence the `|| _mark=0`.
    local _mark
    _mark="$(wc -l < "$log" 2>/dev/null)" || _mark=0
    _mark="${_mark:-0}"

    # The handshake sentinel. Unique per start so a resumed journal's earlier
    # ready records cannot be mistaken for this one's.
    local token
    token="jrnl-$$-${RANDOM}-$(date +%s%N 2>/dev/null || echo 0)"
    local tailpidfile="$journal.tailpid" fifo="$journal.fifo"
    rm -f "$tailpidfile" "$fifo"
    mkfifo "$fifo"

    (
        seq="$_seed_seq"
        gen="$_seed_gen"
        # Space-delimited set of every worker pid this stream has announced.
        # Seeded from the log's content UP TO AND INCLUDING $_mark (never the
        # whole file) so it covers exactly the lines the tail below will NOT
        # re-deliver -- see the seam comment above. This still spans restarts:
        # a phase-2/3 watcher gets a fresh $_mark taken from the log's CURRENT
        # length, which already includes every earlier phase's lines, so a
        # worker forked by the generation before it is still in this set.
        workers=" $(head -n "$_mark" "$log" 2>/dev/null | sed -nE 's/^.* [0-9]+#[0-9]+: start worker process ([0-9]+)$/\1/p' | tr '\n' ' ') "

        emit() {   # role pid ev
            seq=$((seq + 1))
            {
                flock -x 200
                printf '{"role":"%s","pid":%s,"gen":%s,"ev":"%s","seq":%s}\n' \
                    "$1" "$2" "$gen" "$3" "$seq" >&200
            } 200>>"$journal"
            _journal_fsync "$journal"
        }

        # `tail`'s own pid, recorded from INSIDE the subshell where $! names
        # it, and its output carried over an explicit FIFO rather than a
        # process substitution. prober_journal_stop cannot discover that pid
        # any other way: the subshell's pid is all the parent's $! yields, and
        # a pgroup-wide kill does not reach the tail because bash creates a
        # per-job process group only when interactive or under `set -m`,
        # neither of which holds for a driver run non-interactively. Without
        # this file the tail outlives teardown and spins forever on a path
        # prober_cleanup has already rm -rf'd.
        #
        # `-n +N` starts at line N (1-based), not "N lines from the current
        # end" like `-n0` -- so this resumes at exactly $_mark + 1, the first
        # line the seed above did NOT consume, rather than wherever the file
        # happens to end by the time tail's open()+seek runs. A line present
        # at both $_mark (seed) and $_mark+1 (stream) cannot occur: the ranges
        # are disjoint by construction, so no announcement or emitted record
        # is ever double-counted or double-emitted across the seam.
        tail -F -n "+$((_mark + 1))" "$log" >"$fifo" 2>/dev/null &
        printf '%s\n' "$!" > "$tailpidfile"
        exec 202<"$fifo"

        while IFS= read -r line; do
            case "$line" in
                *"$token"*)
                    emit watcher 0 ready
                    continue
                    ;;
            esac
            case "$line" in
                *' exit')
                    # Bare "exit" is logged by BOTH roles (ngx_process_cycle.c
                    # :662 master, :994 worker) and both carry only the
                    # logging pid. Role comes from the WORKER SET this same
                    # log stream announced (see the "start worker process"
                    # arm below), never from the text shape and never from a
                    # live read of the pidfile.
                    lpid="$(printf '%s\n' "$line" | sed -nE \
                        's/^.* ([0-9]+)#[0-9]+: exit$/\1/p')"
                    if [ -z "$lpid" ]; then
                        emit watcher 0 unparsed
                        continue
                    fi
                    case " $workers " in
                        *" $lpid "*)
                            emit worker "$lpid" exit
                            ;;
                        *)
                            emit master "$lpid" exit
                            gen=$((gen + 1))
                            ;;
                    esac
                    ;;
                *'start worker process '*)
                    # The master announces every worker it forks, on this same
                    # stream, strictly BEFORE that worker can log its own exit.
                    # This is the only race-free discriminator available: the
                    # pidfile cannot serve, because this watcher reads the log
                    # asynchronously and is routinely still translating a
                    # worker's exit line after the master has already exited
                    # and called ngx_delete_pidfile -- at which point a live
                    # pidfile read returns nothing and every such worker exit
                    # gets attributed to the master. Learning the worker set
                    # from the stream itself makes the classification depend
                    # only on log ORDER, which nginx guarantees, rather than
                    # on when this loop happens to get scheduled.
                    npid="$(printf '%s\n' "$line" | sed -nE \
                        's/^.* [0-9]+#[0-9]+: start worker process ([0-9]+)$/\1/p')"
                    if [ -z "$npid" ]; then
                        emit watcher 0 unparsed
                        continue
                    fi
                    workers="$workers $npid"
                    ;;
                *'signal '*' received from '*)
                    # "signal 15 (SIGTERM) received from N, exiting" and
                    # "signal 3 (SIGQUIT) received from N, shutting down" are
                    # the master ACKNOWLEDGING a signal, not a process
                    # terminating. They contain the same keywords the two arms
                    # below key on, so they are consumed HERE, explicitly and
                    # by their own distinctive shape, rather than falling into
                    # an arm that cannot parse them. Matching them by name is
                    # what lets the unparsed record below stay meaningful: it
                    # then fires only for a line this watcher genuinely does
                    # not understand.
                    :
                    ;;
                *'exiting'|*'gracefully shutting down')
                    wpid="$(printf '%s\n' "$line" | sed -nE \
                        's/^.* ([0-9]+)#[0-9]+: (exiting|gracefully shutting down)$/\1/p')"
                    if [ -z "$wpid" ]; then
                        # Matched the glob, failed the anchored shape: a
                        # "signal 15 (SIGTERM) received from N, exiting"
                        # line today, format drift tomorrow. Recorded, never
                        # dropped -- see LOUD DISCARD in the header.
                        emit watcher 0 unparsed
                        continue
                    fi
                    case "$line" in
                        *'exiting') ev=exiting ;;
                        *)          ev=shutting_down ;;
                    esac
                    emit worker "$wpid" "$ev"
                    ;;
            esac
        done <&202
    ) &
    PROBER_JOURNAL_PID=$!

    # Poll for the watcher's own ev:"ready" record, re-arming the sentinel each
    # step: the earliest sentinels are precisely the ones that land in the
    # not-yet-attached window -n0 discards.
    local _i _ok=0
    for ((_i = 0; _i < 200; _i++)); do
        printf '%s [notice] 0#0: %s\n' \
            "$(date '+%Y/%m/%d %H:%M:%S')" "$token" >> "$log" 2>/dev/null || true
        if grep -q '"ev":"ready"' "$journal" 2>/dev/null &&
           [ "$(grep -c '"ev":"ready"' "$journal" 2>/dev/null)" -gt \
             "$_ready_base" ]; then
            _ok=1
            break
        fi
        if ! kill -0 "$PROBER_JOURNAL_PID" 2>/dev/null; then
            echo "Bail out! the lifecycle journal watcher exited before it" \
                 "acknowledged its attach sentinel; nothing would be reading" \
                 "$log, and an oracle asserting the ABSENCE of a record" \
                 "would then pass for the wrong reason"
            exit 1
        fi
        sleep 0.05
    done

    if [ "$_ok" != "1" ]; then
        echo "Bail out! the lifecycle journal watcher never acknowledged its" \
             "attach sentinel within 10s -- it is not reading $log, so no" \
             "assertion over $journal means anything"
        exit 1
    fi
}

# prober_journal_stop
#
# Stops the background watcher started by prober_journal_start.
#
# BOTH pids, explicitly. The `tail -F` child is not reachable through the
# subshell's pid, and it is not reachable through a process-group kill either:
# `kill -TERM -- -$PID` needs $PID to BE a process-group leader, and bash puts
# a background job in its own group only when job control is on (interactive,
# or `set -m`). A non-interactive driver has neither, so the subshell shares
# the driver's pgid and that kill returns 1 while the tail survives -- then
# spins forever on a path prober_cleanup has already rm -rf'd. So the tail's
# own pid is recorded from inside the subshell (see prober_journal_start) and
# signalled here by name.
prober_journal_stop() {
    [ -n "${PROBER_JOURNAL_PID:-}" ] || return 0

    local _tailpidfile="${PROBER_JOURNAL_PATH:-}.tailpid" _tpid=""
    if [ -n "${PROBER_JOURNAL_PATH:-}" ] && [ -s "$_tailpidfile" ]; then
        _tpid="$(tr -d '[:space:]' < "$_tailpidfile" 2>/dev/null || true)"
    fi

    kill -TERM "$PROBER_JOURNAL_PID" 2>/dev/null || true
    if [ -n "$_tpid" ]; then
        kill -TERM "$_tpid" 2>/dev/null || true
    fi
    wait "$PROBER_JOURNAL_PID" 2>/dev/null || true

    [ -n "$_tpid" ] && rm -f "$_tailpidfile"
    [ -n "${PROBER_JOURNAL_PATH:-}" ] && rm -f "${PROBER_JOURNAL_PATH}.fifo"
    PROBER_JOURNAL_PID=""
    return 0
}


# prober_cleanup
#
# Idempotent teardown of everything a scenario allocated: fake upstream,
# server, prefix. Installed as ONE trap by the caller, before the first
# resource exists -- which is what closes the window a trap-per-resource
# ladder leaves open, where a failure between two installs leaks whatever the
# earlier one owned.
#
# Saves and restores $? as its very first and very last act. An EXIT trap's
# own exit status becomes the script's, so a single unguarded command in here
# -- a kill on an already-reaped pid is enough -- turns a failing scenario
# green, or a passing one red, with every assertion in the TAP stream still
# reading ok. That is not hypothetical: it is exactly what P1-B3's own gate
# hit. Hence every command below is guarded and the function ends with an
# explicit `return`, never with the status of whatever ran last.
#
# Trap install stays in the CALLER. A library that installs its own trap
# silently overwrites the caller's -- see prober_render_conf's note.
prober_cleanup() {
    local rc=$?

    # The lifecycle-journal watcher first: it holds a `tail -F` on a log
    # inside the prefix this function is about to rm -rf, and an orphaned
    # tail then spins on the deleted path for the rest of the run. Guarded
    # and cleared like every other handle here, so a second call is a no-op.
    prober_journal_stop || true

    prober_backend_stop || true

    if [ -n "${PROBER_SERVER_PID:-}" ]; then
        prober_stop || true
    fi

    # Only a prefix this harness created is removed. An inherited one is left
    # alone -- see prober_make_prefix for how a foreign value gets in.
    if [ -n "${PROBER_PREFIX:-}" ] && [ -n "${PROBER_PREFIX_OWNED:-}" ]; then
        rm -rf "$PROBER_PREFIX" || true
    fi

    # A second call must be a no-op rather than a second teardown: the caller
    # may run this inline at the end of a happy path AND have it fire again on
    # EXIT. Clearing the handles is what makes the guards above hold.
    PROBER_BACKEND_PID=""
    PROBER_SERVER_PID=""
    PROBER_JOURNAL_PID=""
    PROBER_JOURNAL_PATH=""
    PROBER_PREFIX=""
    PROBER_PREFIX_OWNED=""

    return "$rc"
}

# Is $1 a COMPLETE HTTP/1.1 response -- headers, then exactly as many body
# bytes as its own Content-Length declares?
#
# Two greps for a status line and a body string do not establish this. The
# fixtures in the lifecycle scenarios declare `Content-Length: 9` for a body
# of "UPLOADED\n", so a response truncated to "UPLOADED" -- eight of the nine
# declared bytes -- still matches a `grep -q UPLOADED`, and if the peer then
# closes cleanly the reader exits 0 as well. Measured directly: both greps
# match and the file is 65 bytes. Every drain and completion assertion built
# on those greps therefore accepted a truncated response, which is precisely
# the failure a draining shutdown is supposed to be unable to produce.
#
# Returns 0 when the response is complete, 1 otherwise, and prints a short
# reason to stdout when it is not. Chunked responses are rejected explicitly
# rather than silently passed: this helper only knows how to measure a
# Content-Length body, and reporting "complete" for a framing it did not check
# would reintroduce the same defect one layer up.
prober_http_body_complete() {
    local f=$1 hdr_len body_len declared total cl_values cl_count cl_first prev_byte

    [ -s "$f" ] || { echo "the response file is empty"; return 1; }

    # Header/body split at the first CRLFCRLF, as a byte offset -- the body is
    # binary as far as this check is concerned.
    #
    # The terminator is located as the CR-only line that ends the header block,
    # and both of the more obvious spellings were tried and measured wrong.
    #
    #   awk 'BEGIN{RS="\r\n\r\n"} {print length($0)+4}'
    #     Wrong twice over. POSIX awk uses only the FIRST character of RS and
    #     leaves a multi-character value unspecified, so the split depends on
    #     whichever awk the runner supplies and no CI workflow pins one. Worse,
    #     length($0)+4 is positive even when the terminator is ABSENT: fed a
    #     header-only file with no CRLFCRLF it returned 40, so the guard below
    #     that claims to reject a response with no header terminator could
    #     never fire -- the vacuous-assertion defect this helper exists to
    #     catch, reproduced inside the helper itself.
    #
    #   grep -abo -F "$(printf '\r\n\r\n')"
    #     Returns rc=1 even on a known-good response, measured. GNU grep is
    #     line-oriented: it splits input on LF before matching, so a pattern
    #     CONTAINING newlines can never match, and every response would have
    #     been reported header-less.
    #
    # `^\r$` matches the empty header line and is line-oriented, so grep can
    # actually match it; -a keeps the binary body from suppressing output and
    # -b reports the line's byte offset. The header runs to the end of that
    # line, which is that offset plus its own two bytes (CR, LF). An absent
    # terminator produces no match and no output, which the sentinel below
    # turns into a non-positive length -- absence reported as absence.
    hdr_len="$(LC_ALL=C grep -abm1 "$(printf '^\r$')" "$f" 2>/dev/null | head -1 | cut -d: -f1)"
    case "$hdr_len" in ''|*[!0-9]*) hdr_len=-2 ;; esac
    hdr_len=$((hdr_len + 2))
    [ "$hdr_len" -gt 0 ] || { echo "no header terminator (CRLFCRLF) was received, so the response is incomplete"; return 1; }

    # A CR-only line proves its OWN two bytes, not that the line before it
    # ended in CRLF -- and the separator this function claims to find is
    # CRLFCRLF, all four bytes. Measured: `...200 OK\r\nContent-Length: 1\n\r\nX`
    # matched at offset 35 and was accepted, though the file contains no
    # CRLFCRLF anywhere. Require the CR of the preceding line's terminator,
    # unless the CR-only line is the very first thing in the response (offset
    # 0), where there is no preceding line to have terminated.
    # Compared as a hex byte, not as a string: command substitution strips
    # trailing newlines, and a bare CR is one of them, so `"$(dd ...)"` would
    # collapse to the empty string and match nothing.
    if [ "$hdr_len" -gt 2 ]; then
        prev_byte="$(LC_ALL=C dd if="$f" bs=1 skip=$((hdr_len - 4)) count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
        if [ "$prev_byte" != "0d" ]; then
            echo "no header terminator (CRLFCRLF) was received, so the response is incomplete"
            return 1
        fi
    fi

    # ANY Transfer-Encoding, not only `chunked`: RFC 9112 s6.1 says a message
    # carrying Transfer-Encoding must have its Content-Length ignored, so the
    # length comparison below is meaningless for every value. Matching only
    # `chunked` let `Transfer-Encoding: gzip` plus `Content-Length: 1` reach
    # that comparison and be reported COMPLETE (measured), crediting framing
    # this helper cannot actually measure.
    #
    # `grep -q` exits at its first match, which can SIGPIPE the feeding `head`
    # on a large header; under `pipefail` that turns a positive detection into
    # a failed pipeline and skips the rejection below. Reading to EOF and
    # discarding the output keeps the exit status meaningful.
    if LC_ALL=C head -c "$hdr_len" "$f" | grep -i '^Transfer-Encoding:' >/dev/null; then
        echo "the response carries a Transfer-Encoding, so its Content-Length must be ignored and this check cannot measure the body"
        return 1
    fi

    # Every Content-Length in the header block, field name and surrounding
    # whitespace (including the trailing CR) stripped, one per line.
    #
    # The previous spelling ended in `tr -dc '0-9'`, which DELETES non-digits
    # instead of rejecting them and so laundered a malformed value into a
    # valid-looking one: measured, `Content-Length: 1x0` became `10`, and a
    # response with ten body bytes then passed as correctly framed by the very
    # helper that exists to detect bad framing. It also made the all-digits
    # guard that followed it unfirable, since `tr` had already guaranteed the
    # only characters that could reach it -- a vacuous guard of the same class
    # this file keeps catching elsewhere. The value is now validated whole.
    #
    # `head -1` was wrong for a second reason: conflicting Content-Length
    # headers are invalid framing, not something to resolve by taking the
    # first. They are collected and compared instead.
    # A sentinel keeps each header on its own line even when its value is
    # EMPTY. Without it, `Content-Length: 10` followed by a valueless
    # `Content-Length:` collapsed to the single line "10" -- command
    # substitution strips the trailing newline that represented the empty
    # value, so the duplicate disappeared before it could be rejected and the
    # response was accepted on the first value alone.
    cl_values="$(LC_ALL=C head -c "$hdr_len" "$f" | grep -i '^Content-Length:' | sed 's/^[^:]*:[[:space:]]*//; s/[[:space:]]*$//; s/^/=/')" || cl_values=""
    cl_count="$(printf '%s' "$cl_values" | grep -c '')" || cl_count=0
    [ -n "$cl_values" ] || cl_count=0

    if [ "${cl_count:-0}" -gt 1 ]; then
        cl_first="$(printf '%s\n' "$cl_values" | head -1)"
        # `grep -q` again: it exits at its first match, which SIGPIPEs the
        # feeding `printf` once the collected headers exceed pipe capacity,
        # and under `pipefail` the condition then reads FALSE -- letting a
        # response with conflicting lengths pass on the strength of the first
        # one. Measured rc=141 on 20000 collected values. Read to EOF and
        # discard, exactly as the Transfer-Encoding check above does.
        if printf '%s\n' "$cl_values" | grep -vxF -- "$cl_first" >/dev/null; then
            # Bounded: a hostile response can carry thousands of these, and
            # the whole list would land in the driver's log. Four is enough to
            # show the disagreement; the count says how many there were.
            echo "the response declared $cl_count conflicting Content-Length values ($(printf '%s\n' "$cl_values" | head -4 | tr '\n' '/')...), which is invalid framing"
            return 1
        fi
    fi

    declared="$(printf '%s\n' "$cl_values" | head -1)"
    declared="${declared#=}"
    case "$declared" in ''|*[!0-9]*) echo "the response declared no usable Content-Length, so its body length cannot be checked"; return 1 ;; esac

    # An all-digit value can still be too large for the shell's integer range,
    # and `[ "$body_len" -ne "$declared" ]` then fails with "integer expression
    # expected" and rc=2 rather than answering the question. As the condition
    # of an `if`, that error takes the ELSE branch and falls through to the
    # `return 0` below -- accepting an incomplete response because the length
    # check errored out. Strip leading zeros and bound the width before any
    # arithmetic sees the value.
    declared="$(printf '%s' "$declared" | sed 's/^0*//')"
    [ -n "$declared" ] || declared=0
    if [ "${#declared}" -gt 18 ]; then
        echo "the response declared a Content-Length of $declared, which is out of range for a body-length comparison"
        return 1
    fi

    total="$(stat -c '%s' "$f" 2>/dev/null || echo 0)"
    case "$total" in ''|*[!0-9]*) total=0 ;; esac
    body_len=$((total - hdr_len))

    if [ "$body_len" -ne "$declared" ]; then
        echo "the body is $body_len bytes against a declared Content-Length of $declared"
        return 1
    fi
    return 0
}
