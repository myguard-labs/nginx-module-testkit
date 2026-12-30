#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/s390x.sh -- build and run the self-tests on an emulated s390x.
#
# There a plain `char` is unsigned. The parsers read hostile bytes one at a time,
# and a comparison that depends on the sign compiles everywhere and is wrong here.
# (No parser reads a multi-byte integer, so byte order itself is not at stake.)
# Then the same build must refuse such a comparison, which proves that it can.
#
# Needs docker and a qemu-s390x that is registered with the kernel. S390X_IMAGE is
# another image than debian:trixie-slim.
# Exit: 0 both as expected, else a test failed or the planted bug was not seen.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
docker run --rm -i --platform linux/s390x -v "$root:/src:ro" "${S390X_IMAGE:-debian:trixie-slim}" bash -euo pipefail -s <<'INNER'
[ "$(uname -m)" = s390x ]
apt-get update -qq
# openssl, git and the rest are for the shell suites.
apt-get install -y -qq --no-install-recommends build-essential libssl-dev zlib1g-dev \
    libnghttp2-dev python3 procps iproute2 openssl git file >/dev/null
mkdir /work
cd /src
tar -c --exclude=.git --exclude=.build --exclude='*_test' --exclude=ci/prober/prober --exclude=ci/prober/fakesrv . | tar -x -C /work
cd /work/ci/prober
CC=gcc ./build.sh
# Emulation is 10 to 20 times slower, so a read of a probe gets more time.
PROBER_PROBE_TIMEOUT=20 ./test.sh

printf '\nint json_planted_bug(char c);\nint json_planted_bug(char c) { return c < 0; }\n' >>json.c
if CC=gcc ./build.sh >/tmp/log 2>&1; then
    echo "s390x: a comparison that depends on a signed char was not refused" >&2
    exit 1
fi
grep -qE 'type-limits|always (true|false)' /tmp/log || {
    echo "s390x: the build failed for another reason:" >&2
    cat /tmp/log >&2
    exit 1
}
echo "s390x: ok, and a signed-char bug is refused"
INNER
