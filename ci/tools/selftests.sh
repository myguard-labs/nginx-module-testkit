#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/selftests.sh [VARIANT...] -- ci/prober/test.sh in several builds and
# locales at the same time, each in its own copy of the tree.
#
#   gcc     the default build
#   clang   finds what one compiler gets away with
#   san     the ASan/UBSan build, which has its own set of build products
#   tr_TR   Turkish: an upper-case i is not I, which breaks a case-insensitive
#           header match that follows the locale
#   de_DE   decimal comma: a JSON number still has a point
#
# Default: all five. After the tests nothing may be left that .gitignore misses.
# Needs the two locales, gcc, clang and the libraries of ci/prober/build.sh.
# Exit: 0 all passed, 1 a variant failed, 2 unknown variant.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export TMPDIR="${TMPDIR:-/tmp}"

if [ "${1:-}" = --one ]; then # in the copy, called through parallel.sh
    variant="$2"
    cd "$root"
    export CC=gcc SAN=0
    case "$variant" in
        gcc) ;;
        clang) CC=clang ;;
        san) SAN=1 ;;
        tr_TR | de_DE)
            # A locale that is not there silently becomes C, and tests nothing.
            locale -a | grep -qix "$variant\.utf-\?8" || { echo "locale $variant.UTF-8 is missing" >&2; exit 1; }
            export LC_ALL="$variant.UTF-8" ;;
        *) echo "unknown variant: $variant" >&2; exit 2 ;;
    esac
    ci/prober/test.sh
    if [ "$variant" = tr_TR ]; then
        # Not a *_test.c, because it needs this locale.
        cd ci/prober
        gcc -O1 -g -std=c11 -Wall -Wextra -Werror -Wconversion -Wsign-conversion -Wshadow \
            -Wvla -Wformat=2 -Wwrite-strings -Wcast-qual -Wpointer-arith \
            -Wdeclaration-after-statement -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
            -o http_locale_check http_locale_check.c http.c h2.c json.c util.c \
            -lz -lssl -lcrypto -lnghttp2
        ./http_locale_check
        cd "$root"
    fi
    left="$(git status --porcelain)"
    [ -z "$left" ] || { printf 'build products that .gitignore misses:\n%s\n' "$left" >&2; exit 1; }
    exit 0
fi

[ "$#" -gt 0 ] || set -- gcc clang san tr_TR de_DE
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
for variant in "$@"; do
    case "$variant" in
        gcc | clang | san | tr_TR | de_DE) ;;
        *) echo "unknown variant: $variant" >&2; exit 2 ;;
    esac
    mkdir "$work/$variant"
    # A new repository with the same files and the same ignore rules.
    (cd "$root" && git ls-files -z --cached --others --exclude-standard \
        | while IFS= read -r -d '' f; do [ ! -e "$f" ] || printf '%s\0' "$f"; done \
        | tar -c --null -T - -f -) | tar -x -C "$work/$variant"
    git -C "$work/$variant" init -q
    git -C "$work/$variant" add -A
    git -C "$work/$variant" -c user.name=t -c user.email=t@invalid -c commit.gpgsign=false \
        commit -qm base
    printf '%q --one %q\n' "$work/$variant/ci/tools/selftests.sh" "$variant" # bash -c reads it again
done | "$root/ci/tools/parallel.sh" 5
