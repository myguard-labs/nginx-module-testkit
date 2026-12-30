#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/build-server.sh -- the server that the scenarios run against, with the
# reference module (t/module), in .build/FLAVOR-VERSION, where lib.sh looks for it.
#
#   ci/tools/build-server.sh env SERVER     print FLAVOR=, VERSION=, SHA256= and
#                                           BUILD=, for $GITHUB_ENV
#   ci/tools/build-server.sh build SERVER   download, verify, configure and make
#
# SERVER is NGINX, NGINX_STABLE or ANGIE, a key of .github/versions.env.
# Exit: 0 done, 2 unknown server, else the download, digest or build failed.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
server="${2:-}"
pin() { sed -n "s/^$1=//p" "$root/.github/versions.env"; }
version="$(pin "${server}_VERSION")" sha256="$(pin "${server}_SHA256")"
if [ -z "$server" ] || [ -z "$version" ] || [ -z "$sha256" ]; then
    echo "build-server: '$server' is not in .github/versions.env" >&2
    exit 2
fi
case "$server" in
    ANGIE*) flavor=angie url="https://download.angie.software/files/angie-$version.tar.gz" ;;
    *)      flavor=nginx url="https://nginx.org/download/nginx-$version.tar.gz" ;;
esac
build="$root/.build/$flavor-$version"

case "${1:-}" in
    env)
        printf '%s\n' "FLAVOR=$flavor" "VERSION=$version" "SHA256=$sha256" "BUILD=$build" ;;
    build)
        tmp="$(mktemp -d)"
        trap 'rm -rf "${tmp:?}"' EXIT
        # Verify first, then unpack: never `curl | tar`.
        curl -fsSL --retry 3 --connect-timeout 15 -o "$tmp/srv.tar.gz" "$url"
        echo "$sha256  $tmp/srv.tar.gz" | sha256sum -c -
        rm -rf "${build:?}"
        mkdir -p "$build"
        tar -xzf "$tmp/srv.tar.gz" -C "$build" --strip-components=1
        cd "$build"
        # ssl and v2 are off by default, and without them the TLS and HTTP/2
        # scenarios skip. The rewrite module stays: the confs use `return`.
        ./configure --with-compat --with-http_ssl_module --with-http_v2_module \
            --add-dynamic-module="$root/t/module" >configure.log 2>&1 \
            || { tail -n 30 configure.log >&2; exit 1; }
        make -j"$(nproc)" >make.log 2>&1 || { tail -n 60 make.log >&2; exit 1; } ;;
    *) echo "usage: build-server.sh env|build SERVER" >&2; exit 2 ;;
esac
