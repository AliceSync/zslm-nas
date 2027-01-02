#!/bin/sh
# Local tests use temporary directories, Unix sockets, PTYs and localhost.
set -eu
cd "$(dirname "$0")/.."
. ./scripts/offline.sh
check_source
# Linux pathname sockets have a 108-byte sun_path, including the NUL.
# Testing from a deep checkout with TMPDIR inside it must work as well.
test_tmp=
cleanup() {
    if [ -n "$test_tmp" ]; then rm -rf -- "$test_tmp"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ -n "${TMPDIR:-}" ] && [ "${#TMPDIR}" -gt 32 ]; then
    test_tmp=$(mktemp -d /tmp/zslm-nas.XXXXXXXX)
    export TMPDIR="$test_tmp"
fi
for f in scripts/*.sh cloud/scripts/*.sh cloud/packaging/*.sh tools/ci/*.sh tools/lab/*.sh packaging/preinst packaging/postinst packaging/prerm packaging/postrm installer/start installer/initramfs/zslmnas; do
    case "$(head -n 1 "$f")" in
        *bash*) bash -n "$f" ;;
        *) sh -n "$f" ;;
    esac
done
if command -v python3 >/dev/null; then
    python3 -I -c 'from pathlib import Path; import sys
for path in sys.argv[1:]:
    compile(Path(path).read_bytes(), path, "exec")' tools/*.py tools/lab/*.py installer/*.py tests/*.py
    python3 -I tests/distribution.py
    python3 -I tools/lab/signed_app.py
fi
go version
go vet ./...
go vet -tags nasprototype ./internal/host ./internal/web
go test -count=1 -timeout=180s ./...
go test -tags nasprototype -count=1 -timeout=180s ./internal/web
if [ "${RACE:-0}" = 1 ]; then
    CGO_ENABLED=1 go test -race -count=1 -timeout=240s ./...
    CGO_ENABLED=1 go test -tags nasprototype -race -count=1 -timeout=240s ./internal/web
fi
if command -v node >/dev/null; then
    for src in internal/web/*.js internal/web/static/*.js cloud/server/ui/*.js website/*.js tests/*.mjs tools/lab/*.mjs; do
        node --check "$src"
    done
    node tests/input.mjs
    node tests/releases.mjs
    if [ "${DESKTOP:-0}" = 1 ]; then
        if [ -z "$test_tmp" ]; then test_tmp=$(mktemp -d); fi
        tmp=$test_tmp
        go build -trimpath -buildvcs=false -o "$tmp/zslm-nas" ./cmd/zslm-nas
        ./scripts/build-site.sh "$tmp/site" example/test-fork
        node tests/desktop.mjs "$tmp/zslm-nas" "$tmp/site"
        TEST_DIRECTORY_ONLY=1 node tests/desktop.mjs "$tmp/zslm-nas"
        if [ -x /usr/bin/bsdtar ]; then
            TEST_FILE_JOBS_ONLY=1 node tests/desktop.mjs "$tmp/zslm-nas"
        else
            echo 'SKIP 7z browser check (Debian libarchive-tools not installed)'
        fi
        go build -trimpath -buildvcs=false -o "$tmp/relay-lab" ./tools/lab/relay
        node tests/relay.mjs "$tmp/relay-lab"
    fi
elif [ "${DESKTOP:-0}" = 1 ]; then
    echo 'missing Node.js for browser tests' >&2
    exit 1
else
    echo 'SKIP JavaScript tests (Node.js not found)'
fi
