#!/bin/sh
# Local tests use temporary directories, Unix sockets, PTYs and localhost.
set -eu
cd "$(dirname "$0")/.."
. ./scripts/offline.sh
check_source
for f in scripts/*.sh packaging/preinst packaging/postinst packaging/prerm packaging/postrm; do
    case "$f" in
        scripts/make-image.sh) bash -n "$f" ;;
        *) sh -n "$f" ;;
    esac
done
go version
go vet ./...
go test -count=1 -timeout=180s ./...
if [ "${RACE:-0}" = 1 ]; then
    CGO_ENABLED=1 go test -race -count=1 -timeout=240s ./...
fi
if command -v node >/dev/null; then
    for src in internal/web/static/*.js tests/*.mjs; do
        node --check "$src"
    done
    node tests/input.mjs
    if [ "${DESKTOP:-0}" = 1 ]; then
        tmp=$(mktemp -d)
        trap 'rm -rf -- "$tmp"' EXIT
        trap 'exit 1' HUP INT TERM
        go build -trimpath -buildvcs=false -o "$tmp/go-nas" ./cmd/go-nas
        node tests/desktop.mjs "$tmp/go-nas"
    fi
elif [ "${DESKTOP:-0}" = 1 ]; then
    echo 'missing Node.js for browser tests' >&2
    exit 1
else
    echo 'SKIP JavaScript tests (Node.js not found)'
fi
