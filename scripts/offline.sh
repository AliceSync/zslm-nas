#!/bin/sh
# Sourced in a clean checkout by check.sh and build.sh, before any Go call.
export GOTOOLCHAIN=local GOENV=off GOPROXY=off GOSUMDB=off GOWORK=off
# A source archive can sit under an unrelated or inaccessible .git path.
# Even go list -deps -test must not read or embed surrounding VCS state.
export CGO_ENABLED=0 GOFLAGS='-mod=readonly -buildvcs=false'
export LC_ALL=C TZ=UTC
unset GOEXPERIMENT GOFIPS140 GODEBUG GOINSECURE GONOPROXY GOPRIVATE
unset GOAUTH GONOSUMDB

check_source() {
    module=github.com/AliceSync/go-nas
    modules=$(go list -m all) || return 1
    if [ "$modules" != "$module" ]; then
        echo 'unexpected module graph, expected go-nas only' >&2
        return 1
    fi
    deps=$(go list -deps -test -f '{{if not .Standard}}{{if .Module}}{{.Module.Path}}{{else}}UNKNOWN{{end}}{{end}}' ./...) || return 1
    if [ "$(printf '%s\n' "$deps" | sort -u)" != "$module" ]; then
        echo 'unexpected package dependency' >&2
        return 1
    fi
    if ! cmp -s packaging/GO-LICENSE "$(go env GOROOT)/LICENSE"; then
        echo 'Go license changed, review bundled notices before building' >&2
        return 1
    fi
}
