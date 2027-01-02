#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# --build is the short, human-readable ID also printed by zslm-nas version.
if [ "$#" = 1 ] && [ "$1" = --build ]; then
    metadata=$(./scripts/source.sh --build-info)
    suffix=${metadata##*.}
    formatted=$(date -u -d "@${metadata%%.*}" +%Y%m%d.%H%M%S)
    printf '%s-%.12s\n' "$formatted" "$suffix"
    exit 0
fi
[ "$#" = 0 ] || exit 1
v=$(sed -n 's/^const Number = "\([0-9.]*\)"$/\1/p' internal/version/version.go)
case $v in *'
'*) exit 1;; esac
printf '%s\n' "$v" | grep -Ex '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
