#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
v=$(sed -n 's/^const Number = "\([0-9.]*\)"$/\1/p' internal/version/version.go)
case $v in *'
'*) exit 1;; esac
printf '%s\n' "$v" | grep -Ex '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
