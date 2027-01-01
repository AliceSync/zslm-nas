#!/bin/bash
# Prepare a self-contained, private development catalog. Never publishes it.
set -euo pipefail
umask 077
[[ $# == 1 && ! -e $1 && ! -L $1 ]] || { echo 'usage: scripts/example-store.sh NEW_PRIVATE_DIRECTORY' >&2; exit 1; }
mkdir -m700 -- "$1"
work=$(realpath -e -- "$1")
cd "$(dirname "$0")/.."
. ./scripts/offline.sh
check_source
export GOOS=linux GOARCH=amd64 GOAMD64=v1
build() { go build -trimpath -ldflags='-s -w -buildid=' -o "$work/$1" "$2"; }
build gnapp ./cmd/gnapp
build notes ./examples/notebook
tool() { "$work/gnapp" v2 "$@"; }
for role in publisher catalog; do
    tool keygen -out "$work/$role.key" >"$work/$role.pub"
done
mkdir -p "$work/public/pocket-notes"
file=pocket-notes/0.9.0.gnapp
bundle=$work/public/$file
tool pack -manifest examples/notebook/app.json -program "$work/notes" -key "$work/publisher.key" -out "$bundle"
tool verify -fingerprint "$(awk '/^SHA-256 /{print $2}' "$work/publisher.pub")" -sha256 "$(sha256sum < "$bundle" | cut -d' ' -f1)" "$bundle" >"$work/review.txt"
tool catalog -key "$work/catalog.key" -serial 1 -days 14 -notes "$file=便笺示例，支持私有配置与导出。" -out "$work/public/catalog.json" "$bundle"
tool catalog-check -public "$(awk '/^Ed25519 /{print $2}' "$work/catalog.pub")" "$work/public/catalog.json"
printf '%s\n' "目录已校验。仅可分发 $work/public 内的文件。请将两份 .key 保持离线，并独立核对 .pub。"
