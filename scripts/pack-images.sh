#!/bin/bash
# Compress on the unprivileged machine, including when using an offline VM.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# == 2 && -s $1/system.img && -s $1/install.iso && -d $2 ]] || { echo 'usage: pack-images.sh BUILDER_OUTPUT RELEASE_DIR' >&2; exit 1; }
v=$(./scripts/version.sh)
iso=$2/zslm-nas-$v-install-amd64.iso
raw=$2/zslm-nas-$v-disk-amd64.img.xz
[[ ! -e $iso && ! -e $raw && ! -L $iso && ! -L $raw ]]
install -m644 "$1/install.iso" "$iso"
xz --threads=2 -3 --check=crc64 -c -- "$1/system.img" >"$raw"
xz --test -- "$raw"
