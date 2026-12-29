#!/bin/bash
# Portable website upload. The server never needs an image or a GitHub token.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C TZ=UTC
umask 022
[[ $# -ge 1 && $# -le 2 && ! -e $1 && ! -L $1 ]] ||
    { echo 'usage: scripts/pack-site.sh NEW_OUTPUT_DIR [owner/repo]' >&2; exit 1; }
out=$(realpath -m -- "$1")
mkdir -p -- "$(dirname -- "$out")"
tmp=$(mktemp -d -- "$(dirname -- "$out")/.zslm-nas-dist.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
./scripts/build-site.sh "$tmp/website" "${2:-${GITHUB_REPOSITORY:-AliceSync/zslm-nas}}"
name=zslm-nas-$(./scripts/version.sh)-website.tar.gz
mkdir "$tmp/upload"
tar --sort=name --format=gnu --numeric-owner --owner=0 --group=0 \
    --mtime="@${SOURCE_DATE_EPOCH:-1798416000}" -C "$tmp" -cf - website |
    gzip -9n >"$tmp/upload/$name"
(cd "$tmp/upload" && sha256sum "$name" >SHA256SUMS && sha256sum -c --strict SHA256SUMS)
mv -T -- "$tmp/upload" "$out"
printf 'Website upload: %s/%s\n' "$out" "$name"
