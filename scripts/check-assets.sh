#!/bin/bash
# Expect an exact set. Never interpret arbitrary checksum paths from a
# downloaded workflow artifact. The publisher recomputes this file.
set -euo pipefail
export LC_ALL=C
[[ $# == 4 && ($1 == --create || $1 == --verify) && $3 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -d $4 && ! -L $4 ]]
cd "$4"
prefix=zslm-nas-$3
files=("$prefix-install-amd64.tar.gz")
case "$2" in
    source) files=("$prefix-source.tar.gz");;
    installer) ;;
    server) files=("zslm-nas-server-$3-linux-amd64.tar.gz" "zslm-nas-server-$3-linux-arm64.tar.gz");;
    full) files+=("$prefix-install-amd64.iso" "$prefix-disk-amd64.img.xz");;
    *) exit 1;;
esac
for f in "${files[@]}"; do
    [[ -s $f && -f $f && ! -L $f && $(stat -c %s -- "$f") -lt 2147483648 ]] ||
        { echo "missing, invalid or oversized asset: $f" >&2; exit 1; }
done
if [[ $1 == --create ]]; then
    (set -o noclobber; sha256sum "${files[@]}" >SHA256SUMS)
fi
[[ -f SHA256SUMS && ! -L SHA256SUMS ]]
sha256sum "${files[@]}" | cmp - SHA256SUMS
shopt -s dotglob nullglob
all=(*)
[[ ${#all[@]} -eq ${#files[@]}+1 ]] || { echo 'unexpected release files' >&2; exit 1; }
cat SHA256SUMS
