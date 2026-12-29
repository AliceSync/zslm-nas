#!/bin/bash
# Privileged half of a full build. Can be run on a separate, offline builder.
set -euo pipefail
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
[[ $EUID == 0 && $# == 1 && ! -e $1 && ! -L $1 ]] || { echo 'run as root: INPUT_DIR/build-images.sh NEW_OUTPUT_DIR' >&2; exit 1; }
out=$(realpath -m -- "$1")
cd "$(dirname "$0")"
sha256sum --strict -c SHA256SUMS
(cd installer && sha256sum --strict -c SHA256SUMS)
v=$(cat installer/VERSION)
[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
deb=zslm-nas_${v}_amd64.deb
hash=$(sha256sum "$deb" | cut -d' ' -f1)
mkdir -m755 "$out"
trap 'chown --reference="$out/.." -- "$out"' EXIT
bash ./make-image.sh "$deb" "$hash" "$out/system.img" | tee "$out/build.log"
digest=$(tail -n1 "$out/build.log" | cut -d' ' -f1)
[[ $digest =~ ^[0-9a-f]{64}$ ]]
bash ./make-iso.sh "$out/system.img" "$digest" installer "$out/install.iso"
chmod 0644 "$out/system.img" "$out/install.iso"
