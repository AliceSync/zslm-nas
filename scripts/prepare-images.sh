#!/bin/bash
# Build as an ordinary user. The input is the trusted archive and checksum
# produced just before this step by scripts/release.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# == 2 && ! -e $2 && ! -L $2 ]] || { echo 'usage: prepare-images.sh RELEASE_DIR NEW_INPUT_DIR' >&2; exit 1; }
version=$(./scripts/version.sh)
name=zslm-nas-$version-install-amd64
input=$(realpath -e -- "$1")
(cd "$input" && sha256sum --strict -c "$name.tar.gz.sha256")
mkdir -- "$2"
stage=$(realpath -e -- "$2")
tar -xzf "$input/$name.tar.gz" -C "$stage" --strip-components=1 \
    "$name/zslm-nas_${version}_amd64.deb" "$name/install.sh" "$name/make-image.sh"
./scripts/build-installer.sh "$stage/installer"
dpkg-deb --fsys-tarfile "$stage/zslm-nas_${version}_amd64.deb" | tar -xOf - ./usr/share/doc/zslm-nas/BUILD-INFO | cmp - "$stage/installer/BUILD-INFO"
install -m755 scripts/{make-iso,build-images}.sh "$stage/"
(
    cd "$stage"
    sha256sum *.deb *.sh installer/SHA256SUMS >SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)
