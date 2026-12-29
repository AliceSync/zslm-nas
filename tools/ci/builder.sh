#!/bin/bash
# CI host is Ubuntu. Use Debian's own keyring, bootstrapper and GRUB in an
# isolated, short-lived Debian 13 filesystem on that disposable runner.
set -euo pipefail
umask 077
[[ $EUID != 0 && $# == 1 && -f $1/input/build-images.sh ]]
work=$(realpath -e -- "$1")
tools=$work/bootstrap
mkdir "$tools"
fetch() {
    local path=$1 hash=$2 file=$tools/${1##*/}
    curl -q -fsS --proto '=https' --max-time 90 --max-filesize 2000000 --retry 3 \
        -o "$file" "https://deb.debian.org/debian/pool/main/d/$path"
    printf '%s  %s\n' "$hash" "$file" | sha256sum --strict -c -
    dpkg-deb --extract "$file" "$tools"
}
# Pinned against the Debian-signed trixie/main amd64 Packages index.
fetch debian-archive-keyring/debian-archive-keyring_2025.1_all.deb 9ea7778e443144ca490668737a8ab22dd3e748bb99e805e22ec055abeb3c7fac
fetch debootstrap/debootstrap_1.0.141_all.deb 8c02cb8ad712eb67afb0d23fab175c562804cc97eda70b70cb0f3bc2a21732d7
export DEBOOTSTRAP_DIR="$tools/usr/share/debootstrap" PATH="$tools/usr/sbin:$PATH"
export ZSLMNAS_DEBIAN_KEYRING="$tools/usr/share/keyrings/debian-archive-keyring.gpg"
./scripts/qemu-builder.sh "$work/input" "$work/output"
