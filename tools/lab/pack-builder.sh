#!/bin/bash
# The seed contains Debian packages verified by tools/debian-mirror.py.
# Do not execute any of those binaries on the host.
set -euo pipefail
export LC_ALL=C
umask 077
[[ $EUID != 0 && $# == 1 && -d $1/seed/usr/lib/modules ]]
lab=$(realpath -e -- "$1")
k=$(find "$lab/seed/boot" -name 'vmlinuz-*-amd64' -type f -printf '%f\n' | sort -V | tail -n1)
[[ $k =~ ^vmlinuz-[0-9a-z.+-]+-amd64$ ]]
[[ ! -L $lab/seed && ! -e $lab/initrd ]]
install -m0755 "$(dirname "$0")/builder-init.sh" "$lab/seed/builder-init"
printf '%s %s\n' "${ZSLMNAS_IMAGE_GIB:-16}" "${ZSLMNAS_FIRMWARE:-common}" >"$lab/seed/settings"
install -m0600 "$lab/seed/boot/$k" "$lab/vmlinuz"
cd "$lab/seed"
depmod -b "$PWD" "${k#vmlinuz-}"
mkdir -p dev sys proc
find . -print0 | sort -z | cpio --null -o --format=newc --owner=0:0 --quiet >"$lab/initrd"
