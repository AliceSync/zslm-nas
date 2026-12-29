#!/bin/bash
# QEMU has stopped. Read regular files without mounting an untrusted
# filesystem or giving utilities elevated privileges.
set -euo pipefail
umask 022
export LC_ALL=C
[[ $EUID != 0 && $# == 2 && ! -e $2 && ! -L $2 && -f $1/stage.fs && ! -L $1/stage.fs ]]
grep -qx 'ZSLM-NAS-BUILDER-EXIT=0' "$1/guest.log"
mkdir -- "$2"
for file in system.img install.iso; do
    sum=$(awk -v path="/stage/output/$file" '$2==path {print $1}' "$1/guest.log")
    [[ $sum =~ ^[0-9a-f]{64}$ ]] || { echo "No unique digest for $file" >&2; exit 1; }
    # Keep zero-filled sectors sparse, including on small CI runners.
    debugfs -R "cat /output/$file" "$1/stage.fs" | cp --sparse=always /dev/stdin "$2/$file"
    (cd "$2" && printf '%s  %s\n' "$sum" "$file" | sha256sum --strict -c -)
done
