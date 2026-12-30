#!/bin/bash
# Build disk and ISO in a disposable VM, even on a non-Debian host. Does
# not need sudo, a prior 作死Nas image, bridged networking or host mounts.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PATH:/usr/sbin:/sbin" LC_ALL=C
umask 077
[[ $EUID != 0 && ( ( $# == 2 && -d $1 && -s $1/build-images.sh && ! -e $2 && ! -L $2 ) ||
    ( $# == 1 && ( $1 == --wifi-test || $1 == --disk-test ) ) ) ]] ||
    { echo 'usage: qemu-builder.sh PREPARED_INPUT NEW_OUTPUT_DIR | --wifi-test | --disk-test' >&2; exit 1; }
for name in cpio mkfs.ext4 debugfs depmod debootstrap dpkg-deb python3 apt-get; do
    command -v "$name" >/dev/null || { echo "missing $name" >&2; exit 1; }
done
command -v gpgv >/dev/null || command -v sqv >/dev/null || { echo 'missing gpgv or sqv' >&2; exit 1; }
if [[ -z ${ZSLMNAS_QEMU_PREFIX:-} ]]; then command -v qemu-system-x86_64 >/dev/null; fi
[[ ${ZSLMNAS_IMAGE_GIB:-16} =~ ^[1-9][0-9]{1,3}$ && ${ZSLMNAS_FIRMWARE:-common} =~ ^(none|common)$ ]]
lab=$(mktemp -d --tmpdir zslm-nas-build.XXXXXXXX)
trap 'rm -rf -- "$lab"' EXIT
trap 'exit 1' INT TERM HUP
flags=(--keyring "${ZSLMNAS_DEBIAN_KEYRING:-/usr/share/keyrings/debian-archive-keyring.gpg}" --seed "$lab/seed")
if [[ ${ZSLMNAS_FIRMWARE:-common} == none ]]; then flags+=(--no-firmware); fi
case ${ZSLMNAS_DEBIAN_MIRROR:-https://deb.debian.org/debian} in
    https://deb.debian.org/debian) command -v curl >/dev/null; mirror=$lab/archive ;;
    file:///*) mirror=$(realpath -e -- "${ZSLMNAS_DEBIAN_MIRROR#file://}");flags+=(--verify-only) ;;
    *) echo 'use the official Debian archive or a signed local cache' >&2; exit 1;;
esac
if [[ $1 == --disk-test ]]; then flags+=(--disk-lab); fi
if [[ $1 == --wifi-test ]]; then flags+=(--wifi-lab); fi
python3 -I -u tools/debian-mirror.py "${flags[@]}" "$mirror"
if [[ $1 == --disk-test ]]; then
    ./tools/lab/pack-builder.sh "$lab"
    exec_status=0
    ./tools/lab/run-disks.sh "$lab" || exec_status=$?
    exit "$exec_status"
fi
if [[ $1 == --wifi-test ]]; then
    . ./scripts/offline.sh
    check_source
    go test -c -tags=wifilab -o "$lab/seed/wifi-test" ./cmd/installer
    ./tools/lab/pack-builder.sh "$lab"
    ./tools/lab/run-builder.sh "$lab" "$mirror" scripts
    grep -q '^--- PASS: TestVirtualWiFi ' "$lab/guest.log"
    exit 0
fi
./tools/lab/pack-builder.sh "$lab"
./tools/lab/run-builder.sh "$lab" "$mirror" "$1"
./tools/lab/export-images.sh "$lab" "$2"
