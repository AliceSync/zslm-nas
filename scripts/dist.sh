#!/bin/bash
# Single entry point for local builds and workflow_dispatch.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C TZ=UTC
umask 022
usage='usage: scripts/dist.sh installer|full|source NEW_OUTPUT_DIR'
[[ $# == 2 && $1 =~ ^(installer|full|source)$ && ! -e $2 && ! -L $2 ]] || { echo "$usage" >&2; exit 1; }
v=$(./scripts/version.sh)
out=$(realpath -m -- "$2")
mkdir -p -- "$(dirname -- "$out")"
work=$(mktemp -d -- "$(dirname -- "$out")/.zslm-nas-dist.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' INT TERM HUP
mkdir "$work/release"
if [[ $1 == source ]]; then
    ./scripts/source.sh "$work/release"
else
    . ./scripts/offline.sh
    release_tree "$work"
    ./scripts/release.sh "$work/release"
    if [[ $1 == full ]]; then
        [[ $EUID != 0 ]] || { echo 'start dist.sh as an ordinary user' >&2; exit 1; }
        ./scripts/prepare-images.sh "$work/release" "$work/input"
        case ${ZSLMNAS_BUILDER:-qemu} in
            qemu) ./scripts/qemu-builder.sh "$work/input" "$work/output" ;;
            debian)
                sudo -- env ZSLMNAS_IMAGE_GIB="${ZSLMNAS_IMAGE_GIB:-16}" \
                    ZSLMNAS_DEBIAN_MIRROR="${ZSLMNAS_DEBIAN_MIRROR:-https://deb.debian.org/debian}" \
                    ZSLMNAS_FIRMWARE="${ZSLMNAS_FIRMWARE:-common}" \
                    /bin/bash "$work/input/build-images.sh" "$work/output"
                ;;
            github) ./tools/ci/builder.sh "$work" ;;
            *) echo 'unknown builder' >&2; exit 1;;
        esac
        ./scripts/pack-images.sh "$work/output" "$work/release"
    fi
    # Replace per-file release kit checksums with one mode-specific list.
    rm -- "$work/release/zslm-nas-$v-install-amd64.tar.gz.sha256"
fi
./scripts/check-assets.sh --create "$1" "$v" "$work/release"
mv -T -- "$work/release" "$out"
echo "Release files: $out"
