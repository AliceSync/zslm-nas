#!/bin/bash
# Builds only the relay. Never runs or packages the NAS system installer.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 022
. ./scripts/offline.sh
[[ $# == 1 && ! -e "$1" && ! -L "$1" ]] || { echo 'usage: cloud/scripts/build.sh NEW_DIR' >&2; exit 1; }
out=$(realpath -m -- "$1")
mkdir -p -- "$(dirname -- "$out")"
work=$(mktemp -d -- "$(dirname -- "$out")/.zslm-nas-dist.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' INT HUP TERM
release_tree "$work"
version=$(./cloud/scripts/version.sh)
export GOOS=linux GOAMD64=v1 GOARM64=v8.0
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1798416000}"
mkdir "$work/release"
for arch in amd64 arm64; do
    export GOARCH=$arch
    check_source
    name="zslm-nas-server-$version-linux-$arch"
    stage=$work/$name
    mkdir "$stage"
    go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$stage/zslm-nas-server" ./cloud/cmd/zslm-nas-server
    install -m755 cloud/packaging/{install,uninstall}.sh "$stage/"
    install -m644 cloud/README.md LICENSE packaging/GO-LICENSE cloud/packaging/zslm-nas-server.service "$stage/"
    printf '%s %s\n' "$version" "$arch" >"$stage/VERSION"
    (
        cd "$stage"
        sha256sum GO-LICENSE LICENSE README.md VERSION install.sh uninstall.sh zslm-nas-server zslm-nas-server.service >SHA256SUMS
        sha256sum --strict --quiet -c SHA256SUMS
    )
    tar --sort=name --format=gnu --numeric-owner --owner=0 --group=0 \
        --mtime="@$SOURCE_DATE_EPOCH" -C "$work" -cf - "$name" | gzip -n -9 >"$work/release/$name.tar.gz"
done
./scripts/check-assets.sh --create server "$version" "$work/release"
mv -T -- "$work/release" "$out"
