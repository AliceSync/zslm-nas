#!/bin/bash
# Compare a local release with an isolated rebuild, without trusting scripts
# from the input archive. Execute only byte-identical, locally exported source.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 022
[[ $# -ge 1 && $# -le 2 && -d $1 && -n ${1-} && $EUID != 0 ]] ||
    { echo 'usage: verify-rebuild.sh DIST_DIR [WEBSITE_PACKAGE_DIR]' >&2; exit 1; }
dist=$(realpath -e -- "$1")
if [[ $# == 2 ]]; then site=$(realpath -e -- "$2"); fi
. ./scripts/offline.sh
check_source
v=$(./scripts/version.sh)
s=$(./cloud/scripts/version.sh)
kit=zslm-nas-$v-install-amd64.tar.gz
src=zslm-nas-$v-source
for mode in source installer server; do
    version=$v
    if [[ $mode == server ]]; then version=$s; fi
    ./scripts/check-assets.sh --verify "$mode" "$version" "$dist/$mode"
done
if [[ -e "$dist/full" ]]; then
    ./scripts/check-assets.sh --verify full "$v" "$dist/full"
    cmp -- "$dist/installer/$kit" "$dist/full/$kit"
fi
run=$(mktemp -d)
run=$(realpath -e -- "$run")
trap 'rm -rf -- "$run"' EXIT
trap 'exit 1' INT HUP TERM
./scripts/dist.sh source "$run/source" >/dev/null
cmp -- "$dist/source/$src.tar.gz" "$run/source/$src.tar.gz"
tar --no-same-owner -xzf "$run/source/$src.tar.gz" -C "$run"
cd "$run/$src"
[[ ! -e .git ]]
./scripts/dist.sh source "$run/rebuilt-source" >/dev/null
./scripts/dist.sh installer "$run/installer" >"$run/installer.log"
./cloud/scripts/build.sh "$run/server" >"$run/server.log"
cmp -- "$dist/source/$src.tar.gz" "$run/rebuilt-source/$src.tar.gz"
cmp -- "$dist/installer/$kit" "$run/installer/$kit"
for arch in amd64 arm64; do
    file=zslm-nas-server-$s-linux-$arch.tar.gz
    cmp -- "$dist/server/$file" "$run/server/$file"
done
echo "PASS  identical source, installer and both relay packages without Git metadata"
if [[ $# == 2 ]]; then
    name=zslm-nas-$v-website.tar.gz
    [[ -f "$site/$name" && ! -L "$site/$name" && -f "$site/SHA256SUMS" && ! -L "$site/SHA256SUMS" ]]
    ./scripts/pack-site.sh "$run/site" "${GITHUB_REPOSITORY:-AliceSync/zslm-nas}" >/dev/null
    cmp -- "$site/$name" "$run/site/$name"
    cmp -- "$site/SHA256SUMS" "$run/site/SHA256SUMS"
    echo "PASS  identical static site archive and checksum"
fi
