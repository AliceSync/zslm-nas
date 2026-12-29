#!/bin/sh
# Build an offline, static framebuffer installer kit without root or a display.
set -eu
umask 022
cd "$(dirname "$0")/.."
. ./scripts/offline.sh
export GOOS=linux GOARCH=amd64 GOAMD64=v1
out=${1:-dist/installer}
[ ! -e "$out" ] && [ ! -L "$out" ] || { echo "Choose a new installer directory" >&2; exit 1; }
check_source
sh -n installer/start
sh -n installer/initramfs/zslmnas
mkdir -p -- "$out"
go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$out/installer" ./cmd/installer
python3 -I installer/font.py "$out/font.bin"
install -m644 /usr/share/doc/fonts-noto-cjk/copyright "$out/FONT-LICENSE"
install -m644 LICENSE packaging/GO-LICENSE internal/web/static/coast.png installer/grub.cfg installer/initramfs/zslmnas "$out/"
install -m755 installer/start "$out/"
./scripts/version.sh >"$out/VERSION"
cd "$out"
sha256sum installer font.bin coast.png start zslmnas grub.cfg LICENSE GO-LICENSE FONT-LICENSE VERSION >SHA256SUMS
