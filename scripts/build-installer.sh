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
stamp=$(./scripts/source.sh --build-info)
printf '%s\n' "$stamp" >"$out/BUILD-INFO"
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X github.com/AliceSync/zslm-nas/internal/version.stamp=$stamp" -o "$out/installer" ./cmd/installer
# By default use the installed distribution packages. A non-root Debian
# builder may opt in to the private tree from debian-mirror.py instead.
font=/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc
license=/usr/share/doc/fonts-noto-cjk/copyright
if [ -n "${ZSLMNAS_INSTALLER_PREFIX:-}" ]; then
    prefix=$(realpath -e -- "$ZSLMNAS_INSTALLER_PREFIX")
    case "$prefix" in *[!A-Za-z0-9_./-]*|/|/proc/*|/sys/*|/dev/*) echo 'Invalid installer tools path' >&2; exit 1;; esac
    [ "$(stat -c '%u:%a' "$prefix")" = "$(id -u):700" ] || { echo 'Use a private installer tools directory' >&2; exit 1; }
    font=$prefix$font
    license=$prefix$license
    # Launch Python with the verified Debian loader from the same package
    # set as libc. Mixing a different host loader with Debian libc can crash
    # before Python starts. Scope the library search to the renderer.
    lib=$prefix/usr/lib/x86_64-linux-gnu
    "$lib/ld-linux-x86-64.so.2" --library-path "$lib" "$prefix/usr/bin/python3" -I -B installer/font.py "$out/font.bin" "$font"
else
    python3 -I installer/font.py "$out/font.bin" "$font"
fi
install -m644 "$license" "$out/FONT-LICENSE"
install -m644 LICENSE packaging/GO-LICENSE internal/web/static/coast.png installer/grub.cfg installer/initramfs/zslmnas "$out/"
install -m755 installer/start "$out/"
./scripts/version.sh >"$out/VERSION"
cd "$out"
sha256sum installer font.bin coast.png start zslmnas grub.cfg LICENSE GO-LICENSE FONT-LICENSE VERSION BUILD-INFO >SHA256SUMS
