#!/bin/sh
# Pure standard-library build. No package manager or network access required.
set -eu
umask 022
cd "$(dirname "$0")/.."
. ./scripts/offline.sh
export GOOS=linux GOARCH=amd64 GOAMD64=v1
check_source
sh -n scripts/install.sh
bash -n scripts/make-image.sh
sh -n scripts/preflight.sh
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1798416000}"
out=${1:-dist}
mkdir -p "$out"
out=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
root=$stage/package
version=$(./scripts/version.sh)
[ -n "$version" ]
stamp=$(./scripts/source.sh --build-info)
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X github.com/AliceSync/zslm-nas/internal/version.stamp=$stamp" -o "$stage/zslm-nas" ./cmd/zslm-nas
install -Dm755 "$stage/zslm-nas" "$root/usr/bin/zslm-nas"
docs=$root/usr/share/doc/zslm-nas
install -dm755 "$docs" "$root/usr/lib/zslm-nas"
{
    cat LICENSE
    printf '\nGo standard library, runtime and bundled Go subrepositories\n\n'
    cat packaging/GO-LICENSE
} >"$docs/copyright"
install -m644 packaging/sftp.conf "$root/usr/lib/zslm-nas/sftp.conf"
install -m644 packaging/tty1.conf "$root/usr/lib/zslm-nas/getty.conf"
install -m755 scripts/preflight.sh "$root/usr/lib/zslm-nas/preflight"
# Keep one terminal-readable recovery guide on the appliance. The offline
# installer and source archives carry the full illustrated documentation.
printf '%s\n' "$stamp" >"$docs/BUILD-INFO"
install -m644 docs/CONSOLE.md "$docs/README.Debian"
for unit in packaging/*.service packaging/*.socket packaging/*.slice packaging/*.timer; do
    [ -f "$unit" ] || continue
    case "$unit" in packaging/zslm-nas-fetch.service|packaging/zslm-nas-app@.*|packaging/zslmnasapps.slice) continue;; esac
    install -Dm644 "$unit" "$root/usr/lib/systemd/system/$(basename "$unit")"
done
install -Dm644 packaging/libvirt-guests.conf \
    "$root/usr/lib/systemd/system/libvirt-guests.service.d/90-zslm-nas.conf"
jail=$root/usr/lib/zslm-nas/empty
for dir in broker dev proc sys run tmp etc usr; do
    install -dm755 "$jail/$dir"
done
install -dm755 "$jail/usr/bin"
printf '%s\n' 'nameserver 127.0.0.1' >"$root/usr/lib/zslm-nas/component-dns"
chmod 644 "$root/usr/lib/zslm-nas/component-dns"
# A hard link keeps the jailed executable identical to the packaged binary.
ln "$root/usr/bin/zslm-nas" "$jail/usr/bin/zslm-nas"
install -dm755 "$root/DEBIAN"
for script in preinst postinst prerm postrm; do
    sh -n "packaging/$script"
    install -m755 "packaging/$script" "$root/DEBIAN/$script"
done
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$GOARCH/" packaging/control >"$root/DEBIAN/control"
printf 'X-ZSLM-Build: %s\n' "$stamp" >>"$root/DEBIAN/control"
find "$root" -print0 | xargs -0 touch --no-dereference --date="@$SOURCE_DATE_EPOCH"
deb=zslm-nas_${version}_${GOARCH}.deb
dpkg-deb --build --root-owner-group -Zxz -z6 --threads-max=1 "$root" "$out/$deb"
install -m755 "$stage/zslm-nas" "$out/zslm-nas"
install -m755 scripts/install.sh scripts/make-image.sh scripts/preflight.sh "$out/"
cd "$out"
sha256sum "$deb" zslm-nas install.sh make-image.sh preflight.sh >SHA256SUMS
cat SHA256SUMS
