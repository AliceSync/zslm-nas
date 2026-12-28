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
version=$(sed -n 's/^const Version = "\([0-9.]*\)"$/\1/p' internal/web/server.go)
[ -n "$version" ]
go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$stage/go-nas" ./cmd/go-nas
go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$stage/gnapp" ./cmd/gnapp
install -Dm755 "$stage/gnapp" "$root/usr/bin/gnapp"
install -Dm755 "$stage/go-nas" "$root/usr/bin/go-nas"
docs=$root/usr/share/doc/go-nas
install -dm755 "$docs" "$root/usr/lib/go-nas"
{
    cat LICENSE
    printf '\nGo standard library, runtime and bundled Go subrepositories\n\n'
    cat packaging/GO-LICENSE
} >"$docs/copyright"
install -m755 scripts/preflight.sh "$root/usr/lib/go-nas/preflight"
for doc in README.md LICENSE SECURITY.md CONTRIBUTING.md packaging/GO-LICENSE scripts/install.sh scripts/make-image.sh scripts/preflight.sh docs/*.md docs/images/*.png; do
    install -Dm644 "$doc" "$docs/$doc"
done
for unit in packaging/*.service packaging/*.socket packaging/*.slice packaging/*.timer; do
    [ -f "$unit" ] || continue
    install -Dm644 "$unit" "$root/usr/lib/systemd/system/$(basename "$unit")"
done
jail=$root/usr/lib/go-nas/empty
for dir in broker dev proc sys run tmp etc usr; do
    install -dm755 "$jail/$dir"
done
install -dm755 "$jail/usr/bin"
# A hard link keeps the jailed executable identical to the packaged binary.
ln "$root/usr/bin/go-nas" "$jail/usr/bin/go-nas"
install -dm755 "$root/DEBIAN"
for script in preinst postinst prerm postrm; do
    sh -n "packaging/$script"
    install -m755 "packaging/$script" "$root/DEBIAN/$script"
done
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$GOARCH/" packaging/control >"$root/DEBIAN/control"
find "$root" -print0 | xargs -0 touch --no-dereference --date="@$SOURCE_DATE_EPOCH"
deb=go-nas_${version}_${GOARCH}.deb
dpkg-deb --build --root-owner-group -Zxz -z6 --threads-max=1 "$root" "$out/$deb"
install -m755 "$stage/go-nas" "$out/go-nas"
install -m755 "$stage/gnapp" "$out/gnapp"
install -m755 scripts/install.sh scripts/make-image.sh scripts/preflight.sh "$out/"
cd "$out"
sha256sum "$deb" go-nas gnapp install.sh make-image.sh preflight.sh >SHA256SUMS
cat SHA256SUMS
