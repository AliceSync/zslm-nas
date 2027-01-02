#!/bin/bash
# Convert a verified, never-booted project disk image into a live installer.
# Work only in a private mount namespace on a dedicated Debian 13 builder.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C TZ=UTC
umask 022
fail() { echo "zslm-nas ISO: $*" >&2; exit 1; }
[[ $EUID == 0 && $# == 4 ]] || fail 'usage as root: make-iso.sh new.img TRUSTED_SHA256 installer-dir new.iso'
[[ -f $1 && ! -L $1 && $1 == *.img && $2 =~ ^[a-f0-9]{64}$ ]] || fail 'expected a fresh local raw image and SHA-256'
[[ -d $3 && -s $3/SHA256SUMS ]] || fail 'run scripts/build-installer.sh first'
[[ $4 == *.iso && ! -e $4 && ! -L $4 ]] || fail 'choose a new .iso file'
for cmd in mount umount losetup mktemp sha256sum unshare grub-mkrescue grub-script-check \
        xorriso mformat mcopy mksquashfs cpio gzip lsinitramfs; do
    command -v "$cmd" >/dev/null || fail "missing $cmd"
done
for arch in i386-pc x86_64-efi; do
    [[ -e /usr/lib/grub/$arch/modinfo.sh ]] || fail "missing GRUB $arch"
done
if [[ ${ZSLM_NAS_PRIVATE_MOUNTS:-} != 1 ]]; then
    export ZSLM_NAS_PRIVATE_MOUNTS=1
    exec unshare --mount --propagation private -- /bin/bash "$0" "$@"
fi
raw=$(realpath -e -- "$1")
kit=$(realpath -e -- "$3")
target=$(realpath -m -- "$4")
[[ ! -e $target && ! -L $target && $target != /dev/* && $raw != /dev/* ]] || fail 'invalid path'
(cd "$kit" && sha256sum --strict -c SHA256SUMS)
base=$(mktemp -d -- "$(dirname -- "$target")/.zslm-nas-iso.XXXXXXXX")
root=$base/root
disc=$base/disc
extra=$base/extra
mkdir -p "$root" "$disc"/{boot/grub,live} "$extra"/{scripts,zslmnas,etc/udev/rules.d}
loop=
cleanup() {
    local result=$?
    trap - EXIT
    if mountpoint -q "$root"; then umount "$root" || { echo "Unmount failed, retained $base" >&2; exit 1; }; fi
    if [[ -n $loop ]]; then losetup -d "$loop" || exit 1; fi
    rm -rf -- "$base"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
[[ $(sha256sum "$raw" | cut -d' ' -f1) == "$2" ]] || fail 'raw image hash mismatch'
loop=$(losetup --read-only --find --show --partscan "$raw")
[[ $loop =~ ^/dev/loop[0-9]+$ && $(losetup --noheadings --output BACK-FILE --raw "$loop") == "$raw" ]] || fail 'loop mismatch'
for ((i=0;i<40;i++)); do [[ -b ${loop}p3 ]] && break; sleep 0.25; done
[[ -b ${loop}p3 ]] || fail 'system partition not found'
mount -t ext4 -o ro,noload,nodev,nosuid,noexec "${loop}p3" "$root"
[[ -f $root/etc/machine-id && ! -s $root/etc/machine-id && ! -e $root/var/lib/zslm-nas/key.pem ]] || fail 'this image was booted'
if compgen -G "$root/etc/ssh/ssh_host_*" >/dev/null; then fail 'unexpected SSH identity'; fi
version=$(cat "$kit/VERSION")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'invalid version'
grep -Fxq $'zslm-nas\t'"$version" "$root/usr/share/doc/zslm-nas/DEBIAN-PACKAGES" || fail 'installer and target versions differ'
cmp -s "$kit/BUILD-INFO" "$root/usr/share/doc/zslm-nas/BUILD-INFO" || fail 'installer and system build IDs differ'
grep -q $'^busybox-static\t' "$root/usr/share/doc/zslm-nas/DEBIAN-PACKAGES" &&
    [[ -f $root/usr/bin/busybox && ! -L $root/usr/bin/busybox ]] || fail 'expected static BusyBox for the RAM installer'
kernel=$(realpath -e -- "$root/vmlinuz")
initrd=$(realpath -e -- "$root/initrd.img")
[[ $kernel == "$root"/boot/vmlinuz-*-amd64 && $initrd == "$root"/boot/initrd.img-"${kernel##*/vmlinuz-}" ]] || fail 'kernel and initrd mismatch'
lsinitramfs "$initrd" >"$base/initrd.list"
for m in isofs squashfs loop; do
    grep -Eq "/$m\\.ko(\\..+)?$" "$base/initrd.list" ||
        fail "missing $m in initramfs"
done
install -m644 "$kernel" "$disc/live/vmlinuz"
install -m644 "$initrd" "$disc/live/initrd"
install -m644 "$kit"/{VERSION,FONT-LICENSE,GO-LICENSE,LICENSE} "$disc/live/"
install -m644 "$root"/usr/share/doc/zslm-nas/DEBIAN-{PACKAGES,SOURCES} "$disc/live/"
install -m644 "$kit/grub.cfg" "$disc/boot/grub/grub.cfg"
grub-script-check "$disc/boot/grub/grub.cfg"
mksquashfs "$root" "$disc/live/system.squashfs" -one-file-system -noappend -no-progress \
    -comp zstd -Xcompression-level 5 -processors 2
umount "$root"
losetup -d "$loop"
loop=
(cd "$disc/live" && sha256sum system.squashfs) >"$extra/zslmnas/system.sha256"
install -m644 "$kit/zslmnas" "$extra/scripts/zslmnas"
install -m755 "$kit"/{start,installer} "$extra/zslmnas/"
install -m644 "$kit"/{font.bin,coast.png} "$extra/zslmnas/"
ln -s /dev/null "$extra/etc/udev/rules.d/64-md-raid-assembly.rules"
# Linux accepts consecutive cpio archives, including a compressed suffix.
(cd "$extra" && find . -print0 | sort -z | cpio --null -o --format=newc --owner=0:0 --quiet | gzip -n -3) >>"$disc/live/initrd"
grub-mkrescue -o "$base/output.iso" "$disc" -V ZSLMNAS_LIVE
xorriso -indev "$base/output.iso" -report_el_torito plain -report_system_area plain >"$base/layout" 2>&1
cat "$base/layout"
for mode in BIOS UEFI; do
    grep -Eq "^El Torito boot img +: +[0-9]+ +$mode +y" "$base/layout" || fail "missing $mode boot entry"
done
grep -Eq 'System area summary:.*MBR.*GPT' "$base/layout" || fail 'missing hybrid USB layout'
ln -- "$base/output.iso" "$target"
sha256sum "$target"
