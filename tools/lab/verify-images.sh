#!/bin/bash
# Read-only inspection of the three outputs in a trusted full release.
# Does not mount filesystems, invoke package hooks, or run any bundled code.
set -euo pipefail
export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin"
umask 077
[[ $EUID != 0 && $# == 1 && -d $1 && ! -L $1 ]] ||
    { echo 'usage as ordinary user: tools/lab/verify-images.sh FULL_RELEASE_DIR' >&2; exit 1; }
assets=$(realpath -e -- "$1")
repo=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
v=$("$repo/scripts/version.sh")
"$repo/scripts/check-assets.sh" --verify full "$v" "$assets"
for cmd in xorriso unsquashfs debugfs sfdisk python3 dpkg-deb xz cpio gzip; do
    command -v "$cmd" >/dev/null || { echo "missing $cmd" >&2; exit 1; }
done
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' INT TERM HUP
tmp=$(realpath -e -- "$tmp")
cd "$tmp"
kit=zslm-nas-$v-install-amd64
tar -xOzf "$assets/$kit.tar.gz" "$kit/zslm-nas_${v}_amd64.deb" >package.deb
[[ $(dpkg-deb -f package.deb Package) == zslm-nas && $(dpkg-deb -f package.deb Version) == "$v" ]]
build=$(dpkg-deb -f package.deb X-ZSLM-Build)
[[ $build =~ ^[0-9]{1,10}\.(local|([0-9a-f]{40}|[0-9a-f]{64})(-dirty)?)\.[0-9a-f]{64}$ ]]
printf '%s\n' "$build" >BUILD-INFO
dpkg-deb --fsys-tarfile package.deb >package.tar
tar -xOf package.tar ./usr/share/doc/zslm-nas/BUILD-INFO | cmp - BUILD-INFO
# Only extract selected regular files. The media are never booted or modified.
extract=()
for name in VERSION DEBIAN-PACKAGES DEBIAN-SOURCES vmlinuz initrd system.squashfs LICENSE; do
    extract+=(-extract_single "/live/$name" "$name")
done
xorriso -indev "$assets/$kit.iso" -report_el_torito plain -report_system_area plain \
    -osirrox on "${extract[@]}" >layout 2>&1 || { cat layout >&2; exit 1; }
for arch in BIOS UEFI; do grep -Eq "^El Torito boot img +: +[0-9]+ +$arch +y" layout; done
grep -Eq 'System area summary:.*MBR.*GPT' layout
cmp LICENSE "$repo/LICENSE"
[[ $(cat VERSION) == "$v" && -s DEBIAN-SOURCES ]]
grep -Fxq $'zslm-nas\t'"$v" DEBIAN-PACKAGES
for dep in grub-pc-bin grub-efi-amd64-bin openssh-server mdadm libvirt-daemon-driver-qemu \
           ovmf passt dnsmasq-base nftables util-linux libarchive-tools udev e2fsprogs xfsprogs smartmontools; do
    awk -F '\t' -v p="$dep" '($1==p || $1==p":amd64") && $2!="" {found=1} END {exit !found}' DEBIAN-PACKAGES ||
        { echo "missing required image component $dep" >&2; exit 1; }
done
unsquashfs -lln system.squashfs >root.list
initrd=$(awk '$(NF-2)=="squashfs-root/initrd.img" && $(NF-1)=="->" {print $NF}' root.list)
[[ $initrd =~ ^boot/initrd.img-[0-9a-z.+-]+-amd64$ ]]
kernel="boot/vmlinuz-${initrd#boot/initrd.img-}"
unsquashfs -cat system.squashfs "$kernel" | cmp - vmlinuz
unsquashfs -cat system.squashfs "$initrd" >base.initrd
size=$(stat -c '%s' base.initrd)
((size>0))
cmp -n "$size" initrd base.initrd
tail -c "+$((size+1))" initrd | gzip -dc >installer.cpio
cpio --quiet -i --to-stdout zslmnas/system.sha256 <installer.cpio >embedded
sha256sum system.squashfs | cmp - embedded
cpio --quiet -i --to-stdout zslmnas/start <installer.cpio | cmp - "$repo/installer/start"
cpio --quiet -i --to-stdout scripts/zslmnas <installer.cpio | cmp - "$repo/installer/initramfs/zslmnas"
# Look up the link-time stamp without executing either binary.
cpio --quiet -i --to-stdout zslmnas/installer <installer.cpio >installer.bin
grep -aFq -- "$build" installer.bin
echo 'OK BIOS, UEFI, hybrid ISO, kernel, initramfs, installer build and embedded SquashFS digest'
xz -dc -- "$assets/zslm-nas-$v-disk-amd64.img.xz" | cp --sparse=always /dev/stdin disk.img
offset=$(sfdisk --json disk.img | python3 -I -c '
import json, sys
table = json.load(sys.stdin)["partitiontable"]
parts = table["partitions"]
types = ["21686148-6449-6E6F-744E-656564454649", "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
         "0FC63DAF-8483-4772-8E79-3D69D8477DE4"]
if (table["label"] != "gpt" or table["sectorsize"] != 512 or
        [part["type"].upper() for part in parts] != types):
    sys.exit("unexpected disk layout")
print(parts[2]["start"] * 512)')
disk="disk.img?offset=$offset"
from_disk() {
    debugfs -R "$1" "$disk" 2>debug
    if grep -qv '^debugfs ' debug; then cat debug >&2; exit 1; fi
}
compare_system_file() {
    unsquashfs -cat system.squashfs "$1" >"$2"
    test -s "$2"
    from_disk "cat /$1" | cmp - "$2"
}
# A build guest without MD devices can legitimately warn about its own
# temporary mdadm.conf. Check the installed *default* kernel, not the host
# or a fallback kernel that happens to have the same module names.
release=${kernel#boot/vmlinuz-}
compare_system_file "boot/config-$release" kernel.conf
compare_system_file usr/sbin/mdadm copy
for pair in BLK_DEV_MD:md-mod MD_RAID0:raid0 MD_RAID1:raid1 MD_RAID10:raid10 MD_RAID456:raid456; do
    feature=CONFIG_${pair%:*}
    if grep -Fxq "$feature=y" kernel.conf; then continue; fi
    grep -Fxq "$feature=m" kernel.conf || { echo "$release lacks $feature" >&2; exit 1; }
    base="usr/lib/modules/$release/kernel/drivers/md/${pair#*:}.ko"
    module=$(awk -v prefix="squashfs-root/$base" '
        $1 ~ /^-/ && index($NF,prefix)==1 && substr($NF,length(prefix)+1) ~ /^(\.(xz|zst|gz))?$/ {
            print substr($NF, length("squashfs-root/")+1)
            matches++
        }
        END {exit matches!=1}
    ' root.list) || { echo "missing or ambiguous $base" >&2; exit 1; }
    compare_system_file "$module" copy
done
echo "OK $release MD drivers and mdadm match on both media"
# Maintainer scripts create these guards before Docker is installed.
# Never execute a package script as part of media verification.
for unit in docker.service docker.socket containerd.service; do
    compare_system_file "etc/systemd/system/$unit.d/90-zslm-nas.conf" copy
    {
        printf '%s\n' '[Unit]' 'ConditionPathExists=/run/zslm-nas-docker/ready' \
            'ConditionPathIsMountPoint=/var/lib/docker' 'ConditionPathIsMountPoint=/var/lib/containerd' \
            'ConditionPathIsMountPoint=/var/cache/zslm-nas-pull'
        case $unit in
            docker.service) printf '%s\n' '[Service]' 'EnvironmentFile=/run/zslm-nas-docker/ready' ;;
            docker.socket)  printf '%s\n' '[Socket]' 'RemoveOnStop=yes' ;;
        esac
    } | cmp - copy
done
echo 'OK Docker engine, socket and containerd require all pool mounts'
grep -Fq 'squashfs-root/etc/systemd/system-generators/zfs-mount-generator -> /dev/null' root.list
from_disk 'stat /etc/systemd/system-generators/zfs-mount-generator' >generator
grep -Fq 'Fast link dest: "/dev/null"' generator
console=/etc/systemd/system/getty@.service.d/zslm-nas.conf
grep -Fq "squashfs-root$console -> /usr/lib/zslm-nas/getty.conf" root.list
from_disk "stat $console" >getty
grep -Fq 'Fast link dest: "/usr/lib/zslm-nas/getty.conf"' getty
for path in usr/bin/zslm-nas usr/share/doc/zslm-nas/{README.Debian,BUILD-INFO,DEBIAN-PACKAGES,DEBIAN-SOURCES} \
            usr/lib/systemd/system/zslm-nas{,-net,-agent,-link,-display,-autotask,-pull,-sftp,-smb,-nfs,-ftp,-ups,-hostkeys,-maintain@,-plugin@,-fscheck@,-program@}.service \
            usr/lib/systemd/system/zslm-nas-maintain.timer \
            usr/lib/systemd/system/libvirt-guests.service.d/90-zslm-nas.conf \
            etc/systemd/system/{zfs-import-cache,zfs-import-scan,zfs-mount,zfs-mount@,zfs-share}.service.d/90-zslm-nas.conf \
            usr/lib/zslm-nas/{getty.conf,sftp.conf,component-dns} etc/apt/sources.list.d/zslm-nas.sources etc/ssh/sshd_config etc/fstab "$kernel" "$initrd"; do
    compare_system_file "$path" copy
    if [[ $path == usr/bin/zslm-nas ]]; then grep -aFq -- "$build" copy; fi
    case "$path" in
        usr/bin/*|usr/share/doc/zslm-nas/BUILD-INFO|usr/share/doc/zslm-nas/README.Debian|usr/lib/zslm-nas/getty.conf|usr/lib/zslm-nas/sftp.conf|usr/lib/zslm-nas/component-dns|usr/lib/systemd/system/*) tar -xOf package.tar "./$path" | cmp - copy ;;
        usr/share/doc/*) cmp "${path##*/}" copy ;;
        etc/ssh/sshd_config) grep -Fxq 'PermitRootLogin no' copy; grep -Fxq 'PrintMotd no' copy ;;
        etc/systemd/*) printf '[Unit]\nConditionPathExists=!/etc/zslm-nas/appliance\n' | cmp - copy ;;
        etc/apt/*)
            grep -Fxq 'URIs: https://deb.debian.org/debian' copy
            grep -Fxq 'URIs: https://security.debian.org/debian-security' copy ;;
    esac
done
# A retired service must not be present in any delivery format.
tar -tf package.tar >kit.files
if grep -Fq '/usr/share/doc/zslm-nas/docs/images/' kit.files; then
    echo 'duplicate screenshot payload in Debian package' >&2
    exit 1
fi
from_disk 'ls -p /usr/lib/systemd/system' >units
from_disk 'ls -p /usr/bin' >>units
if grep -E '/(gnapp|zslm-nas-fetch\.service|zslm-nas-app@\.(service|socket)|zslmnasapps\.slice)(/|$)' kit.files root.list units; then
    echo 'unexpected retired executable or service unit' >&2
    exit 1
fi
from_disk "cat /etc/machine-id" >id
test ! -s id
unsquashfs -cat system.squashfs etc/machine-id | cmp - id
from_disk 'ls -p /etc/ssh' >identity
from_disk 'ls -p /etc/zslm-nas' >>identity
from_disk 'ls -p /var/lib/zslm-nas' >>identity
from_disk 'ls -p /var/lib/zslm-nas-link' >>identity
from_disk 'ls -p /var/lib/zslm-nas-agent' >>identity
for file in identity root.list; do
    if grep -E '/(data-partition|paging\.(swap|json)|app-placement\.json|docker(-libraries|-registry-[0-9a-f]+)?\.json|array-[^ /]+\.json|autotask|private\.ext4|ssh_host_[^ /]+|policy\.json(\.initialized)?|bootstrap\.key|cert\.pem|key\.pem|device\.key|connection\.box|remote\.json|netprofile\.json|network-trial\.json|ups\.json|firewall\.json|entrance\.json)(/|$)' "$file"; then
        echo 'unexpected machine identity or enrollment state' >&2
        exit 1
    fi
done
echo "OK ZSLM NAS $v package, ISO and GPT disk match, ZFS import controls in place, machine is unclaimed"
