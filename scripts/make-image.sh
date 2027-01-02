#!/bin/bash
# Build a new file, never a physical disk. Use a dedicated Debian 13 builder.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C DEBIAN_FRONTEND=noninteractive
umask 022
fail() { echo "zslm-nas image: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail 'root on an isolated build host is required'
[[ $# -ge 3 && $# -le 4 ]] || fail 'usage: make-image.sh zslm-nas.deb TRUSTED_SHA256 new.img [--serial]'
[[ ${4:-} == '' || ${4:-} == --serial ]] || fail 'only --serial is supported'
[[ $2 =~ ^[a-f0-9]{64}$ ]] || fail 'trusted package SHA-256 required'
[[ $3 == *.img && ! -e $3 && ! -L $3 ]] || fail 'choose a new .img file'
[[ -f $1 && ! -L $1 ]] || fail 'local 作死Nas package required'
size=${ZSLMNAS_IMAGE_GIB:-48}
[[ $size =~ ^[1-9][0-9]{1,3}$ ]] && (( size >= 16 && size <= 1024 )) || fail 'ZSLMNAS_IMAGE_GIB must be 16..1024'
for cmd in awk cut find realpath sha256sum truncate debootstrap sgdisk losetup \
        mkfs.fat mkfs.ext4 blkid mount mountpoint umount chroot grub-install \
        grub-script-check unshare install findmnt fstrim shred e2fsck fsck.fat; do
    command -v "$cmd" >/dev/null || fail "missing $cmd"
done
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
[[ -f $here/install.sh ]] || fail "keep install.sh beside make-image.sh"
mirror=${ZSLMNAS_DEBIAN_MIRROR:-https://deb.debian.org/debian}
case "$mirror" in
    https://deb.debian.org/debian) ;;
    file:///*)
        offline=${mirror#file://}
        [[ $offline =~ ^/[a-zA-Z0-9_./-]+$ ]] || fail 'unsupported mirror path'
        for suite in trixie trixie-updates trixie-security; do
            [[ -s $offline/dists/$suite/InRelease ]] || fail "missing signed offline suite $suite"
        done
        ;;
    *) fail 'only official Debian HTTPS or an offline signed Debian mirror is allowed' ;;
esac
# The mount namespace is private to the builder. Avoid propagation through /dev.
if [[ ${ZSLM_NAS_PRIVATE_MOUNTS:-} != 1 ]]; then
    export ZSLM_NAS_PRIVATE_MOUNTS=1
    exec unshare --mount --propagation private -- /bin/bash "$0" "$@"
fi
target=$(realpath -m -- "$3")
[[ ! -e $target && ! -L $target && $target != /dev/* ]] || fail 'output exists or is a device path'
base=$(mktemp -d -- "$(dirname -- "$target")/.zslm-nas-image.XXXXXXXX")
chmod 0700 "$base"
root=$base/root
image=$base/disk.img
mkdir "$root"
loop=
cleanup() {
    local result=$?
    trap - EXIT
    set +e
    if mountpoint -q "$root"; then
        umount -R "$root" || { echo "Unmount failed, retained $base" >&2; exit 1; }
    fi
    if [[ -n $loop ]]; then losetup -d "$loop" || exit 1; fi
    rm -f -- "$image" "$base/zslm-nas.deb"
    rmdir "$root" "$base"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cp -- "$1" "$base/zslm-nas.deb"
[[ $(sha256sum "$base/zslm-nas.deb" | cut -d' ' -f1) == "$2" ]] || fail 'package SHA-256 mismatch'
truncate -s "${size}G" "$image"
chmod 0600 "$image"
# Leave one MiB for the backup GPT, with an aligned exclusive image end.
last=$((size*2097152-2049))
sgdisk -og -n 1:2048:+2M -t 1:ef02 -n 2:0:+300M -t 2:ef00 -n "3:0:$last" -t 3:8300 "$image"
loop=$(losetup --find --show --partscan "$image")
[[ $loop =~ ^/dev/loop[0-9]+$ ]] || fail 'unexpected loop device'
for ((i=0;i<40;i++)); do [[ -b ${loop}p3 ]] && break; sleep 0.25; done
[[ -b ${loop}p2 && -b ${loop}p3 ]] || fail 'loop partitions unavailable'
[[ $(losetup --noheadings --output BACK-FILE --raw "$loop") == "$image" ]] || fail 'loop identity mismatch'
mkfs.fat -F32 -n ZSLMNAS_EFI "${loop}p2"
mkfs.ext4 -q -b 4096 -L ZSLMNAS_SYSTEM -m 2 "${loop}p3"
mount "${loop}p3" "$root"
packages=linux-image-amd64,busybox-static,zstd,initramfs-tools,grub-pc-bin,grub-efi-amd64-bin,grub2-common,systemd-sysv,systemd-timesyncd,systemd-resolved,libpam-systemd,dbus,udev,iproute2,iputils-ping,ca-certificates,apt,apt-utils,debconf,sudo,openssh-server,openssh-client,mdadm,smartmontools,e2fsprogs,xfsprogs,util-linux,mount,libvirt-daemon-system,libvirt-daemon-driver-qemu,libvirt-clients,qemu-system-x86,qemu-utils,ovmf,passt,dnsmasq-base,nftables,cron,logrotate,procps,kmod,ethtool,pciutils,xz-utils,libarchive-tools,fdisk,dosfstools,locales,rsync,wpasupplicant,iw,rfkill,wireless-regdb
debootstrap --arch=amd64 --variant=minbase --merged-usr --force-check-gpg \
    --keyring=/usr/share/keyrings/debian-archive-keyring.gpg \
    --include="$packages" trixie "$root" "$mirror"
mkdir -p "$root/boot/efi"
mount "${loop}p2" "$root/boot/efi"
uuid=$(blkid -s UUID -o value "${loop}p3")
efi=$(blkid -s UUID -o value "${loop}p2")
[[ -n $uuid && -n $efi ]] || fail 'missing UUID'
printf 'UUID=%s / ext4 errors=remount-ro 0 1\nUUID=%s /boot/efi vfat umask=0077 0 2\n' "$uuid" "$efi" >"$root/etc/fstab"
printf 'zslm-nas\n' >"$root/etc/hostname"
printf '127.0.0.1 localhost\n127.0.1.1 zslm-nas\n::1 localhost ip6-localhost ip6-loopback\n' >"$root/etc/hosts"
cat >"$root/etc/systemd/network/20-zslm-nas.network" <<'NETWORK'
[Match]
Name=en* eth*
Type=ether

[Link]
RequiredForOnline=routable

[Network]
DHCP=ipv4
IPv6AcceptRA=yes
LinkLocalAddressing=ipv6
NETWORK
mount --rbind /dev "$root/dev"
mount -t proc proc "$root/proc"
mount -t sysfs -o ro sys "$root/sys"
mount -t tmpfs -o mode=0755 tmpfs "$root/run"
touch "$root/run/zslm-nas-building"
printf '#!/bin/sh\nexit 101\n' >"$root/usr/sbin/policy-rc.d"
chmod 0755 "$root/usr/sbin/policy-rc.d"
install -m 0755 "$here/install.sh" "$root/run/install.sh"
install -m 0600 "$base/zslm-nas.deb" "$root/run/zslm-nas.deb"
chroot "$root" /run/install.sh --image-root /run/zslm-nas.deb "$2"
chroot "$root" /usr/bin/passwd -l root

# UEFI early userspace needs this module before the real root is mounted.
printf '\nefivarfs\niso9660\nsquashfs\nloop\n' >> "$root/etc/initramfs-tools/modules"
mkdir -p "$root/etc/systemd/system/systemd-networkd-wait-online.service.d"
cat >"$root/etc/systemd/system/systemd-networkd-wait-online.service.d/zslm-nas.conf" <<'ONLINE'
[Service]
ExecStart=
ExecStart=/usr/lib/systemd/systemd-networkd-wait-online --any --ipv4 --timeout=35
ONLINE
systemctl --root="$root" enable systemd-networkd.service systemd-resolved.service systemd-timesyncd.service
console='console=tty0'
if [[ ${4:-} == --serial ]]; then
    console='console=tty0 console=ttyS0,115200n8'
fi
# Debian regenerates grub.cfg when a kernel is installed. Persist the same
# console selection for those future menus, including headless serial boots.
mkdir -p "$root/etc/default/grub.d"
touch "$root/etc/default/grub"
cat > "$root/etc/default/grub.d/60-zslm-nas.cfg" <<CONFIG
GRUB_DISTRIBUTOR="作死Nas - Debian"
GRUB_TIMEOUT=3
GRUB_CMDLINE_LINUX="$console"
GRUB_CMDLINE_LINUX_DEFAULT="quiet"
GRUB_TERMINAL_INPUT="console"
GRUB_TERMINAL_OUTPUT="console"
GRUB_DISABLE_OS_PROBER=true
GRUB_DISABLE_RECOVERY=true
CONFIG
if [[ $console == *ttyS0* ]]; then
    cat >> "$root/etc/default/grub.d/60-zslm-nas.cfg" <<'CONFIG'
GRUB_SERIAL_COMMAND="serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1"
GRUB_TERMINAL_INPUT="console serial"
GRUB_TERMINAL_OUTPUT="console serial"
CONFIG
fi
# Keep the chroot service guard in place until the system has current
# security patches. The offline mirror must carry Debian's own signatures
# and signed package indexes for all three suites. A missing patch is fatal.
sourceList=/etc/apt/sources.list.d/zslm-nas.sources
if [[ $mirror == file:///* ]]; then
    mkdir "$root/run/zslm-nas-archive"
    mount --bind "$offline" "$root/run/zslm-nas-archive"
    mount -o remount,bind,ro,nosuid,nodev,noexec "$root/run/zslm-nas-archive"
    sourceList=/run/zslm-nas-build.list
    printf 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] file:/run/zslm-nas-archive %s main non-free-firmware\n' \
        trixie trixie-updates trixie-security >"$root$sourceList"
fi
aptTask=(chroot "$root" /usr/bin/apt-get
    -o "Dir::Etc::sourcelist=$sourceList" -o Dir::Etc::sourceparts=-
    -o Dpkg::Use-Pty=0 -o Acquire::Languages=none -o Acquire::Retries=2 -o Acquire::https::Timeout=60
    -o Acquire::AllowInsecureRepositories=false -o Acquire::Check-Valid-Until=true
    -o Acquire::AllowDowngradeToInsecureRepositories=false
    -o APT::Get::AllowUnauthenticated=false -o Acquire::https::Verify-Host=true
    -o Acquire::https::Verify-Peer=true -o Acquire::https::AllowRedirect=false
    --no-install-recommends --no-remove)
"${aptTask[@]}" --error-on=any update
"${aptTask[@]}" -y --with-new-pkgs upgrade
case ${ZSLMNAS_FIRMWARE:-common} in
    common) "${aptTask[@]}" -y install firmware-iwlwifi firmware-realtek firmware-atheros firmware-brcm80211 firmware-mediatek ;;
    none) ;;
    *) fail "ZSLMNAS_FIRMWARE must be common or none" ;;
esac
"${aptTask[@]}" check
audit=$(chroot "$root" /usr/bin/dpkg --audit)
[[ -z $audit ]] || fail 'unconfigured Debian packages'
chroot "$root" /usr/bin/apt-get clean
# The installed appliance always starts from fresh signed indexes.
find "$root/var/lib/apt/lists" -mindepth 1 -type f -delete
chroot "$root" /usr/bin/dpkg-query -W -f='${binary:Package}\t${db:Status-Status}\t${Version}\n' |
    awk -F '\t' '$2=="installed"{print $1 "\t" $3}' >"$root/usr/share/doc/zslm-nas/DEBIAN-PACKAGES"
test -s "$root/usr/share/doc/zslm-nas/DEBIAN-PACKAGES"
# Exact Debian source package versions for release review. The 作死Nas
# sources are published separately from the Debian archive.
chroot "$root" /usr/bin/dpkg-query -W -f='${binary:Package}\t${db:Status-Status}\t${source:Package}\t${source:Version}\n' |
    awk -F '\t' '$2=="installed" && $1!="zslm-nas"{print $3 "\t" $4}' |
    sort -u >"$root/usr/share/doc/zslm-nas/DEBIAN-SOURCES"
test -s "$root/usr/share/doc/zslm-nas/DEBIAN-SOURCES"
rm -f "$root/usr/sbin/policy-rc.d"
chroot "$root" /usr/sbin/update-initramfs -u -k all
ln -sfn ../run/systemd/resolve/stub-resolv.conf "$root/etc/resolv.conf"
# The images have independent BIOS and removable EFI boot paths. Do not
# modify the builder's UEFI NVRAM, GRUB installation or root filesystem.
grub-install --target=i386-pc --boot-directory="$root/boot" --no-floppy --recheck "$loop"
grub-install --target=x86_64-efi --no-nvram --no-uefi-secure-boot --removable \
    --efi-directory="$root/boot/efi" --boot-directory="$root/boot"
[[ -e $root/boot/efi/EFI/BOOT/BOOTX64.EFI && -L $root/vmlinuz && -L $root/initrd.img ]] || fail 'incomplete boot installation'
cat >"$root/boot/grub/grub.cfg" <<GRUB
set default=0
set timeout=3
search --no-floppy --fs-uuid --set=root $uuid
menuentry '作死Nas - Debian 13' {
  linux /vmlinuz root=UUID=$uuid ro quiet $console
  initrd /initrd.img
}
if [ -e /vmlinuz.old ]; then
  menuentry '作死Nas - previous kernel' {
    linux /vmlinuz.old root=UUID=$uuid ro $console
    initrd /initrd.img.old
  }
fi
GRUB
grub-script-check "$root/boot/grub/grub.cfg"
# No shared machine identity, host credentials, DNS state or enrolled accounts.
# Remove even the data blocks of disposable keys generated by package
# postinst. This protects the logical image, not physical builder media.
for key in "$root"/etc/ssh/ssh_host_* "$root/var/lib/systemd/random-seed" "$root/etc/machine-id"; do
    if [[ ! -e $key && ! -L $key ]]; then continue; fi
    [[ -f $key && ! -L $key ]] || fail 'unexpected identity file'
    shred --iterations=0 --zero -- "$key"
    rm -f -- "$key"
done
rm -f "$root/var/lib/dbus/machine-id"
install -m644 /dev/null "$root/etc/machine-id"
ln -s /etc/machine-id "$root/var/lib/dbus/machine-id"
[[ ! -e $root/var/lib/zslm-nas/policy.json.initialized && ! -e $root/var/lib/zslm-nas/key.pem ]] || fail 'image was already initialized'
# Only trim the freshly created image. Reject a different mount or
# backing file and fail closed when the builder cannot punch sparse holes.
[[ $(losetup --noheadings --output BACK-FILE --raw "$loop") == "$image" ]] || fail 'loop changed'
[[ $(findmnt -n -o SOURCE --mountpoint "$root") == "${loop}p3" ]] || fail 'image mount changed'
sync
fstrim --verbose "$root"
sync
umount -R "$root"
e2fsck -fn "${loop}p3"
fsck.fat -n "${loop}p2"
losetup -d "$loop"
loop=
sgdisk --verify "$image"
# Link, rather than replace, so a concurrent creator wins.
ln -- "$image" "$target"
sha256sum "$target"
