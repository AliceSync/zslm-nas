#!/bin/bash
# PID 1 in a networkless, one-disk QEMU builder. Never run on the host.
set -eu
[[ $$ == 1 ]] || exit 1
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root
/bin/busybox mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
shutdown() {
    result=$?
    trap - EXIT
    set +e
    sync
    if mountpoint -q /stage; then umount /stage || result=1; fi
    echo "ZSLM-NAS-BUILDER-EXIT=$result"
    /bin/busybox poweroff -f
    while :; do sleep 60; done
}
trap shutdown EXIT
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mkdir -p /dev/pts /run /tmp /stage /archive /inputs /root
mount -t devpts devpts /dev/pts
ln -sf /proc/self/fd /dev/fd
ln -sf /proc/mounts /etc/mtab
cp /usr/share/base-passwd/passwd.master /etc/passwd
cp /usr/share/base-passwd/group.master /etc/group
ln -sf mawk /usr/bin/awk
[[ $(cat /sys/class/dmi/id/sys_vendor) == QEMU ]]
[[ " $(cat /proc/cmdline) " == *' zslmnas_build=1 '* ]]
hostname zslmnas-builder
if [[ -x /storage-test ]]; then
    [[ " $(cat /proc/cmdline) " == *' zslmnas_disk_lab=1 '* ]]
    for module in virtio_pci virtio_blk ext4 raid0 raid1 raid10 raid456; do modprobe "$module"; done
    mkdir -p /run/udev /run/mdadm /etc/mdadm /var/lib/zslm-nas-agent /run/zslm-nas-agent /srv/zslm-nas
    echo 'AUTO -all' >/etc/mdadm/mdadm.conf
    /usr/lib/systemd/systemd-udevd --daemon
    udevadm trigger --subsystem-match=block
    udevadm settle --timeout=20
    /storage-test -test.v -test.run '^TestIsolatedDrives$' -test.timeout 45m
    exit 0
fi
if [[ -x /wifi-test ]]; then
    modprobe mac80211_hwsim radios=2
    /wifi-test -test.v -test.run '^TestVirtualWiFi$' -test.timeout 150s
    exit 0
fi
for mod in virtio_pci virtio_blk ext4 loop 9pnet_virtio 9p vfat nls_cp437 nls_ascii; do
    modprobe "$mod"
done
for i in {1..40}; do [[ -b /dev/vda ]] && break; sleep .25; done
[[ ! -e /dev/vdb && $(blkid -s LABEL -o value /dev/vda) == ZSLMNAS_BUILD ]]
mount -t ext4 /dev/vda /stage
for path in archive inputs; do
    mount -t 9p -o trans=virtio,version=9p2000.L,ro,nodev,nosuid,noexec "$path" "/$path"
done
[[ -f /inputs/build-images.sh && -d /archive/dists/trixie ]]
cp -a /archive /stage/archive
chmod -R a+rX /stage/archive
export ZSLMNAS_DEBIAN_MIRROR=file:///stage/archive
read -r ZSLMNAS_IMAGE_GIB ZSLMNAS_FIRMWARE </settings
export ZSLMNAS_IMAGE_GIB ZSLMNAS_FIRMWARE
/bin/bash /inputs/build-images.sh /stage/output
