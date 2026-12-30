#!/bin/bash
# Build a tiny, diskless DHCP + TCP/UDP responder. Use only a local NAS
# installer and a Debian seed already verified by debian-mirror.py.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
. ./scripts/offline.sh
[[ $EUID != 0 && $# == 4 ]] || { echo "usage: make-network-probe.sh VERIFIED_SEED INSTALL.iso SHA256 NEW.iso" >&2; exit 1; }
seed=$(realpath -e -- "$1")
iso=$(realpath -e -- "$2")
out=$(realpath -m -- "$4")
[[ ! -e $out && ! -L $4 && $out == *.iso && -f $iso && $3 =~ ^[a-f0-9]{64}$ ]]
[[ $(sha256sum -- "$iso" | cut -d' ' -f1) == "$3" && $(stat -c %a:%u "$seed") == "700:$EUID" ]]
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
r=$scratch/root
mkdir -p "$r"/{dev,bin,sys,proc}
k=$(find "$seed/usr/lib/modules" -mindepth 1 -maxdepth 1 -name '*-amd64' -printf '%f\n'|sort -V|tail -1)
[[ $k =~ ^[0-9a-z.+-]+-amd64$ ]]
install -m755 "$seed/usr/bin/busybox" "$r/bin/busybox"
ln -s busybox "$r/bin/sh"
# A freshly extracted seed has no module index until depmod runs.
if [[ ! -s "$seed/usr/lib/modules/$k/modules.dep.bin" ]]; then
    depmod -b "$seed" "$k"
fi
modprobe -d "$seed" -S "$k" --show-depends virtio_net >"$scratch/modules"
n=0
while read -r op path _; do
    [[ $op == insmod && $path == "$seed/lib/modules/$k/"*.ko.xz ]]
    xz -dc "$path" >"$r/module-$n.ko"
    n=$((n+1))
done <"$scratch/modules"
go build -trimpath -ldflags='-s -w -buildid=' -o "$r/linkprobe" ./tools/lab/linkprobe
cat >"$r/dhcp" <<'END'
#!/bin/sh
if [ "$1" = bound ] || [ "$1" = renew ]; then
    busybox ifconfig "$interface" "$ip" netmask "$subnet" up
    busybox ip route add default via "$router" dev "$interface"
fi
END
cat >"$r/init" <<'END'
#!/bin/sh
export PATH=/bin
busybox mount -t devtmpfs devtmpfs /dev
busybox mount -t sysfs sysfs /sys
busybox mount -t proc proc /proc
exec </dev/console >/dev/console 2>&1
busybox grep -qw zslm_link_probe=1 /proc/cmdline || exit 1
for ko in /module-*.ko; do busybox insmod "$ko"; done
busybox ip link set lo up
busybox ip link set eth0 up
busybox udhcpc -n -q -i eth0 -s /dhcp -t 10 -T 2
busybox ip -4 route show
/linkprobe
busybox poweroff -f
END
chmod 755 "$r/init" "$r/dhcp"
(cd "$r"; find . -print0 | sort -z | cpio -0o --quiet -H newc --owner=0:0 | gzip -n -1) >"$scratch/initrd"
cat >"$scratch/grub.cfg" <<'END'
set timeout=0
menuentry 'ZSLM network check' {
    linux /live/vmlinuz rdinit=/init console=ttyS0,115200n8 net.ifnames=0 zslm_link_probe=1 panic=2 loglevel=3
    initrd /live/initrd
}
END
cdrom=$scratch/cd
grub=boot/grub/i386-pc
mkdir -p "$cdrom/boot/grub" "$cdrom/live"
xorriso -osirrox on -indev "$iso" -extract /.disk "$cdrom/.disk" -extract "/$grub" "$cdrom/$grub"
chmod 700 "$cdrom/.disk" "$cdrom/$grub"
cp -- "$scratch/grub.cfg" "$cdrom/boot/grub/grub.cfg"
cp -- "$seed/boot/vmlinuz-$k" "$cdrom/live/vmlinuz"
mv -- "$scratch/initrd" "$cdrom/live/initrd"
xorriso -as mkisofs -R -V ZSLMNAS_LAB -b "$grub/eltorito.img" -no-emul-boot \
 -boot-load-size 4 -boot-info-table --grub2-boot-info -o "$out" "$cdrom"
sha256sum "$out"
