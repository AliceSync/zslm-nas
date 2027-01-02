#!/bin/bash
# Exercise install.sh --dedicated from a real Debian systemd serial console.
# All boots run as a normal host user. Only the bootstrap has read-only 9p.
set -euo pipefail
export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin"
umask 077
[[ $EUID != 0 && $# == 3 && -f $1 && ! -L $1 && $2 =~ ^[0-9a-f]{64}$ && -d $3 ]] ||
    { echo 'usage: smoke-debian.sh INSTALLER.tar.gz SHA256 VERIFIED_MIRROR' >&2; exit 1; }
kit=$(realpath -e -- "$1")
mirror=$(realpath -e -- "$3")
cd "$(dirname "$0")/../.."
lab=$(mktemp -d --tmpdir zslm-nas-debian.XXXXXXXX)
lab=$(realpath -e -- "$lab")
trap 'rm -rf -- "$lab"' EXIT
trap 'exit 1' INT TERM HUP
version=$(./scripts/version.sh)
name="zslm-nas-$version-install-amd64"
deb="zslm-nas_${version}_amd64.deb"
cp -- "$kit" "$lab/install.tar.gz"
printf '%s  %s\n' "$2" "$lab/install.tar.gz" | sha256sum --strict -c -
mkdir "$lab/input"
tar -xOzf "$lab/install.tar.gz" "$name/$deb" >"$lab/input/zslm-nas.deb"
tar -xOzf "$lab/install.tar.gz" "$name/install.sh" >"$lab/input/install.sh"
tar -xOzf "$lab/install.tar.gz" "$name/START.txt" |
    awk -v deb="./$deb" '$1=="sudo" && $2=="./install.sh" && $3=="--dedicated" && $4==deb && NF==5 {print $5}' \
    >"$lab/input/digest"
hash=$(cat "$lab/input/digest")
[[ $hash =~ ^[a-f0-9]{64}$ ]]
printf '%s  %s\n' "$hash" "$lab/input/zslm-nas.deb" | sha256sum --strict -c -
cmp -- scripts/install.sh "$lab/input/install.sh"
sed -n 's/^packages=//p' scripts/make-image.sh >"$lab/input/packages"
install -m 0700 tools/lab/guest-debian.sh "$lab/input/build-images.sh"
python3 -I -u tools/debian-mirror.py --verify-only --no-firmware --seed "$lab/seed" \
    --keyring "${ZSLMNAS_DEBIAN_KEYRING:-/usr/share/keyrings/debian-archive-keyring.gpg}" "$mirror"
export ZSLMNAS_IMAGE_GIB=16
./tools/lab/pack-builder.sh "$lab"
./tools/lab/run-builder.sh "$lab" "$mirror" "$lab/input"
cd "$lab"
# Use one private overlay for installation and a fresh post-install boot.
k=$(debugfs -R 'ls -p /boot' stage.fs | awk -F/ '$6~/^vmlinuz-.*-amd64$/ {print substr($6,9)}')
[[ $k =~ ^[0-9a-z.+-]+-amd64$ ]]
debugfs -R "dump /boot/vmlinuz-$k kernel" stage.fs
debugfs -R "dump /boot/initrd.img-$k ramdisk" stage.fs
[[ -s kernel && -s ramdisk ]]
accel=(-accel tcg,thread=multi -cpu max)
if [[ -w /dev/kvm && ${ZSLMNAS_VM_TCG:-0} != 1 ]]; then accel=(-accel kvm -cpu host); fi
args=()
if [[ -n ${ZSLMNAS_QEMU_PREFIX:-} ]]; then
    prefix=$(realpath -e -- "$ZSLMNAS_QEMU_PREFIX")
    export PATH="$prefix/usr/bin:$PATH" LD_LIBRARY_PATH="$prefix/usr/lib/x86_64-linux-gnu"
    export QEMU_MODULE_DIR="$prefix/usr/lib/x86_64-linux-gnu/qemu"
    args=(-L "$prefix/usr/share/qemu" -bios "$prefix/usr/share/seabios/bios-256k.bin")
fi
qemu-img create -q -f qcow2 -F raw -b stage.fs dedicated.qcow2
mkfifo console
exec 3<>console
for stage in install verify; do
    cmdline='root=/dev/vda rw console=ttyS0,115200 zslmnas_dedicated_lab=1 panic=2 loglevel=3 systemd.show_status=no'
    if [[ $stage == verify ]]; then cmdline+=' zslmnas_after_install=1'; fi
    timeout -k 20s 20m qemu-system-x86_64 -nodefaults -nographic -no-reboot -nic none -serial stdio -monitor none \
        -machine q35 "${accel[@]}" -m 3072 -smp 2 -kernel kernel -initrd ramdisk \
        -append "$cmdline" -drive if=virtio,format=qcow2,file=dedicated.qcow2 "${args[@]}" <&3 |
        while IFS= read -r line; do
            line=${line//$'\r'/}
            printf '%s\n' "$line"
            if [[ $line == 'Type INSTALL ZSLM NAS to continue.' ]]; then
                [[ $stage == install ]] || exit 1
                printf 'INSTALL ZSLM NAS\r' >&3
            fi
        done | tee "$stage.log"
    grep -qx 'ZSLM-NAS-DEDICATED-EXIT=0' "$stage.log"
    grep -qx 'PASS  XFS tools installed, Docker gated on pool mounts, no local library' "$stage.log"
    grep -qx 'PASS  libvirt system connection, empty inventory and default URI' "$stage.log"
    # The helper queries libvirtd after the console test exits. A skipped
    # query still exits with status zero, so verify the actual shutdown log.
    if grep -Fq "Can't connect to default" "$stage.log"; then exit 1; fi
    grep -Fq 'no running guests.' "$stage.log"
done
exec 3>&-
[[ $(grep -cx 'Type INSTALL ZSLM NAS to continue.' install.log) == 6 ]]
grep -qx 'PASS  existing Docker state and containerd policy preserved before conversion' install.log
grep -qx 'PASS  cold boot retained certificate, services, console and VM management' verify.log
echo 'PASS  Debian console installer, cold boot and orderly shutdown'
