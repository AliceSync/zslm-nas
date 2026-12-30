#!/bin/bash
# Boot an ephemeral Debian builder with only read-only input shares, no
# network adapter, no host block devices and one private scratch disk.
set -euo pipefail
umask 077
export LC_ALL=C
[[ $EUID != 0 && $# == 3 ]]
lab=$(realpath -e -- "$1")
mirror=$(realpath -e -- "$2")
input=$(realpath -e -- "$3")
[[ -d $mirror/dists/trixie && -s $input/build-images.sh && -s $lab/vmlinuz && -s $lab/initrd ]]
[[ $mirror != *,* && $input != *,* && $lab != *,* && $lab != /dev/* ]]
[[ $(stat -c %a:%u -- "$lab") == "700:$EUID" ]]
cd "$lab"
(set -o noclobber; : >stage.fs)
size=${ZSLMNAS_IMAGE_GIB:-16}
[[ $size =~ ^[1-9][0-9]{1,3}$ ]] && ((size>=16 && size<=1024))
truncate -s "$((size+8))G" stage.fs
mkfs.ext4 -q -m0 -L ZSLMNAS_BUILD stage.fs
memory=${ZSLMNAS_BUILDER_MIB:-5120}
[[ $memory =~ ^[1-9][0-9]{3}$ ]] && ((memory>=2560 && memory<=8192)) || { echo 'ZSLMNAS_BUILDER_MIB must be 2560..8192' >&2; exit 1; }
accel=(-accel tcg,thread=multi -cpu max)
if [[ -w /dev/kvm && ${ZSLMNAS_VM_TCG:-0} != 1 ]]; then accel=(-accel kvm -cpu host); fi
args=()
if [[ -n ${ZSLMNAS_QEMU_PREFIX:-} ]]; then
    prefix=$(realpath -e -- "$ZSLMNAS_QEMU_PREFIX")
    export PATH="$prefix/usr/bin:$PATH" LD_LIBRARY_PATH="$prefix/usr/lib/x86_64-linux-gnu"
    export QEMU_MODULE_DIR="$prefix/usr/lib/x86_64-linux-gnu/qemu"
    args=(-L "$prefix/usr/share/qemu" -bios "$prefix/usr/share/seabios/bios-256k.bin")
fi
qemu-system-x86_64 -nodefaults -nographic -no-reboot -nic none -serial stdio -monitor none \
    -machine q35 "${accel[@]}" -m "$memory" -smp 2 -kernel vmlinuz -initrd initrd \
    -append 'console=ttyS0,115200 rdinit=/builder-init zslmnas_build=1 panic=2 loglevel=3' \
    -drive if=virtio,format=raw,file=stage.fs,discard=unmap \
    -virtfs "local,path=$mirror,mount_tag=archive,security_model=none,readonly=on" \
    -virtfs "local,path=$input,mount_tag=inputs,security_model=none,readonly=on" \
    "${args[@]}" </dev/null | tr -d '\r' | tee guest.log
grep -qx 'ZSLM-NAS-BUILDER-EXIT=0' guest.log
