#!/bin/bash
# Four exclusively owned virtual drives, tmpfs-friendly even for MD sync.
# No existing disk, network, device passthrough or shared filesystem.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
. ./scripts/offline.sh
[[ $EUID != 0 && $# == 1 ]]
lab=$(realpath -e -- "$1")
[[ -s $lab/initrd && -s $lab/vmlinuz && $lab != /dev/* && $lab != *,* ]]
[[ $(stat -c %a:%u -- "$lab") == "700:$EUID" ]]
scratch=$(mktemp -d -p "$lab" drives.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
go test -c -trimpath -tags=disklab -o "$scratch/storage-test" ./internal/host
cd "$scratch"
{ cat "$lab/initrd"; printf 'storage-test\0' | cpio -0o --quiet -H newc --owner=0:0; } >boot.cpio
args=()
for n in 1 2 3 4; do
    truncate -s 1G "member$n.raw"
    args+=(-drive "if=none,id=m$n,format=raw,file=member$n.raw,discard=unmap,detect-zeroes=unmap"
           -device "virtio-blk-pci,drive=m$n,serial=ZSLM-DISPOSABLE-$n")
done
accel=(-accel tcg,thread=multi -cpu max)
if [[ -w /dev/kvm && ${ZSLMNAS_VM_TCG:-0} != 1 ]]; then accel=(-accel kvm -cpu host); fi
if [[ -n ${ZSLMNAS_QEMU_PREFIX:-} ]]; then
    prefix=$(realpath -e -- "$ZSLMNAS_QEMU_PREFIX")
    export PATH="$prefix/usr/bin:$PATH" LD_LIBRARY_PATH="$prefix/usr/lib/x86_64-linux-gnu"
    export QEMU_MODULE_DIR="$prefix/usr/lib/x86_64-linux-gnu/qemu"
    args+=(-L "$prefix/usr/share/qemu" -bios "$prefix/usr/share/seabios/bios-256k.bin")
fi
timeout 55m qemu-system-x86_64 -nodefaults -nographic -no-reboot -nic none -monitor none -serial stdio \
    -machine q35 "${accel[@]}" -smp 2 -m 1536 -kernel "$lab/vmlinuz" -initrd boot.cpio \
    -append 'console=ttyS0,115200 rdinit=/builder-init zslmnas_build=1 zslmnas_disk_lab=1 panic=2 loglevel=3' \
    "${args[@]}" </dev/null | tr -d '\r' | tee "$lab/drives.log"
grep -q '^--- PASS: TestIsolatedDrives ' "$lab/drives.log"
grep -qx 'ZSLM-NAS-BUILDER-EXIT=0' "$lab/drives.log"
