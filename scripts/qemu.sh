#!/bin/bash
# Disposable local VMs only. Never pass a host disk to QEMU.
set -euo pipefail
umask 077
fail() { echo "zslm-nas QEMU: $*" >&2; exit 1; }
usage='usage: qemu.sh install|usb NEW_VM_DIR checked.iso | raw NEW_VM_DIR checked.img | boot VM_DIR'
[[ $EUID != 0 ]] || fail 'run unprivileged'
[[ $# -ge 2 && $# -le 3 ]] || fail "$usage"
mode=$1
lab=$(dirname -- "$(realpath -e -- "$0")")/../tools/lab
dir=$(realpath -m -- "$2")
[[ $dir != /dev/* && $dir != /proc/* && $dir != /sys/* && $dir != *,* && ! -L $2 ]] || fail 'unsafe directory'
firmware=${ZSLMNAS_VM_FIRMWARE:-bios}
display=${ZSLMNAS_VM_DISPLAY:-gtk}
port=${ZSLMNAS_VM_PORT:-19443}
[[ $display == gtk || $display == sdl || $display == none ]] || fail 'display must be gtk, sdl or none'
[[ $port =~ ^[1-9][0-9]{3,4}$ ]] && ((port<=65535 && port>=1024)) || fail 'invalid port'
[[ $firmware == bios || $firmware == uefi ]] || fail 'firmware must be bios or uefi'
memory=${ZSLMNAS_VM_MIB:-4096}
[[ $memory =~ ^[1-9][0-9]{3}$ ]] && ((memory>=1536 && memory<=8192)) || fail 'ZSLMNAS_VM_MIB must be 1536..8192'
reboot=(-no-reboot)
if [[ ${ZSLMNAS_VM_REBOOT:-0} == 1 && ( $mode == raw || $mode == boot ) ]]; then reboot=(); fi
accel=(-accel tcg,thread=multi -cpu max)
if [[ -w /dev/kvm && ${ZSLMNAS_VM_TCG:-0} != 1 ]]; then accel=(-accel kvm -cpu host); fi
net="user,id=lan,restrict=on,hostfwd=tcp:127.0.0.1:$port-:443"
if [[ -n ${ZSLMNAS_VM_SSH:-} ]]; then
    ssh=$ZSLMNAS_VM_SSH
    [[ $ssh =~ ^[1-9][0-9]{3,4}$ && $ssh != "$port" ]] && ((ssh>=1024 && ssh<=65535)) || fail 'invalid SSH port'
    net+=",hostfwd=tcp:127.0.0.1:$ssh-:22"
fi
# Optional loopback-only lab ports for the HTTP redirect and HTTPS trial.
http=${ZSLMNAS_VM_HTTP:-}
alt=${ZSLMNAS_VM_ALT:-}
if [[ -n $http ]]; then
    [[ $http =~ ^[1-9][0-9]{3,4}$ && $http != "$port" && $http != "${ssh:-}" ]] && ((http>=1024 && http<=65535)) || fail 'invalid HTTP test port'
    net+=",hostfwd=tcp:127.0.0.1:$http-:80"
fi
if [[ -n $alt ]]; then
    [[ $alt =~ ^[1-9][0-9]{3,4}$ && $alt != "$port" && $alt != "${ssh:-}" && $alt != "$http" ]] && ((alt>=1024 && alt<=65535)) || fail 'invalid alternate test port'
    net+=",hostfwd=tcp:127.0.0.1:$alt-:10443"
fi
sftp=${ZSLMNAS_VM_SFTP:-}
if [[ -n $sftp ]]; then
    [[ $sftp =~ ^[1-9][0-9]{3,4}$ && $sftp != "$port" && $sftp != "${ssh:-}" && $sftp != "$http" && $sftp != "$alt" ]] && ((sftp>=1024 && sftp<=65535)) || fail 'invalid SFTP test port'
    net+=",hostfwd=tcp:127.0.0.1:$sftp-:2022"
fi
# Only the isolated guestcheck firewall case changes the guest's HTTP
# listener. This extra loopback forward stays opt-in, including on reboot.
case "${ZSLMNAS_VM_TRIAL_HTTP:-0}" in
    0) ;;
    1)
        [[ $net != *127.0.0.1:26680-* ]] || fail 'duplicate trial port'
        net+=",hostfwd=tcp:127.0.0.1:26680-:17080"
        ;;
    *) fail 'ZSLMNAS_VM_TRIAL_HTTP must be 0 or 1';;
esac
share=/usr/share
vga=VGA
args=()
# For a verified, locally extracted distribution package set only.
if [[ -n ${ZSLMNAS_QEMU_PREFIX:-} ]]; then
    prefix=$(realpath -e -- "$ZSLMNAS_QEMU_PREFIX")
    [[ $prefix != *,* ]] || fail 'invalid QEMU path'
    share=$prefix/usr/share
    export PATH="$prefix/usr/bin:$PATH"
    export LD_LIBRARY_PATH="$prefix/usr/lib/x86_64-linux-gnu"
    export QEMU_MODULE_DIR="$prefix/usr/lib/x86_64-linux-gnu/qemu"
    args+=(-L "$share/qemu")
    vga="VGA,romfile=$share/seabios/vgabios-stdvga.bin"
fi
ovmf=$share/OVMF
if [[ -n ${ZSLMNAS_OVMF_DIR:-} ]]; then
    ovmf=$(realpath -e -- "$ZSLMNAS_OVMF_DIR")
    [[ -d $ovmf && $ovmf != *,* && $ovmf != /dev/* && $ovmf != /proc/* && $ovmf != /sys/* ]] || fail 'invalid firmware directory'
fi
command -v qemu-system-x86_64 >/dev/null || fail 'install qemu-system-x86'
regular() { [[ -s $1 && -f $1 && ! -L $1 && $(stat -c %h -- "$1") == 1 ]]; }
check_ovmf() {
    local file
    for file in OVMF_CODE_4M.fd OVMF_VARS_4M.fd; do
        [[ -f $ovmf/$file && -r $ovmf/$file && -s $ovmf/$file ]] ||
            fail "missing $ovmf/$file, install ovmf or set ZSLMNAS_OVMF_DIR to a verified firmware directory"
    done
}
case "$mode" in
    install|usb|raw)
        [[ $# == 3 && ! -e $dir && ! -L $dir && ! -L $3 ]] || fail "$usage"
        media=$(realpath -e -- "$3")
        [[ -f $media && -s $media && $media != /dev/* && $media != *,* ]] || fail 'use a verified local file'
        if [[ $mode == raw ]]; then
            [[ $media == *.img ]] || fail 'expected an uncompressed .img'
        else
            [[ $media == *.iso ]] || fail 'expected .iso'
        fi
        bus=${ZSLMNAS_VM_BUS:-virtio}
        count=${ZSLMNAS_VM_DATA:-0}
        data_bus=${ZSLMNAS_VM_DATA_BUS:-virtio}
        os_gib=${ZSLMNAS_VM_OS_GIB:-24}
        [[ $os_gib =~ ^[1-9][0-9]{1,2}$ ]] && ((os_gib>=16 && os_gib<=128)) || fail 'ZSLMNAS_VM_OS_GIB must be 16..128'
        if [[ -n ${ZSLMNAS_VM_OS_GIB:-} && ( $mode == raw || ${ZSLMNAS_VM_MD_FIXTURE:-0} != 0 ) ]]; then
            fail 'new ISO disks only'
        fi
        [[ $data_bus == virtio || $data_bus == sata && $count =~ ^[0-4]$ ]] || fail 'choose virtio or up to 4 SATA data drives'
        gib=${ZSLMNAS_VM_DATA_GIB:-20}
        [[ $gib =~ ^([2-9]|1[0-9]|20)$ ]] || fail 'ZSLMNAS_VM_DATA_GIB must be 2..20'
        [[ $bus =~ ^(virtio|scsi|sata|nvme)$ && $count =~ ^([0-9]|10)$ ]] || fail 'select virtio, scsi, sata or nvme and 0..10 data disks'
        if [[ $firmware == uefi ]]; then check_ovmf; fi
        mkdir -m700 -- "$dir"
        cd "$dir"
        printf '%s\n' "$firmware" >firmware
        printf '%s %s\n' "$bus" "$count" >storage
        printf '%s\n' "$data_bus" >data-bus
        for ((i=1;i<=count;i++)); do truncate -s "${gib}G" "data$i.img"; done
        if [[ $mode == raw ]]; then
            cp --sparse=always --reflink=auto -- "$media" disk.img
            chmod 600 disk.img
        else
            if [[ ${ZSLMNAS_VM_MD_FIXTURE:-0} =~ ^(1|partition)$ ]]; then
                python3 -I "$lab/md_fixture.py"
            else
                truncate -s "${os_gib}G" disk.img
            fi
            args+=(-drive "if=none,file=$media,format=raw,readonly=on,id=media")
            if [[ $mode == usb ]]; then
                args+=(-device usb-storage,id=installstick,drive=media,removable=on,bootindex=1)
            else
                args+=(-device ide-cd,id=installcd,drive=media,bus=ide.1,bootindex=1)
            fi
        fi
        if [[ $firmware == uefi ]]; then cp -- "$ovmf/OVMF_VARS_4M.fd" vars.fd; fi
        ;;
    boot)
        [[ $# == 2 && -d $dir && $(stat -c %a:%u -- "$dir") == "700:$EUID" ]] || fail 'expected a private lab directory'
        cd "$dir"
        regular firmware || fail 'invalid VM directory'
        firmware=$(cat firmware)
        regular storage || fail 'missing VM layout'
        read -r bus count <storage
        data_bus=virtio
        if [[ -e data-bus || -L data-bus ]]; then
            regular data-bus || fail 'invalid VM data controller'
            read -r data_bus <data-bus
        fi
        [[ $data_bus == virtio || $data_bus == sata && $count =~ ^[0-4]$ ]] || fail 'invalid data bus'
        [[ $count =~ ^([0-9]|10)$ ]] || fail 'invalid VM layout'
        ;;
    *) fail "$usage";;
esac
regular disk.img || fail 'expected a private VM disk'
exec 8<disk.img
flock -n 8 || fail 'this VM is running'
[[ ! -e serial.log && ! -L serial.log ]] || regular serial.log || [[ -f serial.log && ! -L serial.log && $(stat -c %h serial.log) == 1 ]] || fail 'invalid serial log'
[[ ! -L qmp.sock && ( ! -e qmp.sock || -S qmp.sock ) ]] || fail 'unexpected QMP path'
case "$firmware" in
    uefi)
        if [[ $mode == boot && ( ! -s $ovmf/OVMF_CODE_4M.fd || ! -f $ovmf/OVMF_CODE_4M.fd ) ]]; then fail "missing $ovmf/OVMF_CODE_4M.fd, check ZSLMNAS_OVMF_DIR"; fi
        regular vars.fd || fail 'invalid EFI variables'
        args+=(-drive "if=pflash,format=raw,readonly=on,file=$ovmf/OVMF_CODE_4M.fd"
               -drive if=pflash,format=raw,file=vars.fd)
        ;;
    bios)
        # SeaBIOS can place the NVMe BAR above its legacy driver's 32-bit
        # address space. Keep this virtual controller reachable at boot.
        if [[ $bus == nvme ]]; then args+=(-fw_cfg name=opt/org.seabios/pci64,string=off); fi
        if [[ $share != /usr/share ]]; then args+=(-bios "$share/seabios/bios-256k.bin"); fi
        ;;
    *) fail 'invalid firmware';;
esac
controller=()
case "$bus" in
    virtio) osdev=virtio-blk-pci ;;
    scsi)
        controller=(-device virtio-scsi-pci,id=scsi0)
        osdev=scsi-hd,bus=scsi0.0,channel=0,scsi-id=0,lun=0
        ;;
    sata) osdev=ide-hd,bus=ide.0 ;;
    nvme) osdev=nvme ;;
    *) fail 'unknown VM disk type';;
esac
# A recovery lab may leave one existing disposable drive disconnected on
# cold boot. Keep its image untouched so the original member can be examined.
missing=${ZSLMNAS_VM_MISSING:-0}
[[ $missing == 0 || ( $mode == boot && $missing =~ ^([1-9]|10)$ && $missing -le $count ) ]] || fail 'invalid missing test disk'
for ((i=1;i<=count;i++)); do
    regular "data$i.img" || fail 'invalid data disk'
    if [[ $i == "$missing" ]]; then continue; fi
    device=virtio-blk-pci
    if [[ $data_bus == sata ]]; then device="ide-hd,bus=ide.$((i+1)),rotation_rate=7200"; fi
    args+=(-drive "if=none,id=d$i,file=data$i.img,format=raw,discard=unmap"
           -device "$device,drive=d$i,serial=ZSLMNAS-DATA-$i")
done
case "${ZSLMNAS_VM_SPARE:-0}" in
    0) ;;
    1) args+=(-netdev user,id=spare,net=10.71.0.0/24,restrict=on
             -device virtio-net-pci,netdev=spare,romfile=,mac=52:54:00:3a:00:02);;
    *) fail 'invalid spare NIC option';;
esac
echo "VM $dir  ·  HTTPS https://127.0.0.1:$port  ·  monitor $dir/qmp.sock"
# File paths for the monitor and writable disk stay relative to a private
# directory. No public listeners, bridged adapters, host mounts or passthrough.
exec qemu-system-x86_64 -nodefaults "${reboot[@]}" -name zslm-nas-test \
    -machine q35 "${accel[@]}" -smp 2 -m "$memory" -rtc base=utc \
    -device "$vga" -display "$display" -device qemu-xhci -device usb-tablet \
    -netdev "$net" -device virtio-net-pci,netdev=lan,romfile=,mac=52:54:00:3a:00:01 \
    -drive if=none,id=os,file=disk.img,format=raw,discard=unmap \
    "${controller[@]}" -device "$osdev,drive=os,serial=ZSLMNAS-QEMU-01,bootindex=2" \
    -serial file:serial.log -qmp unix:qmp.sock,server=on,wait=off "${args[@]}"
