#!/bin/sh
# Read-only checklist for the Debian host. Run as a normal user.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
failed=0
passed() { printf '[ OK ] %s\n' "$*"; }
missing() { printf '[FAIL] %s\n' "$*"; failed=1; }
advice() { printf '[INFO] %s\n' "$*"; }

if [ -r /etc/os-release ] && grep -Eq '^ID="?debian"?$' /etc/os-release &&
    grep -Eq '^VERSION_ID="?13"?$' /etc/os-release; then
    passed 'Debian 13'
else
    missing 'Target system is Debian 13 (trixie)'
fi
machine=$(uname -m)
if [ "$machine" = x86_64 ] && [ "$(dpkg --print-architecture 2>/dev/null || true)" = amd64 ]; then
    passed "amd64 kernel $(uname -r)"
else
    missing "Expected amd64, detected $machine"
fi
if [ -d /run/systemd/system ] && [ -r /sys/fs/cgroup/cgroup.controllers ]; then
    passed 'systemd with cgroup v2'
else
    missing 'Boot with systemd and cgroup v2'
fi
for package in systemd:257 util-linux:2.40 mount:0 adduser:0 init-system-helpers:0 e2fsprogs:0 mdadm:0 openssh-client:0 ca-certificates:0; do
    name=${package%:*}
    version=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$name" 2>/dev/null || true)
    if [ "${version%% *}" = installed ] && dpkg --compare-versions "${version#* }" ge "${package#*:}"; then
        passed "$name $version"
    else
        missing "Missing or outdated Debian package $name"
    fi
done
for path in /usr/bin/lsblk /usr/sbin/wipefs /usr/sbin/blkid /usr/sbin/mdadm /usr/sbin/mkfs.ext4 /usr/bin/mount /usr/bin/systemctl /usr/bin/journalctl /usr/bin/ssh; do
    [ -x "$path" ] || missing "Missing executable $path"
done
for path in /srv /srv/zslm-nas /srv/zslm-nas/local /srv/zslm-nas/local/data /var/lib/zslm-nas /var/lib/zslm-nas-link /var/lib/zslm-nas-agent; do
    if [ -L "$path" ]; then
        missing "Unexpected symlink $path"
    elif [ -e "$path" ] && [ ! -d "$path" ]; then
        missing "Expected a directory $path"
    fi
done
if [ -c /dev/loop-control ] || { command -v modprobe >/dev/null && modprobe -n loop >/dev/null 2>&1; }; then
    passed 'Loop device support for the optional AutoTask filesystem'
else
    advice 'Optional AutoTask needs kernel loop devices and systemd MountImages'
fi
[ -x /usr/sbin/smartctl ] && passed 'smartctl present' || advice 'Install smartmontools for SMART'
[ -x /usr/sbin/sshd ] && passed 'sshd present' || advice 'Web SSH also needs the local OpenSSH server'
if [ -x /usr/bin/virsh ] && [ -x /usr/bin/qemu-system-x86_64 ] && getent passwd libvirt-qemu >/dev/null; then
    passed 'libvirt and QEMU executables present'
else
    advice 'VM installation requires libvirt-daemon-system, libvirt-daemon-driver-qemu, libvirt-clients, qemu-system-x86, qemu-utils'
fi
[ -c /dev/kvm ] && passed '/dev/kvm present' || advice 'KVM unavailable. Check virtualization settings for hardware acceleration.'
if command -v ss >/dev/null; then
    if ss -H -ltn '( sport = :443 or sport = :80 )' | grep -q .; then
        advice 'TCP 443 or 80 is already listening. Confirm its owner before installing.'
    else
        passed 'No listening TCP socket seen on 443 or 80'
    fi
fi
advice 'Check available space. VM installation needs the guest disk, an ISO copy and 4 GiB headroom on the image filesystem.'
df -h /srv /var/lib 2>/dev/null || true
advice 'Review firewall, backups and the provenance of installation media separately. No disk has been selected or modified.'
exit "$failed"
