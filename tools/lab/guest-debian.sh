#!/bin/bash
# Test-only bootstrap and serial console driver. Never run on the host.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root
[[ $EUID == 0 && $(cat /sys/class/dmi/id/sys_vendor) == QEMU && ! -e /dev/vdb ]]
[[ $(blkid -s LABEL -o value /dev/vda) == ZSLMNAS_BUILD ]]
if [[ ${1:-} == /stage/output ]]; then
    [[ " $(cat /proc/cmdline) " == *' zslmnas_build=1 '* && $(findmnt -n -o SOURCE /stage) == /dev/vda ]]
    # Deliberately provision all prerequisites before the test. The second
    # boot has neither a network adapter nor an archive or input share.
    read -r packages </inputs/packages
    debootstrap --arch=amd64 --variant=minbase --merged-usr --force-check-gpg \
        --keyring=/usr/share/keyrings/debian-archive-keyring.gpg \
        --include="$packages" trixie /stage "$ZSLMNAS_DEBIAN_MIRROR"
    dest=/stage/root/lab
    install -d -m 0700 "$dest"
    install -m 0700 /inputs/build-images.sh "$dest/guest"
    install -m 0700 /inputs/install.sh "$dest/"
    install -m 0600 /inputs/zslm-nas.deb /inputs/digest "$dest/"
    printf '/dev/vda / ext4 defaults 0 1\n' >/stage/etc/fstab
    printf 'debian-test\n' >/stage/etc/hostname
    printf '127.0.0.1 localhost\n127.0.1.1 debian-test\n::1 localhost\n' >/stage/etc/hosts
    cd /stage/etc/systemd/system
    ln -s /dev/null serial-getty@ttyS0.service
    cat >dedicated-lab.service <<'UNIT'
[Unit]
ConditionKernelCommandLine=zslmnas_dedicated_lab=1
After=systemd-user-sessions.service

[Service]
Type=simple
ExecStart=/bin/bash /root/lab/guest check
TTYPath=/dev/ttyS0
TTYReset=yes
StandardInput=tty-force
StandardOutput=tty
StandardError=tty
UNIT
    mkdir -p multi-user.target.wants
    ln -s ../dedicated-lab.service multi-user.target.wants/
    exit 0
fi
[[ $1 == check && " $(cat /proc/cmdline) " == *' zslmnas_dedicated_lab=1 '* ]]
[[ $(findmnt -n -o SOURCE /) == /dev/vda && $(tty) == /dev/ttyS0 && -d /run/systemd/system ]]
trap 'rc=$?; echo "ZSLM-NAS-DEDICATED-EXIT=$rc"; systemctl --no-block poweroff' EXIT
trap 'echo "console check failed at line $LINENO" >&2' ERR
cd /root/lab
getty=/etc/systemd/system/getty@.service.d/zslm-nas.conf
guard=/etc/systemd/system-generators/zfs-mount-generator
install_system() {
    read -r digest <digest
    # debootstrap can leave an empty sources.list. Keep the exact bytes of
    # that file, and exercise both legacy and deb822 drop-ins without a NIC.
    printf '%s\n' 'deb http://deb.debian.org/debian trixie main' >/etc/apt/sources.list.d/lab.list
    printf '%s\n' 'Types: deb' 'URIs: https://deb.debian.org/debian' 'Suites: trixie-updates' \
        'Components: main' >/etc/apt/sources.list.d/lab.sources
    (cd /etc/apt; sha256sum sources.list sources.list.d/lab.list sources.list.d/lab.sources) >apt-before
    (cd /etc/ssh; sha256sum sshd_config) >ssh-before
    if ./install.sh --dedicated ./zslm-nas.deb "$(printf '%064d' 0)" 2>failed; then exit 1; fi
    grep -q 'package digest mismatch' failed || { cat failed; exit 1; }
    (cd /etc/apt; sha256sum --strict -c /root/lab/apt-before)
    (cd /etc/ssh; sha256sum --strict -c /root/lab/ssh-before)
    [[ ! -e /etc/zslm-nas && ! -e /usr/bin/zslm-nas && ! -e /var/backups/zslm-nas-before-install ]]
    echo 'PASS  wrong package digest, original SSH and APT files unchanged'
    # A local getty template may belong to the operator. Reject it before
    # touching the machine, including when it is a link to another policy.
    mkdir -p "${getty%/*}"
    ln -s /dev/null "$getty"
    if ./install.sh --dedicated ./zslm-nas.deb "$digest" 2>failed; then exit 1; fi
    grep -q 'unexpected local policy .*getty@' failed || { cat failed; exit 1; }
    (cd /etc/apt; sha256sum --strict -c /root/lab/apt-before)
    (cd /etc/ssh; sha256sum --strict -c /root/lab/ssh-before)
    [[ ! -e /etc/zslm-nas && ! -e /usr/bin/zslm-nas && ! -e /var/backups/zslm-nas-before-install ]]
    [[ $(readlink "$getty") == /dev/null ]]
    unlink "$getty"
    echo 'PASS  conflicting getty template preserved before conversion'
    # Even without a daemon, a leftover library or external runtime policy
    # belongs to the operator. Only create sentinels in the disposable guest.
    for dir in /var/lib/docker /etc/systemd/system/containerd.service.d; do
        mkdir -m 0700 "$dir"
        printf 'local state\n' >"$dir/lab.conf"
        if ./install.sh --dedicated ./zslm-nas.deb "$digest" 2>failed; then exit 1; fi
        grep -Fq "existing container installation $dir;" failed || { cat failed; exit 1; }
        printf 'local state\n' | cmp - "$dir/lab.conf"
        (cd /etc/apt; sha256sum --strict -c /root/lab/apt-before)
        (cd /etc/ssh; sha256sum --strict -c /root/lab/ssh-before)
        [[ ! -e /etc/zslm-nas && ! -e /usr/bin/zslm-nas && ! -e /var/backups/zslm-nas-before-install ]]
        unlink "$dir/lab.conf"
        rmdir "$dir"
    done
    echo 'PASS  existing Docker state and containerd policy preserved before conversion'
    # Conflicting local storage policy must stop conversion before any changes.
    mkdir -p /etc/systemd/system-generators
    ln -s /dev/null "$guard"
    if ./install.sh --dedicated ./zslm-nas.deb "$digest" 2>failed; then exit 1; fi
    grep -q 'check existing ZFS generator' failed || { cat failed; exit 1; }
    (cd /etc/apt; sha256sum --strict -c /root/lab/apt-before)
    (cd /etc/ssh; sha256sum --strict -c /root/lab/ssh-before)
    [[ ! -e /etc/zslm-nas && ! -e /usr/bin/zslm-nas && ! -e /var/backups/zslm-nas-before-install ]]
    [[ $(readlink "$guard") == /dev/null ]]
    unlink "$guard"
    echo 'PASS  conflicting ZFS generator blocked before conversion'
    ./install.sh --dedicated ./zslm-nas.deb "$digest"
}

boot=$(cat /proc/sys/kernel/random/boot_id)
prior_fp=
if [[ " $(cat /proc/cmdline) " == *' zslmnas_after_install=1 '* ]]; then
    read -r prior_boot prior_fp <installed
    [[ $boot != "$prior_boot" && $prior_fp =~ ^[0-9A-F]{64}$ ]]
else
    [[ ! -e installed ]]
    install_system
fi

[[ $(readlink "$getty") == /usr/lib/zslm-nas/getty.conf ]]
for tty in tty1 tty2; do
    cmd=$(systemctl show "getty@$tty.service" -p ExecStart --value)
    [[ $cmd == *agetty* && $cmd != *--noclear* ]]
done
test "$(readlink /etc/systemd/system-generators/zfs-mount-generator)" = /dev/null
for unit in zfs-import-cache zfs-import-scan zfs-mount zfs-mount@ zfs-share; do
    policy=/etc/systemd/system/$unit.service.d/90-zslm-nas.conf
    test -f "$policy" && test ! -L "$policy" || exit 1
    test "$(stat -c '%u:%g:%a' "$policy")" = 0:0:644
    printf '[Unit]\nConditionPathExists=!/etc/zslm-nas/appliance\n' | cmp -s - "$policy"
done
echo 'PASS  ZFS managed import policy'
for unit in docker.service docker.socket containerd.service; do
    policy=/etc/systemd/system/$unit.d/90-zslm-nas.conf
    [[ -f $policy && ! -L $policy && $(stat -c '%u:%g:%a' "$policy") == 0:0:644 ]]
    grep -Fxq 'ConditionPathExists=/run/zslm-nas-docker/ready' "$policy"
    for path in /var/lib/docker /var/lib/containerd /var/cache/zslm-nas-pull; do
        grep -Fxq "ConditionPathIsMountPoint=$path" "$policy"
        [[ ! -e $path && ! -L $path ]]
    done
done
[[ ! -e /run/zslm-nas-docker/ready && ! -e /var/lib/zslm-nas-agent/docker-libraries.json ]]
test -x /usr/sbin/mkfs.xfs
echo 'PASS  XFS tools installed, Docker gated on pool mounts, no local library'
test -z "$(dpkg --audit)"
runuser -u nobody -- /usr/lib/zslm-nas/preflight
for unit in zslm-nas-agent.service zslm-nas.service zslm-nas-link.service zslm-nas-display.service \
    ssh.service zslm-nas-maintain.timer; do
    systemctl is-enabled --quiet "$unit"
    # On the cold boot our serial driver can start before multi-user services.
    for i in {1..90}; do
        systemctl is-active --quiet "$unit" && break
        sleep 1
    done
    systemctl is-active --quiet "$unit" || { echo "inactive unit: $unit" >&2; exit 1; }
done
for timer in apt-daily.timer apt-daily-upgrade.timer; do
    [[ $(systemctl is-enabled "$timer") == disabled ]]
done
! systemctl is-enabled --quiet zslm-nas-sftp.service || exit 1
! systemctl is-active --quiet zslm-nas-sftp.service || exit 1
! systemctl is-enabled --quiet zslm-nas-autotask.service || exit 1
! systemctl is-active --quiet zslm-nas-autotask.service || exit 1
test -f /usr/lib/systemd/system/zslm-nas-autotask.service
test -f /usr/lib/systemd/system/zslm-nas-pull.service
! systemctl is-active --quiet zslm-nas-pull.service || exit 1
test -x /usr/bin/bsdtar
test -f /usr/lib/zslm-nas/component-dns
test ! -e /var/lib/zslm-nas-agent/autotask/autotask
test ! -e /var/lib/zslm-nas-agent/autotask/private.ext4
test ! -e /usr/lib/systemd/system/zslm-nas-fetch.service
test ! -e /usr/lib/systemd/system/zslm-nas-app@.service
test -x /usr/bin/zslm-nas
test -f /usr/lib/zslm-nas/sftp.conf
test "$(for account in zslm-nas zslm-nas-sftp zslm-nas-sftp-key zslm-nas-autotask zslm-nas-pull; do id -u "$account"; done | sort -un | wc -l)" -eq 5
test -s /usr/share/doc/zslm-nas/DEBIAN-PACKAGES
(cd /var/backups/zslm-nas-before-install; sha256sum --strict -c /root/lab/apt-before /root/lab/ssh-before)
test ! -e /etc/apt/sources.list
test ! -e /etc/apt/sources.list.d/lab.list
test ! -e /etc/apt/sources.list.d/lab.sources
[[ $(grep -c '^URIs: https://' /etc/apt/sources.list.d/zslm-nas.sources) == 2 ]]
sshd -T -C user=root,host=localhost,addr=127.0.0.1 >effective
grep -qx 'permitrootlogin no' effective
grep -qx 'denyusers root' effective
grep -qx 'allowgroups zslm-nas-admin' effective
visudo -cs
echo 'PASS  native dpkg, preflight, backup, signed HTTPS sources, timers, services, sudoers and root policy'
issue=/run/issue.d/50-zslm-nas.issue
cert=/var/lib/zslm-nas/cert.pem
for i in {1..90}; do [[ -s $cert && -s $issue ]] && break; sleep 1; done
fp=$(openssl x509 -in "$cert" -noout -sha256 -fingerprint | cut -d= -f2 | tr -d :)
[[ $fp =~ ^[0-9A-F]{64}$ ]]
# The independent TTY service can display a provisional banner before Web starts.
for i in {1..30}; do
    if grep -Fq "$fp" "$issue" && grep -Fq 'First setup' "$issue"; then break; fi
    sleep 1
done
grep -Fq "$fp" "$issue"
grep -Fq 'ZSLM NAS' "$issue"
grep -Fq 'First setup' "$issue"
printf 'GET /api/session HTTP/1.1\r\nHost: localhost\r\nX-ZSLM-NAS: 1\r\nConnection: close\r\n\r\n' |
    timeout 30 openssl s_client -quiet -connect 127.0.0.1:443 -servername localhost \
        -verify_hostname localhost -CAfile "$cert" -verify_return_error >session
grep -q '^HTTP/1.1 200' session
grep -q '"setup":true' session
grep -q '"managed":true' session
ss -H -ltn 'sport = :80' | grep -q ':80'
echo 'PASS  console fingerprint, port 80, verified HTTPS 443 and unclaimed system'

# Query the URI used by the NAS agent and the default used by the Debian
# guest shutdown helper. Never launch or modify a domain during this check.
systemd-analyze --man=no verify libvirtd.service libvirt-guests.service
after=$(systemctl show libvirt-guests.service --value -p After)
[[ " $after " == *" libvirtd.service "* ]]
systemctl is-active --quiet libvirt-guests.service
timeout 35 virsh connect </dev/null
uri=$(timeout 35 virsh --connect qemu:///system uri)
[[ $uri == qemu:///system ]]
names=$(timeout 35 virsh --connect qemu:///system list --all --name)
[[ -z $names ]]
default_uri=$(timeout 35 virsh uri)
[[ $default_uri == "$uri" ]]
echo 'PASS  libvirt system connection, empty inventory and default URI'
if [[ -n $prior_fp ]]; then
    [[ $fp == "$prior_fp" ]]
    echo 'PASS  cold boot retained certificate, services, console and VM management'
else
    printf '%s %s\n' "$boot" "$fp" >installed
fi
