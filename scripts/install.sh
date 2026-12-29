#!/bin/sh
# Run once from the physical console of a dedicated, fresh Debian 13 host.
# This file and the package digest must come from a trusted release or build.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C DEBIAN_FRONTEND=noninteractive
unset APT_CONFIG LD_PRELOAD LD_LIBRARY_PATH
fail() { printf 'go-nas install: %s\n' "$*" >&2; exit 1; }
[ "$#" = 3 ] || fail "usage: ./install.sh --dedicated /path/to/go-nas.deb TRUSTED_SHA256"
mode=$1
case "$mode" in
    --dedicated)
        [ -z "${SSH_CONNECTION:-}${SSH_TTY:-}${SSH_CLIENT:-}" ] || fail 'run at the local console, SSH access will change'
        [ -d /run/systemd/system ] || fail 'systemd must be running'
        [ -t 0 ] && [ -t 1 ] || fail 'use a local interactive console'
        console=$(tty)
        case "$console" in
            /dev/pts/*)
                # sudo may allocate a PTY even when invoked from a physical VT.
                [ "$(loginctl show-session self -p Remote --value 2>/dev/null)" = no ] ||
                    fail 'run on the system console, not over SSH'
                console=/dev/$(loginctl show-session self -p TTY --value)
                ;;
        esac
        printf '%s\n' "$console" | grep -Eq '^/dev/(tty(S|AMA)?|hvc)[0-9]+$' ||
            fail 'use a system console, for example Ctrl+Alt+F2'
        printf '%s\n' 'Dedicated Debian 13 only. This replaces APT sources and SSH access.' \
            'Remote root is disabled. Only Go NAS administrators can use SSH.' \
            'Existing Debian credentials still work at the local console.' \
            'Type INSTALL GO NAS to continue.'
        read -r answer
        [ "$answer" = "INSTALL GO NAS" ] || fail 'cancelled'
        ;;
    --image-root)
        [ -f /run/go-nas-building ] && [ ! -d /run/systemd/system ] || fail 'image builder context required'
        ;;
    *) fail 'dedicated mode must be selected explicitly' ;;
esac
[ "$(id -u)" = 0 ] || fail 'root required'
[ "$(dpkg --print-architecture)" = amd64 ] || fail 'amd64 required'
[ -f /etc/debian_version ] && grep -q '^13\.' /etc/debian_version &&
    grep -qx 'ID=debian' /etc/os-release || fail 'requires Debian 13'
[ ! -e /etc/go-nas/appliance ] && [ ! -e /var/lib/go-nas/policy.json ] &&
    [ ! -e /usr/bin/go-nas ] || fail 'not a fresh installation, use the upgrade procedure'
[ -s /usr/share/keyrings/debian-archive-keyring.gpg ] &&
    [ -s /etc/ssl/certs/ca-certificates.crt ] || fail 'Debian archive keyring and CA certificates are required'
for entry in /etc/systemd/system-generators/systemd-ssh-generator /etc/sudoers.d/go-nas-admin /etc/systemd/system/ssh.service.d/go-nas.conf; do
    [ ! -L "$entry" ] && [ ! -e "$entry" ] || fail "unexpected local policy $entry"
done
if getent group go-nas-admin >/dev/null || getent passwd | grep -q '^gna-'; then
    fail 'reserved administrator identity already exists'
fi
[ -f "$2" ] && [ ! -L "$2" ] || fail 'local regular .deb required'
[ "${#3}" = 64 ] || fail 'expected 64 hexadecimal characters'
case "$3" in *[!a-f0-9]*) fail 'invalid SHA-256' ;; esac
temp=$(mktemp -d /var/tmp/go-nas-install.XXXXXXXX)
guard=
aptwork=
cleanup() {
    if [ -n "$guard" ] && [ /usr/sbin/policy-rc.d -ef "$guard" ]; then
        rm -f -- /usr/sbin/policy-rc.d
    fi
    if [ -n "$aptwork" ]; then rm -rf -- "$aptwork"; fi
    rm -rf -- "$temp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# Copy before hashing so a change to the input cannot swap the verified file.
cp -- "$2" "$temp/go-nas.deb"
cd "$temp"
printf '%s  go-nas.deb\n' "$3" | sha256sum --check - || fail 'package digest mismatch'
[ "$(dpkg-deb -f go-nas.deb Package)" = go-nas ] &&
    [ "$(dpkg-deb -f go-nas.deb Architecture)" = amd64 ] || fail 'wrong Debian package'
backup=/var/backups/go-nas-before-install
[ ! -e "$backup" ] && [ ! -L "$backup" ] || fail "inspect previous backup $backup before trying again"
for entry in /etc/apt/apt.conf.d/90go-nas-verified /etc/apt/apt.conf.d/91go-nas-config /etc/go-nas; do
    [ ! -L "$entry" ] && [ ! -e "$entry" ] || fail "unexpected existing policy $entry"
done
# Keep APT's network and package staging completely separate from the old
# active sources. A failed refresh or download must be safe to retry.
aptwork=$(mktemp -d /var/lib/apt/go-nas-staging.XXXXXXXX)
chmod 0755 "$aptwork"
mkdir -m 0755 "$aptwork/lists" "$aptwork/archives"
cat > "$aptwork/go-nas.sources" <<'SOURCES'
Types: deb
URIs: https://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: https://security.debian.org/debian-security
Suites: trixie-security
Components: main non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
SOURCES
cat > "$aptwork/verified.conf" <<'APT'
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
Acquire::https::AllowRedirect "false";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
Acquire::Check-Valid-Until "true";
APT::Get::AllowUnauthenticated "false";
APT
deps='sudo openssh-server openssh-client mdadm smartmontools e2fsprogs util-linux mount adduser init-system-helpers libvirt-daemon-system libvirt-daemon-driver-qemu libvirt-clients qemu-system-x86 qemu-utils linux-image-amd64'
# The initramfs hook in Debian's mdadm uses BusyBox utilities. A minimal
# installation with --no-install-recommends can lack both providers.
if ! dpkg-query -W -f='${db:Status-Status}\n' busybox 2>/dev/null | grep -qx installed; then
    deps="$deps busybox-static"
fi
missing=
for package in $deps; do
    if ! dpkg-query -W -f='${db:Status-Status}\n' "$package" 2>/dev/null | grep -qx installed; then
        missing="$missing $package"
    fi
done
if [ -n "$missing" ]; then
    [ "$mode" != --image-root ] || fail "missing image dependencies $missing"
    staged_apt() {
        apt-get -c "$aptwork/verified.conf" \
            -o "Dir::Etc::sourcelist=$aptwork/go-nas.sources" -o Dir::Etc::sourceparts=- \
            -o "Dir::State::lists=$aptwork/lists" -o "Dir::Cache::archives=$aptwork/archives" \
            -o Acquire::Retries=2 -o Acquire::https::Timeout=45 -o Acquire::Languages=none \
            -o APT::Get::AllowUnauthenticated=false -o Acquire::AllowInsecureRepositories=false \
            -o Acquire::https::Verify-Peer=true -o Acquire::https::Verify-Host=true "$@"
    }
    staged_apt --error-on=any update
    staged_apt -y --download-only --no-remove --no-install-recommends install $missing
    # Prevent a newly installed sshd from accepting connections before
    # the managed account and root-login policy is validated. Never replace
    # an existing site policy or disable SSH for an already running session.
    if ! dpkg-query -W -f='${db:Status-Status}\n' openssh-server 2>/dev/null | grep -qx installed; then
        [ ! -e /usr/sbin/policy-rc.d ] && [ ! -L /usr/sbin/policy-rc.d ] ||
            fail 'have the site administrator install openssh-server before using the console installer'
        guard="$temp/ssh-start-policy"
        printf '%s\n' '#!/bin/sh' 'case "$1" in ssh|ssh.service|sshd|sshd.service|ssh.socket) exit 101;; esac' 'exit 0' > "$guard"
        chmod 0755 "$guard"
        ln -s "$guard" /usr/sbin/policy-rc.d
    fi
    # These are fixed Debian package names. Never run a remote install script.
    staged_apt -y --no-download --no-remove --no-install-recommends install $missing
    if [ -n "$guard" ] && [ /usr/sbin/policy-rc.d -ef "$guard" ]; then
        rm -f -- /usr/sbin/policy-rc.d
        guard=
    fi
fi
printf '%%go-nas-admin ALL=(ALL:ALL) ALL\n' > go-nas-admin
chmod 0440 go-nas-admin
visudo -csf go-nas-admin
visudo -cs
install -d -m 0755 /run/sshd
cat >sshd_config <<'SSH'
# Go NAS managed sshd v1
Port 22
PermitRootLogin no
DenyUsers root
AllowGroups go-nas-admin
AuthorizedKeysFile /etc/go-nas/keys/%u
StrictModes yes
UsePAM yes
PubkeyAuthentication yes
PasswordAuthentication yes
PermitEmptyPasswords no
KbdInteractiveAuthentication no
HostbasedAuthentication no
X11Forwarding no
DisableForwarding yes
PermitTunnel no
PermitUserEnvironment no
PermitUserRC no
LoginGraceTime 45
MaxAuthTries 4
MaxSessions 6
MaxStartups 10:30:30
ClientAliveInterval 120
ClientAliveCountMax 3
Subsystem sftp internal-sftp
SSH
ssh-keygen -A
/usr/sbin/sshd -t -f "$temp/sshd_config"
/usr/sbin/sshd -T -C user=root,host=localhost,addr=127.0.0.1 -f "$temp/sshd_config" > ssh-effective
grep -qx 'permitrootlogin no' ssh-effective && grep -qx 'denyusers root' ssh-effective &&
    grep -qx 'allowgroups go-nas-admin' ssh-effective || fail 'sshd policy failed'
# Switch the persistent policy only after successful dependency installation
# and validation of both the new login policy and the local sudoers file.
getent group go-nas-admin >/dev/null && fail 'reserved group already exists'
install -d -m 0755 /etc/go-nas /etc/go-nas/keys /etc/apt/sources.list.d
install -d -m 0700 "$backup" "$backup/sources.list.d"
if [ -f /etc/ssh/sshd_config ]; then cp -p /etc/ssh/sshd_config "$backup/"; fi
if [ -e /etc/apt/sources.list ]; then mv /etc/apt/sources.list "$backup/"; fi
for list in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    if [ -e "$list" ] || [ -L "$list" ]; then mv "$list" "$backup/sources.list.d/"; fi
done
install -m 0644 "$aptwork/go-nas.sources" /etc/apt/sources.list.d/go-nas.sources
install -m 0644 "$aptwork/verified.conf" /etc/apt/apt.conf.d/90go-nas-verified
groupadd --system go-nas-admin
install -m 0440 go-nas-admin /etc/sudoers.d/go-nas-admin
visudo -cs
install -m 0644 sshd_config /etc/ssh/sshd_config
# Keep the existing SSH policy across ordinary Debian upgrades.
printf '%s\n' 'DPkg::Options { "--force-confdef"; "--force-confold"; };' > /etc/apt/apt.conf.d/91go-nas-config
# Disable optional automatically generated SSH listeners, including VSOCK.
install -d -m 0755 /etc/systemd/system-generators
ln -s /dev/null /etc/systemd/system-generators/systemd-ssh-generator
printf 'debian-13-v1\n' >/etc/go-nas/appliance
dpkg -i ./go-nas.deb
units='go-nas-hostkeys.service ssh.service go-nas-agent.service go-nas.service go-nas-link.service go-nas-maintain.timer go-nas-welcome@tty1.service'
if [ "$mode" = --dedicated ]; then
    # Baseline only. This list is never used as input to apt-get.
    dpkg-query -W -f='${binary:Package}\t${db:Status-Status}\t${Version}\n' > package-list
    awk -F '\t' '$2=="installed"{print $1 "\t" $3}' package-list > installed-packages
    test -s installed-packages
    install -m 0644 installed-packages /usr/share/doc/go-nas/DEBIAN-PACKAGES
    systemctl daemon-reload
    systemctl disable --now apt-daily.timer apt-daily-upgrade.timer
    systemctl disable --now ssh.socket
    systemctl enable $units
    systemctl restart ssh.service
    systemctl start $units
    case "$console" in
        /dev/tty1) ;;
        *) systemctl start "go-nas-welcome@$(basename "$console").service" ;;
    esac
else
    systemctl --root=/ disable apt-daily.timer apt-daily-upgrade.timer ssh.socket
    systemctl --root=/ enable $units
fi
printf '%s\n' 'Go NAS installed. Verify the fingerprint and open the HTTPS address shown on the console.' \
    "Original system configuration backup: $backup"
