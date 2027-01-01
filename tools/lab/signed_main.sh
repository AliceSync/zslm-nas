#!/bin/sh
# Sourced only by isolated NUT, container and sharing integration suites.
set -eu
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
test -f /etc/zslm-nas/appliance
dir=$(mktemp -d /var/tmp/zslm-apt.XXXXXXXX)
chmod 755 "$dir"
mkdir -p "$dir/lists/partial" "$dir/cache/archives/partial"
for suite in trixie trixie-security trixie-updates; do
 echo "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg by-hash=no] file:/var/tmp/zslm-nas-archive $suite main"
done >"$dir/debian.list"
apt_lab() {
 apt-get -o "Dir::Etc::sourcelist=$dir/debian.list" -o Dir::Etc::sourceparts=- \
  -o "Dir::State::lists=$dir/lists" -o "Dir::Cache=$dir/cache" \
  -o Acquire::Languages=none -o Acquire::Check-Valid-Until=true \
  -o Acquire::AllowInsecureRepositories=false -o Acquire::AllowDowngradeToInsecureRepositories=false "$@"
}
export DEBIAN_FRONTEND=noninteractive
apt_lab --error-on=any update
