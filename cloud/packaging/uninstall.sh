#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
[[ $EUID == 0 && $# == 1 && $1 == --keep-state && -d /run/systemd/system ]] ||
    { echo '用法  sudo ./uninstall.sh --keep-state' >&2; exit 1; }
svc=zslm-nas-server
exec 9>"/run/$svc-install.lock"
flock -n 9
[[ -f /etc/systemd/system/$svc.service && ! -L /etc/systemd/system/$svc.service ]]
grep -Fxq "ExecStart=/usr/local/bin/$svc serve" "/etc/systemd/system/$svc.service"
systemctl disable --now "$svc"
rm -f -- "/etc/systemd/system/$svc.service" "/usr/local/bin/$svc"
systemctl daemon-reload
echo "已卸载程序，保留服务账户和 /var/lib/$svc。使用 install.sh --upgrade 恢复。"
