#!/bin/bash
# Run only from a release archive verified against a trusted outer digest.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
cd "$(dirname "$0")"
fail() { printf '%s\n' "$1" >&2; exit 1; }
usage='用法  ./install.sh --check | --name relay.example.net --zone nas.example.net [--listen :443] [--admin 127.0.0.1:9444 --admin-name localhost:9444] | --upgrade'
case ${1:-} in -h|--help) echo "$usage"; exit;; esac
files=(GO-LICENSE LICENSE README.md VERSION install.sh uninstall.sh zslm-nas-server zslm-nas-server.service)
for file in "${files[@]}" SHA256SUMS; do
    [[ -f "$file" && ! -L "$file" && -s "$file" ]] || fail "缺少或不接受 $file"
done
sha256sum "${files[@]}" | cmp - SHA256SUMS || fail '安装文件校验失败'
read -r version arch extra <VERSION
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -z $extra ]] || fail '版本无效'
case "$(uname -s):$(uname -m):$arch" in
    Linux:x86_64:amd64|Linux:aarch64:arm64) ;;
    *) fail '请下载与本机架构对应的 Linux 安装包';;
esac
if [[ $# == 1 && $1 == --check ]]; then echo "作死Nas Server $version / $arch 校验通过"; exit; fi
upgrade=no
opts=()
if [[ $# == 1 && $1 == --upgrade ]]; then
    upgrade=yes
else
    declare -A seen=()
    while (( $# >= 2 )); do
        case $1 in --name|--zone|--listen|--admin|--admin-name) ;; *) fail "$usage";; esac
        [[ -n "$2" && -z ${seen[$1]:-} ]] || fail "$usage"
        seen[$1]=1
        opts+=("$1" "$2")
        shift 2
    done
    [[ $# == 0 && ${seen[--name]:-} && ${seen[--zone]:-} ]] || fail "$usage"
fi
[[ $EUID == 0 && -d /run/systemd/system ]] || fail '请在运行 systemd 的 Linux 上用 sudo 安装'
for tool in getent groupadd useradd systemctl runuser install flock; do
    command -v "$tool" >/dev/null || fail "缺少 $tool"
done
svc=zslm-nas-server
state=/var/lib/$svc
exe=/usr/local/bin/$svc
unit=/etc/systemd/system/$svc.service
exec 9>"/run/$svc-install.lock"
flock -n 9 || fail '已有安装或卸载正在执行'
for file in "$unit" "$exe"; do
    [[ ! -L $file && ( ! -e $file || -f $file && $(stat -c %u "$file") == 0 ) ]] || fail "请检查 $file"
done
if [[ $upgrade == no ]]; then
    [[ ! -e $exe && ! -e $unit && ! -e $state && ! -L $state ]] || fail '程序或状态已存在。升级或恢复保留的状态请用 --upgrade'
else
    [[ -d $state && ! -L $state && -f $state/config.json && ! -L $state/config.json ]] || fail '没有可保留的状态'
fi
if ! getent passwd "$svc" >/dev/null; then
    [[ $upgrade == no ]] || fail '缺少原服务账户'
    ! getent group "$svc" >/dev/null || fail '服务组名已被占用'
    groupadd --system "$svc"
    useradd --system --gid "$svc" --home-dir "$state" --no-create-home --shell /usr/sbin/nologin "$svc"
fi
IFS=: read -r name _ uid gid _ home shell < <(getent passwd "$svc")
[[ $name == "$svc" && $uid -gt 0 && $gid -gt 0 && $home == "$state" && $shell == /usr/sbin/nologin &&
   $(id -Gn "$svc") == "$svc" && $(getent group "$svc" | cut -d: -f4) == '' ]] || fail '拒绝使用不匹配的服务账户'
if [[ $upgrade == no ]]; then
    install -d -m700 -o "$uid" -g "$gid" "$state"
fi
[[ ! -L $state && $(stat -c '%u:%g:%a' "$state") == "$uid:$gid:700" ]] || fail '状态目录所有者或权限错误'
if [[ ! -d /usr/local/bin ]]; then install -d -m755 /usr/local/bin; fi
work=$(mktemp -d /run/zslm-nas-server.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' INT HUP TERM
if [[ -f $unit && -f $exe ]]; then
    cp -p -- "$unit" "$work/unit"
    cp -p -- "$exe" "$work/exe"
fi
put() {
    local tmp
    tmp=$(mktemp -- "$2.XXXXXXXX") || return 1
    install -m"$3" "$1" "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv -fT -- "$tmp" "$2"
}
deploy() {
    put zslm-nas-server "$exe" 755 || return 1
    if [[ $upgrade == no ]]; then
        runuser -u "$svc" -- "$exe" init "${opts[@]}" || return 1
    else
        runuser -u "$svc" -- "$exe" info || return 1
    fi
    put zslm-nas-server.service "$unit" 644 || return 1
    systemctl daemon-reload && systemctl enable "$svc" && systemctl restart "$svc" || return 1
    sleep 2
    systemctl is-active --quiet "$svc"
}
if ! deploy; then
    if [[ -f $work/exe && -f $work/unit ]]; then
        put "$work/exe" "$exe" 755
        put "$work/unit" "$unit" 644
        systemctl daemon-reload && systemctl restart "$svc" || true
        echo '已还原原有程序与服务文件，请检查服务状态。' >&2
    elif [[ $upgrade == no && ! -e $state/config.json ]]; then
        rm -f -- "$exe"
        rmdir -- "$state" 2>/dev/null || true
    fi
    fail '启动失败，请检查端口、配置及 journalctl -u zslm-nas-server。修复后用 --upgrade 保留已创建的配置。'
fi
echo "作死Nas Server $version 已启动。通过 SSH 本地端口转发访问管理页，先核对指纹。"
