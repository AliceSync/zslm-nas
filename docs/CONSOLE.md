# 作死Nas 本机排障

本页随系统安装在 `/usr/share/doc/zslm-nas/README.Debian`。
完整图文手册在发行安装包的 `help/docs/`。只在可信终端操作。
以下诊断命令不改写存储池。对外发送记录前移除凭据、地址和设备标识。

## Web / SSH

在本机核对 HTTPS 端口和证书指纹。标为旧值时先确认服务状态。
使用网页管理员的注册名。默认与网页共用密码。远程 root 登录关闭。

```sh
zslm-nas version
date -u
ip -br addr
df -h / /boot /var
sudo systemctl --no-pager status zslm-nas zslm-nas-agent zslm-nas-display ssh
sudo journalctl -b -u zslm-nas -u zslm-nas-agent -n 80 --no-pager
sudo ss -lntp
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

端口冲突时查看本机终端重新公布的地址。若证书更新，重新核对指纹。
请保留账户库和首次注册标记。故障排查期间保持当前管理会话。

## Storage / RAID / ZFS

```sh
cat /proc/mdstat
lsblk -o NAME,TYPE,SIZE,RO,FSTYPE,UUID,MOUNTPOINTS
findmnt -t ext4,xfs,zfs
uname -r
test ! -d /sys/module/zfs || echo 'ZFS module loaded'
sudo journalctl -b -u zfs-load-module.service -n 40 --no-pager
```

先核对备份和成员身份。若原盘齐全、已组装且没有挂载，打开
「存储管理 → 存储池 → 扫描已有池」。降级或正在同步时先排查。
已登记的冗余池出现单个故障时，在「存储管理 → 检查与修复」
核对池身份、故障位置和替换盘序列号。重建完成后执行一致性检查，
按提示手动恢复。多处故障或身份不清时应停写，先保全介质和备份。
不要强制组装、格式化、清除磁盘签名或移除保护记录。

## APT / dpkg

```sh
sudo systemctl --no-pager status zslm-nas-maintain@manual.service
sudo systemctl --no-pager status zslm-nas-maintain@daily.service
sudo journalctl -b -u zslm-nas-maintain@manual.service -n 80 --no-pager
sudo journalctl -b -u zslm-nas-maintain@daily.service -n 80 --no-pager
```

在「系统设置 → 软件包 → 任务记录」查看进度，或在
「日志中心 → 维护记录」按任务编号查看错误。操作系统更新计划和
作死Nas 版本检查在「系统设置 → 更新」内分别设置。
内核模块编译期间安装百分比可能保持不变。先核对系统时间、
网络和可用空间，等待 dpkg 收尾。不要删除锁文件或强制断电。
