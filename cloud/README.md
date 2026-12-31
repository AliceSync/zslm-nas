# 作死Nas Server · 自建中继

独立程序，部署在有公网入口的 Linux 服务器。NAS 主动连接中继，家中路由器无需开放端口。公开页只接收访问 ID。登录、文件权限和 Web SSH 均由目标 NAS 检查。

## 准备

- 选择 Linux amd64 或 arm64。自动安装需 systemd、Bash、GNU coreutils、cmp、useradd、groupadd、runuser、flock。保持服务器和 NAS 的时钟同步。
- 将 `relay.example.net` 和 `*.nas.example.net` 解析到中继。公开 TCP 443，保留管理端口 9444 在回环。不要接入会解密 TLS、改写握手或只允许 HTTP 的 CDN 和反向代理。
- 若外部端口为 8443，用 `--name relay.example.net:8443 --listen :8443`。端口映射时 `--name` 填外部地址，`--listen` 填实际监听地址。NAS 也可用含 IP SAN 的服务器 IP。设备仍需可解析的独立域名，或每台设备单独占用一个本机 IP。独立 IP 须由公开端口直接监听，变更网卡地址后重启中继。

## 安装

从项目 GitHub Releases 选择 `server-v1.1.1`，下载对应压缩包和同一版本的 `SHA256SUMS`。核对仓库、发布记录和独立可信渠道提供的摘要。同一下载源的校验文件只能检查完整性。以 amd64 为例，arm64 请替换文件名中的架构。

```sh
name=zslm-nas-server-1.1.1-linux-amd64
sha256sum "$name.tar.gz"
# 核对后在私有空目录解压
tar -xzf "$name.tar.gz"
cd "$name"
./install.sh --check
sudo ./install.sh --name relay.example.net --zone nas.example.net
```

安装器创建 `zslm-nas-server` 专用服务账户、`/usr/local/bin/zslm-nas-server` 和 systemd 单元。仅授予绑定低端口的能力，不调整主机防火墙、DNS、SSH 或 APT。初次启动独立生成公开页和管理页证书，各自有效一年。服务进程拒绝以 root 运行。

```sh
sudo systemctl status zslm-nas-server
sudo -u zslm-nas-server /usr/local/bin/zslm-nas-server info
# 在管理电脑上运行，保持 SSH 会话
ssh -N -L 127.0.0.1:9444:127.0.0.1:9444 user@relay.example.net
```

在管理电脑访问 `https://localhost:9444`。首次配置前确保只有受信任的本机用户可连接管理端口。独立核对 `info` 中的管理页 SHA-256，在受管浏览器中配置信任后，创建服务端管理员。使用身份验证器扫描本机生成的二维码或手动添加密钥。不要分享二维码或密钥。动态口令为 6 位，30 秒变更一次，不可重复使用。公开页没有注册入口。

## 添加和访问设备

1. 在「设备管理 → 添加设备」填写名称。首次签发客户端 ID 和 Token，立即安全保存。Token 明文只展示一次。
2. 在已完成初始化的 NAS 本地网页，以管理员进入「系统设置 → 远程访问 → 绑定设备」。填公开域名或 IP、客户端 ID、Token。自签名时另填在服务器控制台核对的**公开页**证书 SHA-256。
3. 服务端「管理设备」核对 NAS 显示的设备公钥指纹，批准绑定。NAS 收到访问地址后，选择「核对并开放」，检查域名并配置专属证书。默认只开放网页桌面。
4. 访客在 `https://relay.example.net` 输入 **访问 ID**，核对设备地址和 HTTPS 证书后继续，在 NAS 页面登录。也可收藏完整设备地址。访问 ID 可以公开，Token 只用于设备绑定。
5. 「安全设置」可更改账号、密码、动态口令、允许来源和会话。通过 SSH 本地转发访问时，管理页看到的是回环来源。限制来源时保留实际管理路径。管理会话闲置 30 分钟或满 8 小时失效。「审计日志」保留最近 512 条管理记录，包括已验证的操作者、来源、设备和凭据公开编号。

一台设备最多保留 4 枚有效期内的 Token。仅当前凭据可建立一条 HTTP/2 隧道，最多 32 路并行访问。可调整并发数和双向合计带宽。轮换时先在 NAS 预存备用 Token，在服务端启用它，再回 NAS 切换。旧 Token 和旧连接失效。吊销当前凭据不会自动选择备用。

## 证书和配置

私有状态位于 `/var/lib/zslm-nas-server`，目录 0700。`config.json` 包含 `name`、`zone`、`listen`、`admin`、`adminName`。域名和 IP 不带协议或路径。切勿单独删除或替换 `server.json`、`server.initialized` 或 `token.mac`。文件缺失、校验密钥不匹配或权限被放宽时服务将拒绝启动。服务运行时不手工编辑数据库。`site.pem` 和 `panel.pem` 均含私钥，**不要分发这两个文件**。要给受管设备核对公钥证书，只导出叶证书。

```sh
sudo -u zslm-nas-server /usr/local/bin/zslm-nas-server export-cert -target panel > panel.crt
sudo -u zslm-nas-server /usr/local/bin/zslm-nas-server export-cert -target site > site.crt
```

公网建议使用已受信任的证书链。浏览器不一定支持直接信任自签叶证书，可使用自己的受信 CA。NAS 固定指纹不会改变浏览器信任。每台 NAS 的外部域名证书与私钥在其本机管理，中继不需要设备网页私钥。

在服务账户可读的临时私有目录准备匹配名称、用途和时间的 PEM 证书链与未加密私钥，私钥权限 0600。已固定旧指纹的 NAS 须先在「连接设置 → 计划换证」登记新指纹和切换窗口。换证会断开中继。

```sh
sudo systemctl stop zslm-nas-server
sudo -u zslm-nas-server /usr/local/bin/zslm-nas-server certificate -target site \
  -cert /var/lib/zslm-nas-server/new-chain.pem -key /var/lib/zslm-nas-server/new-key.pem
sudo systemctl start zslm-nas-server
```

管理页换证用 `-target panel`。明确要重新生成自签证书时以 `-self-signed` 代替两个文件参数。换证后核对 `info`，清理私钥的临时副本。程序不自动申请或续签证书。管理页若必须外放，先完成本机初始化、设置管理来源、独立域名与可信证书，再更改管理监听地址并限制防火墙。

## 升级、恢复和卸载

- 升级前记录版本，核对新安装包，在新版解压目录执行 `sudo ./install.sh --upgrade`。保留配置、账户和授权。升级会断线，NAS 使用当前凭据重连。
- 故障时查看 `sudo journalctl -u zslm-nas-server -n 60`。授权库或密钥缺失、文件权限错误、另一个进程持锁时应停止并修复。禁止多实例共享同一状态目录。
- 卸载用 `sudo ./uninstall.sh --keep-state`。保留账户及私有状态，重装用 `--upgrade`。

仅在停止服务时执行离线维护。备份只含设备名称、地址、限制和退役标识，不含管理员、证书、设备公钥绑定或可用凭据。备份仍含设备信息，应保密。

```sh
umask 077
sudo systemctl stop zslm-nas-server
sudo -u zslm-nas-server /usr/local/bin/zslm-nas-server backup > devices.json
sudo systemctl start zslm-nas-server
```

在同一设备域名后缀的全新实例上，首次创建管理员前停止服务并执行 `sudo -u zslm-nas-server /usr/local/bin/zslm-nas-server restore < devices.json`。如遗失管理员认证，在受信任控制台停服后执行 `sudo -u zslm-nas-server /usr/local/bin/zslm-nas-server reset-admin -confirm`。两者都会暂停设备，须重新签发和审批。在重启前将管理监听恢复为回环。

## 从源码构建

在完整 Git 项目根目录执行 `./cloud/scripts/build.sh dist/server`，输出目录须不存在。使用 `go.mod` 指定的本地 Go，关闭模块下载。服务端独立发行见 `.github/workflows/cloud-release.yml`。接入和故障排查见项目 `docs/CLOUD.md` 和 `docs/NETWORK.md`。
