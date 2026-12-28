# Debian 13 安装、升级与卸载

选择标准 Debian 13 amd64 加本地 `.deb`，保留发行版内核、引导、安全更新和救援工具。Go NAS 不分区、不重装系统、不改动现有 SSH 或防火墙设置。安装时只配置服务身份、数据目录和 systemd 单元。阵列创建要在网页中单独确认。

## 1. 准备专用主机

- 先在测试机验证。将系统盘与新阵列数据盘分开。安装 Debian 时可先断开数据盘。已有资料需有脱离本机的备份，并实际做过还原检查。
- 从 [Debian 官方发布页](https://www.debian.org/releases/trixie/) 选取安装介质，按 [Debian 映像验证说明](https://www.debian.org/CD/verify) 核对签名及相应的摘要。用发行版的密钥环与已认证的软件源准备依赖。保留元数据有效期、签名和摘要校验。不要使用 `trusted=yes`、忽略认证或远程脚本管道。
- 使用 systemd 与 cgroup v2，/srv 和 /var/lib 此时应在受管理员控制的本地文件系统上。不要把任意已有数据挂载到 Go NAS 管理路径。给测试主机分配稳定的私网地址、正确时间和独立的管理网段。只向受信客户端开放 TCP 9443。
- 如启用虚拟机，需要有足够的内存及独立镜像存储。建议主板开启虚拟化。系统盘的 `/var/lib/libvirt/images/go-nas` 必须能为每个新虚拟磁盘完整分配空间，安装时还要有 18 GiB 镜像和系统余量。`/local` 默认也使用系统盘空间。

### 系统软件包

| 用途 | Debian 软件包或条件 |
| --- | --- |
| 必需 | `systemd` ≥ 257、`adduser`、`init-system-helpers`、`util-linux` ≥ 2.40、`mount`、`e2fsprogs`、`mdadm`、`openssh-client`、`ca-certificates` |
| 健康检测 | `smartmontools`，硬件和控制器需要支持 SMART |
| Web SSH | 本机已有 `openssh-server` 可从 `127.0.0.1:22` 访问，有单独的普通 Linux 登录账户 |
| 虚拟机 | `libvirt-daemon-system`、`libvirt-daemon-driver-qemu`、`libvirt-clients`、`qemu-system-x86`。本机 `qemu:///system` 可用，使用 Debian 的 `libvirt-qemu` 身份 |
| 构建端 | 本地可信的 Go 1.27.5、`dpkg-deb`、`sh`、GNU coreutils、findutils、sed、cmp。部署端无需 Go 或 Node.js |

系统包应通过经过认证的 Debian 安装介质或有签名的 Debian 软件源准备。先核查源和签名。Go NAS 本身没有软件源和自动拉取代码的逻辑。参阅 [APT 安全模型](https://manpages.debian.org/trixie/apt/apt-secure.8.en.html) 与 [归档密钥](https://ftp-master.debian.org/keys.html)。

## 2. 核实来源，离线构建

在审阅过的干净源码树中，以普通用户运行以下命令。脚本使用本机工具链、禁用 Go 模块网络代理和自动工具链切换、核对模块图。不要用 root 构建。

```sh
./scripts/check.sh
./scripts/build.sh
(cd dist && sha256sum -c SHA256SUMS)
dpkg-deb --info dist/go-nas_0.1.0_amd64.deb
dpkg-deb --contents dist/go-nas_0.1.0_amd64.deb
```

同一目录提供的校验文件可以发现损坏，无法单独证明发布者身份。请从受信渠道单独核实 SHA-256，或者从已核实的源码自行构建。首次公开发布前应由维护者自行保管签名密钥并签署清单。项目没有内置签名私钥。

## 3. 安装

先在目标机运行源代码里的只读预检。`FAIL` 表示目标环境或必需组件不满足。`INFO` 提示可选功能和人工核对项。预检不会访问块设备内容、修改配置或安装软件。

```sh
./scripts/preflight.sh
```

把已经核实的安装包和校验值移入目标机，在已准备所有依赖的情况下本地安装。以下命令从构建输出目录执行。`dpkg -i` 会运行包内脚本并启动服务，不会上网解析依赖。

```sh
sudo dpkg -i ./go-nas_0.1.0_amd64.deb
systemctl is-active go-nas-agent.service go-nas.service
/usr/lib/go-nas/preflight
sudo journalctl -u go-nas.service -b -n 30 --no-pager
```

包创建 `go-nas`、`gn-index`、`gn-dedup`、`gn-verify` 四个不可登录的专有系统账户。若已经存在同名账号、额外附属组、可疑链接或权限冲突，先查明归属。不要递归放宽数据目录权限。系统若用 `policy-rc.d` 禁止自动启动，请按本机运维流程在批准的时间启动两个服务。

## 4. 首次登录与证书

1. 从可信的本机控制台读取本次启动日志里的 TLS 证书 SHA-256 指纹。默认生成本机独有的 P-256 证书和私钥，有效期两年。首次生成会写入主机名、localhost 和当时的回环及私网 IP。地址改变不会自动改签。
2. 用浏览器访问 `https://主机私网地址:9443/`。先在证书详情逐字节比对指纹，确认主机地址、时间和证书均可信。首选下方由内部 CA 签发的证书。不要使用跳过校验的客户端参数。
3. 在本机执行 `sudo go-nas setup-code`。把一次性初始化码输入已核对身份的网页，创建首个管理员。名称为小写字母开头的 1 至 31 位小写字母、数字、下划线或短横线。密码至少 12 个字符，最多 256 字节。
4. 设置独立的管理员长密码。在「设置」启用动态口令，将恢复码存到离线密码库。建议再建立受控的应急管理员。不要把同一账户分给多人。
5. 使用「系统概览」检查磁盘、卷与通知。再进入[操作手册](USER-GUIDE.md)。若浏览器提示不受信、指纹变化或已有陌生账户，先停止输入凭据并排查。

### 使用自己的证书或限定监听地址

准备完整证书链和相匹配的私钥，按本机策略安装到 `/etc/go-nas/`。目录和证书由 root 掌控。私钥应是普通文件，例如 `root:go-nas`、`0640`。私钥及上层路径仅授予必要的遍历和读取权限。服务会拒绝不匹配、过期的证书或不合规的私钥权限。

用 `sudo systemctl edit go-nas.service` 添加覆盖。替换示例 IP，确保该地址属于本机、开机可用且列在证书 SAN 中。

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/go-nas serve -listen 192.168.1.20:9443 -cert /etc/go-nas/fullchain.pem -key /etc/go-nas/privkey.pem
```

```sh
sudo systemctl daemon-reload
sudo systemctl restart go-nas.service
sudo journalctl -u go-nas.service -b -n 20 --no-pager
```

若只想限定监听地址，去掉 `-cert` 和 `-key` 两项。默认 `:9443` 会绑定所有接口，在应用层仅处理经 TLS 连接的回环、私网和链路本地来源。请同时使用防火墙限制管理来源。前置代理、端口转发和源地址转换都可能使公网请求看起来像来自内网。本版本不使用转发头推断原始地址。不要直接发布到公网。

Web SSH 需要已有的 OpenSSH 主机公钥文件以及正常的 keyboard-interactive 或 password 认证。若本机策略只允许公钥登录，请保留该策略。当前 Web SSH 不会读取浏览器或服务器的个人私钥。虚拟机默认无网卡，只有已存在且启用 `default` 网络时才可选择该网络。核实本机该网络确实是预期的 NAT 配置。

## 5. 升级、停机与卸载

- 先阅读[恢复手册](RECOVERY.md)，备份系统元数据、用户数据和虚拟机。等待写入、同步、阵列初始化与镜像安装完成，关闭控制台连接。升级会使 Web 会话退出，未完成的下载需重新提交。
- 在测试机确认新包与备份兼容，再用 `sudo dpkg -i ./经核实的新版安装包.deb` 升级。核实单元状态、TLS 指纹、阵列 UUID、可用空间和已知文件的摘要。完整性基线若报损坏或缺失，应先从可信备份恢复。
- `sudo dpkg -r go-nas` 停止并移除服务程序。不会主动卸载或解散已挂载阵列，也不会关闭 libvirt 中运行的客户机。卸载前自行安排客户机正常关机。即使执行 purge，包内脚本也保留账户、数据卷、元数据和客户机磁盘。
- 不要在服务工作时直接更换正在使用的挂载点。需要恢复或迁移时，先隔离客户端和停止写入，照[恢复手册](RECOVERY.md)核实身份。
