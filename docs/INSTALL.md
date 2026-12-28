# Debian 13 安装、升级与卸载

0.2.2 目标为 x86-64、标准 Debian 13（trixie）、systemd 和 cgroup v2。建议使用独立系统 SSD、有线网卡、可私下查看的直连显示器、可信局域网与 DHCP。用户数据盘应另备，RAID 不能代替备份。请先用没有唯一数据的测试机验证。

## 选择安装方式

| 目标 | 推荐入口 | 初始身份 |
| --- | --- | --- |
| 交付全新的 NAS 系统 | 在独立构建机运行 `make-image.sh`，写入一块明确可清空的系统盘 | root 密码锁定。首次开机显示一次性码 |
| 在全新 Debian 上一次安装 | 本机物理控制台运行 `install.sh --dedicated` | 保留已有 Linux 本地账户。接管 SSH 登录和更新策略 |
| 保留已有运维体系 | 只安装 `.deb` | 操作系统与 SSH 留给原管理员管理，网页不提供系统接管功能 |

两种专用安装方式都会限制 SSH 只允许 `go-nas-admin` 组，禁用 root 远程登录、端口转发和 SSH 套接字激活。请勿在现有生产主机或远程 SSH 会话中运行专用安装器。若要保留既有用户 SSH、第三方 APT 软件源或自动更新体系，请选独立软件包。

## 验证安装材料

从可信的本地源码构建，或经独立可信渠道取得安装包、安装脚本和摘要。不要执行未经核对的远程脚本。校验清单与软件放在一起只能检查复制错误，无法证明发行者身份。需要独立核实可信摘要或验证维护者签名。示例中的 `TRUSTED_SHA256` 必须换成实际的 64 位小写十六进制字符串。

构建机需要本地 Go 1.27.5 或兼容的补丁版本、dpkg 与基本 Unix 工具。构建 Go NAS 不会自动下载工具链和依赖。以下命令在源码根目录用普通账户执行。

```sh
./scripts/check.sh
./scripts/build.sh dist
cd dist
sha256sum -c SHA256SUMS
dpkg-deb -I go-nas_0.2.2_amd64.deb
```

可将 `dist` 拷至受控介质。目标机无需 Go。请先核对机器时间、软件来源和硬件。用普通用户运行 `./preflight.sh` 可查看当前系统条件。未安装全部依赖的全新 Debian 会显示缺包，专用安装器可以通过受管 APT 补齐。

维护者也可直接运行 `./scripts/release.sh dist`，生成 `go-nas-0.2.2-install-amd64.tar.gz` 与旁路摘要文件。验证压缩包来源和摘要后，解压并进入安装目录，运行 `sha256sum -c SHA256SUMS`。`START.txt` 中给出了已填好内部软件包摘要的安装命令。开发者工具 `gnapp` 会随 Debian 包安装。上传前先独立签署或发布外层校验清单，不要依靠同一压缩包自证来源。

### 验证维护者提供的 OpenSSH 签名

此步骤适用于同时发布了安装归档、`.sha256` 和 `.sha256.sig` 的版本。先从独立可信渠道取得维护者的单行 Ed25519 公钥文件，令 `RELEASE_PUB` 指向它，并核实版本和公钥指纹。必须在解压或执行任何随包脚本前完成。仅有自行构建的未签名包时，使用你独立掌握的可信摘要核对，不能声称已获得项目签名。

```sh
ssh-keygen -lf "$RELEASE_PUB" -E sha256
```

在一个新目录里只放入本次验证的三份文件。确认显示的指纹与独立记录完全相符后，在同一终端执行下列命令。这里会核对签名以及清单是否只包含当前版本和该归档实际字节对应的 SHA-256。

```sh
set -eu
kit=go-nas-0.2.2-install-amd64.tar.gz
trust=$(mktemp)
trap 'rm -f -- "$trust"' EXIT
awk 'NR==1 && $1=="ssh-ed25519" { print "go-nas-release", $1, $2 }' \
    "$RELEASE_PUB" > "$trust"
ssh-keygen -Y verify -f "$trust" -I go-nas-release -n go-nas.release.v1 \
    -s "$kit.sha256.sig" < "$kit.sha256"
sha256sum "$kit" | cmp - "$kit.sha256"
```

任何一步报错都停止安装。`.gnapp` 和系统安装归档使用不同的签名流程。

## 方式一　生成可启动的系统盘镜像

使用独立、可丢弃、已更新的 Debian 13 amd64 构建虚拟机。构建环境需要完整的 Debian 基础命令（包括 `awk`）、root、loop 设备、私有挂载命名空间、可信系统时钟、有效的 `debian-archive-keyring` 和 CA 证书。下列依赖只从已经配置并核验的 Debian 官方 HTTPS 签名软件源安装。检查 `apt-cache policy` 并确认没有不可信软件源和代理。不要在生产 NAS 上构建镜像。

```sh
sudo apt-get --error-on=any update
sudo apt-get --no-remove install debootstrap gdisk dosfstools e2fsprogs \
    coreutils util-linux mount grub2-common grub-pc-bin grub-efi-amd64-bin \
    debian-archive-keyring ca-certificates
sudo ./make-image.sh ./go-nas_0.2.2_amd64.deb TRUSTED_SHA256 ./go-nas.img
```

- 在可信且只有构建者可写的目录运行。构建器校验软件包后新建稀疏文件，拒绝已有目标、设备路径和非 `.img` 名称。生成 GPT、BIOS 引导区、EFI 系统分区和 ext4 系统分区，不更改构建机的固件启动项。
- 在支持稀疏文件和打孔的本地文件系统上生成，例如 ext4。构建器只对刚创建并重新核实过的镜像 loop 设备执行空闲块回收。发布前覆零安装阶段的临时 SSH 主机密钥和随机种子，卸载后只读检查 ext4、FAT 和 GPT。缺少工具、文件系统不支持回收或检查失败时停止。构建虚拟机及其快照仍应按敏感临时环境处理。
- 默认 48 GiB，使用 `sudo env GONAS_IMAGE_GIB=96 ./make-image.sh …` 可选 16 至 1024 GiB。按目标盘实际字节数、来宾磁盘和更新空间留足余量。系统不会在首次启动时自动改写其他分区或扩容。实际写入介质须不小于镜像的逻辑大小。默认只使用本机显示器，追加 `--serial` 才会向受信的 ttyS0 串口输出初始化码。串口参数为 115200 8N1，请关闭远程串口日志。
- 默认使用 `https://deb.debian.org/debian` 和 `https://security.debian.org/debian-security`。基础系统安装后，构建器在隔离根内运行发行版内升级与依赖检查，保留包版本清单 `/usr/share/doc/go-nas/DEBIAN-PACKAGES`。检查失败不会生成目标镜像。
- 可设置 `GONAS_DEBIAN_MIRROR=file:///绝对路径`，路径只含英文字母、数字、点、下划线、连字符和斜杠。离线仓库需合并官方镜像的 `dists/trixie`、`dists/trixie-updates`、`dists/trixie-security` 及对应 `pool`。每个套件要有 Debian 签发的当前 InRelease、main 索引和所需软件包。构建仍校验签名、索引和包摘要。不会把离线地址写入最终系统的活动源。请在新机上再次检查更新。
- 支持 BIOS 和关闭 Secure Boot 的 x86-64 UEFI。需要 Secure Boot 时优先使用 Debian 官方安装介质和方式二。生成的系统盘严禁在分发前开机初始化。每个副本首次启动生成独立的机器标识、TLS 凭据、SSH 主机密钥和初始化码。同一原始镜像复制的分区 UUID 相同，勿将这些系统盘同时连接到一台主机。

**写入系统盘会清空目标介质上的现有内容。** 推荐先把镜像的副本作为虚拟机的系统盘启动。写入实体盘时，先备份并断开所有数据盘，对照目标型号、序列号、容量和设备路径，使用已验证的本地磁盘镜像写入工具并开启写后校验。Linux 可在“磁盘”工具中选中目标盘后使用“恢复磁盘映像”。请勿把镜像当作 ISO 或简单复制到普通分区。脚本不会自行选择或写入实体硬盘。发行镜像前还要履行所含 Debian 软件的许可及源码提供要求。

## 方式二　在全新 Debian 13 上安装

先完成 Debian 的最小化安装，并使用可在本机登录的受信管理员。确认 CA 证书、发行版密钥环和系统时间正确，能够访问 Debian 官方 HTTPS 源。若要离线安装，必须已从可信介质安装脚本列出的全部软件包并配置好系统。极简底座需要 `busybox` 或 `busybox-static` 为 Debian 的 initramfs 提供启动工具。若两者都没有，专用安装器会使用 Debian 官方源补齐 `busybox-static`。请保留物理控制台直到新管理员已经可以正常登录。

1. 在直连显示器切换到文本控制台，例如 Ctrl+Alt+F2，在本机登录。也可使用仅自己能访问的物理串口。先检查 `loginctl show-session self -p Remote -p TTY` 和 `tty`。不要用图形终端、SSH、远程管理网页或管道输入确认词。
2. 进入已核验的安装包目录，执行下列命令。未安装 `sudo` 时，在可信的本机 root 文本控制台直接执行去掉 `sudo` 的同一条命令，安装器会补齐它。按提示输入 `INSTALL GO NAS`。

```sh
sudo ./install.sh --dedicated ./go-nas_0.2.2_amd64.deb TRUSTED_SHA256
```

3. 安装器先将包复制到私有目录，核对摘要和架构，使用独立的临时目录和 Debian 官方 HTTPS 源获取缺少的依赖。索引或下载阶段失败时，原有软件源和 SSH 配置保持不变，可以修正网络后重试。依赖安装成功并检查登录策略后，旧的 APT 源及原有 SSH 主配置备份到 `/var/backups/go-nas-before-install`，再切换受管配置。它建立受管组、sudo 策略和 SSH 限制，校验配置后安装服务。系统更新改用 `go-nas-maintain.timer`。审阅具体变更请看 [install.sh](../scripts/install.sh) 与[系统管理](SYSTEM.md)。
4. 原 Debian 管理员仍可在控制台使用原凭据。安装不会把既有 Linux 用户接管为网页账户。当前 SSH 连接应在安装前结束。若安装中断，先检查本机现状、`dpkg --audit`、备份及日志，避免反复执行。脚本不会重写已登记的专用主机，也不承诺自动回滚全部系统变更。

## 从浏览器初始化

1. 在本机显示器查看 `GO NAS | First boot`。确认是自己的设备，记下私网地址、TLS 证书 SHA-256 和 48 位一次性初始化码。不要把屏幕拍照发给其他人。若未分配地址，请检查有线网和 DHCP。不要在公网暴露管理口或将初始化码置于 URL 中。
2. 从可信局域网打开 `https://主机私网地址:9443/`。默认首次生成有效期两年的本机 P-256 自签名证书，浏览器并不默认信任。先在浏览器证书详情中完整比对 SHA-256、当前 IP 与时间。指纹不符、来源不明或出现已初始化的陌生账户时停止输入密码。
3. 填写一次性码、管理员用户名、独立网页密码和独立系统密码。可选填一条无命令选项的 Ed25519 SSH 公钥。用户名为小写字母开头的 1 至 31 位小写字母、数字、下划线或短横线，保留 `root`。两组密码都至少 12 个字符。网页密码不超过 256 字节。系统密码不超过 128 字节且不含冒号、换行或 NUL。
4. 登录后在「系统管理 → 管理员 SSH」检查激活状态和真实登录名。若出现系统账户未激活，网页管理员已经建立，请从这里重新设置系统凭据。初始码用过即失效。为每人建立独立账户并启用动态口令，离线保管恢复码。
5. 先配置需要的代理，检查系统补丁和硬件，再根据[用户手册](USER-GUIDE.md)核对数据盘、配置权限和启用应用。不要在尚未确认存储身份前格式化磁盘。

若已拥有可信的本机管理员控制台但看不到提示，可用 `sudo systemctl status go-nas.service` 和 `sudo journalctl -u go-nas.service -b --no-pager` 核对服务与指纹，首次配置前可用 `sudo go-nas setup-code` 单独查询代码。全新系统镜像没有预置管理员，先检查显示器、网线、DHCP 和系统时间。仍无法初始化时用可信维护介质离线诊断，请勿启用远程 root 或删除已使用的策略记录。

## 方式三　仅安装软件包

适用于希望自行管理 SSH、代理和系统更新的 Debian 13 主机。先以普通用户执行 `./preflight.sh`，按需在已验证的软件源中安装依赖。核对摘要后执行 `sudo dpkg -i ./go-nas_0.2.2_amd64.deb`。查看启动日志中的指纹，在本机取得初始化码后创建网页管理员。此模式不会配置专用系统的控制台、SSH 账户、更新定时器或系统代理。不要手工伪造 `/etc/go-nas/appliance` 标记。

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

## 升级与卸载

- Debian 的每日任务只维护操作系统包。当前不从 GitHub 或其他服务自动下载 Go NAS 主程序，商店也不会自动取得第三方更新。安装自有新版前请独立核验来源、摘要与发行说明，完成[备份](RECOVERY.md)。不要再次运行全新安装器。
- 等待系统维护、下载和文件写入完成，正常关闭来宾机和控制台，按发布说明执行 `sudo dpkg -i ./新版软件包.deb`。检查服务、卷和授权。版本切换会断开网页连接。内置应用与主二进制摘要绑定，更新后请从商店确认版本、重新授权并启用。先检查目录和运行用户，再恢复定时任务。
- 0.1.x 的独立安装升级后仍为独立模式，旧的任意本机账户 Web SSH 入口关闭。需要专用模式时建议在另一块空系统盘全新安装并按恢复计划迁移。请勿覆盖旧系统盘或混用不同版本的策略文件。新版策略包含旧版不识别的字段。回退需要匹配的旧程序与升级前备份。
- 卸载前确保另一条管理员控制台路径可用。`sudo dpkg -r go-nas` 会停止程序。卸载或清除软件包都不会擦除用户数据、阵列记录、虚拟机、受管账户或系统配置。专用 SSH 和 APT 策略会保留，须在本机安排后续维护、更新定时器、代理清理和账户管理。切勿无条件恢复旧 SSH 配置。逐项比对备份并确认 `sshd -t` 和 `sshd -T` 结果后再调整登录策略。
