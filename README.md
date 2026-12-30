# 作死Nas

作死Nas（`zslm-nas`）是非盈利组织[作死联萌](https://zslm.org/)基于 Debian 13 amd64 构建的开源 NAS 系统。用浏览器管理磁盘、共享目录、用户、应用和虚拟机。Go 服务和应用 SDK 只依赖标准库，桌面资源随程序分发。

[下载安装](https://github.com/AliceSync/zslm-nas/releases) · [安装指南](docs/INSTALL.md) · [用户手册](docs/USER-GUIDE.md) · [自建中继](cloud/README.md) · [代理与 DNS](docs/NETWORK.md) · [本地构建](docs/BUILD.md) · [QEMU 测试](docs/QEMU.md) · [手动发行](docs/RELEASE.md) · [实测范围](docs/VALIDATION.md)

![作死Nas 桌面与程序坞](docs/images/desktop.png)

## 选择安装方式

| 已有环境 | 选择的发行附件 | 操作 |
| --- | --- | --- |
| 准备一台新 NAS | `*-install-amd64.iso` | 写入 U 盘，从 BIOS 或 UEFI 启动图形安装器，配置网络并选择系统盘 |
| Proxmox VE | `*-install-amd64.iso` | [在独立虚拟机中试装](docs/INSTALL.md#proxmox-ve-虚拟机)，数据盘需有稳定标识 |
| 全新、专用的 Debian 13 | `*-install-amd64.tar.gz` | 解压、校验，在本机控制台执行 `START.txt` 中的安装命令 |
| 直接部署整盘 | `*-disk-amd64.img.xz` | 仅限熟悉整盘写入的用户，跳过安装向导，首启使用有线 DHCP |
| 独立公网服务器 | `server-v*` 下的 `zslm-nas-server-*-linux-{amd64,arm64}.tar.gz` | 安装[自建中继](cloud/README.md)，使用 NAS 内置的远程访问客户端 |
| 开发或 fork | `*-source.tar.gz` 或 Git 工作树 | 源码内包含制镜、测试、发行和官网构建工具 |

**安装前备份并断开数据盘。** 图形安装会清空所选系统盘。专用安装接管 APT、系统维护和 SSH。首次开机核对屏幕上的 HTTPS 地址与证书指纹，立即在可信网络创建管理员。第一个成功提交的人取得管理权，无访问码或来源 IP 限制。默认 HTTPS 443，HTTP 80 跳转。设置一个至少 8 个字符的管理员密码即可登录网页、SSH 和使用 sudo。可改用独立系统密码。禁止远程 root 登录。

当前版本适合隔离试部署。真机兼容性、断电恢复和安全边界需自行验收，详见[验证范围](docs/VALIDATION.md)和[安全策略](SECURITY.md)。

专用安装的管理员使用同一个名字登录网页、TTY、SSH 和 Web SSH。例如管理员 `alice` 使用 `ssh alice@主机地址`，默认用网页登录密码执行 sudo。系统保留名、已有账户和组会在建号时检查。普通用户没有主机登录权限。关闭远程 root 登录。

## 只想先看看桌面

在 Linux amd64 上以普通用户运行可信的本地构建。构建需要 Go 1.27.5 或兼容的新版本。

```sh
export GOENV=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off CGO_ENABLED=0
go build -mod=readonly -trimpath -buildvcs=false -o zslm-nas ./cmd/zslm-nas
./zslm-nas demo
```

打开 [本机演示](http://127.0.0.1:9080/)，选择「进入本机演示」。演示直接授予本机管理员权限，只适合单人测试机。文件、账户、授权和内置应用使用临时数据。磁盘、系统维护、系统服务、终端和虚拟机是模拟环境。下载只使用本机样本。不要转发端口或输入真实密钥。按 Ctrl+C 正常退出会清理数据。

## 远程访问

在自己的 Linux 服务器安装 [作死Nas Server](cloud/README.md)，可同时接入多台 NAS。公开页只接收访问 ID。设备登录、用户权限和文件访问由各自的 NAS 处理。路由器无需向公网映射 NAS 端口。

![中继管理页的两台设备与独立授权](docs/images/cloud-server.png)

1. 在服务端管理页创建管理员并启用动态口令，添加设备，保存客户端 ID 和 Token。
2. 在 NAS 本地桌面选择「应用 → 远程访问」，填写中继域名或 IP、客户端 ID 和 Token。使用自签名证书时核对公开页指纹。
3. 在服务端核对设备公钥并批准，回到 NAS 确认访问地址和浏览器证书。使用访问 ID 或书签打开设备，登录 NAS。

每台设备最多四枚 Token，同时只接受一枚和一条隧道。HTTP/2 在同一隧道上承载多路访问。NAS 与中继之间强制 TLS 1.3 混合密钥交换。Web SSH、虚拟机控制台和 WebDAV 的远程入口默认关闭。

| NAS 远程访问 | 访客公开页 |
| --- | --- |
| ![NAS 绑定、地址与证书](docs/images/cloud-remote.png) | ![公开入口仅需访问 ID](docs/images/cloud-portal.png) |

「系统管理 → 代理与 DNS」支持 HTTP、HTTPS、SOCKS5、手动 DNS、DoH 和域名映射。网络变更须在 120 秒内确认。详见[联网与恢复](docs/NETWORK.md)和[设备接入与换证](docs/CLOUD.md)。

<details>
<summary>查看系统网络设置</summary>

![代理、DoH 与引导 IP 设置](docs/images/cloud-network.png)

</details>

## 网页功能

| 应用 | 能做什么 | 主要限制 |
| --- | --- | --- |
| 概览与日志 | CPU、内存、网络、卷空间、维护提示、账户活动 | 用户仅看自己的活动和已授权的卷 |
| 存储管理 | 按选盘数量显示 ext4、MD RAID 1/5/6/10、可选 OpenZFS 和预计容量 | 仅合格空盘可创建，只能删除受管空池。创建与删除要求管理员密码 |
| 磁盘维护 | SMART 定时采样、自检、MD 一致性检查、ZFS Scrub、降级保护 | 休眠计时仅支持符合条件的直连 ATA 机械数据盘 |
| 文件管理 | 搜索、多选、拖放上传、分块续传、编辑、预览、连续播放、校验、移动、回收站和 ZIP | 链接、跨挂载访问与特殊设备受限。播放格式取决于浏览器，未提供转码 |
| 用户与权限 | 管理员与用户，组与路径 ACL，可查询权限来源 | 浏览、读取、新建、修改、删除分别授权。拒绝优先 |
| 文件共享 | [WebDAV](docs/USER-GUIDE.md#接入-webdav) 设备令牌、[SFTP](docs/USER-GUIDE.md#使用-sftp) 设备公钥、DLNA 媒体库 | SFTP 和 DLNA 默认关闭。SFTP 限私有 IPv4 和只读或新建。DLNA 明文、限指定设备只读。未提供托管 SMB 或 NFS |
| 应用商店 | 安装内置应用、导入签名 `.gnapp`、更新、授权、定时服务、隔离发行者和卸载 | 本机离线目录，每个应用与用户分开运行。无任意安装脚本、外网或直接磁盘访问 |
| 存储工具 | 文件索引、重复检测、完整性基线和报告 | 三项独立服务，输入、输出和拒绝规则分开设置 |
| 下载中心 | 独立低权限进程、1 至 8 路分段下载、代理、取消、进度和 SHA-256 校验 | 仅公网 HTTPS 直链。用户需额外授权。校验通过后才发布文件 |
| 系统管理 | Debian 软件包安装与更新、维护日程、固件、Web SSH、GitHub 版本检查 | 固定发行版和官方 HTTPS 软件源，新增固件需明确选择。不会自动重启 |
| 系统服务 | 查看白名单中的服务、日志、开机状态，按策略启停 | 仅支持明确列出的操作 |
| 虚拟机 | 校验 ISO，创建 QEMU 或 KVM 来宾，图形控制台、键鼠、光驱和电源操作 | x86-64、Q35、VirtIO、BIOS，默认不接入网络 |

## 桌面、账户和通知

「设置 → 桌面外观」可实时预览壁纸、主色和窗口样式，导入或导出个人主题。管理员在「用户与权限 → 登录防护」设置随机验证码、失败窗口、封禁时长和 IP 地址规则。支持滑块、点击、识别和计算四种题型。默认 10 分钟内失败 8 次封禁 30 分钟。

「设置」可修改头像，配置自己的 SMTP 服务器，验证收件地址后选择邮箱验证码或 TOTP。右上角铃铛打开通知中心。按事件订阅邮件、Bark、ntfy 或 Gotify，可向多个设备同时推送。[配置步骤](docs/USER-GUIDE.md)

| 存储池和 SMART | 应用商店 |
| --- | --- |
| ![存储池与定期健康扫描](docs/images/storage.png) | ![本机安装目录](docs/images/store.png) |
| 磁盘健康 | 登录防护 |
| ![SMART、自检和历史数据](docs/images/health.png) | ![验证码、封禁和地址规则](docs/images/protection.png) |
| 账户安全 | 通知中心 |
| ![个人头像、SSH 和二步验证](docs/images/profile.png) | ![桌面右侧浮动通知面板](docs/images/notifications.png) |

<details>
<summary>桌面外观、安装完成与首次启动</summary>

![自定义主题与导入导出](docs/images/appearance.png)

![选择立即重启或关机](docs/images/install-finish.png)
![本机登录提示、管理地址和测试机证书指纹](docs/images/console-login.png)
![首次设置管理员](docs/images/first-run.png)

| 等待开机完成 | 返回登录 |
| --- | --- |
| ![确认新一次系统启动并提示已上线](docs/images/online.png) | ![居中的登录页面](docs/images/sign-in.png) |

</details>

<details>
<summary>Web SSH、系统更新与虚拟机</summary>

![个人系统账户的 Web SSH](docs/images/web-ssh.png)
![系统概览与电源管理](docs/images/system.png)
![嵌套虚拟机引导画面](docs/images/linux-guest.png)

</details>

## 项目目录

| 目录 | 内容 |
| --- | --- |
| `cloud/` | 独立中继服务端、管理与公开页面、隧道协议、NAS 连接客户端、安装和发行脚本 |
| `cmd/` | 主服务、应用开发工具、图形安装器 |
| `internal/` | 主机代理、网页桌面、存储、身份、共享、应用隔离和系统维护 |
| `gnapp/`、`examples/` | 应用 SDK 和可运行示例 |
| `installer/`、`packaging/` | ISO 引导、字体构建、Debian 维护脚本和 systemd 单元 |
| `scripts/` | 测试、编译、打包、制镜、QEMU 启动和静态站构建入口 |
| `tools/`、`tests/` | 受信软件源、隔离构建机、虚拟机检查、浏览器与发行测试 |
| `website/` | 官网、安装和中继指南源码，下载由 GitHub Releases 承担 |
| `.github/workflows/` | 仅手动运行的发行工作流 |
| `docs/` | 操作和开发文档，见[文档索引](docs/README.md) |

[参与开发](CONTRIBUTING.md) · [开发应用](docs/APPLICATIONS.md) · [架构](docs/ARCHITECTURE.md) · [备份与恢复](docs/RECOVERY.md) · [部署官网](website/README.md)

项目代码采用 MIT 许可。Go 工具链与标准库的许可见 [GO-LICENSE](packaging/GO-LICENSE)。Debian、内核、固件和应用包各自适用其发行许可。公开分发完整系统镜像前请单独核对二进制再分发和对应源码的提供义务。
