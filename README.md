# 作死Nas

作死Nas（`zslm-nas`）是非盈利组织[作死联萌](https://zslm.org/)基于 Debian 13 amd64 构建的开源 NAS 系统。通过浏览器管理存储、个人文件、共享、Docker、应用和虚拟机。核心 Go 服务仅使用标准库，桌面资源随程序分发。

[下载安装](https://github.com/AliceSync/zslm-nas/releases) · [安装指南](docs/INSTALL.md) · [用户手册](docs/USER-GUIDE.md) · [自建中继](cloud/README.md) · [Docker](docs/DOCKER.md) · [应用商店](docs/APPLICATIONS.md) · [AutoTask](docs/AUTOTASK.md) · [网络与防火墙](docs/NETWORK.md) · [本地构建](docs/BUILD.md) · [QEMU 测试](docs/QEMU.md) · [手动发行](docs/RELEASE.md) · [实测范围](docs/VALIDATION.md)

![作死Nas 桌面与程序坞](docs/images/desktop.png)

**开发版 0.9.0**　「系统设置 → 关于系统」和 `zslm-nas version` 可查构建号、源码修订与工具链。开发版按全新安装验证，先备份数据。

## 选择安装方式

| 已有环境 | 选择的发行附件 | 操作 |
| --- | --- | --- |
| 准备一台新 NAS | `*-install-amd64.iso` | 写入 U 盘，从 BIOS 或 UEFI 启动图形安装器，配置网络并选择系统盘 |
| Proxmox VE | `*-install-amd64.iso` | [在独立虚拟机中试装](docs/INSTALL.md#proxmox-ve-虚拟机)，数据盘需有稳定标识 |
| 全新、专用的 Debian 13 | `*-install-amd64.tar.gz` | 解压、校验，在本机控制台执行 `START.txt` 中的安装命令 |
| 直接部署整盘 | `*-disk-amd64.img.xz` | 仅限熟悉整盘写入的用户，跳过安装向导，首启使用有线 DHCP |
| 独立公网服务器 | `server-v*` 下的 `zslm-nas-server-*-linux-{amd64,arm64}.tar.gz` | 安装[自建中继](cloud/README.md)，使用 NAS 内置的远程访问客户端 |
| 开发或 fork | `*-source.tar.gz` 或 Git 工作树 | 源码内包含制镜、测试、发行和官网构建工具 |

**安装前备份并断开数据盘。** 图形安装会清空所选系统盘。旧存储池成员默认受保护。只有确认可以丢弃旧池数据时，才启用「允许选择存储池成员盘」并再次确认。专用安装接管 APT、系统维护和 SSH。首次启动后核对设备屏幕上的 HTTPS 地址和证书指纹，立即在可信网络创建管理员。首个成功提交的人取得管理权，无访问码或来源 IP 限制。默认 HTTPS 443，HTTP 80 跳转。

管理员在网页、TTY、SSH 和 Web SSH 使用相同用户名，例如 `ssh alice@主机地址`。注册时检查系统保留名、账户和组。网页、SSH 和 sudo 默认共用至少 8 个字符的密码，支持独立系统密码。普通用户没有主机登录权限。禁止远程 root 登录。

当前为 0.9.0 开发版。请先在隔离环境试用，核对[实测范围](docs/VALIDATION.md)和[安全策略](SECURITY.md)。

## 只想先看看桌面

在 Linux amd64 上以普通用户运行可信的本地构建。构建需要 Go 1.27.5 或兼容的新版本。

```sh
export GOENV=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off CGO_ENABLED=0
go build -mod=readonly -trimpath -buildvcs=false -o zslm-nas ./cmd/zslm-nas
./zslm-nas demo
```

打开 [本机演示](http://127.0.0.1:9080/)，选择「进入本机演示」。演示使用临时文件和模拟主机，本机访问者直接取得演示管理权。限单人测试，不要转发端口或输入真实密钥。按 Ctrl+C 正常退出可清理数据。

## 远程访问

在自己的 Linux 服务器安装 [作死Nas Server](cloud/README.md)，可同时接入多台 NAS。公开页只接收访问 ID。设备登录、用户权限和文件访问由各自的 NAS 处理。路由器无需向公网映射 NAS 端口。

![中继管理页的两台设备与独立授权](docs/images/cloud-server.png)

1. 在服务端管理页创建管理员并启用动态口令，添加设备，保存客户端 ID 和 Token。
2. 在 NAS 本地桌面选择「系统设置 → 远程访问」，填写中继域名或 IP、客户端 ID 和 Token。使用自签名证书时核对公开页指纹。
3. 在服务端核对设备公钥并批准，回到 NAS 确认访问地址和浏览器证书。使用访问 ID 或书签打开设备，登录 NAS。

每台设备最多四枚 Token，同时只接受一枚和一条隧道。HTTP/2 在同一隧道上承载多路访问。NAS 与中继之间强制 TLS 1.3 混合密钥交换。Web SSH、虚拟机控制台和 WebDAV 的远程入口默认关闭。

| NAS 远程访问 | 访客公开页 |
| --- | --- |
| ![NAS 绑定、地址与证书](docs/images/cloud-remote.png) | ![公开入口仅需访问 ID](docs/images/cloud-portal.png) |

「系统设置 → 网络」支持 HTTP、HTTPS、SOCKS5、手动 DNS、DoH 和域名映射。在「服务分流」中为更新、Docker、商店和中继等分别选择全局代理、直连或专用代理。网络变更须在 120 秒内确认。详见[联网与恢复](docs/NETWORK.md)和[设备接入与换证](docs/CLOUD.md)。

<details>
<summary>查看系统网络设置</summary>

| 网卡与地址 | 服务分流 |
| --- | --- |
| ![网卡设置](docs/images/network.png) | ![按内置服务配置代理](docs/images/routes.png) |

</details>

## 网页功能

登录后直接进入桌面。右下角小组件显示网络速率、负载和存储池。拖动标题栏移动窗口。确认框只锁定发起操作的窗口。管理员可从「头像 → 系统操作」关机、重启，在「系统设置 → 关于系统」更改名称。

| 入口 | 主要功能 |
| --- | --- |
| [存储管理](docs/USER-GUIDE.md#存储管理) | 单盘或 MD RAID 0/1/4/5/6/10 可选 ext4、XFS。可选 OpenZFS 支持单盘、Mirror、Stripe、RAIDZ1/2/3。按盘数比较容量、容错与重建，支持[安全卸载、旧池接管与离线复用](docs/USER-GUIDE.md#卸载接管和重新建池) |
| 磁盘维护 | SMART 计划与自检、MD 一致性检查、ZFS Scrub、降级保护、[单盘故障换盘重建](docs/RECOVERY.md#单盘故障与重建)和离线文件系统检查。休眠计时限符合条件的直连 ATA 机械数据盘 |
| [我的文件 / 文件管理](docs/USER-GUIDE.md#文件管理和回收站) | 个人与全局回收站分别显示。管理目录所有者、继承、用户与组，按账户预览[有效权限](docs/USER-GUIDE.md#编辑目录权限) |
| [同步状态](docs/USER-GUIDE.md#文件管理和回收站) | 右上角查看进度，在「我的文件」管理队列。上传支持后台、保留分块暂停和取消 |
| [用户管理](docs/USER-GUIDE.md#将两个家庭成员的目录隔开) | 每个池自动建立个人目录，分池计量配额。用户与组分别授权浏览、读取、新建、修改、删除，拒绝优先 |
| [共享协议](docs/SHARING.md) | 独立 WebDAV 支持读写和仅投递。SMB 3、NFSv4、显式 FTPS 与 DLNA 当前只读。SFTP 可用设备公钥读取和新建 |
| [存储工具](docs/USER-GUIDE.md#存储工具) | 自动识别各池个人目录和明确归属本人的目录，只处理可浏览且可读取的内容。按账户保存索引、重复报告和完整性基线，可搜索、跳页和导出 |
| [文件任务](docs/USER-GUIDE.md#压缩解压和校验) | 目录统计、哈希比对、ZIP、TAR.GZ 和 7z 压缩、预览和选择性解压 |
| [应用商店](docs/APPLICATIONS.md) | 签名目录与 GNAPP/2 包，按用户控制目录和网络，支持备份、更新与回退 |
| [Docker](docs/DOCKER.md) | 独立选池、切换运行库、HTTPS 仓库、独立代理、镜像任务、容器、专属卷和端口 |
| [附加组件](docs/AUTOTASK.md) | 手动选择已核对的 AutoTask 版本，在线或离线安装，独立管理私有数据、目录与网络 |
| [更新](docs/SYSTEM.md#更新与驱动) | 配置 Debian 定时检查和安装，独立检查作死Nas 正式版。管理员接收更新和重启提醒，手动核验并安装已签名程序 |
| [软件包](docs/SYSTEM.md#选择软件包与版本检查) | 安装、更新和卸载受管包，查看来源、依赖、驱动、固件与任务日志。Docker、OpenZFS 等组件从对应功能页面安装 |
| [网络与安全](docs/NETWORK.md) | 多网卡、代理、DNS、DoH、域名映射和登录防护。双向防火墙默认关闭，启用后跟随 HTTP 和 HTTPS 管理端口变化 |
| [电源与 UPS](docs/SYSTEM.md#ups-不间断电源) | 重启后自动等待上线，支持 USB HID 或网络 NUT 监测及可选掉电关机 |
| 系统服务 / [日志中心](docs/USER-GUIDE.md#日志中心) | 按白名单启停服务。查看用户活动、系统事件、维护记录和服务日志，失败通知直达对应任务 |
| [虚拟机](docs/USER-GUIDE.md#通过网页安装虚拟机) | QEMU / KVM、BIOS 或 UEFI、独立 VNC 窗口、逐盘选择目录与驱动、[虚拟网络和端口映射](docs/USER-GUIDE.md#让虚拟机联网) |

### 存储与应用

图形安装可将整盘交给系统，也可为数据留出独立分区。全新安装没有默认存储池。首次登录在「存储管理」创建或导入池。存储池支持中文显示名，改名保留内部标识和权限。「我的文件」按池筛选，也可开多个窗口跨池复制。

在[存储管理 → 应用数据](docs/USER-GUIDE.md#应用数据位置)设置全局池。Docker、虚拟机、存储工具、附加组件和每个商店应用可以单独选池。改动只影响新增分配。原有数据仍在原池，可在「实际位置」核对。Docker 需在[运行库](docs/DOCKER.md#切换镜像和容器所在的池)中启用目标池。

| 池内实际目录 | 用途 | 文件管理中的路径 |
| --- | --- | --- |
| `system/` | 镜像、虚拟磁盘、应用私有数据与扫描报告 | 不公开 |
| `data/system/` | 管理员明确授权的共享资料 | `/<池>/system/` |
| `data/user/<登录 ID>/` | 各账户的个人文件 | `/<池>/user/<登录 ID>/` |

在「用户管理 → 个人目录」为每个用户分别设置各池限额，用户可在「我的文件 → 容量限制」查看。压缩和解压的进度见[文件后台任务](docs/images/file-jobs.png)。

| 应用数据位置 | 分池用量和限额 |
| --- | --- |
| ![选择默认应用数据池](docs/images/app-data.png) | ![文件窗口内的容量限制页](docs/images/pool-quotas.png) |

| Docker 运行库 | 容器和端口 |
| --- | --- |
| ![切换 Docker 目标池并保留原库](docs/images/docker-storage.png) | ![受管容器和端口](docs/images/docker.png) |
| 应用商店 | 附加组件 |
| ![签名包与按用户授权](docs/images/shop.png) | ![内置组件目录](docs/images/addon-catalog.png) |

商店初始不信任任何发行者。可使用[离线示例](docs/APPLICATIONS.md#在本地体验)验证签名与授权，再配置自己的在线目录。下载中心继续停用。[后续规划](docs/DEFERRED.md)单独记录。

## 桌面、账户和通知

「个人设置 → 桌面外观」可预览日间、夜间或跟随系统模式，分别设置任务栏和标题栏颜色，选择图标主题并导入或导出。在「快捷方式」分别整理桌面和 Dock，也可直接从文件夹菜单固定常用目录。

| 夜间外观 | 桌面与 Dock |
| --- | --- |
| ![自定义两栏颜色和图标主题](docs/images/night.png) | ![按账户排序应用与常用目录](docs/images/shortcuts.png) |

管理员在「系统设置 → 安全 → 登录防护」设置随机验证码、失败窗口、封禁时长和 IP 地址规则。支持滑块、点击、识别和计算四种题型。默认 10 分钟内失败 8 次封禁 30 分钟。

「个人设置」可修改头像，配置自己的 SMTP 服务器，验证收件地址后选择邮箱验证码或 TOTP。右上角铃铛打开通知中心。按事件订阅邮件、Bark、ntfy 或 Gotify，可向多个设备同时推送。[配置步骤](docs/USER-GUIDE.md)

| 存储池与磁盘 | 共享协议 |
| --- | --- |
| ![存储池与成员](docs/images/storage.png) | ![按目录与设备授权的 SMB 共享](docs/images/sharing.png) |
| 个人目录与配额 | 日志中心 |
| ![每位用户的存储目录和配额](docs/images/homes.png) | ![按用户、事件和结果查询](docs/images/events.png) |
| 磁盘健康 | 登录防护 |
| ![SMART、自检和历史数据](docs/images/health.png) | ![验证码、封禁和地址规则](docs/images/protection.png) |
| 账户安全 | 通知中心 |
| ![个人头像、SSH 和二步验证](docs/images/profile.png) | ![桌面右侧浮动通知面板](docs/images/notifications.png) |

<details>
<summary>目录与回收站、文件传输、存储工具和电源</summary>

| 目录权限 | 全局回收站 |
| --- | --- |
| ![用户组规则与权限继承](docs/images/directory-access.png) | ![在文件管理查看全部回收项](docs/images/trash.png) |

在「用户管理」按路径或用户组查找规则，在「存储工具」按存储池或路径选择范围。下图用模拟数据展示第 2 页。[跨池搜索和跨页选择示例](docs/images/directory-pages.png)使用 154 个实际测试目录。

| 4,000 条权限规则 | 2,001 个自有目录 |
| --- | --- |
| ![定位规则、按页查看](docs/images/permission-pages.png) | ![目录筛选和页码跳转](docs/images/tool-pages.png) |

| 同步状态 | 个人存储工具 |
| --- | --- |
| ![后台上传、取消和已完成的任务](docs/images/transfers.png) | ![仅检查个人目录中本人有权读取的文件](docs/images/storage-tools.png) |
| 双向防火墙 | UPS 掉电保护 |
| ![强制放行与自定义规则](docs/images/firewall.png) | ![不间断电源](docs/images/ups.png) |

</details>

<details>
<summary>安装 AutoTask 与内嵌任务面板</summary>

「系统设置 → 附加组件」中可选 [AutoTask v2.2.0-rc.1](https://github.com/AliceSync/autotask/releases/tag/v2.2.0-rc.1)。这是候选版，管理员共用一个实例。组件使用独立的 1 GiB 数据盘，卸载保留任务和密钥。详见[权限和验证流程](docs/AUTOTASK.md)。

| 选择发行版本 | 在桌面中管理任务 |
| --- | --- |
| ![在线与离线安装入口](docs/images/addon-install.png) | ![内嵌夜间面板](docs/images/autotask-night.png) |

</details>

<details>
<summary>桌面外观、安装选盘与首次启动</summary>

![自定义主题与导入导出](docs/images/appearance.png)

| 系统盘选择 | 旧存储池成员二次确认 |
| --- | --- |
| ![选择系统盘](docs/images/install-disk.png) | ![成员盘保护](docs/images/install-member.png) |

![确认系统容量并预留数据空间](docs/images/install-confirm.png)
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

| 更新概览 | 软件包 |
| --- | --- |
| ![操作系统更新和作死Nas 更新](docs/images/updates.png) | ![受管软件包与版本](docs/images/packages.png) |
| 虚拟内存 | 存储恢复 |
| ![分配与管理交换文件](docs/images/memory.png) | ![按序列号核对故障成员和替换盘](docs/images/replace-preview.png) |

![通过系统代理安装 OpenZFS 时的真实进度与编译详情](docs/images/progress.png)

图中的 95.6% 是软件包安装进度，DKMS 仍在编译。日志中提前启动服务的提示与最终模块状态见[进度与停止](docs/SYSTEM.md#进度与停止)。

![编辑虚拟机硬件，按盘选择存储位置与总线](docs/images/hardware.png)
![网页图形控制台中的虚拟机安装完成页](docs/images/linux-guest.png)

</details>

## 项目目录

| 目录 | 内容 |
| --- | --- |
| `cloud/` | 独立中继服务端、管理与公开页面、隧道协议、NAS 连接客户端、安装和发行脚本 |
| `cmd/` | 主服务、图形安装器及离线开发工具 |
| `internal/` | 主机代理、网页桌面、存储、身份、共享、进程隔离和系统维护 |
| `gnapp/`、`examples/` | GNAPP/2 包标准、签名目录、消息协议和示例 |
| `installer/`、`packaging/` | ISO 引导、字体构建、Debian 维护脚本和 systemd 单元 |
| `scripts/` | 测试、编译、打包、制镜、QEMU 启动和静态站构建入口 |
| `tools/`、`tests/` | 受信软件源、隔离构建机、虚拟机检查、浏览器与发行测试 |
| `website/` | 官网、安装和中继指南源码，下载由 GitHub Releases 承担 |
| `.github/workflows/` | 仅手动运行的发行工作流 |
| `docs/` | 操作和开发文档，见[文档索引](docs/README.md) |

[参与开发](CONTRIBUTING.md) · [架构](docs/ARCHITECTURE.md) · [备份与恢复](docs/RECOVERY.md) · [部署官网](website/README.md)

项目代码采用 MIT 许可。Go 工具链与标准库的许可见 [GO-LICENSE](packaging/GO-LICENSE)。Debian、内核、固件和应用包各自适用其发行许可。公开分发完整系统镜像前请单独核对二进制再分发和对应源码的提供义务。
