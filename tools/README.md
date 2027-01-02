# 构建辅助工具

日常入口为 [构建指南](../docs/BUILD.md)、[QEMU 试装](../docs/QEMU.md) 和 [GitHub 手动发行](../docs/RELEASE.md)。以下路径均相对于项目根目录。

| 文件 | 用途 |
| --- | --- |
| `tools/lab/guestcheck/` | 仅供[可丢弃的 NVMe 来宾](../docs/QEMU.md#分区与文件任务专项验收)验证分区、个人目录、归档、交换文件、应用和防火墙 |
| `tools/lab/components_lab.py` | [双池、文件任务、交换空间、GNAPP/2 和 Docker 联合验收](../docs/QEMU.md#容器和应用联合测试) |
| `tools/lab/registry/`、`payload/`、`taskproxy/` | 隔离环境里的本地 HTTPS 仓库、自制测试镜像程序和固定目标代理 |
| `scripts/example-store.sh` | 生成[GNAPP/2 示例包与签名目录](../docs/APPLICATIONS.md)，私钥不参与发行 |
| `tools/debian-mirror.py` | 解析 Debian 签名索引、计算包依赖、下载或离线核验、提取临时制镜系统 |
| `tools/ci/go.sh` | 下载固定摘要的 Go 工具链，仅写入 runner 临时目录 |
| `tools/ci/builder.sh` | 从 Debian 官方归档获取固定摘要的引导工具，再调用普通用户制镜入口 |
| `tools/ci/publish.sh` | 校验附件、检查同名发布及标签，通过 GitHub CLI 创建草稿或发行 |
| `tools/lab/pack-builder.sh`、`run-builder.sh`、`export-images.sh` | 封装、启动、导出临时制镜虚拟机，由 `scripts/qemu-builder.sh` 调用 |
| `tools/lab/builder-init.sh` | 无网卡来宾内的 PID 1，用于制镜、安装脚本和无线实验 |
| `tools/lab/monitor.py`、`check-setup.py` | 本机 QMP 截屏与输入、首个管理员并发注册和 SSH 验证 |
| `scripts/verify-download.sh` | [核验单个本地下载的摘要或签名清单](../docs/RELEASE.md#核对单个附件) |
| `tools/lab/verify-rebuild.sh` | 从本地源码清单复建 NAS 安装包、中继双架构包与可选官网，逐字节比对 |
| `tools/lab/verify-images.sh`、`smoke-iso.py`、`framecheck/` | 只读检查完整附件，识别 BIOS 或 UEFI 试装画面，核对首启 |
| `tools/lab/review-autotask.py` | [离线重建并核对已审核的标准版程序和 16 项界面资源](../docs/AUTOTASK.md#复核发行版本) |
| `tools/lab/autotask_lab.py`、`autotask-view.mjs` | 在独立来宾检查组件身份、权限、数据保留、安装恢复和内嵌面板 |
| `tools/lab/acceptance.py` | [串行运行隔离验收用例](../docs/QEMU.md#串行验收)，支持选择场景，保留日志、用时与截图 |
| `tools/lab/smoke-debian.sh`、`guest-debian.sh` | [在新 Debian 13 控制台测试独立安装包](../docs/QEMU.md#单独测试-debian-安装包) |
| `tools/lab/browser-test.sh`、`browser-session.mjs`、`smoke-host.mjs`、`storage-view.mjs`、`maintenance-view.mjs` | `--entry` 验证浏览器注册、同名 Web SSH 和重启提示，`--raid1` 验证双盘，`--rebuild` 验证找回原池和释放重建，`--vm` 验证嵌套虚拟机和关机保护，`--maintenance` 验证[下载停止与编译进度](../docs/QEMU.md#用浏览器核对维护任务) |
| `tools/lab/program_lab.py`、`program-view.mjs` | [临时签名、程序更新、重启读回与撤销](../docs/QEMU.md#换盘离线修复和程序更新) |
| `tools/lab/nested.py`、`nested-view.mjs` | `browser-test.sh --nested` 完整试装、网卡接入、硬盘首启与注册检查，见[图形控制台](#嵌套虚拟机与图形控制台) |
| `tools/lab/availability.py`、`sftp_lab.py` | 由 `smoke-storage.py` 调用的[启动故障与 SFTP 测试](../docs/QEMU.md#可访问性共享与休眠) |
| `tools/lab/smoke-storage.py`、`account_lab.py`、`hardware.py` | [账户撤销、单盘、RAID 故障、旧池接管、虚拟硬件和 OpenZFS](../docs/QEMU.md#存储池和保护测试) |
| `tools/lab/sharing_lab.py`、`web_maintenance.py` | 由存储测试调用的[共享协议客户端](../docs/QEMU.md#共享协议客户端)与[网页 APT 和 DKMS](../docs/QEMU.md#软件包安装和可选-openzfs-实验) |
| `tools/lab/check-otp.py`、`otpcheck/` | 可选的本机 ZBar 二维码解码测试，使用 220 组测试样例 |
| `tools/lab/smoke-server.py` | 校验并运行 AMD64 或 ARM64 中继包，检查证书与管理入口隔离 |
| `tools/lab/smoke-cloud.py` | 真实安装中继、验证隧道、代理、DNS 和吊销 |
| `tools/lab/ubuntu-tools.py` | 可选的 Ubuntu 工具解包程序，不修改宿主机软件包状态 |

## 验证 OpenZFS

按 [QEMU 指南](../docs/QEMU.md#软件包安装和可选-openzfs-实验)准备签名归档。运行 `smoke-storage.py --zfs-mirror` 实验时，APT 可能先配置用户工具，再由 DKMS 编译模块。实验先检查运行内核对应的模块文件和自动导入保护，再关机并重新启动来宾。只有 Debian 服务自行加载模块且网页报告就绪后才开始建池。测试还会在健康和受保护状态下各冷启动一次。

## 导出源码与官网

在 Git 工作树内，发行构建与 `./scripts/dist.sh source dist/source` 使用同一份源码清单，只导出 Git 已跟踪且属于源码目录清单的文件，使用当前磁盘内容。新文件先用 `git add` 纳入。缺失文件或未覆盖的跟踪路径会终止打包。无 Git 元数据时按源码目录和扩展名选择，请在新解压的目录操作。

需要单文件上传官网时，先按[网站说明](../website/README.md)核对下载仓库，再构建和校验。解压后将 `website/` 目录**内**的文件部署到静态服务器。

```sh
./scripts/pack-site.sh dist/upload AliceSync/zslm-nas
(cd dist/upload && sha256sum --strict -c SHA256SUMS)
```

## 保留 Debian 输入清单

在[离线缓存](../docs/BUILD.md#缓存与离线重建)准备好之后，用相同的构建选项生成输入摘要。下面的命令适用于默认固件配置。如果使用非默认密钥环，另传 `--keyring`。

```sh
mkdir -p lab
cache="$HOME/zslm-nas-archive"
python3 -I tools/debian-mirror.py "$cache" --builder --verify-only --checksums lab/debian.sha256
(cd "$cache" && sha256sum -c --strict -) <lab/debian.sha256
```

清单只覆盖本次验证的发行签名文件、索引和选用的包。可与发行记录一起保留。缓存更新时使用新文件名，仍须核实签名和有效期。不要用外部提供的清单替代签名校验。

## 离线复核完整发行

在已核对来源的完整发行目录上使用普通账户运行。另需发行版提供的 `fdisk`、`xorriso`、`squashfs-tools`、`e2fsprogs` 及[构建机基础工具](../docs/BUILD.md#构建机)。临时目录需支持稀疏文件。

```sh
./tools/lab/verify-images.sh dist/full
```

只读检查附件清单、双启动入口、GPT、内核与内存盘、内嵌系统摘要、SSH 与 APT 配置以及初始机器身份。比对 Debian 包、ISO 和整盘中的 Go 程序及镜像内的软件包清单。脚本不挂载镜像，也不执行其中的程序。仅有同源 SHA-256 清单无法证明发布者身份。

## 自动试装

`full` 工作流在上传前会用 BIOS 和 VirtIO 试装。下面的命令使用刚刚构建的附件，需要[构建机依赖](../docs/BUILD.md#构建机)，不需要 root。使用其他人的镜像时先核实仓库和独立的 SHA-256。

```sh
set -eu
v=$(./scripts/version.sh)
./scripts/check-assets.sh --verify full "$v" dist/full
iso="zslm-nas-$v-install-amd64.iso"
digest=$(awk -v f="$iso" '$2==f {print $1}' dist/full/SHA256SUMS)
mkdir -p lab
python3 -I -u tools/lab/smoke-iso.py "dist/full/$iso" "$digest" --screenshots lab/bios
python3 -I -u tools/lab/smoke-iso.py "dist/full/$iso" "$digest" \
  --uefi-usb --bus nvme --finish off --screenshots lab/uefi
```

脚本只接受本地 ISO、摘要、启动选项和新截图目录。它生成同版本界面参考图，启动独立 QEMU，在新建的 24 GiB 虚拟盘上完成图形安装，通过 QMP 核对重启或关机事件，移除介质，重新启动并经 HTTPS 核对管理模式、版本及待注册状态。正常关机后不挂载磁盘，使用 `sfdisk` 和 `debugfs` 只读核对服务账户、私有目录、密钥权限、HTTPS 证书和系统日志 ACL。脚本不接收目标磁盘路径、不打开已有虚拟机、不创建管理员。退出时自动清理临时虚拟盘。使用 `--bus sata` 可测试 SATA，`--uefi-cd --bus scsi` 可试装 OVMF 光驱与 VirtIO SCSI 系统盘。要手动试装并继续配置，使用 [QEMU 指南](../docs/QEMU.md)。

## 双盘重启验收

### 自动验证整盘镜像

准备[本地 QEMU 和 OVMF](../docs/QEMU.md#准备)，按[贡献指南](../CONTRIBUTING.md#离线工作流)启动专用的本机 ChromeDriver。使用匹配的 Chromium 和 Node.js 22 或更新版本。使用默认的 16 GiB 整盘镜像，双盘测试默认预留 45 GiB。空间有限时可先执行 `export ZSLMNAS_VM_DATA_GIB=2`，双盘测试至少预留 12 GiB。此设置仅改变新建虚拟数据盘的容量，每块允许 2–20 GiB。仅在可信的本地测试环境运行。

```sh
set -eu
mkdir -p lab
v=$(./scripts/version.sh)
./scripts/check-assets.sh --verify full "$v" dist/full
raw="zslm-nas-$v-disk-amd64.img.xz"
digest=$(awk -v f="$raw" '$2==f {print $1}' dist/full/SHA256SUMS)
BROWSER_BINARY=/usr/bin/chromium DRIVER_PORT=9515 \
  node tools/lab/smoke-host.mjs --raid1 "dist/full/$raw" "$digest" lab/raid1
```

脚本校验压缩包副本后启动独立 UEFI 虚拟机，使用 NVMe 系统盘、两块默认 20 GiB 的空白 VirtIO 数据盘和随机回环端口。首次启动固定本次虚拟机的证书，生成临时账户。脚本不接收 NAS 地址、原有实例或写入目标。它检查盘序列号、挂载和空盘状态，操作网页创建 RAID 1，等待同步，写入文件，正常关机。第二次启动检查证书、原账户、阵列和文件系统标识、挂载、成员以及读回内容。正常退出删除临时虚拟盘和凭据，在新目录中保留截图。测试完成后停止 ChromeDriver。

### 手动验证 ISO

接[自动试装](#自动试装)中的镜像变量，开启另一台仅用于手动测试的新实例。

```sh
ZSLMNAS_VM_BUS=nvme ZSLMNAS_VM_FIRMWARE=uefi ZSLMNAS_VM_DATA=2 \
  ./scripts/qemu.sh usb lab/storage "$PWD/dist/full/$iso"
# 图形安装完成、关机并退出 QEMU 后执行
./scripts/qemu.sh boot lab/storage
```

1. 图形安装时仅选择 `ZSLMNAS-QEMU-01`。启动后用浏览器注册测试管理员。此实例不要运行会丢弃凭据的 `check-setup.py`。
2. 在「存储管理」确认系统盘被保护，另外两盘是本次新建的空白测试盘，序列号为 `ZSLMNAS-DATA-1` 和 `ZSLMNAS-DATA-2`，各 20 GiB。有任何不符就停止。
3. 只用这两块可丢弃的测试盘预览并确认建立 RAID 1。等待同步完成，在新卷内上传测试文件并记录 SHA-256。同步会占用宿主机空间，请额外预留 40 GiB。
4. 正常关机，再运行 `./scripts/qemu.sh boot lab/storage`。原账户应可登录，两块盘身份匹配、卷正常挂载，下载文件的摘要与原件相同。

实体机的固件也需要支持从所选控制器启动。使用 NVMe 建议选 UEFI。QEMU 的传统 BIOS 与 NVMe 组合会在该虚拟机内关闭 64 位 PCI 资源分配，避免部分 SeaBIOS 版本无法读取引导盘。

## 嵌套虚拟机与图形控制台

按[自动验证整盘镜像](#自动验证整盘镜像)准备浏览器驱动、QEMU 和 OVMF。另需发行版的 `xorriso` 和至少 12 GiB 空间。将已经核实来源的整盘和安装 ISO 放在同一个完整发行目录。

```sh
set -eu
mkdir -p lab
v=$(./scripts/version.sh)
./scripts/check-assets.sh --verify full "$v" dist/full
raw="zslm-nas-$v-disk-amd64.img.xz"
iso="zslm-nas-$v-install-amd64.iso"
digest=$(awk -v f="$raw" '$2==f {print $1}' dist/full/SHA256SUMS)
iso_digest=$(awk -v f="$iso" '$2==f {print $1}' dist/full/SHA256SUMS)
BROWSER_BINARY=/usr/bin/chromium DRIVER_PORT=9515 \
  node tools/lab/smoke-host.mjs --vm "dist/full/$raw" "$digest" lab/guest "$iso_digest"
```

脚本在自己的新实例中注册测试管理员。Web SSH 以绑定的普通系统账户登录，执行 `id` 验证身份后退出。测试从已校验的 ISO 副本中取出 BIOS 版 GRUB，制作仅含关机菜单的光盘。随后上传光盘，通过网页创建隔离的 1 核、512 MiB 内存、4 GiB 虚拟盘的客户机。

测试会请求关闭外层 NAS 虚拟机，检查运行中的客户机能否阻止关机。接着在网页图形控制台核对引导菜单，用回车键让客户机关机，再通过管理接口关闭外层实例。截图保留在 `lab/guest/`。不安装第三方操作系统，不连接外部网络。

若要实际安装作死Nas，在同一目录使用下方命令。此测试自行启动独立的 ChromeDriver，需保留 32 GiB 临时空间、20 GiB 测试数据盘、Go 和[安装器预览环境](../docs/QEMU.md#自动试装raid-与虚拟机)。推荐嵌套 KVM。首次开机断网，弹出 ISO 后再给来宾加网卡。外层 QEMU 始终限制出站访问。

```sh
./tools/lab/browser-test.sh --nested "dist/full/$raw" "$digest" lab/guest-install "dist/full/$iso" "$iso_digest"
```

## 可选的 Ubuntu 无头环境

优先用系统软件源安装 QEMU。若无法在开发机安装软件包，可将发行版工具提取到私有目录。该脚本读取本机已有的 `archive.ubuntu.com` 索引，需要当前 Ubuntu amd64 发行版的 main、universe 和 updates 索引、系统归档密钥环、Python 3、APT、gpgv、curl 和 dpkg-deb。更新索引超过七天时先通过系统软件管理器刷新。

以下为 Ubuntu 26.04 的示例。工具列表取决于发行版与宿主已有的动态库，脚本只提取指定的包。每个包先按签名索引核对长度和 SHA-256。

```sh
mkdir -p lab
python3 -I tools/lab/ubuntu-tools.py lab/ubuntu \
  qemu-system-x86 qemu-system-common qemu-system-data seabios ovmf-generic \
  libcacard0 libdaxctl1 libfdt1 libndctl6 libpmem1 librdmacm1t64 \
  libslirp0 libusbredirparser1t64 debootstrap debian-archive-keyring
export ZSLMNAS_QEMU_PREFIX="$PWD/lab/ubuntu/tools"
export ZSLMNAS_VM_DISPLAY=none
export DEBOOTSTRAP_DIR="$ZSLMNAS_QEMU_PREFIX/usr/share/debootstrap"
export ZSLMNAS_DEBIAN_KEYRING="$ZSLMNAS_QEMU_PREFIX/usr/share/keyrings/debian-archive-keyring.gpg"
export PATH="$ZSLMNAS_QEMU_PREFIX/usr/sbin:$PATH"
```

继续执行 `./scripts/qemu.sh` 的试装命令。若本机也用于制镜，仍需[宿主构建工具](../docs/BUILD.md#构建机)。单独调用 `tools/debian-mirror.py` 时另传 `--keyring "$ZSLMNAS_DEBIAN_KEYRING"`。切换软件源或版本时使用新的空目录。不要将自定义库目录写入系统全局配置。
