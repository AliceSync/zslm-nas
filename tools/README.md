# 构建辅助工具

日常入口为 [构建指南](../docs/BUILD.md)、[QEMU 试装](../docs/QEMU.md) 和 [GitHub 手动发行](../docs/RELEASE.md)。以下路径均相对于项目根目录。

| 文件 | 用途 |
| --- | --- |
| `tools/debian-mirror.py` | 解析 Debian 签名索引、计算包依赖、下载或离线核验、提取临时制镜系统 |
| `tools/ci/go.sh` | 下载固定摘要的 Go 工具链，仅写入 runner 临时目录 |
| `tools/ci/builder.sh` | 从 Debian 官方归档获取固定摘要的引导工具，再调用普通用户制镜入口 |
| `tools/ci/publish.sh` | 校验附件、检查同名发布及标签，通过 GitHub CLI 创建草稿或发行 |
| `tools/lab/pack-builder.sh`、`run-builder.sh`、`export-images.sh` | 封装、启动、导出临时制镜虚拟机，由 `scripts/qemu-builder.sh` 调用 |
| `tools/lab/builder-init.sh` | 无网卡来宾内的 PID 1，仅供制镜和无线实验 |
| `tools/lab/monitor.py`、`check-setup.py` | 本机 QMP 截屏与输入、首个管理员并发注册和 SSH 验证 |
| `tools/lab/verify-images.sh`、`smoke-iso.py` | 检查完整附件，试装 BIOS 或 UEFI，核对首启 |
| `tools/lab/smoke-host.mjs` | 在新实例中验证网页注册、双盘重启、Web SSH、嵌套虚拟机和关机保护 |
| `tools/lab/ubuntu-tools.py` | 可选的 Ubuntu 工具解包程序，不修改宿主机软件包状态 |

## 导出源码与官网

在 Git 工作树内，`./scripts/dist.sh source dist/source` 只导出 Git 已跟踪且属于源码目录清单的文件，使用当前磁盘内容。新文件先用 `git add` 纳入。缺失文件或未覆盖的跟踪路径会终止打包。无 Git 元数据时按源码目录和扩展名选择，请在新解压的目录操作。

需要单文件上传官网时，先按[网站说明](../website/README.md)核对下载仓库，再构建和校验。解压后将 `website/` 目录**内**的文件部署到静态服务器。

```sh
./scripts/pack-site.sh dist/upload AliceSync/go-nas
(cd dist/upload && sha256sum --strict -c SHA256SUMS)
```

## 保留 Debian 输入清单

在[离线缓存](../docs/BUILD.md#缓存与离线重建)准备好之后，用相同的构建选项生成输入摘要。下面的命令适用于默认固件配置。如果使用非默认密钥环，另传 `--keyring`。

```sh
mkdir -p lab
cache="$HOME/go-nas-archive"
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
iso="go-nas-$v-install-amd64.iso"
digest=$(awk -v f="$iso" '$2==f {print $1}' dist/full/SHA256SUMS)
mkdir -p lab
python3 -I -u tools/lab/smoke-iso.py "dist/full/$iso" "$digest" --screenshots lab/bios
python3 -I -u tools/lab/smoke-iso.py "dist/full/$iso" "$digest" \
  --uefi-usb --bus nvme --screenshots lab/uefi
```

脚本只接受本地 ISO、摘要、启动选项和新截图目录。它生成同版本界面参考图，启动独立 QEMU，在新建的 24 GiB 虚拟盘上完成图形安装，移除介质，重新启动并经 HTTPS 核对管理模式、版本及待注册状态。脚本不接收目标磁盘路径、不打开已有虚拟机、不创建管理员。退出时自动清理临时虚拟盘。使用 `--bus sata` 可测试 SATA。要手动试装并继续配置，使用 [QEMU 指南](../docs/QEMU.md)。

## 双盘重启验收

### 自动验证整盘镜像

准备[本地 QEMU 和 OVMF](../docs/QEMU.md#准备)，按[贡献指南](../CONTRIBUTING.md#离线工作流)启动专用的本机 ChromeDriver。使用匹配的 Chromium 和 Node.js 22 或更新版本。使用默认的 16 GiB 整盘镜像，在 `lab/` 所在的磁盘上至少预留 45 GiB。仅在可信的本地测试环境运行。

```sh
set -eu
mkdir -p lab
v=$(./scripts/version.sh)
./scripts/check-assets.sh --verify full "$v" dist/full
raw="go-nas-$v-disk-amd64.img.xz"
digest=$(awk -v f="$raw" '$2==f {print $1}' dist/full/SHA256SUMS)
BROWSER_BINARY=/usr/bin/chromium DRIVER_PORT=9515 \
  node tools/lab/smoke-host.mjs --raid1 "dist/full/$raw" "$digest" lab/raid1
```

脚本校验压缩包副本后启动独立 UEFI 虚拟机，使用 NVMe 系统盘、两块 20 GiB 空白 VirtIO 数据盘和随机回环端口。首次启动固定本次虚拟机的证书，生成临时账户。脚本不接收 NAS 地址、原有实例或写入目标。它检查盘序列号、挂载和空盘状态，操作网页创建 RAID 1，等待同步，写入文件，正常关机。第二次启动检查证书、原账户、阵列和文件系统标识、挂载、成员以及读回内容。正常退出删除临时虚拟盘和凭据，在新目录中保留截图。测试完成后停止 ChromeDriver。

### 手动验证 ISO

接[自动试装](#自动试装)中的镜像变量，开启另一台仅用于手动测试的新实例。

```sh
GONAS_VM_BUS=nvme GONAS_VM_FIRMWARE=uefi GONAS_VM_DATA=2 \
  ./scripts/qemu.sh usb lab/storage "$PWD/dist/full/$iso"
# 图形安装完成、关机并退出 QEMU 后执行
./scripts/qemu.sh boot lab/storage
```

1. 图形安装时仅选择 `GONAS-QEMU-01`。启动后用浏览器注册测试管理员。此实例不要运行会丢弃凭据的 `check-setup.py`。
2. 在「存储管理」确认系统盘被保护，另外两盘是本次新建的空白测试盘，序列号为 `GONAS-DATA-1` 和 `GONAS-DATA-2`，各 20 GiB。有任何不符就停止。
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
raw="go-nas-$v-disk-amd64.img.xz"
iso="go-nas-$v-install-amd64.iso"
digest=$(awk -v f="$raw" '$2==f {print $1}' dist/full/SHA256SUMS)
iso_digest=$(awk -v f="$iso" '$2==f {print $1}' dist/full/SHA256SUMS)
BROWSER_BINARY=/usr/bin/chromium DRIVER_PORT=9515 \
  node tools/lab/smoke-host.mjs --vm "dist/full/$raw" "$digest" lab/guest "$iso_digest"
```

脚本在自己的新实例中注册测试管理员。Web SSH 以绑定的普通系统账户登录，执行 `id` 验证身份后退出。测试从已校验的 ISO 副本中取出 BIOS 版 GRUB，制作仅含关机菜单的光盘。随后上传光盘，通过网页创建隔离的 1 核、512 MiB 内存、4 GiB 虚拟盘的客户机。

测试会请求关闭外层 NAS 虚拟机，检查运行中的客户机能否阻止关机。接着在网页图形控制台核对引导菜单，用回车键让客户机关机，再通过管理接口关闭外层实例。截图保留在 `lab/guest/`。不安装第三方操作系统，不连接外部网络。

## 可选的 Ubuntu 无头环境

优先用系统软件源安装 QEMU。若无法在开发机安装软件包，可将发行版工具提取到私有目录。该脚本读取本机已有的 `archive.ubuntu.com` 索引，需要当前 Ubuntu amd64 发行版的 main、universe 和 updates 索引、系统归档密钥环、Python 3、APT、gpgv、curl 和 dpkg-deb。更新索引超过七天时先通过系统软件管理器刷新。

以下为 Ubuntu 26.04 的示例。工具列表取决于发行版与宿主已有的动态库，脚本只提取指定的包。每个包先按签名索引核对长度和 SHA-256。

```sh
mkdir -p lab
python3 -I tools/lab/ubuntu-tools.py lab/ubuntu \
  qemu-system-x86 qemu-system-common qemu-system-data seabios ovmf-generic \
  libcacard0 libdaxctl1 libfdt1 libndctl6 libpmem1 librdmacm1t64 \
  libslirp0 libusbredirparser1t64 debootstrap debian-archive-keyring
export GONAS_QEMU_PREFIX="$PWD/lab/ubuntu/tools"
export GONAS_VM_DISPLAY=none
export DEBOOTSTRAP_DIR="$GONAS_QEMU_PREFIX/usr/share/debootstrap"
export GONAS_DEBIAN_KEYRING="$GONAS_QEMU_PREFIX/usr/share/keyrings/debian-archive-keyring.gpg"
export PATH="$GONAS_QEMU_PREFIX/usr/sbin:$PATH"
```

继续执行 `./scripts/qemu.sh` 的试装命令。若本机也用于制镜，仍需[宿主构建工具](../docs/BUILD.md#构建机)。单独调用 `tools/debian-mirror.py` 时另传 `--keyring "$GONAS_DEBIAN_KEYRING"`。切换软件源或版本时使用新的空目录。不要将自定义库目录写入系统全局配置。
