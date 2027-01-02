# 本地构建

命令从源码根目录执行。系统目标为 Linux amd64，独立中继支持 Linux amd64、arm64。使用普通用户、可信工作树和空的输出路径。系统版本取自 `internal/version/version.go`，服务端版本取自 `cloud/protocol/protocol.go`。

## 构建机

推荐 Debian 13。用发行版签名软件源安装宿主工具。准备与 `go.mod` 一致的 Go 工具链，核对 [Go 官方 SHA-256](https://go.dev/dl/)。当前 Linux amd64 使用 Go 1.27.5，官方归档的固定摘要见源码中的 `tools/ci/go.sh`。不需要 npm、Docker 或第三方 Go 模块。

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends git coreutils findutils tar gzip xz-utils \
  dpkg-dev ca-certificates curl gpgv debootstrap debian-archive-keyring wget \
  python3 python3-pil fonts-noto-cjk cpio kmod e2fsprogs \
  qemu-system-x86 qemu-system-common seabios ovmf xorriso squashfs-tools fdisk
go version
./scripts/version.sh
```

只编译程序和 Debian 包时使用 Go、dpkg、GNU 基础工具即可。生成源码包不需要 Go。制镜默认启动一台 5 GiB、2 核的临时 QEMU 虚拟机，建议宿主具备 8 GiB 以上可用内存、15 GiB 以上空闲空间和支持稀疏文件的本地文件系统。可读写 `/dev/kvm` 时使用 KVM，否则使用 TCG。

系统盘保留许可证与[终端排障说明](CONSOLE.md)，可用 `cat /usr/share/doc/zslm-nas/README.Debian` 阅读。完整图文手册随安装包的 `help/` 一起提供。

系统构建只包含附加组件适配器和隔离单元。AutoTask 标准版由管理员选定后单独安装。复核候选版本时使用[离线验证脚本](AUTOTASK.md#复核发行版本)，无需在常规构建中访问该仓库。

## 可选组件与离线测试

- Go 主程序、商店工具和示例只用 Go 标准库及本仓库模块。7z 运行时采用 Debian 13 的 `libarchive-tools`，不下载单独的压缩工具。未安装 `/usr/bin/bsdtar` 的开发机不能在演示模式运行 7z。
- Docker 使用可选 Debian 包，见 [Docker](DOCKER.md)。构建 ISO 不拉取任何容器镜像。AutoTask 需要按指定版本另行安装。示例应用目录按[打包指南](APPLICATIONS.md)单独生成，私钥不可进入仓库。
- 本地验证见[分区与文件任务专项验收](QEMU.md#分区与文件任务专项验收)。开发版保持 0.9.0，复测时以源码提交和实际产物摘要区分。

## 独立构建中继

```sh
./cloud/scripts/version.sh
./cloud/scripts/build.sh dist/server
(cd dist/server && sha256sum --strict -c SHA256SUMS)
```

需要本地 Go、Bash、GNU tar、gzip 和 GNU 基础工具。检查依赖后分别生成 Linux amd64、arm64 静态程序，打入管理面板、公开页、许可证、安装器、服务单元和内层校验清单。无需构建 Debian 镜像。部署见[服务端手册](../cloud/README.md)。

## 常用命令

```sh
./scripts/check.sh
./scripts/build.sh dist/bin
(cd dist/bin && sha256sum -c SHA256SUMS)
./dist/bin/zslm-nas demo
```

在单人测试机打开 [127.0.0.1:9080](http://127.0.0.1:9080/)。按 Ctrl+C 退出。演示中的主机操作使用模拟数据。并发和桌面回归测试见[贡献指南](../CONTRIBUTING.md)。

以下命令各自独立。每次选择新目录，发行附件附带 `SHA256SUMS`。在 Git 工作树中，`dist.sh`、`release.sh` 和 `cloud/scripts/build.sh` 使用与源码包相同的文件清单。未跟踪文件不会进入发行包。新源码和截图要先用 `git add` 纳入，已跟踪文件取当前工作树内容。无 Git 元数据时请从新解压、已核验的源码目录构建。

```sh
./scripts/dist.sh installer dist/installer
./scripts/dist.sh full dist/full
./scripts/dist.sh source dist/source
./scripts/build-site.sh dist/website AliceSync/zslm-nas
```

| 入口 | 产物 |
| --- | --- |
| `build.sh` | `zslm-nas`、Debian 包、安装与检查脚本 |
| `dist.sh installer` | 面向 Debian 13 的离线安装包，含程序、安装脚本、说明和许可证。安装时可能从 Debian 补齐依赖 |
| `dist.sh full` | 安装包、可启动的图形 ISO 和压缩整盘镜像 |
| `dist.sh source` | 不含 Git 元数据、构建缓存、测试盘或密钥的项目源码，含工作流和全部构建脚本 |
| `build-site.sh` | [可直接部署的静态网页](../website/README.md)，不含镜像 |

## 构建标识

`./scripts/version.sh` 给出发行版本，`./scripts/version.sh --build` 给出构建号。摘要包含 NAS 和安装器的代码、打包配置、构建脚本以及写入 Debian 包的控制台手册。官网、测试用例、截图和其他指南不参与摘要。`./scripts/source.sh --build-info` 输出本轮构建的 UTC 秒数、Git 修订和输入文件的 SHA-256。干净工作树使用提交时间，未提交的变更带 `-dirty` 标志并使用构建输入的最新修改时间。没有 Git 且没有匹配的导出记录时修订标记为 `local`。手册、截图、测试数据和未跟踪文件不参与输入摘要。新增的项目文件需加入 Git 后再导出。

`zslm-nas version` 和「系统设置 → 关于系统」可核对版本、构建号、修订、工具链及目标平台。构建号采用 `YYYYMMDD.HHMMSS-摘要前12位`，时间为 UTC。可通过 `dpkg-deb -f 路径.deb X-ZSLM-Build` 核对完整标识，安装后查看 `/usr/share/doc/zslm-nas/BUILD-INFO`。

导出的源码包保留 `BUILD-INFO`。输入不变时从该包重建会复用标识。需要统一多项构建的时间时，在开始前为所有构建命令设置相同的 `ZSLMNAS_BUILD_EPOCH` 整数秒。标识用于溯源，分发仍须校验最终附件和[发布签名](RELEASE.md#可选签名)。

## 制镜流程

1. `release.sh` 生成安装包，`prepare-images.sh` 校验并取出同一份 Debian 包。`build-installer.sh` 生成 Go 图形安装器和本地 Noto 字形，复制许可说明。
2. `tools/debian-mirror.py` 校验 Debian 13、更新与安全仓库的 InRelease 签名、发行版、日期、有效期、索引摘要和每个软件包的长度及 SHA-256。只在临时目录解析依赖。使用正式的 Debian 归档密钥环，禁止禁用签名或有效期检查。
3. `qemu-builder.sh` 用已验证的软件包生成临时内核和内存文件系统。虚拟机没有网卡，仅挂载两份只读输入与一份临时虚拟盘。内核、引导程序、固件及系统包均取自 Debian。没有对宿主机执行分区或挂载操作。
4. `build-images.sh` 在来宾内调用 `make-image.sh`。脚本在私有挂载空间中创建文件、生成 GPT、执行 debootstrap、应用安全更新、安装 作死Nas、清理机器标识与主机密钥并检查文件系统。
5. `make-iso.sh` 只读打开新的整盘文件，检查版本、内核和未初始化状态，将系统压成 SquashFS，加入图形安装器、内核及校验值。GRUB 生成兼容 BIOS 和 UEFI 的混合 ISO。引导时先校验系统内容。
6. 关机后宿主用只读 `debugfs` 导出文件，重新比对来宾摘要，`pack-images.sh` 压缩整盘文件。运行 [QEMU 安装验证](QEMU.md) 后再[发行](RELEASE.md)。

系统镜像和专用安装包都使用 Debian 的 QEMU、libvirt、OVMF、passt、dnsmasq-base、xfsprogs 和 nftables。NUT、OpenZFS 和额外共享组件按需安装。开发测试使用的 Chromium、模拟 UPS 驱动和链路测试光盘不会装入交付系统。

不要将自己的已安装系统或已经开机的成品盘当制镜模板。不要在多个环境中复用主机证书、SSH 密钥或机器标识。

### 缓存与离线重建

在联网的可信工作站用普通账户建立私有目录。缓存与密钥环的绝对路径只用英文字母、数字、下划线、点、连字符和斜杠。此处要求本地已安装 `debootstrap`，不接受未签名镜像。分发缓存前先核对源与密钥环。

```sh
cache="$HOME/zslm-nas-archive"
mkdir -m700 "$cache"
python3 -I tools/debian-mirror.py "$cache" --builder
python3 -I tools/debian-mirror.py "$cache" --builder --verify-only
ZSLMNAS_DEBIAN_MIRROR="file://$cache" ./scripts/dist.sh full dist/offline
```

`--plan` 只刷新和验证索引并估算依赖。`--use-indexes` 使用现有有效索引并补齐缺失包。`--verify-only` 禁止网络。离线构建仍检查索引有效期，过期时先联网刷新。更换密钥环可指定 `--keyring`，制镜对应 `ZSLMNAS_DEBIAN_KEYRING`。缓存不保存项目密钥。

| 环境变量 | 含义 |
| --- | --- |
| `ZSLMNAS_IMAGE_GIB` | 整盘容量，完整发行默认 16，支持 16 至 1024 GiB。ISO 安装到目标机时另按磁盘容量建分区 |
| `ZSLMNAS_FIRMWARE` | 默认 `common`，包括 `firmware-iwlwifi`、`firmware-realtek`、`firmware-atheros`、`firmware-brcm80211`、`firmware-mediatek`。`none` 跳过这五个附加包，缓存时可用 `--no-firmware` |
| `ZSLMNAS_VM_TCG=1` | 强制软件模拟 |
| `TMPDIR` | 制镜临时盘目录。选用支持大文件、稀疏文件和执行权限的本地路径 |

为[串行验收](QEMU.md#串行验收)准备独立缓存时，可以一次选择需要的实验组件。普通制镜只需 `--builder`。下方第一条命令联网，第二条仅核对缓存。

```sh
python3 -I tools/debian-mirror.py "$cache" --builder --wifi-lab --sharing-lab --zfs-lab --infrastructure-lab --containers-lab --browser-lab
python3 -I tools/debian-mirror.py "$cache" --verify-only --builder --wifi-lab --sharing-lab --zfs-lab --infrastructure-lab --containers-lab --browser-lab
```

### 独立安装器工具

Debian 13 amd64 构建机上没有系统级 Pillow 和 Noto CJK 时，可用签名缓存解出专用 Python、字体与许可文件。字体生成器使用同一份签名缓存里的 Debian 动态加载器与运行库，避免和宿主的 libc 混用。构建机仍需上文的 Go、dpkg、QEMU 和基础命令。目录必须由当前普通账户拥有，权限为 `0700`。不要使用来历不明的工具目录。

在上节缓存有效的联网机器上执行第一条命令，补齐所需软件包。只向离线构建机复制缓存。在离线机核对缓存、解包到新目录后制镜。两台机器相同时使用第一条命令生成的工具目录即可。

```sh
python3 -I tools/debian-mirror.py "$cache" --use-indexes --builder --installer-tools "$HOME/zslm-font-build"
# 以下在离线构建机上执行。cache 指向复制后的缓存目录
python3 -I tools/debian-mirror.py "$cache" --verify-only --builder --installer-tools "$HOME/zslm-font-tools"
export ZSLMNAS_INSTALLER_PREFIX="$HOME/zslm-font-tools"
ZSLMNAS_DEBIAN_MIRROR="file://$cache" ./scripts/dist.sh full dist/full
```

`ZSLMNAS_INSTALLER_PREFIX` 仅用于生成图形安装器的字形和复制许可。未设置时使用系统提供的 Python、Pillow 和字体。

### 分步制镜

可将普通用户编译和镜像构建分到两台机器。验证输入的出处和清单，将整个输入目录传给构建机。所有脚本都从同一份源码执行。

```sh
./scripts/release.sh dist/kit
./scripts/prepare-images.sh dist/kit dist/input
./scripts/qemu-builder.sh dist/input dist/images
./scripts/pack-images.sh dist/images dist/kit
```

分步方式保留 `system.img` 和 `install.iso`。`release.sh` 单独生成的 `.sha256` 只覆盖安装压缩包。正式发行使用 `dist.sh full`，统一生成校验清单。

### 专用 Debian 构建机

仅在可销毁、没有用户数据的 Debian 13 虚拟机上使用原生 root 模式。它会分配 loop 设备、挂载文件系统并在 chroot 内运行软件包维护脚本。先安装额外工具。

```sh
sudo apt-get install --no-install-recommends gdisk grub-pc-bin grub-efi-amd64-bin \
  grub2-common squashfs-tools mtools xorriso zstd util-linux fdisk dosfstools \
  mount initramfs-tools-core procps
ZSLMNAS_BUILDER=debian ./scripts/dist.sh full dist/native
```

原生方式可指定同一份只读签名缓存。直接调用 `make-image.sh` 时必须传入可信 `.deb`、已核实的 64 位十六进制 SHA-256 和不存在的 `.img` 文件名。直接调用默认 48 GiB，`--serial` 额外启用串口控制台。

## 只调试图形安装器

```sh
./scripts/build-installer.sh dist/ui
dist/ui/installer --preview dist/screens
```

预览使用内置测试设备，在新目录导出各阶段 PNG。实际安装仅在从安装介质启动的只读系统内运行，不能从宿主命令行传入目标磁盘。
