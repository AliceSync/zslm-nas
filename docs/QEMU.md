# 用 QEMU 试装和开发

在普通用户账户下运行。所有命令都从源码根目录执行。每个测试实例使用一个新的、权限为 `0700` 的目录，包含虚拟盘、固件状态、串口日志和本地 QMP 套接字。请勿将这些文件提交到 Git。

## 准备

在 Debian 13 上安装发行版软件包。已有镜像时不必先编译 Go。

```sh
sudo apt-get install --no-install-recommends qemu-system-x86 qemu-system-common \
  qemu-system-gui seabios ovmf util-linux python3 openssh-client e2fsprogs
mkdir -p lab
v=$(./scripts/version.sh)
iso="$PWD/dist/full/zslm-nas-$v-install-amd64.iso"
(cd dist/full && sha256sum --ignore-missing -c SHA256SUMS)
```

也可以把 `iso` 指向[已核验](INSTALL.md#下载安装文件)的发行附件。只有使用本地构建时，才需要先执行 `./scripts/dist.sh full dist/full`。

## 一次完整试装

```sh
./scripts/qemu.sh install lab/first "$iso"
```

1. 默认使用 BIOS、2 核、4 GiB 内存、24 GiB 稀疏系统盘、VirtIO 网卡和 GTK 窗口。能访问 `/dev/kvm` 时自动使用 KVM，否则走 TCG。软件模拟启动较慢。
2. 在安装器里使用默认有线 DHCP。确认唯一的系统盘序列号为 `ZSLMNAS-QEMU-01`。按需填写系统分区大小或留空用整盘。输入设备名、确认清空，只操作此测试实例。等待「安装完成」，移除介质后选择「立即重启」或「关机」。测试脚本以 `-no-reboot` 启动，这两种操作在宿主上都会退出 QEMU。
3. 等待 QEMU 退出，再执行下方命令。`boot` 读取实例中保存的固件和磁盘类型，不再加载 ISO。

```sh
./scripts/qemu.sh boot lab/first
```

4. 控制台通常显示 `10.0.2.15`，宿主浏览器打开 [https://127.0.0.1:19443/](https://127.0.0.1:19443/)。核对虚拟控制台的 SHA-256 指纹，创建测试管理员。公网和局域网设备无法直接访问这个回环端口。
5. 新系统应显示 0 个存储池。请先在「存储管理」手动使用预留数据区或测试盘建池，再测试文件管理。打开「系统设置 → 关于系统」核对版本。重启后验证原账户仍可登录，首次注册不再开放。测试完成从「头像 → 系统操作」关机。不要把含测试账户的虚拟盘重新分发。

网络采用 QEMU 用户态 NAT 并启用 `restrict=on`，默认阻止来宾主动访问外网。适合验证 DHCP、界面、文件、权限和服务。公网更新需要联网，离线验证用下方的签名缓存。SSH 转发需启动时显式打开。不得将测试端口公开。

## 其他启动方式

```sh
# 把同一个 ISO 当作 U 盘，测试 UEFI、NVMe 和两块空白数据盘
ZSLMNAS_VM_FIRMWARE=uefi ZSLMNAS_VM_BUS=nvme ZSLMNAS_VM_DATA=2 \
  ./scripts/qemu.sh usb lab/efi "$iso"
# 完成安装并关机后，开放本机 SSH 转发
ZSLMNAS_VM_PORT=19444 ZSLMNAS_VM_SSH=12222 ./scripts/qemu.sh boot lab/efi

# 另建实例，测试 SATA 控制器
ZSLMNAS_VM_BUS=sata ./scripts/qemu.sh install lab/sata "$iso"

# 原始系统盘免安装，先从已验证附件解压，脚本复制到新目录再启动
xz -dk "dist/full/zslm-nas-$v-disk-amd64.img.xz"
./scripts/qemu.sh raw lab/raw "dist/full/zslm-nas-$v-disk-amd64.img"
```

- `ZSLMNAS_VM_BUS` 可选 `virtio`（VirtIO Block）、`scsi`（VirtIO SCSI）、`sata` 或 `nvme`。`ZSLMNAS_VM_DATA=0..10` 追加 20 GiB 空白盘，序列号从 `ZSLMNAS-DATA-1` 开始。它们用于选盘和 RAID 测试。只在可丢弃的测试环境中操作。
- `ZSLMNAS_VM_FIRMWARE=uefi` 使用 OVMF 4M 固件和实例专属变量副本。默认 `bios`。从既有实例启动时不用再次指定。
- `ZSLMNAS_VM_DISPLAY=gtk|sdl|none` 选择窗口或无头模式。`ZSLMNAS_VM_TCG=1` 禁用硬件加速。显示模式和转发端口每次启动都可指定。同时运行多个实例时使用不同的端口。
- 开启 SSH 转发后，首次连接前核对网页「管理员 SSH」中的主机密钥指纹。示例为 `ssh -p 12222 alice@127.0.0.1`，用户名以页面为准。

### 资源与端口

`ZSLMNAS_VM_OS_GIB` 只改变新建 ISO 实例的空白系统盘，16–128 GiB，默认 24 GiB。不改变整盘镜像或已有实例。`ZSLMNAS_VM_MIB` 接受 1536–8192 MiB。设置 `ZSLMNAS_VM_DATA_GIB` 将单块测试盘设为 2–20 GiB，默认 20。它只影响新建实例。数据盘默认 VirtIO，`ZSLMNAS_VM_DATA_BUS=sata` 最多 4 块，供测试机械盘计时器。不要把 QEMU 设备的待机计时结果作为实盘停转验证。

`ZSLMNAS_VM_SFTP` 指定本机回环端口，映射到来宾的 TCP 2022。它与 `ZSLMNAS_VM_SSH` 分开。使用 UEFI 时可通过 `ZSLMNAS_OVMF_DIR` 指向已核验发行包内含 `OVMF_CODE_4M.fd` 与 `OVMF_VARS_4M.fd` 的目录。只用可信的发行版工具和固件。

资源有限时，在支持 KVM 的独立测试虚拟机里通过 SSH 运行下述命令。只传入已核对的源码、镜像及摘要。构建和测试使用普通用户，`TMPDIR` 指向测试机的专用临时目录。禁止把宿主设备节点或原有虚拟盘作为测试输入。无需从管理面板删除磁盘。每个脚本独立启动全新来宾并清理自己的临时盘。

## 无头控制

在第一个终端用 `ZSLMNAS_VM_DISPLAY=none ./scripts/qemu.sh install lab/headless "$iso"` 启动。在第二个终端按屏幕状态操作。截图名必须是未使用的 PNG 文件名，文件写在实例目录中。

```sh
python3 tools/lab/monitor.py lab/headless status
python3 tools/lab/monitor.py lab/headless shot boot.png
python3 tools/lab/monitor.py lab/headless key ret
python3 tools/lab/monitor.py lab/headless shot network.png
python3 tools/lab/monitor.py lab/headless click 860 700
```

`key` 使用 QEMU 键名，如 `tab`、`shift-tab`、`spc`、`ret`、`esc`。`click` 按安装器 1024 × 768 的逻辑坐标定位，自动换算显示器留边。请核对截图后再进行下一步，不要在命令行传密码。安装器完成页默认选中「立即重启」，按左键可选「关机」。进入正式系统后可以用 `python3 tools/lab/monitor.py lab/headless powerdown` 请求 ACPI 正常关机。

在安装器确认「安装完成」后，可在另一个终端执行 `python3 -I tools/lab/monitor.py lab/headless unplug cd` 验证光盘能正常弹出。USB 模式用 `unplug usb`。然后执行 `finish reboot` 或 `finish off`。只有写入、检查、卸载均完成后才能移除介质。

## 可丢弃实例的注册测试

这会在**尚未初始化的专用测试实例**中真实注册管理员，并丢弃随机口令和密钥。不要用于还需继续登录的实例。在 `boot` 时设置 `ZSLMNAS_VM_SSH=12222`，从该虚拟机的显示器读取并核对证书摘要后执行。

```sh
python3 tools/lab/check-setup.py lab/headless '控制台显示的完整 SHA-256' \
  --port 19443 --ssh-port 12222 --consume-vm
```

检查四个并发请求是否只创建一个管理员、重复注册是否返回 409、网页登录、非 root SSH、与网页共用密码的 sudo、root 远程登录策略和服务状态。不传 `--ssh-port` 时跳过 SSH 相关检查。

## 分区与文件任务专项验收

这组命令用于可丢弃的测试机。与上一节的并发注册二选一。普通用户在仓库根目录运行，`iso` 为上文已核验的 ISO。需要本地 Go 和 OpenSSH。测试密钥、会话、随机密码和虚拟磁盘都留在私有临时目录，完成后关机并清理整个实例。

```sh
. ./scripts/offline.sh
lab=$(mktemp -d)
go build -trimpath -o "$lab/guestcheck" ./tools/lab/guestcheck
ssh-keygen -q -t ed25519 -N '' -f "$lab/guest.key"
export ZSLMNAS_VM_BUS=nvme ZSLMNAS_VM_FIRMWARE=uefi ZSLMNAS_VM_PORT=26643
export ZSLMNAS_VM_TRIAL_HTTP=1
ZSLMNAS_VM_OS_GIB=48 ./scripts/qemu.sh install "$lab/vm" "$iso"
```

选择 NVMe，系统分区设为 20 GiB，输入 `nvme0n1` 并确认。关机后用 `./scripts/qemu.sh boot "$lab/vm"` 启动实例。可在当前终端把此命令放到后台，保留环境变量。用新系统屏幕显示的完整 SHA-256 替换下方占位符。

```sh
pin='控制台证书摘要'
check_guest() { (cd "$lab" && ./guestcheck -pin "$pin" -case "$1"); }
check_guest setup
check_guest reserved-20
check_guest memory
check_guest firewall
```

- `reserved-20` 会清空指定预留分区，验证建池、重挂、删除、销毁、离线复用和再次创建，完成后留有 `spare` 池。其它布局分别使用 48 GiB 盘配 32 GiB 系统的 `reserved` 或 24 GiB 盘配 16 GiB 系统的 `reserved-16`。从全新实例开始。
- `memory` 检查容量单位，创建并启用 256 MiB。重启来宾，再运行 `check_guest memory-remove` 确认自动启用并清理。`firewall` 通过专用回环端口 26680 测试 HTTP 试用端口 17080、双向默认丢弃和超时回退，耗时超过两分钟。
- 多池测试另建临时目录、密钥和新实例。改用 `ZSLMNAS_VM_DATA=2 ZSLMNAS_VM_DATA_GIB=5 ./scripts/qemu.sh install "$lab/vm" "$iso"`。选择 NVMe 系统盘，留空容量。启动后用新指纹执行 `setup`、`pool`、`files`。只接受两块带预期序列号的 5 GiB 测试盘，建立 `stone`、`lake`，验证个人目录、跨池复制、归档和 SHA-512。
- 如从安装时就挂接上述两块测试盘并完成预留分区测试，在同一实例执行 `pool-with-spare` 和 `files`，共得到三个池。双池和三池实例都可运行 `member`，会新建随机普通测试账户并验证个人目录、重名文件、跨账户拒绝、回收站和按池配额。重启后运行 `homes` 检查原目录和副本。
- 在这个双池实例上可再运行下列命令。只复制示例公钥和签名包，私钥留在打包侧。`shop` 核对未信任时拒绝、授权实例和隔离执行。

```sh
./scripts/example-store.sh "$lab/example"
cp "$lab/example/publisher.pub" "$lab/example/catalog.pub" "$lab/"
cp "$lab/example/public/pocket-notes/0.9.0.gnapp" "$lab/notes.gnapp"
check_guest shop
```

## 自动试装、RAID 与虚拟机

使用同一批次构建的完整发行目录、[制镜工具](BUILD.md)、Python 3.11 以上、Pillow、xorriso、unsquashfs、sfdisk、debugfs。先通过独立渠道核对清单。`verify-images.sh` 离线比对安装包、ISO 和整盘镜像的构建标识、服务文件和关键程序，核对所需软件包、默认内核的 MD 阵列驱动、Docker 三个挂载点的启动条件与未初始化状态。它不会运行镜像内的程序。试装脚本只操作自己的临时虚拟盘，输出目录必须尚不存在。

```sh
v=$(./scripts/version.sh)
iso=dist/full/zslm-nas-$v-install-amd64.iso
image=dist/full/zslm-nas-$v-disk-amd64.img.xz
./tools/lab/verify-images.sh dist/full
ISO_SHA256=$(sha256sum "$iso" | cut -d' ' -f1)
IMAGE_SHA256=$(sha256sum "$image" | cut -d' ' -f1)
python3 -I -u tools/lab/smoke-iso.py "$iso" "$ISO_SHA256" --bus sata --finish reboot --screenshots lab/bios
python3 -I -u tools/lab/smoke-iso.py "$iso" "$ISO_SHA256" --member --screenshots lab/md
python3 -I -u tools/lab/smoke-iso.py "$iso" "$ISO_SHA256" --partition-member --bus nvme --system-gib 20 --screenshots lab/mdpart
python3 -I -u tools/lab/smoke-iso.py "$iso" "$ISO_SHA256" --uefi-cd --bus scsi --finish reboot --screenshots lab/scsi
python3 -I -u tools/lab/smoke-iso.py "$iso" "$ISO_SHA256" --uefi-usb --bus nvme --system-gib 16 --finish off --screenshots lab/usb
```

`--member` 在全新的私有稀疏盘中写入合成 MD 1.2 标识，`--partition-member` 使用旧表第 2 分区。两者均不使用宿主设备。测试确认默认保护、允许选择、额外警告、返回未写盘、重新确认、安装与 HTTPS 首启。该标识仅模拟非活动成员，完整阵列操作见下文。

默认由 `build-installer.sh` 生成参考画面。如构建时已将同一安装器的 `installer --preview 目录` 结果保留，可给每条 `smoke-iso.py` 命令加 `--reference 目录`。此时无需在试装机上安装字体和 Pillow。画面对比使用仓库内的 Go 标准库工具 `tools/lab/framecheck`，需安装与项目匹配的 Go。

第一步只读核对 ISO、整盘和 Debian 包中的程序、服务、引导文件及未注册状态。五次试装分别检查欢迎页、网卡、选盘、清空确认、安装完成及移除介质后的 HTTPS 首启。QMP 事件分别核对 `guest-reset` 和 `guest-shutdown`。`partition` 在带旧阵列分区的虚拟盘上选择 20 GiB 系统，`usb` 选择最低的 16 GiB，另三项使用整盘。关机后只读核对分区边界、预留区 PARTUUID 及文件系统、RAID 和交换区签名。

先按[贡献指南](../CONTRIBUTING.md)准备 Node.js 22 或以上版本、Chromium 与同版 ChromeDriver，虚拟机用例还需要 xorriso。使用普通用户依次执行。脚本自动启动独立回环驱动并清理测试配置。

```sh
./tools/lab/browser-test.sh --entry "$image" "$IMAGE_SHA256" lab/entry
./tools/lab/browser-test.sh --raid1 "$image" "$IMAGE_SHA256" lab/raid
ZSLMNAS_VM_DATA_GIB=2 ./tools/lab/browser-test.sh --rebuild "$image" "$IMAGE_SHA256" lab/rebuild
./tools/lab/browser-test.sh --vm "$image" "$IMAGE_SHA256" lab/vm "$ISO_SHA256"
./tools/lab/browser-test.sh --nested "$image" "$IMAGE_SHA256" lab/nested "$iso" "$ISO_SHA256"
```

- `--entry` 需至少 12 GiB。只用一块私有系统盘，测试浏览器首位管理员、控制台、同名 Web SSH、sudo、真实网页重启、上线提示与重新登录。
- `--raid1` 默认使用两块新的 20 GiB 虚拟数据盘，需至少 45 GiB 空间。空间有限可用 `ZSLMNAS_VM_DATA_GIB=2`，需至少 12 GiB。网页先核对从单盘到双盘的布局选项，再创建 MD RAID 1，等待同步，写入并回读文件，重启后比对成员、阵列、文件系统标识和内容。
- `--rebuild` 用三块 2 GiB 虚拟盘时需预留 18 GiB。先用接口创建含样本的 RAID 5，验证冷启动后关机。仅替换来宾系统盘，使用新证书重新注册管理员。用浏览器扫描、接管、卸载、重新挂载，验证读回后确认销毁。核对三盘可用的每一种 MD 布局，模拟未完成上传、二次确认卸载、旧 ext4 UUID 不匹配和离线复用，再用相同三盘重建 RAID 5。不会访问物理盘。
- `--vm` 需至少 12 GiB。先在两个浏览器标签页测试网页入口试用、取消、确认 10443 及恢复 443。通过个人 Web SSH 登录，在来宾中用已核验 ISO 的 GRUB 文件生成测试光盘，验证无网络的嵌套虚拟机与图形控制台键盘。来宾运行时分别请求宿主重启和关机，检查两次均被拒绝且原虚拟机保持运行。来宾正常退出后再验证宿主关机。未安装第三方来宾系统。
- `--nested` 至少预留 32 GiB，使用 20 GiB 虚拟数据盘，建议开启嵌套 KVM。使用同一版本的整盘与 ISO，并按上面的试装步骤准备 Go、字体与 Pillow，或追加 `--reference 目录`。外层作死Nas 从全新整盘启动，在独立数据池新建 16 GiB QCOW2 磁盘。浏览器通过 Web VNC 选择磁盘并离线安装。关机后弹出光盘，检查硬盘首启的字符画、指纹行、DHCP 租约及 HTTPS 注册状态。另接入用户态 NAT，核验从外层回环 18443 到内层 443 的证书及初始化响应。内层来宾运行时，使用 QMP 模拟外层主机的电源按钮。外层冷启动后查上次开机日志，确认 libvirt 正常关闭内层来宾。重新启动同一来宾，复核磁盘标识、端口映射和原证书，最后通过 ACPI 关机并删除临时来宾和池。
- 五项测试均校验 16 GiB 整盘或对应压缩包，完成后只保留测试截图。对照 `login.png`、`login-enter.png` 与双盘用例的 `reboot-login.png`，确认空回车和重启后仍显示地址和指纹。先审核截图再分享。

## 串行验收

普通用户从仓库根目录运行 `tools/lab/acceptance.py`。准备[上节的工具](#自动试装raid-与虚拟机)、OpenSSH 客户端、OVMF 和专用临时目录。用前面已核对的 `image` 和 `IMAGE_SHA256`。只使用本机输入，可直接给 16 GiB 的 `.img` 或 `.img.xz`。每次只启动一台外层测试机，压缩整盘只需解压一次。每项重新建立隔离环境。`smoke-storage.py` 的数据盘在串行测试中默认每块 2 GiB，AutoTask 用 4 GiB，容器用 5 GiB，虚拟硬件和网络探测用 7 GiB，嵌套安装用 20 GiB。

```sh
mkdir -p lab
python3 -I -u tools/lab/acceptance.py "$image" "$IMAGE_SHA256" lab/core --dry-run
python3 -I -u tools/lab/acceptance.py "$image" "$IMAGE_SHA256" lab/core
python3 -I -u tools/lab/acceptance.py "$image" "$IMAGE_SHA256" lab/storage --only fault raid5 rebuild
python3 -I -u tools/lab/acceptance.py "$image" "$IMAGE_SHA256" lab/iso \
  --iso "$iso" "$ISO_SHA256" --only member partition bios uefi usb vm nested
```

默认执行 `replace xfs availability accounts privacy sftp applications interfaces firewall hardware standby fault missing raid5 raid6 raid10 entry raid1 rebuild`。其中 `fault` 包括单盘、镜像成员故障和恢复，`rebuild` 替换系统盘并找回三盘阵列。传入下表中的可选材料会加入对应测试。使用 `--only` 时仅按给定顺序运行，仍须提供所需材料。加 `--dry-run` 只核对参数并显示计划。

| 附加选项 | 测试 |
| --- | --- |
| `--iso 安装镜像 SHA256`，可加 `--reference 预览目录` | `member partition bios uefi usb vm nested` |
| `--containers-mirror 目录` | `components`，[双池、商店和容器](#容器和应用联合测试) |
| `--infrastructure-mirror 目录` | `ups`，使用签名的 Debian NUT 包和本地测试端点 |
| `--autotask 原版发行包` | `autotask`，[组件安装、隔离、内嵌和恢复](#autotask) |
| `--probe 测试光盘 SHA256` | `link`，检查 [TCP 与 UDP 映射](#虚拟机端口映射) |
| `--sharing-mirror 目录`，见[共享缓存](#共享协议客户端) | `sharing` |
| `--zfs-mirror 目录`，见[维护缓存](#软件包安装和可选-openzfs-实验) | `packages zfs`，通过浏览器检查下载中止和 DKMS 编译 |
| `--relay AMD64中继归档 SHA256`，见[中继条件](#完整中继与网络测试) | `relay` |
| `--deb 本地NAS软件包 SHA256` | `lifecycle`，检查停服、移除与重装 |
| `--program 新安装包 SHA256` | `program`，在临时来宾中固定一次性实验公钥，测试签名更新和重启 |

开始时会输出解压后的整盘 SHA-256，可与制镜日志核对。按场景至少预留 16 至 24 GiB 临时空间，带 `zfs` 要求 26 GiB，带 `nested` 要求 36 GiB，带 `hardware` 要求 44 GiB。建议输出目录和 `TMPDIR` 在同一块测试盘。输出目录必须是新路径，失败即停。查看 `results.tsv`、同名日志和截图，在新目录用 `--only` 单独重跑。日志和截图仅限测试者查看。独立 Debian 安装试验另按下节执行。

临时测试机空间有限时可显式使用 `--sparse-lab`。仅适用于支持稀疏文件的独立测试盘，准备前须有 20 GiB，准备后须有 14 GiB。运行中若可用空间低于 4 GiB，会停止当前测试进程组。脚本保持原盘容量、校验和设备身份限制。

### 一次执行 35 项

先完成[完整发行校验](#自动试装raid-与虚拟机)，保留 `v`、`iso`、`image` 和两项摘要。准备同版本的[中继包](#中继包独立测试)、[全套离线缓存](BUILD.md#缓存与离线重建)、[无盘测试光盘及其摘要](#虚拟机端口映射)和[已复核的 AutoTask 包](AUTOTASK.md#复核发行版本)。示例使用本地构建或已从独立可信渠道核对过的发行清单。`cache` 指向同时含共享、UPS、容器和 OpenZFS 依赖的同一个目录。

```sh
(
  set -eu
  s=$(./cloud/scripts/version.sh)
  ./scripts/check-assets.sh --verify server "$s" dist/server
  relay=dist/server/zslm-nas-server-$s-linux-amd64.tar.gz
  kit=zslm-nas-$v-install-amd64
  pkg=lab/autotask/AutoTask-2.2.0-rc.1-linux-amd64.tar.gz
  run=$(mktemp -d lab/release.XXXXXXXX)
  deb=zslm-nas_${v}_amd64.deb
  tar -xOzf "dist/full/$kit.tar.gz" "$kit/$deb" >"$run/$deb"
  digest() { sha256sum "$1" | cut -d' ' -f1; }
  python3 -I -u tools/lab/acceptance.py "$image" "$IMAGE_SHA256" "$run/check" \
    --iso "$iso" "$ISO_SHA256" --probe lab/probe.iso "$PROBE_SHA256" \
    --sharing-mirror "$cache" --infrastructure-mirror "$cache" --zfs-mirror "$cache" \
    --containers-mirror "$cache" --relay "$relay" "$(digest "$relay")" --autotask "$pkg" \
    --deb "$run/$deb" "$(digest "$run/$deb")"
  cat "$run/check/results.tsv"
)
```

可在命令末尾添加 `--reference dist/screens` 使用同一安装器生成的[参考画面](BUILD.md)。`--dry-run` 只检查选择的用例，跳过文件解析、摘要校验和实际启动。专用 Debian 安装包、磁盘内核测试和无线网卡测试各自独立运行。

### 换盘、离线修复和程序更新

| 用例 | 核对内容 |
| --- | --- |
| `replace` | 网页诊断 MD 镜像故障，预览替换目标，一次密码确认，等待重建、完整检查、重启和文件读回 |
| `missing` | 重启时省略第二块测试盘，检查新盘更名后的序列号和身份。仅测试脚本内部设置 `ZSLMNAS_VM_MISSING=2` |
| `xfs` | 单盘和 MD 上的 XFS、导入与中文显示名。对临时 `vda` 的文件系统事件增加延迟，核对 XFS 与 ext4 首次挂载。另在临时 ext4 制造可复查的计数错误，测试网页离线检查和修复 |
| `zfs` | 安装 DKMS 模块，重启后测试镜像、Stripe、RAIDZ、故障隔离、按 GUID 换盘、重建和 Scrub |

`program` 是可选的第 36 项。需要支持网页更新的旧测试镜像和不同源码、构建时间更晚的安装包。校验原始镜像和安装包的 SHA-256，再执行以下命令。实验脚本只给临时来宾信任临时密钥，签名后删除私钥。请勿拿生产密钥做实验。

```sh
v=$(./scripts/version.sh)
kit="dist/installer/zslm-nas-$v-install-amd64.tar.gz"
python3 -I -u tools/lab/acceptance.py "$old_image" "$OLD_IMAGE_SHA256" lab/update \
  --program "$kit" "$NEW_INSTALLER_SHA256" --only program
```

测试会经浏览器上传、核对签名预览、等待独立服务更新，拒绝重复提交，重启后比对账户、证书、构建号和测试文件，最后撤销实验公钥。测试旧镜像应按默认账户初始化流程新建，勿指向存量 NAS。

### 容器和应用联合测试

准备带 `--containers-lab` 的 Debian 离线缓存。此项要求本地 Linux amd64、Go 和 SSH，使用新建的 NVMe 来宾和两块 5 GiB 虚拟盘。以下命令不下载任何外部镜像。

```sh
python3 -I tools/debian-mirror.py --verify-only --containers-lab "$cache"
python3 -I -u tools/lab/acceptance.py "$image" "$IMAGE_SHA256" lab/components \
  --containers-mirror "$cache" --only components
```

测试创建第二位管理员和普通用户，验证个人视图、额度、跨池文件任务及交换文件。来宾仅从已核对的 Debian 归档安装 Docker 组件。测试用 HTTPS 仓库在来宾的独立网络命名空间中，仅提供由本项目编译的静态程序和签名示例目录。签名私钥保留在私有临时目录，测试 CA 只进入可丢弃的来宾。

在 ext4 和 XFS 上各建一个测试池，使用 overlay2 运行同一容器。验证运行库未激活时 Docker 服务和套接字均不启动，激活时三个挂载点都指向目标池。切换到空库再切回，核对镜像保留、跨池专属卷、容器重启、占用拦截和空库释放。关机断开运行库所在的第二块虚拟盘，再开机检查原库告警、禁止启用、系统盘和全局池无替代库。关机接回原盘后再验证自启。额外创建一个带匿名卷的非受管容器，验证移除容器后保留该卷仍能阻止释放库。

隔离环境内的代理只能连接本次测试仓库。通过仓库看到的来源地址核验在线目录使用全局代理、Docker 单独直连、Docker 跟随全局，以及清空全局代理后只为 Docker 启用专用代理。模拟专用代理离线时，验证拉取失败且没有改走可用的全局代理或直连。

检查离线和在线应用审核、执行与撤权，拉取期间拒绝竞争分配、取消拉取、容器启停、日志、卷、端口、资源、外部容器保护。冷启动后核对个人目录、交换文件和容器自启。只在自动创建的来宾内运行，切勿向日常系统安装测试证书。

## 单独测试 Debian 安装包

使用普通账户、[制镜工具和已验证的本地缓存](BUILD.md#缓存与离线重建)，为稀疏磁盘、引导环境和临时文件预留 30 GiB。安装包和工作树应来自同一版本。先通过可信渠道核对压缩包的 SHA-256 并设置 `KIT_SHA256`。

```sh
kit=dist/installer/zslm-nas-$(./scripts/version.sh)-install-amd64.tar.gz
./tools/lab/smoke-debian.sh "$kit" "$KIT_SHA256" "$HOME/zslm-nas-archive"
```

脚本以普通用户顺序启动三个无网卡的临时来宾。只有第一次启动挂接只读构建输入。

1. 使用 Debian 签名缓存准备全新系统，预装依赖。
2. 在临时 QCOW2 写入层中启动 systemd，从虚拟串口执行 `install.sh --dedicated`。先验证摘要错误、控制台策略冲突、已有 Docker 数据、containerd 配置或 ZFS 生成器时，安装会停止并保留原有数据、SSH 和 APT 配置。再按 `START.txt` 的摘要安装。检查 XFS 工具、Docker 启动条件、备份、服务、定时器、root 策略、登录提示和 HTTPS 首次注册状态。
3. 用同一写入层重新启动，确认内核启动标识已变化、证书指纹保持不变，再次检查服务和网页。安装后和冷启动后均使用 `virsh` 验证 `qemu:///system`、默认连接及空虚拟机清单。核对 systemd 依赖关系，并在两次关机后检查串口上的来宾清单查询结果。即使关机脚本返回成功，跳过查询也会判失败。

测试不从公网下载缺失的依赖。不要在宿主机单独运行 `guest-debian.sh`。

## 存储池和保护测试

沿用上面的 `image`、`IMAGE_SHA256`，使用本机 OpenSSH 客户端和至少 72 GiB 空闲空间。只接受已校验的整盘镜像，脚本创建新实例、三块 20 GiB 空白盘和仅回环可见的管理端口。每轮结束都销毁虚拟盘。禁止在多人共用的宿主执行。

```sh
python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256"
```

- 验证并发注册、个人 SSH、sudo、登录提示、HTTP 跳转、HTTPS 端口试用和 systemd 维护计划。手动试验可设置 `ZSLMNAS_VM_HTTP`、`ZSLMNAS_VM_ALT` 两个不同的空闲宿主端口，分别映射来宾 80 和 10443。使用 NAT 时自行打开映射后的 HTTPS 地址。
- 检查 SMART 调度与采样流程。QEMU 虚拟盘没有真实硬件健康数据。验证单盘建池、文件与回收站阻止删除、清空后释放。
- 仅在脚本创建的虚拟机里核对两块盘的序列号和阵列 UUID，再让一块镜像成员模拟故障。检查写入拒绝、撤销发布、只读挂载和告警。重新加入成员并等候重建，关机再启动，确认保护记录和写入限制一直保留至管理员手动核验。

### 可访问性、共享与休眠

以下四条命令分别创建新来宾。可访问性测试至少预留 12 GiB，隐私与 SFTP 各增加一块 2 GiB 测试盘，共需 14 GiB。休眠测试使用一块 4 GiB SATA 数据盘，共需 16 GiB。脚本自行分配回环端口，使用本机 OpenSSH 客户端和临时密钥。

```sh
python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --availability
ZSLMNAS_VM_DATA_GIB=2 python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --privacy
ZSLMNAS_VM_DATA_GIB=2 python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --sftp
ZSLMNAS_VM_DATA_GIB=4 python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --standby
```

- `--availability` 直接读取来宾的 TTY1 与 TTY2 画面。校验证书更换、网页停服与重启后各终端仅显示一枚对应的指纹。另测校时、证书与通知历史损坏、SSH 重连。检查安装包不启用下载服务与应用执行器。
- `--privacy` 从管理员、目录所有者和用户组成员三个视角检查目录权限和回收站。冷启动后检查夜间主题、栏色、图标和目录快捷方式。移出用户组后核对旧会话失效、路径隐藏与管理员全局恢复的内容。
- `--sftp` 用独立设备公钥检查限目录访问、撤销空闲会话、新建文件、拒绝覆盖和删除、停用与管理入口隔离。
- `--standby` 验证设备与策略绑定、拒绝系统盘、冷启动和禁用命令。另在真实硬件上核实实际待机和唤醒。

### 存储工具、网卡、防火墙与 UPS

`--applications` 检查三种存储工具的进程隔离、报告分池绑定、双账户私有报告、计划、撤权、重启和完整性基线。`--interfaces` 检查双网卡共存、DHCP、独立静态地址与 120 秒回滚。`--firewall` 检查独立 nftables 表、默认丢弃、SSH 和网页放行，试用和确认 HTTP 端口、重启后保持、取消与 HTTPS 冲突回退。请勿同时在来宾内手工修改网卡或启停服务。

`--infrastructure-lab` 从 Debian 官方签名归档准备 NUT 测试所需的本地缓存。已有相同选项的完整缓存时先加 `--verify-only`。仅在临时来宾内安装。验证 dummy-ups、upsd、本机驱动套接字、状态过期、证书校验、掉电重复确认和正常关机。

USB 测试使用来宾内核的 `dummy_hcd` 和 [HID gadget](https://docs.kernel.org/usb/gadget_hid.html)，仅绑定虚拟控制器 `dummy_udc.0`。测试设备只提供 [UPS 状态和电量](https://github.com/networkupstools/nut/blob/v2.8.1/drivers/apc-hid.c)，用 Debian 的 `usbhid-ups` 读取。测试关机由独立的 NUT TLS 用例触发。实体 USB UPS 仍需按具体型号验证。

```sh
python3 -I -u tools/lab/acceptance.py "$image" "$IMAGE_SHA256" lab/controls \
  --only applications interfaces firewall
python3 -I tools/debian-mirror.py --infrastructure-lab lab/power-debian
python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --ups-mirror lab/power-debian
```

### AutoTask

准备[已复核的标准版 Linux amd64 归档](AUTOTASK.md#复核发行版本)和浏览器测试环境。测试使用隔离来宾，真实安装、重启并卸载组件。覆盖未选池拦截、专属池、离线拦截、改用全局池、错误包拒绝、普通用户权限、隔离挂载、内嵌界面、任务保留及损坏修复。脚本预览并运行一对本地事件任务，检查只触发一次、重启后历史可读和临时密钥不出现在面板与日志中。不要传入个人任务或凭据。

```sh
pkg=lab/autotask/AutoTask-2.2.0-rc.1-linux-amd64.tar.gz
python3 -I -u tools/lab/acceptance.py "$image" "$IMAGE_SHA256" lab/addon-check \
  --only autotask --autotask "$pkg"
```

### 本地候选包与其他 RAID 等级

`--candidate-deb` 用于测试本仓库构建的可信软件包。先核对构建结果，将 SHA-256 写入 `DEB_SHA256`。脚本在来宾中以 root 再次核对摘要和包名，再用 dpkg 安装，随后用原证书和账户登录。校验和只能验证文件一致，自行核对来源和构建环境。

```sh
./scripts/build.sh dist/candidate
deb=dist/candidate/zslm-nas_$(./scripts/version.sh)_amd64.deb
python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --candidate-deb "$deb" "$DEB_SHA256"
ZSLMNAS_VM_DATA_GIB=2 python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --candidate-deb "$deb" "$DEB_SHA256" --lifecycle
python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --initial-sync 5
```

`--lifecycle` 使用一块系统盘和一块数据盘。按上述示例至少预留 14 GiB。检查运行时升级、手动停服后升级、移除软件包和重新安装，核对 SSH、原管理员、证书、文件、登录提示和维护定时器。每步都针对脚本启动的一次性来宾。

`--initial-sync` 测试阵列创建、读写和空池删除，可与候选包组合。RAID 0 没有冗余同步阶段，其余布局要等内核完成初次同步。以下空间包含临时系统盘。使用小盘时在命令前添加 `ZSLMNAS_VM_DATA_GIB=2`。

| RAID 级别 | 空盘数 | 默认至少预留 | 使用小盘至少预留 |
| --- | --- | --- | --- |
| 0、1 | 2 | 52 GiB | 16 GiB |
| 4、5 | 3 | 72 GiB | 18 GiB |
| 6、10 | 4 | 92 GiB | 20 GiB |

### 管理员授权与回收

使用 12 GiB 临时空间。脚本创建一名普通用户，检查管理接口和终端访问限制、TOTP 绑定标签、动态口令和恢复码只能使用一次，再提升为管理员。使用独立生成的临时密钥和当前密码验证 SSH、sudo、个人主目录与一键 Web SSH。

```sh
python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --accounts
```

保持终端打开时降级该账户，核对旧网页会话、系统登录会话、长期和临时公钥均被撤销。重新提升后，再检查重置密码、重新登录及禁用。测试不操作宿主账户，也不尝试 root 登录。

### 旧池接管与虚拟硬件

`--rebuild` 使用三块数据盘，示例每块 2 GiB，临时空间至少 18 GiB。用默认的 20 GiB 数据盘时需 72 GiB。虚拟硬件的盘数和空间要求见下文。

```sh
ZSLMNAS_VM_DATA_GIB=2 python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --rebuild
ZSLMNAS_VM_DATA_GIB=7 python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --hardware
```

- `--rebuild` 建立带文件的 MD RAID 5，验证手动卸载后重启保持离线。保留三块数据盘，用已验证的全新系统盘替换临时系统盘。核对新身份、三块成员保护、重新发现、拒绝过期凭据、接管和内容读回。验证清空需要管理员密码、普通卸载拒绝待续传文件、强制卸载保留已发布文件、身份过期的池不可挂载但可单独清理，释放后的盘依次重用为单盘 ext4 和 RAID 5。
- `--hardware` 单独执行需要 40 GiB 可用临时空间，使用四块 7 GiB 稀疏测试盘。以 libvirt 核对专属池、拒绝系统盘、ISO 副本、中文路径、RAW、QCOW2、总线、CPU 拓扑、固件、外设、编辑回滚和挂载依赖。运行、暂停和自启状态阻止卸载。关机并停用自启后可临时卸载，挂接及断开的镜像均阻止删除池，池离线时来宾不能启动。暂停来宾后还检查重启和关机请求均被拒绝、重启等待记录清理、原来宾可以继续运行。另测试 DHCP、默认和自建网络、路由、隔离、桥接、多网卡、端口释放和停网。完整安装和 VNC 见 `--nested`。

### 虚拟机端口映射

先准备[已验证的 Debian 构建缓存](BUILD.md#缓存与离线重建)，并设置 `cache`、`iso`、`image` 及各自已核实的摘要。需要 `xorriso`、`cpio`、`kmod`、`xz`、`gzip` 和项目指定的 Go 工具链。下列命令在私有目录生成无持久数据的测试光盘。用全新目录，勿指向系统根目录或已有文件。

```sh
python3 -I tools/debian-mirror.py "$cache" --builder --verify-only --seed lab/probe-seed
./tools/lab/make-network-probe.sh lab/probe-seed "$iso" "$ISO_SHA256" lab/probe.iso
PROBE_SHA256=$(sha256sum lab/probe.iso | cut -d' ' -f1)
python3 -I -u tools/lab/acceptance.py "$image" "$IMAGE_SHA256" lab/link \
  --probe lab/probe.iso "$PROBE_SHA256" --only link
```

检查传入和返回的 TCP 与 UDP 数据，并在客户机关机后检查端口释放。外层 QEMU 保持 `restrict=on`。测试只在来宾中临时补上默认路由供 `passt` 使用，不改变宿主网络。

### 共享协议客户端

```sh
python3 -I tools/debian-mirror.py --sharing-lab lab/sharing-debian
ZSLMNAS_VM_DATA_GIB=2 python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --sharing-mirror lab/sharing-debian
```

第一条从 Debian 官方签名源准备缓存，已有完整缓存时加 `--verify-only`。第二条命令使用一块 2 GiB 数据盘，至少预留 14 GiB 临时空间。仅在来宾中安装服务与客户端，用独立网络命名空间模拟允许和拒绝的设备。检查 WebDAV 独立凭据、配额、DLNA 授权与撤销，SMB、NFSv4 和显式 FTPS 的目录边界、只读、冷启动与撤权。卸载时核对监听和挂载已清理、原文件保留。SFTP 单独执行 `--sftp`。

### 软件包安装和可选 OpenZFS 实验

同时传入 `--zfs-mirror` 和 `--containers-mirror` 并指向同一个完整缓存时，串行验收另外检查 ZFS 上的 Docker 运行库。单独运行时在 `--zfs-mirror 目录` 后加 `--zfs-containers`。镜像仅含仓库内离线编译的验证程序，测试 vfs 容器执行、保留、重开、空库释放和删除存储池。

另准备一个独立的受信 Debian 缓存。第一条命令访问官方源，核验发行版签名和摘要。已有同选项的缓存可加 `--verify-only` 进行离线核对。使用非默认密钥环时，两条命令均加 `--keyring 路径`。索引过期时更新缓存，不要关闭校验。

```sh
python3 -I tools/debian-mirror.py --zfs-lab lab/zfs-debian
python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --package-mirror lab/zfs-debian
python3 -I -u tools/lab/smoke-storage.py "$image" "$IMAGE_SHA256" --zfs-mirror lab/zfs-debian
```

两个测试分别创建新来宾，APT 经测试用 HTTPS 和 CONNECT 代理访问归档，再次校验发行签名。临时源、凭据、测试程序和信任配置都不进入正式镜像。

- `--package-mirror` 需项目指定的 Go 工具链和 12 GiB 临时空间。用 `aptlab` 标记编译维护引擎的独立测试，保持生产代码的源配置校验，仅为本次测试将 APT 传输切换到本地受信归档。实际预览、安装 `make`，核对会话绑定、dpkg 版本和网页包清单。
- `--zfs-mirror` 使用同一 Go 工具链和维护引擎预览并安装 OpenZFS、DKMS 和内核头文件，核对全部变更的版本、重启前后的内核模块、加载服务与自动导入保护。软件模拟编译模块耗时较长。测试双盘镜像、按 GUID 导入、健康池冷启动后自动挂载、临时离线一块镜像成员、降级保护、重新上线后重启仍保持保护、手动恢复、数据读回及快照保护，再检查单盘、Stripe、双盘和三盘镜像、RAIDZ1/2/3 及其最小盘数、重新导入、空池删除和成员复用。测试复用五块稀疏盘，默认需 112 GiB 可用空间。设 `ZSLMNAS_VM_DATA_GIB=2` 时需 22 GiB。
- 在上述任一命令追加 `--web-maintenance`，使用真实 HTTPS 管理接口配置代理、预览与确认。仅在一次性来宾的手动维护单元加载测试引擎，替换软件源传输。检查会话绑定、进度、系统日志、任务归档、重复预览与 dpkg 版本。`--package-mirror` 另测服务启动失败、旧停止凭据、下载中止与重试。`--zfs-mirror` 另测实际编译阶段和 CPU 用时。

#### 用浏览器核对维护任务

按[自动试装](#自动试装raid-与虚拟机)准备 Chromium 和 ChromeDriver。下面每个新目录只保留截图，运行前不要创建。需要与上述命令相同的 Go 工具链和签名缓存。使用 2 GiB 数据盘时为 OpenZFS 测试预留至少 22 GiB。

```sh
./tools/lab/browser-test.sh --maintenance "$image" "$IMAGE_SHA256" lab/stop --package-mirror lab/zfs-debian
ZSLMNAS_VM_DATA_GIB=2 ./tools/lab/browser-test.sh --maintenance "$image" "$IMAGE_SHA256" lab/compile --zfs-mirror lab/zfs-debian
```

第一项停在受控的归档下载请求，截图为 `download.png`。点击「强制停止」后核对任务号、日志与回退状态，再重试安装。第二项在真实 DKMS 执行时检查进度条、累计 CPU 用时增长、保留展开的执行详情，截图为 `progress.png`。两项均检查用户日志和系统日志中的任务编号。

## 中继包独立测试

用普通用户在 Linux 上运行，需要 Python 3.11 以上和来自可信渠道的发行包 SHA-256。脚本检查包内清单、版本和 ELF 架构，在随机回环端口验证首次配置、重复初始化拒绝、文件权限、两套证书、TLS 1.3 及访问入口隔离。不会安装服务或更改主机配置。

```sh
s=$(./cloud/scripts/version.sh)
python3 -I -u tools/lab/smoke-server.py \
  "dist/server/zslm-nas-server-$s-linux-amd64.tar.gz" "$AMD64_SHA256"
# 在 AMD64 上用已验证的本机 QEMU 用户模式测试 ARM64。原生 ARM64 去掉 --emulator 参数。
python3 -I -u tools/lab/smoke-server.py \
  "dist/server/zslm-nas-server-$s-linux-arm64.tar.gz" "$ARM64_SHA256" \
  --emulator /usr/bin/qemu-aarch64
```

## 完整中继与网络测试

测试为虚拟机增加独立的 2 GiB 空盘。首次注册后核对系统盘、测试盘标识和容量，手工建池流程通过 API 建立 `spare`，核对个人目录，文件读写在该测试池上完成。

在 Linux amd64 上安装 Python 3.11 以上、OpenSSH 客户端、xz、Go 和本节前述 QEMU 工具。准备使用本次源码生成的 16 GiB 整盘压缩镜像与 amd64 中继包。从可信渠道核对两个 SHA-256。测试启动自己的虚拟机，没有指定现有系统、额外 IP 或设备的参数。

```sh
v=$(./scripts/version.sh)
s=$(./cloud/scripts/version.sh)
image=dist/full/zslm-nas-$v-disk-amd64.img.xz
kit=dist/server/zslm-nas-server-$s-linux-amd64.tar.gz
# 将下面两个变量设为已经独立核对的完整 SHA-256
python3 -I -u tools/lab/smoke-cloud.py "$image" "$IMAGE_SHA256" "$kit" "$KIT_SHA256"
```

建议为 `TMPDIR` 保留至少 12 GiB。脚本仅将 Web 和 SSH 转发到随机回环端口，QEMU 使用 `restrict=on`。它固定本次校验镜像的首次 HTTPS 证书，并通过该连接取得 SSH 指纹，随后用临时账户在**虚拟机内**执行 sudo 安装中继。勿在多人共享的构建机运行首次注册测试。

验收包含并发首次注册、系统身份、禁止 root 远程登录、中继安装与重装、独立设备审批、DoH 引导、认证代理、系统解析器、网页证书与登录、吊销、手动还原、真实等待 120 秒的自动回滚和离线备份。试验代理只允许测试服务的固定目标。临时证书仅交给来宾中的测试服务。网页验证邮箱后开启二步验证，检查登录、注销其他会话以及验证码防重放。上传测试文件后，核对系统名称、测试 SMTP、Bark、ntfy 和 Gotify 四个独立接收端及投递记录。测试结束后销毁虚拟机。无真实网络或公网证书签发。

## 最小 MD 实验

只想检查阵列创建与离线复用时，可单独执行 `./scripts/qemu-builder.sh --disk-test`。它使用 Debian 签名工具和专用 `disklab` 测试程序启动无网卡的临时来宾，创建四块 1 GiB 稀疏虚拟盘。测试在识别专用内核标记和全部序列号后才写入。检查单盘 ext4 及不同盘数的 RAID 0/1/4/5/6/10、卸载与复用。使用离线缓存时指定 `ZSLMNAS_DEBIAN_MIRROR=file://绝对路径`，提前用 `--builder --disk-lab` 准备缓存。

## 无线测试

`./scripts/qemu-builder.sh --wifi-test` 编译带 `wifilab` 标记的测试并启动单独的无外网 QEMU。使用 Linux `mac80211_hwsim` 创建两块虚拟网卡，验证中文 SSID、WPA2 关联和用保存的配置重新连接。需要[制镜依赖](BUILD.md)，离线缓存需提前用 `--builder --wifi-lab` 填充。此测试不使用真实无线硬件。

## 常见问题

| 现象 | 检查 |
| --- | --- |
| 窗口打不开 | 安装 `qemu-system-gui`，或改用无头模式 |
| 端口已占用 | 更改 `ZSLMNAS_VM_PORT` 或 `ZSLMNAS_VM_SSH`，用新端口访问 |
| 找不到 EFI 固件 | 检查 `/usr/share/OVMF/OVMF_CODE_4M.fd` 和 `OVMF_VARS_4M.fd` |
| 看不到安装界面 | 等待介质校验，检查 `serial.log` 与屏幕截图，尝试 GRUB 的兼容显示选项 |
| 已有同名实例 | 用 `boot` 启动已有实例，或选择新目录重装。脚本拒绝覆盖原盘 |
| 虚拟机中的虚拟机很慢 | 检查嵌套虚拟化和 `/dev/kvm`，不支持时使用软件模拟 |
