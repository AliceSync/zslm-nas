# 用 QEMU 试装和开发

在普通用户账户下运行。所有命令都从源码根目录执行。每个测试实例使用一个新的、权限为 `0700` 的目录，包含虚拟盘、固件状态、串口日志和本地 QMP 套接字。请勿将这些文件提交到 Git。

## 准备

在 Debian 13 上安装发行版软件包。已有镜像时不必先编译 Go。

```sh
sudo apt-get install --no-install-recommends qemu-system-x86 qemu-system-common \
  qemu-system-gui seabios ovmf util-linux python3 openssh-client
mkdir -p lab
v=$(./scripts/version.sh)
iso="$PWD/dist/full/go-nas-$v-install-amd64.iso"
(cd dist/full && sha256sum --ignore-missing -c SHA256SUMS)
```

也可以把 `iso` 指向[已核验](INSTALL.md#下载安装文件)的发行附件。只有使用本地构建时，才需要先执行 `./scripts/dist.sh full dist/full`。

## 一次完整试装

```sh
./scripts/qemu.sh install lab/first "$iso"
```

1. 默认使用 BIOS、2 核、4 GiB 内存、24 GiB 稀疏系统盘、VirtIO 网卡和 GTK 窗口。能访问 `/dev/kvm` 时自动使用 KVM，否则走 TCG。软件模拟启动较慢。
2. 在安装器里使用默认有线 DHCP。确认唯一的系统盘序列号为 `GONAS-QEMU-01`。输入设备名、确认清空，只操作此测试实例。等待「安装完成」，在安装器里关机。
3. 等待 QEMU 退出，再执行下方命令。`boot` 读取实例中保存的固件和磁盘类型，不再加载 ISO。

```sh
./scripts/qemu.sh boot lab/first
```

4. 控制台通常显示 `10.0.2.15`，宿主浏览器打开 [https://127.0.0.1:19443/](https://127.0.0.1:19443/)。核对虚拟控制台的 SHA-256 指纹，创建测试管理员。公网和局域网设备无法直接访问这个回环端口。
5. 确认网页「系统概览」显示真实 Debian 环境。重启后验证原账户仍可登录，首次注册不再开放。测试完成从「系统管理」关机。不要把含测试账户的虚拟盘重新分发。

网络采用 QEMU 用户态 NAT 并启用 `restrict=on`，默认阻止来宾主动访问外网。适合验证 DHCP、界面、文件、权限和服务。联网更新或公网下载失败在此配置下属预期。SSH 转发需启动时显式打开。不得将测试端口公开。

## 其他启动方式

```sh
# 把同一个 ISO 当作 U 盘，测试 UEFI、NVMe 和两块空白数据盘
GONAS_VM_FIRMWARE=uefi GONAS_VM_BUS=nvme GONAS_VM_DATA=2 \
  ./scripts/qemu.sh usb lab/efi "$iso"
# 完成安装并关机后，开放本机 SSH 转发
GONAS_VM_PORT=19444 GONAS_VM_SSH=12222 ./scripts/qemu.sh boot lab/efi

# 另建实例，测试 SATA 控制器
GONAS_VM_BUS=sata ./scripts/qemu.sh install lab/sata "$iso"

# 原始系统盘免安装，先从已验证附件解压，脚本复制到新目录再启动
xz -dk "dist/full/go-nas-$v-disk-amd64.img.xz"
./scripts/qemu.sh raw lab/raw "dist/full/go-nas-$v-disk-amd64.img"
```

- `GONAS_VM_BUS` 可选 `virtio`、`sata` 或 `nvme`。`GONAS_VM_DATA=0..4` 追加 20 GiB 空白盘，序列号从 `GONAS-DATA-1` 开始。它们用于选盘和 RAID 测试。只在可丢弃的测试环境中操作。
- `GONAS_VM_FIRMWARE=uefi` 使用 OVMF 4M 固件和实例专属变量副本。默认 `bios`。从既有实例启动时不用再次指定。
- `GONAS_VM_DISPLAY=gtk|sdl|none` 选择窗口或无头模式。`GONAS_VM_TCG=1` 禁用硬件加速。显示模式和转发端口每次启动都可指定。同时运行多个实例时使用不同的端口。
- 开启 SSH 转发后，首次连接前核对网页「管理员 SSH」中的主机密钥指纹。示例为 `ssh -p 12222 gna-alice@127.0.0.1`，用户名以页面为准。

## 无头控制

在第一个终端用 `GONAS_VM_DISPLAY=none ./scripts/qemu.sh install lab/headless "$iso"` 启动。在第二个终端按屏幕状态操作。截图名必须是未使用的 PNG 文件名，文件写在实例目录中。

```sh
python3 tools/lab/monitor.py lab/headless status
python3 tools/lab/monitor.py lab/headless shot boot.png
python3 tools/lab/monitor.py lab/headless key ret
python3 tools/lab/monitor.py lab/headless shot network.png
python3 tools/lab/monitor.py lab/headless click 860 700
```

`key` 使用 QEMU 键名，如 `tab`、`shift-tab`、`spc`、`ret`、`esc`。`click` 按安装器 1024 × 768 的逻辑坐标定位，自动换算显示器留边。请核对截图后再进行下一步，不要在命令行传密码。安装器中用「关机」退出。进入正式系统后可以用 `python3 tools/lab/monitor.py lab/headless powerdown` 请求 ACPI 正常关机。

## 可丢弃实例的注册测试

这会在**尚未初始化的专用测试实例**中真实注册管理员，并丢弃随机口令和密钥。不要用于还需继续登录的实例。在 `boot` 时设置 `GONAS_VM_SSH=12222`，从该虚拟机的显示器读取并核对证书摘要后执行。

```sh
python3 tools/lab/check-setup.py lab/headless '控制台显示的完整 SHA-256' \
  --port 19443 --ssh-port 12222 --consume-vm
```

检查四个并发请求是否只创建一个管理员、重复注册是否返回 409、网页登录、非 root SSH、sudo、root 远程登录策略和服务状态。不传 `--ssh-port` 时跳过 SSH 相关检查。

## 自动试装、RAID 与虚拟机

使用同一批次构建的完整发行目录、[制镜工具](BUILD.md)、Python 3.11 以上、Pillow、xorriso、unsquashfs、sfdisk、debugfs。先通过独立渠道核对清单。脚本只操作自己的临时虚拟盘，输出目录必须尚不存在。

```sh
v=$(./scripts/version.sh)
iso=dist/full/go-nas-$v-install-amd64.iso
image=dist/full/go-nas-$v-disk-amd64.img.xz
./tools/lab/verify-images.sh dist/full
ISO_SHA256=$(sha256sum "$iso" | cut -d' ' -f1)
IMAGE_SHA256=$(sha256sum "$image" | cut -d' ' -f1)
python3 -I -u tools/lab/smoke-iso.py "$iso" "$ISO_SHA256" --bus sata --screenshots lab/bios
python3 -I -u tools/lab/smoke-iso.py "$iso" "$ISO_SHA256" --uefi-usb --bus nvme --screenshots lab/usb
```

第一步只读核对 ISO、整盘和 Debian 包中的程序、服务、引导文件及未注册状态。两次试装分别检查欢迎页、网卡、选盘、清空确认、安装完成及移除介质后的 HTTPS 首启。

按[贡献指南](../CONTRIBUTING.md)启动专用 ChromeDriver，用 Node.js 22 或以上版本依次执行。路径和端口按需调整，测试后停止驱动。

```sh
export DRIVER_PORT=9515 BROWSER_BINARY=/usr/bin/chromium
node tools/lab/smoke-host.mjs --raid1 "$image" "$IMAGE_SHA256" lab/raid
node tools/lab/smoke-host.mjs --vm "$image" "$IMAGE_SHA256" lab/vm "$ISO_SHA256"
```

- `--raid1` 需至少 45 GiB 空闲空间。使用两块新的 20 GiB 虚拟数据盘，网页创建 MD RAID 1，等待同步，写入并回读文件，重启后比对成员、阵列、文件系统标识和内容。
- `--vm` 需至少 12 GiB。通过个人 Web SSH 登录，在来宾中用已核验 ISO 的 GRUB 文件生成测试光盘，验证无网络的嵌套虚拟机、关机保护和图形控制台键盘。未安装第三方来宾系统。
- 两项测试均校验 16 GiB 压缩整盘，完成后只保留测试截图。先审核截图再分享。

## 完整中继与网络测试

在 Linux amd64 上安装 Python 3.11 以上、OpenSSH 客户端、xz、Go 和本节前述 QEMU 工具。准备使用本次源码生成的 16 GiB 整盘压缩镜像与 amd64 中继包。从可信渠道核对两个 SHA-256。测试启动自己的虚拟机，没有指定现有系统、额外 IP 或设备的参数。

```sh
v=$(./scripts/version.sh)
s=$(./cloud/scripts/version.sh)
image=dist/full/go-nas-$v-disk-amd64.img.xz
kit=dist/server/go-nas-server-$s-linux-amd64.tar.gz
# 将下面两个变量设为已经独立核对的完整 SHA-256
python3 -I -u tools/lab/smoke-cloud.py "$image" "$IMAGE_SHA256" "$kit" "$KIT_SHA256"
```

建议为 `TMPDIR` 保留至少 12 GiB。脚本仅将 Web 和 SSH 转发到随机回环端口，QEMU 使用 `restrict=on`。它固定本次校验镜像的首次 HTTPS 证书，并通过该连接取得 SSH 指纹，随后用临时账户在**虚拟机内**执行 sudo 安装中继。勿在多人共享的构建机运行首次注册测试。

验收包含并发首次注册、系统身份、禁止 root 远程登录、中继安装与重装、独立设备审批、DoH 引导、认证代理、系统解析器、网页证书与登录、吊销、手动还原、真实等待 120 秒的自动回滚和离线备份。试验代理只支持本机两个固定目标。临时解析器证书仅交给来宾中的测试服务。测试结束后销毁虚拟机。无真实网络或公网证书签发。

## 无线测试

`./scripts/qemu-builder.sh --wifi-test` 编译带 `wifilab` 标记的测试并启动单独的无外网 QEMU。使用 Linux `mac80211_hwsim` 创建两块虚拟网卡，验证中文 SSID、WPA2 关联和用保存的配置重新连接。需要[制镜依赖](BUILD.md)，离线缓存需提前用 `--builder --wifi-lab` 填充。此测试不使用真实无线硬件。

## 常见问题

| 现象 | 检查 |
| --- | --- |
| 窗口打不开 | 安装 `qemu-system-gui`，或改用无头模式 |
| 端口已占用 | 更改 `GONAS_VM_PORT` 或 `GONAS_VM_SSH`，用新端口访问 |
| 找不到 EFI 固件 | 检查 `/usr/share/OVMF/OVMF_CODE_4M.fd` 和 `OVMF_VARS_4M.fd` |
| 看不到安装界面 | 等待介质校验，检查 `serial.log` 与屏幕截图，尝试 GRUB 的兼容显示选项 |
| 已有同名实例 | 用 `boot` 启动已有实例，或选择新目录重装。脚本拒绝覆盖原盘 |
| 虚拟机中的虚拟机很慢 | 检查嵌套虚拟化和 `/dev/kvm`，不支持时使用软件模拟 |
