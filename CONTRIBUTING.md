# 参与开发

欢迎提交文档修正、复现用例、界面改进和经过验证的代码。项目采用 [MIT](LICENSE) 许可。提交前请确认自己有权提供相应内容。安全问题按[安全策略](SECURITY.md)私下沟通。

## 离线工作流

1. 从可信渠道核实构建机的 Go、GNU 工具和 dpkg。系统面向 Linux amd64，独立中继另提供 Linux arm64，Go 版本以 `go.mod` 为准。核对 [Go 官方归档摘要](https://go.dev/dl/) 与[补丁记录](https://go.dev/doc/devel/release)。不要依靠首次构建时的网络下载。
2. 在普通用户、无敏感数据的独立工作树中开发。无需安装 npm 包、Go 第三方模块或浏览器扩展。演示与测试可以使用临时目录和回环网络。
3. 小范围改动应附带对应测试。所有变更至少通过 Go 格式、静态分析与测试。修改桌面时还要在已确认来源的本地浏览器检查小屏、窗口切换、异常提示和键盘操作。修改特权代码请在隔离 Debian 测试机中验证。

```sh
gofmt -l cmd internal examples gnapp cloud tools/lab
./scripts/check.sh
./scripts/build.sh
(cd dist && sha256sum -c SHA256SUMS)
```

`gofmt -l` 应无输出。若安装了可信的 Node.js，检查脚本会执行 JavaScript 语法与键盘输入测试。没有 Node.js 时会明确显示跳过。并发检查使用本机已有的 C 编译器及对应开发文件，发行二进制始终禁用 cgo。

```sh
RACE=1 ./scripts/check.sh
```

默认程序使用 GNAPP/2，排除旧 GNAPP/1 和下载中心原型。离线脚本检查 NAS 的 Go 依赖图，禁止引入 `internal/market`、`internal/appsvc` 和 `internal/transfer`。如需单独运行原型测试，在加载 `scripts/offline.sh` 后使用 `go test -tags nasprototype ./internal/web`。`scripts/check.sh` 已覆盖这两种配置。

额外的中继弱网测试约需 60 秒。它让本机代理单向停止回包，检查心跳超时、访客断开和重新连接。可选的 ARM64 测试需要本机已有经核验的 `qemu-aarch64`。

```sh
. ./scripts/offline.sh
ZSLM_NAS_SLOW_NETWORK_TEST=1 go test -count=1 -run '^TestOneTunnelThroughProxy$' ./cloud/server
GOOS=linux GOARCH=arm64 go test -count=1 -timeout=6m -exec qemu-aarch64 ./cloud/... ./internal/netcfg
```

可选的扫码复测使用发行版提供的 `libzbar.so.0`。在安装了该库的 Linux 测试机上执行 `python3 -I tools/lab/check-otp.py`。它用公开固定样例检查 NAS 和中继的绑定内容，临时数据不会写入账户。产品不依赖该库。

浏览器测试需要 Node.js 22 或较新版本、相匹配的本机 Chromium 和 ChromeDriver。仅在独立测试环境启用驱动，监听回环地址。驱动可控制测试浏览器，用完后停止。以下两段分别在两个终端运行，路径按本机调整。

```sh
chromedriver --port=9515 --allowed-ips=127.0.0.1
```

```sh
BROWSER_BINARY=/usr/bin/chromium DRIVER_PORT=9515 DESKTOP=1 ./scripts/check.sh
```

可设置 `DESKTOP_CAPTURE=routes,memory` 等逗号分隔的名称只保存指定截图。`tests/desktop.mjs` 启动独立的演示子进程，`tests/relay.mjs` 通过 `tools/lab/relay` 验证中继面板、设备审批、网络试用和远程登录。两者只连接回环环境。按需将 `DESKTOP_SHOTS`、`RELAY_SHOTS` 和 `SITE_SHOTS` 设为不同的空目录，分别保存演示桌面、中继和官网截图。官网分别拍摄 1280 与 390 像素布局，使用空的发行列表。更新前检查画面不含密钥、密码或 Token。测试不接受任意 NAS 地址。不得把测试指向真实部署。浏览器测试与虚拟机验收的分工见[验证记录](docs/VALIDATION.md)。

### 单独复测桌面与中继

在 Debian 13 开发机上可让脚本启动独立驱动并自动回收临时目录。使用自己的构建，普通账户运行。`directories` 创建 154 个真实目录并复测分页编辑和删除 81 条规则中的末条，`large-lists` 使用只读测试数据核对长目录、账户、容器、256 条专属设置和 8,192 条位置记录的筛选与跳页，`file-jobs` 需要 Debian 的 `libarchive-tools`。`--relay-ui` 从本地源码离线编译测试程序并在回环地址启动临时中继。不需要安装 NAS 服务或准备磁盘镜像。

```sh
./scripts/build.sh dist/dev
./tools/lab/browser-test.sh --desktop full dist/dev/zslm-nas
./tools/lab/browser-test.sh --desktop directories dist/dev/zslm-nas
./tools/lab/browser-test.sh --desktop large-lists dist/dev/zslm-nas
./tools/lab/browser-test.sh --desktop file-jobs dist/dev/zslm-nas
./tools/lab/browser-test.sh --relay-ui
```

要复现长列表截图，先设置 `DESKTOP_SHOTS` 指向空目录。`directories` 生成 `directory-pages.png`，`large-lists` 生成 `permission-pages.png` 和 `tool-pages.png`。后两项使用模拟的账户、规则和目录，与实际文件操作分开测试。

使用 `full` 运行桌面主流程，使用 `website` 时在可执行文件后追加构建好的静态站点目录。可另设 `ZSLM_TEST_FULL_SCAN=1` 运行[大目录扫描专项](docs/VALIDATION.md#存储与软件管理)。

## 代码入口

| 路径 | 内容 |
| --- | --- |
| `cmd/zslm-nas` | 子命令、启动退出、身份及路径检查 |
| `internal/web`、`internal/web/static` | HTTP、会话、WebDAV、中文桌面和内置静态资源 |
| `internal/model`、`internal/secure` | 权限与状态、密码、动态口令、TLS、持久化 |
| `internal/vault` | 文件、分页、权限重验、暂存、回收站与分块上传 |
| `internal/host`、`internal/local` | Unix 套接字、阵列、主机服务、客户机和卷身份证明 |
| `cloud/server`、`cloud/link`、`cloud/protocol` | 自建中继、NAS 客户端、授权协议与证书策略 |
| `cloud/scripts`、`cloud/packaging` | 独立中继构建、发布、安装与卸载 |
| `internal/appliance`、`internal/netcfg` | 受管系统账户、补丁、驱动、网络和电源 |
| `internal/ups`、`internal/host` | NUT 采样、USB 驱动、关机策略、网卡试用、双向防火墙 |
| `internal/notify`、`internal/ports` | 个人收件箱与投递、HTTPS 端口试用与回滚 |
| `internal/sharing`、`internal/sftp` | 局域网服务配置、独立凭据、设备网关 |
| `internal/media` | DLNA 发现、内容目录和只读传输 |
| `gnapp/v2`、`cmd/gnapp`、`internal/shop`、`examples/notebook` | [GNAPP/2](docs/APPLICATIONS.md) 签名、目录、隔离执行与示例 |
| `internal/docker`、`internal/addon` | 受管容器、拉取、附加组件和授权模型 |
| `internal/market`、`internal/appsvc` | 暂停的扩展开发包，保留离线测试 |
| `internal/plugin`、`internal/transfer`、`internal/console` | 存储工具、暂停的下载原型、SSH 和图形会话 |
| `cmd/installer`、`installer` | 图形向导、磁盘选择、网络、只读引导环境 |
| `tools/lab`、`tools/ci`、`website` | 制镜虚拟机、测试监视器、发行流程、官网 |
| `packaging`、`scripts`、`tests` | Debian 安装与隔离、离线检查、浏览器验收 |

## 审查要点

- 保持前端无 CDN、后端无未审查依赖。新功能同时说明演示和正式服务的行为。禁止从请求接受 shell、任意系统路径、任意单元名或原始虚拟机 XML。
- 文件能力必须覆盖用户、组、显式拒绝、不可浏览祖先、设备令牌和插件路径。验证并发撤权、链接、挂载、无空间、写入失败、重试与中断残留。批量处理需限制资源。
- 存储变更必须有隔离的正反例，覆盖身份不明、盘名变化、降级、重复确认和交互中断。数据完整性优先于自动恢复。不要在开发机上调用真实的组阵、格式化或挂载操作。
- 新服务和附加组件按[应用数据定位](docs/ARCHITECTURE.md#应用数据定位)登记私有数据。验证全局和独立选池、改选后旧数据留在原池、离线不回退、卸载占用与重装。
- 更改持久化格式时写明备份、迁移和失败时的退出策略。更新部署脚本时验证新装、升级、手动停服后升级、卸载重装和保留数据。参照 [Debian 维护脚本说明](https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html)。
- 涉及受管系统时在独立虚拟机中测试，核对首次启动凭据唯一性、首次注册、个人 SSH 登录、禁用管理员、更新失败和重装。共享变更须覆盖目录隔离、撤权、异常重启、客户端实测与卸载后文件保留。
- 变更网卡和防火墙时，需在隔离系统中验证管理端口回退、SSH、外部规则保留和重启。电源策略必须检查市电、测试状态、过期样本、断联、低电量和恢复。虚拟网络要同时验证连接成功、删除后停止监听和不能绑定的地址。
- 使用[串行验收](docs/QEMU.md#串行验收)在一次性虚拟机上复测相关场景。请保留失败阶段、测试命令和可公开的结果。不要在有业务的设备上模拟断电、强制卸载或复用成员盘。
- 变更说明包括目标、风险、测试环境与结果、未测条件。截图和日志必须脱敏。不要提交生成的包、镜像、状态文件、密钥或测试缓存。

## 复现发行包

默认 `SOURCE_DATE_EPOCH=1798416000`。保持 Go、dpkg、xz 版本和源文件一致。Go 构建移除本地路径、VCS 信息和构建 ID。Debian 包统一记录时间和所有者。系统盘、UUID、镜像生成时间及 Debian 归档版本会变化，不要求 ISO 逐字节相同。

```sh
./scripts/dist.sh source dist/src
./scripts/dist.sh installer dist/a
v=$(./scripts/version.sh)
tar -xzf "dist/src/zslm-nas-$v-source.tar.gz" -C dist
(cd "dist/zslm-nas-$v-source" && ./scripts/dist.sh installer ../b)
cmp "dist/a/zslm-nas-$v-install-amd64.tar.gz" "dist/b/zslm-nas-$v-install-amd64.tar.gz"
```

另可一次复核源码、安装包、中继双架构包和官网，见[发行包复建](docs/RELEASE.md#离线复建)。

[本地构建](docs/BUILD.md) · [QEMU 测试](docs/QEMU.md) · [发行与签名](docs/RELEASE.md) · [部署官网](website/README.md)
