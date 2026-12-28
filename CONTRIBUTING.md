# 参与开发

欢迎提交文档修正、复现用例、界面改进和经过验证的代码。项目采用 [MIT](LICENSE) 许可。提交前请确认自己有权提供相应内容。安全问题按[安全策略](SECURITY.md)私下沟通。

## 离线工作流

1. 从可信渠道核实构建机的 Go、GNU 工具和 dpkg。0.2.2 用 Linux amd64、Go 1.27.5 构建。核对 [Go 官方归档摘要](https://go.dev/dl/) 与[补丁记录](https://go.dev/doc/devel/release)。不要依靠首次构建时的网络下载。
2. 在普通用户、无敏感数据的独立工作树中开发。无需安装 npm 包、Go 第三方模块或浏览器扩展。演示与测试可以使用临时目录和回环网络。
3. 小范围改动应附带对应测试。所有变更至少通过 Go 格式、静态分析与测试。修改桌面时还要在已确认来源的本地浏览器检查小屏、窗口切换、异常提示和键盘操作。修改特权代码请在隔离 Debian 测试机中验证。

```sh
gofmt -l cmd internal
./scripts/check.sh
./scripts/build.sh
(cd dist && sha256sum -c SHA256SUMS)
```

`gofmt -l` 应无输出。若安装了可信的 Node.js，检查脚本会执行 JavaScript 语法与键盘输入测试。没有 Node.js 时会明确显示跳过。并发检查使用本机已有的 C 编译器及对应开发文件，发行二进制始终禁用 cgo。

```sh
RACE=1 ./scripts/check.sh
```

浏览器测试需要 Node.js 22 或较新版本、相匹配的本机 Chromium 和 ChromeDriver。仅在独立测试环境启用驱动，监听回环地址。驱动可控制测试浏览器，用完后停止。以下两段分别在两个终端运行，路径按本机调整。

```sh
chromedriver --port=9515 --allowed-ips=127.0.0.1
```

```sh
BROWSER_BINARY=/usr/bin/chromium DRIVER_PORT=9515 DESKTOP=1 ./scripts/check.sh
```

`tests/desktop.mjs` 启动独立的演示子进程并只连接回环地址。测试不接受任意 NAS 地址。不得把测试指向真实部署。浏览器测试与虚拟机验收的分工见[验证记录](docs/VALIDATION.md)。

## 代码入口

| 路径 | 内容 |
| --- | --- |
| `cmd/go-nas` | 子命令、启动退出、身份及路径检查 |
| `internal/web`、`internal/web/static` | HTTP、会话、WebDAV、中文桌面和内置静态资源 |
| `internal/model`、`internal/secure` | 权限与状态、密码、动态口令、TLS、持久化 |
| `internal/vault` | 文件、分页、权限重验、暂存、回收站与分块上传 |
| `internal/host`、`internal/local` | Unix 套接字、阵列、主机服务、客户机和卷身份证明 |
| `internal/appliance`、`internal/netcfg` | 受管系统账户、补丁、驱动、网络和电源 |
| `internal/media` | DLNA 发现、内容目录和只读传输 |
| `gnapp`、`cmd/gnapp`、`examples/wordcount` | [安装包格式与 SDK](docs/APPLICATIONS.md)、签名工具与示例 |
| `internal/market`、`internal/appsvc` | 信任登记、版本历史、用户数据及隔离应用 |
| `internal/plugin`、`internal/transfer`、`internal/console` | 工作进程与代理、下载、SSH 和图形会话 |
| `packaging`、`scripts`、`tests` | Debian 安装与隔离、离线检查、浏览器验收 |

## 审查要点

- 保持前端无 CDN、后端无未审查依赖。新功能同时说明演示和正式服务的行为。禁止从请求接受 shell、任意系统路径、任意单元名或原始虚拟机 XML。
- 文件能力必须覆盖用户、组、显式拒绝、不可浏览祖先、设备令牌和插件路径。验证并发撤权、链接、挂载、无空间、写入失败、重试与中断残留。批量处理需限制资源。
- 存储变更必须有隔离的正反例，覆盖身份不明、盘名变化、降级、重复确认和交互中断。数据完整性优先于自动恢复。不要在开发机上调用真实的组阵、格式化或挂载操作。
- 更改持久化格式时写明备份、迁移和失败时的退出策略。更新部署脚本时验证新装、升级、手动停服后升级、卸载重装和保留数据。参照 [Debian 维护脚本说明](https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html)。
- 涉及受管系统时在独立虚拟机中测试，核对首次启动凭据唯一性、首次注册、个人 SSH 登录、禁用管理员、更新失败和重装。应用变更须核对未信任密钥、旧版本、撤销和跨账户数据隔离。
- 变更说明包括目标、风险、测试环境与结果、未测条件。截图和日志必须脱敏。不要提交生成的包、镜像、状态文件、密钥或测试缓存。

## 本地复现发行包

默认 `SOURCE_DATE_EPOCH=1798416000`。使用同版本 Go、dpkg、xz、相同架构和相同源文件做两次干净构建。发布脚本禁用构建路径、VCS 元数据和随机构建 ID，规范化包文件的时间及所有者。可分别从工作树和解压后的源码包执行构建。

```sh
./scripts/build.sh dist/first
./scripts/build.sh dist/second
cmp dist/first/go-nas dist/second/go-nas
cmp dist/first/gnapp dist/second/gnapp
cmp dist/first/go-nas_0.2.2_amd64.deb dist/second/go-nas_0.2.2_amd64.deb
go version -m dist/first/go-nas
dpkg-deb --info dist/first/go-nas_0.2.2_amd64.deb
dpkg-deb --contents dist/first/go-nas_0.2.2_amd64.deb
```

可执行 `./scripts/release.sh dist` 生成只含安装材料与用户文档的归档，使用 GNU tar 排序并规范时间、用户和组，gzip 不记录构建时间。

维护者发布前应核对 Git 中准备发布的确切文件，逐一确认授权、素材来源和版本。保留 MIT 与 [Go 许可](packaging/GO-LICENSE)。私钥保留在仓库之外，独立签署并核实校验清单。升级 Go 时重新核实工具链、许可证和依赖图。

## 给安装包签名

建议维护者单独保管一把离线的 OpenSSH Ed25519 发行密钥，专门签署 Go NAS 发行包。不要复用个人登录、服务器主机密钥或 `.gnapp` 开发密钥。签名身份约定为 `go-nas-release`，命名空间为 `go-nas.release.v1`。签署对象是外层归档对应的单文件摘要清单。请先核对归档内容、摘要和版本，再在可信签名机执行。`RELEASE_KEY` 指向发行者自行保管的密钥文件。

```sh
set -eu
cd dist
kit=go-nas-0.2.2-install-amd64.tar.gz
sha256sum --check --strict "$kit.sha256"
ssh-keygen -Y sign -f "$RELEASE_KEY" -n go-nas.release.v1 "$kit.sha256"
```

一起发布归档、`.sha256` 和 `.sha256.sig`，通过独立渠道发布版本、完整公钥、指纹及密钥更换公告。在 [安装说明](docs/INSTALL.md) 中给出了接收端命令。开发构建没有项目维护者的私钥，不会自动签名。签名只能说明这份清单由相应密钥持有者签署，还需确认目标版本、代码和制作环境。
