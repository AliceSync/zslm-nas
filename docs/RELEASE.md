# GitHub 手动发行

系统工作流为 `.github/workflows/release.yml`，中继使用 `.github/workflows/cloud-release.yml`。两者只响应 `workflow_dispatch`。提交代码、合并 PR、创建标签均不会自动发布。构建入口与本地相同，见[构建指南](BUILD.md)。

## 首次配置

1. 将完整源码推送到 GitHub 默认分支，保留 `.github/workflows`、脚本的可执行位和所有静态资源。fork 需要在自己的仓库启用 Actions。
2. 在 **Settings → Actions → General** 核对组织策略，允许仓库内的工作流运行所列 GitHub 官方 Action，允许发行任务获得 `contents: write`。使用 GitHub 托管的 Ubuntu 24.04 runner。无需保存 PAT、SSH 私钥或服务器凭据。
3. `internal/version/version.go` 当前为 `0.9.0`，开发期间保持不变。提交并合并到默认分支。不要预建同名标签。

## 发行 NAS 系统

进入 **Actions → 作死Nas 手动发行 → Run workflow**，选择默认分支，在 `package` 中选择一种模式。

| 选项 | 上传到 Release 的项目附件 |
| --- | --- |
| `installer` | `zslm-nas-版本-install-amd64.tar.gz`、`SHA256SUMS` |
| `full` | 安装包、`zslm-nas-版本-install-amd64.iso`、`zslm-nas-版本-disk-amd64.img.xz`、`SHA256SUMS` |
| `source` | `zslm-nas-版本-source.tar.gz`、`SHA256SUMS` |

[手动工作流](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onworkflow_dispatchinputs)中的两个开关相互独立。

- `development` 默认开启。标签为 `v0.9.0-dev.<构建号>.<模式>`，同一源码可分别测试三种模式。使用 [GitHub CLI 的预发布和最新版本设置](https://cli.github.com/manual/gh_release_create)，不占用正式版标签。官网和 NAS 的自动检查忽略预发布。
- 关闭 `development` 才使用正式版标签 `v0.9.0`。标题中包含构建号，说明末尾保留机器可读的构建标记。可用 `./scripts/version.sh --build` 核对。
- 默认不勾选 `publish`，成功后到 **Releases** 检查草稿和附件，用 [QEMU](QEMU.md) 试装，再点击 **Publish release**。明确勾选才会在工作流中直接公开。官网只读取公开正式版本。GitHub 自动提供的 Source code ZIP 和 tar.gz 链接独立于以上附件。

同一标签只发一种组合。工作流拒绝覆盖已有标签和草稿。要为同一版本同时提供安装包和镜像，第一次就选 `full`。已发布正式版后的日常验证继续使用开发构建。失败时先查看日志与已有草稿，不要强制改写已发布标签。

## 独立发行 作死Nas Server

1. 修改 `cloud/protocol/protocol.go` 中的 `Version`，运行 `./cloud/scripts/version.sh` 和 `./cloud/scripts/build.sh dist/server`。检查两个架构和校验清单。与 NAS 的版本号独立。
2. 提交到默认分支后，在 **Actions → 作死Nas Server 自建中继手动发行 → Run workflow** 选择默认分支。默认创建草稿，勾选 `publish` 才直接公开。
3. 检查 `server-v1.1.1` 下的 `zslm-nas-server-1.1.1-linux-amd64.tar.gz`、`zslm-nas-server-1.1.1-linux-arm64.tar.gz`、`SHA256SUMS`。实际文件名随中继版本变化。公网服务器只装所需架构。标签和已有草稿均不可覆盖。
4. 以 `--latest=false` 创建中继版本。在 GitHub 网页手工公开草稿时，保持 **Set as the latest release** 关闭。官网依据标签前缀分别选择中继和 NAS，且要求两个中继包属于同一完整版本。

构建任务运行离线测试，对 AMD64 成品执行本机回环 HTTPS、证书与管理入口隔离检查。ARM64 可按[双架构测试](QEMU.md#中继包独立测试)在原生主机或本地模拟器下复测。工作流不制镜、不安装 NAS、不需要服务器密钥。系统的 `source` 包保留中继源码、独立工作流和工具脚本。fork 后仅需在自身仓库运行。不从中继包读取或执行任何发布脚本。

## 构建和校验

- `build` 只读仓库。Go 归档采用固定 SHA-256，官方 Action 固定完整提交。二进制模式运行单元与竞态检查。`full` 通过签名 Ubuntu 软件源准备 QEMU，校验 Debian 引导工具，再从签名 Debian 索引构建离线虚拟机。
- `release` 使用独立 runner。下载本次构建的临时 artifact，检查传输摘要、预期文件名、数量、体积和完整的 `SHA256SUMS`，再用 `gh release create` 上传。发布令牌仅传入发布步骤。不要在未审核的分支上放宽执行条件。
- 源码包保留工作流、网站、脚本、测试和许可证。不包含二进制工具链、测试磁盘、缓存或 Git 历史。发布前从解压后的源码重新执行 `./scripts/check.sh` 和 `./scripts/dist.sh installer …`。
- GitHub 单个 Release 附件必须小于 2 GiB。脚本在上传前检查每个文件。完整镜像含 Debian、GRUB、内核与可能的非自由固件，项目 MIT 许可只覆盖项目自有内容。分发前审核所含第三方许可、配套源码安排与固件授权，必要时使用 `ZSLMNAS_FIRMWARE=none` 本地制镜。
- ISO 中的 `live/DEBIAN-PACKAGES` 和 `live/DEBIAN-SOURCES` 分别列出已装二进制和 Debian 源码包的确切版本，安装后也保留在 `/usr/share/doc/zslm-nas/`。清单用于核查，未包含 Debian 源码本身。

[手动运行工作流](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow) · [GitHub Releases 限制](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases) · [GitHub CLI](https://cli.github.com/manual/gh_release_create) · [部署官网](../website/README.md)

## 可选签名

工作流生成 SHA-256 清单，不自动签名。要支持[网页安装更新](SYSTEM.md#作死nas-更新)，请使用独立的 Ed25519 发布密钥执行以下签名步骤。若有独立发布密钥，维护者在可信工作站下载草稿附件，校验后签署并把 `SHA256SUMS.sig` 附加到草稿。私钥不进入 Git 或 CI。使用单独渠道公布公钥指纹。发布公钥使用单行 OpenSSH 格式。网页验证读取原始 `release.pub`，手工 [OpenSSH 验签](https://manpages.debian.org/trixie/openssh-client/ssh-keygen.1.en.html)才使用下面的 `allowed_signers`。

```sh
sha256sum --strict -c SHA256SUMS
ssh-keygen -Y sign -f "$RELEASE_KEY" -n zslm-nas.release.v1 SHA256SUMS
```

用户先核对公开密钥的指纹，将可信公钥以 `zslm-nas ssh-ed25519 …` 的格式写入 `allowed_signers`，再验签和核对所需文件。

```sh
ssh-keygen -Y verify -f allowed_signers -I zslm-nas -n zslm-nas.release.v1 \
  -s SHA256SUMS.sig <SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

### 授权、撤销和轮换

管理员按[程序更新指南](SYSTEM.md#作死nas-更新)独立核对授权指纹。发行者轮换公钥时，从旧密钥之外的可信渠道确认新的完整指纹。管理员重新执行 `trust-release`，此前的安装预览须重新验签。若密钥可能失陷，立即停止发布，通知管理员在受信终端运行 `sudo zslm-nas revoke-release` 并核查任务记录。撤销仅阻止后续安装，已安装的包不能因此恢复可信。保留现场，必要时从独立核实的介质重装，恢复已验证的备份并轮换凭据。

### 核对单个附件

从可信工作树运行 `scripts/verify-download.sh`。支持安装包、ISO、整盘、源码、中继及官网压缩包，保持下载文件原名。以下两种方式任选一种。使用 `--sha256` 时，`TRUSTED_SHA256` 应来自独立可信渠道。使用 `--signers` 时，先独立核对签名公钥，在附件同目录保存 `SHA256SUMS` 和 `SHA256SUMS.sig`，按上面的格式准备受信任的 `allowed_signers`。

```sh
iso=zslm-nas-0.9.0-install-amd64.iso
./scripts/verify-download.sh --sha256 "$TRUSTED_SHA256" "$iso"
./scripts/verify-download.sh --signers ./allowed_signers "$iso"
```

脚本只读本地文件，不连接网络、不解压附件，也不打开清单中列出的其他路径。需要 Bash、GNU coreutils，签名方式另需 `cmp` 和支持 `-Y verify` 的 OpenSSH。只有目标文件显示 `OK` 且命令成功退出才可继续。

## 本地验收

```sh
./scripts/dist.sh source dist/source
./scripts/dist.sh installer dist/installer
./scripts/dist.sh full dist/full
v=$(./scripts/version.sh)
for mode in source installer full; do
  ./scripts/check-assets.sh --verify "$mode" "$v" "dist/$mode"
done
```

对应版本的 `SHA256SUMS` 应覆盖且只覆盖该模式附件。源码发布前检查 `git status --short`，不要把维护者工作目录中的未跟踪文件混入正式发行。

## 离线复建

在可信工作树中，以普通用户准备上面的 `dist/source` 和 `dist/installer`。使用同一工具链、源码和 `SOURCE_DATE_EPOCH` 执行以下命令。网站按自己的仓库名生成。

```sh
./cloud/scripts/build.sh dist/server
export GITHUB_REPOSITORY=AliceSync/zslm-nas
./scripts/pack-site.sh dist/upload "$GITHUB_REPOSITORY"
./tools/lab/verify-rebuild.sh dist dist/upload
```

工具先在当前工作树重新导出源码，并与待检源码包逐字节比对。随后在临时目录解压本地导出包，不读取 Git 历史，复建并比对各个附件。如果提供 `dist/full`，还会验证完整清单并比对其中的安装包。省略第二个参数即可跳过网站。ISO 和整盘含新生成的标识，用[镜像验证和试装](QEMU.md)单独检查。
