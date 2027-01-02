# 应用商店和 GNAPP/2

作死Nas 0.9.0 的应用商店只接收签名的 `.gnapp` 第 2 版。适合用 NAS 的目录、网络和通知接口实现小工具。需要常驻服务、浏览器自带页面或大文件流式处理时，先评估[附加组件](AUTOTASK.md)或 [Docker](DOCKER.md)。旧 GNAPP/1 原型、下载中心和安装脚本均未接入商店。

![应用商店](images/shop.png)

## 从页面安装

安装前在[存储管理 → 应用数据](USER-GUIDE.md#应用数据位置)选择全局池，或在「商店应用」按清单中的应用标识指定专属池。在线目录可直接点「数据位置」。离线导入前可通过「按应用标识添加」设置。未选池、专属池离线或受保护时不会分配私有数据。

1. 在本地管理入口以管理员登录，打开「应用商店 → 来源与信任」。从可信的独立渠道取得发行者名称、Ed25519 公钥和指纹。添加公钥时选择「发行者」，名称须与清单完全一致。粘贴公钥的 Base64 部分，逐位核对页面计算的 SHA-256。
2. 离线安装直接选择「离线导入」。在线安装还需添加另一把用途为「目录」的公钥，在「设置在线目录」填写以 `/catalog.json` 结尾的 HTTPS 地址，选择目录公钥，返回「发现」同步。内网镜像须单独允许，仍须使用受信 TLS。默认未授权任何公钥，也没有自动安装或定期替换。
3. 核对应用、版本、发行者、兼容性、权限理由、数据位置、资源和完整摘要。候选版需要单独确认。审批有效期 10 分钟，绑定本次会话、商店状态和完整包。安装成功后在「已安装」中启动。
4. 在「权限」为指定用户启用实例。先不给目录和网络，按功能逐项添加。用户在自己的商店里只能使用分配给自己的应用。中继登录不能安装、修改信任或扩大权限。
5. 在「已安装」可停止、开机启用、修复、切换版本、回退、备份和卸载。修复只接受同版本同内容。升级保留上一版程序及配置快照，切换会使不同包摘要上的旧授权失效。回退前先导出新配置，用户目录中的改动不随程序回退。

**备份范围**只含选定实例的私有配置。导出文件可能含私密信息。停止应用后只允许恢复到相同应用、用户、包摘要与配置格式。卸载保留当前配置，清除配置需再次确认。已导出的用户文件单独管理。吊销公钥后不能用它重新建立信任。

## 在本地体验

在受信的 Linux amd64 开发机、仓库根目录运行，Go 版本参见[构建说明](BUILD.md)。脚本只用本地 Go 工具链和本仓库源码，不执行打包后的应用。

```sh
./scripts/example-store.sh "$HOME/nas-store-lab"
```

| 生成文件 | 用途 |
| --- | --- |
| `publisher.pub`、`catalog.pub` | 开发用公钥及指纹。示例发行者名称为「本地示例」 |
| `publisher.key`、`catalog.key` | 两把独立的私钥。留在签发机，禁止上传、提交或放在网站目录 |
| `review.txt` | 包内容与签名核对结果 |
| `public/pocket-notes/0.9.0.gnapp` | 可直接离线导入的口袋便笺 |
| `public/catalog.json` | 有效期 14 天的示例目录，目录序号为 1 |

给测试用户 `mei` 分配口袋便笺，保存后关掉窗口再打开。便笺保存在应用数据池中该实例的私有目录，无需额外授权个人文件夹。要验证导出，可在 `harbor` 池的个人目录新建 `便笺`，进入「权限 → 编辑权限 → 目录权限」，只给 `/harbor/user/mei/便笺` 列出和新建权限。选择该目录后导出 `便笺.txt`。再次导出同名文件会被拒绝。

要把管理员自己的应用数据放在个人目录之外，编辑**当前管理员本人**的实例，在「目录权限」点击「新建应用数据目录」。选池和名称后，系统立即建立空目录，例如 `/harbor/system/pocket-notes`。核对授权并保存，在「实际权限」检查结果。不能授权整个 `system` 或 `user`。取消授权或卸载时仍保留导出文件，清理前核对内容与备份。

在线托管仅发布 `public/` 内的文件，保留相对路径。例如自行维护 GitHub 仓库的 `main` 分支，在 NAS 中填写 `https://raw.githubusercontent.com/OWNER/REPO/main/catalog.json`。先上传包，再发布更高序号的目录。此地址是格式示例，项目没有随版本发布公用目录或私钥。GitHub 与私有镜像只分发内容。

## 自行签发

参考[示例清单](../examples/notebook/app.json)和[程序](../examples/notebook/main.go)。下例在新目录演示首次签发。后续发布复用受保护的原私钥，递增应用版本和目录序号，创建新的输出文件。工具拒绝覆盖、读取私钥软链接或使用允许其他用户读取的私钥。

```sh
set -eu
umask 077
. ./scripts/offline.sh
check_source
out="$HOME/my-first-catalog"
mkdir "$out"
mkdir -p "$out/public/pocket-notes"
go build -trimpath -o "$out/gnapp" ./cmd/gnapp
go build -trimpath -ldflags='-s -w' -o "$out/notes" ./examples/notebook
signer="$out/gnapp"
"$signer" v2 keygen -out "$out/author.key" > "$out/author.pub"
"$signer" v2 keygen -out "$out/index.key" > "$out/index.pub"
file="$out/public/pocket-notes/0.9.0.gnapp"
"$signer" v2 pack -key "$out/author.key" -manifest examples/notebook/app.json \
    -program "$out/notes" -out "$file"
"$signer" v2 inspect "$file"
"$signer" v2 catalog -key "$out/index.key" -serial 1 -days 14 \
    -notes 'pocket-notes/0.9.0.gnapp=首次发布' -out "$out/public/catalog.json" "$file"
"$signer" v2 catalog-check -public "$(awk '/^Ed25519 /{print $2}' "$out/index.pub")" \
    "$out/public/catalog.json"
```

`inspect` 核对内嵌签名、格式和负载。独立核验可用 `gnapp v2 verify -fingerprint 已核对的发行者指纹 -sha256 完整包摘要 FILE`。目录签发可为每个包重复提供 `-notes ID/VERSION.gnapp=更新说明`。使用 `-revoked-keys` 和 `-revoked-packages` 发布逗号分隔的十六进制指纹及包摘要。NAS 成功同步后保留吊销记录。离线设备无法获知新的吊销，离线安装仍须人工核对来源。

## 包格式与校验顺序

规范以 [gnapp/v2/package.go](../gnapp/v2/package.go) 的结构体、校验器与[测试](../gnapp/v2/package_test.go)为准。整数与大小均指原始字节，JSON 采用 UTF-8 和 Go `json.Marshal` 的结构体字段顺序、转义与省略规则，无额外空白或尾部换行。

| 顺序 | 内容 |
| --- | --- |
| 1 | 8 字节魔数 `47 4e 41 50 50 00 02 0a` |
| 2 | 4 字节大端无符号清单长度，最大 12 KiB |
| 3 | 规范化清单。开发清单之外，打包器写入 `platform=linux-amd64`、`entry=stdio-json-v2`、公钥、程序长度及 SHA-256 |
| 4 | 64 字节 Ed25519 签名，覆盖前 3 项的原始拼接 |
| 5 | 单个静态 Linux amd64 ELF，最大 24 MiB。长度和摘要必须与签名清单一致 |

- `id` 长 2 到 20 位，以小写英文字母开头，只允许小写字母、数字和连字符，不能以连字符结尾。保留 `gn-`、`sys-` 和 `autotask`。`version` 使用 `X.Y.Z` 或 `X.Y.Z-rc.N`，`minimum` 为最低正式版。`schema` 范围 1 到 65535，变化时拒绝自动迁移。
- 目录外层为 `catalog` 和 Base64 `signature`。签名覆盖 ASCII 字符串 `GNAPP-CATALOG-v2`、单个零字节和规范化的 `catalog` JSON。`schema=2`，签发和到期时间采用 Unix 秒。每个目录最大 384 KiB、256 项，有效期最长 90 天。包相对路径只能是 `ID/VERSION.gnapp`。
- NAS 按目录公钥记录已接受的序号和内容。拒绝序号回退、同序号换内容、过期目录、签名不符、已吊销或不兼容的内容。安装时重新核对目录、发行者、完整包、权限与程序。目录失效时不能用它下载新包，本机已安装应用仍按保存的信任与吊销状态检查。
- 每台最多 64 个应用记录。程序位于 `/var/lib/zslm-nas-agent/apps/<id>/versions/<包摘要>/root/app`。配置由本机代理保存在 `/srv/zslm-nas/<池>/system/apps/<id>/<配置代>/<实例ID>`。先在[应用数据](USER-GUIDE.md#应用数据位置)指定全局池或该应用的专属池。停用后可临时卸载，离线时阻止读写。保留配置仍保护原池不被删除。每实例 16 至 512 KiB，拒绝超额写入。程序不能指定宿主路径。

## 运行与权限

使用 [gnapp/v2.Serve](../gnapp/v2/runtime.go) 处理单次 JSON 输入，返回声明式页面。每次调用都在 systemd 临时服务中运行。启动与自启决定是否接受事件，应用无需保持常驻进程。健康检查为 `health`，定时任务为 `tick`，普通操作由页面按钮提交。主机转义显示文本，不接受应用 HTML、脚本、iframe 或任意外部资源。

| 权限名 | 能力 |
| --- | --- |
| `list`、`read` | 当前目录最多 256 项，`more` 表明还有内容。读取需同时声明列出，只传本次选定、最多 256 KiB 的文件 |
| `create`、`modify`、`trash` | 在本次目录创建单个文件，或修改、移入回收站。后两项需要读取权限和所选文件版本。禁止任意路径与隐式覆盖 |
| `http`、`https`、`tcp` | 请求由 NAS 代理。每个事件至多一次网络交换，再以 `result` 调用一次。响应最多 256 KiB，提交体最多 64 KiB |
| `notify`、`background` | 通过系统通知当前用户。定时任务由管理员另选 15、60、360 或 1440 分钟，使用第一个已授权目录 |

- 目录权限取清单、管理员实例授权、所属用户当前目录权限的交集。每实例最多 32 个目录，逐项选择权限。切换用户、撤权、池身份或文件版本变化都会重新检查。应用不直接挂载用户目录。
- 网络默认关闭。指定模式按协议、精确域名或 IP、网段与端口匹配。普通 TCP 仅按 IP 或网段授权。公网模式仅默认允许所声明的 HTTP 80、HTTPS 443，访问内网目标需明确列出。组件可跟随全局代理、直连或单独配置。强制代理策略优先，不能通过选择直连解除。域名、地址和本机接口限制见[网络说明](NETWORK.md)。
- 单次 JSON 消息最多 2 MiB，二进制字段使用 Base64。`save` 明确提交配置，`write` 请求一个文件动作，`network` 不能与写入、保存或通知同时提交。跨网络、用户文件和配置的操作不构成同一事务，应用须能处理部分成功。
- 每次调用使用独立动态身份、只读根、私有网络和设备、系统调用过滤、空能力集。内存 64 至 256 MiB，CPU 5% 至 100%，任务数 8 至 48，运行上限 12 秒。最多同时运行 4 个进程任务。程序只经标准输入输出接收允许的数据。隔离失败不降级到宿主执行。
- 应用与宿主共享内核。请审查每个版本，尤其是同时拥有读取与网络权限的应用。撤权无法追回已经导出的内容。参考 [systemd 执行隔离](https://manpages.debian.org/trixie/systemd/systemd.exec.5.en.html)和[资源控制](https://manpages.debian.org/trixie/systemd/systemd.resource-control.5.en.html)。
