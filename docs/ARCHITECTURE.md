# 架构与权限边界

目标平台采用 Debian 13、amd64、systemd、Linux MD、ext4 和 libvirt。网页和 API 由同一个 Go 二进制提供，正式运行时由 systemd 将它作为多个不同身份的进程启动。

```mermaid
flowchart TB
    B[浏览器] -->|HTTPS + 会话| W[go-nas serve]
    D[WebDAV 客户端] -->|HTTPS + 限目录令牌| W
    W --> P[策略快照与路径权限检查]
    P --> V[目录描述符与卷身份]
    V --> F[各卷的 data 目录]
    W -->|SO_PEERCRED| A[本机特权代理]
    A --> M[lsblk、mdadm、ext4、挂载]
    A --> S[白名单 systemd 服务]
    A --> L[libvirt 系统连接与 VNC Unix 套接字]
    W -->|固定主机公钥与 PTY| H[本机 OpenSSH]
    K[独立插件进程] -->|任务令牌与文件编号| R[文件代理]
    R --> P
    W -->|HTTPS 443| T[经地址和摘要校验的下载]
    T --> P
```

## 进程与状态

| 身份或目录 | 用途 | 安全边界 |
| --- | --- | --- |
| `go-nas serve`，UID `go-nas` | Web 桌面、ACL、审计、文件服务、下载、插件代理、PTY | 无 Linux capabilities，私有设备和临时目录，系统目录只读，限制挂载、提权及建命名空间。对托管文件具有直接读写权，是可信计算基的一部分 |
| `go-nas agent`，UID 0 | 盘序与阵列身份、格式化、挂载、固定服务、虚拟机 | 无 TCP 监听。`/run/go-nas-agent/control.sock` 为 `root:go-nas 0660`，服务端复核对端 UID。需在宿主挂载命名空间内运行 |
| `go-nas worker ID` | 扫描和计算文件结果 | 每个插件单独 UID 和 systemd 单元，只允许 AF_UNIX，通过只读挂载的代理目录接入 |
| `/var/lib/go-nas` | `policy.json`、初始化标记、TLS、报告与基线、下载记录、审计 | `go-nas:go-nas 0700`。策略包含敏感密钥材料，不能放进共享卷 |
| `/var/lib/go-nas-agent` | `array-*.json` 和 `vm-*.json` | `root:root 0700`，由主机代理维护 |
| `/srv/go-nas/<卷>/data` | 虚拟路径 `/<卷>` 的根 | 数据目录 `go-nas:go-nas 0700`，上层由 root 控制。托管盘挂载选项 `rw,nodev,nosuid,noexec` |
| `/var/lib/libvirt/images/go-nas` | 受管客户机的 `disk.raw` 与 `boot.iso` | root 管理，目录 `0710`，仅 libvirt 的 QEMU 组具备必要的路径遍历。Web 进程不能直接打开 |
| `/run/go-nas-agent/ready-*` | 启动或挂载后发布的卷目录设备号和 inode | 临时证明由 root 代理写入。Web 服务每次打开卷都比对当前描述符、身份和权限，拒绝落到未挂载的空目录 |

`serve` 对状态目录持有独占锁。持久化 JSON 使用同目录私有临时文件、写入、fsync、重命名、目录 fsync。账户和规则通过写时复制发布只读快照。首次创建管理员后保留 `policy.json.initialized`。发现标记但策略丢失或没有用户会阻止重新初始化。此机制不能抵御同时删除所有状态文件的本机特权攻击者。

## 身份和审计

正式流量最低 TLS 1.2。浏览器登录使用带 `Secure`、`HttpOnly`、`SameSite=Strict` 的主机 Cookie。服务器只以随机值的摘要索引会话。变更接口还检查请求来源、固定请求头与会话 CSRF 令牌。会话闲置 30 分钟失效，最长 12 小时。后台轮询不延长空闲时间。正在传输的文件流每约 10 秒重新检查有效性，单次无进度超时 2 分钟。已有数据和已送出的缓冲区无法撤回。

密码使用随机 128 位盐和 PBKDF2-HMAC-SHA256，600000 轮。可选择 TOTP 和八个一次性恢复码，恢复码与 DAV 令牌只存摘要。账户版本变更会使旧会话失效。初始化、登录与敏感操作有速率或并发限制。策略修改、RAID 提交、系统服务变更、插件授权及虚拟机变更等还需当前账户密码。

`audit.jsonl` 保存操作主体、来源、类型、目标和结果，超过 8 MiB 后轮转一份。网页返回最近 500 条中的可见记录。日志避免记录口令、终端输入及下载 URL 查询串，但文件名、路径、账户与来源地址仍属敏感数据。写日志失败时记入 systemd 日志。本机特权账户可以改写日志，重要场合应在独立受信域内额外归档。

## 路径与授权算法

路径以逻辑卷为根。拒绝非规范路径、反斜杠、控制和双向覆盖字符、保留前缀 `.gonas-`、无效 UTF-8、空白名称、超过 2048 字节的路径、超过 240 字节的组件和超过 65 个组件的路径。以组件边界判断父子关系，`/photo` 不包含 `/photos`。

| 位 | 名称 | 主要用途 |
| --- | --- | --- |
| 1 | Browse 浏览 | 看见名称、元数据和进入目录 |
| 2 | Read 读取 | 读内容、校验、导出、作为复制或移动的源 |
| 4 | Create 新建 | 建文件、文件夹或向目标位置写入新对象 |
| 8 | Write 修改 | 用匹配的 ETag 替换已有普通文件 |
| 16 | Delete 删除 | 移入回收站、还原或清除自己有权处理的项目、移动源对象 |

1. 不存在或已禁用的账户没有权限。管理员拥有全部应用权限，仍遵守卷身份、安全路径、命名空间固定和不覆盖约束。普通用户仅有虚拟根的基础浏览权。
2. 匹配 `user:名称`、所有所属 `group:组名` 以及通配主体 `*`。同主体同路径最多一条。允许位取并集。`selfOnly=true` 把该条允许位限制在本层，未显式指定时向子路径继承。拒绝位始终向下继承，优先于任何允许。观察员最后限制为浏览与读取。
3. 每一级祖先都必须可浏览。新建要求父目录具有浏览和新建、目标具有新建。移动要求源可浏览、读取和删除，目标可以新建且在同一卷。复制检查每项源权限与目标权限。
4. 路径规则、插件授权根或有效 DAV 授权根会固定相应路径及其祖先，避免移走后让另一个目录继承授权。管理员也要先移除关联。普通用户只可处理自己的回收项，且仍需对原路径具备浏览和删除。
5. 插件从授权范围计算基础权限，不接受账户或组规则中的允许项。`*` 和 `plugin:ID` 的拒绝仍适用。访问链从获准输入根或输出根开始。设备令牌的目录及模式只能缩小账户原有权限。
6. `GET /api/access` 复用同一套判定，解释规则、被拒绝的位与首个不可浏览的路径。它模拟策略结果，不保证对应卷在线、对象存在或空间足够。

## 安全文件操作

- 首选 `openat2` 的 `RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS`。以打开的卷目录为锚，检查文件类型和硬链接计数。不能通过软链接、设备、管道或嵌套挂载进入别处。
- 在 Debian 13 的 systemd 257 下，启用 `RestrictSUIDSGID=yes` 时会遇到 `ENOSYS`。仅在该错误下转为逐组件 `openat` 的受限实现，使用 `O_PATH | O_NOFOLLOW`、目录描述符、inode 比对和 `statx` 挂载 ID，坚持普通文件单硬链接与独占创建。其他拒绝不会转入兼容分支。无法获得必需身份信息则失败。
- 默认创建使用 `renameat2(RENAME_NOREPLACE)`。显式替换需匹配 ETag。写入与树复制先进入同卷 `.gonas-staging`，完成后在锁内重验目标父目录、授权与版本，再原子发布。首次写入时清理已知的上次残留暂存项。写入保留 512 MiB 空间，最多八个并发写入，单文件传输上限 256 GiB。余量检查不等于文件系统配额。
- 大文件网页上传使用 8 MiB 顺序分块。每块校验 SHA-256、偏移和已确认部分的指纹，重试请求不会重复追加。服务端每块落盘同步，最终计算整文件 SHA-256，再次核对权限、父目录和目标名后发布。未完成任务最多八个，每账户两个。任务限发起会话且空闲 30 分钟过期，完成回执最多保留 32 个、五分钟。
- 目录页一次至多 600 项，回收站每页 300 项，页内排序。WebDAV 以小批次列出内容，避免持有全局写锁等待网络。搜索遍历最多 50000 项，返回最多 500 条。目录复制上限 50000 项，单个子目录至多 20000 个直接子项。目录 ZIP 先检查权限，再逐项读取。
- 回收站使用同卷 `.gonas-trash/<随机编号>/` 存放 `info.json` 与 `data`。先持久化原路径和操作者，再移动数据，永久清除优先移除数据。回收站不提供历史版本或跨盘容灾。

## 存储状态机

`lsblk`、`sysfs`、签名只读检测、设备独占打开、`BLKGETDISKSEQ` 与分散抽样共同过滤候选。创建前预览签发绑定单一会话的两分钟随机票据。提交复核设备完整快照，进入代理的第一次票据消费即失效。禁止传入自定义命令、强制组装或清签名参数。代理串行执行存储变更，已确认的初始化与浏览器断开解耦。

| 持久阶段 | 已知信息 | 重启行为 |
| --- | --- | --- |
| `creating` | 已记录设备和等级，可能尚未开始或只完成部分创建 | 不重新建阵列 |
| `assembled` | 新 MD 成员和 UUID 已记录，ext4 状态可能未知 | 不自动格式化 |
| `formatted` | ext4 UUID 已记录，仍需检查挂载点和初始空目录 | 条件满足才挂载。仅对成员完整且处于初始 recover 或 resync 的一个待恢复成员保留例外 |
| `ready` | 数据目录已完成初始化 | 只接受已组装、完整且健康的阵列，核对原始硬件、MD 及 ext4 UUID，再发布卷 |

允许盘名和 MD 编号在重启后改变。记录中的序列号、WWN、容量和扇区要与当前成员一一对应。相同 ID 的克隆、卷标和序列号并非不可伪造的硬件证据，始终需要可信的主机与硬件环境。已在线阵列失盘后由内核 MD 继续决定 I/O，桌面提示降级，不会擅自中断已有挂载。详见[恢复说明](RECOVERY.md)。

## 插件与下载

插件只能从编译进来的三个 ID 选择。独立 systemd 单元限制网络、设备、挂载和权限，单进程组上限 192 MiB、48 个任务、50% CPU 配额。根目录只提供静态可执行文件、受限系统目录和代理套接字。`/srv`、宿主根盘、密钥、Docker 和 libvirt 套接字均未传入。`SO_PEERCRED` 将每次连接映射到唯一工作身份。

任务绑定授权代次、短期令牌、快照和输入目录变化观察器。工作进程通过编号请求内容，不接受任意磁盘路径。索引任务只获得元数据。每次扫描最多 5000 项，内容读取上限 64 GiB，30 分钟截止。可选输出由代理以新文件方式落盘，不能用它覆盖、修改或删除已有内容。完整性插件在私有目录保留基线和初始化标记，接受报告需匹配具体扫描 ID。除公开的历史报告外，代理会按当前权限过滤已无法读取的缺失路径。

下载中心仅管理员使用，两个并行任务，最多 16 个活跃或等待任务，保留最近 200 个已结束记录。每个任务最多 64 GiB、12 小时。只接受 HTTPS 443，对解析结果逐一检查并固定拨号 IP，保留原始域名的证书验证。禁用环境代理与自动跳转。原始 URL 仅存内存，重启不能自动续传。发布前检查 SHA-256 且不覆盖同名文件。

## 终端和虚拟机

Web SSH 使用本机 PTY 与 `/usr/bin/ssh`，仅连接 `127.0.0.1:22`。从本机主机公钥生成临时 known_hosts 并严格检查。禁用转发、转义、用户 SSH 配置及客户端公钥身份。图形控制台由代理检查受管 libvirt 域 UUID 与 VNC Unix 套接字，浏览器使用 RFB 3.8 显示。控制台绑定当前会话，只允许单一输出读取端。

VM 使用固定 XML 模板和受限字段，ISO 从文件服务流入代理，校验 SHA-256、长度及 ISO 标志。磁盘在专有目录按容量预分配。注册过程一旦开始，遇到未知结果就保留镜像和记录。操作前以 `gonas-名称` 和记录的 UUID 交叉核对，避免误操作外部域。删除需要客户机已关机、名称逐字确认。撤销注册前要校验受管目录、文件数量、格式对应的大小、类型、链接数和私有权限，清理仅使用已验证目录内的两个固定文件名。

## 设计依据

- Linux 内核 [MD 状态接口](https://docs.kernel.org/admin-guide/md.html)，Debian [mdadm](https://manpages.debian.org/trixie/mdadm/mdadm.8.en.html)、[lsblk](https://manpages.debian.org/trixie/util-linux/lsblk.8.en.html) 和 [wipefs](https://manpages.debian.org/trixie/util-linux/wipefs.8.en.html)。
- [openat2](https://manpages.debian.org/trixie/manpages-dev/openat2.2.en.html)、[openat](https://manpages.debian.org/trixie/manpages-dev/open.2.en.html)、[systemd 257 的过滤实现](https://github.com/systemd/systemd/blob/v257/src/shared/seccomp-util.c) 和 [systemd.exec](https://manpages.debian.org/trixie/systemd/systemd.exec.5.en.html)。
- [OpenSSH 客户端配置](https://manpages.debian.org/trixie/openssh-client/ssh_config.5.en.html)、[libvirt 域格式](https://libvirt.org/formatdomain.html)、[virsh](https://manpages.debian.org/trixie/libvirt-clients/virsh.1.en.html)、[RFB](https://www.rfc-editor.org/rfc/rfc6143.html) 与 [WebDAV](https://www.rfc-editor.org/rfc/rfc4918)。
