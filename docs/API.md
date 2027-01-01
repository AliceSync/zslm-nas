# 网页接口参考

本文件描述自带桌面与 Go 服务之间的同源协议。它是随版本演进的内部 API。第三方文件客户端优先使用[受限 WebDAV](#webdav)。主机代理、存储工具和附加组件使用仅限本机的 Unix 套接字，不能暴露给网页以外的调用者。

## 会话约定

- 正式环境使用 HTTPS。请求来自同源，不能跨站嵌入。普通 JSON 请求指定 `Content-Type: application/json`，请求体最多 64 KiB，拒绝未知字段和多个 JSON 值。原始文件和控制台数据直接用二进制请求体。
- 非 GET/HEAD 接口携带 `X-ZSLM-NAS: 1`。除初始化和登录外还要携带当前会话的 `X-CSRF-Token`，值取自响应里的 `csrf`。认证 Cookie 由浏览器保管。会话轮换后重新获取身份数据。后台查询可用 `X-Background: 1`，避免延长空闲计时。
- 成功的 JSON 接口通常返回 200。错误体为 `{"error":"说明"}`。文件、终端流与 WebDAV 各自使用相应的响应格式。路径用 URL 查询参数或 JSON 字符串传递，采用 UTF-8，查询参数只编码一次。
- 密码、令牌和一次性口令只放请求体或认证头。不要把 Cookie、完整请求日志、实际密码或恢复码写入仓库或诊断报告。

| 方法和路径 | 输入及行为 |
| --- | --- |
| `GET /api/session` | 返回 `systemName, demo, setup, version, managed` 和登录时是否需要 `captcha`，已登录时还包含 `user, role, csrf, mfa, home, quota` |
| `POST /api/setup` | 首次配置时提交 `user, password`，无需访问码或来源 IP 校验。首次有效提交成功后其余注册返回 409。专用安装默认同一密码，可选 `publicKey`（单条 OpenSSH Ed25519 公钥）。系统用户名等于 `user`，保留名称、NSS 重名、已有主目录均拒绝。若返回 `systemError`，网页账户已创建，请在系统设置中重试激活 |
| `GET /api/login-challenge` | 图形验证启用后取一次性 `id, kind, prompt, image, lifetime`。Base64 PNG 为 320 × 104，提交原图坐标，有效期 120 秒 |
| `POST /api/login` | `user, password`。按需附 `captcha`，滑块传 `{id,x}`，点击传 `{id,x,y}`，识别和计算传 `{id,text}`。收到 `needOTP` 后重交用户名、密码、`otp` 和返回的 `challenge`（邮箱）。有 `continuation` 时用其值作新 `captcha.id`。失败后刷新题目。`demo:true` 仅用于本机演示 |
| `GET /api/login-protection` | 直连管理员查看 `revision, policy, blocks, current, warning` |
| `POST /api/login-protection` | `action=configure` 传当前 `revision` 和完整 `policy`。字段为 `captcha, kinds, auto, failures, windowMinutes, blockMinutes, allowOnly, allow, deny`。题型为 `slider, click, recognize, math`。`action=unblock` 传封禁列表中的 `source` |
| `GET /api/theme`、`PUT /api/theme`、`DELETE /api/theme` | 当前用户读取、整体保存、重置主题。`format=zslm-nas-theme, version=2`。`mode` 为 `light, dark, system`，`icons` 为 `color, glass, line`。`taskbar, titlebar` 接受 `#rrggbb` 或空字符串（自动）。自定义壁纸 `image` 用 Base64，JSON 上限 3 MiB |
| `POST /api/theme/preview` | 校验导入主题和壁纸，返回规范化结果，不写盘 |
| `GET /api/shortcuts` | 返回当前账户可见的 `desktop, dock` 与变更凭据 `token`。`GET /api/overview` 的 `shortcutTag` 变化时重新读取 |
| `POST /api/shortcuts` | 携带 `token, place, action`，位置 `desktop, dock`，动作 `add, remove, move, reset`。除重置外传 `item:{app,path?}`，移动另传从 0 开始的 `index`。两处各限 24 项。文件夹以 `files` 或管理员 `adminfiles` 和虚拟路径定位 |
| `GET /api/plugins`、`GET /api/report?id=…` | 本人存储工具状态、计划和变更凭据 `token`。仅能查看本人的当前有效报告 |
| `POST /api/plugins` | `id` 为 `index, dedup, verify`。`action` 为 `run, stop, schedule, clear` 时传 `token`。计划传 `interval` 分钟，0 仅手动，或 5 至 10080。清除传 `confirm:"CLEAR"`。完整性校验 `accept` 使用本次报告的 `scan` |
| `GET /api/sftp`、`POST /api/sftp` | 专用安装的本地会话。读取服务、主机指纹及本人设备。管理员 `action=enable, disable`。本人 `action=add` 传 `label, root, publicKey, mode, days`，模式为 `read` 或 `add`。撤销 `action=revoke` 传 `id` |
| `GET /api/ping`、`POST /api/logout` | 检查会话、注销当前设备 |
| `POST /api/account` | `action` 加操作字段。支持 `password`（newPassword，可选 shared）、`prepareMFA`、`enableMFA`（otp）、`enableMail`（challenge, otp）、`disableMFA`（otp，邮箱模式另传 challenge）、`signoutOthers` |
| `GET /api/overview` | 授权卷、主机名及近期事件。管理员另有告警和主机指标 |
| `GET /api/events` | 最近活动。管理员查看全局，其他账户查看自身 |

| 个人设置 | 请求 |
| --- | --- |
| `GET /api/avatar` | 当前用户的 PNG。`PUT` 上传图像原始字节，`DELETE` 恢复默认 |
| `GET /api/notifications` | 当前账户的脱敏配置和投递状态 |
| `POST /api/notifications` | `action=code` 传 `purpose=verify` 和 `mail`，取得 `challenge` 后以 `action=verify` 提交 `challenge, code`。二步验证用途有 `enable, disable, relay`。另有 `remove-mail`、`save`（channel）、`test, delete, read`（id） |

`prepareMFA` 返回签发者 `issuer`、账户标签 `label`、临时 `secret`、`qr` 和 `qrSide`。`qr` 是本机生成的二维码 SVG 路径数据，在白色正方形内以黑色绘制，`viewBox` 的宽和高均使用返回的 `qrSide`。仅将该值作为路径属性使用。两项都包含绑定密钥，禁止记录、缓存、传给第三方或用于其他账户。身份验证器采用 [Key URI Format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format) 的 TOTP 默认参数。

## 文件接口

文件、回收站、内容与续传路由使用查询参数 `view=personal` 选择个人视图，管理员在该视图也按个人授权检查。`view=admin` 仅限管理员。回收站列表、还原和永久删除默认走个人视图，全局操作须显式指定 `view=admin`。其他文件操作省略时按当前会话身份检查。路径不包含系统真实挂载前缀。分块续传始终绑定原账户、会话和视图。

| 方法及路径 | 主要参数或行为 |
| --- | --- |
| `GET /api/homes` | 本人在可用池的个人目录 `homes` 与合并的顶层条目。支持 `q, cursor`。各项保留池名与完整路径，不能用显示名当唯一键 |
| `GET /api/stat` | `path` 获取单项元数据，包含 `path, name, dir, size, modified, etag, rights` |
| `GET /api/files` | `path, paged=1`，续页带 `cursor`，返回 `current, items, next`。缺少 next 表示本次结束 |
| `GET /api/search` | `path, q`，返回 `items, limited` |
| `GET /api/trash` | `paged=1, cursor`，返回 `items, next`。本人只能看自己删除且仍有权限的项目。管理员显式指定 `view=admin` 才返回全局列表 |
| `GET /api/content` 或 `HEAD` | `path, etag`，可选 `inline=1`。支持范围请求。HTML、SVG 等主动内容始终按下载处理 |
| `GET /api/archive` | `path, etag`，目录 ZIP 流。连接中断时应丢弃不完整结果 |
| `PUT /api/files` | `path` 和原始内容。无 `etag` 时只新建，显式传入原始版本才可更新。可提供 `sha256` |
| `POST /api/files` | `action` 为 `mkdir, move, copy, trash, restore, purge, sha256`。移动和复制使用 `path, to` 指定完整路径。涉及已有对象时传 `etag`。还原和永久删除使用回收项 `id`，后者另需 `confirm`  |

网页返回的 `etag` 是应用版本标识。JSON 和查询中传原值。HTTP 标准响应头中的 ETag 带引号。目录有增删或授权变化时，游标可能失效。遇到冲突从第一页重新开始。未分页的兼容接口对超大目录有限制。

### 后台文件任务

`/api/file-jobs?view=personal` 和 `?view=admin` 分开授权，必须指定视图。任务属于当前会话。关闭文件窗口不影响运行。

- `POST` 发 `action, items, format?, expected?, to?, selection?`。`items` 为 1–128 个 `{path,etag}`。`size` 统计大小，`checksum` 使用 `sha256` 或 `sha512`，单文件时可附预期十六进制值。`pack` 需要 `zip`、`tar.gz` 或 `7z` 和完整输出路径。`preview` 或 `extract` 接受单个归档，解压必须指定新目录，可选至多 512 个成员路径。
- 返回含 `id, scope, action, state, started, progress` 的任务。`GET` 列表，附 `id` 查询结果。`queued, running` 表示正在等待或执行。`done` 后重新核对来源再提供 `result`，`cancelled, failed, expired` 均不能重用旧输出。列表保留最近完成的有限条目，最长 30 分钟。
- `POST` 发 `{action:"cancel",id}` 请求取消，`forget` 移除已结束记录。取消不会撤回已发布文件。重启后检查 `/api/activity` 的中断提示，不自动重试写入。

### 分块上传

仅在发起请求的 Web 会话内有效，临时数据不出现在普通文件列表中。每次提交顺序的一块，不能跳过、并发追加或覆盖。块大小由 `chunk` 返回，当前为 8388608 字节，最后一块用实际剩余长度。空文件使用普通 PUT。

1. `POST /api/uploads` 发送 `{"action":"begin","path":"/ocean/user/alice/example.bin","size":16777230}`。返回 `id, path, size, chunk, offset, prefix, updated`。对同一会话和同一路径的相同长度重复调用会取得现有进度。
2. `PUT /api/uploads?id=…&offset=…` 发送带准确 Content-Length 的原始分块。`X-Chunk-SHA256` 为本块的 64 位小写十六进制摘要，`X-Upload-Prefix` 为上次确认的 prefix。起点是 32 个零字节。每块确认后，新的 prefix 为上次的 32 字节原值与本块的 32 字节 SHA-256 摘要拼接后的 SHA-256。该指纹用于检测重选文件时内容是否连续。
3. 重新选择文件须重新计算已确认的本地前缀，一致后才从 offset 续传。服务端在完成时另返回整个文件的 `sha256`。客户端错过响应时先用 `GET /api/uploads?id=…` 询问进度或回执，再决定是否重试。确认回执不能代替本地源文件的独立摘要。
4. `GET /api/uploads` 列出此会话的未完成任务。`POST /api/uploads` 发送 `{"action":"cancel","id":"任务编号"}` 仅丢弃未发布的暂存内容。登出、过期、服务重启或失去有效权限后不能继续原任务。

暂停会中断前端发送，已确认的块继续留在会话中。切换到后台复用同一队列，无需新增会话。空闲 30 分钟的未完成任务会被清理。

## 日志与个人用量

| 路由 | 行为 |
| --- | --- |
| `GET /api/logs?view=user` | 当前账户操作，管理员可看全部用户。包含时间、主体、来源、操作、目标、结果和可用的诊断描述 |
| `GET /api/logs?view=system` | 管理员查看系统事件、错误、服务和维护记录的关联编号 |
| `GET /api/activity` | 本人最近的文件活动，最多 100 条，字段 `at, action, target, ok`。路径按当前权限复核，不含来源 IP、会话或任务令牌 |
| `GET /api/logs?view=sources` | 管理员获得可查的服务清单。通过 `GET /api/host?op=logs&name=…` 读取，来源必须在清单中 |
| `GET /api/quota` | `home, used, reserved, quota`，容量单位为字节。可选 `pool` 指定已登记的个人目录所在池，管理员可以用 `user` 指定其他账户 |

### 应用商店

`GET /api/shop` 按会话返回可见应用与授权。仅本机管理员管理来源、密钥、安装和实例权限。`POST /api/shop` 的 `action` 与字段见 [shopInput](../internal/web/shop.go) 和[协议类型](../internal/shop/types.go)。

| 阶段 | 动作 |
| --- | --- |
| 信任与发现 | `fingerprint, trust, revoke, source, sync` |
| 安装 | 在线候选使用 `online`。离线 `PUT /api/shop` 发送原始 GNAPP/2 包并附 `X-Store-Revision`。预览后用 `install` 提交批准信息。禁止复用过期审批 |
| 运行与维护 | `start, stop, auto, rollback, uninstall, purge, backup, restore` |
| 用户实例 | `grant, effective, browse, run`。浏览与运行须受实例实际授权约束 |

签名和应用侧消息见 [GNAPP/2](APPLICATIONS.md)。旧 `/api/apps`、`/api/store`、`/api/app-data` 和 `/api/downloads` 仍不开放。

## 管理员接口

操作要求已认证会话。仅创建、删除空池或销毁存储池须在 JSON 顶层传入当前管理员 `password`。生产主机的破坏性操作应从网页逐项复核后执行。不要自动确认或重试格式化、强制关机或删除。

| 接口 | 功能 |
| --- | --- |
| `POST /api/device` | `name` 为 1 至 24 字的系统名称，成功返回 `name` |
| `GET /api/policy` | 返回用户及其 `home, quota`、组、规则、`homePool` 和 `revision` |
| `POST /api/policy` | 使用上次读取的 `revision`、`action` 和对应字段。支持 `addGroup, removeGroup, addUser, updateUser, resetPassword, clearMFA, revokeDevices, rule, removeRule, homePool, quota`。`homePool` 用 `name` 指定新池，`quota` 传 `name, quota` 调整用户容量。`addUser` 可同时设配额。`revokeDevices` 撤销全部 SFTP 公钥 |
| `GET /api/access` | `user` 可填用户名或管理员的 `personal:用户名`。直接填管理员用户名查询文件管理视图。`path` 为虚拟路径。返回 `effective, granted, denied, matches, pinned` 及可能的 `missingBrowse` 等解释 |
| `GET /api/host` | `op=inventory, monitor, services, smart, logs, vms, vm-network, vm-networks, interfaces, firewall, ups` 之一，单项查询增加 `name`。后台轮询使用 `monitor` 与 `X-Background: 1`，从 udev 获取设备属性，避免唤醒休眠磁盘。`features` 的 `zfsTools, zfsModule` 分别标识工具和内核模块，`zfsBlocked` 为真表示专用导入保护异常，仅在 `zfs` 为真时提供 ZFS 布局 |
| `POST /api/host` | `request.op` 为 `plan, commit, delete-plan, delete, destroy-plan, destroy, discover, adopt, mount, unmount, force-unmount-plan, force-unmount, reclaim-plan, reclaim, smart-settings, smart-scan, disk-settings, disk-test, pool-maintenance, service, vm, vm-network, interfaces, firewall, ups`。预览使用 `name, level, disks`，提交绑定同一会话与未过期的 `token, confirm`。`commit, delete, destroy, reclaim` 需在 `request` 同级传 `password` 验证管理员身份。`level` 为 `single, 0, 1, 4, 5, 6, 10, zfs, zfs-stripe, zfs-mirror, zfs-raidz1, zfs-raidz2, zfs-raidz3` 之一。扫描策略传 `health`（interval, temperature, wake） |
| `GET /api/folder-access` | 管理员传 `path` 和可选 `user`。返回 `folder, policy, rules, inherited, decision, users, groups, etag, revision`。有效权限按所选用户的个人视图计算 |
| `POST /api/folder-access` | 管理员提交 `action, path, etag, revision, user, policy:{owner,isolated}, rules`。传完整本级规则数组，空数组清除本级规则。`preview` 返回预览，`save` 原子保存。路径标识或版本变化时先重读 |
| `GET /api/addons/autotask` | 返回已审核的 `releases`、`demo` 和 `status` 或执行中的 `operation`。没有安装能力的主机适配器返回空版本列表，禁止安装和面板通信。执行中显示 `phase, loaded, total` |
| `POST /api/addons/autotask` | `token` 对应当前 `status.token`。`install` 指定精确版本，`start, stop, enable, disable, uninstall` 分别管理运行、自启与卸载。`snapshot, rollback, purge` 还须 `accept`。`grant, browse, import, export, tasks` 执行受控的权限与目录操作 |
| `PUT /api/addons/autotask` | 原始发行包字节，`application/octet-stream`。设置 `X-Addon-Revision` 和 `X-Addon-Version`，与在线安装共用内容校验 |
| `GET /api/addons/autotask/frame?id=…` | 32 位小写十六进制窗口标识。只在隔离的 iframe 中载入，校验静态资源摘要 |
| `POST /api/addons/autotask/request` | `method, path, body?, etag?`。仅允许[已登记的组件操作](../internal/addon/protocol.go)，返回 `status, etag?, body?`，不转发任意地址、头部或权限变更 |
| `POST /api/install` | 传 `path, vm`。`path` 为 NAS 内可读取的 ISO 文件。主机核验复制内容、保存摘要。请勿提交 `sha256`。硬件字段见下文 |
| `POST /api/console` | `kind=ssh` 使用 `cols, rows`，只能连接当前管理员在专用系统中激活的账户，`name` 可省略，`kind=vnc` 使用受管客户机名称。每次调用返回独立的 `id`，同窗的 SSH 标签分别持有会话，只有发起的网页会话可用 |
| `GET /api/stream`、`POST /api/input`、`POST /api/disconnect` | 查询参数 `id`。前者为唯一输出流，输入按顺序发送最多 64 KiB 的原始字节。终端尺寸通过 `size=列数x行数` 调整 |

`discover` 返回 `found[]`，`adopt` 带回选中项的 `name, token`。`unmount` 暂停挂载并保留记录。`delete-plan` 仅针对空池。`destroy-plan` 与 `destroy` 允许销毁包含数据的池，两种预览不能混用。

`force-unmount-plan` 带 `name` 获取占用说明和短语，二次确认后传 `force-unmount, name, token, confirm`。开始新传输、依赖未解除或占用无法排空时，重新检查。`reclaim-plan` 和 `reclaim` 均带 `disks`，复用登记池另带 `name`。确认会清理所选盘签名并撤销原池登记。请先核对独立备份。

管理员查询 `op=inventory` 时，`layouts` 按盘数列出支持的布局，提交仍需预检实际磁盘。磁盘操作使用 `diskControls[name].token` 绑定本次设备身份。给 `disk-settings` 传 `name, token, standby:{minutes,timeout}`，分钟为 0 时关闭，超时单位为秒。`disk-test` 传 `name, token, action`（`short` 或 `long`）。`pool-maintenance` 传 `name, token`（卷 UUID）、`action`（`check, scrub, repair`）。仅允许对检查结果有效且有不一致的受管 RAID 5/6 修复，另需 `confirm=REPAIR 卷名`。

`volumes[].disks` 记录建卷时的成员，`members` 以卷名为键，按同一顺序返回本次核验结果。只有 `state=matched` 才会带 `current` 设备名。其余状态包括 `missing`、`ambiguous`、`changed` 和 `unknown`。硬件在场不代表 MD 已正确组装，挂载操作仍需重新检查。不要把历史设备名当作当前设备名。

路径规则的 `subject` 只接受 `*`、`user:用户名`、`group:组名`。个人目录、所有者和组规则同样约束存储工具。路径权限的 `rule` 包含 `subject, path, allow, deny, selfOnly`。允许与拒绝使用位掩码，浏览 1，读取 2，新建 4，修改 8，删除 16。详见[权限算法](ARCHITECTURE.md)。系统服务 action 为 `start, stop, restart, enable, disable`。虚拟机操作 `op=vm` 使用 `start, shutdown, reboot, destroy, eject, delete, configure, delete-disk`。一般操作提交 `name, token=uuid, revision`，删除磁盘另需 `slot, confirm`，删除虚拟机需 `confirm`。关机后 `configure` 提交 `name, hardware`，`hardware` 使用最新的 `uuid, revision` 及整套设备参数，原盘保留 `slot`，用 `detached` 标记断开。

### 虚拟机与虚拟网络

| `vm` 字段 | 内容 |
| --- | --- |
| `name, cpus, memory, sockets, threads` | vCPU、内存 MiB、插槽数和每核线程数。核心数由 vCPU 与拓扑推导 |
| `cpuModel, video, firmware, boot, clock, usb` | 固件为 `bios` 或 `uefi`，启动顺序优先 `disk, cdrom, network` 之一。固件创建后固定 |
| `rng, tablet, balloon, serial, agent, iso` | 独立外设和光驱装载开关 |
| `disks[]` | `pool, image, size, format, bus, cache, io, limitMiB, readOnly, discard`。`size` 用 GiB，`image` 为虚拟机专用目录下的相对路径，不含扩展名 |
| `network, nic, link` | 主网卡开关、驱动和来源。来源为 `default, vnet:名称, bridge:网桥名, passt` |
| `extraNICs[]` | `slot, model, source`，额外槽位 2–4。驱动为 `virtio, e1000e, rtl8139`，每个来源最多一次 |
| `forwards[]` | `address, protocol, listen, guest`。使用 `passt` 时最多 16 条本机 IPv4 TCP 或 UDP 映射 |

`GET /api/host?op=vm-networks` 返回 `vmNets`，含 `items, bridges, addresses, passt, warnings`。单个网络用 `op=vm-network&name=…` 查询。变更时向 `POST /api/host` 传 `request`，包含 `op=vm-network, name, action`。

- `create` 和 `edit` 使用 `network` 对象，含 `mode`（`nat, route, isolated`）、`subnet, gateway` 和可选的 DHCP `start, end`。
- 除创建外带回当前条目的 `token`。`start, stop` 切换运行状态，`enable, disable` 修改开机启动，`delete` 删除已停用且无关联的自建网络。`default` 只允许启停与自启操作。状态变化时需重新获取。

### 网卡、防火墙与 UPS

仅专用安装的本地管理员可用。读 `GET /api/host?op=…`，写 `POST /api/host` 的 `request`。设备身份、试用状态与设置凭据由主机代理复核。

`op=inventory` 和 `op=swap` 返回的 `systemSpace` 以字节为单位。`total` 是根文件系统总量，`used` 是已占用块，`free` 是已扣除文件系统保留块的可用量，`reserved` 是维护目标值，`available=max(0, free-reserved)` 是可追加分配量。系统分区不属于 `volumes`。

| `op` | 请求 |
| --- | --- |
| `interfaces` | `action=try` 带 `name, token, link`。`link` 含 `mode`（`dhcp` 或 `static`）、`address, gateway, dns, metric, mtu, ipv6`。120 秒内用 `action=keep` 或 `restore`，传 `name` 和 `token=trial.id`。确认时服务端检查当前连接实际到达的管理地址 |
| `firewall` | `action=save` 带 `token, firewall`，试用后 `keep` 或 `restore`。`enabled, default, inputOff, output, outputDefault, groups, rules` 控制方向与策略。规则按顺序匹配 `direction, device, source, destination, protocol, sport, sportEnd, port, end`，指定动作 `accept` 或 `drop`，可选 `log`。返回保护端口、命中统计和试用状态 |
| `swap` | `action=create` 带 `sizeMiB`，256 至 65536 且为 256 的倍数。`enable, disable, remove` 管理同一受管文件。每次带 `swap.token`。读回 `swap, systemSpace` |
| `docker` | `request.action, request.token, request.docker`。源和拉取 `sources, pull, cancel`，容器 `create, start, stop, restart, pause, unpause, auto-on, auto-off, remove`，详情 `inspect, logs, stats`，清理 `remove-image, forget, purge`。创建参数与卷和端口字段见[类型定义](../internal/docker/types.go)。只面向本机管理员 |
| `ups` | `action=save` 带 `token, ups`。`mode=off` 清除策略，`usb` 需设备 `usb`，`network` 需 `host, name`，可设 `tls, server, ca`。启用 `shutdown` 时另设 `delay` 秒和 `charge` 百分比，在 `request` 内传 `confirm=UPS-SHUTDOWN`，须先在市电正常时验证设备 |

### 专用主机和文件共享

| 路由 | 行为 |
| --- | --- |
| `GET /api/system` | 当前管理员的系统登录状态、SSH 限制、更新记录、固件和代理配置。`view=identity` 仅查询登录信息。`view=packages` 返回当前内核、是否有初装记录和软件包列表，限管理员 |
| `POST /api/system` | `action=activate` 传 `systemPassword, publicKey`。`public-key` 仅更换公钥。`settings` 处理 `settings.mode`（auto、notify 或 off）、`settings.schedule`（at, days, releases）和 `settings.drivers`。网络配置单独提交。`check` 检查更新。`upgrade` 需 `confirm=UPDATE`。`driver` 需白名单包名 `driver` 和 `confirm=INSTALL`。`package-plan` 传 `selection`（names, upgrade），`package-apply` 传 `planId` |
| `POST /api/power` | `action=reboot` 或 `poweroff`，对应操作的大写 `confirm`。若任务冲突或状态不明会拒绝。成功表示请求已提交。重启时可带 `watch`（客户端随机 24 字节的 48 位小写十六进制）。发出后丢失代理回执时返回 504，应查询状态，不自动重发电源命令 |
| `GET /api/reboot-status` | 仅带 `X-ZSLM-Reboot` 票据，不依赖会话。匹配且系统已重新启动时返回 `rebooted:true`。单独重启网页进程不满足条件，未知票据返回 404 |
| `GET /api/shares?protocol=…` | 仅本地管理员。`webdav, smb, nfs, ftp` 四选一。返回 `revision, shares, engine, interfaces`，不含密码或验证摘要 |
| `POST /api/shares` | `protocol, revision, action`，编辑已有授权需 `id`。支持 `add, update, enable, disable, rotate, delete` 和原生服务的 `retry`。新增或编辑传 `name, root, mode, guest, clients`，原生服务另传 `host`，WebDAV 可选 `days`。保存密码授权时当次返回 `login, password`。变更后刷新列表，旧 ID 失效。`engine.warning` 表示配置已保存但服务未就绪 |
| `GET /api/media` | 本地管理员读取 DLNA 局域网接口、共享状态和策略版本，独立软件包安装也支持 |
| `POST /api/media` | `revision, share`。`share` 含 `host, clients, root, user`。传 `null` 停用。只能选择非管理员身份 |

| 管理入口 | 请求 |
| --- | --- |
| `GET /api/entrance` | 本地管理员读取当前 `port, httpPort, from443, http, trial, trialId, deadline, reached`。`POST` 试用 `action=try` 携带 `port, httpPort, from443`。`httpPort` 缺省时保留 HTTP 跳转端口，初始为 80。`http` 表示跳转监听是否成功。传入本轮 `trialId` 从新端口 `confirm`，或从任一管理入口 `cancel`。旧页面不能确认或取消后续试用 |
| `GET /api/release` | `latest` 为最新正式版，`installer` 为同时列出安装包和清单的最新版本。`url` 为正式版说明，`installerURL` 仅在发现更新的安装包时返回发行页。`POST` 发送 `{}` 请求检查 |

更新和驱动任务交给独立的 systemd 服务。`GET /api/system?view=progress` 返回当前报告，包括 `id, status, phase, activity, current, route, details, stopping` 及可用的 `bytes, total, rate, percent, cpuMillis, worker`。`cpuMillis` 是维护服务的累计 CPU 时间，`worker` 仅报告识别出的 `dpkg, build, dkms, initramfs`。`percent` 缺失时显示未定进度。`view=history` 返回最近 32 项和可能尚未归档的当前任务。历史不含可提交的计划。`POST /api/system` 用 `action=stop-maintenance, jobId, confirm=STOP` 请求停止该编号的当前任务。等状态到达终态再开始下一次。网页不接受 shell 命令、软件包路径或任意主机代理请求。

### 代理和名称解析

`settings.network.routes` 以 `apt, docker, release, catalog, addons, relay, smtp, push, doh` 为键。每项 `mode` 取 `inherit, direct, custom`。未配置时默认继承。专用代理包括 `proxy` 和可选的 `user, password`。读取仅返回认证状态，不回显密码。详见[服务分流](NETWORK.md#按服务选择线路)。

专用系统管理员向 `POST /api/system` 提交以下动作。`GET /api/system` 返回脱敏设置、`hasPassword` 和当前试用的 `trialId, trialUntil`。不应将完整请求体记入日志。

| 动作 | 数据与约束 |
| --- | --- |
| `network` | `settings.proxy, settings.network`。`network` 含 `user, password, dns, resolvers, hosts, required, bypass, dohProxy, aptDirect, cloudDirect, cloudProxyDNS, githubProxyDNS`。DNS 为空、manual 或 doh。hosts 为域名到 IP 字符串数组的映射，resolvers 与 bypass 为字符串数组 |
| `network-keep`、`network-restore` | `trialId` 必须对应当前试用。确认过期时强制回滚 |
| `network-test` | 固定检测 Debian HTTPS 端点，返回解析来源、结果数、代理状态、连接与 TLS 结果 |

### 远程访问

`GET /api/remote` 仅限 NAS 本地管理员。`link` 包含连接状态、设备公钥摘要、服务端地址、客户端 ID 和当前凭据公开编号。`active` 表示有实际网页入口，`authorized` 表示已确认地址。`?view=certificate` 下载解析后重新编码的叶证书。`POST /api/remote` 启用二步验证时需 `otp`（邮箱模式另传 `challenge`），另传 `command`。

| command.action | 字段 |
| --- | --- |
| `bind` | `command.server, id, token, pin`。可另设 `next, switch, until`，两个时间均为 Unix 秒。更换客户端 ID 或服务端前要先解绑 |
| `authorize` | 外层 `address, features, cert, key, generate`。features 由 `ssh, vnc, dav` 组成，默认关闭 |
| `stage`、`switch` | 预存备用 `command.token`，空值清除。切换只使用明确预存的凭据 |
| `stop`、`start`、`forget` | 暂停、重连或清除本机绑定 |

中继的公开页仅 `POST /open` 接收 `access`，返回本站预设的设备入口。独立管理监听的 `GET /api` 与 `POST /api` 由中继管理页使用，具有独立 Host、Origin、Cookie、动态口令和 CSRF 校验。NAS 客户端使用单条经过验证的 HTTP/2 连接，`/v1/connect` 与 `/v1/channel` 仅在双向 TLS 的隧道监听上可用。详见[远程访问](CLOUD.md)。

### 常见错误

| 状态 | 建议处理 |
| --- | --- |
| 400 | 格式、拒绝条件、摘要或实际主机操作出错。读清原因再操作 |
| 401 / 403 | 登录过期、认证失败、令牌或权限不足。重新检查实际授权 |
| 404 | 对象、系统组件不存在，或数据卷尚未安全发布 |
| 409 | 名称、版本、固定路径或分块进度冲突，先刷新 |
| 413 / 507 | 超过大小、数量、深度限制或可用空间不足 |
| 429 | 认证请求过多，稍后重试 |
| 503 | 主机服务暂不可用、正在检查关机条件或即将停止。等待服务就绪并核对结果，避免重复提交 |
| 504 | 超时，先查询真实状态。超时不能证明服务端没有执行 |

## WebDAV

入口 `/dav/共享名/` 使用 TLS 和 HTTP Basic。密码授权的用户名为 `zs_共享名`。不要提交网页账户凭据。客户端 IP 必须符合当前授权，访客还要求直连和内网设备名单。授权根映射到 `root`。`read` 只读，`submit` 可列名称并新建，`write` 允许读写。权限独立于网页 ACL，仍需通过目录范围、卷身份和配额检查。

支持 OPTIONS、有限深度 PROPFIND（0 或 1）、GET、HEAD、PUT、MKCOL、COPY、MOVE、DELETE。COPY 和 MOVE 的 Destination 限同一授权根，不覆盖已存在的目标。DELETE 进回收站。客户端宜用 `If-Match` 或 `If-None-Match` 保护写入。此为保守的文件操作子集，不实现 LOCK/UNLOCK、自定义属性、无限深度遍历或完整协同编辑协议。
