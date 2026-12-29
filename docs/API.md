# 网页接口参考

本文件描述自带桌面与 Go 服务之间的同源协议。它是随版本演进的内部 API。第三方文件客户端优先使用[受限 WebDAV](#webdav)。主机代理和插件使用仅限本机的 Unix 套接字，不能暴露给网页以外的调用者。

## 会话约定

- 正式环境使用 HTTPS。请求来自同源，不能跨站嵌入。普通 JSON 请求指定 `Content-Type: application/json`，请求体最多 64 KiB，拒绝未知字段和多个 JSON 值。原始文件和控制台数据直接用二进制请求体。
- 非 GET/HEAD 接口携带 `X-Go-NAS: 1`。除初始化和登录外还要携带当前会话的 `X-CSRF-Token`，值取自响应里的 `csrf`。认证 Cookie 由浏览器保管。会话轮换后重新获取身份数据。后台查询可用 `X-Background: 1`，避免延长空闲计时。
- 成功的 JSON 接口通常返回 200。错误体为 `{"error":"说明"}`。文件、终端流与 WebDAV 各自使用相应的响应格式。路径用 URL 查询参数或 JSON 字符串传递，采用 UTF-8，查询参数只编码一次。
- 密码、令牌和一次性口令只放请求体或认证头。不要把 Cookie、完整请求日志、实际密码或恢复码写入仓库或诊断报告。

| 方法和路径 | 输入及行为 |
| --- | --- |
| `GET /api/session` | 返回 `demo, setup, version, managed`，已登录时还包含 `user, role, csrf, mfa, dav, devices` |
| `POST /api/setup` | 首次配置时提交 `user, password`，无需访问码或来源 IP 校验。首次有效提交成功后其余注册返回 409。专用安装还须提供不同的 `systemPassword`，可选 `publicKey`（单条 OpenSSH Ed25519 公钥）。若返回 `systemError`，网页账户已创建，请在系统设置中重试激活 |
| `POST /api/login` | `user, password`。若返回 `needOTP`，下一次提交同时带 `otp`。`demo:true` 仅限本地演示 |
| `GET /api/ping`、`POST /api/logout` | 检查会话、注销当前设备 |
| `POST /api/account` | `action, password` 加操作字段。支持 `password`（newPassword）、`prepareMFA`、`enableMFA`（otp）、`disableMFA`（otp）、`signoutOthers`、`dav`（label, root, mode, days）、`revokeDAV`（可选 device） |
| `GET /api/overview` | 授权卷、主机名及近期事件。管理员另有告警，管理员和观察员有主机指标 |
| `GET /api/events` | 最近活动。管理员查看全局，其他账户查看自身 |

## 文件接口

| 方法及路径 | 主要参数或行为 |
| --- | --- |
| `GET /api/stat` | `path` 获取单项元数据，包含 `path, name, dir, size, modified, etag, rights` |
| `GET /api/files` | `path, paged=1`，续页带 `cursor`，返回 `current, items, next`。缺少 next 表示本次结束 |
| `GET /api/search` | `path, q`，返回 `items, limited` |
| `GET /api/trash` | `paged=1, cursor`，返回 `items, next`。管理员可见其他人的回收项 |
| `GET /api/content` 或 `HEAD` | `path, etag`，可选 `inline=1`。支持范围请求。HTML、SVG 等主动内容始终按下载处理 |
| `GET /api/archive` | `path, etag`，目录 ZIP 流。连接中断时应丢弃不完整结果 |
| `PUT /api/files` | `path` 和原始内容。无 `etag` 时只新建，显式传入原始版本才可更新。可提供 `sha256` |
| `POST /api/files` | `action` 为 `mkdir, move, copy, trash, restore, purge, sha256`。移动和复制使用 `path, to` 指定完整路径。涉及已有对象时传 `etag`。还原和永久删除使用回收项 `id`，后者另需 `confirm` 和当前账户 `password` |

网页返回的 `etag` 是应用版本标识。JSON 和查询中传原值。HTTP 标准响应头中的 ETag 带引号。目录有增删或授权变化时，游标可能失效。遇到冲突从第一页重新开始。未分页的兼容接口对超大目录有限制。

### 分块上传

仅在发起请求的 Web 会话内有效，临时数据不出现在普通文件列表中。每次提交顺序的一块，不能跳过、并发追加或覆盖。块大小由 `chunk` 返回，当前为 8388608 字节，最后一块用实际剩余长度。空文件使用普通 PUT。

1. `POST /api/uploads` 发送 `{"action":"begin","path":"/local/example.bin","size":16777230}`。返回 `id, path, size, chunk, offset, prefix, updated`。对同一会话和同一路径的相同长度重复调用会取得现有进度。
2. `PUT /api/uploads?id=…&offset=…` 发送带准确 Content-Length 的原始分块。`X-Chunk-SHA256` 为本块的 64 位小写十六进制摘要，`X-Upload-Prefix` 为上次确认的 prefix。起点是 32 个零字节。每块确认后，新的 prefix 为上次的 32 字节原值与本块的 32 字节 SHA-256 摘要拼接后的 SHA-256。该指纹用于检测重选文件时内容是否连续。
3. 重新选择文件须重新计算已确认的本地前缀，一致后才从 offset 续传。服务端在完成时另返回整个文件的 `sha256`。客户端错过响应时先用 `GET /api/uploads?id=…` 询问进度或回执，再决定是否重试。确认回执不能代替本地源文件的独立摘要。
4. `GET /api/uploads` 列出此会话的未完成任务。`POST /api/uploads` 发送 `{"action":"cancel","id":"任务编号"}` 仅丢弃未发布的暂存内容。登出、过期、服务重启或失去有效权限后不能继续原任务。

## 应用和远程下载

| 路由 | 行为 |
| --- | --- |
| `GET /api/store` | 本机目录、可用授权和 `revision`。普通账户仅看到可用的已安装应用和本人能使用的目录 |
| `POST /api/apps` | `id, digest, action`，可选 `item, input, source, selected, output`。`open` 打开，`export` 需指定输出目录下的新 `.txt`。`tick` 和 `ping` 由系统保留。响应为声明式页面，可有服务端校验的 `tracks` |
| `GET /api/app-data` | 本人的应用状态摘要 `entries`，含 `id, bytes, modified, revision`。不接受用户选择 |
| `POST /api/app-data` | 使用 `password, id, revision`。`action=exportData` 返回 Base64 数据和 SHA-256。`action=clearData` 还需要 `confirm="ERASE 应用ID"` |
| `GET /api/downloads` | 管理员看到全部任务。已开通的成员只能查看自己的任务 |
| `POST /api/downloads` | `action=add` 提交 `url, path, sha256, threads`，并发 1 至 8，默认 4。`direct=true` 仅管理员可用。`action=cancel` 提供任务 `id` |

`POST /api/store` 只允许管理员。除 `inspect` 外，每次都要提供网页密码 `password`。

- `inspect` 使用 `path` 查看包的清单、发行者指纹与整体摘要。可传 `digest` 预先核对整包 SHA-256。`trust, untrust, suspend, restore` 传 `key` 和大写操作名加空格与完整公钥指纹作为 `confirm`。`import` 传 `path, digest`。`suspend` 将该公钥签发的所有应用隔离并停用，`restore` 解除隔离后仍需逐个启用。管理员可在 `GET /api/store` 的 `suspended` 查看已隔离的指纹。
- `install, start, stop, uninstall, forget` 传 `id, digest`。安装、卸载与移出商店另需 `confirm`，分别为 `INSTALL`、`REMOVE` 和 `FORGET` 加空格和 ID。安装取候选摘要，启停和卸载取当前安装摘要。
- `grant` 传 `revision, id, digest, grant`。授权中的 `users, groups, source, read, output` 控制使用者、列表目录、单文件读取及导出目录。可选 `runAs, every` 指定单独授权的普通成员与间隔分钟数（15、60、360、1440）。`tick` 按上述身份和授权执行一次已设置的任务。完整边界详见[应用指南](APPLICATIONS.md)。

## 管理员接口

变更管理操作通常需要在 JSON 顶层传入当前管理员 `password`。生产主机的破坏性操作应从网页逐项复核后执行。不要自动确认或重试格式化、强制关机或删除。

| 接口 | 功能 |
| --- | --- |
| `GET /api/policy` | 返回安全过滤后的用户、组、规则和 `revision` |
| `POST /api/policy` | 使用上次读取的 `revision`、`action` 和对应字段。支持 `addGroup, removeGroup, addUser, updateUser, resetPassword, clearMFA, revokeApps, rule, removeRule`。新建或修改普通成员时 `downloads` 控制远程下载权限 |
| `GET /api/access` | `user` 为用户名或 `plugin:ID`，`path` 为虚拟路径。返回 `effective, granted, denied, matches, pinned` 及可能的 `missingBrowse` 等解释 |
| `GET /api/host` | `op=inventory, services, smart, logs, vms` 之一，单项查询增加 `name` |
| `POST /api/host` | `request.op` 为 `plan, commit, mount, service, vm`。预览使用 `name, level, disks`，提交绑定同一会话与未过期的 `token, confirm`。后四类操作必须验密 |
| `GET /api/plugins`、`GET /api/report?id=…` | 插件运行状态及授权信息、当前代次的详细结果 |
| `POST /api/plugins` | `id` 为 `index, dedup, verify`，`action` 为 `save, start, stop, remove, run`，另有 verify 专用 `accept`。保存传 `grant`，包含 `source, output, enabled, interval`。接受基线必须传当前报告 `scan`。除 run 以外需验密 |
| `POST /api/install` | 传 `path, password, vm`。vm 包含 `name, cpus, memory, disk, network, sha256`。内存单位 MiB，磁盘单位 GiB |
| `POST /api/console` | `kind=ssh` 使用 `cols, rows`，只能连接当前管理员在专用系统中激活的账户，`name` 可省略，`kind=vnc` 使用受管客户机名称。验密后返回会话专属 `id` |
| `GET /api/stream`、`POST /api/input`、`POST /api/disconnect` | 查询参数 `id`。前者为唯一输出流，输入按顺序发送最多 64 KiB 的原始字节。终端尺寸通过 `size=列数x行数` 调整 |

管理员查询 `op=inventory` 时，`volumes[].disks` 记录建卷时的成员，`members` 以卷名为键，按同一顺序返回本次核验结果。只有 `state=matched` 才会带 `current` 设备名。其余状态包括 `missing`、`ambiguous`、`changed` 和 `unknown`。硬件在场不代表 MD 已正确组装，挂载操作仍需重新检查。不要把历史设备名当作当前设备名。

路径权限的 `rule` 包含 `subject, path, allow, deny, selfOnly`。允许与拒绝使用位掩码，浏览 1，读取 2，新建 4，修改 8，删除 16。详见[权限算法](ARCHITECTURE.md)。系统服务 action 为 `start, stop, restart, enable, disable`。虚拟机支持 `start, shutdown, reboot, destroy, eject, delete`。

### 专用主机和文件共享

| 路由 | 行为 |
| --- | --- |
| `GET /api/system` | 当前管理员的系统登录状态、SSH 限制、更新记录、固件和代理配置。`view=identity` 仅查询登录信息。`view=packages` 返回当前内核、是否有初装记录和软件包列表，限管理员 |
| `POST /api/system` | `action=activate` 传 `systemPassword, publicKey`。`settings` 只处理 `settings.mode`（auto、notify 或 off）和 `settings.drivers`。网络配置单独提交。`check` 检查更新。`upgrade` 需 `confirm=UPDATE`。`driver` 需白名单包名 `driver` 和 `confirm=INSTALL`。除检查外均须管理员网页密码 |
| `POST /api/power` | `action=reboot` 或 `poweroff`，`password` 及对应操作的大写 `confirm`。若任务冲突或状态不明会拒绝。成功仅表示关机请求已提交 |
| `GET /api/media` | DLNA 局域网接口、共享状态和策略版本，独立软件包安装也支持 |
| `POST /api/media` | `password, revision, share`。`share` 含 `host, clients, root, user`。传 `null` 停用。只能选择非管理员身份 |

更新和驱动任务交给独立的 systemd 服务。接口返回时安装可能尚未开始，应再次查询状态。网页不接受 shell 命令、任意系统包名或任意主机代理请求。

### 代理和名称解析

专用系统管理员向 `POST /api/system` 提交以下动作，均需当前网页密码。`GET /api/system` 返回脱敏设置、`hasPassword` 和当前试用的 `trialId, trialUntil`。不应将完整请求体记入日志。

| 动作 | 数据与约束 |
| --- | --- |
| `network` | `settings.proxy, downloadProxy, useSystem, network`。`network` 含 `user, password, dns, resolvers, hosts, required, bypass, dohProxy, aptDirect, cloudDirect, cloudProxyDNS`。DNS 为空、manual 或 doh。hosts 为域名到 IP 字符串数组的映射，resolvers 与 bypass 为字符串数组 |
| `network-keep`、`network-restore` | `trialId` 必须对应当前试用。确认过期时强制回滚 |
| `network-test` | 固定检测 Debian HTTPS 端点，返回解析来源、结果数、代理状态、连接与 TLS 结果 |

### 远程访问

`GET /api/remote` 仅限 NAS 本地管理员。`link` 包含连接状态、设备公钥摘要、服务端地址、客户端 ID 和当前凭据公开编号。`active` 表示有实际网页入口，`authorized` 表示已确认地址。`?view=certificate` 下载解析后重新编码的叶证书。`POST /api/remote` 需 `password` 和已启用的 `otp`，另传 `command`。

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
| 504 | 超时，先查询真实状态。超时不能证明服务端没有执行 |

## WebDAV

入口 `/dav/` 使用 Basic 认证，填写 NAS 用户名和每设备单独的应用令牌。正式部署只通过验证过的 TLS 使用。根目录映射到该设备的 `root`，`read`、`submit`、`inherit` 与账户 ACL 共同限制方法和文件范围。

支持 OPTIONS、有限深度 PROPFIND（0 或 1）、GET、HEAD、PUT、MKCOL、COPY、MOVE、DELETE。COPY 和 MOVE 的 Destination 限同一授权根，不覆盖已存在的目标。DELETE 进回收站。客户端宜用 `If-Match` 或 `If-None-Match` 保护写入。此为保守的文件操作子集，不实现 LOCK/UNLOCK、自定义属性、无限深度遍历或完整协同编辑协议。
