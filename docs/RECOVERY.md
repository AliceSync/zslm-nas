# 备份、恢复与故障处理

## 先建立可验证的备份

磁盘镜像不能阻止误删、勒索软件、文件损坏或误格式化。采用独立备份介质，至少保留一份与 NAS 写入权限隔离的离线或异地副本。备份既要覆盖文件，也要覆盖权限和阵列的身份记录。每次大变更前做一次恢复演练。

| 必备资料 | 位置与检查点 |
| --- | --- |
| 用户数据 | 分别备份 `/srv/zslm-nas/local/data` 与每个已验证的 `/srv/zslm-nas/<卷>/data`。确认源卷已经挂载。不能把离线时的空目录当作有效的新版本 |
| 回收站和暂存 | 需要保留回收项时将 `.zslmnas-trash` 连同元数据一起备份。排除 `.zslmnas-staging` 中未完成的传输。网页 ZIP 不包含内部目录或整个策略 |
| 账户、权限和密钥 | `/var/lib/zslm-nas` 整个目录，尤其是 `policy.json` 和 `policy.json.initialized`、证书私钥、`reports/verify.json` 及 `reports/verify.initialized`。初始化标记须与策略一同备份。含头像、邮件与推送配置、解密密钥，备份需单独加密 |
| 阵列和 VM 身份 | `/var/lib/zslm-nas-agent`，同时保存卷名、MD UUID、ext4 UUID、初始盘序列号、WWN 与机箱槽位的离线清单 |
| 应用状态 | `/var/lib/zslm-nas-agent/apps` 的注册表、初始化标记、包对象、程序、`config`、`data` 和外部受管卷上的 `app-data` 一起备份。排除临时实例和运行套接字 |
| 专用系统 | `/etc/zslm-nas`、`/var/lib/zslm-nas-agent`、`/etc/ssh`、受管 sudo 配置、用户与组记录、管理员家目录和使用的系统软件包版本。保留 `/var/backups/zslm-nas-before-install`，并另备系统盘 |
| 中继与联网 | `/var/lib/zslm-nas/remote.json` 含网页入口私钥，`/var/lib/zslm-nas-link` 含配对密钥，`/var/lib/zslm-nas-agent` 可能含代理密码。冷备要加密，换设备优先重新绑定，不要让两台机器使用同一身份。独立中继请用离线 `backup` 导出设备清单 |
| 虚拟机 | 关闭客户机后备份 `/var/lib/libvirt/images/zslm-nas`，同时保存对应 libvirt 域 XML、网络配置和必要的受信介质校验信息。运行中的 raw 文件直接复制可能不一致 |
| 主机配置 | Debian 软件包版本、服务账户 UID 与 GID、systemd 覆盖、额外证书、受管 SSH 主机密钥及网络配置。应用不会备份其他系统服务的配置 |

所有含身份记录、TOTP 种子、SSH 主机密钥、路径或审计信息的备份都要加密保管，并独立管理解密凭据。保留原始模式和所有者。不要把备份放进同一 WebDAV 共享，也不要提交到 Git 仓库。

### 中继与网络恢复

如中继故障，改用 NAS 本地管理地址。怀疑凭据泄露时先暂停设备、吊销凭据并终止连接，再通过本地管理员复核和重新绑定。中继的 `restore` 只允许在同域的全新实例上执行，恢复后全部设备暂停。不要将旧 `server.json` 和 `token.mac` 直接回写覆盖较新的授权库。按[服务端手册](../cloud/README.md)重新签发。

代理或 DNS 错误时等待试用回滚，必要时本机执行 `sudo zslm-nas network-reset`。先查[网络配置指南](NETWORK.md)，不要在试用期间编辑解析文件、恢复旧状态或打包未确认的系统设置。

### 推荐的冷备份顺序

1. 在网页停用定时应用及扫描，关闭媒体共享，等候文件写入和下载完毕。把原有系统更新策略记下来，先改为仅手动，等候系统维护完成。让虚拟机正常关机。确认没有正在进行的阵列创建、重建或镜像安装。
2. 确认本机控制台可用。暂停其他写入者，先停止 `zslm-nas.service`，再停止 `zslm-nas-agent.service`。代理停止不会主动解散已组装的阵列。用 `findmnt` 核实所有要备份的挂载点仍指向正确设备。
3. 用已有的受信备份工具分别保存上述路径到独立介质，保留访问控制、拓展属性和数值身份。不要用会把空目录同步为删除的任务覆盖最后一份好副本。保存清单和抽样文件 SHA-256。
4. 启动 `zslm-nas-agent.service` 和 `zslm-nas.service`。重新打开网页检查卷、应用、扫描、媒体共享和更新计划，按记录恢复策略。定期在隔离环境还原一份备份，用管理员和普通成员分别确认可见范围、已知文件内容与恢复码保管情况。

## 网页暂时不可达

1. 直连显示器或打开可信虚拟机控制台，记录 TTY 上显示的 HTTPS 地址、端口和 SHA-256。已标为旧值、尚未就绪或过期的信息只可用于排查。管理员用注册名和对应的系统密码登录本机或 SSH。默认与网页同密码。首次 SSH 连接前另行核对 SSH 主机指纹。
2. 执行下方只读诊断，先看系统时间、系统盘空间、网页和主机代理日志。未配置代理与 DNS 时，`zslm-nas-net` 的启动条件未满足属于预期。下载、SFTP 或中继单独离线不需要重新安装。
3. 受管端口冲突时核对控制台和日志中的临时 HTTPS 端口。不要将登录密码发给占用旧端口的其他服务。自签证书重新签发后用有效的本机指纹核对浏览器证书，再检查「系统管理 → 管理入口」。若时间校回正确后浏览器仍无法连接，等证书刷新，确认当前服务日志。
4. 缺失、损坏的 `policy.json` 或注册标记、登录策略读取失败均须检查文件权限及可信备份。**禁止删除账户库或初始化标记来尝试重新注册**。损坏的任务队列与通知历史需单独核对，保留原件。确需修复前先关闭写入、备份并确认能从本机登录。

```sh
date -u
timedatectl status
df -h / /var/lib/zslm-nas
sudo systemctl --no-pager --full status zslm-nas zslm-nas-display zslm-nas-agent
sudo journalctl -b -u zslm-nas -u zslm-nas-display --no-pager -n 80
sudo ss -lntp
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

## 先做只读诊断

通过网页的「存储管理」展开卷身份，记录设备序列号、同步进度和异常。检查与修复时仅使用与登记硬件身份完全匹配的原盘。若网页不可用，从受信任的本机控制台检查。以下命令不创建、格式化或重组设备。

```sh
systemctl status zslm-nas-agent.service zslm-nas.service --no-pager
sudo journalctl -b -u zslm-nas-agent.service -u zslm-nas.service --no-pager -n 120
cat /proc/mdstat
lsblk --bytes --output NAME,TYPE,SIZE,MODEL,SERIAL,WWN,FSTYPE,UUID,MOUNTPOINTS
findmnt -t ext4 -o TARGET,SOURCE,FSTYPE,OPTIONS
sudo mdadm --detail --scan
```

只对已确定的 MD 设备或成员盘做进一步的只读明细检查。系统重启后 `/dev/sdX` 或 `/dev/mdN` 编号可能改变，不能据此单独判断盘位。将匹配的原始标识、阵列事件信息与离线清单逐项比对。不要把完整日志、设备标识或状态目录贴到公开问题单。

## 阵列初始化中断

| 代理记录的阶段 | 可以做什么 | 需要避免的操作 |
| --- | --- | --- |
| creating | 保留全部成员和记录，确认 MD 元数据究竟是否写入 | 不重新提交创建，不清除签名 |
| assembled | 先检查 MD 成员、同步情况和实际文件系统签名。写入阶段可能已超前于记录 | 不因记录里还没有 FSID 就重新格式化 |
| formatted | 核实原盘全部在线、MD 和 ext4 UUID、未遮盖的挂载点及空初始化目录。满足条件后网页可请求挂载 | 不把已有资料移动到初始化目录来绕过检查 |
| syncing | 等待内核完成初次同步，核对进度和原始成员。无降级且身份一致后自动开放 | 不要跳过初次同步，不强制组装 |
| ready | 由 Debian 自动组装，代理验证挂载。若启动时盘未就绪，恢复原盘后可在网页重试挂载 | 不通过改 UUID 或删除记录来强制上线 |

网页超时不能证明操作失败。代理在确认提交后会继续执行有时限的初始化。不要通过关机、杀进程或重复点击来中断格式化。出现 I/O 错误或阵列成员不明时优先保护原件，必要时交给有经验的存储人员在离线副本上分析。

### 掉盘、重排和换盘

- **仅盘序改变**时，系统会重新比对当前成员的序列号、WWN、容量和扇区，核实 MD 和文件系统 UUID。恢复后抽查不同卷上的已知文件。
- **已挂载的阵列运行中发生故障**时，内核可能继续提供降级读写。代理会撤销受管卷的发布，记录保护原因并尝试只读重挂载。检查实际挂载状态，网页告警不保证文件系统已冻结。请立刻减少写入，核实可恢复的独立备份并保存现场信息。
- **重启时降级或身份不匹配**会停止该卷的正常挂载与发布。即使底层 MD 能找到相同 UUID，这也不足以允许新硬件。若只是原盘未被识别，先按硬件运维流程恢复原设备，核对序列号和阵列事件，然后在网页点击「挂载」并确认。
- **永久更换成员盘**需要有计划的离线维护。当前版本不提供自动替换、强制组装、在线扩容或重写成员身份的接口。不要盲目复制旧盘标识或修改代理 JSON。保留原始盘与记录，在独立环境核实恢复结果。一条保守的迁移路径是在一组全新的可清空盘上创建新卷，从已验证的备份恢复用户数据，逐一重建并验收新路径授权，最后再切换业务。
- 若怀疑底层设备正在损坏，请先评估继续读取的风险。不要在唯一副本上运行自动修复、清签名、强制装配或格式化命令。

单盘还要核对 ext4 UUID，ZFS 要核对池和数据集 GUID、成员路径及 `zpool status -LP`。有保护记录时，重启不会重新开放。排除故障、确认同步完成并复查 SMART 后在存储管理中申请核验挂载。对于 ZFS 镜像，同时查看成员列表与 `scan` 行。成员恢复在线后，仍须等待重建结束。参考 [OpenZFS 成员状态](https://manpages.debian.org/trixie/zfsutils-linux/zpool-offline.8.en.html)和[维护任务](https://manpages.debian.org/trixie/zfsutils-linux/zpool-wait.8.en.html)。删除中断时请保留登记与错误日志，不要反复确认删除或擦除签名。存在未核实的设备或数据时，先使用只读副本离线恢复。

### ZFS 自动导入保护

专用安装通过 `/etc/systemd/system-generators/zfs-mount-generator` 指向 `/dev/null`，关闭通用挂载生成器。`zfs-import-cache`、`zfs-import-scan`、`zfs-mount`、`zfs-mount@` 和 `zfs-share` 的 `.service.d/90-zslm-nas.conf` 均带有 `ConditionPathExists=!/etc/zslm-nas/appliance`。保留专用标记时，systemd 跳过这些服务。内核模块加载不受影响。

- 核对 `readlink /etc/systemd/system-generators/zfs-mount-generator`，查看 `systemctl cat zfs-import-cache.service zfs-import-scan.service zfs-mount.service zfs-share.service` 及本机其他覆盖配置。上述五个服务的本地 `.service.d` 目录只允许受管的 `90-zslm-nas.conf` 生效，额外的 `.conf` 文件会阻止安装。
- 配置缺失、文件可被非特权用户修改或有冲突时，暂停维护和写入，先备份并断开无关磁盘。将本机文件与可信安装包中的 `postinst` 及备份比对，再由管理员处理冲突并重装。不要执行全盘导入来试错。
- 移除作死Nas 软件包后仍保留这些保护。改作其他用途前，先独立验证备份和每块盘的归属，规划好各池的导入、挂载与访问策略。

## 账户、密钥与应用状态

- 首次注册只开放一次。请勿删除初始化标记或策略文件来重置账户。丢失验证器时先用一枚未使用的恢复码。忘记密码时由另一个受信管理员重置。没有应急账户时，隔离客户端并从先前验证过的离线备份恢复。
- 账户策略缺失、无有效管理员或初始化标记异常时，先保全当前状态。停止服务，在隔离主机核实并成对恢复 `policy.json` 与标记，检查 `zslm-nas` 所有权、目录 `0700` 与文件 `0600`。**不要删除状态目录来获得新的注册入口。**
- 还原旧备份可能复活旧令牌、已使用的恢复码或旧密码。恢复期间不要放开客户端访问。依次轮换管理员密码、TOTP、受影响设备授权和必要的证书，然后复核用户、组、路径和插件。
- 证书告警先核对系统时间、完整证书链、私钥所有权和地址。自备证书校验失败时程序不会覆盖原文件。用[安装手册](INSTALL.md)的 systemd 覆盖切换到新证书，复核新指纹后再向客户端发布。不要只删掉证书或私钥的一半。
- 完整性基线丢失时，恢复 `reports/verify.json` 和 `reports/verify.initialized` 的匹配副本。找不到可信基线时需先借助外部清单核对输入内容，再明确重新保存授权建立新基线。
- 服务器重启后未完成的网页续传要重新选择源文件，下载任务需要重新提交 URL。服务不会尝试从记录中恢复敏感链接。`.zslmnas-staging` 中已知的未发布临时文件在该卷首次写入时清理。重启前已完成但未收到响应时，请先检查目标名和摘要。
- 数据写满时，先排查回收站、旧报告、未完成上传和虚拟磁盘。保留独立备份后再通过相应网页功能清理，不要直接删除内部目录。

## 应用与主机账户

- 还原受管系统时同时核实 `/etc/zslm-nas/appliance`、登记 UID、Linux 用户与组、SSH 主机密钥及受管授权公钥。优先离线恢复已验证的完整系统盘。不要把旧密码库单独覆盖到另一台主机。保留本机控制台，在开放网络前验证 root 登录限制和所有管理员的真实身份。
- 恢复应用时核对发行者、版本历史和 SHA-256。若密钥曾经撤销或版本有已知问题，先断开客户端，停用相关应用再核对允许列表。不要只恢复应用包而丢弃历史记录。生效的授权必须与安装摘要匹配。旧备份可能包含已删除的个人状态，请离线保管。
- 应用私有数据可从「应用商店 → 我的数据」单独导出。该文件不含应用、签名、授权和用户映射，无法独立恢复整台设备。
- 若更新中断，先查 `systemctl status zslm-nas-maintain@manual.service zslm-nas-maintain@daily.service`、`dpkg --audit`、`/var/log/apt/history.log` 和 `/var/log/dpkg.log`。保留日志、核对系统源和磁盘空间。不要删锁文件、绕过签名或并发启动另一套更新器。手工处理前准备好离线备份和本机控制台。

## 虚拟机异常

若删除前检查到目录中还有其他文件、硬链接、大小或权限异常，系统会拒绝删除并保留注册。对照保存的域 XML 与镜像备份逐项核实。若已经解除注册但删除过程失败，先保留剩余镜像、`vm-*.json` 和日志，避免复用名称。

先在「虚拟机」查看状态。从控制台对照 `sudo virsh --connect qemu:///system list --all` 和 `/var/lib/zslm-nas-agent/vm-名称.json`。注册失败时，程序可能有意保留镜像和记录。域名相同但 UUID 不同、磁盘归属不明或客户机未关机时不要删除。先检查客户机与主机日志、磁盘容量和 AppArmor 等策略，确认映像来源及其所属域后再进行针对性修复，不要全局关闭隔离保护。

更多 MD 字段和操作语义见 [Linux MD 文档](https://docs.kernel.org/admin-guide/md.html) 和 [Debian mdadm 手册](https://manpages.debian.org/trixie/mdadm/mdadm.8.en.html)。
