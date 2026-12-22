# 二期调研：长期受管客户端的安装机制

日期：2026-12-22 · 状态：**调研结论（待评审，非已获批设计）** · 跟踪：item 139
前置：一期设计文档 [`2026-12-15-remote-ops-tunnel-design.md`](2026-12-15-remote-ops-tunnel-design.md) 的「二期展望」节、README「安全边界」节、[`threat-model.md`](threat-model.md)。

## 0. 这份文档是什么、不是什么

- **是**：对「长期受管客户端」形态的调研结论——安装形态、身份模型、审计合规、更新机制、杀软对策、分期建议，带出处和取舍，供拍板。
- **不是**：已获批的设计。一期 README 与威胁模型把「写注册表持久化、装系统服务、静默自启动」列为**反目标**（见 [`../README.md`](../README.md) 安全边界节、[`threat-model.md`](threat-model.md)「明确不做的防护」节）。长期受管在技术上必然偏离这份清单，本文逐条算清偏离的代价与合规路径；**未经评审批准，产品代码不得引入本文描述的任何持久化行为**。
- 结论分级词：**已验证** = 查了官方文档原文或仓库内实测记录；**推断** = 由公开机制推导、未在本环境实测；**未覆盖** = 拿不到依据，列成待办。本文没有「实测」级别的二期新现象——二期方案还没实现，也无常驻环境可测。

## 1. 要解决的问题

一期形态是**临时会话**：用户机跑免安装单文件 host，窗口显示配对码，运维在控制台向用户索取配对码后批准，会话 TTL（默认 30 分钟）到期自动拆除，进程退出零残留。这个模型的前提是**机器前有个活人**能运行程序并口头报码。

二期要覆盖的是另一类机器：无人值守的门店收银机、公共工位机。特征：

- 平时没有人登录或报码，故障（蓝屏、渠道异常、系统配置错误）需要运维主动远程上门。
- 机器需要重启后自动恢复在线，否则「装机时有人在、半夜崩溃后没人重启 host」，失去受管意义。
- 目标机全为 Win10 及以上（一期设计文档「已确认的部署与环境事实」第 2 条）；macOS/Linux 也要能跑，但门店场景以 Windows 为主。

由此推导出二期必须回答的四件事：**客户端怎么常驻**（第 2 节）、**没有用户报码后信任怎么建立**（第 3 节）、**无人值守的管理员 shell 怎么审计**（第 4 节）、**常驻二进制怎么更新**（第 5 节）。第 6 节处理溢信 IP-Guard 与杀软，第 7 节给分期与成本，第 8 节是结论与待拍板清单。

### 1.1 对一期反目标的偏离清单（诚实账）

| 一期反目标 | 长期受管是否必然偏离 | 说明 |
| --- | --- | --- |
| 不装系统服务 | **偏离**（Windows 服务 / macOS LaunchDaemon / Linux systemd unit） | 核心偏离，第 2 节论证为何没有不偏离的替代 |
| 不写注册表持久化 | **偏离**（服务安装本身写 `HKLM\SYSTEM\CurrentControlSet\Services`，官方文档明确 CreateService 即在该键下创建服务项，[已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)） | 随「装服务」捆绑发生，无独立额外行为 |
| 不静默自启动 | **部分偏离**：开机自启是目标行为，但「静默」与否取决于企业审批与安装可见性 | 用 OA 审批 + MSI 显式安装 + 控制台设备列表把「静默自启」转为「受管自启」 |
| 不隐藏进程 | **不偏离**：服务/守护进程在 SCM、「服务」控制台、`launchctl print`、`systemctl status` 完全可见 | 安装物本身也应带版本号与发布者信息 |
| 不加壳、不混淆、不注入 | **不偏离**：延续一期对策（Go 原生产物、trimpath、开源可复现，见设计文档「杀毒与安全软件误报对策」节） | 无冲突 |

一期的临时形态定位（README 开头的产品一句话）不必放弃：本文推荐**双模式共存**（3.5 节），受管形态是对同一 relay 的增量能力，不推翻一期用户机模型。

## 2. 安装形态候选与取舍

### 2.1 常驻要满足的硬性要求

| 要求 | 为什么 |
| --- | --- |
| 无人登录也在线 | 收银机夜间死机、蓝屏重启后必须自动回到受管状态，这是「受管」的定义本身 |
| 崩溃/重启自恢复 | 进程异常退出后不需要人到场重启 |
| 管理员权限 | 排查蓝屏、改系统配置需要（一期通道内就是管理员 shell，README「架构」节） |
| 可集中卸载 | 设备退役时能干净移除，不留残留 |

Windows 服务、macOS LaunchDaemon、Linux systemd unit 是三大平台唯一同时满足这四条的标准机制。其余候选各缺一条以上，逐条看：

### 2.2 Windows 候选

**服务（推荐主形态）。**

- 权限要求：创建/删除服务需要管理员令牌——SCM 默认只给 Administrators `SC_MANAGER_ALL_ACCESS`，「只有具有 Administrator 特权的进程才能打开可用于 CreateService 的句柄」（[官方文档，已验证](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)）。即安装时弹一次 UAC（或静默安装在管理员上下文），运行期不再需要。
- 无人登录可行性：服务「即使没有用户登录也能执行」（[官方文档，已验证](https://learn.microsoft.com/en-us/windows/win32/services/services)）；`SERVICE_AUTO_START` 开机由 SCM 拉起（[CreateService 启动类型表，已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)）。同类产品先例：Tailscale 的 Windows 客户端默认运行在用户登录会话里，用户注销或设备重启后即断开，需显式启用 unattended 模式（Server mode）才能无人登录在线（[Tailscale 文档，已验证](https://tailscale.com/docs/how-to/run-unattended)）。
- 崩溃自恢复：SCM 故障恢复动作由 `SERVICE_FAILURE_ACTIONSW` 配置——按 `SC_ACTION` 列表依次执行重启服务/运行命令/重启计算机（带毫秒级延迟），并按无故障时长重置失败计数（`dwResetPeriod`）（[SERVICE_FAILURE_ACTIONSW，已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actionsw)、[SC_ACTION，已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-sc_action)、[ChangeServiceConfig2W（`SERVICE_CONFIG_FAILURE_ACTIONS`），已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfig2w)）。命令行 `sc failure` 的语法只存于 [previous-versions 归档页](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc742019%28v%3Dws.11%29)（归档页；现行行为一致，二期原型机实测确认）。
- 一个常驻特有的坑：host 拨号前用 `internal/serverurl` 硬校验服务端地址，不合规**启动即报错退出**（现行口径见 [`docs/config.md`](config.md)「host 参数」与 [`docs/deploy-lan.md`](deploy-lan.md)「升级顺序」节，已验证）。服务形态下这就是「烧错地址 + SCM 无限重启循环」，受管安装脚本必须先用 `--print-server` 校验烧录值、确认一次注册成功后再启用自启（建议部分属推断，二期原型机验证）。
- 一个必须提前想清楚的约束：**服务从 Vista 起不能直接和用户交互**，所有服务都在 Session 0，「NoInteractiveServices 默认为 1」（[官方文档，已验证](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services)）。这意味着受管 host **不能像一期那样在用户屏幕上显示配对码窗口**——配对码模式在常驻形态里物理不可用，这就是第 3 节身份模型必须重造的根因。
- 卸载与残留：`sc delete` + 文件目录清理；用 MSI 封装时 Windows Installer 跟踪它写入的文件与注册表项，卸载最干净。
- 杀软判定概率：服务创建与修改是 MITRE ATT&CK [T1543.003（Windows Service）](https://attack.mitre.org/techniques/T1543/) 的正规检测类目，分析源包含 `sc.exe`/`services.exe`/注册表服务项写入/异常父进程树（AN1575，已验证）。任何企业级常驻客户端都绕不开这一类，概率「中」——但这是正当企业软件形态（Tailscale、各家 EDR 自身都是 SYSTEM 服务），关键在 OA 白名单与可见安装，见第 6 节。

**计划任务（不做）。**

- 能配成「无论用户是否登录都运行」：`TASK_LOGON_PASSWORD`（注册时存密码）或 `TASK_LOGON_SERVICE_ACCOUNT`（Local System/Local Service/Network Service）（[官方枚举，已验证](https://learn.microsoft.com/en-us/windows/win32/api/taskschd/ne-taskschd-task_logon_type)）；以 SYSTEM 身份排程需要管理员权限——`schtasks` 文档写明「`/ru` 只决定任务运行时的权限，不决定排程时的权限；无论 `/ru` 取何值，只有管理员能排程任务」（[已验证](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create)），任务安全上下文文档另写明：非管理员用户注册任务若用 S4U/交互登录类型运行在自身账户下无需密码，否则需提供密码，且不能用 Local Service 或组作安全上下文（[已验证](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)）。
- 缺点：计划任务不是为「常驻进程」设计的——崩溃后靠失败重启策略补拉，语义比服务弱；且「用计划任务伪装常驻」恰是恶意软件高频形态（MITRE [T1053.005](https://attack.mitre.org/techniques/T1053/005/) 持久化类目），在安全软件眼里比正规服务更可疑。一个「每 5 分钟被任务计划服务定时拉起的未签名 exe」与一个「带版本信息、SCM 管理的服务」，前者行为指纹更接近攻击样本。
- 结论：不做。若某些机器组策略锁死服务创建（企业环境未覆盖，见 8.3 待办），宁可阻塞该设备受管，也不用计划任务绕——绕过去恰好踩「规避」红线。

**登录自启动（Run / RunOnce 键）与 Startup 文件夹（不推荐）。**

- 机制：Run 键在**用户登录时**执行程序，进程以该用户权限运行（[官方文档](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)、[MITRE T1547.001](https://attack.mitre.org/techniques/T1547/001/)，均已验证）。写 HKLM Run 键需管理员；写 HKCU 不需要，但只在登录时生效。
- 三条硬伤：不登录不上线（蓝屏重启后停在登录界面就失联）；以普通用户权限运行，拿不到管理员 shell；Run 键/启动文件夹是 ATT&CK「Boot or Logon Autostart Execution」的第一子类，是杀软行为库最熟的恶意持久化签名。与目标矛盾最大、可疑度最高，**双重出局**。

**MSI 静默安装（推荐作为交付载体，不是常驻机制本身）。**

- Windows Installer 的 per-machine 安装写 Program Files 与 HKLM；原文口径是「标准用户权限有限，未先获得许可时可能被阻止执行 per-machine 安装」（[官方文档，已验证](https://learn.microsoft.com/en-us/windows/win32/msi/installation-context)）；`msiexec /i app.msi /quiet /norestart` 提供零交互安装（[官方选项表，已验证](https://learn.microsoft.com/en-us/windows/win32/msi/standard-installer-command-line-options)）。
- 价值：把「拷二进制 + CreateService + 防火墙放行」封成一次事务，卸载即回滚；配合企业分发工具（SCCM/Intune/组策略）实现批量。二期建议 Windows 交付物从「裸 exe」升级为「裸 exe（临时形态）+ MSI（受管形态）」，MSI 内部仍调用同一 host 二进制的服务安装子命令。同类先例：Tailscale 的 Windows MSI 以属性暴露静默安装开关与无人值守模式（`TS_NOLAUNCH` 仅静默安装时适用、`TS_UNATTENDEDMODE` 三态），是「MSI 静默安装 + 无人值守」组合的现成做法（[Tailscale MSI 属性，已验证](https://tailscale.com/docs/install/windows/msi)）。

**组策略（GPO）软件下发（可选分发渠道）。**

- 「分配」到计算机的 MSI 在**计算机启动时**安装，全体登录用户可用（[官方文档，已验证](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/use-group-policy-to-install-software)）。需要域环境与分发点共享。
- 定位：它是「怎么把 MSI 铺到几百台机器」的答案，不改变客户端形态本身。公司门店机是否全部加域属未覆盖信息（8.3 待办），若加域，GPO 是批量装/批量换版本的最省事渠道；若不加域，退回人工/脚本单台安装 + OA 审批。

### 2.3 macOS 候选

| 形态 | 时机 | 权限 | 结论 |
| --- | --- | --- | --- |
| LaunchDaemon（`/Library/LaunchDaemons`） | 开机即加载，root 运行，关机 SIGTERM | plist 必须 root 所有、600/400 权限（[Apple 官方文档，已验证](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)）；装进该目录需 root 权限即一次 sudo（推断） | **推荐**，`KeepAlive` 提供崩溃自恢复 |
| LaunchAgent（`~/Library/LaunchAgents` 等） | 用户登录后加载，以该用户身份 | 用户目录版不需要 root | **不推荐**：与 Windows Run 键同病——无人登录不上线、拿不到 root；LaunchAgent 同样在 ATT&CK T1543.001 检测类目内，可疑度不降、能力却缺 |

要点：

- Apple 文档同时要求守护进程**不要自行 daemonize**、要处理 SIGTERM、用 plist 的 `UserName`/`WorkingDirectory` 而非代码内改身份（已验证）——Go 二进制直接由 launchd 托管即可。
- macOS 常驻形态对**签名与公证是硬需求而非可选项**：Apple 安全指南的 Gatekeeper 页写「用户下载并打开 App Store 之外的 app、插件或安装包时，Gatekeeper 会验证软件来自已识别的开发者、已经 Apple 公证为不含已知恶意内容且未被篡改」（[Gatekeeper 页，已验证](https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web)）；Apple 的代码签名页另写明「在 macOS 10.15 或更高版本上，App Store 之外分发的所有 app 都需要由开发者用 Apple 签发的 Developer ID 证书（配合私钥）签名并经 Apple 公证，才能在默认 Gatekeeper 设置下运行」（[App code signing 页，已验证](https://support.apple.com/guide/security/app-code-signing-process-sec3ad8e6e53/web)）。一期「不做代码签名」的结论在 macOS 常驻形态不成立，需要 Apple Developer Program（99 美元/年，公开定价）；不采购则 macOS 受管形态实际上无法分发。列为拍板项（8.2）。
- TCC（Full Disk Access 等）对 root 守护进程是否放行属**未覆盖**：公开文档口径是权限按「负责该访问的 app」判定，root 不自动豁免（推断级）。二期开工前需在真机验证「LaunchDaemon root 进程读受 TCC 保护路径」的行为，写进验收。

### 2.4 Linux 候选

- **systemd unit（推荐，无争议）**：`/etc/systemd/system/quickrelay-host.service`，`Restart=on-failure`（官方手册称其为长驻服务的推荐值，`RestartSec` 默认 100ms，重启受单元级限速 `StartLimitIntervalSec=`/`StartLimitBurst=` 约束，[freedesktop 手册，已验证](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)）。一期 `docs/deploy-lan.md` 已给服务端 systemd 单元先例，客户端 unit 结构一致。
- 分发用发行版包管理（deb/rpm 的 postinst 里 `systemctl enable`），卸载走 `apt remove`/`dnf remove` 自动 disable + 清 unit，残留面最小。
- 门店场景 Linux 终端机占比低，Linux 受管形态排最后实现即可，机制上没有额外风险。

### 2.5 小结（Windows 视角一张表）

| 候选 | 无人登录在线 | 管理员权限 | 崩溃自恢复 | 卸载干净 | 杀软可疑度 | 结论 |
| --- | --- | --- | --- | --- | --- | --- |
| Windows 服务（+MSI 封装） | 是 | 是（SYSTEM/管理员账户） | SCM 故障动作 | MSI 事务卸载 | 中（正规企业形态，T1543.003 类目） | **推荐** |
| 计划任务 | 是 | 是 | 弱（靠失败重启策略） | 一般 | 中高（T1053.005 恶意高频） | 不做 |
| Run 键 / Startup 文件夹 | 否 | 否（普通用户） | 无 | 差（易留残值） | 高（T1547.001 第一签名） | 不做 |
| GPO 下发 | 渠道，非形态 | — | — | — | — | 有域则作分发渠道 |

## 3. 身份与配对模型怎么变

### 3.1 一期模型的失效点

一期授权链是「控制台管理员口令 → 向用户索取其窗口上的配对码并输入批准 → 一次性远程链接」（README「架构」节；设计文档把配对码定为进入批准判据，非可选项）。它防的是「host 冒充机器名诱导批准」（威胁模型表第二行）。常驻形态下：没有窗口显示配对码（Session 0 隔离，2.2 节），也没有人能报码。**配对码机制整体失效，必须换成设备侧凭据**。

### 3.2 设备凭据的候选形态

| 方案 | 机制 | 泄露影响面 | 吊销 | 评价 |
| --- | --- | --- | --- | --- |
| 共享 enrollment 口令（同现在配对码长期化） | 装机时输入一次管理员下发的口令 | 口令泄露 = 任何人可注册伪设备 | 改口令，全体重装 | **否决**：无法定位吊销单台，横向面最大 |
| per-device 长期 token（注册时一次性下发，存本地文件） | host 首帧提交 token 登记 | 单台设备身份被冒用 | 服务端删该 token | 可用但粗糙：token 静态、无限期、失窃后直到吊销前无自然失效 |
| **per-device 密钥对 + relay 侧 CA 签发的设备证书（推荐）** | 首次 enrollment 用一次性 enrollment 码换证书（短期，如 30 天，自动续期），私钥留设备 | 证书有 TTL，泄露窗口有限；且会话仍需批准（3.4） | 停续 + 列入吊销列表即失效 | 对齐行业成例：AD 计算机账户就是「每机一份凭据 + 自动轮换」（[微软文档称其密码自动更改，已验证](https://learn.microsoft.com/en-us/entra/architecture/service-accounts-computer)；组策略「Domain member: Maximum machine account password age」写明默认每 30 天提交一次改密，[已验证](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age)）；OpenSSH 生态的 CA + principals + 吊销（`TrustedUserCAKeys`/`AuthorizedPrincipalsFile`/`RevokedKeys` KRL，[sshd_config(5)，已验证](https://man.openbsd.org/sshd_config.5)）给了同类模板 |
| 设备指纹（硬件 ID）作身份 | 采集硬件特征绑定 | 可伪造，且指纹采集本身是 EDR 敏感行为 | — | **否决**：安全性弱、合规观感差，不作主凭据（可作辅助标签） |

enrollment 码的生成与管理强烈建议参考 Tailscale pre-authenticated keys 的公开经验（[官方文档，已验证](https://tailscale.com/kb/1085/auth-keys/)）：管理员在控制台生成、可选一次性/可复用、1–90 天有效期（默认上限 90 天）；官方明言「可复用密钥若被盗非常危险」，建议存密钥库；以及一条重要教训——**吊销密钥不会让已用该密钥接入的节点下线，必须逐节点删除**。映射到 QuickRelay：吊销操作必须同时作用于 enrollment 凭据**和**已注册设备本体，二者是不同的表项，UI 上不能合并成一个按钮。

### 3.3 谁保管什么

| 秘密 | 保管方 | 保护 |
| --- | --- | --- |
| 设备私钥 | 设备本机 | 只存服务账户限权的本地目录（Windows ProgramData 子目录 / macOS `/var/db` 类 / Linux `/var/lib`），文件权限 0600 或 NTFS ACL 等价收紧；不落注册表、不进日志 |
| 设备证书公钥与状态（active/revoked/expired） | relay 服务端 | 新实现的持久化设备注册表（一期 Store 是纯内存，`internal/relay/store.go` 注释「keeps sessions and one-time tokens in memory」，已验证；设备注册表是二期服务端最大新增面，见 7.1） |
| CA 私钥（签设备证书） | relay 服务端 | 与 `ADMIN_PASSWORD` 同级：只落服务端磁盘、备份加密、不进审计不进日志 |
| enrollment 码 | 管理员（控制台生成）→ 装机人（一次性） | 短 TTL、一次性优先；批量装机用有限次可复用码并计数 |

### 3.4 会话授权：enrollment 不等于接入授权

推荐坚持这条原则：**预注册只解决「这台机器是谁」，不解决「这次能不能进来」**。即使设备证书有效，每次运维接入仍需控制台管理员显式批准（批准动作、批准人、来源 IP 进审计，见第 4 节），TTL 照常 30 分钟拆会话。理由：

- 一期威胁模型把「控制台管理员口令失陷 = 运营方失陷」列为不设防边界；若再叠加「设备凭据泄露 = 该机器管理员 shell 直通」，两条独立泄露拼起来就是无人见证的横向移动，而无人值守机器恰恰是攻击者最有价值的跳板。逐次批准让任何一次生产接入都留下「人在环上」的证据链。
- 配对码在受管模式里的替代品是「设备批准时控制台展示 enrollment 时登记的指纹/序列号，运维比对工单资产编号」——把「向活人索码」换成「向台账核对设备身份」，防冒充的逻辑不变。
- 允许存在「自动批准」开关（按设备或设备组），但默认关，且这是**需要主人明确拍板的风险决策**（8.2），调研结论不预设其获批。

### 3.5 与一次性配对模式的共存

同一 relay 双模式并行：

- **临时模式（一期，默认）**：host 前台运行、显示配对码、退出零残留。用户报修场景继续用它。
- **受管模式（二期新增）**：设备已 enrollment、常驻服务在线；控制台待接入列表区分「临时请求」与「受管设备请求」；批准流程、TTL、审计、断线即拆语义完全沿用一期（不做「常驻会话」——设备常驻 ≠ 会话常驻）。
- 同一台机器两种模式可以并存（装机测试期常见）；受管设备注册后，管理员可按设备禁用其临时模式请求，减少冒充面。

### 3.6 凭据泄露影响面小结

| 泄露物 | 攻击者获得 | 攻击者拿不到 |
| --- | --- | --- |
| 单台设备证书+私钥 | 冒充该设备上线、看该设备被批准的会话是否存在 | 直接进 shell（仍需控制台批准 + 一次性远程链接） |
| enrollment 码 | 注册新伪设备（受 TTL 与次数限制） | 已有设备的身份 |
| relay 服务器/CA 私钥 | 全体设备身份伪造（等价于运营方失陷，一期既定边界） | — |

## 4. 审计与合规：长期受管 + 管理员权限

### 4.1 这条风险单独说

常驻客户端意味着：**一批没人盯着的机器，7×24 小时挂着一个能被远程唤起的管理员 shell**。这是一期从未有过的风险量级——一期最坏情况是「一次被错误批准的会话」，二期最坏情况是「设备凭据批量泄露后，攻击者获得整批收银机的持久远程接入点」。这个产品形态在 EDR 视角与「后门」几乎同构（远程接入 + 自启 + 系统权限 + 内嵌 SSH server），它的合法性只能来自三样东西：**OA 事前审批（走 OA「办公电脑权限申请流程」）、全量事后审计、开源可审查**。任何一条打折，这个形态就不该上线。本节与第 6 节的存在理由即在此。

### 4.2 审计需要新增什么

一期已有四类记录（session / command / file / console，README「审计」节，逐字段口径在 [`docs/audit.md`](audit.md)）。受管模式新增事件类型，全部走同一 JSONL 落盘与 fsync-ack 机制：

| 新事件 | 必记字段 | 为什么 |
| --- | --- | --- |
| `enrollment` / `enrollment-rejected` | 设备 ID、enrollment 码指纹（SHA-256 前 8 字节，同既有指纹口径）、来源 IP、结果 | 注册即建信任，必须可追 |
| `device-revoked` / `device-renewed` | 设备 ID、操作人、来源 IP、理由（可选文本） | 吊销是唯一止血手段，本身要被监督 |
| `managed-session-approved` | 既有批准字段 + **批准人账号、批准来源 IP、设备 ID、核对方式**（工单号文本） | 受管会话没有用户口头确认，控制台批准人是唯一的授权环节，批准记录必须重到可以问责 |
| `auto-approve`（若启用） | 设备 ID、命中的策略、触发会话 ID | 自动批准 = 无人批准，每一条都要单独成记录并可全量筛出 |
| 设备在线状态变化（可选，量大） | 设备 ID、上/下线、时间 | 排障与「设备失踪」告警；若嫌噪声大只记异常（长时间离线、频繁重连） |

两个机制性问题需要二期一并解决：

1. **批准来源的可信性**：一期来源 IP 依赖 `--trusted-proxy-header` 的单层反代约定（README 配置表）。受管模式的批准记录把来源 IP 升格为问责依据，部署文档必须把「边缘必须覆盖 XFF」从建议升为硬性前提。
2. **设备侧的「机上有人二次确认」拿不到**：Session 0 隔离决定了受管 host 无法在屏幕上向在场者展示确认。若业务坚持「有人在场时必须二次确认」，只能另做一个前台小工具（用户会话内弹窗），属于三期可选，不在最小范围。

### 4.3 保留期与防篡改

一期口径：审计单文件追加、无轮转、启动全量加载、`data/` 0700（README「已知限制」节 + [`deploy-lan.md`](deploy-lan.md) 第 2 节）。设备数上到几十台后命令量倍增，二期必须做的：

- **按日分文件轮转 + 定期离线归档**（对象存储/独立备份盘）。归档动作本身要进审计。Linux 侧可用 `chattr +a` 给归档目录加 append-only（文件系统特性，跨平台不通用于 Windows，Windows 靠 ACL 只写不删 + 存储端不可变；此项**推断级**，需部署验证）。
- **保留期下限进文档**：受管会话涉及管理员 shell，建议审计与归档至少保留一年，具体年限属于合规拍板项（8.2）。
- **备份纪律**：审计备份与生产卷分离（全局安全底线，非本项目特有；一期 deploy-lan 已有目录约定）。
- 控制台审计页只留最近 5 分钟关闭会话的现状（[`docs/audit.md`](audit.md)）对受管模式不够用，至少按设备维度提供历史查询入口（读 JSONL 即可，不必上数据库）。

### 4.4 不审计口径不得放大

一期明示：目录枚举与元数据请求不审计、「审计不能证明没有枚举目录」（[`docs/audit.md`](audit.md)）。这是既定边界，二期**不扩大豁免**，且要针对受管场景加一句：受管设备的会话默认全量记录命令与文件操作（含 `--fresh` 一次性连接），不存在「受管机器上的静默通道」。若三期想做命令白名单/受限模式，那是收紧权限而非放松审计，不在本文范围。

## 5. 更新机制

### 5.1 一期已有的地基

- 升级顺序已定：**先升 relay，再升 host/agent**，两个版本不要混跑；心跳有 `capabilities:["pong"]` 能力协商，旧 host 接新 relay 向后兼容。完整口径（含混合版本的已知审计误判边界）见 [`docs/deploy-lan.md`](deploy-lan.md#升级顺序)「升级顺序」节；代码见 `internal/proto/frame.go` 的 `CapabilityPong` 与 `internal/relay/wshandler.go` 的 hello 处理（已验证）。
- host 已在 hello 帧上报 `version`（构建期 ldflags 注入；host 侧是 `internal/host/client.go` 的 `Version` 变量与 `helloPayload.Version`，relay 侧解析为 `internal/relay/wshandler.go` 的 `hostHello.Version`，已验证）——**relay 天然能看到每台受管设备的版本**，控制台设备列表据此可做版本汇总，这是二期灰度观测的现成通道。
- `build.sh --deploytag` 已把「部署版冻结产物」定为流程（IP-Guard 哈希审批对象即该产物，设计文档「已确认的部署与环境事实」第 3 条），产物带 tag、SHA256SUMS 齐全。

### 5.2 自动更新：调研结论是不做（客户端自更新）

客户端自更新 = 常驻更新器 + 可写系统目录 + 开机替换二进制，这是第二层持久化，与反目标清单正面冲突；而且每次自更新都改变文件哈希，IP-Guard 哈希放行策略下**每一版都要重新审批**，自更新反而把审批流程打碎。结论：

- **二期不做客户端自动更新**，更新走管理员侧下发：管理员下载新 deploytag 产物 → 通过受管会话把新二进制放到目标机 → 执行安装器（MSI `/quiet` 或 `systemctl` 重装）→ 服务重启。每次升级即一次被审计的管理员操作，天然满足「谁在什么时候把哪台机器升到了哪版」。
- 这个「用自己升级自己」的路径不需要新增任何机制，是二期唯一必做的更新通道。
- 自动 OTA（下载、校验、切换、回滚）推到三期，且前置条件是代码签名落地（第 6 节）与版本兼容性观察期结束——受管设备的生命周期以月计，relay 协议必须对旧 host 保持向后兼容（沿用一期的能力协商路线），兼容承诺的具体版本跨度需要真实运行数据支撑，二期正好积累。

### 5.3 灰度与回滚

- 灰度：按设备组分批下发（先测试机 → 试点门店 → 全量）；控制台按 hello 上报版本统计机群版本分布，低于阈值的设备列表可见。
- 回滚：旧 deploytag 产物保留在下载页（一期下载页已支持多 tag 并列，`docs/deploy-lan.md` 第 1 节），回滚 = 用旧产物重走下发流程；Windows 服务用 `sc failure` 保证升级中途崩溃可自愈，MSI 提供 `/qn` 降级卸载再装的脚本路径。
- 兼容性硬约束：**relay 先升、协议向后兼容**沿用一期；二期新增的 enrollment/设备注册表帧类型也必须走 hello capabilities 协商，旧 host 不受影响继续临时模式。

## 6. 杀软与 IP-Guard 对策

### 6.1 一期基线（仓库内已有依据）

- Windows 提权基线：发布产物内置 `requireAdministrator` manifest（本体见 `build/windows-manifest.xml`），`go build` 产物无 manifest 等现行口径见 [`docs/config.md`](config.md)「host 参数」，本文不复述。一期真机另确认：内置 Administrator 账户不弹 UAC、普通管理员且 EnableLUA=1 才弹——此口径来自任务简报中的一期实测记录，仓库内暂无书面条目，二期应把真机结论补录进 docs（见 8.3）。
- 目标机装有溢信 IP-Guard，**按文件哈希放行**；对策是 `build.sh --deploytag` 冻结单一产物、可复现构建、发布时提交哈希审批、验收不重编译（设计文档「已确认的部署与环境事实」第 3 条、「杀毒与安全软件误报对策」节）。
- 不做代码签名，release 工作流只预留签名槽位（README 安全边界节）。

### 6.2 常驻形态的额外触发点逐条评估

下表「判定概率」是基于公开检测类目与同类产品经验的**推断**，不是本环境实测；IP-Guard 各模块对这些行为的实际策略属**未覆盖**（8.3）。

| 新触发点 | 公开行为类目 | 推断判定概率 | 合规缓解 |
| --- | --- | --- | --- |
| 安装时创建 Windows 服务 | ATT&CK T1543.003 检测类目（sc.exe/services.exe/服务注册表写入/异常父进程，[已验证](https://attack.mitre.org/techniques/T1543/)） | 中：行为本身是杀软重点监控面，但企业软件普遍如此，厂商对「有身份的软件」容忍度高 | OA 审批立名分；MSI 显式安装（有进度、有卸载条目）；产物哈希提前报备 |
| 服务开机自启 | 同上（自启即 `HKLM\SYSTEM\CurrentControlSet\Services\<服务名>\Start=2` 注册表写入，[已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)） | 中，随「装服务」捆绑 | 同上；不单独做静默自启行为 |
| HKLM 注册表写入 | T1543.003 / T1547.001 类目 | 中 | 写入面收敛到服务记录本身，不加额外 Run 键 |
| 计划任务注册 | T1053.005，恶意高频 | 高 | **不做**（2.2 结论），从源头消除 |
| Run 键 / Startup 文件夹 | T1547.001 第一签名 | 高 | **不做**（2.2 结论） |
| 升级替换自身二进制 | 服务目录下 exe 被非安装器进程改写 | 中 | 升级走 MSI 事务或安装器子命令，禁止运行中服务自我改写（二期也不做自更新，见 5.2） |
| macOS 装 LaunchDaemon | T1543.004 类目；`launchctl`/plist 写入是 EDR 常规检测源（AN1577，[已验证](https://attack.mitre.org/techniques/T1543/)） | 中 | 签名 + 公证（macOS 上这是硬前提，见 2.3）；pkg 安装器留 receipts 便于审计 |
| Linux 装 systemd unit | T1543.002 类目 | 低（公司门店机以 Windows 为主） | 发行版包管理安装，unit 文件带注释说明用途 |

### 6.3 代码签名的定位修正

「EV 证书可显著压误报」曾是业界普遍共识，但一期文档的书面口径只是「不做代码签名，发布流程预留签名步骤槽位」（README 安全边界节；设计文档「关键决策与取舍」与「杀毒与安全软件误报对策」节），并未写明按 EV 预期。微软现行文档修正了这个预期：**未签名**下载产物弹「Windows 已保护你的电脑」且企业策略可直接禁止继续运行；**已签名（OV/EV）**在信誉积累前仍会弹「未知应用」警告；且「EV 证书不再绕过 SmartScreen——多年前用 EV 证书签名会默认带来正面 SmartScreen 信誉，此行为已不复存在；仅为避开 SmartScreen 警告而溢价购买 EV 已不再划算」（[微软 SmartScreen 信誉文档，已验证](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)）。据此修正：

- 签名不是常驻形态的银弹：它消除的是「无发布者」类拦截与部分企业策略硬阻断（「禁止未签名软件运行」类策略下服务根本起不来），**不消除信誉积累期的警告**。
- 决策上移给主人（8.2）：若公司终端有「仅签名软件可安装」类策略，签名从可选变必选；否则维持「槽位保留 + 厂商申诉 + OA 白名单」路线，把预算优先给 Apple Developer（macOS 硬需求）。
- 误报申诉流程沿用一期设计文档对策第 1 条（提交冻结产物给微软与国产杀软）。

### 6.4 同类产品的公开经验佐证

Tailscale（正规开源组网客户端，同样常驻、同样内嵌网络/加密行为）公开文档承认客户端「有时会被杀软误报，尤其是新版本发布时」，建议动作是向厂商报告误报、加入本地白名单，并明确提示**升级后可能再次被标记、需要重新加白**（[Tailscale AV 文档，已验证](https://tailscale.com/docs/concepts/av-flagging)）。这直接支持两条二期设计约束：

1. 每次 deploytag 发版都要走一轮哈希审批/白名单更新，把它写进发布 checklist，而不是当一次性工作。
2. 版本发布节奏要克制（受管设备多时，频繁换哈希 = 频繁刷审批），这也是不做自动 OTA 的又一个现实理由。

### 6.5 红线

本文所有对策均为正当手段：审批、白名单、签名、可复现构建、行为面收敛。**不提供、也不接受任何规避检测的技术方案**——加壳、混淆、进程隐藏、行为伪装、分块加载等一律排除，这与一期反目标一致（设计文档「反目标」节：合法性来自 OA 审批 + 代码公开，不靠躲）。常驻形态可疑度天然升高，答案是更重的审批与审计，不是更深的隐藏。

## 7. 成本与分期建议

### 7.1 二期最小可行范围（必须做）

| 块 | 内容 | 新面评估 |
| --- | --- | --- |
| 服务端 | 设备注册表（持久化：设备 ID、证书序列、状态、指纹、登记时间）；CA 签发/续期/吊销；enrollment 码管理；控制台设备页（批准接入复用现有会话批准流）；新增审计事件 | **最大新增面**。Store 现为纯内存（`internal/relay/store.go`），设备注册表是第一个必须落盘的服务端状态；建议从简：单 JSONL/文件 + 启动加载，与 audit 同机制，不上数据库 |
| 客户端 | host 增加服务化运行形态与 enrollment 子命令；三平台安装载体（Windows 服务 + MSI、macOS LaunchDaemon + pkg、Linux systemd unit + deb/rpm） | 中。核心 SSH/审计/帧协议全部复用，改动集中在启动路径与凭据存取 |
| 安全 | 设备凭据双吊销（enrollment 码 + 设备本体）、批准记录加强（批准人/来源 IP/核对依据）、审计按日轮转与归档 | 中，机制多为一期已有件的重排 |
| 流程与文档 | OA「办公电脑权限申请流程」申请模板（明确列出服务/自启/注册表三项偏离）、IP-Guard 哈希审批 SOP 增补「每版必报」、threat-model 增补受管角色行、新部署文档 `docs/deploy-managed.md`、README 反目标修订（见 8.2 第 1 项） | 小但不可省：这是合法性来源本身 |

### 7.2 明确推到三期（或不做）

- 客户端自动 OTA（5.2 论证）；auto-approve 默认策略（3.4）；设备分组 RBAC 与按设备的命令白名单；GPO/Intune/MDM 全自动装机流水线；`--fresh` 之外的流恢复类改进；用户会话二次确认前台工具（4.2 第 2 点）。
- 不做：计划任务兜底、Run 键安装、任何检测规避（6.5）。

### 7.3 与阿里云生产部署的先后关系

建议：**先落阿里云生产，后上二期受管 MVP**。理由：

- 受管形态的服务端要求（持久盘上的设备注册表 + 审计归档 + 固定对外地址烧录）恰好就是阿里云自部署相对免费 PaaS 的优势，一期设计文档已把 Docker + 共用 NGINX 定为正式支持形态；PaaS 临时盘形态对审计「仅存活于实例生命周期」的披露（设计文档部署表）对设备凭据更不适用。
- 先把一期临时形态在生产跑稳一个观察期（真实会话量、断线分布、误报情况），二期设备注册表与灰度策略才有数据可依；反过来先做二期，等于在最不确定的形态上叠加最大的风险面。
- 该先后关系属建议项，最终由主人定：阿里云生产部署尚未进行、排期待定属任务简报口径（仓库内无书面条目，已列进 8.3 待办）；设计文档「已确认的部署与环境事实」第 1 条只确认了阿里云宿主机 443 被占用、由共用 NGINX 承接。

## 8. 结论

### 8.1 推荐方案汇总

| 问题 | 结论 |
| --- | --- |
| Windows 安装形态 | **Windows 服务（SYSTEM 或专用服务账户）+ MSI 静默封装**；开机自启 + SCM 故障恢复；有域则 GPO 作分发渠道 |
| macOS 安装形态 | **LaunchDaemon + Developer ID 签名 + 公证 pkg**；不采用 LaunchAgent |
| Linux 安装形态 | **systemd unit（Restart=on-failure）+ 发行版包**；优先级最低 |
| 身份模型 | **一次性 enrollment 码 → 设备密钥对 → 短期证书 + 自动续期 + 双吊销**；参考 Tailscale auth keys 的边界教训与 AD 计算机账户的轮换模型 |
| 会话授权 | 预注册 ≠ 接入授权：**每次接入仍需控制台显式批准 + 沿用 TTL 30 分钟**；auto-approve 默认关闭，属待拍板风险项 |
| 双模式 | 临时配对码模式与受管模式在同一 relay 并存，临时模式仍是默认 |
| 审计 | 新增 enrollment/吊销/批准强化记录；按日轮转 + 离线归档；不审计口径不放大 |
| 更新 | 不做客户端自更新；管理员经**受管会话下发新 deploytag 产物并重装**；自动 OTA 三期再议 |
| 杀软/IP-Guard | 每版哈希审批进发布流程；签名定位为「消企业策略硬阻断」而非「消警告」；红线不变形 |

### 8.2 需要主人拍板的问题

1. **反目标修订**：受管形态进入开源主线还是作为部署侧私有构建？进主线则 README/威胁模型的反目标清单要改成「临时模式反目标 + 受管模式显式列出持久化行为」，这是产品定位级修改。
2. **auto-approve**：是否允许按设备开启「免逐次批准」；开启即放弃人在环上的授权环节，须配套告警与保留期承诺。
3. **Apple Developer 采购**（99 美元/年，macOS 受管形态的硬前提）与 **Windows 代码签名证书**是否购买（6.3 已修正预期，价值在过企业策略与发布者识别）。
4. **审计保留年限、归档目的地与归档责任归属**（对象存储还是自建备份盘；谁负责归档与恢复演练）。
5. **阿里云生产部署排期**：受管 MVP 以它为前置（7.3）。
6. **凭据技术形态**：mTLS 客户端证书 vs 挑战-签名（复用现有 ed25519 体系，改动更小）——评审时定，倾向后者。
7. **门店机加域情况与 GPO 可用性**（决定批量分发渠道，见 8.3）。
8. **安装管理员权限由谁提供、谁执行**：门店机装服务与开自启需要管理员权限（1.1、2.2、7.1 反复依赖）——是 IT 到现场执行，还是门店人员用本地管理员账号执行？
9. **OA「办公电脑权限申请流程」的发起人与路径**：4.1 把 OA 事前审批列为合法性三支柱之一，流程由谁发起、怎么走、审批周期多长需先明确。
10. **IP-Guard 行为策略加白的审批主体与申请路径**：服务创建/自启/注册表写入的行为策略确认（8.3 第 1 行）由谁向厂商或安全团队申请、走什么渠道。

### 8.3 阻塞项与未覆盖清单

| 项 | 状态 | 下一步 |
| --- | --- | --- |
| IP-Guard 对服务创建/自启/注册表写入的行为拦截策略 | **未覆盖**（厂商文档不公开，仅有哈希放行的实测口径） | 主人走 OA/厂商渠道确认，拿到书面口径前不实施 |
| 门店收银机是否域环境、能否用 GPO | 未覆盖 | IT 台账确认 |
| macOS root LaunchDaemon 对 TCC 保护路径的访问行为 | 推断级 | 二期实现时真机验证 |
| 常驻产物在真实装 IP-Guard + Defender 的测试机上对服务创建的行为判定 | 未覆盖（无常驻构建，无从实测） | 二期首个原型机实测，先于任何批量 |
| 一期 EnableLUA / 内置 Administrator 的 UAC 实测细节 | 仓库内无书面记录（仅 README 的 manifest 弹 UAC 口径） | 二期把真机结论补录进 docs，作为受管安装脚本的前提 |
| SmartScreen 对签名后新产物的信誉积累时长 | 未覆盖（厂商不公布阈值） | 若购签名，发版后观察 |
| 阿里云生产部署状态与排期（是否已部署、等主人定） | 仓库内无书面条目（任务简报口径：一期未做，等主人定） | 二期开始前由主人确认排期或把状态补录进 docs |

## 9. 出处

仓库内（一期实测与既定口径）：

- [`../README.md`](../README.md)：安全边界（反目标清单、不做代码签名）、架构（授权链、管理员 shell）、审计概览与「已知限制」摘要（单副本内存态、审计单文件）。
- [`audit.md`](audit.md)、[`config.md`](config.md)：审计各 `kind` 的完整字段与「不审计」边界（目录枚举不审计的出处）；服务端与 host 参数口径（UAC manifest、sudo 提权重启、`internal/serverurl` 地址校验、trusted-proxy 约定）。
- [`known-limitations.md`](known-limitations.md)、[`build.md`](build.md)：已知限制逐字正文；CI 明细、build.sh 产物与校验、发布工作流。
- [`2026-12-15-remote-ops-tunnel-design.md`](2026-12-15-remote-ops-tunnel-design.md)：目标/非目标/反目标、威胁模型、杀毒误报对策、已确认的部署与环境事实、验收标准、二期展望（item 139）。
- [`threat-model.md`](threat-model.md)：信任域与「明确不做的防护」；威胁模型表「host 冒充机器名」行。
- [`deploy-lan.md`](deploy-lan.md)：systemd 服务单元先例、`data/` 权限与口令文件纪律、deploytag 产物清单；「升级顺序」小节（混合版本完整口径）。
- 代码：`internal/relay/store.go`（会话/令牌纯内存）、`internal/host/client.go`（`Version` 上报与 hello 帧）、`internal/proto/frame.go`（`CapabilityPong`）、`internal/serverurl`（地址校验）、`build/windows-manifest.xml`（requireAdministrator）、`build.sh`（deploytag 与哈希）。

外部（访问日期 2026-12-22）：

- Microsoft：[CreateServiceW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) · [Service Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) · [Services 概览](https://learn.microsoft.com/en-us/windows/win32/services/services) · [Interactive Services（Session 0）](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services) · [SERVICE_FAILURE_ACTIONSW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actionsw) · [SC_ACTION](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-sc_action) · [ChangeServiceConfig2W](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfig2w) · [sc failure（归档页）](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc742019%28v%3Dws.11%29) · [TASK_LOGON_TYPE](https://learn.microsoft.com/en-us/windows/win32/api/taskschd/ne-taskschd-task_logon_type) · [Security Contexts for Tasks](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks) · [schtasks create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create) · [Run and RunOnce keys](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys) · [MSI Installation Context](https://learn.microsoft.com/en-us/windows/win32/msi/installation-context) · [msiexec 标准选项](https://learn.microsoft.com/en-us/windows/win32/msi/standard-installer-command-line-options) · [GPO 软件安装](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/use-group-policy-to-install-software) · [SmartScreen 信誉](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation) · [AD 计算机账户](https://learn.microsoft.com/en-us/entra/architecture/service-accounts-computer) · [Domain member: Maximum machine account password age](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age)
- Apple：[LaunchDaemon/Agent](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) · [公证](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) · [Gatekeeper（安全指南）](https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web) · [App code signing process（安全指南）](https://support.apple.com/guide/security/app-code-signing-process-sec3ad8e6e53/web)
- freedesktop：[systemd.service Restart=](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)
- OpenBSD：[sshd_config(5)（TrustedUserCAKeys / RevokedKeys）](https://man.openbsd.org/sshd_config.5)
- MITRE ATT&CK：[T1543 Create or Modify System Process](https://attack.mitre.org/techniques/T1543/) · [T1547.001 Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) · [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- Tailscale（同类产品公开经验）：[Auth keys](https://tailscale.com/kb/1085/auth-keys/) · [AV flagging](https://tailscale.com/docs/concepts/av-flagging) · [Windows MSI 属性](https://tailscale.com/docs/install/windows/msi) · [无人值守模式](https://tailscale.com/docs/how-to/run-unattended)

## 10. 落地前置检查

- 二期做常驻客户端（含三期若做自动更新）时，验收必须覆盖「旧客户端接新 relay」与「新客户端接旧 relay」两种混合版本组合；口径与能力协商机制见 [`docs/deploy-lan.md`](deploy-lan.md#升级顺序)「升级顺序」节，此处不重抄。
