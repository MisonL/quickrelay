# 二期调研：长期受管客户端的安装机制

日期：2026-12-22 · 状态：**调研结论 + 主人 2026-12-22 十项拍板记录（尚未进入实现，不是已获批的工程设计与实现承诺）** · 跟踪：item 139（拍板回写 item 195）
前置：一期设计文档 [`2026-12-15-remote-ops-tunnel-design.md`](2026-12-15-remote-ops-tunnel-design.md) 的「二期展望」节、README「安全边界」节、[`threat-model.md`](threat-model.md)。

## 0. 这份文档是什么、不是什么

- **是**：对「长期受管客户端」形态的调研结论——安装形态、身份模型、审计合规、更新机制、杀软对策、分期建议，带出处和取舍；以及主人 2026-12-22 对原 8.2 节「需要主人拍板的问题」十项的拍板记录（8.2 节）。
- **不是**：已获批的工程设计与实现承诺。一期 README 与威胁模型把「写注册表持久化、装系统服务、静默自启动」列为**反目标**（见 [`../README.md`](../README.md) 安全边界节、[`threat-model.md`](threat-model.md)「明确不做的防护」节）。长期受管在技术上必然偏离这份清单，本文逐条算清偏离的代价与合规路径；主人已拍板受管形态进开源主线、采用双模式与构建开关（决策 1，见 1.1 节），但**尚未进入实现**——产品代码不得引入本文描述的任何持久化行为，直到二期 MVP 实现 PR 获批。README 与 `docs/threat-model.md` 的反目标清单改写（临时模式反目标保留 + 受管模式显式列出持久化行为）是二期 MVP 实现 PR 的交付项；产品尚未实现受管模式，本次拍板回写不改 README 与 threat-model。
- 结论分级词：**已验证** = 查了官方文档原文或仓库内实测记录；**推断** = 由公开机制推导、未在本环境实测；**未覆盖** = 拿不到依据，列成待办。本文没有「实测」级别的二期新现象——二期方案还没实现，也无常驻环境可测。

## 1. 要解决的问题

一期形态是**临时会话**：用户机跑免安装单文件 host，窗口显示配对码，运维在控制台向用户索取配对码后批准，会话 TTL（默认 30 分钟）到期自动拆除，进程退出零残留。这个模型的前提是**机器前有个活人**能运行程序并口头报码。

二期要覆盖的是另一类机器：无人值守的门店收银机、公共工位机。特征：

- 平时没有人登录或报码，故障（蓝屏、渠道异常、系统配置错误）需要运维主动远程上门。
- 机器需要重启后自动恢复在线，否则「装机时有人在、半夜崩溃后没人重启 host」，失去受管意义。
- 目标机全为 Win10 及以上（一期设计文档「已确认的部署与环境事实」第 2 条）；macOS/Linux 也要能跑，但门店场景以 Windows 为主。

由此推导出二期必须回答的四件事：**客户端怎么常驻**（第 2 节）、**没有用户报码后信任怎么建立**（第 3 节）、**无人值守的管理员 shell 怎么审计**（第 4 节）、**常驻二进制怎么更新**（第 5 节）。第 6 节处理溢信 IP-Guard 与杀软，第 7 节给分期与成本，第 8 节是结论与主人拍板记录。

### 1.1 对一期反目标的偏离清单（诚实账）

| 一期反目标 | 长期受管是否必然偏离 | 说明 |
| --- | --- | --- |
| 不装系统服务 | **偏离**（Windows 服务 / macOS LaunchDaemon / Linux systemd unit） | 核心偏离，第 2 节论证为何没有不偏离的替代 |
| 不写注册表持久化 | **偏离**（服务安装本身写 `HKLM\SYSTEM\CurrentControlSet\Services`，官方文档明确 CreateService 即在该键下创建服务项，[已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)） | 随「装服务」捆绑发生，无独立额外行为 |
| 不静默自启动 | **部分偏离**：开机自启是目标行为，但「静默」与否取决于安装可见性与放行口径 | 用 MSI 显式安装（IT 下发，门店人员用本地管理员账号按 SOP 执行，决策 8）+ IP-Guard 按安装包属性匹配加白（主人侧，决策 9/10）+ 控制台设备列表把「静默自启」转为「受管自启」 |
| 不隐藏进程 | **不偏离**：服务/守护进程在 SCM、「服务」控制台、`launchctl print`、`systemctl status` 完全可见 | 安装物本身也应带版本号、发布者信息与稳定属性（供 IP-Guard 按属性匹配加白） |
| 不加壳、不混淆、不注入 | **不偏离**：延续一期对策（Go 原生产物、trimpath、开源可复现，见设计文档「杀毒与安全软件误报对策」节） | 无冲突 |

主人 2026-12-22 拍板（决策 1）：**受管形态进开源主线**，双模式共存（3.5 节）；README 与 `docs/threat-model.md` 的反目标清单未来改写为「临时模式反目标保留 + 受管模式显式列出持久化行为（服务、开机自启、服务注册表项）」，并提供**构建开关使默认构建产物仍是临时模式**。该改写是二期 MVP 实现 PR 的交付项（产品尚未实现受管模式，本次回写不改 README/threat-model）。一期的临时形态定位（README 开头的产品一句话）不必放弃：受管形态是对同一 relay 的增量能力，不推翻一期用户机模型。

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
- 崩溃自恢复：SCM 故障恢复动作由 `SERVICE_FAILURE_ACTIONSW` 配置——按 `SC_ACTION` 列表依次执行重启服务/运行命令/重启计算机（带毫秒级延迟），并按无故障时长重置失败计数（`dwResetPeriod`）（[SERVICE_FAILURE_ACTIONSW，已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actionsw)、[SC_ACTION，已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-sc_action)、[ChangeServiceConfig2W（`SERVICE_CONFIG_FAILURE_ACTIONS`），已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfig2w)）。命令行 `sc failure` 的语法只存于 [previous-versions 归档页](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc742019%28v%3Dws.11%29)（归档页；现行行为按归档页口径沿用，待二期原型机实测确认）。
- 一个常驻特有的坑：host 拨号前用 `internal/serverurl` 硬校验服务端地址，不合规**启动即报错退出**（现行口径见 [`docs/config.md`](config.md)「host 参数」与 [`docs/deploy-lan.md`](deploy-lan.md)「升级顺序」节，已验证）。服务形态下这就是「烧错地址 + SCM 无限重启循环」，受管安装脚本必须先用 `--print-server` 校验烧录值、确认一次注册成功后再启用自启（建议部分属推断，二期原型机验证）。
- 一个必须提前想清楚的约束：**服务从 Vista 起不能直接和用户交互**，所有服务都在 Session 0，「NoInteractiveServices 默认为 1」（[官方文档，已验证](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services)）。这意味着受管 host **不能像一期那样在用户屏幕上显示配对码窗口**——配对码模式在常驻形态里物理不可用，这就是第 3 节身份模型必须重造的根因。
- 卸载与残留：`sc delete` + 文件目录清理；用 MSI 封装时 Windows Installer 跟踪它写入的文件与注册表项，卸载最干净。
- 杀软判定概率：服务创建与修改是 MITRE ATT&CK [T1543.003（Windows Service）](https://attack.mitre.org/techniques/T1543/) 的正规检测类目，分析源包含 `sc.exe`/`services.exe`/注册表服务项写入/异常父进程树（AN1575，已验证）。任何企业级常驻客户端都绕不开这一类，概率「中」——但这是正当企业软件形态（Tailscale、各家 EDR 自身都是 SYSTEM 服务），关键在 IP-Guard 属性白名单与可见安装，见第 6 节。

**计划任务（不做）。**

- 能配成「无论用户是否登录都运行」：`TASK_LOGON_PASSWORD`（注册时存密码）或 `TASK_LOGON_SERVICE_ACCOUNT`（Local System/Local Service/Network Service）（[官方枚举，已验证](https://learn.microsoft.com/en-us/windows/win32/api/taskschd/ne-taskschd-task_logon_type)）；以 SYSTEM 身份排程需要管理员权限——`schtasks` 文档写明「`/ru` 只决定任务运行时的权限，不决定排程时的权限；无论 `/ru` 取何值，只有管理员能排程任务」（[已验证](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create)），任务安全上下文文档另写明：非管理员用户注册任务若用 S4U/交互登录类型运行在自身账户下无需密码，否则需提供密码，且不能用 Local Service 或组作安全上下文（[已验证](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)）。
- 缺点：计划任务不是为「常驻进程」设计的——崩溃后靠失败重启策略补拉，语义比服务弱；且「用计划任务伪装常驻」恰是恶意软件高频形态（MITRE [T1053.005](https://attack.mitre.org/techniques/T1053/005/) 持久化类目），在安全软件眼里比正规服务更可疑。一个「每 5 分钟被任务计划服务定时拉起的未签名 exe」与一个「带版本信息、SCM 管理的服务」，前者行为指纹更接近攻击样本。
- 结论：不做。若某些机器本地安全策略锁死服务创建（具体策略未覆盖，见 8.3），宁可阻塞该设备受管，也不用计划任务绕——绕过去恰好踩「规避」红线。

**登录自启动（Run / RunOnce 键）与 Startup 文件夹（不推荐）。**

- 机制：Run 键在**用户登录时**执行程序，进程以该用户权限运行（[官方文档](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)、[MITRE T1547.001](https://attack.mitre.org/techniques/T1547/001/)，均已验证）。写 HKLM Run 键需管理员；写 HKCU 不需要，但只在登录时生效。
- 三条硬伤：不登录不上线（蓝屏重启后停在登录界面就失联）；以普通用户权限运行，拿不到管理员 shell；Run 键/启动文件夹是 ATT&CK「Boot or Logon Autostart Execution」的第一子类，是杀软行为库最熟的恶意持久化签名。与目标矛盾最大、可疑度最高，**双重出局**。

**MSI 显式安装（推荐作为交付载体，不是常驻机制本身）。**

- Windows Installer 的 per-machine 安装写 Program Files 与 HKLM；原文口径是「标准用户权限有限，未先获得许可时可能被阻止执行 per-machine 安装」（[官方文档，已验证](https://learn.microsoft.com/en-us/windows/win32/msi/installation-context)）；`msiexec /i app.msi /quiet /norestart` 提供零交互安装（[官方选项表，已验证](https://learn.microsoft.com/en-us/windows/win32/msi/standard-installer-command-line-options)）。
- 价值：把「拷二进制 + CreateService + 防火墙放行」封成一次事务，卸载即回滚。批量铺开走 IT 下发安装包 + 人工/脚本单台安装（门店机无域，GPO 渠道不做，决策 7；安装由门店人员用本地管理员账号按 SOP 执行，决策 8）。二期建议 Windows 交付物从「裸 exe」升级为「裸 exe（临时形态）+ MSI（受管形态）」，MSI 内部仍调用同一 host 二进制的服务安装子命令。同类先例：Tailscale 的 Windows MSI 以属性暴露静默安装开关与无人值守模式（`TS_NOLAUNCH` 仅静默安装时适用、`TS_UNATTENDEDMODE` 三态），是「MSI 静默安装 + 无人值守」组合的现成做法（[Tailscale MSI 属性，已验证](https://tailscale.com/docs/install/windows/msi)）。
- 安装包与可执行文件的属性（版本信息 ProductName / CompanyName / FileDescription / FileVersion、文件名与版本号规范、每版 SHA256SUMS、可复现构建）由我方维护，供主人在 IP-Guard 按属性匹配加白（决策 9/10，详见 6.1）。安装由门店人员用本地管理员账号按 SOP 执行：IT 下发 MSI，SOP 写明属性清单与 SHA256SUMS 校验及安装步骤（决策 8）。

**组策略（GPO）软件下发（不做）。**

- 「分配」到计算机的 MSI 在**计算机启动时**安装，全体登录用户可用（[官方文档，已验证](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/use-group-policy-to-install-software)）；需要域环境与分发点共享。
- 主人 2026-12-22 确认门店机**没有域环境**（决策 7）：GPO 分发渠道**不做**，改为 IT 下发安装包 + 人工/脚本单台安装，门店人员用本地管理员账号按 SOP 执行（决策 8）。GPO 只是「怎么把 MSI 铺到几百台机器」的渠道问题，不改变客户端形态本身。

### 2.3 macOS 候选

| 形态 | 时机 | 权限 | 结论 |
| --- | --- | --- | --- |
| LaunchDaemon（`/Library/LaunchDaemons`） | 开机即加载，root 运行，关机 SIGTERM | plist 必须 root 所有、600/400 权限（[Apple 官方文档，已验证](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)）；装进该目录需 root 权限即一次 sudo（推断） | **采用**，`KeepAlive` 提供崩溃自恢复 |
| LaunchAgent（`~/Library/LaunchAgents` 等） | 用户登录后加载，以该用户身份 | 用户目录版不需要 root | **不推荐**：与 Windows Run 键同病——无人登录不上线、拿不到 root；LaunchAgent 同样在 ATT&CK T1543.001 检测类目内，可疑度不降、能力却缺 |

要点：

- Apple 文档同时要求守护进程**不要自行 daemonize**、要处理 SIGTERM、用 plist 的 `UserName`/`WorkingDirectory` 而非代码内改身份（已验证）——Go 二进制直接由 launchd 托管即可。
- 主人 2026-12-22 拍板（决策 3）：**不做代码签名，不采购 Apple Developer Program（99 美元/年，公开定价），继续支持三平台**。后果如实写明：Apple 安全指南的 Gatekeeper 页写「用户下载并打开 App Store 之外的 app、插件或安装包时，Gatekeeper 会验证软件来自已识别的开发者、已经 Apple 公证为不含已知恶意内容且未被篡改」（[Gatekeeper 页，已验证](https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web)）；Apple 的代码签名页另写明「在 macOS 10.15 或更高版本上，App Store 之外分发的所有 app 都需要由开发者用 Apple 签发的 Developer ID 证书（配合私钥）签名并经 Apple 公证，才能在默认 Gatekeeper 设置下运行」（[App code signing 页，已验证](https://support.apple.com/guide/security/app-code-signing-process-sec3ad8e6e53/web)）。因此 **macOS 未签名的受管产物（LaunchDaemon + 二进制/pkg）在默认 Gatekeeper 下会被拦，属已知限制**；安装需人工放行/解除隔离等手段（具体可行方法未实测，**未覆盖**，见 8.3），不能当作开箱即用。原调研「macOS 常驻形态对签名与公证是硬需求」的结论保留作背景，不再作为采购前提。
- TCC（Full Disk Access 等）对 root 守护进程是否放行属**未覆盖**：公开文档口径是权限按「负责该访问的 app」判定，root 不自动豁免（推断级）。二期开工前需在真机验证「LaunchDaemon root 进程读受 TCC 保护路径」的行为，写进验收。

### 2.4 Linux 候选

- **systemd unit（推荐，无争议）**：`/etc/systemd/system/quickrelay-host.service`，`Restart=on-failure`（官方手册称其为长驻服务的推荐值，`RestartSec` 默认 100ms，重启受单元级限速 `StartLimitIntervalSec=`/`StartLimitBurst=` 约束，[freedesktop 手册，已验证](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)）。一期 `docs/deploy-lan.md` 已给服务端 systemd 单元先例，客户端 unit 结构一致。
- 分发用发行版包管理（deb/rpm 的 postinst 里 `systemctl enable`），卸载走 `apt remove`/`dnf remove` 自动 disable + 清 unit，残留面最小。
- 门店场景 Linux 终端机占比低，Linux 受管形态排最后实现即可，机制上没有额外风险。

### 2.5 小结（Windows 视角一张表）

| 候选 | 无人登录在线 | 管理员权限 | 崩溃自恢复 | 卸载干净 | 杀软可疑度 | 结论 |
| --- | --- | --- | --- | --- | --- | --- |
| Windows 服务（+MSI 封装） | 是 | 是（SYSTEM/管理员账户） | SCM 故障动作 | MSI 事务卸载 | 中（正规企业形态，T1543.003 类目） | **采用**（服务 + MSI；IT 下发，门店人员本地管理员按 SOP 安装，决策 8） |
| 计划任务 | 是 | 是 | 弱（靠失败重启策略） | 一般 | 中高（T1053.005 恶意高频） | 不做 |
| Run 键 / Startup 文件夹 | 否 | 否（普通用户） | 无 | 差（易留残值） | 高（T1547.001 第一签名） | 不做 |
| GPO 下发 | 渠道，非形态 | — | — | — | — | **不做（无域，决策 7）** |

## 3. 身份与配对模型怎么变

### 3.1 一期模型的失效点

一期授权链是「控制台管理员口令 → 向用户索取其窗口上的配对码并输入批准 → 一次性远程链接」（README「架构」节；设计文档把配对码定为进入批准判据，非可选项）。它防的是「host 冒充机器名诱导批准」（威胁模型表第二行）。常驻形态下：没有窗口显示配对码（Session 0 隔离，2.2 节），也没有人能报码。**配对码机制整体失效，必须换成设备侧凭据**。

### 3.2 设备凭据的候选形态

主人 2026-12-22 拍板（决策 6）：「**采用主流方案，并增加对最前沿的后量子算法支持**」（主人原话照录）。

解读（非主人逐字表述）：按原问题两个选项（mTLS 客户端证书 vs 挑战-签名）与一期调研倾向——原文「评审时定，倾向后者」——「主流方案」落点为**挑战-签名**（复用一期 ed25519 体系，改动更小），不选 mTLS 客户端证书；后量子能力加在**我方协议与凭据层**（不是边缘 TLS）。若主人本意不同需整体调整（8.2 第 6 项、8.3）。

挑战-签名的机制：首次 enrollment 用一次性 enrollment 码在服务端登记设备公钥，私钥留设备；之后每次建连由服务端下发随机挑战（challenge），设备用私钥签名，服务端用登记的公钥验签。没有 CA 证书链，吊销 = 服务端删除或标记该设备公钥/设备条目。

候选对照（决策 6 已拍板「采用主流方案」，按上段解读落点为挑战-签名；保留作背景）：

| 方案 | 机制 | 泄露影响面 | 吊销 | 评价 |
| --- | --- | --- | --- | --- |
| 共享 enrollment 口令（同现在配对码长期化） | 装机时输入一次管理员下发的口令 | 口令泄露 = 任何人可注册伪设备 | 改口令，全体重装 | **否决**：无法定位吊销单台，横向面最大 |
| per-device 长期 token（注册时一次性下发，存本地文件） | host 首帧提交 token 登记 | 单台设备身份被冒用 | 服务端删该 token | 不选：token 静态、无限期、失窃后直到吊销前无自然失效 |
| **per-device 密钥对 + 挑战-签名（按决策 6 解读采用）** | enrollment 码绑定设备公钥；建连挑战-签名验签 | 单台设备身份被冒用 | 服务端删除/标记设备公钥即失效 | 复用一期 ed25519 体系，改动更小。可参考的行业成例：AD 计算机账户就是「每机一份凭据 + 自动轮换」（[微软文档称其密码自动更改，已验证](https://learn.microsoft.com/en-us/entra/architecture/service-accounts-computer)；组策略「Domain member: Maximum machine account password age」写明默认每 30 天提交一次改密，[已验证](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age)）；凭据吊销列表的模板可见 OpenSSH 的 `RevokedKeys` KRL（[sshd_config(5)，已验证](https://man.openbsd.org/sshd_config.5)） |
| mTLS 客户端证书（不选） | TLS 层客户端证书，需 CA 签发/续期/吊销 | 单台设备身份被冒用 | 停续 + 吊销列表 | 不选（按决策 6「主流方案」解读）：复用一期 ed25519 体系的挑战-签名改动更小；且后量子若落在 TLS 层，升级面在边缘与协议栈，不是本轮范围 |
| 设备指纹（硬件 ID）作身份 | 采集硬件特征绑定 | 可伪造，且指纹采集本身是 EDR 敏感行为 | — | **否决**：安全性弱、合规观感差，不作主凭据（可作辅助标签） |

后量子能力（决策 6 的第二半）：

- **落点在协议与凭据层，不是边缘 TLS（按上段解读）**：挑战-签名同时支持经典 ed25519 与后量子签名（如 ML-DSA，必要时 hybrid 组合，如经典 + 后量子双签名），算法通过能力协商声明（沿用一期 hello 帧 capabilities 路线，见 5.1）；旧设备继续走经典算法。
- **标准库现状（已验证，本机 go1.27.5 核对）**：`crypto/mlkem`（ML-KEM，FIPS 203）自 Go 1.24 起在标准库；`crypto/mldsa`（ML-DSA，FIPS 204，提供 ML-DSA-44/65/87）在 Go 1.27 进入标准库（本机 `$GOROOT/api/go1.27.txt` 有新增条目，`api/go1.26.txt` 没有）。仓库当前 `go.mod` 为 `go 1.26.0`、CI 用 1.26.x：按当前工具链标准库只有 `crypto/mlkem`，要用标准库 ML-DSA 需先把 Go 工具链升到 1.27+（属二期实现前的工程决定，本文不预设）。两者都在标准库，无需第三方依赖。
- **待二期设计评估（未覆盖）**：具体组合（签名取 ML-DSA 哪一档、是否 hybrid ed25519 + ML-DSA、密钥交换是否用 ML-KEM-768 等）、握手帧与能力声明格式、性能与兼容性、新旧设备协商边界。

enrollment 码的生成与管理强烈建议参考 Tailscale pre-authenticated keys 的公开经验（[官方文档，已验证](https://tailscale.com/kb/1085/auth-keys/)）：管理员在控制台生成、可选一次性/可复用、1–90 天有效期（默认上限 90 天）；官方明言「可复用密钥若被盗非常危险」，建议存密钥库；以及一条重要教训——**吊销密钥不会让已用该密钥接入的节点下线，必须逐节点删除**。映射到 QuickRelay：吊销操作必须同时作用于 enrollment 凭据**和**已注册设备本体，二者是不同的表项，UI 上不能合并成一个按钮。

### 3.3 谁保管什么

| 秘密 | 保管方 | 保护 |
| --- | --- | --- |
| 设备私钥（经典 ed25519；启用后量子后含后量子签名私钥） | 设备本机 | 只存服务账户限权的本地目录（Windows ProgramData 子目录 / macOS `/var/db` 类 / Linux `/var/lib`），文件权限 0600 或 NTFS ACL 等价收紧；不落注册表、不进日志 |
| 设备公钥与状态（active/revoked/expired） | relay 服务端 | 新实现的持久化设备注册表（一期 Store 是纯内存，`internal/relay/store.go` 注释「keeps sessions and one-time tokens in memory」，已验证；设备注册表是二期服务端最大新增面，见 7.1） |
| enrollment 码 | 管理员（控制台生成）→ 装机人（一次性） | 短 TTL、一次性优先；批量装机用有限次可复用码并计数 |

### 3.4 会话授权：enrollment 不等于接入授权

这条原则保留为默认口径：**预注册只解决「这台机器是谁」，不解决「这次能不能进来」**。即使设备凭据有效，每次运维接入默认仍需控制台管理员显式批准（批准动作、批准人、来源 IP 进审计，见第 4 节），TTL 照常 30 分钟拆会话。理由：

- 一期威胁模型把「控制台管理员口令失陷 = 运营方失陷」列为不设防边界；若再叠加「设备凭据泄露 = 该机器管理员 shell 直通」，两条独立泄露拼起来就是无人见证的横向移动，而无人值守机器恰恰是攻击者最有价值的跳板。逐次批准让任何一次生产接入都留下「人在环上」的证据链。
- 配对码在受管模式里的替代品是「设备批准时控制台展示 enrollment 时登记的指纹/序列号，运维比对工单资产编号」——把「向活人索码」换成「向台账核对设备身份」，防冒充的逻辑不变。
- 主人 2026-12-22 拍板（决策 2）：**允许按设备/设备组开启「自动批准」（auto-approve）开关，默认关**，并配套**审计 + 告警 + 保留期承诺**——`auto-approve` 事件全量记录可筛（4.2）、开关启用要有告警、审计默认保留半年（4.3）。开启即放弃人在环上的授权环节，开关是显式的风险选择，不是默认路径。

### 3.5 与一次性配对模式的共存

主人 2026-12-22 拍板（决策 1）：**受管形态进开源主线**，同一 relay 双模式并行；提供**构建开关使默认构建产物仍是临时模式**（受管模式经显式开关启用）。两种模式：

- **临时模式（一期，默认）**：host 前台运行、显示配对码、退出零残留。用户报修场景继续用它。
- **受管模式（二期新增）**：设备已 enrollment、常驻服务在线；控制台待接入列表区分「临时请求」与「受管设备请求」；批准流程、TTL、审计、断线即拆语义完全沿用一期（不做「常驻会话」——设备常驻 ≠ 会话常驻）。
- 同一台机器两种模式可以并存（装机测试期常见）；受管设备注册后，管理员可按设备禁用其临时模式请求，减少冒充面。

### 3.6 凭据泄露影响面小结

| 泄露物 | 攻击者获得 | 攻击者拿不到 |
| --- | --- | --- |
| 单台设备私钥（挑战-签名，经典 ed25519 或后量子） | 冒充该设备上线、看该设备被批准的会话是否存在 | 直接进 shell（仍需控制台批准 + 一次性远程链接） |
| enrollment 码 | 注册新伪设备（受 TTL 与次数限制） | 已有设备的身份 |
| relay 服务器（设备注册表与配置） | 全体设备身份伪造（等价于运营方失陷，一期既定边界） | — |

## 4. 审计与合规：长期受管 + 管理员权限

### 4.1 这条风险单独说

常驻客户端意味着：**一批没人盯着的机器，7×24 小时挂着一个能被远程唤起的管理员 shell**。这是一期从未有过的风险量级——一期最坏情况是「一次被错误批准的会话」，二期最坏情况是「设备凭据批量泄露后，攻击者获得整批收银机的持久远程接入点」。这个产品形态在 EDR 视角与「后门」几乎同构（远程接入 + 自启 + 系统权限 + 内嵌 SSH server），它的合法性来自三样东西：**IP-Guard 按安装包属性匹配加白（主人侧，决策 9/10）、全量事后审计、开源可审查**。任何一条打折，这个形态就不该上线。本节与第 6 节的存在理由即在此。

主人 2026-12-22 拍板（决策 9）：**不要求我方发起 OA「办公电脑权限申请流程」**；我方的职责是维护可执行文件与安装包的属性——版本信息（ProductName / CompanyName / FileDescription / FileVersion）、文件名与版本号规范、每版 SHA256SUMS、可复现构建——供主人在 IP-Guard 按属性匹配加白。注意：属性白名单对**行为策略**（服务创建/自启/注册表写入）是否完全放行仍属**未覆盖**，待二期首个原型机实测（8.3）——不把「常驻行为已被放行」写成已验证。

### 4.2 审计需要新增什么

一期已有四类记录（session / command / file / console，README「审计」节，逐字段口径在 [`docs/audit.md`](audit.md)）。受管模式新增事件类型；审计落地形态按决策 4 改为可插拔 sink（本地数据库持久缓冲必需，先落盘再投递，见 4.3），事件写入本身的 JSONL 落盘与 fsync-ack 语义沿用一期：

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

### 4.3 保留期、后端与防篡改

一期口径：审计单文件追加、无轮转、启动全量加载、`data/` 0700（README「已知限制」节 + [`deploy-lan.md`](deploy-lan.md) 第 2 节）。设备数上到几十台后命令量倍增，二期按主人 2026-12-22 拍板（决策 4）做：

- **默认保留期六个月（可配置）**。主人原话：「默认保留半年，要支持本地存储（数据库），外部存储（数据库，oss），主流第三方标准，协议，都要支持一下」「还有阿里云sls日志服务」。原调研的保留期建议（下限一年、年限列为拍板项）已被本次拍板覆盖，不再适用。
- **可插拔 sink 架构，二期须支持的后端**（主人拍板要求全部支持，原话见 8.2 第 4 项）：本地数据库（本地存储）、外部数据库、对象存储 OSS、阿里云 SLS 日志服务、主流第三方标准协议（如 syslog / OTLP / HTTP webhook 一类）。**未覆盖的只是具体接口、协议清单与优先级细节**（待二期设计枚举），不是后端本身。
  - **本地持久缓冲（必需，以本地数据库为要求）**：先落盘再投递；投递失败不丢本地审计（持久缓冲、重试幂等）。本地 JSONL 只作过渡实现或可选补充，不作等价替代。
  - **外部后端**：外部数据库、对象存储 OSS、阿里云 SLS 日志服务、主流第三方标准协议。
- **按日分文件轮转 + 定期离线归档**（对象存储/独立备份盘）。归档动作本身要进审计。Linux 侧可用 `chattr +a` 给归档目录加 append-only（文件系统特性，跨平台不通用于 Windows，Windows 靠 ACL 只写不删 + 存储端不可变；此项**推断级**，需部署验证）。
- **防篡改与保留期删除策略（到期删除/归档）进二期设计**；归档执行责任归属未在拍板中明确，待二期设计或主人确认（8.3）。
- **备份纪律**：审计备份与生产卷分离（全局安全底线，非本项目特有；一期 deploy-lan 已有目录约定）。
- 控制台审计页只留最近 5 分钟关闭会话的现状（[`docs/audit.md`](audit.md)）对受管模式不够用，至少按设备维度提供历史查询入口（读本地数据库即可，不必引入外部数据库；本地 JSONL 过渡期可直接读文件）。

### 4.4 不审计口径不得放大

一期明示：目录枚举与元数据请求不审计、「审计不能证明没有枚举目录」（[`docs/audit.md`](audit.md)）。这是既定边界，二期**不扩大豁免**，且要针对受管场景加一句：受管设备的会话默认全量记录命令与文件操作（含 `--fresh` 一次性连接），不存在「受管机器上的静默通道」。若三期想做命令白名单/受限模式，那是收紧权限而非放松审计，不在本文范围。

## 5. 更新机制

### 5.1 一期已有的地基

- 升级顺序已定：**先升 relay，再升 host/agent**，两个版本不要混跑；心跳按 hello `capabilities` 列表里是否含 `pong` 协商，文件审计按注册确认帧的 `capabilities` 列表里是否含 `file-audit` 协商（新 host 与新 agent 都只声明 `pong`（`file-audit` 不经 hello 声明——relay 侧无消费者；判定只看注册确认帧的回显）），旧 host 接新 relay 向后兼容，新 host 接未声明该能力的服务端时在打开传输文件或执行纳入审计的破坏性文件命令之前拒绝文件操作（命令不受影响）。完整口径（含混合版本的文件审计协商边界、被拒 push 的目录预检残余与不自动重连）见 [`docs/deploy-lan.md`](deploy-lan.md#升级顺序)「升级顺序」节；代码见 `internal/proto/frame.go` 的 `CapabilityPong` / `CapabilityFileAudit`、`internal/relay/wshandler.go` 中 `handleHost` 对注册确认帧的发送点（`registeredCapabilities` 与 `registeredPayload.Capabilities`）、`internal/host/client.go` 的 `connectOnce` 对 registered 帧的解析，以及 `internal/host/audit.go` 的闸门判定（`BeginFile` / `BeginFileCmd`）；`wshandler.go` 的 hello 处理只记录对端的 pong 声明（`requiresPong`），文件审计判定不在那里。验证依据为 `internal/host/nego_test.go` 的用例组（`TestConnectReadsFileAuditFromRealRelay`、`TestOldHostToleratesNewRegisteredField` 等）与 `internal/host/nego_structure_test.go:53` 的 `TestFileAuditProbeWriteSitesAreGuarded`（线上字节与行为断言、源码结构守卫；两组的红绿与变异注入记录登记在 PR #55 正文「R5 轮双轨评审修复批次（X1–X12）」小节的 X5 条（结构守卫）与 X6/X7 条（`Capabilities:nil`、常量改名两类变异）——第 4 批（复评 R4）的条目另带 R4- 前缀（R4-X1–R4-X10，见正文第 4 批小节），引用时按小节名或前缀区分（评审 F5-2））。
- host 已在 hello 帧上报 `version`（构建期 ldflags 注入；host 侧是 `internal/host/client.go` 的 `Version` 变量与 `helloPayload.Version`，relay 侧解析为 `internal/relay/wshandler.go` 的 `hostHello.Version`，已验证）——**relay 天然能看到每台受管设备的版本**，控制台设备列表据此可做版本汇总，这是二期灰度观测的现成通道。
- `build.sh --deploytag` 已把「部署版冻结产物」定为流程，产物带 tag、SHA256SUMS 齐全；该产物（exe 与安装包）的属性清单与 SHA256SUMS 是 IP-Guard 属性匹配加白与发布核对的依据（主人 2026-12-22 拍板，决策 10：按安装包属性匹配加白、哈希不做加白）。一期设计文档「已确认的部署与环境事实」第 3 条原为「哈希审批」旧口径，已于 2026-12-23 按本文件同一口径改写（IP-Guard 按安装包属性匹配加白、哈希不做加白），两份文档现行口径一致（详见 6.1 的口径说明）。

### 5.2 自动更新：调研结论是不做（客户端自更新）

客户端自更新 = 常驻更新器 + 可写系统目录 + 开机替换二进制，这是第二层持久化，与反目标清单正面冲突；而且在 IP-Guard 按安装包属性匹配加白的口径下（决策 10，哈希不做加白），自更新替换的产物绕开了发布侧核对——属性被改坏或换了构建方式导致匹配不上，就是放行失败，自更新等于把「每版核对属性清单与 SHA256SUMS」的发布流程打碎。结论：

- **二期不做客户端自动更新**，更新走管理员侧下发：管理员下载新 deploytag 产物 → 通过受管会话把新二进制放到目标机 → 执行安装器（MSI `/quiet` 或 `systemctl` 重装）→ 服务重启。每次升级即一次被审计的管理员操作，天然满足「谁在什么时候把哪台机器升到了哪版」。
- 这个「用自己升级自己」的路径不需要新增任何机制，是二期唯一必做的更新通道。
- 自动 OTA（下载、校验、切换、回滚）推到三期；主人已拍板不做代码签名（决策 3），OTA 不再以签名为前置，但版本兼容性观察期结束仍是前置——受管设备的生命周期以月计，relay 协议必须对旧 host 保持向后兼容（沿用一期的能力协商路线），兼容承诺的具体版本跨度需要真实运行数据支撑，二期正好积累。OTA 自身的属性核对与回滚前提留三期设计。

### 5.3 灰度与回滚

- 灰度：按设备组分批下发（先测试机 → 试点门店 → 全量）；控制台按 hello 上报版本统计机群版本分布，低于阈值的设备列表可见。
- 回滚：旧 deploytag 产物保留在下载页（一期下载页已支持多 tag 并列，`docs/deploy-lan.md` 第 1 节），回滚 = 用旧产物重走下发流程（同样过发布核对：属性清单与 SHA256SUMS）；Windows 服务用 `sc failure` 保证升级中途崩溃可自愈，MSI 提供 `/qn` 降级卸载再装的脚本路径。
- 兼容性硬约束：**relay 先升、协议向后兼容**沿用一期；二期新增的 enrollment/设备注册表帧类型与后量子签名能力也必须走 hello capabilities 协商，旧 host 不受影响继续临时模式。

## 6. 杀软与 IP-Guard 对策

### 6.1 一期基线（仓库内已有依据）

- Windows 提权基线：发布产物内置 `requireAdministrator` manifest（本体见 `build/windows-manifest.xml`），`go build` 产物无 manifest 等现行口径见 [`docs/config.md`](config.md)「host 参数」，本文不复述。一期真机另确认：内置 Administrator 账户不弹 UAC、普通管理员且 EnableLUA=1 才弹——此口径来自任务简报中的一期实测记录，仓库内暂无书面条目，二期应把真机结论补录进 docs（见 8.3）。
- 目标机装有溢信 IP-Guard。**主人 2026-12-22 更正：IP-Guard 按安装包属性匹配加白，哈希不做加白**（原一期口径为「按文件哈希放行」，决策 10）。我方义务是产物与安装包属性稳定、可匹配：版本信息（ProductName / CompanyName / FileDescription / FileVersion，exe 侧由 `build/versioninfo.json` + `goversioninfo` 生成、`build.sh` 注入版本号，已验证）、文件名与版本号规范、每版 SHA256SUMS（`build.sh` 生成）、可复现构建（`build.sh --deploytag` 冻结单一产物、验收不重编译）。每版发布附属性清单与 SHA256SUMS；属性被改坏或换了构建方式导致匹配不上，就是放行失败，发布 checklist 要查属性。
- 主人 2026-12-22 拍板（决策 3）：**不做代码签名，继续支持三平台**（不采购 Apple Developer Program 与 Windows 代码签名证书）；Windows 维持「预留签名槽位 + 厂商误报申诉 + IP-Guard 属性白名单」路线（release 工作流预留槽位现状见 README 安全边界节）；macOS 未签名在默认 Gatekeeper 下被拦属已知限制（2.3）。
- 口径说明：本文件按主人 2026-12-22 拍板更新；一期设计文档的旧「哈希审批/哈希放行」口径已于 2026-12-23 按同一拍板改写（IP-Guard 按安装包属性匹配加白、哈希不做加白、不要求我方发起 OA），README 经核对本就不含该口径、无需改动。

### 6.2 常驻形态的额外触发点逐条评估

下表「判定概率」是基于公开检测类目与同类产品经验的**推断**，不是本环境实测；按拍板口径由主人侧按安装包属性匹配加白（决策 9/10），但属性白名单是否完全放行这些行为策略属**未覆盖**（8.3）。

| 新触发点 | 公开行为类目 | 推断判定概率 | 合规缓解 |
| --- | --- | --- | --- |
| 安装时创建 Windows 服务 | ATT&CK T1543.003 检测类目（sc.exe/services.exe/服务注册表写入/异常父进程，[已验证](https://attack.mitre.org/techniques/T1543/)） | 中：行为本身是杀软重点监控面，但企业软件普遍如此，厂商对「有身份的软件」容忍度高 | IP-Guard 按安装包属性匹配加白（主人侧，决策 9/10）；MSI 显式安装（有进度、有卸载条目）；产物属性清单与 SHA256SUMS 随发布提供 |
| 服务开机自启 | 同上（自启即 `HKLM\SYSTEM\CurrentControlSet\Services\<服务名>\Start=2` 注册表写入，[已验证](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)） | 中，随「装服务」捆绑 | 同上；不单独做静默自启行为 |
| HKLM 注册表写入 | T1543.003 / T1547.001 类目 | 中 | 写入面收敛到服务记录本身，不加额外 Run 键 |
| 计划任务注册 | T1053.005，恶意高频 | 高 | **不做**（2.2 结论），从源头消除 |
| Run 键 / Startup 文件夹 | T1547.001 第一签名 | 高 | **不做**（2.2 结论） |
| 升级替换自身二进制 | 服务目录下 exe 被非安装器进程改写 | 中 | 升级走 MSI 事务或安装器子命令，禁止运行中服务自我改写（二期也不做自更新，见 5.2） |
| macOS 装 LaunchDaemon | T1543.004 类目；`launchctl`/plist 写入是 EDR 常规检测源（AN1577，[已验证](https://attack.mitre.org/techniques/T1543/)） | 中 | 未签名（决策 3）：默认 Gatekeeper 下会被拦，属已知限制（见 2.3）；pkg 安装器留 receipts 便于审计 |
| Linux 装 systemd unit | T1543.002 类目 | 低（公司门店机以 Windows 为主） | 发行版包管理安装，unit 文件带注释说明用途 |

### 6.3 代码签名的定位修正

「EV 证书可显著压误报」曾是业界普遍共识，但一期文档的书面口径只是「不做代码签名，发布流程预留签名步骤槽位」（README 安全边界节；设计文档「关键决策与取舍」与「杀毒与安全软件误报对策」节），并未写明按 EV 预期。微软现行文档修正了这个预期：**未签名**下载产物弹「Windows 已保护你的电脑」且企业策略可直接禁止继续运行；**已签名（OV/EV）**在信誉积累前仍会弹「未知应用」警告；且「EV 证书不再绕过 SmartScreen——多年前用 EV 证书签名会默认带来正面 SmartScreen 信誉，此行为已不复存在；仅为避开 SmartScreen 警告而溢价购买 EV 已不再划算」（[微软 SmartScreen 信誉文档，已验证](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)）。据此修正（保留作背景）：

- 签名不是常驻形态的银弹：它消除的是「无发布者」类拦截与部分企业策略硬阻断（「禁止未签名软件运行」类策略下服务根本起不来），**不消除信誉积累期的警告**。
- 主人 2026-12-22 拍板（决策 3）：**不做签名，继续支持三平台**——不采购 Apple Developer Program（99 美元/年）与 Windows 代码签名证书。Windows 维持「预留签名槽位 + 厂商误报申诉 + IP-Guard 属性白名单」路线；macOS 未签名后果按 2.3 记为已知限制（安装需人工放行/解除隔离，方法未实测，未覆盖）。若未来出现「仅签名软件可安装」类企业策略硬阻断，再另行评估，不作为本期承诺。
- 误报申诉流程沿用一期设计文档对策第 1 条（提交冻结产物给微软与国产杀软）。

### 6.4 同类产品的公开经验佐证

Tailscale（正规开源组网客户端，同样常驻、同样内嵌网络/加密行为）公开文档承认客户端「有时会被杀软误报，尤其是新版本发布时」，建议动作是向厂商报告误报、加入本地白名单，并明确提示**升级后可能再次被标记、需要重新加白**（[Tailscale AV 文档，已验证](https://tailscale.com/docs/concepts/av-flagging)）。这直接支持两条二期设计约束：

1. 每次 deploytag 发版都要核对属性清单（版本信息、文件名、版本号）与 IP-Guard 属性匹配规则，并随发布附 SHA256SUMS；属性被改坏或换了构建方式导致匹配不上就是放行失败——写进发布 checklist，不当一次性工作。
2. 版本发布节奏要克制（受管设备多时，频繁发版 = 频繁重走属性核对与发布流程），这也是不做自动 OTA 的又一个现实理由。

### 6.5 红线

本文所有对策均为正当手段：属性白名单、审计、可复现构建、行为面收敛（代码签名已拍板不做，见 2.3/6.3）。**不提供、也不接受任何规避检测的技术方案**——加壳、混淆、进程隐藏、行为伪装、分块加载等一律排除，这与一期反目标一致（设计文档「反目标」节的原则：不靠躲；合法性来源按 4.1 的口径为 IP-Guard 属性匹配加白（主人侧）+ 全量事后审计 + 代码公开）。常驻形态可疑度天然升高，答案是更重的审计与发布核对，不是更深的隐藏。

## 7. 成本与分期建议

### 7.1 二期最小可行范围（必须做）

| 块 | 内容 | 新面评估 |
| --- | --- | --- |
| 服务端 | 设备注册表（持久化：设备 ID、设备公钥（挑战-签名，含算法标识）、状态、指纹、登记时间）；设备注册/吊销（挑战-签名，无 CA）；enrollment 码管理；控制台设备页（批准接入复用现有会话批准流，含按设备/组 auto-approve 开关，默认关）；新增审计事件 | **最大新增面**。Store 现为纯内存（`internal/relay/store.go`），设备注册表是第一个必须落盘的服务端状态；建议从简：单 JSONL/文件 + 启动加载，与 audit 同机制，不上数据库 |
| 客户端 | host 增加服务化运行形态与 enrollment 子命令；设备凭据按决策 6「主流方案」解读采用挑战-签名（经典 ed25519 + 后量子签名能力协商，见 3.2）；三平台安装载体（Windows 服务 + MSI、macOS LaunchDaemon + pkg、Linux systemd unit + deb/rpm）；macOS 未签名在默认 Gatekeeper 下的限制属已知限制（见 2.3） | 中。核心 SSH/审计/帧协议全部复用，改动集中在启动路径与凭据存取 |
| 安全 | 设备凭据双吊销（enrollment 码 + 设备本体）、批准记录加强（批准人/来源 IP/核对依据）、**auto-approve 启用告警（渠道与阈值二期设计定，决策 2）**、审计按日轮转与归档、**可插拔审计 sink（本地数据库持久缓冲必需；外部数据库、OSS、阿里云 SLS、主流标准协议须支持）与默认保留半年（可配置）**（决策 4） | 中，机制多为一期已有件的重排 |
| 流程与文档 | **产物属性清单与发布核对 SOP（版本信息 / 文件名规范 / SHA256SUMS / 可复现构建）+ IP-Guard 属性匹配口径（决策 9/10）**、threat-model 增补受管角色行、新部署文档 `docs/deploy-managed.md`、README 与 threat-model 反目标修订（决策 1，见 1.1） | 小但不可省：这是合法性来源本身 |

### 7.2 明确推到三期（或不做）

- 客户端自动 OTA（5.2 论证）；设备分组 RBAC 与按设备的命令白名单；Intune/MDM 全自动装机流水线（门店机无域，GPO 分发渠道不做，决策 7）；`--fresh` 之外的流恢复类改进；用户会话二次确认前台工具（4.2 第 2 点）；auto-approve 的策略扩展（决策 2 已允许按设备/组开启、默认关，开关本身随二期实现，更细的策略留三期）。
- 不做：计划任务兜底、Run 键安装、任何检测规避（6.5）、**代码签名**（决策 3）、**GPO 分发渠道**（无域，决策 7）。

### 7.3 与阿里云生产部署的先后关系

主人 2026-12-22 拍板（决策 5）：**两件并行**——阿里云生产部署与二期受管 MVP 并行推进，不再互为前置。2026-12-23 主人更新：**暂不上生产**，阿里云生产部署暂缓；二期受管 MVP 的设计与实现按特性开关/分支隔离继续推进。原调研建议「先落阿里云生产，后上二期受管 MVP」作为背景保留：理由是受管形态的服务端要求（持久盘上的设备注册表 + 审计归档 + 固定对外地址烧录）恰好就是阿里云自部署相对免费 PaaS 的优势（一期设计文档已把 Docker + 共用 NGINX 定为正式支持形态；PaaS 临时盘形态对审计「仅存活于实例生命周期」的披露对设备凭据更不适用），且先用一期生产观察期积累真实会话数据。主人拍板覆盖为并行后，**隔离约束**：

- 两者共享同一条 relay 代码线；并行时用**特性开关/分支隔离**——二期持久化面（设备注册表、审计 sink 等）默认关闭在开关后，未过评审不进生产。
- 一期升级顺序（先升 relay 再升 host，`docs/deploy-lan.md`「升级顺序」节）仍然遵守。
- 阿里云生产部署状态与排期：未部署（仓库内无书面记录，任务简报口径），排期待主人安排（8.3）；设计文档「已确认的部署与环境事实」第 1 条只确认了阿里云宿主机 443 被占用、由共用 NGINX 承接。

## 8. 结论

### 8.1 推荐方案汇总

| 问题 | 结论 |
| --- | --- |
| Windows 安装形态 | **Windows 服务（SYSTEM 或专用服务账户）+ MSI 显式封装（IT 下发，门店人员用本地管理员账号按 SOP 执行，决策 8）**；开机自启 + SCM 故障恢复；无域，**GPO 分发渠道不做（决策 7）**，走人工/脚本单台安装 |
| macOS 安装形态 | **LaunchDaemon + 未签名 pkg（决策 3：不做代码签名、不采购 Apple Developer）**；不采用 LaunchAgent；默认 Gatekeeper 拦截未签名包属**已知限制**（安装需人工放行/解除隔离，方法未实测，见 2.3） |
| Linux 安装形态 | **systemd unit（Restart=on-failure）+ 发行版包**；优先级最低 |
| 身份模型 | **一次性 enrollment 码 → 设备密钥对 + 挑战-签名（复用 ed25519 体系）+ 后量子能力（如 ML-DSA，按能力协商）→ 双吊销（enrollment 码 + 设备本体）**；挑战-签名按决策 6「主流方案」解读采纳（见 3.2、8.2 第 6 项）；后量子具体组合与性能评估留二期设计 |
| 会话授权 | 预注册 ≠ 接入授权：**默认每次接入仍需控制台显式批准 + 沿用 TTL 30 分钟**；auto-approve 允许按设备/组开启、默认关，须配审计+告警+保留期承诺（决策 2） |
| 双模式 | 临时配对码模式与受管模式在同一 relay 并存，临时模式仍是默认；**受管形态进开源主线（决策 1），构建开关保证默认构建产物仍是临时模式** |
| 审计 | 新增 enrollment/吊销/批准强化记录；**默认保留半年（可配置）；可插拔 sink 二期须支持：本地数据库（本地持久缓冲，先落盘再投递，投递失败不丢本地审计）、外部数据库、对象存储 OSS、阿里云 SLS 日志服务、主流第三方标准协议（具体接口、协议清单与优先级待二期设计枚举）（决策 4）**；不审计口径不放大 |
| 更新 | 不做客户端自更新；管理员经**受管会话下发新 deploytag 产物并重装**，每版核对属性清单与 SHA256SUMS；自动 OTA 三期再议 |
| 杀软/IP-Guard | **IP-Guard 按安装包属性匹配加白、哈希不做加白（决策 9/10）**；我方维护产物属性（版本信息/文件名规范/SHA256SUMS/可复现构建）；签名已拍板不做（决策 3），Windows 维持「预留签名槽位 + 厂商误报申诉 + 属性白名单」；红线不变形 |

### 8.2 主人拍板记录（2026-12-22）

主人对原「需要主人拍板的问题」十项逐项给了结论；本节照录结论并写明对文档与实现的影响。产品尚未实现受管模式，以下为设计口径，不构成已上线承诺。

1. **反目标修订** — 原问题：受管形态进开源主线还是作为部署侧私有构建，反目标清单怎么改。拍板：**进开源主线**；反目标改为双模式表述——「临时模式反目标保留 + 受管模式显式列出持久化行为（服务、开机自启、服务注册表项）」，并提供构建开关使**默认构建产物仍是临时模式**。影响：README 与 `docs/threat-model.md` 的反目标清单改写是二期 MVP 实现 PR 的交付项（产品尚未实现受管模式，本次回写不改 README/threat-model）；落点见 1.1、3.5、7.1、8.1。
2. **auto-approve** — 原问题：是否允许按设备开启「免逐次批准」。拍板：**允许按设备/组开启，默认关，配审计 + 告警 + 保留期承诺**。影响：3.4 由「待拍板风险项」改为既定能力口径；`auto-approve` 审计事件必须全量可筛（4.2）；默认仍是逐次批准。
3. **代码签名** — 原问题：是否采购 Apple Developer（99 美元/年）与 Windows 代码签名证书。拍板：**不做签名，继续支持三平台**。影响：2.3 把 macOS 未签名在默认 Gatekeeper 下被拦记为**已知限制**（安装需人工放行/解除隔离，方法未实测，未覆盖）；Windows 维持「预留签名槽位 + 厂商误报申诉 + IP-Guard 属性白名单」路线；6.3 EV/SmartScreen 修正保留作背景，结论改为不做签名；5.2 自动 OTA 不再以签名为前置；6.2 macOS 行与 8.3 SmartScreen 行同步。
4. **审计保留期与后端** — 原问题：保留年限、归档目的地与责任归属。拍板（原话）：「默认保留半年，要支持本地存储（数据库），外部存储（数据库，oss），主流第三方标准，协议，都要支持一下」「还有阿里云sls日志服务」。影响：4.3 改写为**默认保留期六个月（可配置）+ 可插拔 sink 架构**——二期须支持的后端：本地数据库（本地持久缓冲要求，先落盘再投递）、外部数据库、对象存储 OSS、阿里云 SLS 日志服务、主流第三方标准协议（如 syslog / OTLP / HTTP webhook 一类）；具体接口、协议清单与优先级待二期设计枚举（未覆盖的是这些细节，不是后端本身）；本地 JSONL 只作过渡实现/可选补充，不作等价替代；投递失败不丢本地审计（先落盘、持久缓冲、重试幂等）；防篡改与保留期删除策略（到期删除/归档）进二期设计；归档执行责任归属未在拍板中明确，待二期设计或主人确认（8.3）。
5. **阿里云生产部署与二期 MVP 排期** — 原问题：阿里云生产部署排期，及与二期 MVP 的先后关系。拍板：**两件并行**（覆盖 7.3 原「先落阿里云生产，后上二期受管 MVP」的建议，理由保留作背景）。影响：7.3 改为并行并写明隔离约束——两者共享同一条 relay 代码线，并行时用特性开关/分支隔离，二期持久化面未过评审不进生产。2026-12-23 更新：**暂不上生产**（生产部署暂缓），并行仍是代码线隔离原则；见 7.3 与 8.3。
6. **设备凭据技术形态** — 原问题：mTLS 客户端证书 vs 挑战-签名（原文「评审时定，倾向后者」）。拍板（原话）：**「采用主流方案，并增加对最前沿的后量子算法支持」**。影响（含解读）：按原问题两个选项与一期调研倾向，「主流方案」落点为挑战-签名（复用一期 ed25519 体系），不选 mTLS 客户端证书；后量子加在我方协议与凭据层（不是边缘 TLS）：挑战-签名同时支持经典 ed25519 与后量子签名（如 ML-DSA，必要时 hybrid 组合），通过能力协商声明，旧设备继续走经典算法（沿用一期 hello capabilities 路线）。以上「挑战-签名 / 不选 mTLS / 加在协议层」是解读，不是主人逐字表述；若主人本意不是挑战-签名，§3.2、§7.1、§8.1 的凭据方案需整体调整。3.2 重写并附候选对照；标准库核实——`crypto/mlkem`（FIPS 203）自 Go 1.24 起在标准库，`crypto/mldsa`（FIPS 204）在 Go 1.27 进入标准库（本机 go1.27.5 核对），仓库 `go.mod` 现为 `go 1.26.0`、CI 用 1.26.x，要用标准库 ML-DSA 需先升 Go 1.27+（工程前置）；具体组合与性能/兼容性评估留二期设计（未覆盖）。
7. **门店机加域情况** — 原问题：门店收银机是否域环境、能否用 GPO。拍板：**没有域环境**。影响：确认无域，**GPO 分发渠道不做**，走人工/脚本单台安装；2.2 的 GPO 段与全文所有「若加域则 GPO」「有域则作分发渠道」类条件表述按已确认无域改写；8.3 域环境行关闭；2.5、7.2、8.1 同步。
8. **安装管理员权限执行** — 原问题：安装管理员权限由谁提供、谁执行。拍板：**门店人员用本地管理员账号按 SOP 执行**。影响：IT 下发 MSI，SOP 写明属性清单与 SHA256SUMS 校验及安装步骤；2.2 MSI 段、7.1 流程与文档行、8.1 Windows 行按此写；不擅自加回混合选项。
9. **OA 流程** — 原问题：OA「办公电脑权限申请流程」的发起人与路径。拍板（原话）：「你不需要考虑这个，做出来的可执行文件，安装包，维护好相应的属性，我在IPGuard上可以按照安装包属性匹配来加白」。影响：不要求我方发起 OA 流程；4.1 合法性支柱改为「IP-Guard 按安装包属性匹配加白（主人侧）+ 全量事后审计 + 开源可审查」；我方职责是维护可执行文件与安装包属性——版本信息（ProductName / CompanyName / FileDescription / FileVersion）、文件名与版本号规范、每版 SHA256SUMS、可复现构建——供主人按属性匹配加白；7.1 流程与文档行去掉 OA 申请模板。
10. **IP-Guard 行为策略** — 原问题：行为策略加白的审批主体与申请路径。拍板（原话）：「我在IPG加白安装包的属性，哈希不做加白，只要你生成的安装包属性就是匹配的那就可以被放行」。影响：放行口径从「按文件哈希放行/哈希审批」改为**按安装包属性匹配加白，哈希不做加白**；我方义务是产物/安装包属性稳定、可匹配，每版发布附属性清单与 SHA256SUMS，属性被改坏或换了构建方式导致匹配不上就是放行失败，发布 checklist 要查属性；行为策略（服务创建/自启/注册表写入）是否被属性白名单完全放行仍属**未覆盖**，待二期首个原型机实测（8.3）。本文件按主人 2026-12-22 拍板更新；一期设计文档的旧哈希口径已于 2026-12-23 按本项拍板同步改写，README 经核对本就不含该口径、无需改动。

### 8.3 阻塞项与未覆盖清单

| 项 | 状态 | 下一步 |
| --- | --- | --- |
| IP-Guard 对服务创建/自启/注册表写入的行为拦截策略 | **未覆盖**（厂商文档不公开；按拍板口径由主人侧按安装包属性匹配加白，决策 9/10） | 属性白名单是否完全放行行为策略，二期首个原型机实测（先于任何批量） |
| 门店收银机是否域环境、能否用 GPO | **已确认：无域环境（决策 7，2026-12-22）** | 关闭：GPO 分发渠道不做，走人工/脚本单台安装 |
| 本地安全策略锁死服务创建的可能性（策略清单未覆盖） | 未覆盖 | 二期原型机/试点机排查本地策略；锁死则阻塞该设备受管，不用计划任务绕（2.2） |
| macOS root LaunchDaemon 对 TCC 保护路径的访问行为 | 推断级 | 二期实现时真机验证 |
| 常驻产物在真实装 IP-Guard + Defender 的测试机上对服务创建的行为判定 | 未覆盖（无常驻构建，无从实测） | 二期首个原型机实测，先于任何批量 |
| 一期 EnableLUA / 内置 Administrator 的 UAC 实测细节 | 仓库内无书面记录（仅 README/deploy-lan 的一般 UAC 口径，无 EnableLUA 与内置 Administrator 的实测记录） | 二期把真机结论补录进 docs，作为受管安装脚本的前提 |
| SmartScreen 对签名后新产物的信誉积累时长 | **不适用（决策 3 不做签名）** | 关闭；若未来重启签名采购再评估 |
| macOS 未签名 LaunchDaemon/pkg 在默认 Gatekeeper 下的安装放行手段（人工放行/解除隔离） | **未覆盖（方法未实测；已知限制，决策 3）** | 二期首个 macOS 原型机真机验证，并写入安装 SOP |
| 审计 sink 的具体接口、协议清单与优先级（后端本身已拍板须全部支持：本地数据库、外部数据库、OSS、阿里云 SLS、主流标准协议；原话见 8.2 第 4 项） | 待二期设计枚举（未覆盖的是接口与协议细节，不是后端本身，决策 4） | 二期设计给出接口、协议清单、优先级与投递幂等/重试口径 |
| 审计归档执行责任归属（谁负责归档与恢复演练） | 未在拍板中明确 | 二期设计或主人确认（默认保留半年与须支持的 sink 后端已拍板，决策 4） |
| 决策 6「主流方案」的落点（挑战-签名 vs mTLS 客户端证书） | 按原问题二选一与调研倾向（「倾向后者」）解读为挑战-签名（8.2 第 6 项）；若主人本意不同，§3.2、§7.1、§8.1 需整体调整 | 主人一句确认即可；确认前按 3.2 口径写设计 |
| Go 工具链是否升到 1.27+（标准库 ML-DSA 前置；现 go.mod 1.26.0、CI 1.26.x） | 未决（本文不预设） | 二期设计前定 |
| 阿里云生产部署状态与排期 | **暂不上生产（2026-12-23 主人定）**；此前为未部署（仓库内无书面记录，任务简报口径） | 等主人重新安排上线窗口；期间按 7.3 的隔离约束推进二期 |

## 9. 出处

仓库内（一期实测与既定口径）：

- [`../README.md`](../README.md)：安全边界（反目标清单、不做代码签名）、架构（授权链、管理员 shell）、审计概览与「已知限制」摘要（单副本内存态、审计单文件）。
- [`audit.md`](audit.md)、[`config.md`](config.md)：审计各 `kind` 的完整字段与「不审计」边界（目录枚举不审计的出处）；服务端与 host 参数口径（UAC manifest、sudo 提权重启、`internal/serverurl` 地址校验、trusted-proxy 约定）。
- [`known-limitations.md`](known-limitations.md)、[`build.md`](build.md)：已知限制逐字正文；CI 明细、build.sh 产物与校验、发布工作流。
- [`2026-12-15-remote-ops-tunnel-design.md`](2026-12-15-remote-ops-tunnel-design.md)：目标/非目标/反目标、威胁模型、杀毒误报对策、已确认的部署与环境事实、验收标准、二期展望（item 139）。其中「按文件哈希放行」「OA 审批」为一期旧口径，已于 2026-12-23 按主人 2026-12-22 拍板改写（现行为 IP-Guard 按安装包属性匹配加白、非我方发起 OA），本文件与之自洽。
- [`threat-model.md`](threat-model.md)：信任域与「明确不做的防护」；威胁模型表「host 冒充机器名」行。
- [`deploy-lan.md`](deploy-lan.md)：systemd 服务单元先例、`data/` 权限与口令文件纪律、deploytag 产物清单；「升级顺序」小节（混合版本完整口径）。
- 代码：`internal/relay/store.go`（会话/令牌纯内存）、`internal/host/client.go`（`Version` 上报与 hello 帧）、`internal/proto/frame.go`（`CapabilityPong`）、`internal/serverurl`（地址校验）、`build/windows-manifest.xml`（requireAdministrator）、`build/versioninfo.json`（Windows 版本资源模板：ProductName / CompanyName / FileDescription / FileVersion）、`build.sh`（deploytag、版本注入与 SHA256SUMS）。

外部（访问日期 2026-12-22）：

- Microsoft：[CreateServiceW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) · [Service Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) · [Services 概览](https://learn.microsoft.com/en-us/windows/win32/services/services) · [Interactive Services（Session 0）](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services) · [SERVICE_FAILURE_ACTIONSW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actionsw) · [SC_ACTION](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-sc_action) · [ChangeServiceConfig2W](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfig2w) · [sc failure（归档页）](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc742019%28v%3Dws.11%29) · [TASK_LOGON_TYPE](https://learn.microsoft.com/en-us/windows/win32/api/taskschd/ne-taskschd-task_logon_type) · [Security Contexts for Tasks](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks) · [schtasks create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create) · [Run and RunOnce keys](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys) · [MSI Installation Context](https://learn.microsoft.com/en-us/windows/win32/msi/installation-context) · [msiexec 标准选项](https://learn.microsoft.com/en-us/windows/win32/msi/standard-installer-command-line-options) · [GPO 软件安装](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/use-group-policy-to-install-software) · [SmartScreen 信誉](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation) · [AD 计算机账户](https://learn.microsoft.com/en-us/entra/architecture/service-accounts-computer) · [Domain member: Maximum machine account password age](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age)
- Apple：[LaunchDaemon/Agent](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) · [公证](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) · [Gatekeeper（安全指南）](https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web) · [App code signing process（安全指南）](https://support.apple.com/guide/security/app-code-signing-process-sec3ad8e6e53/web)
- freedesktop：[systemd.service Restart=](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)
- OpenBSD：[sshd_config(5)（TrustedUserCAKeys / RevokedKeys）](https://man.openbsd.org/sshd_config.5)
- MITRE ATT&CK：[T1543 Create or Modify System Process](https://attack.mitre.org/techniques/T1543/) · [T1547.001 Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) · [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- Tailscale（同类产品公开经验）：[Auth keys](https://tailscale.com/kb/1085/auth-keys/) · [AV flagging](https://tailscale.com/docs/concepts/av-flagging) · [Windows MSI 属性](https://tailscale.com/docs/install/windows/msi) · [无人值守模式](https://tailscale.com/docs/how-to/run-unattended)
- Go 标准库与 NIST（后量子；本机 go1.27.5 的 `go doc` 与 `$GOROOT/api/` 核对，2026-12-22）：[crypto/mlkem](https://pkg.go.dev/crypto/mlkem)（FIPS 203，Go 1.24 起） · [crypto/mldsa](https://pkg.go.dev/crypto/mldsa)（FIPS 204，Go 1.27 起） · [NIST FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) · [NIST FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)

## 10. 落地前置检查

- 二期做常驻客户端（含三期若做自动更新）时，验收必须覆盖「旧客户端接新 relay」与「新客户端接旧 relay」两种混合版本组合，且「旧 relay」要按被测能力分两代各测一遍：尚未实现 pong 协商的、与已实现 pong 协商但不回显 `file-audit` 的；口径与能力协商机制见 [`docs/deploy-lan.md`](deploy-lan.md#升级顺序)「升级顺序」节，此处不重抄。
- 受管形态进开源主线（决策 1）后，验收必须覆盖构建开关的两种产物：默认构建产物仍是临时模式（不引入任何持久化行为），受管形态经显式开关启用；后量子签名能力沿用 hello capabilities 协商，不支持后量子的旧设备继续走经典算法（3.2）。
