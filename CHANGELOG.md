# Changelog

本文件记录 QuickRelay 面向用户的变更，格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[语义化版本（SemVer）](https://semver.org/lang/zh-CN/)。分类只用 Added / Changed / Deprecated / Removed / Fixed / Security，没有的类别不列。

项目处于 0.x 阶段：`0.y.0` 允许包含不兼容变更并在条目中写明迁移点，`0.y.z` 用于兼容修复。目前**尚未发布任何带 tag 的正式版本**，已合入 main 的变更统一记在 `[Unreleased]` 下，不编造版本号或发布日期；切割首个版本时由维护者把对应条目移入 `## [X.Y.Z] - YYYY-MM-DD`，并保证版本号与带注释的 git tag `vX.Y.Z` 一致（口径见 [`docs/build.md`](docs/build.md)「版本与发布口径」）。

## [Unreleased]

### Added

- 一期基础能力：relay 与 Web 控制台（同一进程）、免安装 host（内嵌 SSH server、一次性配对码、UAC manifest）、agent CLI（`exec` / `push` / `pull` 与连接级 `--fresh`），一次性远程链接、会话 TTL 自动拆除、host/agent 双向公钥固定；`/dl/` 下载页的路径穿越检查由根处理器兜底；控制台批准配对码 → 签发一次性远程链接 → agent 首帧认证接入的链路首版可用 (#1)。
- 文件传输审计：SFTP push / pull 两阶段写入 `audit.jsonl`（`file-start` / `file-result`），start 落盘确认后 host 才开始打开文件，未完成或被中断的传输记 `status: unknown` 而不是伪造成功 (#4)。
- 文件传输与破坏性文件命令（删除、改名等）失败时，审计记录带清洗后的失败原因 `reason`，控制台审计页新增「失败原因」列；成功路径不产生该字段，旧 host 不发 `reason` 时仍可读 (#27)。
- 服务端容量与心跳参数可配置：握手并发、每来源握手数、注册速率、待批准上限、认证失败上限、心跳间隔与超时均支持 flag 与环境变量（非法值启动失败），默认值保持原样 (#11、#18)。
- agent `connect` 的 `--fresh` 可写在远程链接之前或之后（`--` 之后的参数按位置参数处理，多余参数报错退出 2）(#20)。
- Windows 产物版本属性完整化（item 199）：agent 的 Windows 产物与 host 一样嵌入完整版本资源；两份产物按固定 12 字段规范校验，`OriginalFilename` 固定为基础名 `<role>_windows_amd64.exe`（版本号与 deploytag 只进文件名、不进属性）；构建后自动生成 `ARTIFACT_PROPERTIES.json`（从产物本体读回），随 Release 附件发布 (#43)。

### Changed

- 用户可见文案统一为中文并集中到 `internal/msg`（控制台模板仍留在模板层），server / host / agent / 构建脚本的报错与提示不再混杂英文。**迁移**：依赖英文报错文本做匹配的脚本请改按退出码或中文文案判断（对照表见 [`docs/i18n.md`](docs/i18n.md)）(#40，item 188)。
- 审计与控制台时间统一按 UTC 显示并标注时区，`audit.jsonl` 写 UTC RFC3339；`command-result` 的 completed 结果始终写 `exit`（含 0），审计页状态统一中文且单会话命令/文件表只显示最近 200 条。**迁移**：旧记录缺省 `exit` 仍按 0 兼容读取 (#13)。
- 会话存活期间被 Ctrl-C 中断的命令与传输当场补记 `unknown` 结果（带 `reason`），不再等会话关闭才由 relay 清扫，连续中断不再耗满每会话 64 条在途审计上限 (#32)。
- Windows fresh 一次性 PowerShell 改为框架脚本经 `-EncodedCommand` 传入、命令文本走 stdin 的 base64 单行，支持最长 60 KiB 命令且命令内读 stdin 得到 EOF；持久 PowerShell 执行期间隔离 `[Console]::In` (#32、#33)。
- 服务地址校验收紧为与发布门禁共用的 `internal/serverurl`：`--external-url`、`--server`、烧录地址与 `QUICKRELAY_SERVER_URL` 统一要求 http(s) 或 ws(s)、主机名非空且为 ASCII（IDN 用 punycode）、端口 1–65535、不带用户名密码、不含空白/控制/格式（Cf）字符与坏转义、不超过 2048 字节；错误文案不再回显原值片段。**迁移**：地址里带 `user:pass@`、非 ASCII 主机名或越界端口的部署在启动/发布门禁即报错退出，不再表现为连接反复失败 (#32、#33)。
- 控制台页面统一 `Cache-Control: no-store` 与 `Referrer-Policy: no-referrer`；过期配对码明确提示「配对码已过期」而不是笼统的 409；重签改为服务端两步确认页（确认前旧链接仍有效），不再依赖会被 CSP 拦截的内联脚本 (#8、#15)。
- 控制台待批准列表与系统列：系统名称映射为 Windows x64 / Linux x86_64 / macOS arm64，host hello 的 hostname / os / arch / version 入库与渲染前统一清洗控制字符与 bidi/Cf 格式字符并加长度上限 (#13、#20、#32、#33)。
- 会话结束提示：host 窗口按关闭原因（配对码过期、运维端断开或结束、TTL 到期）给出中文下一步提示 (#3)。
- `host --print-server` 打印解析后的生效服务端地址（`--server` / `QUICKRELAY_SERVER` 覆盖优先，都未给出时才是烧录值）；`host` 拒绝多余位置参数（退出码 2），不再静默忽略其后的 flag (#1、#33)。
- Windows 自动提权只对带 `requireAdministrator` manifest 的 `build.sh` 产物生效；`go build` 产物不做运行时提权，管理员操作请从管理员终端启动 (#33)。
- 安装/启动行为：`--session-ttl` / `--token-ttl` / `--code-ttl` 为 0 或负值时启动失败；`PORT` 非数字或越界（1–65535）启动失败；监听失败以非零退出码结束，不再静默回落默认值或退出 0 (#32、#33)。
- 发布与放行口径（文档，不改行为）：IP-Guard 由主人按**安装包属性匹配**加白，哈希不做加白、我方不采购代码签名、不发起公司 OA；2026-12-23 主人定 QuickRelay **暂不上生产**，发版与打 tag 由主人决定。完整口径见 [`docs/build.md`](docs/build.md)「Windows 产物版本属性」「版本与发布口径」与 [`docs/phase2-longterm-client.md`](docs/phase2-longterm-client.md)(#41、#42、#44)。
- 开发与 CI 侧（不影响运行时行为）：测试里的外部进程调用加总时限与进程树清理——fresh 一次性命令（item 194）、持久 PowerShell 序列（item 191）、其他包对 docker / python3 / go build / 自身测试二进制的外呼（item 202），单个用例挂死不再把整包拖到 `go test` 全局超时丢掉其他结论；CI 增加 windows-latest 上的 vet/build/test (#29、#39、#45、#46)；`build.sh` 同工作区并发运行加文件锁串行化，避免共用 syso 路径互删互盖，`agent` 的 Windows 产物加无 `RT_MANIFEST` 的构建期守卫（`build/check_manifest.py --no-manifest`）(item 210、#49)；同一条线收口 item 209 顺带发现的两处：internal/host 测试的 `shellClient` 应答读（`run`、`collect`、`reply` 三条路径共用一份有界读，`seq 1 20000` 这类大输出同样有界；3 MiB 巨行用例 `TestPersistentShellHugeLineStaysBounded` 自带的裸读循环也在 #50 评审后并入同一有界读，它此前完全无视 `replyBudget`）并入有界路径（默认 30s 预算，可注入小预算做秒级取证，host 不再回包时该用例带命令名与预算快速失败），Windows UNC 共享夹具的 5 处外呼（`whoami`、`net share` 创建/删除、`icacls` 加/撤 deny）收进 `internal/testproc` 有界执行且预算可注入（测试注入 2s 秒级预算，默认仍 30s）——清理类调用挂死不再拖住整包；清理登记挪到创建/改 ACL 之前（被预算杀在副作用之后也照样尝试删除，删除幂等）；钉住测试 `TestShellClientReadsAreBounded`（子测试进程重入模式，run/collect/reply 三路径各注入 2s 预算）、`TestUncFixtureCleanupIsBounded`（注入 2s 删除预算、stub `net` 删除挂 20s，断言 15s 绝对上限内返回且删除落到自建共享名；删除预算的先红在 CI 实测过——run 51533317093 的 windows job 159264580290 报 `fixture teardown took 20.1740079s, want at most 15s`）与 `TestUncFixtureCleanupRunsWhenCreateIsKilled`（stub 创建挂起被预算杀掉后，清理仍按创建时那个精确共享名尝试删除；「清理登记须早于创建」这条先红实测两次——第 1 轮同 job 报 `cleanup never attempted to delete the share after the create was killed at its budget`（当时只核 `qrunctest` 前缀），改用 `testproc.Run` + 精确共享名断言后再红一次——run 51587255083 的 windows job 159443625351 报 `cleanup attempted [], want the exact share "qrunctest3228_1" the create was handed`）(item 209、#50)。

### Fixed

- 明文 HTTP 内网部署下控制台无法登录：会话 cookie 的 `Secure` 改为仅在外部地址为 `https://` 时设置，登出清除 cookie 同步镜像该属性 (#2)。
- 任一方向断开（含反代/host/agent 任一侧关闭）时 relay 同时关闭两侧对端，不再让另一侧挂到 TTL 且 close reason 记错 (#5)。
- 连续操作（exec 后紧跟 push/pull）因上一条审计结果尚未落盘而被误拒：审计准入改为在 `--audit-timeout` 内等待落盘确认，超时只拒绝本次操作，不再误伤正常传输 (#6)。
- 控制台一次性远程链接此前被渲染成红色错误段落，改为按「一次性远程链接」区块展示 (#7)。
- 正常的大命令输出（如 `seq 1 5000`）会触发流背压把整条会话拆掉：流队列改为按字节总量计价（4 MiB 预算）并有界等待，host 对输出合批，`--fresh` 不再静默截断输出，关闭原因透传真实原因并给中文提示 (#14)。
- 流结束前先排空已入队的数据帧再报告终止错误，会话结束时不再丢尾部字节 (#9)。
- agent 信号与退出：Ctrl-C 中断当前命令后 REPL 继续可用，SIGTERM 有界退出，收到会话结束帧后给出中文下一步提示并退出；中断/拆除持久 shell 后回收子进程与管道 fd (#15、#32、#33)；SSH 握手加独立超时与 ctx 取消，对端不回 banner 时不再无限挂住 (#33)。
- Windows PowerShell 退出码与编码：持久与一次性模式统一加 `-NonInteractive`、输入输出切 UTF-8；退出码判定改看 `$Error.Clear()` 后的计数与 `$?`，修复错误记录满 256 条后失败命令被判为成功；子进程结束后恢复共享控制台的输出代码页 (#21、#32、#33)。
- 大文件拉取（超过 32 KiB 的数据包）因 EOF 后的零字节探测读把传输误判为「传输未完成」，修复后按实际读写字节计入 (#22)。
- Windows 原生路径（如 `C:\...`）远端 push 时父目录按归一化路径创建，修复「系统找不到指定的路径」(#25)。
- 写句柄与并发传输：同一远端路径同一时刻只允许一个写句柄，冲突的写打开立即拒绝（「同一路径正在被写入，请稍后重试」），不再字节交错落盘；路径锁在传输自校验（stat/sha256）结束后归还，闸门持有时被取消或会话结束即归还槽位、不占审计槽位；路径锁键按 rune 而非字节切分，非 ASCII 文件名（如 `启.log`）不再被误当路径分隔符；会话结束时二次检查上下文，通道关闭后不再执行破坏性文件命令 (#32、#33、#34)；短传（文件大小与写入范围不一致）记 `failed`，push 改为只写打开 (#32)。
- 文件传输失败原因与机器名清洗兜底：relay 入口与 console 落盘对 `reason` 折叠控制/Cf 字符并按 UTF-8 边界截断，旧 `audit.jsonl` 载入时跳过超长行；`unknown` 文件结果不再写 `bytes: 0`；审计按会话分锁落盘，慢盘不再拖住其他会话 (#32、#33)。
- R1 全量评审修复批次（#32）：控制台登录锁定逐轮退避（不再每轮回到最低档）；文件命令（FileCmd）与文件传输共用每会话 64 个在途槽位，因在途上限被拒只拒绝本次操作不暂停会话；审计帧超长 `path` / `target` 截断到帧预算内，超限只拒本次操作；无换行的超长输出按 16 KiB 分块缓冲，单条响应上限 1 MiB；非 POSIX `$SHELL`（如 csh/tcsh）回退 `/bin/sh` 并提示；`sudo` 提权重启显式携带已解析的 `--server`。
- 构建与发布门禁：`build.sh` 的 `OUT` 在删除前解析真实路径，拒绝空值、`/`、`$HOME`、仓库根、`.git`、仓库外路径及指向仓库外的软链，已存在目录只接受 `dist*` / `out*` / `artifacts*` / `release*` 且不含 git 跟踪文件；manifest 校验改为解析 PE 资源目录与 asm.v3 完整层级；版本资源按 `VS_VERSION_INFO` 结构逐表校验；`build.sh` 生成的临时版本信息不入库，`RAW_VERSION` 统一去掉 `v` 前缀 (#20、#32、#33)。
- 下载页隐藏隐藏文件、标注校验文件并显示可读大小；`/dl/` 路径穿越检查在根处理器兜底（控制台内仍保留纵深检查）(#1、#13)。
- 控制台登录失败来源表加上限（2048）并空闲收割；无审计 sink 时显式拒绝审计帧而不是静默 ack；会话事件按 registered → approved → closed 顺序落盘；`REPL` 请求 ID 去重窗口有界，stdin 读取协程可停；不可重试的注册拒绝立即报错 (#33)。
- host 会话拆除杀掉的 fresh 一次性命令此前在 agent 收到的响应里退出码统一压成 1：`killProcessTree` 自己回收了 pid，调用方的 `exec.Cmd.Wait` 只能拿到「已回收」错误、读不到真实状态（macOS 实测 `wait: no child processes`），杀到时已完成的命令真实退出码丢失、运行中被杀的信号死亡也报 1，且 `killActive` 会在不可中断的子进程上同步等待、违背其「不等待进程」的约定；改为 `killProcessTree` 只杀进程树（语义不变：POSIX 进程组 SIGKILL、Windows `taskkill /F /T`），回收唯一落在调用方的 `exec.Cmd.Wait`；审计侧不受影响（会话拆除击杀的命令本就不落 completed result，由 relay 关闭清扫记 unknown），退出码口径见 [known-limitations.md](docs/known-limitations.md)「命令执行没有命令级超时」(item 209、#50)。
- 迟到的审计确认不再让在途记录悬空：host 的 start 确认在 `--audit-timeout` 内没等到时会拒绝本次命令 / 传输 / 破坏性文件操作，此前若这条确认随后迟到，relay 已落盘的 start 记录只能等会话关闭清扫才补 `unknown`，期间审计页挂 running 且占住每会话 64 条在途审计记录之一，满额后新 start 全部被拒；现在 host 把迟到的 start 确认当作记录已落盘的证据，当场为该 (kind, id) 回报 `status: unknown`、`reason: 审计确认迟到，操作未执行` 的结果结清在途记录（命令与文件两种 kind、传输与 FileCmd 同口径），迟到的确认同时按原语义解除审计软暂停；已正常确认并执行的命令不受重复确认帧影响 (#51、item 225)。
- 重复 start 的判定与设计承诺对齐：同一 (kind, id) 的重复 start 此前一律按协议 violation 拒绝（含确认丢失后的同请求重试）；现按请求内容指纹判定——命令取 `text`+`text_sha256`、文件取 `dir`/`path`/`target`，同指纹且未结算时幂等回 ack、不写第二行、不清除在途记录，异指纹写 `command-start-conflict`/`file-start-conflict` 并拒绝（不覆盖已记录请求）；记录结算后一律拒绝，标记按内容区分（同指纹 `*-start-replay`、异指纹 `*-start-conflict`），命令侧此前结算后无条件写 replay、现与文件侧对齐（四态一致）；命令指纹还须能证明身份——`text_sha256` 缺失且 `text` 带 host 截断标记时，同字节的前缀不足以断定同一请求，不按幂等重试放行而按冲突拒绝（截断标记常量上移到 `internal/proto`，host 写、console 读同一常量） (#51、item 225、复评 R-2、D-3)。
- 文件 result 的 `status` 增加白名单收口：host 上报的 `status` 此前原样落盘，异常或被改过的 host 可把任意字符串写进 `audit.jsonl` 的状态字段；console 落盘入口现按 `completed`/`failed`/`unknown` 白名单归一，白名单外（乱值、空串、大小写不符）一律记 `status: unknown` 并写固定 reason「状态非法，按未知结算」、不带 `bytes`/`sha256`，页面渲染与转义不变；文件 result 的身份改为锚定 start 记录——host 上报的 `dir`/`path`/`target` 与在途 start 不符时不再原样落盘，落盘沿用 start 批准的身份并追加 `file-result-conflict` 标记供对账，已结算去重比对同样纳入 `dir`/`path`；`unknown` 结果不论来自 host 合法上报还是白名单归一，落盘一律不带 `bytes`/`sha256`/`sha256_skipped`（未核实的成果没有可信的内容字段），重放据此按归一形态幂等去重，`reason` 保留 (#51、item 225、复评 R-3、R-4)。
- 审计文件短写防护：追加记录此前不校验写入字节数、失败后也不回退偏移，满盘（ENOSPC）等短写会把半条无换行的记录留在文件尾部，下一条记录被并进同一行、重启加载时连带吞掉那条合法记录（压「写盘失败不丢已确认记录」的验收）；现在单写者锁内维护已知好偏移，短写或出错即回截到上一条完整记录边界再报错，加载器并对缺行尾换行的文件末段自愈（可解析的补回收尾换行保留，不可解析的按未确认残缺回截），服务端日志各记一条；若这条回截本身也失败（goodEnd 已无法证明为最后完整记录边界）， sink 进入「边界不可信」粘滞态，本进程后续所有审计写入一律拒绝、不再改动文件，仅在下次启动加载重扫并自愈尾部后恢复，避免带着错误边界继续追加或回截吞掉已确认记录 (#51、item 225、R4-F1、复评 R-1)。

### Security

- 依赖升级到无已知可达漏洞的版本（`golang.org/x/crypto`、`pkg/sftp`、`coder/websocket`、`golang.org/x/sys`），修复 pkg/sftp 数据竞争与 x/crypto/ssh KEX 无界内存等问题，并在 CI 增加 `govulncheck ./...` 与 `-race` (#10)。
- 控制台与服务端加固：待批准列表不再显示配对码（运维向用户索取窗口上的配对码）；页面统一带 CSP、X-Frame-Options、nosniff，HTTPS 外部地址另带 HSTS；非 WebSocket 请求限时 30 秒、表单体限 64 KiB；登录 argon2id 降到 32 MiB 且并发上限 2；`data/` 启动时收紧到 0700。**迁移**：服务端不再接受 `--admin-password` flag，管理员口令只从 `ADMIN_PASSWORD` 环境变量读取，启动脚本请改用环境变量 (#12)。
- 反代部署限速塌缩修复：面向部署的 `docker-compose.yml` 默认设置 `QUICKRELAY_TRUSTED_PROXY_HEADER=X-Forwarded-For`，nginx / Caddy 模板改为覆盖（而非追加）客户端传入的转发头；握手预算按 `/ws/host` 与 `/ws/agent` 分开计数，认证失败预算独立；未配置信任头时启动给出单 key 限速告警。**迁移**：自行反代部署需在 relay 侧显式开启信任头并由边缘写入（详见部署文档）(#11)。
- 心跳与会话结束：`FramePong` 协议层应答 ping，relay 以 pong 超时/写失败关闭对端并记 `heartbeat-timeout`；双向 `capabilities:["pong"]` 协商，升级顺序仍为「先升 relay+console，再升 host/agent」，两个版本不要混跑 (#18、[`docs/deploy-lan.md`](docs/deploy-lan.md)「升级顺序」)。

[Unreleased]: https://github.com/MisonL/quickrelay/commits/main
