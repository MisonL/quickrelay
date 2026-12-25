# QuickRelay 已知限制详解

本文是 README「已知限制」每条摘要的完整正文，逐字保留，顺序与 README 一致；文末「命令执行没有命令级超时」与「强杀与崩溃路径的进程回收」两条没有写进 README 摘要（README 的行数与字数有上限），只在本文件展开，后者只在 README 的后台任务一条里带了它会影响用法的那半句。

## 单副本部署

relay 的会话状态保存在单进程内存里，只支持单副本部署。

## 免费 PaaS 的休眠与缩容

免费 PaaS 的休眠/缩容会中断隧道，需要常驻实例。

## 审计文件无轮转、启动全量加载

审计是单文件 JSONL 追加、无轮转，启动时全量加载，适合单实例与有限历史，长期运行需要外部归档；载入时单行超过 4 MiB 的记录会跳过并在服务端日志记一条（不整份失败，后续记录照常载入），解析不了的行同样跳过。

## 中断传输的 unknown 回报延后

传输的 unknown 结果在句柄清理时回报，传输的本地 I/O 卡在不会返回的内核系统调用里（打开无写端的 FIFO、挂死的 NFS/SMB 等）时，句柄清理与该 unknown 回报会一直延后到系统调用返回，期间该传输占住 relay 每会话 64 条在途文件记录之一，累计满后该会话的文件操作被拒；会话结束由 relay 的关闭清扫兜底补记 unknown。

## 持久 shell 的后台任务输出归属

持久 shell 中以后台方式（`&`）启动的进程，其 stdout 会归到之后执行的命令；stderr 只在命令执行期间归当前命令，空闲期到达会被丢弃。后台任务建议用 `--fresh`（连接级 `agent connect --fresh` 或 JSON 请求 `"fresh":true`）或把输出重定向到文件。平台边界不同：Windows 上 `--fresh` 命令启动的进程树随**会话结束**被 Job Object 终止（host 退出更不用等），所以后台任务只在本次会话内可靠存活；POSIX 上它既不受会话结束约束，也不受 host 退出约束（孙进程不继承 `Pdeathsig`），口径见「强杀与崩溃路径的进程回收」。

## 同路径写句柄互斥（写闸门）

同一 host 进程内，指向同一本地路径的写句柄（`push` 与读写模式 `rw`）互斥：同一时刻只允许一个写句柄，冲突的写打开立即失败并返回「同一路径正在被写入，请稍后重试」（不排队等待，免得把同一 SFTP 通道上本该及时执行的 `CLOSE` 堵死）；传输自校验（stat/sha256）结束后该路径的写锁即归还，可以再次写入（不能更早：数据句柄关了但哈希还没算完时放第二个写者进来，它一截断文件，审计记录里的 sha256 就既不是本次传输的字节、也不是盘上的文件；也不必等 relay 确认审计结果：结果确认与路径锁无关，握着锁等确认只会把同路径的立即重试误报成「同一路径正在被写入」）；写打开之前还有一道审计确认等待（`--audit-timeout` 兜底），这道等待跟着 SFTP 子系统自己的上下文走：会话结束或 SFTP 通道关闭（子系统随之结束）都会取消它，取消后本次写入不打开、也不截断目标文件，路径写锁在把这条 unknown 记录回报给 relay 之前就归还（不占着锁等 relay 的确认，同路径的立即重试不会被误报成「同一路径正在被写入」）；这把锁靠路径归一识别同一个文件：解析软链接，目标还不存在时解析父目录，悬空软链接（指向还不存在的目标）按链接目标归一键，所以经链接写和直接写目标路径互斥；归一按文件系统的顺序逐段进行（先解析分量里的软链接，再处理 `..`，所以 `alias -> jump/../target.bin` 这类嵌套写法算到的是软链接真正指向的文件）；Windows 上每一段按文件系统的拼写取（8.3 短名取长名），同一个文件不会因为名字的两种拼法算出两个键；例外是达到或超过 260 字符（MAX_PATH）的路径：归一在那一层退回列父目录按长名匹配，列目录只拿得到长名，所以深路径段上的 8.3 短名拼法不归一，同一文件用短名与长名两种写法会算出两个键（路径长度达到或超过 260 字符、且某一段用短名拼写时；与本段末尾的硬链接同类，不绕锁，只放宽互斥）；Windows 与 macOS 默认大小写不敏感（APFS/HFS+ 卷），所以大小写不同的写法算同一个文件，Linux 大小写敏感、不折叠。

## 写锁归一的剩余边界

Windows 的短文件名（8.3，如 `PROGRA~1`）也能归一（键取长名）；剩下归不了的是硬链接——要归一得拿到文件索引而不是名字，经硬链接写同一个文件的两个写句柄不会被这把锁互斥；SFTP 通道关闭或会话结束时（哪怕句柄还开着、收尾卡在内核 I/O 里）该路径的写锁一并归还，所以此后旧句柄可能与新写入交错落盘（与「中断传输按 unknown 回报」同一类权衡）；走完数据句柄关闭、正在算 sha256 时通道/会话结束的传输因此也可能读到替换后的文件，这类记录按 `unknown`（`reason: 会话或通道已结束，结果无法核实`）回报、不带 `sha256`，不再当成 `completed`；只读 `pull` 与破坏性操作（`remove`、`rename`、`truncate` 等）不参与这把锁，它们与在途写句柄的先后仍由客户端自己排序。

## Windows 持久 PowerShell 的 `exit N` 与退出码口径

Windows 持久 PowerShell 中命令以 `exit N` 结束会结束整个 PowerShell 进程（host 以进程退出码作为该命令的退出码，后续命令在新的 PowerShell 进程里执行，变量、函数与当前目录不保留）；PowerShell 命令的退出码口径：原生命令非 0 的 `$LASTEXITCODE` 原样透传；原生命令自己的 stderr 诊断不算 PowerShell 错误（`NativeCommandError` 记录不计入 `$Error`），原生命令退出码为 0 即为成功，即使它往 stderr 写过诊断（Windows PowerShell 5.1 会因这类诊断翻转 `$?`，包装脚本按上述口径忽略该翻转）；其余情况下命令执行期间只要往 `$Error` 写入过错误记录（host 在每条命令前清空 `$Error`，不依赖有 256 条上限的滚动缓冲差值）或最后一条语句失败即为 1，其余为 0；命令里的真实 PowerShell 错误还按错误流逐条计数（fresh 模式把错误流并进管道后逐条数、只保留前 64 条——判据只看有没有错误；persistent 模式用 `-ErrorVariable` 在命令执行时收集每条命令自己报的错，不动错误流，也不依赖 `$Error` 的滚动缓冲；`-ErrorVariable` 无法在收集时封顶，收集量在单条命令内随错误条数线性增长、命令结束即释放；捕获依赖 `$PSDefaultParameterValues` 是字典：运维把它置空（`= $null`）或删除（`Remove-Variable`）期间捕获停用，判定退回 `$Error` 那一路（原生命令 stderr 的洪峰与 256+ 条错误记录的保护随之失效），把它设回字典后恢复；捕获期间 `*:ErrorVariable` 默认值归包装所有，运维自己设的同名默认值在那条命令执行期间收不到错误，命令结束后还原为原值；若运维设的是 cmdlet 特有的键（如 `$PSDefaultParameterValues['Get-Item:ErrorVariable']`），PowerShell 认为同一个参数有两套默认值、两套都被忽略（专有键自己也收不到，运维的变量保持为空；先设专有键、或包装先写通配键，两种写入顺序结果相同），并每次匹配的 cmdlet 调用都往命令输出（stdout）打一条 `WARNING: Multiple different default values ...`（同一命令里调用 N 次就 N 条），那个 cmdlet 的错误记录因此漏捕获、判定退回 `$Error` 那一路——没有洪峰仍报失败，洪峰把记录挤出后按成功算），判定取两者的较大值——`$Error` 是 256 条上限的滚动缓冲，Windows PowerShell 5.1 上原生命令的 stderr **被并进错误流时**会变成 `NativeCommandError` 记录塞进这个缓冲（fresh 包装就是这种情况：它把错误流并进管道后逐条数），256 行诊断就能把早先的真实错误挤出缓冲，只看 `$Error` 那一路会把它漏掉；persistent 包装不并流，原生 stderr 直通进程 stderr、不产生这种记录，但它也不依赖这个缓冲（`-ErrorVariable` 逐条收集），任何主机上 256+ 条真实错误记录同样能把它挤掉；用户在自己命令里用 try/catch 接住的 `-ErrorAction Stop` 终止错误，在 persistent 模式下按 `-ErrorVariable` 收到的 `ActionPreferenceStopException` 计数，洪峰把 `$Error` 里的记录挤掉也仍算失败；这条收集不依赖 `$Error`，所以 persistent 下命令接住它之后自己 `$Error.Clear()`，该命令仍报失败（1），而 fresh 没有这条收集、清空后按成功算（0）——同一命令两路结论不同；用户接住的 `throw` 两边都收集不到（`-ErrorVariable` 里没有记录，也不进错误流），但接住它的终止错误本身仍写进 `$Error`：没有洪峰时由 `$Error` 那一路报 1，洪峰把它挤出缓冲后才按成功算（0），与下面的 `-ErrorAction Ignore`（任何情况都 0）不同类；fresh 模式没有 `-ErrorVariable` 收集、用户接住的终止错误也不进错误流，洪峰把 `$Error` 里那条记录挤出后判成功（已知限制；没有洪峰时 `$Error` 那一路仍报失败）；边界：先跑过原生命令且其退出码为 0 时，后续语句的失败若没有写进 `$Error`（例如 `-ErrorAction Ignore` 把错误记录整个吞掉）不计入失败判定，这条命令仍报 0——这条边界是刻意留着的：唯一剩下的信号是最后一条语句的成功状态，而 Windows PowerShell 5.1 会因原生命令的 stderr 诊断翻转它，拿它当失败信号会把「只打印了一条诊断、退出码 0」的成功命令报成失败；包装行出错（语法错误、`throw`）时 PS 5.1 报错信息里的「所在位置」指向含 base64 的 host 包装行（可能回显在错误文本里），错误仍返回给发起该命令的运维端，不写 host 日志。

## Windows 子进程输出代码页

Windows 的 PowerShell 子进程启动时会把共享控制台的输出代码页切到 UTF-8（中文输出需要，且原生子进程继承该代码页），host 在最后一个子进程结束后把输出代码页恢复成启动前的值（没有控制台时不做任何事；期间若命令自己用 `chcp` 改过代码页，则保留命令的结果不覆盖）。

## Windows fresh 一次性 PowerShell 的命令传递

Windows 的 `--fresh` 一次性 PowerShell 的框架脚本（输出编码与退出码收尾）经 `-EncodedCommand` 传入，命令文本以 base64 单行经 stdin 交给框架脚本、框架脚本在执行前把 stdin 读尽（命令自己读 stdin 拿到 EOF，吞不掉退出码收尾），不走 `-Command <脚本>` 的命令行参数，因此不受 CreateProcess 32767 字符命令行上限限制，协议允许的 60 KiB 命令在 fresh 模式同样可执行。

## fresh 模式的错误呈现

fresh 模式额外带 `-OutputFormat Text`，并且包装脚本自己把错误记录以纯文本写进 stderr：`-EncodedCommand` 传入的脚本若不声明文本输出，PowerShell 会把错误记录（以及首次加载模块的进度记录）以 CLIXML（`#< CLIXML` / `<Objs ...>`）序列化进 stderr，运维端读不懂。`-OutputFormat Text` 在 pwsh 上能覆盖成功流，但在 Windows PowerShell 5.1 上只覆盖成功流、错误流照样被序列化成 CLIXML，所以包装脚本把命令的错误流并进管道（`2>&1`）、逐条以 `[Console]::Error.WriteLine($_.ToString())` 写到 stderr（catch 分支同理），非错误输出原样流到 stdout，并关掉进度记录（`$ProgressPreference = 'SilentlyContinue'`，5.1 会把它们放进同一个 CLIXML 信封）。这一步只改错误文本的呈现方式，退出码口径见上。

## 持久 PowerShell 的 stdin 处理

持久 PowerShell 的命令执行期间 `[Console]::In` 被临时换成空读取器并随后恢复（同 POSIX 包装的 `</dev/null` 思路）：命令里读 stdin 拿到 EOF，不会吞掉包装的 epilogue 与哨兵行；但原生子进程继承真实 stdin 句柄仍可能直接读到后续包装行（与 POSIX 保留 `/dev/fd/10` 的例外同类，不是面向已授权运维的安全边界）。

## 命令执行没有命令级超时

持久 shell 与 `--fresh` 一次性命令都没有命令级超时，长跑命令是有意支持的。挂死（不返回、不退出）的命令在会话存活期间一直占着该会话，同一会话的后续命令排在它后面；它最长占用等于会话剩余 TTL——服务端 `--session-ttl`（默认 30 分钟，从批准时刻起算）到期，relay 拆除会话。命令被终止并回收进程树只有这几条路径：运维端 Ctrl-C（agent 关闭 shell 通道，命令被终止而会话仍存活，host 当场回报 `status` 为 `unknown`、`reason` 为「命令被中断」的 result，口径见 [docs/audit.md](audit.md) 的 `command-result` 一段）；会话结束（TTL 到期、运维退出、心跳超时、任一端断开等），host 在连接结束时回收全部受跟踪的进程树（POSIX 按进程组发 SIGKILL，Windows 按该命令自己的 Job Object 调 `TerminateJobObject`），Windows 还一并释放本会话中已结束的 `--fresh` 命令留下的进程树（见「强杀与崩溃路径的进程回收」）；host 自己的会话 deadline 到期，到点直接取消会话上下文并回收，不依赖 relay 的关闭通知——这个 deadline 就是 relay 在批准接入时下发的同一截止时刻，服务端没给时用 host 的 `--session-ttl` 兜底。因此服务端不可达时，连接直接断开则 host 立即结束会话并回收，连接黑洞（读不到 FIN/RST）则最迟到会话 TTL 结束回收，挂死进程不会活过会话 TTL。relay 侧心跳通常更早发现对端失联：默认每 30 秒 ping 一次，ping 写入或等 pong 各 10 秒超时，超时即以 `heartbeat-timeout` 关闭会话并通知另一侧，host 可达时立即回收（见 [docs/config.md](config.md) 的 `--heartbeat-timeout` 说明）。host 进程被强杀或崩溃（SIGKILL、crash、断电）时来不及执行回收，这类孤儿是否残留**按平台**不同：Windows 已闭合，Linux 只闭合直接子进程（孙进程仍残留），macOS 未闭合，逐条机制、残余风险与用例见「强杀与崩溃路径的进程回收」。之所以不引入命令级超时：长跑命令是有意支持，且超时杀掉与审计语义不对称——`command-result` 的 `unknown` 固定文案「命令被中断」表达的是中断，不是超时；加命令级超时需要新的 reason 与配置项，属后续设计决定，本文不做承诺。

被这些路径杀掉的命令，退出码口径（item 209）：`killProcessTree` 只负责杀进程树（POSIX 进程组 SIGKILL、Windows 对该命令 Job 的 `TerminateJobObject`，终止码给 1），不回收 pid；回收唯一发生在调用方的 `exec.Cmd.Wait`（持久 shell 的拆除走 `reapCommand` 的 2 秒预算兜底，fresh 命令走 `runFresh` 收尾的 Wait）。因此杀到已完成进程的竞争窗口里，回给 agent 的响应保留命令真实退出码；被杀时仍在运行的命令，POSIX 上在响应里表现为信号死亡（`exitCode()` 给 -1），Windows 上表现为外部终止状态，终止码是平台语义的 1（CI 实测；Go 的 `Process.Kill` 走 `TerminateProcess(handle, 1)`，item 225 条目 3 改用 Job 回收后 `TerminateJobObject(handle, 1)` 给同一个值，口径不变），与命令自身 `exit 1` 的退出码不可区分——所以 Windows 侧真正的可见变化在「杀到时已完成」那类（保留真实退出码，由 `TestKillActiveAfterNaturalExitKeepsRealCode` 覆盖）。POSIX 的 -1 与 Ctrl-C 中断路径内部使用的 -1 同值，但两者在审计里的表示不同：Ctrl-C 中断记 `status` 为 `unknown`、不带 `exit`（口径见 [docs/audit.md](audit.md) 的 `command-result` 一段）；会话拆除杀掉的命令不会以 completed result 回报（host 只在会话仍存活时上报正常结果，拆除击杀由 relay 的会话关闭清扫记 `unknown`，不带 `exit`）；completed 里出现 `exit:-1` 表示命令进程在会话存活期间死于信号（如 OOM、外部 kill，或持久 shell 自身被杀），读 `audit.jsonl` 时不能把它当成 Ctrl-C。修复前的双重回收会让调用方的 Wait 只拿到「已回收」错误（macOS 实测 `wait: no child processes`；Windows 未在真机实测，按 Go 源码 `os/exec_windows.go` 推断第二次 Wait 返回 `syscall.EINVAL`），上述全部情形统一压成退出码 1，且 `killActive` 会在不可中断子进程上同步阻塞、违背其「不等待进程」的约定；口径由回归测试 `shellproc_reap_test.go`（`TestKillActive*`、`TestRunFreshKilledByKillActiveReportsSignalDeath`）钉住。这个失真的可见面只在 agent 收到的响应里的退出码（会话拆除竞态里响应仍送达 agent 的窄窗口）；审计侧不受影响：会话拆除杀掉的命令本来就不落 completed result（由 relay 会话关闭清扫记 `unknown`，不带 `exit`），正常 Ctrl-C 中断路径也历来记 `unknown` 不带退出码。

测试覆盖边界（item 209，可查登记）：以下四点**没有**对应的自动化用例，属未覆盖登记，不是已测试覆盖——(1) `startPersistentShell` 的 preamble 写失败路径（stdin 写入失败后调 `reapCommand`）在测试里造不出「shell 已启动而写 stdin 返回错误」，其回收与主路径同一契约（`reapCommand` 的 2 秒预算兜底）；(2) 单一回收点的钉住是链级而非行级——只删掉一道兜底回收不会让 `shellproc_reap_test.go` 变红，删光整链回收才会红，这是「唯一 Wait」不变量的固有性质，不做行级断言；(3) UNC 夹具里 `icacls` 加/撤 deny 两处外呼与 `net share` 共用 `testproc.RunQuiet` 的有界机制，但挂死注入的端到端用例只做了 `net share` 删除一路（`TestUncFixtureCleanupIsBounded`），`icacls` 一路没有 stub 注入用例；(4) 下面那句精确计数断言守的是「审计记录集合里有没有 result 帧」这一层，**没有**钉住「host 在会话拆除后是否还尝试上报」——要钉住后者得给 `sshService.audit` 抽接缝（它是具体类型 `*auditGate`，`internal/host/sshd.go:263`，而 `auditGate.conn` 又是具体 `*Conn`，`internal/host/audit.go:127`），属产品改动，本 PR 不做。另：其余仍以 `results=0` 调用 `waitAudit` / `waitFileAudit` 的用例（`internal/host/sshd_test.go` 的 `TestDisconnectKillsRunningCommand` 与 `TestDisconnectKillsEveryAcceptedShell`、`internal/host/sshd_windows_test.go` 的 `TestWindowsDisconnectKillsProcessTree`、`internal/host/sftp_test.go` 的 `TestSFTPDisconnectLeavesUnknownFileTransfer`）未逐条收紧，属既有形态，收紧要逐条判语义。已有测试覆盖的部分：`shellproc_reap_test.go`（`TestKillActive*`、`TestRunFreshKilledByKillActiveReportsSignalDeath`）钉住 `killProcessTree` 只杀不 reap、唯一 Wait 拿到真实状态；`TestTTLKillsRunningCommand` 在 `waitAudit` 的下界等待（starts=1、results=0、unknowns=1）之外，另按 `commandResults()` **精确**断言该会话的审计里不含任何 result 帧（既无 completed 也无中断 `unknown`），被杀命令只以关闭清扫写的 `unknown` 出现。该断言守的是「审计记录集合」这一层，不是「host 有没有尝试上报」——依据由代码路径本身保证：其一，连接已关时两次 `SendControl` 失败即 `hardPause` 返回 false（`internal/host/audit.go:607-619`）；其二，start 已不在途的 result 帧直接返回 `errResultWithoutStart` 并被拒答（`internal/relay/wshandler.go:1021-1025`，拒答在 `:854-855`）。所以本节口径由该精确计数断言与这两处源码共同支撑，不依赖任何外部评审稿：多余的 result 记录只可能出现在会话仍连接时，这也正是该断言能证伪的范围。

## 强杀与崩溃路径的进程回收

本节替代原来「POSIX 子进程在独立进程组里、Windows 也没有随父进程退出的 Job Object，这类孤儿进程不受会话 TTL 约束」的一刀切说法（item 225 条目 3）：host 来不及自己收尾时，命令进程的去向按平台分别是闭合、半闭合、未闭合；会话正常结束时的回收、以及 sudo 提权链上 host 自己那一层残留，一并写在下面。

**Windows：闭合。** host 在启动第一条命令之前先把自身放进一把设了 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Job Object（`internal/host/shellproc_job_windows.go` 的 `ensureHostJob`），每条命令再各建一把同标志的 Job 并在启动后立刻挂入。Job 成员在建进程时按父进程的 Job 链继承，所以 host 被强杀、崩溃或断电时系统销毁它的句柄表、每把 Job 的最后一把句柄随之关闭，内核终止 Job 内的全部进程——命令自己留下的后台子进程也落在这一步里，不需要 host 配合。会话内的击杀同样改按 Job 句柄 `TerminateJobObject`，`taskkill /F /T <pid>` 分支删除，因此一并闭合了旧实现按裸 PID 回收时的 PID 复用误杀窗口（代码里原自称 Known boundary），也不再依赖 `taskkill.exe` 存在。三条残余：(1) 命令是在 `CreateProcess` 返回之后才被挂进它自己的 Job——Go 在 Windows 上的 `syscall.SysProcAttr` 没有放 `PROC_THREAD_ATTRIBUTE_JOB_LIST` 的位置（`syscall/exec_windows.go` 自建两槽属性表，只放父进程与句柄清单，`os/exec` 不接受别的属性表），于是存在一个「进程已存在、尚未挂入」的极短窗口，其间 fork 出的孙进程只属于 host 级 Job、不属于该命令自己的 Job：命令级回收的两条路都到不了它——会话内击杀（`killProcessTree` 终止该命令的 Job）和会话拆除（`commandScopes.releaseAll` 终止同一批句柄）都不会终止它；Windows 也没有父死信号，它的父进程（那条命令）退出同样带不走它。它真正会死的地方只有一处：host 进程结束、host 级 Job 的最后一把句柄关闭，由 KILL_ON_JOB_CLOSE 收掉。也就是说逃逸的界是 host 的生命周期，不是会话的生命周期——会话结束兜不住，host 退出兜得住。窗口宽度没有实测，而且实测也说明不了这份实现：量它得把挂接故意推迟（那不是出厂的代码）并在子进程里塞一个 fork 循环，跑出来的条数是夹具的调度产物。能从代码形状说清的只有更弱的一条——挂接紧跟在 `CreateProcess` 返回之后、在同一条 goroutine 上跑，子进程这会儿还没映射完自己的镜像、没加载完 PowerShell，谈不上 fork，本项目实际下发的命令形态碰不到这几微秒（推断，非实测）；(2) 会话结束即终止本会话全部命令（含已结束的 `--fresh` 命令）留下的进程树，「后台任务建议用 `--fresh`」因此在 Windows 上只在本会话内成立，与 POSIX 不同（见「持久 shell 的后台任务输出归属」）；(3) 不授予 breakaway，命令想以 `CREATE_BREAKAWAY_FROM_JOB` 脱离回收范围会直接创建失败，这是本项要的效果。Job 创建或挂接失败时 `startCommand` 让该命令以错误结束（fresh 路径回 127 加错误文本，持久 shell 路径报启动失败），不会退化成「照跑但管不着」。

**Linux：直接子进程闭合，孙进程未闭合。** 命令的 `SysProcAttr` 带 `Pdeathsig = SIGKILL`（`internal/host/shellproc_attr_linux.go`），host 的创建线程结束时内核向该命令进程发 SIGKILL，覆盖强杀、崩溃与断电，会话 TTL 不再是唯一的兜底。两个边界属于机制本身：`prctl(PR_SET_PDEATHSIG)` 只对被创建的那一个进程生效、不被后代继承，所以命令自己 fork 的孙进程仍会孤儿化且不受会话 TTL 约束；该信号挂在**线程**而非进程上（Go 源码 `syscall/exec_linux.go` 的字段注释与 go.dev/issue/27505），本项目的启动路径不调 `runtime.LockOSThread`，Go 也只在「锁定线程的 goroutine 退出」时终止线程、不回收空闲线程，所以它按预期只在 host 退出时触发。要闭合孙进程需要 `PR_SET_CHILD_SUBREAPER` 加递归回收或 cgroup，属后续设计决定，本文不承诺。会话结束路径的回收范围不变：`killActive` 仍按进程组 SIGKILL，`killProcessTree` 仍只杀不回收（item 209 的唯一 Wait 不变量）。

**macOS：未闭合，维持原状。** 平台既没有 `PR_SET_PDEATHSIG` 的等价项，也没有 Job Object，host 被强杀或崩溃时它的 shell 仍留在自己的进程组里继续运行，不受会话 TTL 约束；这是本节唯一整块敞开的平台。可选做法是另起一个看门狗进程、或用 `kqueue` 监听 `NOTE_EXIT` 之后再补杀，都要多养一个常驻进程，与一期「免安装单文件、进程退出零残留」的形态冲突，故不做，只在此登记。

**提权重执行的 host 自身（macOS/Linux 的 sudo 链）。** 上面三节说的是命令进程，另有一处 host 自己的进程残留：macOS/Linux 上非 root 启动的 host 用 `sudo` 重新执行自身（`internal/host/elevate_posix.go`），进程形状是 `外层 host -> sudo -> sudo 的 monitor -> 提权 host`；被强杀的是最上面那个，底下三个都以 root 跑。两条机制各管一段，都不完整，合起来才闭合这一层：

- 哪条信号杀 sudo：只有 Linux 有——`internal/host/elevate_proc_linux.go` 给 sudo 子进程设 `PR_SET_PDEATHSIG = SIGKILL`，外层 host 的创建线程结束时内核向 **sudo 进程本身**发 SIGKILL。macOS 没有这个机制，sudo 不受任何信号约束。
- 哪条杀掉提权 host：不是信号，是它自己退出。`LauncherGuard`（`internal/host/launcher_posix.go`）按 `--launcher-pid` 记住外层 host 的 pid，每秒（`cmd/host` 的 `launcherGuardInterval`）探一次：该 pid 不再指向任何进程，就打印「host: 启动本程序的进程已结束，提权进程随之退出。」并 `os.Exit(1)`。轮询窗口因此最多一个间隔——提权 host 比外层 host 最多多活 1 秒。Linux 上这条轮询是主力而不是保险：`PR_SET_PDEATHSIG` 不跨 sudo 传递，sudo 死了它的 monitor 还活着，提权进程既没被重新收养也没收到信号（sudo 的 monitor 会不会顺手替它收尾是推断，没在真 sudo 链路上实测）。它的父进程一旦变化（被重新收养，说明上面那层监管已经没了）也当场退出，因为这时已经没有别的东西管得到它了。
- 残留敞口：轮询只问「这个 pid 还指向进程吗」，不问「还是不是原来那个进程」，所以外层 host 的 pid 被复用、或它已成僵尸而其父进程还没回收时，提权 host 会一直把它当活着（Linux 的 pid 要绕完 `/proc/sys/kernel/pid_max` 才复用，窗口长）。要闭合得让双方共享一个可验证的身份（启动握手、比对进程启动时刻，或 cgroup / 审计侧兜底），属后续设计决定，本文不承诺。
- Windows 没有这条链：提权由产物内嵌的 `requireAdministrator` manifest 交给系统完成，host 不重新执行自身，因此 `LauncherGuard` 在 Windows 上是空实现（`internal/host/launcher_windows.go`）。

会话**正常**结束的回收是三平台都做的，和上面不同：POSIX 对受跟踪的进程组发 SIGKILL（`killActive` → `killProcessTree`，仍然只杀不回收，item 209 的唯一 Wait 不变量不动）；Windows 对每条命令的 Job 调 `TerminateJobObject`，并把该会话里已经结束的命令遗留的 Job 一并释放——命令结束（`clearActive`）时它的 Job 交给会话保留，会话拆除（`killActive`）时统一终止，承载字段是 `sshService.scopes`（类型 `commandScopes`：Windows 实现在 `internal/host/shellproc_job_windows.go`，POSIX 的空实在 `shellproc_job_posix.go`）。因此 Windows 上一条命令留下的后台进程最多活到本会话结束，POSIX 上已结束命令的孙进程仍然不受这条链约束。

测试口径：`internal/host/shellproc_orphan_test.go` 的 `TestHostExitReapsCommandProcesses`（子用例 `fresh`、`persistent`）在子测试进程里用产品自己的 `runFresh` / `startPersistentShell` 起命令，确认它真在跑之后 `os.Exit` 退出、跳过一切收尾，这就是 host 被强杀的形状，父进程随后断言这些 pid 被内核回收；Windows 断言两级（命令本身与它 `Start-Process` 起的子进程），Linux 断言一级。`internal/host/shellproc_job_windows_test.go` 的 `TestKillProcessTreeReapsOneCommandTreeOnly` 钉住击杀只覆盖被点名的那一棵树——同会话里另一条命令与 host 自身必须不受影响，这也是没有采用「host 一把共用 Job」的原因：按 host 级 Job 调 `TerminateJobObject` 会连带其他命令一起终止。提权链那一层由 `internal/host/launcher_guard_test.go` 的 `TestElevatedHostExitsWhenLauncherDies` 钉住。它不复现 sudo 本身（sudo 要 tty、要口令、要一份测试环境不能假设的策略），只复现形状：探针里的「外层」先起一个 stand-in（顶替 sudo 的 monitor），stand-in 再起「提权」进程，随后外层对自己下 `SIGKILL`。stand-in 不退出，所以提权进程既没被重新收养也收不到父死信号，唯一能把它带走的就是那条 pid 轮询——正好是本节要补的那个残留形状。断言是提权进程在 15 秒内消失**并且**留下 guard 触发标记：只有前者说明它是因别的原因死的，不算 guard 的功劳。stand-in 会像 sudo 的 monitor 那样回收提权进程，这一步是断言成立的前提——已退出但没被回收的进程对 `kill(pid,0)` 仍算活着，不回收的话 guard 在不在都读出同一个结果。Linux 另有一条静态断言 `TestElevatedChildArmsParentDeathSignal`（`internal/host/launcher_guard_linux_test.go`）核 `Pdeathsig == SIGKILL`，并核它没有顺手打开 `Setpgid`（开了会把 sudo 的口令提示挪出终端前台进程组）。`cmd/host` 只管接线：`TestLauncherPIDArmsTheElevatedWatch` 断言 flag 值带到 `LauncherGuard`、普通启动不带、`--print-server` 这类快出不接线、回调按中文提示退出 1。真实 sudo 链路（口令、策略、monitor 收尾）没有用例覆盖，属未覆盖登记。

会话拆除那一层的直接断言在 `internal/host/sshd_scopes_windows_test.go` 与 `internal/host/sshd_scopes_posix_test.go`。Windows 的 `TestSessionTeardownReapsDetachedCommandTree` 走产品自己的 `startCommand` / `trackActive` / `clearActive`，钉住三件事：一条**已经结束**的 `--fresh` 命令遗留的进程树随 `killActive` 终止（这条只能由 `scopes` 完成——命令本身已退出，没有任何受跟踪进程指向它的那把 Job）；另一个会话同样形态的遗留进程不受影响（`scopes` 必须是每会话一份，共用就会连带终止）；已自然结束但还没来得及 `clearActive` 的命令，拆除之后调用方唯一的 Wait 仍读到真实退出码 42。POSIX 的 `TestSessionTeardownKillsTrackedCommandGroup` 断言的是本平台拆除确实管得到的那一块：仍在跑的受跟踪命令整组随 `killActive` 被 SIGKILL（含它自己 fork 的孙进程，不只是直接子进程），另一会话的树不受影响，已自然结束但未清理的命令同样保住 42；POSIX 侧 `commandScopes` 是空实现，已结束命令的孙进程因此仍在这条链之外——那是上面登记的边界，不是本用例断言的回收。两端都另外确认测试进程自身存活（拿错进程组或错 Job 会连自己一起打死），并且先断言被回收的进程在拆除那一刻确实还活着。

去掉 Linux 的 `Pdeathsig` 或 Windows 的 `KILL_ON_JOB_CLOSE` 标志，`TestHostExitReapsCommandProcesses` 在对应的 job 上变红；把提权链的 guard 摘掉（或让 `--launcher-pid` 接不上），`TestElevatedHostExitsWhenLauncherDies` 与 `TestLauncherPIDArmsTheElevatedWatch` 变红；把 `killActive` 里的 `scopes.releaseAll` 去掉，`TestSessionTeardownReapsDetachedCommandTree` 在 windows job 上变红；把 POSIX 的进程组击杀去掉，`TestSessionTeardownKillsTrackedCommandGroup` 报孙进程仍在，把击杀扩到别的会话则报另一会话的树被连带终止（回退注入的 run id 记在 CHANGELOG 对应条目；macOS 本机已实测这三条注入各自变红）。`TestHostExitReapsCommandProcesses` 这两个用例在 macOS 上跳过，跳过本身就是「未闭合」的登记；提权链的用例不跳过，因为它测的是自己的轮询，不依赖平台机制。
