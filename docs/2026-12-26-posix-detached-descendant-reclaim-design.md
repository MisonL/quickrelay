# POSIX 会话拆除对脱组后代的回收缺口：诊断与修复设计

状态：设计稿，**未实施**（本轮只交付诊断 + 钉现状用例 + 本文件，不改 host 行为）。日期：2026-12-26。关联 item 225 task C。口径落点在 [`known-limitations.md`](known-limitations.md) 的「持久 shell 的后台任务输出归属」第二层与「强杀与崩溃路径的进程回收」两节；本文件就是 `known-limitations.md:71` 那句「要闭合孙进程需要 `PR_SET_CHILD_SUBREAPER` 加递归回收或 cgroup，属后续设计决定，本文不承诺」所指的后续设计，展开到可实施与可验证。

## 1 结论摘要

两条互相独立的漏，都在本机 macOS（Darwin 25.6.0 / amd64 / go1.27.5）实测成立：

1. **一条仍在跑的受跟踪命令，它离开了进程组的后代收不到。** `killProcessTree` 只对 `Getpgid(cmd pid)` 拿到的那个组号发 SIGKILL；命令自己 `fork` 出一个 `setsid`（或改自己进程组）的孙进程后，那个孙进程已经不在这个组里，一发组信号与它无关。实测：会话拆除后该孙进程仍活着，直到自己 60 秒寿命跑满（断言窗口 20 秒内一直活着），同组的兄弟孙进程则被杀掉了。
2. **一条已经自己结束的命令，它的同组遗留根本没被点名。** 命令结束时 `runFresh` 的 `defer s.clearActive(cmd)` 把它摘出 `s.procs`，`clearActive` 顺手 `s.scopes.detach(cmd)` 把「后续回收」交给会话保留——这个保留在 Windows 上是一把 Job 句柄，在 POSIX 上是**空实现**（`shellproc_job_posix.go`），所以会话拆除时无物可杀。实测：注入「detach 时记下组号、releaseAll 时补一刀 `kill(-gid)`」能把这一类转绿，说明缺的只是记录，不是机制。

对照成立的两件事，用来排除「击杀压根没跑」这种误读：同组孙进程确实随拆除死亡（对照组），且 `kill(-pgid)` 系统调用本身返回成功——它**打到了那个组，只是组里没有那个逃逸进程**。

协议面完全静默：没有任何一层会因为「杀漏了」而报错或拒绝（第 4 节 Q3）。数据面今天不受影响，但受一个不变量保护，修复必须继续守住它（第 4 节 Q2、第 7 节）。

## 2 现场与锚点（HEAD `956fb50`，行号本轮实取）

| 机制 | 位置 | 事实 |
| --- | --- | --- |
| 组击杀本体 | `internal/host/shellproc_posix.go:159-168` | `:164` `syscall.Getpgid(pid)` → `:165` `syscall.Kill(-pgid, SIGKILL)`（错误丢弃）→ `:167` `cmd.Process.Kill()` 兜底；只杀不回收（item 209 的唯一 Wait 契约，见 `:134-141` 注释） |
| 注释已登记的边界 | `shellproc_posix.go:143-152` | 按裸 pid 组杀有 PID 复用误杀窗口；Windows 在 item 225 条目 3 改用 Job 句柄闭合，「POSIX has no job object to do that with」 |
| 命令的进程形状 | `shellproc_posix.go:102-107`（fresh）、`:57-60`（持久 shell） | `cmd.SysProcAttr = shellProcAttr()`；Linux `shellproc_attr_linux.go:25` = `{Setpgid:true, Pdeathsig:SIGKILL}`，macOS `shellproc_attr_other_unix.go:13` = `{Setpgid:true}` |
| 不设 Cancel/WaitDelay | `rg -n "WaitDelay\|\.Cancel\b" internal/host/*.go`（非测试文件）零命中 | 有界回收靠自制的 `reapCommand`，不靠 `os/exec` |
| 有界回收 | `internal/host/sshd.go:641-644`（`shellReapTimeout = 2 * time.Second`）、`:701`（`reapCommand`） | 命令卡住或管道不 EOF 时拆除不吊死 |
| 跟踪与摘除 | `sshd.go:509-521`（`trackActive`）、`:523-534`（`clearActive`，`:533` `s.scopes.detach(cmd)`） | `s.dead` 时 `trackActive` 当场杀；摘除后靠 `scopes` |
| 拆除 | `sshd.go:539-561`（`killActive`，`:549` 逐条 `killProcessTree`，`:560` `s.scopes.releaseAll()`）；POSIX 空实现在 `shellproc_job_posix.go:17-21`（`detach`、`releaseAll` 均为空函数体） | POSIX 侧 releaseAll 不做任何事 |
| 拆除的两个调用点 | `sshd.go:377-385`（`sshConn.Wait()` 后、`runCtx.Done()` 后）、`:357-363`（runCtx 到点即 `sshConn.Close()`）；POSIX 无控制台钩子（`consolectrl_posix.go:8-10` 空实现） | **每条 killActive 都蕴含 SSH 连接在死**，这一点决定 Q2 的答案 |
| fresh 命令收尾顺序 | `sshd.go:1097-1186`：`:1099`/`:1104` `StdoutPipe`/`StderrPipe`，`:1129` `trackActive`，`:1130` `defer clearActive`，`:1171-1177` 两个 pump `wg.Wait()` **在** `:1182` `cmd.Wait()` 之前，`:1184` 才编码 `Done` | Done 帧在两条 pump 都退出之后才发 |
| 既有用例（对照） | `internal/host/sshd_scopes_posix_test.go:93` `TestSessionTeardownKillsTrackedCommandGroup`（同组孙进程被杀 + 跨会话不越界）、`shellproc_reap_test.go:146/:179/:254`、`shellproc_orphan_test.go:85`（host 被杀路径，macOS 直接 SKIP） | 缺的正是「脱组的后代」与「已结束命令的遗留」两类 |
| 既有测试夹具（复用） | `proc_unix_test.go:8` `processGone`、`:16` `killTestProcessGroup`；`shellproc_orphan_test.go:59` `probeLifetimeSeconds`、`:243` `waitMarkerPID`；`sshd_scopes_posix_test.go:42` `scopesKillBound`、`:78` `waitGoneAtTeardown` | 新用例不另造一套等价夹具 |

## 3 钉住现状的用例（本轮交付，产品码未动）

`internal/host/shellproc_detach_posix_test.go`（`//go:build !windows`），两条：

- `TestSessionTeardownLeaksDescendantThatLeftTheGroup`：同一条 `freshExecCmd` + `startCommand` + `trackActive` 的命令里造两个孙进程——一个普通后台 `sleep`（留在组内），一个由探针子进程用 `syscall.SysProcAttr{Setsid:true}` 起的 `sleep`（脱离组与会话）。走 `svc.killActive()` 拆除后：组内那个必须消失（对照），脱组那个必须在 3 秒窗口内一直活着（现状）。
- `TestSessionTeardownLeaksLeftoverOfFinishedCommand`：一条命令自己 `exit 0`、留下同组后台 `sleep`，按 `runFresh` 的顺序 `cmd.Wait()` → `clearActive`，随后同一 service 里仍有一条在跑的受跟踪命令作对照；拆除后对照组消失、遗留存活。

判据不看进程名，也不只看 `kill(pid,0)`：

1. `syscall.Getpgid` 三点比较——命令组、脱组者的组、以及「脱组者就是自己的组长」（`getpgid(d) == d`）；脱组没发生就直接失败，避免把「击杀被跳过」误读成「逃逸成功」。
2. 存活判据是**有界窗口内持续存活**（`assertDescendantState`），不是拆除后一次性取样。原因实测过：SIGKILL 送达与父进程回收之间有一段僵尸期，`kill(pid,0)` 仍返回成功；只看一眼会把「已经杀到但还没被收」读成「漏杀」，也会让补了回收的实现继续读绿。
3. `ps -o pid,ppid,pgid,stat,command` 记进测试日志做人类可读证据（`stat` 的 `s` 位即会话组长；本轮记录里脱组进程显示为 `SNs` 且 `PPID` 变成 1）。会话号列没进断言：macOS 与 Linux 的 `ps` 对这一列拼写不同，而组长位加 `Setsid` 构造已足够定性。

**为什么脱组手段不是外部 `setsid`**：macOS 不带 `setsid(1)`（本机 `command -v setsid` 为空），非交互 zsh 拒绝 monitor 模式（实测 `zsh:set:3: can't change option: -m`；`/bin/sh` 即 bash 3.2 允许，但 `$SHELL` 在本机是 zsh，`shellPath()` 会选它）。所以探针按本包既有形态自重入测试二进制（同 `shellproc_orphan_test.go` 的子测试进程模式），由 Go 的 `SysProcAttr{Setsid:true}` 造脱组，两端同一构造。

**注入缝**：`posixReclaimsDetachedDescendants`（当前 `false`）。翻成 `true` 后两条用例改断言「回收」；补了脱组回收却不翻常量，用例就红并在消息里点名该常量与要迁移的文档段落。矩阵是本机实跑（每格一次，`-race -count=1`）：

| 临时注入（跑完即回退，未提交） | 常量 false（钉现状） | 常量 true（要回收） |
| --- | --- | --- |
| 无（出厂代码） | 两条 PASS | 两条 FAIL：拆除后 20s 仍活着 |
| A：`killProcessTree` 先快照后代树、再逐组补杀 | 用例 1 FAIL（点名翻常量），用例 2 PASS | 用例 1 PASS，用例 2 FAIL |
| B：POSIX `commandScopes.detach` 记组号、`releaseAll` 补 `kill(-gid)` | 用例 1 PASS，用例 2 FAIL（点名翻常量） | 用例 1 FAIL，用例 2 PASS |
| 回退：删掉 `killProcessTree` 的 `kill(-pgid, SIGKILL)` | 用例 1 的**对照组** FAIL（20.92s，留在组内的那个 20s 后仍在跑：`the descendant that stayed in the command's process group is still running 20s after killActive`）——对照断言本身可被证伪；用例 2 PASS（3.36s，它钉的那类遗留本来就不经过组击杀，能对它告警的是缝常量那一层） | 未另跑（「要回收」侧已由上面两行覆盖）；同次注入下既有 POSIX 用例 `TestSessionTeardownKillsTrackedCommandGroup` 一并 FAIL（21.83s，`sshd_scopes_posix_test.go` 报 `the grandchild inside that command's process group is still running 20s after killActive`），`docs/known-limitations.md` 里那格「预期报孙进程仍在，但没有留取证记录」由此补上本机红证 |

这张表就是本任务要的「先红后绿」双向证据：出厂代码下「要回收」断言必红（漏是真的），而任一真修复都会让「钉现状」断言必红（钉子是活的）；同时 A 与 B 各自只关掉一格，说明第 5 节的两层是两回事；第四行的回退注入则从反方向钉住用例 1 的对照组（不是「永远读绿」的死断言）。四组注入都跑完即回退，回退后产品文件按 sha256 核对与 `956fb50` 逐字节相同，`git status --porcelain` 只剩本用例文件与设计稿。

## 4 任务四问

**Q1 怎么复现？停止会话后真的漏？**
复现（本机命令，不需要 relay/agent 真链路）：`go test ./internal/host -race -count=1 -run TestSessionTeardownLeaks -v`。常量置 `true` 时的失败原文即漏的证据：`the descendant that left the process group is still running 20s after killActive` 与 `the leftover of a command that finished before teardown is still running 20s after killActive`；常量 `false` 时测试日志的 `ps` 表给出拆除前后对照（拆除前 3 个 pid 齐全、脱组者 `PGID` 不等于命令组；拆除后只剩脱组者，`PPID 1`、`STAT SNs`）。结论：**真漏，且残留寿命等于该进程自身寿命，不受会话 TTL 约束**（`known-limitations.md:71` 那句在会话拆除这条路径上也成立，不只是 host 被杀路径）。人肉复核同一条命令只需读用例日志里的两张 `ps` 表（拆除前后各一张）：`PGID` 列给出脱组事实，拆除后那张里脱组者 `PPID` 变 1、`STAT` 带 `s`（会话组长），同组兄弟已消失。Linux 上也可以不经过测试直接看同一现象（本机没有 Linux，这条**未实测**）：`$SHELL -c 'setsid sleep 600 & sleep 600 & wait'` 起一条命令，记下它的 pid 与两个后代，按 `kill -<-pid>` 模拟组击杀，再用 `ps -o pid,ppid,pgid,sess,stat` 看两个后代的存活差异。

**Q2 数据读写到哪一步、被谁掐断？**
链路是：`runFresh` 把命令的 stdout/stderr 交给两条 `startLinePump`（`sshd.go:1135-1173`），泵的结束条件是**管道 EOF** 或 `readDone`；`wg.Wait()`（`:1177`）在 `cmd.Wait()`（`:1182`）之前，而 `Done` 帧在 `:1184` 才编码。所以「读」被谁掐断有两种，实测分开：

- `readDone` 已关闭（通道死亡）：killActive 后 **1ms** `runFresh` 返回，脱组残留仍活着也无影响。
- `readDone` 未关闭：killActive 后 **3 秒仍未返回**，把残留 `kill` 掉才立刻解除（实测 elapsed 3.004s）。也就是说，一个继承了命令输出管道且脱离进程组的后代，会把 `Done` 帧、`defer clearActive`、`defer releaseCP()` 一路拖到它自己退出为止。

产品里目前是安全的：`killActive` 只有 `sshd.go:380`（`sshConn.Wait()` 之后）和 `sshd.go:384`（`runCtx.Done()` 之后）两个调用点，而 `:357-363` 在 runCtx 到点时主动 `sshConn.Close()`；POSIX 没有第三条（`consolectrl_posix.go` 是空实现）。通道一死，读端就拿到错误、泵退出。**这条「先关连接、再杀进程」的次序是修复方案必须继续守住的不变量**：任何新增的、不伴随连接死亡的拆除路径（例如将来 POSIX 也装控制台钩子，或给 `killProcessTree` 加补杀步骤后又加一条独立触发点），都会把 Q2 的第二种形态变成用户可见的命令挂住。

**Q3 协议在哪一层被拒？**
没有一层拒。`kill(-pgid)` 对被杀的组返回成功（注入 B 的调试输出实测 `kill(-28941) err=<nil>`），逃逸进程不在组里不构成任何错误；`shellproc_posix.go:165` 本来就 `_ =` 丢弃返回值，`killActive` 没有「还剩几个没死」的概念，host 侧不打日志，agent 侧收到的是正常的 `done:true exit:-1`（信号死亡，item 209 口径），relay 按会话关闭清扫记 `unknown`（见 `docs/audit.md` 与 `known-limitations.md:61` 的审计口径）。所以缺口的性质是**不可观测**，不是「被拒」；这也决定了第 6 节方案 E 值得单独做——让敞口至少可见。

**Q4 有没有「救回」的写路径，还是只有停/杀？**
只有停/杀：`killProcessTree`（组信号 + 直接 Kill）、`killActive`（遍历 `s.procs` 逐条杀）、`commandScopes.releaseAll`（POSIX 空实现 / Windows 终止 Job）。没有任何收养、重挂或「把已逃逸进程重新纳入某会话」的路径：POSIX 没有 `PR_SET_CHILD_SUBREAPER` 的调用点（`rg -n SUBREAPER internal/` 零命中），也没有 cgroup 归属操作。任务书里那句「`--prune` 不自动跑？」在本仓库范围内没有对应对象：全仓 `prune` 只命中 relay 的限速桶回收（`internal/relay/limits.go:106-108` `Limiter.Prune`、`internal/relay/store.go:323/:392` 调用），与进程回收无关，也没有任何自动跑的清理任务会把残留进程收走。

## 5 根因分层（三条正交）

1. **命名范围**：`kill(-pgid)` 的可达集合就是那个组，成员可以合法地在运行时离开组（`setsid(2)`、`setpgid(2)`）。这是 POSIX 的语义，不是实现 bug；任何「按组杀」的方案都到不了它。
2. **记录时机**：命令结束即 `clearActive` 摘跟踪，POSIX 又没有可在命令死后仍然持有其回收范围的句柄（`commandScopes` 空实现），于是「这条命令曾经拥有哪些进程」这个信息在拆除时已经不在。注入 B 实测补上记录就闭合，说明这一层的成本极低。
3. **平台机制**：Linux 的 `Pdeathsig` 只点名创建的那一个进程、不被后代继承（`shellproc_attr_linux.go:21-23` 注释，`known-limitations.md:71`），macOS 连这一项都没有（`known-limitations.md:73`）。所以层 1 的兜底在 Linux 上只覆盖 host 死亡路径，且不覆盖孙进程。

层 1 与层 2 的这条分界也解释了第 3 节矩阵里那一格看似反常的结果：注入 B 之后用例 1 仍然 PASS（漏还在）。B 的补杀同样是**按组号**杀（`releaseAll` 里是 `kill(-gid)`），而逃逸者的当前组号不等于任何被记录过的组号，补刀自然点不到它；能点到它的是注入 A——它按父子树遍历、对每个后代取它**当时**所在的组再杀。所以「记不记录」和「按什么命名去杀」是两层，不能一次修完。

## 6 候选方案

代价/风险按「本项目现有形态」评：免安装单文件、host 不装服务、不起常驻助手（`AGENTS.md` 项目反目标与 `known-limitations.md:73` 的取舍），Windows amd64 为首要目标平台。

### A. Linux cgroup v2：每命令一个子 cgroup，拆除写 `cgroup.kill`
做法：host 启动时确定一棵可写子树（自身所在 `cgroup` 下或 systemd 委派的 slice），每条命令建 `<session>/<seq>` 目录，命令 `Start` 后立刻把其 pid 写进 `cgroup.procs`；拆除（`killActive` / `releaseAll`）对该目录写 `cgroup.kill=1`。
覆盖：层 1 **和** 层 2 —— cgroup 归属不因 `setsid`/`setpgid` 改变，`cgroup.kill` 终止该 cgroup 里的全部进程，包括已结束命令留下的、包括自己换过组或会话的；这是 POSIX 侧唯一接近 Windows Job Object 语义的东西。若再把子树建在 host 自己的 cgroup 下并保证 host 退出时清扫陈旧子目录，host 被强杀后的残留也能由下一次启动回收。
代价与风险：需要写权限——容器里 `--cgroupns=private` 且未委派子树时写不进，rootless 依赖 `systemd --user` 委派，混合 v1 层级时根本没有可写 v2 目录；`cgroup.kill` 需要内核 ≥ 5.18，更早只能遍历 `cgroup.procs` 逐个杀（又回到 pid 竞态）；建目录失败必须**优雅退回今天的行为并打日志**，绝不能让命令启动失败（那是把可用性换回收）；macOS 完全没有这一层，Windows 已有 Job 不需要。平台差异：Linux only。
可实施性我没有在真 Linux 机上验（本机只有 macOS），列作实施第一步要在 81.x 之外的测试机上先验的前置项——见第 9 节。

### B. POSIX 版 `commandScopes`：命令启动时记下组号，`releaseAll` 时补组杀
做法：`detach(cmd)` 把 `cmd.Process.Pid` 当组号存进 `scopes`（`Setpgid` 使 `pgid == pid`，见 `shellproc_attr_linux.go:25` / `shellproc_attr_other_unix.go:13`，所以不需要在命令死后调 `Getpgid`——那时它已不可查）；`releaseAll` 逐个 `kill(-gid, SIGKILL)`。语义与 Windows 的「命令结束把 Job 交给会话、拆除统一终止」完全对齐，`sshd.go` 不用改一行。
覆盖：层 2 全关（注入 B 实测用例 2 转绿）；层 1 不关（实测用例 1 在 B 之下仍漏）。
代价与风险：改动最小、纯用户态、跨 Linux/macOS 一致；**代价是它把「会话结束后同组遗留」从"活着"改成"被杀"**，这正是 `known-limitations.md:27` 说的「后台任务只在本次会话内可靠存活」在 POSIX 上从不成立的那一半——补齐后两端口径统一，但要先确认没有用户依赖 POSIX 上「`--fresh` 后台任务活过会话」的实际用法（需拍板，第 9 节）。第二个风险是组号复用误杀：这正是 `shellproc_posix.go:143-152` 为裸 pid 记过的那条边界。Linux 上可用 `/proc/<pid>/stat` 的启动时刻做身份核对；macOS 没有 `/proc`，只能靠「记录后尽快使用 + 只杀本会话新建的组」把窗口压小，或改用带 `KILL_ON_EXIT` 语义的机制（不存在）——这一点必须在实施时写进注释与文档，别把它说成已闭合。
平台差异：Linux/macOS 同实现；Windows 不动。

### C. 拆除时遍历进程树补杀
做法：`killProcessTree` 在组杀之前先快照 `cmd` 的整棵后代（Linux 走 `/proc`，macOS 走 `sysctl KERN_PROC` 或 `ps -axo pid=,ppid=`），杀完原组后再逐个后代的**当前**组补一刀。
覆盖：层 1 的**大部分**——注入 A（用 `ps` 快照）实测把用例 1 转绿。
代价与风险：快照与击杀之间新 fork 的仍漏；后代若已改组，按 `ppid` 关系归属在父进程死后就断了（变 `PPID 1`）；pid 复用会把无关进程当成后代，与 `known-limitations.md:69` 采纳 Job 句柄时给出的理由直接冲突；macOS/Linux 要两套枚举实现；`ps` 外呼在共享机器上还要有界超时（`AGENTS.md` §6）。结论：**可以当尽力兜底，不能当正确性手段**，本文不推荐把它写成闭合。
平台差异：两端都要写，效果都不 sound。

### D. 收养或监督：`PR_SET_CHILD_SUBREAPER` / 一个常驻看门狗
做法：host（或一个 reaper 线程）设 subreaper，脱组后代在父进程死亡时被收养到它名下，从而可见、可等、可杀；或另起一个看门狗进程代管击杀。
覆盖：层 1 只在「其父已死」之后成立——一个仍被活着的前台命令养着的脱组进程不会被收养，所以它需要和第 3 节记录配合才完整；macOS **没有** subreaper，孤儿直接落到 launchd，这一条在 macOS 上根本无从实施。看门狗形态与 `known-limitations.md:73` 已经写明的取舍冲突（多养一个常驻进程 vs 免安装单文件、进程退出零残留），并且看门狗自己也要有人回收它。
代价与风险：新增生命周期、崩溃恢复、与 item 209 唯一 Wait 契约的相互作用（多一个 Wait 方就会把状态读脏）。
平台差异：Linux 可做一半，macOS 不可做。**不推荐**。

### E. 可见化（与 A/B/C 任一并用，不是替代）
做法：拆除结束时统计「仍在的其他进程组里的后代」数量，落一条 host 日志（带会话指纹，不带命令原文，按项目硬约束），并按需加一个审计事件类型；`docs/known-limitations.md` 的口径从「未闭合」升级为「未闭合，但会话拆除时会报告残留条数」。
覆盖：不闭合物理漏，关掉 Q3 的不可观测性。代价：多一次进程枚举（要有界），以及审计事件要 relay/console 两侧同步（见 `docs/audit.md` 的枚举收口，`status` 白名单那条同型）。风险低，且与既有「登记而非掩盖」的风格一致。

## 7 推荐与分期

- **第一期（小、两端一致、先做）**：B + E。B 关掉层 2，让 POSIX 与 Windows 在「会话结束即终止本会话命令的遗留」这句口径上真正对齐；E 把剩下的敞口变成可见数字。B 落地时把第 3 节的两条用例改写成「回收」断言（翻 `posixReclaimsDetachedDescendants`），并把 `known-limitations.md:27` 第二层与 `:84` 末句里「POSIX 上已结束命令的遗留出得去会话」改写为已闭合。
- **第二期（Linux）**：A。只有 cgroup 能真正把层 1 变成内核保证；权限或内核不满足时退回第一期行为，并由 E 记录「本平台/本部署未闭合」。
- **不做**：C 作为正确性手段（理由见其风险段，且与本仓库已采纳的「别按裸 pid 回收」结论冲突）；D 的常驻看门狗（形态冲突，macOS 也拿不到收养）。macOS 的脱组类残留维持「登记 + 可见化 + 用例钉住」，不承诺闭合。
- **两条必须守住的不变量**（实施 PR 里要有断言，不只是注释）：其一 item 209 的唯一 Wait——补杀只杀不回收，`reapCommand`/`runFresh` 仍是唯一 Wait 方；其二第 4 节 Q2 的次序——击杀只在连接已死时发生，新增触发点必须同时保证 `readDone` 会关闭，否则 Done 帧会被残留拖住。

## 8 验证方案

**darwin（本机即可）**：`go test ./internal/host -race -count=1 -run 'TestSessionTeardownLeaks|TestSessionTeardownKillsTrackedCommandGroup' -v`；判据是第 3 节矩阵的「无注入」一行（两条 PASS + `ps` 证据）与常量翻转后的 FAIL 原文。macOS 上 B 落地后用例 2 必须转绿且用例 1 仍 PASS（层 1 未闭合），A/D 在 macOS 上不适用。E 落地时加一条用例断言「拆除日志里的残留条数等于实际残留」，并把 `logProcessTable` 那套 `ps` 快照变成断言依据之一。

**linux（CI + 一台真机）**：
1. 同一组用例在 ubuntu 上跑（CI `check` job，Go 1.26.x），这是层 1/层 2 在 Linux 的对照证据——本轮**没有** Linux 真机记录，Linux 侧目前只有源码契约。
2. A 的前置探测用例：`/sys/fs/cgroup` 的 fstype 是否 `cgroup2fs`、`cgroup.procs` 是否可写、内核是否 ≥ 5.18（`uname -r`）；三条都不满足时必须走退回分支并留下 E 的日志，命令本身照常成功（这条要有用例：把可写性注入为失败，断言命令不因此失败、日志里有一条未闭合提示）。
3. 容器矩阵：非特权 + `--cgroupns=private`、只读 `/sys/fs/cgroup`、v1/v2 混合三种，逐一确认「命令能跑、残留被报告、无启动失败」。
4. A 的红→绿判据：`setsid` 后代随 `cgroup.kill` 死亡（第 3 节两条用例翻常量全绿）；把写 `cgroup.kill` 的路径 stub 成失败，用例回到「钉现状」形态并给出退回日志——这一格用注入缝做，不改产品语义。
5. 全量回归：`go test ./internal/host -race -count=1`、`go test ./... -count=1`，外加 Windows 的 `TestSessionTeardownReapsDetachedCommandTree`、`TestKillProcessTreeReapsOneCommandTreeOnly` 必须在 windows job 保持绿（B/A 都不该动 Windows 路径）。

## 9 未覆盖与需拍板

- 本机只有 macOS：Linux 上 `SysProcAttr{Setsid:true}` 造脱组、cgroup 可行性、`/proc` 身份核对**都没有真机记录**，本轮 Linux 侧结论只到源码契约与 CI 可跑的用例形状为止（CI 的 ubuntu 结果属于实施阶段）。
- 本轮只测「host 存活、会话拆除」这一条路径。host 被强杀 / 崩溃路径的孙进程残留是 `TestHostExitReapsCommandProcesses` 在 Linux 上的题（macOS 该用例 SKIP），两者不要混成一句；持久 shell（`startPersistentShell`）里的脱组后代变体没有单独用例，机制与 fresh 变体同一（组边界），只在 `known-limitations.md:27` 的输出归属段登记。
- 提权 sudo 链上命令进程的去向不在本轮范围（`known-limitations.md:75-81` 已有自己的登记与用例）。
- pid / 组号复用窗口的宽度没有量化（本机负载很高，测量本身会失真，同 `known-limitations.md:69` 对同类窗口的处理口径：只做机制陈述，不编数字）。
- **需拍板 1**：B 会把「`--fresh` 后台任务活过会话」在 POSIX 上从事实行为改成不被保证。要不要改这条对外口径，请定；不改的话 B 只做「记录 + 日志可见」（E），层 2 维持现状。
- **需拍板 2**：A 是否接受「写 cgroup 失败就退回不闭合」这种部署相关的不一致行为；还是要求 host 启动时直接判定并明示「本部署无进程回收保证」。
- **需拍板 3**：E 的残留计数要不要进 `audit.jsonl`（要动事件枚举与 console 白名单收口，跨 relay 与 console）还是只进 host 日志。
