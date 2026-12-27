# QuickRelay 构建、CI 与发布

本文收录 README「部署与构建」下沉的完整口径：本地验证命令与 CI 明细、发布构建与产物校验、发布工作流、Docker 下载目录挂载。

## 本地验证与 CI

```sh
go build ./...
go test ./...
go test ./... -race
gofmt -l .
```

`gofmt -l .` 必须为空输出。`go test ./... -race` 覆盖并发会话、令牌重放、审计两阶段与整链回归。CI（`.github/workflows/ci.yml`）在 push 与 pull_request 上跑 `go build ./...`、`go vet ./...`、`gofmt -l .`、`go test ./... -race -count=1` 与 `govulncheck ./...`，还会安装 build.sh 同款固定版本（v1.4.0）的 goversioninfo、用隔离的 `OUT=dist` 跑一次真实 `./build.sh`（含 manifest、版本资源、全字段属性校验与属性清单生成，资源生成坏掉在 CI 就红而不是等到 tag 发布才暴露），并在 `windows-latest` 上跑 `go vet ./...`、`go build ./...`、`go test ./... -race -count=1`（其中 `TestWindowsDisconnectKillsProcessTree` 用真实 PowerShell 子进程与 `OpenProcess`/`GetExitCodeProcess` 断言断线后进程树被任务杀干净），发布工作流的测试步骤同样带 `-race`；两个工作流都用 `check-latest` 取 Go 1.26 的最新补丁版本，标准库漏洞同样由 govulncheck 把关。直接依赖保持在无已知可达漏洞的版本上；升级后以 `govulncheck ./...` 无代码可达项为准。

## 发布构建与产物校验

```sh
# 发布构建：把部署 URL 烧进 host，文件带部署标记，并校验 UAC manifest
./build.sh --server-url https://relay.example.com --deploytag v0.1.0
./dist/host_darwin_amd64-v0.1.0 --print-server   # 回显生效的服务端地址（未被 --server/环境变量覆盖时即烧录值）
```

`build.sh` 交叉编译五个平台（Windows amd64、macOS arm64/amd64、Linux amd64/arm64）的 host 与 agent、Linux amd64 的 server，写入 `dist/` 并生成 `SHA256SUMS` 与属性清单 `ARTIFACT_PROPERTIES.json`（见下文「Windows 产物版本属性」）；构建使用 `-trimpath`、固定依赖与无 cgo，可复现。manifest 校验由 `build/check_manifest.py` 解析 PE 资源目录里的 `RT_MANIFEST` 资源并按 XML 校对：`requestedExecutionLevel` 必须位于 `assembly（asm.v1）/trustInfo/security/requestedPrivileges`（asm.v3 命名空间）的完整层级上（只比本地名或平铺路径不算数），且必须是 `level="requireAdministrator" uiAccess="false"`，manifest 里不得出现 `asInvoker`/`highestAvailable`（只做子串扫描不可靠：二进制里任何一处 `requireAdministrator` 字样都会让它误过，也看不出它是否在 `requestedExecutionLevel` 元素里）。版本资源由 `build/check_version.py` 解析 `RT_VERSION` 资源里的 `VS_VERSION_INFO`：根节点须带合法的 52 字节 `VS_FIXEDFILEINFO`（signature 0xFEEF04BD、结构版本 0x00010000），`StringFileInfo` 必须是根的直接子节点，每张 StringTable 的 key 须是 8 位十六进制的语言/代码页，字段名大小写不敏感且同表不得重复，每张合法 StringTable 都必须自身完整包含 `FileVersion` 与 `ProductVersion` 且值等于 `RAW_VERSION`（多语言资源每语言一张完整表，同名跨表不算重复；把两字段拆到不同表仍拒绝；`VarFileInfo` 子树不参与匹配；整文件搜 UTF-16LE 版本串不可靠：其它资源或字符串常量里的 decoy 副本也会命中）。两份校验共用 `build/pe_resources.py` 的 PE 资源遍历：目录限 type/name/language 三级深度、同一目录只能被引用一次（拒绝自环与共享子图）、偏移与条目计数必须落在 `.rsrc` 区内，畸形直接报错而非递归溢出或指数遍历。`OUT` 环境变量可覆盖输出目录（默认 `dist`），解析真实路径后必须位于仓库内，且不能是空值、`/`、`$HOME`、仓库根、`.git` 或指向仓库外的软链；路径已存在时必须是目录：指向普通文件时（名字在白名单里也一样，例如仓库里放着一个未跟踪的 `dist` 文件）报「`OUT 已存在但不是目录`」退出，不会先删掉它再建同名目录；那句建议只让人改 `OUT` 的指向（`请把 OUT 改指向一个目录；这个文件里有什么脚本没有读过，删不删请自己确认`），脚本不劝人删一个自己没读过的文件；确认是目录之后才只接受专用产物目录名（`dist*`/`out*`/`artifacts*`/`release*`）且其中不含 git 跟踪的文件，否则（如 `OUT=cmd`、`OUT=build`、`OUT=internal`）在删除任何东西之前直接报错退出。同一工作区的 `build.sh` 并发运行由文件锁串行化：两个 Windows 产物依赖 `cmd/host`、`cmd/agent` 包目录下的固定 syso 名（`go build` 只从包目录拾取 `*.syso`，`-overlay` 无法注入），并发写同一路径会互盖版本资源、任一方的 EXIT trap 又会删掉对方仍需要的 syso；锁文件锚在 `$HOME/.cache/quickrelay-build/`、文件名由 uid 与仓库真实路径摘要构成，因此**同一用户、同一 `HOME` 下**的并发运行争同一把锁，`TMPDIR` 改了也不会各拿一把锁互不排斥（不同工作区仍各自独立、互不阻塞；`HOME` 被改写成别的目录时锁也跟着换——锁的稳定性就等于 `HOME` 的稳定性，`HOME` 是 `build.sh` 的硬前置）；`HOME` 未设置、不是绝对路径（相对路径会随调用目录漂移，且配合脚本自身的 `cd` 会落进工作区）、不是已存在的目录、进不去所以解析不出真实路径、解析到文件系统根目录、解析到工作区之内，或锁目录链上任一已存在组件是符号链接、锁目录建不出来、建不出来之后的复核读不到属性、预先存在的锁目录属主不是当前用户、权限带同组或其他用户的可写位、新建出来却比承诺的 0700 更宽、或仍解析到与预期不一致的路径时，报「并发锁锚点不可用」并以非 0 退出，既不退回临时目录、也不在无锁状态下继续构建。**计数口径**：锚点的拒绝原因**按文案计一条**（统一前缀下互不相同的 `<原因>`；同一文案的两个打印点算一条，不分 bash 还是 python），共**十三种**。**判定位置**：其中**六条**由 bash 在脚本第一次调用 `python3` 之前打印——`build.sh` 里 `refuse_anchor` 的六个调用点各自一句：空值、不是绝对路径、不是已存在的目录、进不去所以解析不出真实路径、解析到文件系统根目录、解析到工作区之内。这是**五种判据出六条文案**：「`HOME` 可用」这一条分出「不是已存在的目录」与「无法解析 `HOME` 的真实路径」两句。`HOME` 的真实路径也用 bash（`cd "$HOME" && pwd -P`）取。原因不是防御性洁癖，而是这件事不能问解释器：macOS 上 Apple 命令行工具那份 `/usr/bin/python3` 在启动过程中就会创建 `$HOME/Library/Caches/com.apple.python`（`env HOME=<不存在的目录> /usr/bin/python3 -c 'print(1)'` 之后那个目录真的存在），于是「`HOME` 是不是已存在」会被上一次调用改成「已存在」，「`HOME` 不是已存在的目录」那条拒绝在该平台根本到不了；`HOME` 是相对路径时那棵缓存树还直接落在工作区里。改在 bash 判之后，锚点结论不再取决于 PATH 上第一个 `python3` 是哪一个，Git Bash 上也从「先探 `fcntl` 再判 `HOME`」变成「先判 `HOME`」。文案仍只有一处定义：前缀与后缀导出为 `LOCK_ANCHOR_PREFIX` / `LOCK_ANCHOR_SUFFIX`，bash 的 `refuse_anchor` 与 python 的 `refuse()` 读同一对变量（与 `LOCK_FCTL_MSG` 同一条规矩），由 `TestBuildScriptHomeGuardPrecedesFirstPythonCall` 钉住顺序与单一来源，`TestBuildScriptFailsWhenLockAnchorUnusable` 的每个子用例都在「沙箱默认 PATH」与「强制 `/usr/bin/python3` 优先」两种解释器命中下各跑一遍，并断言被拒的运行没在工作树里留下任何新路径。两支都按运行真正拿到的 PATH（沙箱 stub 目录 + 环境 PATH）回读解析结果，并把命中的那个解释器写进子用例名（名字里不带路径分隔符），完整路径打在用例日志里；**第二支的名字有三种形态，取哪一种按实际命中决定，与机器上装了几个解释器无关**：环境 PATH 上第一个 `python3` 恰好就是 `/usr/bin/python3` 时写 `same <标签>`（判据是 `build_script_test.go` 里的 `filepath.Clean(clt) == sandboxHit`；CI 的 ubuntu runner 属于这一类，本机同时装着 Homebrew 的 python3，把 `PATH` 排成 `/usr/bin` 优先也落进这一类），`/usr/bin/python3` 不存在时写 `absent`（`buildScriptCLTInterpreter` 用 `os.Stat` 看的正是这一个路径），只有两者确实是不同解释器时才写另一个标签。**第三种形态下第二支根本不跑**：`TestBuildScriptFailsWhenLockAnchorUnusable` 的 `variant.forcedCLT` 分支在 `!haveCLT` 时先 `t.Skip("no regular /usr/bin/python3 on this host")`，位置在解释器回读与实际执行之前——这类机器上 8 个 `HOME` 子用例只跑一支，属「一遍都没跑」，不是「跑了两遍但撞同一个解释器」，别把这条 SKIP 读成两种命中已覆盖。**两支命中同一个解释器时，跑两遍不构成两种命中**：两支的名字前缀本就分别是 `sandbox PATH ->` 与 `CLT python3 first -> `，相同的是被命中的解释器，不是名字——这一披露存在的理由正是上一句：「跑了两遍」不等于「覆盖了两种命中」，只有名字里看得出来的那部分才算（对 `a966745f84870d2c9ebc7e74bbf8dd07150890c5` 的复评 T16/T23）。后七条原因留在 `prepare_lock_path` 的 python 里（链与目录本身要用 `lstat`/`realpath` 才看得见）；前四条新增原因都在 `os.makedirs(exist_ok=True)` 之后：`makedirs` 对已存在的目录不会应用 `mode`，所以一个由别处以 0777 建好的 `$HOME/.cache/quickrelay-build` 会带着宽权限被接受，同组用户就能预先放一个锁文件、或把目录换成链接目标，让两次运行争不同 inode 而各自拿到「一把锁」；现在这道目录先 `lstat` 一次核属主（`st_uid` 必须等于 `geteuid()`）与权限位（`0o022` 命中即拒，并给出处置：`chmod 700` 或删掉让脚本重建），新建出来的目录则要求有效权限不宽于 0700（更严可以）。最后那条（`锁目录 … 实际解析到 …，与预期路径不一致`）是链上组件被逐条查过之后再兜一次底，只在「检查与建目录之间被抢着换掉链接」这种竞态下才可能命中，由 `TestBuildScriptRefusesWhenLockDirResolvesElsewhere` 走既有的 `sitecustomize` + `PYTHONPATH` 通道钉住（让内嵌 python 的 `os.path.realpath` 在算锁目录那一次返回别处，断言按锚点拒绝退出、不构建、不落锁文件；把兜底条件改成 `if False:` 该用例红）。这条用例证明的是「分歧一旦出现就被拦」，不是复现了真实的抢占竞态——它制造分歧，不制造时序窗口，端到端的竞态仍未覆盖。它声称的也只有「解析结果与预期路径不一致」——`HOME` 在这一步之前已经 realpath 过，该条件推不出锁已离开 `HOME`；符号链接那条同时给出处置办法（把 `HOME` 指向目标卷上的真实目录，或把这一级换回 `HOME` 下的真实目录）。链上检查只回答「检查那一刻它是不是链接」；加锁与继承 fd 的复核都不再拿整串路径做一次 `os.open`（那种写法只挡得住末级组件），而是各自从 `/` 起把这条链重新走一遍：`acquire_lock_and_reexec` 与证明块都沿 `/` 起逐级 `os.open(part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=fd)` 打开到锁目录，把该目录 fd 一直持到 `flock` 完成，锁文件用 `dir_fd` 相对打开；证明块同样先重走这条链，再对 `dir_fd` 里的锁名做 `lstat`、inode 比对与带 `O_NOFOLLOW` 的探测。于是一次运行里「先查后开」之间被换掉链接的窗口关掉了一半：换成符号链接（无论末段还是链上某一级）都会在打开那一刻失败，报「`build.sh: 无法打开并发锁文件 …（锁目录链上的 <组件> 在加锁时不是可打开的目录（…））；不无锁构建，直接失败`」——这句文案只有一个打印点，即 `acquire_lock_and_reexec` 里接住链式打开失败的那一处；继承 fd 的证明块另有一份同样逐组件走链的副本，它失败时按「继承值未被证明」静默以 1 退出、丢弃 `_QUICKRELAY_BUILD_LOCK_FD` 改走正常加锁路径，所以可见的拒绝仍来自加锁侧。也就是说堵住了「用符号链接把锁搬到 `HOME` 之外」这一条路——注意这是按检查到的条件拒绝，不是「锁必然建在 `HOME` 之内」的保证。锁文件本身被预先放成符号链接时，打开阶段拒绝跟随（有 `O_NOFOLLOW` 就用它，缺失则先 `lstat`、打开后复核 inode），报「`build.sh: 无法打开并发锁文件 …（该路径是符号链接）；不无锁构建，直接失败`」，既不跟随也不动用户放的链接（不删、不改指向）。挡住的是「换成链接」这一类，不是所有搬迁：同一用户（或任何能改写 `$HOME` 内容）的进程把链上某一级换成另一个**真实目录**，仍能让两次运行各拿一把锁；趁旧构建持锁时 `unlink` 锁文件再建一个同名普通文件也一样——`build.sh` 从不删锁文件，下一次运行对新 inode 加锁会成功，而换一把锁对象并不能闭合它（能 unlink 锁文件的进程同样能换掉整个目录）；`HOME` 本身也不是特权位置，`$HOME/.cache` 这一级不受上面的属主与权限复核。这是 `HOME` 锚点的固有边界，逐条登记在 [known-limitations.md](known-limitations.md)「构建锁的 `HOME` 锚点可被同权限进程搬迁」，本文不再把它说成「锁一定建在 `HOME` 之内」，只说「按检查到的条件拒绝」。锁按用户隔离：两个不同用户同时构建同一工作区仍不互斥——系统级共享锁需要特权目录或他人可预先占用的公共目录，故未采用。后起的运行会提示等待，前一个退出（含异常退出）即释放（`flock` 随进程消失，锁文件本身留在锁目录里，可以清空，但清空期间若有构建在跑就失去互斥），且锚点被要求解析到工作区之外，因此不会把锁写进工作区。加锁与继承 fd 的校验共用 `build.sh` 里 `prepare_lock_path` 单点算出的同一个路径，重入时传回的持锁 fd 会先用 inode 比对（锁路径取 `lstat`，不跟随符号链接）与 flock 探测三段校验，探测用的 fd 同样带 `O_NOFOLLOW`，预设环境变量无法绕过串行化：继承 fd 有效而锁路径被换成符号链接这一组合由 `TestBuildScriptRejectsInheritedFdWithSymlinkedLockPath` 钉住；`lstat` 这一步单看换不成 `stat` 也照样被后面的 `O_NOFOLLOW` 探测拦住，端到端区分不出来，所以另有 `TestBuildScriptLockProofUsesLstat` 钉住实现形态。锁块需要 POSIX 环境与带 `fcntl` 的 `python3`；Windows 上 Git Bash 里用到的 Python 没有 `fcntl` 时会在锁块报错退出（退出码 2），不会在无锁状态下继续构建，也不会先把锁目录建出来；该文案在 `build.sh` 里只有一个定义（`LOCK_FCTL_MSG`），打印它的两处 python 块都读同一个变量，第三处 `import fcntl` 在「继承 fd 校验」块里刻意静默——那里非 0 不是拒绝构建而是丢弃预设值、回到正常加锁路径，缺 `fcntl` 的文案由那条路径打印一次。脚本里所有内嵌 python 的中文拒绝文案在**第一次 `python3` 调用之前**就统一 `export PYTHONIOENCODING=utf-8`（Windows 控制台默认 ANSI 代码页时，内嵌 python 打印的那几条拒绝——`fcntl` 不可用那条与锚点拒绝的 python 侧七条——否则会被转义成 `\uXXXX`；锚点的前六条由 bash 的 `printf` 打印，不经过该变量（这里的「那几条」不含加锁侧：受该 export 管辖的内嵌 python 拒绝文案：共 **12 条文案（落 10 个打印位点）**——锚点 7 条（各一个 `refuse(...)` 打印点，该版上在第 271、276、285、288、291、295、301 行）、`fcntl` 不可用 1 条（`LOCK_FCTL_MSG`，打印点第 253、321 行两个），另有加锁侧 4 条共用第 332 行一个 `refuse_open` 打印点（模板算一条，detail 三种各算一条：第 385 行的链上组件不是目录、第 398 与 407 行同一条「该路径是符号链接」、第 422 行的 inode 不一致），本句原先只列前两类共 8 条；第 426 行是等待提示，不算拒绝文案。量纲：「条」按互不相同的文案计（同一文案多处打印算一条），「打印位点」按实际执行打印的位置计——`refuse(...)` 七个调用点 7 处、`LOCK_FCTL_MSG` 的两处 `print` 2 处、`refuse_open` 的模板 `print` 1 处，7+2+1=10；`refuse_open` 的 detail 由调用点传入、不另计位点。以上行号一律取 `a4a850f5de1b02f2722dcc736455273a7f4d1edc` 这一版，脚本未再改动时可用 `sed -n '<n>p' build.sh` 复核））。

## Windows 产物版本属性（IP-Guard 按属性加白的依据）

2026-12-22 主人拍板（item 195 决策 9/10）：不采购代码签名，由主人在溢信 IP-Guard 上按「安装包属性」匹配加白，**哈希不做加白**；匹配规则由主人侧维护，本 PR 交付的口径是我方产物/安装包携带的版本资源属性完整、稳定、可核对（我方核对的即安装包属性中的版本资源字段）。属性白名单是否同时放行服务创建/自启/注册表写入等行为策略**属未覆盖**，待二期原型机实测，见 `docs/phase2-longterm-client.md` §8.3，本文不将其作为已验证结论。因此每个 Windows 产物必须携带完整、稳定、可匹配的版本资源属性，且每版发布的属性可核对、变更可追踪。server 只出 Linux 产物，无 Windows 形态，不涉及属性；若未来新增 Windows server 产物，必须按同一套规范补模板与门禁，不允许出现「有 host/agent、server 裸奔」的不一致。

**属性规范**。host 与 agent 的 Windows 产物都嵌入完整版本资源，模板即规范：`build/versioninfo.json`（host）、`build/versioninfo.agent.json`（agent）。两份模板的 StringFileInfo 必须恰好是下表 12 个字段（多一个、少一个、该空的字段非空，`build/gen_versioninfo.py` 在构建前就报错）：

| 字段 | host | agent | 随版本变化 | IP-Guard 用途 |
| --- | --- | --- | --- | --- |
| ProductName | QuickRelay | QuickRelay | 否 | 长期白名单主匹配 |
| CompanyName | QuickRelay Contributors | QuickRelay Contributors | 否 | 长期白名单辅助匹配 |
| FileDescription | QuickRelay host | QuickRelay agent | 否 | 区分角色 |
| InternalName | quickrelay-host | quickrelay-agent | 否 | 区分角色 |
| OriginalFilename | host_windows_amd64.exe | agent_windows_amd64.exe | 否 | 改名场景兜底匹配 |
| LegalCopyright | MIT License | MIT License | 否 | 辅助特征 |
| Comments | QuickRelay remote operations temporary tunnel host | QuickRelay remote operations temporary tunnel agent | 否 | 用途标注 |
| FileVersion | RAW_VERSION | RAW_VERSION | 是 | 逐版本加白，勿入长期规则 |
| ProductVersion | RAW_VERSION | RAW_VERSION | 是 | 同上 |
| LegalTrademarks / PrivateBuild / SpecialBuild | 空 | 空 | — | 不用于匹配（goversioninfo 会省略空值条目，产物中通常缺席） |

**OriginalFilename 规则**：固定为基础名 `<role>_windows_amd64.exe`，不含版本号、不含 deploytag。发布文件名规则是 `<role>_<goos>_<goarch>[-<deploytag>][.exe]`，后缀只体现在文件名上；属性取基础名，保证跨版本、跨部署标记稳定，用户或下载器重命名后仍可按属性匹配。`FixedFileInfo` 的 FileVersion/ProductVersion 数字与两个版本串同源（`(major, minor, patch, 0)`），数值与字符串不允许各说各话。agent 只嵌版本资源、不嵌 manifest：requireAdministrator 仅 host 需要，agent 保持默认不要求提权；`build.sh` 用 `build/check_manifest.py --no-manifest "$WINDOWS_AGENT"` 断言 agent 产物不含任何 `RT_MANIFEST` 资源，误嵌 manifest（无论提权级别）在构建期直接报错退出。

**匹配建议**。长期规则建议用 `ProductName = QuickRelay` + `CompanyName = QuickRelay Contributors`，再用 `FileDescription`（或 `InternalName`、`OriginalFilename`）区分 host 与 agent——这些字段跨版本不变，升级不需要改规则。需要逐版本放行（比如灰度）时再叠加 `FileVersion`/`ProductVersion`，但这两个字段每版都变，不要把版本值写进长期白名单。除哈希加白外，`SHA256SUMS` 与属性清单仍随每版发布供人工核对，作为属性规则之外的复核手段而非放行条件。

**校验链（两层，缺一不可）**。`build/check_properties.py <exe> <模板> <版本>` 证明「产物 == 模板」：从 `RT_VERSION` 资源读回全部字段，断言恰好一个资源、一张 StringTable（键取模板 VarFileInfo，即 040904B0）、九个必匹配字段逐字等值（字段名大小写不敏感、值大小写敏感、同表不得重复）、三个不用于匹配的字段缺席或为空、未约定字段一律拒绝、`FixedFileInfo` 数字与发布版本一致——字段漂移、缺失、多余或产物被篡改都在这里变红。但产物与模板同源生成，只改坏模板会让两层一起「一致地错」，所以模板本身的规范值钉在 `build_properties_test.go` 的 canonical 表里（`go test` 在 CI 必跑）：**改模板字段值必须同时改这张表和本文表格**，属性字段的任何变更由此强制过代码评审。`build.sh` 在构建后自动调用上述校验（host 另有 manifest 与版本串校验，agent 另有 `--no-manifest` 断言无 `RT_MANIFEST` 资源），CI 的 `OUT=dist ./build.sh` 真实跑到。

**属性清单**。`build/artifact_manifest.py` 在 SHA256SUMS 之后写出 `${OUT}/ARTIFACT_PROPERTIES.json`：每个产物的文件名、字节大小、SHA256 和从**产物本体解析读回**的版本资源全字段（非 PE 或无版本资源如实记 null），release 工作流随 `dist/*` 自动附上。清单必须来自解析产物而非模板回显，「模板对、产物错」时清单会暴露差异，门禁则拦在发布之前。

**每版发布清单**：

1. 按发布工作流出包（tag 或 `workflow_dispatch`），确认 CI 全绿——属性门禁与清单都在 `build.sh` 内自动执行。
2. 下载 Release 附件，核对 `ARTIFACT_PROPERTIES.json` 与 `SHA256SUMS`：Windows 两个产物的九个必匹配字段与上表一致、版本号等于本次发布版本，然后把 IP-Guard 规则的版本值（若逐版本加白）更新为 `FileVersion`/`ProductVersion` 新值。
3. 属性字段（含值）有任何变更：在合并该 PR 时通知主人同步 IP-Guard 匹配规则，未同步前不发版；变更必须同时更新模板、canonical 表与本文，三者不一致 CI 直接红。
4. 可复现构建要求不变（`-trimpath`、无 cgo、锁依赖）：加白走属性而非哈希，但同版本重复构建仍应可复核；产物若被本地手工构建交付，需说明未走 CI 门禁。

## 版本与发布口径

**SemVer 与 0.x 边界**。版本号遵循 SemVer（`MAJOR.MINOR.PATCH`），项目处于 0.x 阶段：`0.y.0` 允许包含不兼容变更，但必须在 CHANGELOG 条目里写明迁移点；`0.y.z` 只用于兼容修复。目前仓库还没有打过任何 tag，也没有已发布的正式版本；面向用户的变更记录在仓库根 [`CHANGELOG.md`](../CHANGELOG.md)，`## [Unreleased]` 累积已合入 main 但尚未发版的条目，不编造版本号或日期。

**版本号的几种形态**：

- git tag 形态是 `vX.Y.Z`（带 `v` 前缀），例如 `v0.2.0`；`version` 是去掉 `v` 的 `X.Y.Z`，即产物属性的 `RAW_VERSION`（`build.sh` 里 `RAW_VERSION="${VERSION#v}"` 这条赋值，`build/check_version.py` 与 `build/artifact_props.py` 都按它校验）。tag 触发发布时 `.github/workflows/release.yml:62-63` 直接把 `GITHUB_REF_NAME` 去前缀得到 `version`，同一串既进 `--version`/`VERSION`，也进 `FileVersion`/`ProductVersion` 版本串和 `build.sh` 里 `LDFLAGS=` 赋值的 `-X github.com/MisonL/quickrelay/internal/host.Version`；直接跑 `build.sh --version v1.2.3` 也会被 `RAW_VERSION="${VERSION#v}"` 归一化，两种入口得到同一份属性与同一份运行期版本号。`build.sh` 里 `VERSION="${VERSION:-0.0.1}"` 的默认值 `0.0.1` 只是没给 `--version` 时的本地占位，不是正式版本。
- `--deploytag`（tag 发布时等于 `vX.Y.Z`）只追加到产物文件名 `dist/<role>_<goos>_<goarch>[-<deploytag>][.exe]` 上，不进入版本资源属性；`OriginalFilename` 固定为基础名 `<role>_windows_amd64.exe`（`build/artifact_props.py:22-23`），规则见上节「Windows 产物版本属性」。
- `workflow_dispatch` 手动验证构建的版本是 `0.0.0-dispatch.<sha7>`、deploytag 为 `dispatch-<sha7>`（未烧录服务端地址时再加 `-noserverurl`，见 `.github/workflows/release.yml:65-69`），**不是正式版本**，不发布 Release；`build/check_version.py` 要求 `FileVersion`/`ProductVersion` 字符串等于 `RAW_VERSION`（对 `VS_FIXEDFILEINFO` 只校验长度/签名/结构版本、不比对版本数字，`build/check_version.py:93-114`；资源树与 StringTable 结构校验见上文「发布构建与产物校验」），`build/check_properties.py` 才要求 `FixedFileInfo` 的 file/product 两组 4 元组数字等于 `parse_version` 解析的前缀 `(major, minor, patch, 0)`（`build/check_properties.py:54-60`、`:103`，`build/artifact_props.py:74-78`），带后缀的 dispatch 版本按前缀解析照样能过门禁。
- 需要预发布时建议用 SemVer 预发布后缀（如 `v0.2.0-rc.1`），GitHub Release 勾选 prerelease，不与 `[X.Y.Z]` 正式节混写；是否采用由主人在发版时决定，本文不预设流程。

**tag 与 CHANGELOG 规范**：

- 发版 tag 必须是带注释的 annotated tag：`git tag -a vX.Y.Z -m "vX.Y.Z"`。已发布的 tag 不移动、不删除；回退已发布内容用新版本或 revert，不改写历史。
- 每个已发布 tag 与 `CHANGELOG.md` 里的 `## [X.Y.Z] - YYYY-MM-DD` 节一一对应：发版时把 `[Unreleased]` 的条目移入新节并补发布日期，版本号与 tag 去前缀后一致，再推 tag 触发 `.github/workflows/release.yml`（tag 路径校验 `QUICKRELAY_SERVER_URL` 非空才构建，发布步骤以 `refs/tags/` 且 `has_server_url == 'true'` 为前提，由 `softprops/action-gh-release@v2` 建 Release 并附 `dist/*`，见 `.github/workflows/release.yml:107-115`）。
- Release 说明按 [`CHANGELOG.md`](../CHANGELOG.md) 条目的面向用户口径写：这版有什么、修了什么、怎么升级、已知问题与回滚方式；`generate_release_notes` 生成的提交列表只是附注，不替代人写的那几段。
- 主人在 2026-12-23 定 QuickRelay **暂不上生产**（阿里云生产部署暂缓，与 `docs/2026-12-15-remote-ops-tunnel-design.md` 第 157 行、`docs/phase2-longterm-client.md` §7.3/§8.3 口径一致）；**发版与打 tag 由主人决定**，代码或文档改动不会自动触发 tag、Release 或生产发布，`workflow_dispatch` 手动构建也不产生正式版本。

**与 `ARTIFACT_PROPERTIES.json` 的衔接**。每版发布按上节「每版发布清单」第 2 步核对 `ARTIFACT_PROPERTIES.json`（`build/artifact_manifest.py` 从产物本体读回）与 `SHA256SUMS`：Windows 两个产物的 `FileVersion`/`ProductVersion` 必须等于本次 `RAW_VERSION`，`OriginalFilename` 固定基础名，其余六个必匹配字段与三个空字段逐项对照上节「Windows 产物版本属性」的属性表（完整 12 字段表在那里，此处不重复）。长期 IP-Guard 规则不写版本号：用跨版本稳定的 `ProductName` + `CompanyName` + `FileDescription`（或 `InternalName`/`OriginalFilename`）区分 host 与 agent；逐版本放行时才叠加当次 `FileVersion`/`ProductVersion`。**哈希不做加白**，属性匹配即放行；`SHA256SUMS` 与属性清单仅作人工核对。

## 发布工作流

发布工作流（`.github/workflows/release.yml`）从仓库变量 `QUICKRELAY_SERVER_URL` 取服务端地址：先去除首尾空白再判空（纯空格/制表符视同未配置），非空值交给 `go run ./cmd/checkurl` 校验——它与 host 拨号用的是同一个解析器（`internal/serverurl` 包 `net/url`），要求 scheme 为 http/https、主机名非空且为 ASCII（国际化域名用 punycode `xn--`）、端口若出现必须是 1–65535 的数字、不允许带用户名密码（`@`）、不含空白/控制字符/格式字符（`Cf`）/反斜杠坏 authority/坏百分号转义、整串不超过 2048 字节（查询串只验百分号转义，不按表单语义拆键值，`?x=a;b` 这类未编码分号照常通过与原样保留），不满足则在构建前直接失败（校验口径与 host 实际能否拨通一致，不会出现「门禁通过、产物连不上」；错误文案只给固定分类，不回显原值片段——如端口位 token、scheme 前缀或 host——避免凭据形状片段进 CI 日志）；tag 触发时该变量为空会让工作流在构建前失败（避免产出启动即退出的 host）；`workflow_dispatch` 手动验证构建允许为空，但产物名会带 `noserverurl` 标记、运行摘要标注「未烧录服务端地址，不可交付」，且 Release 发布步骤以 `has_server_url == 'true'` 为前提，未烧录地址的构建不会发布 Release。构建步骤使用去除空白后的 `server_url` 输出值。

## Docker 自托管与下载目录

Docker 自托管要提供下载页时，把 `build.sh` 生成的 `dist/` 挂到容器的 `/srv/downloads`：容器内的 `QUICKRELAY_DOWNLOADS_DIR=/srv/downloads` 由 `deploy/docker-compose.yml` 设置（`Dockerfile` 本身只设 `QUICKRELAY_DATA_DIR`），宿主机目录由 `QUICKRELAY_HOST_DOWNLOADS_DIR` 指定，`deploy/docker-compose.yml` 默认取仓库根目录的 `../dist`。
