# QuickRelay 实施计划（远程运维临时隧道）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 构建开源的远程运维临时隧道：服务端（relay + Web 控制台）+ 用户机免安装客户端（host）+ 运维 Agent CLI（agent），一次性配对码/远程链接授权、TTL 自动拆除、全程审计。

**Architecture:** 单 Go module，三个 cmd 二进制 + internal 包。接入传输为 WebSocket over TLS（TLS 由边缘终结，服务端只听明文 HTTP/WS）；SSH 作为通道协议跑在 WS 桥接的字节流上（端到端加密）；服务端 Web 控制台（Go html/template，无前端框架）驱动配对批准与远程链接签发。

**Tech Stack:** Go 1.22+，`golang.org/x/crypto/ssh`，`github.com/coder/websocket`，`github.com/pkg/sftp`，`golang.org/x/crypto/argon2`（口令哈希），`github.com/akavel/rsrc` 或 `github.com/josephspurrier/goversioninfo`（Windows manifest/版本信息，仅构建期）。

**Spec:** specs/2026-12-15-remote-ops-tunnel-design.md（随本计划一起复制进新仓库 docs/，实现者两份都读）。

## Global Constraints

- 仓库：`MisonL/quickrelay`（GitHub 公开），MIT License，模块路径 `github.com/MisonL/quickrelay`。
- 通用型：全部配置走命令行 flag + 环境变量；仓库内示例配置为通用模板；真实域名/IP/口令一律不进仓库。
- 反目标（红线）：不加壳、不混淆、不隐藏进程、不写注册表持久化、不装系统服务、不注入；静默自启动禁止。
- 日志红线：任何日志不得出现配对码、令牌、远程链接明文（只记指纹：SHA-256 前 8 字节 hex）。
- 目标平台：Windows amd64（优先）、macOS arm64/amd64、Linux amd64/arm64；无 Win7/32 位。
- Go 工具链：现代稳定版（≥1.22），构建带 `-trimpath`，可复现。
- 每个任务的测试必须可独立运行：`go test ./...` 全绿是每个任务的完成门槛。
- 不合并 PR；评审通过后由协调者合并。

## Review Focus

规格隐含、但任务测试最难覆盖、最会咬到真实使用者的五类输入（每条在所属任务里补了钉住它的测试）：

1. **配对码/令牌重放与竞态**：同一 token 两次 connect、host 与 agent 同时到、批准后 host 断开——期望：单次有效、失败方得到明确错误而非挂死（Task 2/3 测试钉住）。
2. **WS 中途断开**：桥接中任一侧 TCP 抖动——期望：另一侧在 60s 等待窗口内可重连恢复，超窗拆除并通知对端（Task 3 测试钉住）。
3. **PowerShell 输出编码/多行命令**：中文输出、多行脚本、命令内含引号——期望：UTF-8 不乱码、退出码真实、无命令注入到 shell 包装层（Task 7 测试钉住）。
4. **未授权访问控制台动作**：未登录 POST /console/approve、伪造 cookie、目录穿越读下载目录外文件——期望：全部 401/403/404（Task 4/5 测试钉住）。
5. **审计完整性**：命令执行了但上报丢失、日志里出现令牌——期望：审计帧与服务端落盘逐条对账，脱敏测试扫全部日志输出（Task 7/4 测试钉住）。

---

### Task 1: Module 骨架与协议帧定义

**Files:**
- Create: `go.mod`、`LICENSE`（MIT）、`README.md`（占位：项目一句话 + 构建/测试命令）、`docs/`（复制 spec 与本计划进去）、`AGENTS.md`（验证命令：`go build ./...`、`go test ./...`、`gofmt -l .` 必须为空）
- Create: `internal/proto/frame.go`
- Test: `internal/proto/frame_test.go`

**Interfaces:**
- Produces: `proto.Frame` 结构：`Type string`、`Seq uint64`、`JSON json.RawMessage`、`Binary []byte`；`WriteFrame(w io.Writer, f Frame) error`、`ReadFrame(r io.Reader) (Frame, error)`（WS 连接上的帧封装：JSON 控制帧 = 文本帧，二进制数据帧 = 二进制帧）。控制帧类型常量：`FrameHello`("hello")、`FrameRegistered`("registered")、`FrameAgentHello`("agent-hello")、`FrameAgentPubkey`("agent-pubkey")、`FrameReady`("ready")、`FrameCmd`("cmd")、`FrameClose`("close")、`FramePing`("ping")。

- [ ] **Step 1: 写失败测试** — `frame_test.go`：对每类控制帧做 Round-trip（Write→Read 相等）；二进制帧内容逐字节相等；畸形 JSON 文本帧返回明确 error。
- [ ] **Step 2:** `go test ./internal/proto/ -v` 期望 FAIL（包不存在）。
- [ ] **Step 3:** 实现 frame.go（帧 = 直接映射 coder/websocket 的 MessageType：Text→JSON 控制帧、Binary→数据帧；控制帧 JSON 至少含 `type` 字段，缺 `type` 报 error）。
- [ ] **Step 4:** `go test ./internal/proto/ -v` 期望 PASS。
- [ ] **Step 5:** Commit `feat: module scaffold and wire protocol frames`。

### Task 2: 服务端会话管理（内存态、令牌、TTL）

**Files:**
- Create: `internal/relay/store.go`、`internal/relay/token.go`
- Test: `internal/relay/store_test.go`、`internal/relay/token_test.go`

**Interfaces:**
- Consumes: `proto.Frame` 常量（会话状态不用帧，纯服务端状态机）。
- Produces:
  - `type SessionState string`（`pending`/`approved`/`active`/`closed`）
  - `type Session struct { ID string; Code string; Hostname, OS, Arch string; State SessionState; AgentPubkey string; CreatedAt, ApprovedAt time.Time; Deadline time.Time }`
  - `Store`：`NewStore(cfg Config)`；`Register(info HostInfo) *Session`（生成会话 + 6 位配对码，形如 `A4F2-9K`，charset 去易混字符 0O1I）；`Approve(id string) (remoteURL string, err error)`（一次性签发远程链接：`<ExternalURL>/r/<token>`，token 32 字节随机 base64url，TTL 默认 5 分钟、单次使用）；`ConsumeToken(token string) (*Session, error)`（原子删除，重放/过期返回 sentinel error `ErrTokenUsed`/`ErrTokenExpired`）；`AttachAgent(id, pubkey)`、`Close(id, reason)`、`Pending() []*Session`、`Active() []*Session`；所有写操作线程安全（mutex）。
  - `Config{SessionTTL, TokenTTL time.Duration; ExternalURL string}`；TTL 到期由内部 goroutine 自动 `Close(id,"ttl")`。

- [ ] **Step 1: 失败测试** — store_test.go：注册产生 pending 会话与合法配对码格式；Approve 返回 URL 且 token 可 Consume 一次（第二次 Consume 得 ErrTokenUsed）；过期 token 得 ErrTokenExpired；SessionTTL 到期后 Session.State==closed；并发 100 goroutine 注册无竞态（`go test -race`）。
- [ ] **Step 2:** `go test ./internal/relay/ -race -v` 期望 FAIL。
- [ ] **Step 3:** 实现 store.go + token.go（token 存 map + 到期时间；Approve 幂等性：同会话第二次 Approve 返回 error `ErrAlreadyApproved`）。
- [ ] **Step 4:** `go test ./internal/relay/ -race -v` 期望 PASS。
- [ ] **Step 5:** Commit `feat: server session store with one-time tokens and TTL`。

### Task 3: 服务端 WSS 撮合与字节桥接

**Files:**
- Create: `internal/relay/wshandler.go`、`internal/relay/bridge.go`
- Modify: `internal/relay/store.go`（挂接状态回调）
- Test: `internal/relay/wshandler_test.go`

**Interfaces:**
- Consumes: Task 1 `proto` 帧读写；Task 2 `Store`。
- Produces: `NewHandler(st *Store, up Upgrader) http.Handler`——注册两条路由：`GET /ws/host`（host 接入）与 `GET /ws/agent`（agent 接入，query 参数 `token=`）。host 侧握手：收到 `hello` 帧 → `Store.Register` → 回 `registered{code, session_id}`；agent 侧：校验 token（`ConsumeToken`）→ 回 `ready{session_id}` → 给 host 发 `agent-pubkey`。桥接：会话两侧连接后，双向转发二进制帧（SSH 字节流），控制帧 `close`/`ping` 透传。断线：host 断后保留 60s 重连窗口（agent 重连需新 token？否——`Store.IssueReconnect(id)` 签发窗口内一次性重连令牌给 agent 侧逻辑，实现者可简化为：窗口内同 token 可复用一次）；超窗 `Close(id,"host-lost")`。
  - HTTP 处理函数签名用标准 `http.HandlerFunc`，便于 httptest。

- [ ] **Step 1: 失败测试** — 用 httptest + coder/websocket 客户端模拟 host 与 agent：完整走通 hello→registered→approve→agent connect(token)→ready→双向二进制帧 echo→close；重放同一 token 得拒绝帧（close 帧带 reason）；host 断开 → agent 在 60s 窗口内重连成功（测试把窗口缩到 200ms）；Review Focus #2 的对端通知断言（agent 收到 close 帧 reason=host-lost）；同一 IP 连续 10 次无效 token 后被限速（HTTP 429，窗口 1 分钟，测试用注入时钟）。
- [ ] **Step 2:** `go test ./internal/relay/ -race -v` 期望新增测试 FAIL。
- [ ] **Step 3:** 实现 wshandler.go + bridge.go（bridge 用两条 goroutine 对拷 + 每帧 `SetReadDeadline` 心跳 30s）。
- [ ] **Step 4:** `go test ./internal/relay/ -race -v` 期望 PASS。
- [ ] **Step 5:** Commit `feat: server WS matchmaking and byte bridging`。

### Task 4: Web 控制台（登录、待接入、批准、审计）

**Files:**
- Create: `internal/console/handler.go`、`internal/console/auth.go`、`internal/console/templates/*.tmpl`（内嵌 `embed`）
- Test: `internal/console/handler_test.go`

**Interfaces:**
- Consumes: Task 2 `Store`（Pending/Approve/Active/审计查询接口——审计在 Task 7 落地，本任务先定义接口 `AuditReader interface { Sessions() []AuditRecord; Commands(sessionID string) []CmdRecord }`，用内存空实现占位）。
- Produces: `NewMux(st *Store, audit AuditReader, auth AuthConfig) *http.ServeMux`。路由：`GET/POST /login`（管理员口令 = env `ADMIN_PASSWORD` 或 flag `--admin-password`，argon2id 校验；成功签发 HMAC 会话 cookie，密钥启动时随机生成）；`GET /console`（pending + active 会话表）；`POST /console/approve`（form: session id → 页面显示远程链接）；`GET /console/audit`（会话历史 + 命令记录）；全部 `/console*` 走 auth 中间件，未登录 302 → /login。日志输出会话 ID 用指纹而非明文 token（Review Focus #5 的脱敏测试在此钉住：断言 handler 日志流不含 token 明文）。

- [ ] **Step 1: 失败测试** — 未登录访问 /console 302 到 /login；错误口令 401；正确口令后 /console 200 且含 pending 会话行；POST /console/approve 返回的页面含 `<ExternalURL>/r/` 前缀的链接且链接中 token 不出现在任何日志输出；伪造 cookie（错 HMAC）被拒。Review Focus #4 的未授权 approve 断言在此钉住。
- [ ] **Step 2:** `go test ./internal/console/ -v` 期望 FAIL。
- [ ] **Step 3:** 实现（模板三页：login/console/audit；approve 结果内联在 console 页）。
- [ ] **Step 4:** `go test ./internal/console/ -v` 期望 PASS。
- [ ] **Step 5:** Commit `feat: web console with admin auth, approve flow and audit view`。

### Task 5: 下载页与静态二进制分发

**Files:**
- Create: `internal/console/download.go`
- Test: `internal/console/download_test.go`

**Interfaces:**
- Consumes: Task 4 的 mux 与 auth。
- Produces: `GET /console/download`（列出 `--downloads-dir` 下的文件：按平台分组、文件名、大小、SHA-256）；`GET /dl/{file}`（白名单校验文件名 `[A-Za-z0-9._-]+` 且必须存在于清单，路径穿越返回 404——Review Focus #4 在此钉住：`/dl/../etc/passwd` 断言 404；Content-Disposition attachment）。`HEAD /dl/{file}` 支持。

- [ ] **Step 1: 失败测试** — 目录含两个假文件时下载页列出两者与正确 SHA-256；`/dl/<file>` 200 且 body 相等；`/dl/../x`、`/dl/%2e%2e/x`、`/dl/不存在` 均 404。
- [ ] **Step 2:** `go test ./internal/console/ -run Download -v` 期望 FAIL。
- [ ] **Step 3:** 实现 download.go（启动时扫描目录建清单，禁止路径穿越）。
- [ ] **Step 4:** 测试 PASS。
- [ ] **Step 5:** Commit `feat: download page with whitelist and checksums`。

### Task 6: host 客户端——注册、显示配对码、等待批准

**Files:**
- Create: `cmd/host/main.go`、`internal/host/client.go`、`internal/host/ui.go`
- Test: `internal/host/client_test.go`

**Interfaces:**
- Consumes: Task 1 proto 帧；Task 3 服务端 handler。
- Produces: `client.Connect(ctx, cfg Config) (*Conn, error)`：出站 WSS 连 `<ServerURL>/ws/host`，发 `hello{hostname, os, arch, version}`，收 `registered{code}` 并通过 `ui.Show(code)` 展示（控制台打印「配对码 A4F2-9K · 等待运维接入」，Ctrl+C 退出）；`Conn.WaitApproved(ctx)` 阻塞至收到 agent 接入（服务端在批准后向 host 发 `agent-pubkey` 帧，host 返回该 pubkey 供 Task 7 SSH 层用）。`Config{ServerURL string}`；命令行 flag `--server`（必填），env `QUICKRELAY_SERVER` 等价。

- [ ] **Step 1: 失败测试** — 起 httptest 服务端（Task 3 handler + 内存 Store）：client.Connect 拿到合法格式配对码；服务端 Approve 后 WaitApproved 返回 pubkey；ctx 取消能干净退出（无 goroutine 泄漏，`go test -race` + leak check）。
- [ ] **Step 2:** `go test ./internal/host/ -race -v` 期望 FAIL。
- [ ] **Step 3:** 实现 client.go（重连：初始握手失败退避重试 3 次后明确报错退出，不给用户静默挂死）+ ui.go（纯 stdout）。
- [ ] **Step 4:** 测试 PASS。
- [ ] **Step 5:** Commit `feat: host client registration and pairing wait`。

### Task 7: host——内嵌 SSH server、持久 shell、命令审计上报

**Files:**
- Create: `internal/host/sshd.go`、`internal/host/shell_windows.go`、`internal/host/shell_posix.go`、`internal/host/audit.go`
- Test: `internal/host/sshd_test.go`、`internal/host/shell_test.go`

**Interfaces:**
- Consumes: Task 6 `Conn`（拿 WS 双向字节流 + agent pubkey）。
- Produces:
  - `sshd.Serve(conn *Conn, opts Options) error`：在 WS 桥接流上跑 `x/crypto/ssh` server；只接受 publickey 认证且仅授权 `Conn.WaitApproved` 返回的那把 pubkey（其他一律拒绝——测试钉住）；暴露两个子系统：`shell`（持久 shell）与 `sftp`（Task 8）。
  - 持久 shell：Windows 用 `powershell.exe -NoLogo -NoProfile -Command -`（stdin 循环）；macOS/Linux 用 `$SHELL -i` 经伪终端缺省回退 `sh -i`。每条命令注入结尾哨兵行 `__QR_<uuid>_<n>__` 并回显 `$LASTEXITCODE`（PowerShell）/ `$?`（POSIX）——实现者按此模式保证「读到哨兵为止」，编码强制 UTF-8（Windows 侧先发 `[Console]::OutputEncoding=[Text.Encoding]::UTF8` 预热行）。
  - `audit.Reporter`：每条命令执行后经服务端 WS 控制帧 `cmd{text_sha256, text, exit, ts}` 上报（text 明文进审计，符合设计：审计在服务端落盘）；上报失败重试 1 次，仍失败丢弃并计数（不阻塞命令流）。
  - `Options{SessionTTL time.Duration}`：TTL 到期主动关闭 SSH server 与进程。

- [ ] **Step 1: 失败测试** — sshd_test.go：正确 pubkey 认证成功、错误 pubkey 被拒；经 shell 通道发 `echo hello` 收回 `hello` 与哨兵行、退出码 0；Review Focus #3 在此钉住：多行脚本（heredoc 形式）、含引号命令、中文 echo 输出均正确回读且退出码真实；每条命令产生一条 cmd 审计帧（内存假服务端收集断言）。
- [ ] **Step 2:** 测试期望 FAIL（`go test ./internal/host/ -race -run TestSSH -v`）。
- [ ] **Step 3:** 实现（shell 后端进程生命周期：host 退出时 kill 进程树——Windows `taskkill /T /F` 自身子进程仅限自己启动的 PID 树，POSIX 进程组）。
- [ ] **Step 4:** 测试 PASS。
- [ ] **Step 5:** Commit `feat: host embedded sshd with persistent shell and audit streaming`。

### Task 8: host——SFTP 子系统 + agent 文件传输

**Files:**
- Create: `internal/host/sftp.go`、`internal/agent/transfer.go`
- Test: `internal/host/sftp_test.go`

**Interfaces:**
- Consumes: Task 7 `sshd.Serve`（sftp 子系统挂接点）、Task 3 桥接。
- Produces: host 侧 `sftp.NewServer`（`pkg/sftp`）挂到子系统请求；agent 侧 `transfer.Push(p *sftp.Client, local, remote string) error`、`transfer.Pull(p *sftp.Client, remote, local string) error`（覆盖前检查目标存在时报错除非 `--force`；目录创建用 MkdirAll 语义）。

- [ ] **Step 1: 失败测试** — 端到端（进程内）：push 一个含中文内容文件到临时目录、内容逐字节一致；pull 回来一致；push 到已存在目标不加 --force 报错、加 --force 覆盖。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** 测试 PASS。
- [ ] **Step 5:** Commit `feat: sftp transfer between agent and host`。

### Task 9: agent CLI——connect REPL 与 exec/push/pull

**Files:**
- Create: `cmd/agent/main.go`、`internal/agent/session.go`、`internal/agent/repl.go`
- Test: `internal/agent/repl_test.go`

**Interfaces:**
- Consumes: Task 3 服务端、Task 7/8 host 侧能力；x/crypto/ssh client + pkg/sftp client。
- Produces: `agent connect <远程链接> [--fresh]`：解析链接取 token → WSS 连 `/ws/agent` → 本地生成临时 ed25519 keypair、pubkey 经握手交给服务端转发给 host → SSH client 经桥接流连 host → 进入 REPL：stdin 逐行读 `exec <命令...>`、`push <local> <remote>`、`pull <remote> <local>`、`quit`；`exec` 在持久 shell 通道写命令+哨兵，stdout 原样转发、stderr 分流、退出码前缀 `[exit=N]`；stdin 非交互（管道）同样工作（Agent 程序化调用形态）。`exec --fresh`：一次性通道执行单命令即关。链接解析失败/token 无效：明确报错退出码 2。REPL 层 `session.Run(io.Reader, io.Writer)` 可注入测试。

- [ ] **Step 1: 失败测试** — 进程内整链（httptest 服务端 + host goroutine + agent REPL 注入 bytes.Buffer）：`exec echo a` 输出 `a` 与 `[exit=0]`；两条 exec 之间 cwd 保持（`exec cd /tmp` 后 `exec pwd`——POSIX 断言，Windows 断言 `exec $env:A="x"; echo $env:A` 输出 x）；push/pull 子命令走通；无效链接退出码 2。
- [ ] **Step 2:** 期望 FAIL（`go test ./internal/agent/ -race -v`）。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** 测试 PASS。
- [ ] **Step 5:** Commit `feat: agent CLI with persistent-session REPL`。

### Task 10: 服务端组装 cmd/server + host 自提权

**Files:**
- Create: `cmd/server/main.go`（flag：`--port` 默认 8080、`--external-url`、`--admin-password` 或 env、`--downloads-dir`、`--data-dir` 审计落盘、`--session-ttl` 默认 30m、`--token-ttl` 默认 5m）；审计持久化（JSON Lines 追加写 `data-dir/audit.jsonl`）
- Create: `internal/host/elevate_windows.go`、`internal/host/elevate_posix.go`
- Test: `internal/relay/integration_test.go`（服务端整链回归）、`internal/host/elevate_test.go`（仅 posix 可测逻辑分支）

**Interfaces:**
- Consumes: Task 2–8 全部。
- Produces: `server` 单进程 = proto 路由 + console mux + 审计落盘（AuditReader 实现读 jsonl）；host 提权：Windows 无 manifest 时（用 Task 11 构建的 manifest 版本则系统直接弹 UAC，无需运行时逻辑；运行时兜底 `powershell Start-Process -Verb RunAs` 重启自身并传递原参数）——实现者按 manifest 为主、运行时兜底为辅；POSIX：非 root 时打印提示并 `sudo -p` 重启自身（macOS/Linux）。
- 测试：integration_test.go 起完整 server（随机端口）跑 Task 3/4/5 关键路径回归；`go vet ./...`、`gofmt -l .` 为空。

- [ ] **Step 1: 失败测试** — integration_test.go：完整 server 上跑「注册→登录→批准→agent 接入→exec→审计落盘文件含记录且无 token 明文」。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现 main.go + elevate。
- [ ] **Step 4:** `go test ./... -race` 全绿。
- [ ] **Step 5:** Commit `feat: server assembly, audit persistence, host elevation`。

### Task 11: 构建与发布管道（manifest、交叉编译、签名槽位）

**Files:**
- Create: `build/versioninfo_windows.go`（goversioninfo 输入：公司名占位、产品名 QuickRelay、版本）；`build/windows-manifest.xml`（requireAdministrator UAC manifest）
- Create: `.github/workflows/release.yml`、`build.sh`（本地一键：交叉编译 5 目标 + SHA256SUMS 文件）
- Modify: `internal/console/download.go` 无需改（清单来自目录）

**Interfaces:**
- Produces: GitHub Release 资产：`host_windows_amd64.exe`（含 manifest，触发 UAC）、`host_darwin_arm64`、`host_darwin_amd64`、`host_linux_amd64`、`host_linux_arm64`、`agent_*` 五平台、`server_linux_amd64`（容器用）+ SHA256SUMS。workflow 含**注释形式的可选签名步骤槽位**（`# signing: enable when company cert available`，未启用时跳过）。可复现：`-trimpath`、固定 Go 版本、`GOFLAGS=-mod=readonly`。

- [ ] **Step 1:** 本地跑 `./build.sh`，确认 5 个 host 产物 + SHA256SUMS 生成，`host_windows_amd64.exe` 右键属性含版本信息（macOS 上无法看属性——断言 manifest 已嵌入：`strings | grep requestedExecutionLevel` 或 goversioninfo 校验）。
- [ ] **Step 2:** workflow push 后 `gh run watch` 绿；Release 上传成功（用 tag `v0.0.1-test`，验完删除）。
- [ ] **Step 3:** Commit `build: cross-compile pipeline with UAC manifest and signing slot`。

### Task 12: 部署文档 + 容器化 + README 收尾

**Files:**
- Create: `Dockerfile`（多阶段，非 root 用户，只含 server）、`deploy/docker-compose.yml`、`deploy/nginx.conf.tmpl`、`deploy/Caddyfile.tmpl`、`docs/deploy-paas.md`（Fly.io/Railway/Render/Koyeb：明文 WS 收 `$PORT`；各家免费档休眠限制如实标注）、`docs/deploy-domain.md`（CF 托管代理/DNS-only、阿里云 DNS、DNSPod 通用接入）、`README.md` 完整版（按全局规范：首屏四样、快速开始三条命令、无 emoji）
- Test: 无新代码——验证步骤为 `docker build` 成功 + compose config 校验

- [ ] **Step 1:** `docker build -t quickrelay-server .` 成功；`docker compose -f deploy/docker-compose.yml config --quiet` 通过（校验时输出可能含插值变量，只看退出码，不贴输出）。
- [ ] **Step 2:** README 按 spec 验收对照更新（含审计/反目标声明、威胁模型简述）。
- [ ] **Step 3:** Commit `docs: deployment guides and container image`。

## 里程碑之外（协调者职责，非 worker 任务）

- 合并前两路独立评审（subagent + Codex），P0–P2 清零；spec 红线（无混淆/无持久化/日志脱敏）逐条对照。
- 真机验收（Task 验收标准 1–7）由协调者与主人安排测试机执行，不在本仓库代码任务内。
