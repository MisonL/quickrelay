# QuickRelay 实施计划（远程运维临时隧道）v3

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**v2 修订记录（第 1 轮评审）：** Task 1 帧接口改 FrameConn；Task 2 资源边界+原子状态机+配对码消费；Task 3 首帧认证、断线即拆；Task 4 输码批准+CSRF/Origin+防爆破+重签链接；Task 7 host key 绑定+审计两阶段+JSON 行命令边界；Task 9 REPL JSON 行+HostKeyCallback；Task 10 manifest 唯一提权；Task 11 部署烧录构建。

**v3 修订记录（第 2 轮复评后，全部采纳）：** ①Task 1 增加二进制流适配器（FrameConn↔io.ReadWriteCloser 供 x/crypto/ssh），deadline 经 ctx；②Task 2 Register 返回限额错误、pending 码独立有效期、Approve 内定 Deadline 并启动关闭计时、IssueNewLink 在此定义（原子撤旧、不延期）；③Task 3 handler 注入 AuditWriter（cmd/ack 控制帧路径）、ready 携带 host 公钥、认证失败=close 帧 / IP 超限=下次 Upgrade 429（拆分）、桥接经流适配器；④Task 4 Argon2id 在途并发预算、重签不延期的测试、脱敏断言改写（授权响应含链接且带 no-store，日志与其他页面不含令牌）；⑤Task 7 PS 退出码双语义（原生命令 $LASTEXITCODE + cmdlet 成功状态）、审计 (session,id,phase)+内容绑定；⑥Task 9 pin 来源=ready 帧、REPL↔SSH 两层 schema 映射契约；⑦Task 10 与 Task 3 同协议路径测试；⑧Task 11 agent 纳入五平台构建、manifest 校验用 UTF-16LE 感知方式。

**Goal:** 构建开源的远程运维临时隧道：服务端（relay + Web 控制台）+ 用户机免安装客户端（host）+ 运维 Agent CLI（agent），一次性配对码/远程链接授权、断线即拆、TTL 自动拆除、可靠审计。

**Architecture:** 单 Go module，三个 cmd 二进制 + internal 包。接入传输为 WebSocket over TLS（TLS 由边缘终结，服务端只听明文 HTTP/WS）；SSH 作为通道协议跑在桥接字节流上（端到端加密，双向临时密钥绑定）；SSH shell 通道双向 JSON 行协议承载命令边界；服务端 Web 控制台（Go html/template，无前端框架）驱动配对批准与远程链接签发。

**Tech Stack:** Go ≥1.26（按依赖下限钉住），`golang.org/x/crypto/ssh`，`github.com/coder/websocket`，`github.com/pkg/sftp`，`golang.org/x/crypto/argon2`，`github.com/josephspurrier/goversioninfo`（仅构建期）。

**Spec:** specs/2026-12-15-remote-ops-tunnel-design.md（v6；随计划一起复制进仓库 docs/，实现者两份都读）。

## Global Constraints

- 仓库：`MisonL/quickrelay`（GitHub 公开），MIT License，模块路径 `github.com/MisonL/quickrelay`。
- 通用型：全部配置走 flag/env/构建期烧录；仓库内示例为通用模板；真实域名/IP/口令不进仓库。
- 红线：不加壳、不混淆、不隐藏进程、不写注册表持久化、不装系统服务、不注入；静默自启动禁止。
- 日志与 URI 红线：配对码、令牌不进任何日志（应用、反代、PaaS——故令牌不进 URI，走首帧）；日志记指纹（SHA-256 前 8 字节 hex）。
- 令牌传输红线：agent/host 的接入凭据一律通过连接建立后的首个认证帧提交；远程链接只在控制台页面展示，不作为可点击的服务端路由。
- 平台：Windows amd64（优先）、macOS arm64/amd64、Linux amd64/arm64；无 Win7/32 位。
- 构建：`-trimpath`，可复现；每任务完成门槛 = `go test ./... -race` 全绿 + `gofmt -l .` 为空。
- 不合并 PR；评审由协调者安排。

## Review Focus

规格隐含、最难被任务测试覆盖、最会咬到真实使用者的五类输入（每条已在所属任务钉住测试）：

1. **令牌/配对码重放与竞态**：同 token 两次认证帧、批准瞬间 host 掉线、消费后 Attach——期望：原子拒绝、明确错误（Task 2/3 测试）。
2. **WS 中途断开**：桥接中任一侧抖动——期望：会话立即拆除、对端收到明确 close、凭据作废、host 进程退出（Task 3 测试）。
3. **PowerShell 编码/多行命令**：中文输出、多行脚本、引号——期望：UTF-8 不乱码、退出码真实、JSON 行边界完整（Task 7 测试）。
4. **未授权访问**：未登录 approve、跨源 POST、伪造 cookie、目录穿越——期望：全部拒绝（Task 4/5 测试）。
5. **审计完整性**：执行后上报丢失、写盘失败、重复上报——期望：两阶段记录可逐条对账、去重、断线记「未知」（Task 7/10 测试）。

---

### Task 1: Module 骨架与 FrameConn 协议层

**Files:**
- Create: `go.mod`（go ≥1.26）、`LICENSE`（MIT）、`README.md`（占位）、`docs/`（复制 design v5 与 plan v2）、`AGENTS.md`（验证命令）
- Create: `internal/proto/frame.go`、`internal/proto/frameconn.go`
- Test: `internal/proto/frame_test.go`、`internal/proto/frameconn_test.go`

**Interfaces:**
- Produces:
  - `type Frame struct { Type string; Seq uint64; JSON json.RawMessage; Binary []byte }`；`const FrameHello/FrameRegistered/FrameAgentHello/FrameAgentPubkey/FrameReady/FrameCmd/FrameClose/FramePing = ...`；控制帧 JSON 必含 `type`。
  - `type FrameConn interface { ReadFrame(ctx) (Frame, error); WriteFrame(ctx, Frame) error; Close(reason) error }`——**感知 WS 消息类型**：`WriteFrame` 按帧类型选 Text（控制帧）/Binary（数据帧）；`ReadFrame` 单循环按到达的消息类型分派，Text 按 JSON 控制帧解析（缺 `type` 报错），Binary 作数据帧。基于 `coder/websocket` 的 `Reader/Writer` API 实现，**不得用 `NetConn` 适配器**（固定消息类型，混型断连）。deadline 一律经 ctx 控制（不暴露 SetReadDeadline）。
  - `type BinaryStream`——**FrameConn↔字节流适配器**：`NewBinaryStream(fc FrameConn) io.ReadWriteCloser`（供 `x/crypto/ssh` 直接使用）：Write 把字节流按上限分片成 Binary 帧；Read 跨帧拼读（缓存半帧）；ctx 取消与 Close 关闭底层连接，两端关闭语义对称。SSH 层只见 io.ReadWriteCloser，不感知帧。
  - 控制帧大小上限常量（如 64 KB）。

- [ ] **Step 1: 失败测试** — frame round-trip（各控制帧 + 二进制帧）；畸形 JSON/缺 type 报错；FrameConn 用内存双工对（测试辅助）验证 Text/Binary 分派与边界。
- [ ] **Step 2:** `go test ./internal/proto/ -race -v` 期望 FAIL。
- [ ] **Step 3:** 实现 frame.go + frameconn.go。
- [ ] **Step 4:** 测试 PASS。
- [ ] **Step 5:** Commit `feat: module scaffold and FrameConn wire protocol`。

### Task 2: 会话存储——原子状态机、令牌、资源边界

**Files:**
- Create: `internal/relay/store.go`、`internal/relay/token.go`、`internal/relay/limits.go`
- Test: `internal/relay/store_test.go`、`internal/relay/token_test.go`

**Interfaces:**
- Produces:
  - `type SessionState string`（`pending`/`approved`/`active`/`closed`）；`type Session struct { ID, Code string; Hostname, OS, Arch, Version string; HostPubkey string; State SessionState; AgentPubkey string; CreatedAt, ApprovedAt time.Time; Deadline time.Time }`。
  - `Store`：`Register(HostInfo) (*Session, error)`——**可失败**：按 IP 限速（令牌桶，注入时钟）与 pending 上限超限返回 `ErrRateLimited`/`ErrPendingFull`；生成 6 位配对码 `A4F2-9K`（charset 去 0O1I），**配对码/pending 有独立有效期**（Session 含 CodeExpiresAt）；hello 必须携带 host 临时公钥写入 Session.HostPubkey。`Approve(id, code string) (token string, err error)`——code 必须匹配且 pending 未过期（`ErrCodeMismatch`/`ErrCodeExpired`；重复批准/非 pending `ErrInvalidState`）；**批准即确定会话寿命**：`Deadline = ApprovedAt + SessionTTL`，关闭计时随批准启动（不依赖 agent 接入）；签发一次性令牌（32B 随机 base64url，**有效期 = min(令牌 TTL, 会话 Deadline)**）。`ConsumeToken(token, agentPubkey) (*Session, error)` 原子转换：同一临界区内 token 校验+消费+**会话期限复核（到期即拒）**+状态校验（approved 且 host 在线）+绑定 AgentPubkey（绑定后不可换）+置 active；`IssueNewLink(id) (token, err)`——**approved 会话重签**：原子撤销旧令牌、新令牌有效期同样 ≤ 会话 Deadline（**重签不延长会话寿命**）；非 approved / 会话过期 `ErrInvalidState`。`Close(id, reason)` 同步作废令牌与计时；`HostConnected(id) bool`；TTL goroutine 按批准时刻执行关闭。
  - `limits.go`：注册限速、pending 全局上限、握手超时常量、控制帧大小上限引用。
  - TTL 到期由内部 goroutine `Close(id,"ttl")`。

- [ ] **Step 1: 失败测试** — 注册产生 pending + 合法配对码格式 + HostPubkey 已存；**超限/限速 Register 返回错误**（注入时钟）；Approve 错码/过期码被拒；批准后 Deadline=ApprovedAt+TTL 且**零接入推进时钟会话被关闭**（Review Focus：approved 阶段不空转）；Approve 后 token 可 Consume 一次、第二次 `ErrTokenUsed`、过期 `ErrTokenExpired`、**会话过期而 token 在自身 TTL 内 → 仍拒绝**；token 绑定公钥不可换；`IssueNewLink` 原子撤旧（旧 token Consume 拒）、**不改变 Deadline**、非 approved 拒绝；并发 100 注册/批准无竞态（`-race`）；消费与 Close 并发、批准瞬间 HostConnected=false 时 Consume 拒绝（屏障注入）。
- [ ] **Step 2:** `go test ./internal/relay/ -race -v` 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** 测试 PASS。
- [ ] **Step 5:** Commit `feat: atomic session store with code-gated approval and resource limits`。

### Task 3: WSS 撮合、桥接与断线即拆

**Files:**
- Create: `internal/relay/wshandler.go`、`internal/relay/bridge.go`
- Modify: `internal/relay/store.go`（状态回调）
- Test: `internal/relay/wshandler_test.go`

**Interfaces:**
- Consumes: Task 1 `FrameConn`；Task 2 `Store`。
- Produces: `NewHandler(st *Store, audit AuditWriter) *http.ServeMux`，路由 `GET /ws/host`、`GET /ws/agent`。**URI 不带任何凭据**。host 侧：升级 WS → FrameConn → 收 `hello{hostname,os,arch,version,host_pubkey}` → `Store.Register` → 回 `registered{code,session_id}`；注册失败（限速/超限）回 `close{reason}` 并断开。agent 侧：升级 WS → 收 `agent-hello{token, pubkey}` 首帧认证 → `ConsumeToken` → 成功回 **`ready{session_id, host_pubkey}`（ready 携带会话绑定的 host 临时公钥——agent 据此 pin）** 并向 host 发 `agent-pubkey`；失败回 `close{reason}` 断开（并计数限速）。桥接：两侧 active 后，经 Task 1 `BinaryStream` 适配器把两侧 Binary 帧流转成 `io.ReadWriteCloser` 对拷给 SSH 层（跨帧拼读/分片写入由适配器负责，deadline 经 ctx）；**cmd 控制帧路径**：host 的 `cmd{phase:start}` Text 帧由 handler 交 `AuditWriter` 落盘，成功回 `ack{id}`，落盘失败回 `cmd-error{reason}` 并按 Task 7 契约触发 host 暂停；result 帧落盘不去 ack。**断线语义：任一侧连接断开/超时 → `Store.Close(id, reason)`，另一侧立即收到 `close` 帧——无重连窗口**。限速语义拆分：认证失败（坏/过期 token）= close 帧；**同 IP 无效认证达阈值后，后续 WS Upgrade 请求直接 HTTP 429 拒绝**（升级前拦截）。

- [ ] **Step 1: 失败测试** — httptest + ws 客户端全流程：hello→registered→Approve(code)→agent 首帧认证→ready（**断言含 host_pubkey 且与会话绑定值一致**）→agent-pubkey 到达 host→双向二进制 echo→close；令牌重放被拒（close reason）；**agent 在无 host 连接时 Consume 被拒**；**cmd start→落盘→ack→result 落盘全路径**（假 AuditWriter 断言记录与 ack 时序）；**落盘失败 → cmd-error 帧到达 host**；桥接中强行断开 host → agent 立即收到 close 帧 reason；**BinaryStream 适配器**：跨帧拼读、一次写分片成多帧、ctx 取消、两端关闭对称；坏 token 连续 10 次 → 第 10 次仍 close 帧、**第 11 次 Upgrade 直接 429**（注入时钟）；Review Focus #2 全覆盖。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** `go test ./internal/relay/ -race -v` PASS。
- [ ] **Step 5:** Commit `feat: WS matchmaking, bridging, disconnect-tears-down-session`。

### Task 4: Web 控制台——登录防爆破、输码批准、重签链接、审计视图

**Files:**
- Create: `internal/console/handler.go`、`internal/console/auth.go`、`internal/console/templates/*.tmpl`（embed）
- Test: `internal/console/handler_test.go`

**Interfaces:**
- Consumes: Task 2 `Store`（Pending/Active/Approved 列表、Approve、`IssueNewLink(id)` 重签）；`AuditReader` 接口（Task 10 落地，本任务内存实现占位）。
- Produces: `NewMux(st *Store, audit AuditReader, auth AuthConfig) *http.ServeMux`。
  - `GET/POST /login`：口令 argon2id 校验（env `ADMIN_PASSWORD` 或 flag）；**进入 Argon2id 前先原子预占在途并发许可（复用全局预算），校验完成释放**——在途数量有界，防止一批请求同时进入昂贵哈希；**全局+按来源失败预算与指数退避**（注入时钟；可信代理 IP 经 `--trusted-proxy-header` 显式开启才信任转发头，默认忽略）；成功签发 cookie `Secure+HttpOnly+SameSite=Strict`，HMAC 签名内嵌到期（默认 12h），退出/到期失效。
  - `GET /console`：pending + approved + active 三段列表（approved 段含链接有效期显示）。
  - `POST /console/approve`：form {session_id, **code**}——调 `Store.Approve(id, code)`，错码/过期码在页面报错；成功展示远程链接（`https://<external>/#token=...` 形式的**展示用链接**，agent 本地解析，不作为服务端路由）；响应头 `Cache-Control: no-store`、`Referrer-Policy: no-referrer`。
  - `POST /console/reissue`：approved 会话重签链接（`Store.IssueNewLink`），**原子撤销旧令牌、不延长会话期限**。
  - `/console*` 全部 auth 中间件；**所有 POST 校验 `Origin` 同源**（防跨站，配合 SameSite=Strict）。
  - 日志：会话/令牌只记指纹；Review Focus #4 的未授权 approve、跨源 POST、伪造 cookie 测试全部钉在本任务。

- [ ] **Step 1: 失败测试** — 未登录 302；错口令 401 且连续失败触发预算退避（注入时钟）；**并发提交一批登录（阻塞的校验函数注入），实际进入 Argon2id 的数量有界、超额立即被拒**；伪造 `X-Forwarded-For` 不绕过（默认不信任）；正确登录后 pending 列表可见；**错码/过期码 Approve 失败、对码成功**；approved 会话出现在 approved 段且可 reissue（旧令牌 Consume 拒绝、**Deadline 不变**）；**过期会话 reissue 被拒**；跨源 Origin POST 被拒；伪造 cookie 被拒。**脱敏断言（修正后）**：授权的 approve/reissue 响应包含有效链接且带 `Cache-Control: no-store` 与 `Referrer-Policy: no-referrer`；**日志流永远不含令牌明文**；其他页面与未授权响应不含令牌。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** 测试 PASS。
- [ ] **Step 5:** Commit `feat: console with code-gated approval, link reissue, brute-force budget`。

### Task 5: 下载页与静态分发（部署烧录版）

**Files:**
- Create: `internal/console/download.go`
- Test: `internal/console/download_test.go`

**Interfaces:**
- Consumes: Task 4 mux/auth。
- Produces: `GET /console/download`（列出 `--downloads-dir` 清单：平台分组、文件名、大小、SHA-256；**文件名包含部署标识**，如 `host_windows_amd64-<deploytag>.exe`）；`GET /dl/{file}` 白名单校验（`[A-Za-z0-9._-]+` 且在清单内），穿越 404，`Content-Disposition: attachment`，HEAD 支持。

- [ ] **Step 1: 失败测试** — 清单列文件与 SHA-256 正确；`/dl/<file>` 内容一致；`/dl/../x`、`/dl/%2e%2e/x`、不存在文件均 404。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** Commit `feat: download page with deployment-pinned builds and checksums`。

### Task 6: host——注册、展示配对码、等待批准、唤醒预算

**Files:**
- Create: `cmd/host/main.go`、`internal/host/client.go`、`internal/host/ui.go`
- Test: `internal/host/client_test.go`

**Interfaces:**
- Consumes: Task 1 `FrameConn`；Task 3 handler。
- Produces: `client.Run(ctx, cfg Config) error`：WSS 连 `<ServerURL>/ws/host`（**ServerURL 构建期 ldflags 烧录**，flag/env 仅覆盖调试场景），发 `hello{hostname,os,arch,version,host_pubkey}`（**host key 在此处生成并上传**，内存态）；`ui.Show(code)` 控制台显示「配对码 X · 等待运维接入」；等待 `agent-pubkey` 帧。**唤醒预算**：建连失败退避重试（总预算默认 90s，可覆盖 PaaS 冷启动），期间 UI 显示「服务端唤醒中(第 N 次尝试)」，预算耗尽报明确错误退出。收到 `close` 帧（会话被拆/TTL）→ 打印原因并退出。Ctrl+C 干净退出。

- [ ] **Step 1: 失败测试** — httptest 服务端：注册拿到合法码、host key 上传并出现在 Session；Approve 后收到 agent-pubkey；服务端不可达时重试节奏与 90s 预算（注入短预算测试）正确、UI 状态可见（stdout 断言）；预算耗尽退出码非 0 且报错明确；close 帧触发退出；无 goroutine 泄漏（`-race`）。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** Commit `feat: host registration with wake budget and pairing display`。

### Task 7: host——SSHD（双向绑定）、JSON 行命令边界、两阶段审计

**Files:**
- Create: `internal/host/sshd.go`、`internal/host/shellproc_windows.go`、`internal/host/shellproc_posix.go`、`internal/host/audit.go`
- Test: `internal/host/sshd_test.go`、`internal/host/audit_test.go`

**Interfaces:**
- Consumes: Task 6（host key、agent pubkey、桥接流）。
- Produces:
  - `sshd.Serve(...)`：`x/crypto/ssh` server，host key = 启动时内存 ed25519（已随 hello 绑定 session）；**只接受 publickey 认证且仅授权服务端转来的那把 agent 公钥**。
  - 命令边界：shell 通道**双向 JSON 行**——请求 `{id, cmd, fresh?}`，响应 `{id, done, stdout_tail, stderr_tail, exit}`（`exit` 缺省=进行中/未知）；PowerShell 进程 `powershell.exe -NoLogo -NoProfile -Command -`（stdin 循环，先发 UTF-8 编码预热行），POSIX `$SHELL -i`/`sh -i`；**哨兵由 host 单方实现**（PS: 回显 `__QR_<uuid>__` 并读至哨兵；POSIX 同型）；**退出码双语义**（官方文档：$LASTEXITCODE 只反映最近一个原生命令/脚本，cmdlet 不更新它）——包装器同时捕获 PowerShell 管道成功状态（`$?`/`$Error` 检测）与原生命令 `$LASTEXITCODE`：原生命令报 $LASTEXITCODE，纯 cmdlet/表达式报 PowerShell 成功状态映射（0/非 0），两类命令分别测试；JSON 编解码错误响应为 `{id, error}` 不杀进程。
  - `audit.go`：**两阶段**——执行前发 `cmd{phase:start, id, text}` 控制帧，**等待服务端 ack 帧才执行**（ack 超时/失败 → 暂停接受新命令，UI/日志可见「审计通道不可用」）；完成后发 `cmd{phase:result, id, exit}`；**审计记录以 (session, id, phase) 标识且命令身份绑定请求内容**：同 id 不同请求内容 → 服务端拒绝（host 收错误帧不执行），相同请求重试 → 幂等返回已有状态，新执行用新 id（REPL 侧保证递增）。
  - TTL：接受会话 deadline（批准时刻起算，来自服务端控制帧），到期主动关闭 SSH 与子进程树（Windows：taskkill /T /F 自启子树；POSIX 进程组 kill）。

- [ ] **Step 1: 失败测试** — sshd_test：正确/错误 agent 公钥认证通过/拒绝；JSON 行 round-trip：`echo hello` 得 `{done:true, exit:0}` 含 hello；**多行脚本**（含换行的 cmd）完整执行不被拆；含引号命令、中文输出（UTF-8 断言）；**退出码双语义**：原生命令真实退出码（`exit 3` 得 3 或 `cmd /c exit 3` 得 3）、纯 cmdlet 失败（`Get-Item 不存在`）报非 0 且不沿用上一个原生命令的码；audit_test：start→ack→execute→result 顺序；**无 ack 不执行**；ack 迟到后恢复；**同 id 不同内容被拒**、相同请求重试幂等返回、start/result 各自重放后记录数与真实执行次数一致；跨会话同 id 不串（假服务端断言）。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** `go test ./internal/host/ -race -v` PASS。
- [ ] **Step 5:** Commit `feat: host sshd with two-way binding, JSON-line boundary, two-phase audit`。

### Task 8: SFTP 子系统与传输

**Files:**
- Create: `internal/host/sftp.go`、`internal/agent/transfer.go`
- Test: `internal/host/sftp_test.go`

**Interfaces:**
- Consumes: Task 7 sshd 子系统挂接点。
- Produces: host 侧 `pkg/sftp` server；agent 侧 `transfer.Push/Pull`（覆盖已存在目标默认报错，`--force` 才覆盖；MkdirAll 语义）。

- [ ] **Step 1: 失败测试** — 进程内端到端：push 中文内容文件逐字节一致；pull 一致；无 --force 覆盖报错、有 --force 成功。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** Commit `feat: sftp transfer`。

### Task 9: agent CLI——链接解析、首帧认证、HostKeyCallback、JSON 行 REPL

**Files:**
- Create: `cmd/agent/main.go`、`internal/agent/session.go`、`internal/agent/repl.go`
- Test: `internal/agent/repl_test.go`

**Interfaces:**
- Consumes: Task 3 服务端、Task 7 host 能力。
- Produces:
  - `agent connect <链接>`：解析展示链接取 token（**仅本地解析，不 GET**）→ WSS 连 `/ws/agent` → 首帧 `agent-hello{token, pubkey}`（本地生成临时 ed25519）→ ready **`{session_id, host_pubkey}`（pin 来源=ready 帧携带的会话绑定 host 公钥）** → HostKeyCallback 只接受该公钥，不匹配在执行任何命令前终止（P0 回归测试钉住）→ REPL（**两层 schema 映射契约**）：
    - REPL 层：JSON 行请求 `{"op":"exec","id":1,"cmd":"..."}` / `{"op":"push","id":n,"local":...,"remote":...,"force":false}` / `{"op":"pull",...}` / `{"op":"quit"}`；糖：裸行 `exec <单行命令>` 自动包 JSON。
    - 映射：`exec` → SSH shell JSON 请求 `{id, cmd, fresh?}`（同 id 关联，响应 `{id, done, stdout_tail, stderr_tail, exit}` 原样透传 stdout）；`push/pull` → **本地 SFTP 客户端路径**（不经 shell 通道），完成/失败回 `{id, done:true}`/`{id, error}`；SFTP 失败不影响 shell 通道。
    - 输出：JSON 行响应透传 stdout（AI 友好）；无效链接/认证失败退出码 2。
  - `--fresh`：单命令通道即执行即关。

- [ ] **Step 1: 失败测试** — 进程内整链（httptest server + host goroutine + REPL 注入 buffer）：JSON `exec echo a` 得响应含 a、exit 0；**多行 cmd**（含换行）完整执行；两条 exec 间状态保持（`cd /tmp` 后 `pwd`，POSIX；Windows 语义用 env 设值断言）；push/pull 走通且 **push 失败（目标冲突不加 force）回 `{id,error}` 不影响后续 exec**；无效链接退出码 2；**ready 携带的 host key 错误/被替换时无任何命令执行**（P0 回归，含 relay 发错 key 的构造）。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** `go test ./internal/agent/ -race -v` PASS。
- [ ] **Step 5:** Commit `feat: agent CLI with first-frame auth and JSON-line REPL`。

### Task 10: 服务端组装与审计持久化

**Files:**
- Create: `cmd/server/main.go`（flag：`--port`=8080、`--external-url`、`--admin-password`/env、`--downloads-dir`、`--data-dir`、`--session-ttl`=30m、`--token-ttl`=5m、`--trusted-proxy-header`）；审计 JSONL 落盘（`data-dir/audit.jsonl`：开始/结果/会话事件/控制台操作四类记录）
- Test: `internal/relay/integration_test.go`

**Interfaces:**
- Consumes: Task 2–5、7、8。
- Produces: `server` 单进程 = 3 个路由组（ws/console/dl）+ `AuditWriter/Reader`（JSONL 追加 + fsync 语义；开始记录确认 = 落盘成功后回 ack）；控制台操作（登录成功/失败、批准、重签）与会话事件（注册/关闭及原因）入审计。

- [ ] **Step 1: 失败测试** — 整链回归：注册→登录→批准→agent 接入→exec→审计文件含开始+结果两条且可对账、无 token/码明文；写盘失败注入（只读目录）时 ack 不发、host 暂停、命令不执行（与 Task 3 的 cmd/ack 路径为**同一协议路径**的端到端版，Review Focus #5）；断线中断的会话审计含「结果未知」；**审计记录 (session,id,phase) 全局唯一、跨会话同 id 不串**。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** `go test ./... -race` 全绿；`go vet ./...` 干净。
- [ ] **Step 5:** Commit `feat: server assembly with durable two-phase audit`。

### Task 11: 构建与发布（部署烧录、manifest、签名槽位）

**Files:**
- Create: `build/versioninfo.json`（goversioninfo 输入）、`build/windows-manifest.xml`（requireAdministrator）、`build.sh`（交叉编译 **host 5 目标 + agent 5 目标 + server**；**`--server-url <url>` 经 ldflags 烧录**，文件名带 deploytag；生成 SHA256SUMS）；`.github/workflows/release.yml`（固定 Go 版本、`-trimpath`、可选签名步骤注释槽位）
- Test: 构建产物断言

- [ ] **Step 1:** `./build.sh --server-url https://example.com --deploytag demo` 产物齐全（**host/agent/server 清单逐项断言**）；manifest 已嵌入——**校验用 UTF-16LE 感知方式**（goversioninfo/resource 解析，或 `strings -e l`），普通 `strings | grep` 不可靠；ldflags 烧录验证（`host --print-server` 输出 URL）。
- [ ] **Step 2:** workflow tag `v0.0.1-test` 触发绿、Release 资产齐全，验后删 tag/Release。
- [ ] **Step 3:** Commit `build: deployment-pinned builds, UAC manifest, signing slot`。

### Task 12: 部署文档与容器化

**Files:**
- Create: `Dockerfile`（多阶段、非 root、只含 server）、`deploy/docker-compose.yml`、`deploy/nginx.conf.tmpl`、`deploy/Caddyfile.tmpl`、`docs/deploy-paas.md`（逐平台：$PORT 明文 WS、**审计持久存储条件——临时盘平台如实披露审计随实例生命周期**、冷启动时间与 host 唤醒预算的匹配）、`docs/deploy-domain.md`（CF 代理/DNS-only、阿里云 DNS、DNSPod）、`docs/threat-model.md`（从 spec 威胁模型表落地：边缘/服务端/host/agent 可见性与失陷影响）、`README.md` 完整版（首屏四样、快速开始、无 emoji、反目标声明）
- Test: `docker build` 成功；`docker compose config --quiet` 退出码 0（输出可能含插值变量，只看退出码不贴输出）

- [ ] **Step 1:** docker build + compose 校验通过。
- [ ] **Step 2:** README 对照 spec 验收更新（含威胁模型链接）。
- [ ] **Step 3:** Commit `docs: deployment guides, threat model, container image`。

## 里程碑之外（协调者职责，非 worker 任务）

- 设计与计划已过第 1 轮双路评审（NO-GO → 修订 v5/v2），需换人或原评审者复评至 P0–P2 清零。
- 代码完成后两路独立评审（subagent + Codex），P0–P2 清零；spec 红线（无混淆/无持久化/日志脱敏/令牌不进 URI）逐条对照。
- 真机验收（验收标准 1–8）由协调者与主人安排测试机执行。
