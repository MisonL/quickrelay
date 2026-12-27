# QuickRelay 实施计划（远程运维临时隧道）v7

> 历史记录：本计划冻结于 2026-12-15，后续实现与文档以 README 和当前代码为准（差异见文末「实现偏差备案」）。

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**v3 修订记录（第 2 轮复评后，全部采纳）：** ①Task 1 BinaryStream；②Task 2 Register 错误返回/pending 码有效期/Approve 内 Deadline/IssueNewLink；③Task 3 AuditWriter 注入/ready 携 host 公钥/限速拆分；④Task 4 Argon2id 在途预算/脱敏断言改写；⑤Task 7 PS 退出码双语义/审计身份绑定；⑥Task 9 pin 来源/两层 schema；⑦Task 10 同协议路径；⑧Task 11 agent 纳入构建/UTF-16 校验。

**v4 修订记录（第 3 轮复评后，全部采纳）：** ①Task 1 新增 Dispatch（每条 WS 连接单读取循环：控制帧→控制队列、Binary→流输入，杜绝竞争消费）；BinaryStream 补 deadline 语义（影响未来及当前阻塞 I/O）与阻塞期间 set/clear/reset 测试；复制文档版本改 v7/v4；②Task 2 过期 pending 惰性清理（不计入上限）；③Task 7 result 落盘确认+host 背压（前一条结果未持久化确认不执行下一条）、PS 多语句脚本退出码口径（错误集合差量判定）与对应测试；④Task 11 发布验证改 workflow_dispatch 仅构建上传 artifact 路径（正式仓库不创建后删除公开 tag/Release）；⑤Task 12 PaaS 文档收敛：Fly.io 正式验证一家，其余社区示例。

**v5 修订记录（第 4 轮复评后，全部采纳）：** ①Dispatch 从 Upgrade 后立即创建、握手（hello/registered/agent-hello/ready/agent-pubkey）一律经 Control() 完成，同一实例带入 active 会话，Task 3/6/9 输入契约改 Dispatch，Task 3 补 SSH 执行中穿插 start/ack/result/close 的端到端测试；②Task 1 Step 3 补 dispatch.go；③Binary 流缓冲上限（单条 Binary 消息上限 + 流缓冲字节预算）与饱和策略（满载即关闭会话：不静默丢数据、不阻塞控制帧处理）+ 慢消费者超限测试；④Session 结构补 CodeExpiresAt；⑤PS 混合脚本退出码优先级：原生命令非 0 透传、原生命令 0 但错误集合差量非空 → 非 0，补混合顺序测试。

**v6 修订记录（第 5 轮复评后，全部采纳）：** ①Task 1 复制版本改 design v9 / plan v6（消灭过期版本引用）；②Task 9 补首帧 agent-hello{token,pubkey} 先于 ready（测试断言顺序）；③1MB Binary 上限双向生效：FrameConn 有界读取，入站超 1MB 的单帧在进缓冲前即拒绝（不做大额分配），测试列入；④1MB/4MB 定为协议安全固定上限，不开放配置（design 同步注明）。

**v7 修订记录（第 6 轮复评后，全部采纳）：** Task 1 Dispatch 补发送侧契约——`(*Dispatch).SendControl(ctx, Frame) error` 发送控制帧（Text），与 Binary 流写入（SSH 层）共用内部写互斥串行化：控制帧发送不等待流写完成、流大分片写不阻塞紧急控制帧（close/cmd-ack）之外的普通控制帧；补并发写串行化测试。

**Goal:** 构建开源的远程运维临时隧道：服务端（relay + Web 控制台）+ 用户机免安装客户端（host）+ 运维 Agent CLI（agent），一次性配对码/远程链接授权、断线即拆、TTL 自动拆除、可靠审计。

**Architecture:** 单 Go module，三个 cmd 二进制 + internal 包。接入传输为 WebSocket over TLS（TLS 由边缘终结，服务端只听明文 HTTP/WS）；SSH 作为通道协议跑在桥接字节流上（端到端加密，双向临时密钥绑定）；SSH shell 通道双向 JSON 行协议承载命令边界；服务端 Web 控制台（Go html/template，无前端框架）驱动配对批准与远程链接签发。

**Tech Stack:** Go ≥1.26（按依赖下限钉住），`golang.org/x/crypto/ssh`，`github.com/coder/websocket`，`github.com/pkg/sftp`，`golang.org/x/crypto/argon2`，`github.com/josephspurrier/goversioninfo`（仅构建期）。

**Spec:** specs/2026-12-15-remote-ops-tunnel-design.md（v10；随计划一起复制进仓库 docs/，实现者两份都读）。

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
- Create: `go.mod`（go ≥1.26）、`LICENSE`（MIT）、`README.md`（占位）、`docs/`（**复制 design 与 plan 的当前版本**——来源路径以本计划头部 Spec 行为准、以文件当前内容为唯一来源，**此步骤不写死版本号**，任何升版后该行自动指向最新）、`AGENTS.md`（验证命令）
- Create: `internal/proto/frame.go`、`internal/proto/frameconn.go`、`internal/proto/dispatch.go`
- Test: `internal/proto/frame_test.go`、`internal/proto/frameconn_test.go`、`internal/proto/dispatch_test.go`

**Interfaces:**
- Produces:
  - `type Frame struct { Type string; Seq uint64; JSON json.RawMessage; Binary []byte }`；`const FrameHello/FrameRegistered/FrameAgentHello/FrameAgentPubkey/FrameReady/FrameCmd/FrameClose/FramePing = ...`；控制帧 JSON 必含 `type`。
  - `type FrameConn interface { ReadFrame(ctx) (Frame, error); WriteFrame(ctx, Frame) error; Close(reason) error }`——**感知 WS 消息类型**：`WriteFrame` 按帧类型选 Text（控制帧）/Binary（数据帧）；`ReadFrame` 按到达的消息类型分派，Text 按 JSON 控制帧解析（缺 `type` 报错），Binary 作数据帧。基于 `coder/websocket` 的 `Reader/Writer` API 实现，**不得用 `NetConn` 适配器**（固定消息类型，混型断连）。deadline 一律经 ctx 控制（不暴露 SetReadDeadline）。
  - `type Dispatch`——**每条 WS 连接唯一的底层读取与写入者（Upgrade 后立即创建，贯穿握手与 active 会话全程，同一实例）**：`NewDispatch(fc FrameConn) *Dispatch`，内部单读取循环把到达帧按类型分流：控制帧 → `(*Dispatch).Control() <-chan Frame`（有界队列，满则触发会话关闭——慢消费者不可静默丢帧），Binary 帧 → 流输入缓冲；`(*Dispatch).Stream() net.Conn` 返回 SSH 用字节流端；**`(*Dispatch).SendControl(ctx, Frame) error` 发送控制帧（Text）——控制帧与 SSH Binary 流写共用内部写互斥串行化**（单写者：流大分片写不阻塞 close/cmd-ack 等紧急控制帧之外的普通控制帧排队；SendControl 之外禁止直接经 FrameConn 写控制帧）。**FrameConn.ReadFrame/底层写不得被 Dispatch 之外的任何代码调用**。
  - `type BinaryStream`——**Dispatch↔net.Conn 适配器**：`Dispatch.Stream()` 返回的 `net.Conn` 供 `x/crypto/ssh` 的 `NewClientConn/NewServerConn` 直接使用：实现完整 `net.Conn`——Read/Write/Close 之外补 `LocalAddr/RemoteAddr`（pipe 语义固定占位地址）与 `SetDeadline/SetReadDeadline/SetWriteDeadline`（**遵循 net.Conn 约定：影响未来及当前阻塞中的 I/O**，经内部 ctx 施加于底层 FrameConn I/O）；Write 按上限分片成 Binary 帧；**1MB 上限双向生效**：出站单帧 ≤1MB，入站 FrameConn 以有界读取拒绝超 1MB 的单帧（**进缓冲前拒绝，不做大额分配**）；Read 跨帧拼读（缓存半帧；流输入缓冲**按字节总量计价，预算 4MB**，帧队列容量仅作指针开销上限；队列满而字节未满时短暂等待桥接排空，字节超预算或等待超时才 `stream-backpressure` 关闭会话：不静默丢数据、不阻塞控制帧处理）；Close 两端对称关闭。**编译期断言** `var _ net.Conn = ...`；SSH 层不感知帧。
  - 控制帧大小上限常量（64 KB）；**1MB（单帧）/4MB（流缓冲字节预算）为协议安全固定上限，不开放配置**（design 已同步注明）。overflow 关闭原因以 `stream-backpressure` / `control-overflow` / `control-send-overflow` 透传到会话记录与审计，不再伪装成 `host-lost` / `agent-lost`。

- [ ] **Step 1: 失败测试** — frame round-trip（各控制帧 + 二进制帧）；畸形 JSON/缺 type 报错；FrameConn 用内存双工对（测试辅助）验证 Text/Binary 分派与边界；**Dispatch**：控制帧与 Binary 帧交错到达时各自进入正确消费端、SSH 读阻塞期间控制帧仍被消费（不互锁）、控制队列满触发关闭；**SendControl：控制帧与 SSH Binary 并发写互斥串行化（并发 100 混合写不交错损坏）、流写进行中 SendControl 正常完成**；**BinaryStream：编译期 `var _ net.Conn` 断言 + 经适配器跑真实 `ssh.NewClientConn`/`ssh.NewServerConn` 完成握手**（两端各挂一对内存 FrameConn）；跨帧拼读、分片写入；**deadline：阻塞读写期间 Set/清除/重设 deadline 均生效（超时映射 net 错误语义）、未来 I/O 受影响**；**入站超 1MB 单帧被拒且不先完整缓冲**（构造 >1MB 帧断言拒绝时无大额分配）；ctx 取消、两端关闭对称。
- [ ] **Step 2:** `go test ./internal/proto/ -race -v` 期望 FAIL。
- [ ] **Step 3:** 实现 frame.go、frameconn.go、dispatch.go。
- [ ] **Step 4:** 测试 PASS。
- [ ] **Step 5:** Commit `feat: module scaffold and FrameConn wire protocol`。

### Task 2: 会话存储——原子状态机、令牌、资源边界

**Files:**
- Create: `internal/relay/store.go`、`internal/relay/token.go`、`internal/relay/limits.go`
- Test: `internal/relay/store_test.go`、`internal/relay/token_test.go`

**Interfaces:**
- Produces:
  - `type SessionState string`（`pending`/`approved`/`active`/`closed`）；`type Session struct { ID, Code string; Hostname, OS, Arch, Version string; HostPubkey string; State SessionState; AgentPubkey string; CreatedAt, ApprovedAt, CodeExpiresAt time.Time; Deadline time.Time }`。
  - `Store`：`Register(HostInfo) (*Session, error)`——**可失败**：按 IP 限速（令牌桶，注入时钟）与 pending 上限超限返回 `ErrRateLimited`/`ErrPendingFull`；生成 6 位配对码 `A4F2-9K`（charset 去 0O1I），**配对码/pending 有独立有效期**（Session 含 CodeExpiresAt）；hello 必须携带 host 临时公钥写入 Session.HostPubkey。`Approve(id, code string) (token string, err error)`——code 必须匹配且 pending 未过期（`ErrCodeMismatch`/`ErrCodeExpired`：pending 过期无论是否已被 janitor 或列表清理回收，都返回 `ErrCodeExpired`，控制台按「配对码已过期」400 文案呈现；已批准、已关闭等其它非 pending 仍是 `ErrInvalidState`，控制台 409）；**批准即确定会话寿命**：`Deadline = ApprovedAt + SessionTTL`，关闭计时随批准启动（不依赖 agent 接入）；签发一次性令牌（32B 随机 base64url，**有效期 = min(令牌 TTL, 会话 Deadline)**）。`ConsumeToken(token, agentPubkey) (*Session, error)` 原子转换：同一临界区内 token 校验+消费+**会话期限复核（到期即拒）**+状态校验（approved 且 host 在线）+绑定 AgentPubkey（绑定后不可换）+置 active；`IssueNewLink(id) (token, err)`——**approved 会话重签**：原子撤销旧令牌、新令牌有效期同样 ≤ 会话 Deadline（**重签不延长会话寿命**）；非 approved / 会话过期 `ErrInvalidState`。`Close(id, reason)` 同步作废令牌与计时；`HostConnected(id) bool`；TTL goroutine 按批准时刻执行关闭。
  - `limits.go`：注册限速、pending 全局上限、握手超时常量、控制帧大小上限引用。**过期 pending 惰性回收**：Register 与 Pending() 列表时清理已过期 pending（不计入上限、不出现在列表），不依赖后台 goroutine。
  - TTL 到期由内部 goroutine `Close(id,"ttl")`。

- [ ] **Step 1: 失败测试** — 注册产生 pending + 合法配对码格式 + HostPubkey 已存；**超限/限速 Register 返回错误**（注入时钟）；**过期 pending 惰性清理：填满上限→全部过期→新 Register 成功且 Pending() 不含过期记录**；Approve 错码/过期码被拒；批准后 Deadline=ApprovedAt+TTL 且**零接入推进时钟会话被关闭**（Review Focus：approved 阶段不空转）；Approve 后 token 可 Consume 一次、第二次 `ErrTokenUsed`、过期 `ErrTokenExpired`、**会话过期而 token 在自身 TTL 内 → 仍拒绝**；token 绑定公钥不可换；`IssueNewLink` 原子撤旧（旧 token Consume 拒）、**不改变 Deadline**、非 approved 拒绝；并发 100 注册/批准无竞态（`-race`）；消费与 Close 并发、批准瞬间 HostConnected=false 时 Consume 拒绝（屏障注入）。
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
- Produces: `NewHandler(st *Store, audit AuditWriter) *http.ServeMux`，路由 `GET /ws/host`、`GET /ws/agent`。**URI 不带任何凭据**；**Upgrade 后立即创建 Dispatch，握手与 active 全程同一实例**。host 侧：升级 WS → Dispatch.Control() 收 `hello{hostname,os,arch,version,host_pubkey}` → `Store.Register` → 回 `registered{code,session_id}`；注册失败（限速/超限）回 `close{reason}` 并断开。agent 侧：升级 WS → Dispatch.Control() 收 `agent-hello{token, pubkey}` 首帧认证 → `ConsumeToken` → 成功回 **`ready{session_id, host_pubkey}`（ready 携带会话绑定的 host 临时公钥——agent 据此 pin）** 并向 host 发 `agent-pubkey`；失败回 `close{reason}` 断开（并计数限速）。桥接：两侧 active 后沿用握手期已建的同一 `Dispatch`：控制帧从 `Control()` 消费、SSH 字节流取 `Stream()` 的 net.Conn 对拷（**流缓冲满载 = 关闭会话**，见 Task 1）——cmd 控制帧路径：host 的 `cmd{phase:start}` 帧交 `AuditWriter` 落盘，成功回 `ack{id}`，落盘失败回 `cmd-error{reason}`；result 帧落盘并**同样回 `ack{id,phase:result}`**（见 Task 7 背压契约）；慢消费者（控制队列满/流背压超限）拆会话。**断线语义：任一侧连接断开/超时 → `Store.Close(id, reason)`，另一侧立即收到 `close` 帧——无重连窗口**。限速语义拆分：认证失败（坏/过期 token）= close 帧；**同 IP 无效认证达阈值后，后续 WS Upgrade 请求直接 HTTP 429 拒绝**（升级前拦截）；**在途握手预算按 `/ws/host` 与 `/ws/agent` 各自计数，认证失败预算独立，一个入口被打满不影响另一个**。

- [ ] **Step 1: 失败测试** — httptest + ws 客户端全流程：hello→registered→Approve(code)→agent 首帧认证→ready（**断言含 host_pubkey 且与会话绑定值一致**）→agent-pubkey 到达 host→双向二进制 echo→close；令牌重放被拒（close reason）；**agent 在无 host 连接时 Consume 被拒**；**cmd start→落盘→ack→result 落盘全路径**（假 AuditWriter 断言记录与 ack 时序）；**落盘失败 → cmd-error 帧到达 host**；桥接中强行断开 host → agent 立即收到 close 帧 reason；**SSH 命令执行期间穿插 start/ack/result/close 控制帧的端到端链路**（ack 到达、close 拆会话、审计记录齐全）；**慢 SSH 消费者使流缓冲达预算 → 会话关闭且期间控制帧仍被处理**；**BinaryStream 适配器**：跨帧拼读、一次写分片成多帧、ctx 取消、两端关闭对称；坏 token 连续 10 次 → 第 10 次仍 close 帧、**第 11 次 Upgrade 直接 429**（注入时钟）；Review Focus #2 全覆盖。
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
  - `GET/POST /login`：口令 argon2id 校验（只读 env `ADMIN_PASSWORD`，不提供 flag）；**进入 Argon2id 前先原子预占在途并发许可（复用全局预算），校验完成释放**——在途数量有界，防止一批请求同时进入昂贵哈希；**全局+按来源失败预算与指数退避**（注入时钟；可信代理 IP 经 `--trusted-proxy-header` 显式开启才信任转发头，默认忽略）；成功签发 cookie `HttpOnly+SameSite=Strict`（外部地址为 `https://` 时另加 `Secure`，内网 `http://` 形态不设，见备案 4），HMAC 签名内嵌到期（默认 12h），退出/到期失效。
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
- Consumes: Task 1 `Dispatch`（握手经 Control()）；Task 3 handler。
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
  - 命令边界：shell 通道**双向 JSON 行**——请求 `{id, cmd, fresh?}`，响应 `{id, done, stdout_tail, stderr_tail, exit}`（`exit` 缺省=进行中/未知）；PowerShell 进程 `powershell.exe -NoLogo -NoProfile -NonInteractive -Command -`（持久 shell：stdin 循环，先发 `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8` 预热行，之后每条命令把 UTF-8 原文 base64 成纯 ASCII 单行、在 PowerShell 侧解码为 `[scriptblock]::Create` 后点源执行；`--fresh` 一次性执行用 `powershell.exe -NoLogo -NoProfile -NonInteractive -Command <script>`，脚本最前加同一输出编码语句；偏差见文末备案第 11 条），POSIX `$SHELL -i`/`sh -i`；**哨兵由 host 单方实现**（PS: 回显 `__QR_<uuid>__` 并读至哨兵；POSIX 同型）；**退出码口径（多语句脚本）**：原生命令报 `$LASTEXITCODE`；脚本内 cmdlet 错误以**执行前后错误集合差量**判定（`$Error` 计数比对，避免旧错误残留误判）——**混合优先级：原生命令非 0 → 透传该值；原生命令为 0 但错误集合差量非空 → 非 0；**JSON 编解码错误响应为 `{id, error}` 不杀进程。
  - `audit.go`：**两阶段**——执行前发 `cmd{phase:start, id, text}` 控制帧，**等待服务端 ack 帧才执行**（ack 超时/失败 → 暂停接受新命令，UI/日志可见「审计通道不可用」）；完成后发 `cmd{phase:result, id, exit}`，**等待 result 落盘 ack（`ack{id,phase:result}`）后才接受下一条命令**（失败回 `cmd-error` → 同样暂停）；**背压契约：前一条结果未持久化确认，下一条命令不执行**；该等待有界（最多 `--audit-timeout`，默认 10s，会话结束立即返回），超时只拒绝本次操作、不暂停会话；准入等待与 start ack 两段各约 `--audit-timeout`，控制帧写入本身另有 10s 上限，理论最坏约 2×`--audit-timeout` + 10s（默认约 30s）；**审计记录以 (session, id, phase) 标识且命令身份绑定请求内容**：同 id 不同请求内容 → 服务端拒绝（host 收错误帧不执行），相同请求重试 → **未结算时**幂等返回已有状态（已结算后再来的同 id start 一律拒绝：同内容记 replay 标记、异内容记 conflict 标记，现行口径见 [docs/audit.md](audit.md) 的 command-start / file-start 段），新执行用新 id（REPL 侧保证递增）。
  - TTL：接受会话 deadline（批准时刻起算，来自服务端控制帧），到期主动关闭 SSH 与子进程树（Windows：taskkill /T /F 自启子树；POSIX 进程组 kill）。

- [ ] **Step 1: 失败测试** — sshd_test：正确/错误 agent 公钥认证通过/拒绝；JSON 行 round-trip：`echo hello` 得 `{done:true, exit:0}` 含 hello；**多行脚本**（含换行的 cmd）完整执行不被拆；含引号命令、中文输出（UTF-8 断言）；**退出码口径**：原生命令真实退出码（`exit 3` 得 3）、纯 cmdlet 失败报非 0 且不沿用上一个原生命令的码、**多语句脚本「cmdlet 失败后跟成功语句」报非 0**、**之前有旧错误本次干净执行报 0**（错误集合差量）；**混合顺序：cmdlet 失败后跟成功的原生命令 → 非 0；原生命令非 0 后跟成功 cmdlet → 透传非 0**；audit_test：start→ack→execute→result→**result-ack→下一条命令**背压顺序；**无 start-ack 不执行**；**result 落盘失败（cmd-error）→ 下一条命令不执行**；ack 迟到后恢复；**同 id 不同内容被拒**、相同请求重试在未结算时幂等返回、start/result 各自重放后记录数与真实执行次数一致（结算后端到端行为以 [docs/audit.md](audit.md) 为准：已结算同 id 重放拒绝并记 replay/conflict 标记）；跨会话同 id 不串（假服务端断言）。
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
- Consumes: Task 3 服务端、Task 7 host 能力；Task 1 `Dispatch`（握手与运行期同一实例，经 Control() 收 ready）。
- Produces:
  - `agent connect <链接>`：解析展示链接取 token（**仅本地解析，不 GET**）→ WSS 连 `/ws/agent` → **Upgrade 后复用同一 Dispatch，先经其 `SendControl` 发送首帧 `agent-hello{token, pubkey}`** → 经 Dispatch.Control() 收 ready **`{session_id, host_pubkey}`（pin 来源=ready 帧携带的会话绑定 host 公钥）** → HostKeyCallback 只接受该公钥，不匹配在执行任何命令前终止（P0 回归测试钉住）→ REPL（**两层 schema 映射契约**）：
    - REPL 层：JSON 行请求 `{"op":"exec","id":1,"cmd":"..."}` / `{"op":"push","id":n,"local":...,"remote":...,"force":false}` / `{"op":"pull",...}` / `{"op":"quit"}`；糖：裸行 `exec <单行命令>` 自动包 JSON。
    - 映射：`exec` → SSH shell JSON 请求 `{id, cmd, fresh?}`（同 id 关联，响应 `{id, done, stdout_tail, stderr_tail, exit}` 原样透传 stdout）；`push/pull` → **本地 SFTP 客户端路径**（不经 shell 通道），完成/失败回 `{id, done:true}`/`{id, error}`；SFTP 失败不影响 shell 通道。
    - 输出：JSON 行响应透传 stdout（AI 友好）；无效链接/认证失败退出码 2。
  - `--fresh`：单命令通道即执行即关。

- [ ] **Step 1: 失败测试** — 进程内整链（httptest server + host goroutine + REPL 注入 buffer）：JSON `exec echo a` 得响应含 a、exit 0；**多行 cmd**（含换行）完整执行；两条 exec 间状态保持（`cd /tmp` 后 `pwd`，POSIX；Windows 语义用 env 设值断言）；push/pull 走通且 **push 失败（目标冲突不加 force）回 `{id,error}` 不影响后续 exec**；无效链接退出码 2；**首帧 agent-hello 先于 ready 到达**（顺序断言）；**ready 携带的 host key 错误/被替换时无任何命令执行**（P0 回归，含 relay 发错 key 的构造）。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** `go test ./internal/agent/ -race -v` PASS。
- [ ] **Step 5:** Commit `feat: agent CLI with first-frame auth and JSON-line REPL`。

### Task 10: 服务端组装与审计持久化

**Files:**
- Create: `cmd/server/main.go`（配置：`--port`=8080、`--external-url`、`ADMIN_PASSWORD`（env only，无 flag）、`--downloads-dir`、`--data-dir`、`--session-ttl`=30m、`--token-ttl`=5m、`--code-ttl`=10m、`--trusted-proxy-header`，以及可调预算 `--handshake-timeout`、`--max-inflight-handshakes`、`--max-handshakes-per-source`、`--register-burst`、`--register-refill`、`--max-pending`、`--max-auth-failures`，后七项另有 `QUICKRELAY_*` 环境变量且默认值不变；优先级为显式 flag > 环境变量 > 默认，实际生效值非法则启动失败；未配置信任头时启动打单 key 限速告警，配置时打 info 要求边缘覆盖该头）；审计 JSONL 落盘（`data-dir/audit.jsonl`：开始/结果/会话事件/控制台操作四类记录）
- Test: `internal/relay/integration_test.go`

**Interfaces:**
- Consumes: Task 2–5、7、8。
- Produces: `server` 单进程 = 3 个路由组（ws/console/dl）+ `AuditWriter/Reader`（JSONL 追加 + fsync 语义；开始记录确认 = 落盘成功后回 ack）；控制台操作（登录成功/失败、批准、重签）与会话事件（注册/关闭及原因）入审计。

- [ ] **Step 1: 失败测试** — 整链回归：注册→登录→批准→agent 接入→exec→审计文件含开始+结果两条且可对账、无 token/码明文；写盘失败注入（只读目录）时 **start 与 result 的 ack 均不发**、host 暂停、下一条命令不执行（与 Task 3 的 cmd/ack 路径为**同一协议路径**的端到端版，Review Focus #5）；断线中断的会话审计含「结果未知」；**审计记录 (session,id,phase) 全局唯一、跨会话同 id 不串**。
- [ ] **Step 2:** 期望 FAIL。
- [ ] **Step 3:** 实现。
- [ ] **Step 4:** `go test ./... -race` 全绿；`go vet ./...` 干净。
- [ ] **Step 5:** Commit `feat: server assembly with durable two-phase audit`。

### Task 11: 构建与发布（部署烧录、manifest、签名槽位）

**Files:**
- Create: `build/versioninfo.json`（goversioninfo 输入）、`build/windows-manifest.xml`（requireAdministrator）、`build.sh`（交叉编译 **host 5 目标 + agent 5 目标 + server**；**`--server-url <url>` 经 ldflags 烧录**，文件名带 deploytag；生成 SHA256SUMS）；`.github/workflows/release.yml`（固定 Go 版本、`-trimpath`、可选签名步骤注释槽位）
- Test: 构建产物断言

- [ ] **Step 1:** `./build.sh --server-url https://example.com --deploytag demo` 产物齐全（**host/agent/server 清单逐项断言**）；manifest 已嵌入——**校验用 UTF-16LE 感知方式**（goversioninfo/resource 解析，或 `strings -e l`），普通 `strings | grep` 不可靠；ldflags 烧录验证（`host --print-server` 输出 URL）。
- [ ] **Step 2:** workflow 用 **`workflow_dispatch` 手动触发「仅构建并上传 artifact」的验证路径**（不创建公开 tag/Release，避免公开发布副作用不可撤回——正式 Release 只在主人确认的发布时打）；run 绿、artifact 清单齐全（host/agent/server + SHA256SUMS）。
- [ ] **Step 3:** Commit `build: deployment-pinned builds, UAC manifest, signing slot`。

### Task 12: 部署文档与容器化

**Files:**
- Create: `Dockerfile`（多阶段、非 root、只含 server）、`deploy/docker-compose.yml`、`deploy/nginx.conf.tmpl`、`deploy/Caddyfile.tmpl`、`docs/deploy-paas.md`（**Fly.io 正式验证**：$PORT 明文 WS、审计持久存储条件（临时盘平台如实披露审计随实例生命周期）、冷启动时间与 host 唤醒预算的匹配；Railway/Render/Koyeb 列社区适配示例，不承诺正式支持）、`docs/deploy-domain.md`（CF 代理/DNS-only、阿里云 DNS、DNSPod）、`docs/threat-model.md`（从 spec 威胁模型表落地：边缘/服务端/host/agent 可见性与失陷影响）、`README.md` 完整版（首屏四样、快速开始、无 emoji、反目标声明）
- Test: `docker build` 成功；`docker compose config --quiet` 退出码 0（输出可能含插值变量，只看退出码不贴输出）

- [ ] **Step 1:** docker build + compose 校验通过。
- [ ] **Step 2:** README 对照 spec 验收更新（含威胁模型链接）。
- [ ] **Step 3:** Commit `docs: deployment guides, threat model, container image`。

## 里程碑之外（协调者职责，非 worker 任务）

- 设计与计划已过第 1 轮双路评审（NO-GO → 修订 v5/v2），需换人或原评审者复评至 P0–P2 清零。
- 代码完成后两路独立评审（subagent + Codex），P0–P2 清零；spec 红线（无混淆/无持久化/日志脱敏/令牌不进 URI）逐条对照。
- 真机验收（验收标准 1–8）由协调者与主人安排测试机执行。

## 实现偏差备案（2026-12-15，代码评审第 2 轮两路一致裁决）

以下各处与冻结计划的字面描述不一致，经两路评审者独立实验/推演确认理由成立，按当前实现为准、契约记录在此：

1. **POSIX shell 不加 `-i`**（计划 Task 7 原文 `$SHELL -i`/`sh -i`）：实测 `/bin/bash -i` 在管道下向 stderr 输出 job-control 诊断、提示符与命令回显（262 字节），会污染 JSON 行协议与操作员输出；非交互长驻 shell（`$SHELL`/`sh`）stderr 为 0 字节且状态保持、多行脚本测试通过。副作用：`.bashrc` 不加载，部署文档注明。
2. **console `NewMux` 返回 `*Mux` 而非 `*http.ServeMux`**（计划 Task 4 原文）：裸 ServeMux（Go 1.27）对 `/dl/../x` 返回 307 重定向而非计划要求的 404，需要在 ServeMux 清理路径之前拦截原始路径，故用满足 http.Handler 的自定义封装。随 R7 修复，原始路径校验前移到 server root 层。

3. **clientIP 取最右一跳**（R3 修复实现取舍，协调者 2026-12-15 裁决采纳）：修复清单原文写「保持取首项」，但追加式反代语义下首项可被客户端伪造，无法满足「伪造首项不影响预算」的反例测试；取最右一跳（可信反代写入/追加的最后一项）在覆盖式与追加式两种代理行为下均不可伪造（单层可信入口假设）。随附 nginx/Caddy 模板已同步改为覆盖式写入。
4. **cookie `Secure` 随外部地址 scheme 条件化**（2026-12-15 局域网 HTTP 部署实测阻塞，Task 4 措辞同步修正）：计划原文固定 `Secure`，明文 HTTP（局域网、无 TLS 边缘）下浏览器与 curl 都不回传 cookie，登录后 `/console` 反复 302 回 `/login`，控制台不可用。改为仅 `external-url` 为 `https://` 时设置 `Secure`，`http://` 不设；`HttpOnly` 与 `SameSite=Strict` 与 scheme 无关。登出清除 cookie 按同一分支设置 `Secure`，否则 HTTP 下清不掉旧 cookie。`cmd/server` 启动时校验 `--external-url` 的 scheme 仅接受 `http`/`https`（且必须有 host），异常值直接启动失败，不静默降级。

5. **文件传输审计的实现补充**（2026-12-16，81.4 局域网实测发现 push/pull 无审计记录后补齐；Task 8/10 相关契约同步扩展）：
   - 冻结计划的审计契约只覆盖 shell 命令，实际 SFTP 子系统此前用 `sftp.NewServer` 裸跑，push/pull 完全无记录。现改用 `sftp.NewRequestServer` + `Handlers`，`FileGet`（pull）/`FilePut`（push）以与命令相同的两阶段语义审计：start（方向、远端路径）落盘确认后才返回文件句柄（传输数据前背压），result 携带字节数、sha256 与状态；start 落盘失败拒绝本次传输并进入既有「审计不可用暂停」；result 落盘失败时数据已经传完，本次报错、结果未确认（会话结束时补 unknown），后续传输与命令暂停。断线中断不伪造结果、由 relay 在会话关闭时补记 `unknown`。
   - **`sftp.NewLocalFileSystem` 在 pkg/sftp v1.13.6 不存在**（计划草稿的实现提示有误）：本地文件系统的四个 handler 在 `internal/host/sftp.go` 按库内置 server 的语义自行实现（打开标志、Setstat/Rename/Mkdir/Symlink、List/Stat/Lstat/Readlink/RealPath），不新增依赖。Setstat 按内置 server 的顺序处理 size → permissions → acmodtime → uid/gid，首个失败即返回其错误；`Open` 的读写句柄通过 `OpenFileWriter` 保留原 server 能力。
   - 文件帧与控制帧共用 `FrameCmd`，用 `kind:"command"` / `kind:"file"` 区分；ack 带同一 `kind`，两族各自使用独立的 id 空间（文件 id 由 host 会话内自增，避免与 agent REPL 的命令 id 混淆）。审计 JSONL 新增 `file-start` / `file-result` 两类记录，控制台审计页按会话展示文件传输表格（时间、方向、远端路径、字节、sha256 前 16 位、状态、失败原因）；`file-result` 的 `reason` 字段自 2026-12-17 起携带失败原因（见第 12 条）。
   - 已知边界：SFTP 的 `FileList`（list/stat/readlink）、`Mkdir` 与 `Setstat` 的非 Size 属性（chmod/chown/时间）不审计，审计不能证明没有枚举目录。破坏性 `FileCmd` 已由 2026-12-16 追加备案（第 9 条）纳入。传播路径只记远端路径，不记文件内容与 agent 本地路径；stat/sha256 使用映射后的本地路径，审计字段保持 SFTP 远端路径（Windows `/C:/...` 与 `C:\...` 都能正确收尾）。
   - 结束时的内容 sha256 在句柄关闭时流式计算；超过 256 MiB 记 `sha256_skipped` 与原因，避免审计收尾阻塞在大文件重读上。pkg/sftp 客户端的 `Create()` 走读写句柄，按创建/截断标志记为 `push`；其他随机读写句柄记 `rw`，字节数为双向 I/O 量、不做文件大小对账。
   - agent REPL `quit`/`exit` 以及输入 EOF（例如 stdin 管道关闭）都会在退出前发送 `bye` 控制帧，relay 据此把关闭原因记为 `agent-quit`；没有 `bye` 的异常断线仍记 `agent-lost`。
   - relay 重启/停机结算：启动加载日志后，把上一进程遗留的 `running` 命令/文件记录补记 `unknown`，未关闭会话记 `closed`（原因 `relay-restart`）；SIGTERM 时先按 `relay-shutdown` 关闭全部会话（在途记录即由会话关闭清扫记 `unknown`）再停 HTTP、关审计文件。若 start 行写入成功而 fsync 失败，本进程内存里没有该记录（relay 未 track），重启加载能看到这一行并由结算补 unknown；同一进程内不会补，这是「先落盘后确认」语义的取舍。
   - 会话级上限：每个会话同时打开的审计文件句柄上限 64（超出返回「并发文件传输过多」）；审计结果等待同时监听会话上下文，会话结束立即返回，不拖住 Serve 收尾。

6. **`bye` 的线格式**（2026-12-16 评审 r1）：spec 写的是控制帧 `kind:"bye"`，实现使用独立的 `FrameBye` 帧类型（`internal/proto/frame.go`），relay 在 agent 控制帧循环中识别。语义相同（表明正常退出、会话仍立即拆除、关闭原因 `agent-quit`），区别只在帧类型而非 JSON `kind` 字段；无需协议兼容层。

7. **部署顺序与未声明 `file-audit` 的边界**（2026-12-16 评审 r2；2026-12-26 改为真协商，item 225 条目 6；同日评审 R1 按两类服务端收窄）：新 host 的 `kind:"file"` 审计帧依赖 relay 的 kind 路由与带 kind 的 ack。原先协议没有能力协商，只靠部署顺序兜底；现改为真协商（`proto.CapabilityFileAudit` = `file-audit`）：新 relay 在注册确认帧（`registered`）的 `capabilities` 字段里回显自身能力，host 以该回显为唯一探针（2026-12-27 评审 X8：host 不再在 hello 里声明 `file-audit`——relay 侧没有消费者，无消费者的声明只会给将来的 relay 留下按缺失拒绝 host 的把柄）。对面未声明（无 `capabilities` 字段，或字段在但列表不含 `file-audit`）时，host 在打开传输文件或执行纳入审计的破坏性文件命令之前明确拒绝并返回可读中文提示（提示升级服务端后重新启动 host），**不发出任何 `kind:"file"` 审计帧**、不进入「等不到 ack → 暂停会话」路径、不占文件传输槽位；命令族（`cmd` 帧）不受影响。未声明有两种服务端形态，行为不同而握手分不出：比 kind 路由更早的版本会把文件帧当命令 start/result 记录（文本为空）且 ack 无 kind，此时拒绝是保护；已按 kind 正确记账但不回显能力的版本（#55 之前的 main）本来能工作，此时拒绝是保守取严。两类都在升级 relay 后恢复（或给 host 显式开 `--allow-legacy-file-audit`，代价见 [`known-limitations.md`](known-limitations.md)「relay 未声明 file-audit 能力时的文件操作拒绝」）；当前 host 不自动重连，需重新运行 host 让它重连。残余副作用：agent 侧 push 在闸门之前仍会先 `Stat` 目标、按需 `MkdirAll` 父目录（`Mkdir` 不在受审计集合内）；被能力判定拒绝的会话上 `Mkdir` 与不带 Size 位的 `Setstat`（chmod/utimes/chown）随同一判定被拒，被拒的 push 只剩只读探测——目标与各缺失层级各一次 `Stat`、再加最深那个已存在的层级一次 `Stat`、`Mkdir` 被拒后一次 `Lstat` 回查（数量随路径深度变化，不承诺一次），不会留下空目录、不会改动元数据；不会有字节写入目标文件，也不会留下被误记为已审计成功的记录。旧 host（hello 不声明该能力）接新 relay 照常工作，新 relay 不因对端缺声明而关会话或拒服务；新 relay 的 `registered` 新增字段对旧 host 无害（旧 host 用默认 `json.Unmarshal` 解析，未知字段被忽略）。部署顺序仍建议**先升级 relay、再升级 host**：混跑时表现为可见拒绝而不是静默出错，但文件传输要等 relay 升上来才可用。

8. **SFTP request-server 的路径语义边界**（2026-12-16 评审 r2，架构限制，不改实现）：`Fstat`/`Fsetstat` 由请求携带路径而不是句柄，若客户端在打开句柄后 `rename` 了该文件，后续 `Fstat`/`Fsetstat` 可能作用到同路径的新文件；`FileList` 分页（offset 翻页）每次重读整个目录再切片，大目录翻页是 O(n²)，未做句柄级快照缓存。两者只影响非审计路径的元数据操作，不影响 put/get 的审计记录。

9. **破坏性 FileCmd 纳入审计**（2026-12-16 评审后主人拍板）：`Remove`、`Rmdir`、`Rename`/`PosixRename`、带 Size 的 `Setstat`（截断）、`Symlink`、`Link` 复用 `kind:"file"` 两阶段通道审计：start 的 `dir` 记操作标签（remove/rmdir/rename/truncate/symlink/link）、`path` 记远端路径、`target` 记改名/链接目标；start 未确认不执行文件系统变更，result 记 `completed`/`failed`（`failed` 自 2026-12-17 起带一行清洗后的 `reason`，见第 12 条），result 未确认时操作已发生、本次报错并进入既有暂停语义。文件操作与 put/get 共用会话内自增 id，断线在 start 与 result 之间由会话关闭清扫补 `unknown`。控制台方向列显示「删除/删除目录/改名/截断/符号链接/硬链接」，改名与链接显示 `path → target`，无字节与 sha 的记录显示「-」。`FileList`、`Mkdir` 与非 Size 的 Setstat 维持不审计：审计不能证明没有枚举目录，mkdir/chmod 等非破坏性操作不记。

10. **评审 r3 登记的已知边界**（2026-12-16，均不改行为）：
   - 会话关闭路径的审计写入是同步 fsync；运行期关闭仍是异步订阅回调，但停机路径会在关审计文件前等待 teardown 订阅者完成：drain 槽位在会话标记 closed 的同一次加锁内预占，因此卡在同步 OnSessionEvent（关闭记录 fsync）的 Close 也会被等待；`WaitCloseSubscribers` 封口后不会再异步启动新订阅者，封口后的关闭同步执行订阅者，不会丢弃。只有进程被强杀或崩溃、走不到停机路径时，最后一条 unknown 才可能留到下次启动以 `relay-restart` 结算（自愈）。
   - relay 的在途记录上限（每会话 64 文件 / 64 命令）拒绝时向 host 回 audit-unavailable，host 进入 hardPause；正常 host 先被自身 64 并发上限拦住，只有非合规或旧客户端能触发。
   - 审计文件是单文件 JSONL 追加、无轮转，启动全量加载到内存；单实例假设下可接受，长期运行需要外部归档。
   - host 的 `auditSeen` 通道改为阻塞发送，由连接 context 兜底解除；readLoop 可能在会话结束前短暂等待。
   - 无 Windows CI 实跑；Windows 用例只做交叉编译。
   - 句柄关闭后按路径计算 sha256，与并发替换文件存在竞争；RW 句柄指向已 unlink 的文件时 finish 记 failed（失败而非伪造成功）。
   - 元数据句柄（FileList/Stat/Readlink 等）无并发上限，属 pkg/sftp 库行为。
   - `Remove` 失败会被 pkg/sftp 客户端重试成 `Rmdir`，一次删除可能产生两条 failed 审计记录；这是真实操作序列，排障时注意。
   - 既有偶发失败 `TestExpiredPairingCodeIsClientError`（janitor 与 Approve 竞态，偶发 409/400）已随过期码口径修复消除：回收前后两条路径都返回 `ErrCodeExpired`，该测试同时断言过期文案。

11. **Windows PowerShell 包装改为 `-NonInteractive` + base64 单行 scriptblock 点源**（2026-12-17，81.205 真机实测；计划 Task 7 原文只写 `powershell.exe -NoLogo -NoProfile -Command -` + UTF-8 预热行）：
    - PS 5.1 `-Command -` 的 stdin 读取器在进程启动时按控制台代码页（中文 Windows 为 936/GBK）创建，预热行设 `[Console]::InputEncoding` 对已创建的读取器无效（还会改共享控制台 CP，影响同控制台的其他进程）；不加 `-NonInteractive` 时管道 stdin 每读一行都往 `$Error` 写异常记录，`$Error` 差量判定把所有干净命令判成 exit 1。
    - `-Command -` 逐行执行，多行块（`if (...) { ... }`）与 here-string 会被静默丢弃。改为每条命令把 UTF-8 原文 base64 成纯 ASCII 单行，在 PowerShell 侧解码为 `[scriptblock]::Create` 后点源执行（变量/函数/当前目录跨命令保持）；每条包装语句都是完整单行，解析错误与 `throw` 由 try/catch 转 `Write-Error`，退出码规则不变。
    - 预热行只保留 `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8`（输出编码与原生子进程继承的控制台代码页）；fresh 一次性执行用 `powershell.exe -NoLogo -NoProfile -NonInteractive -Command <script>`，脚本最前加同一输出编码语句。
    - 已知取舍（错误「所在位置」指向含 base64 的包装行、持久命令 `exit N` 结束整个 PowerShell 进程且后续命令在新进程执行）见 README「已知限制」与 `docs/deploy-lan.md` 第 9 节。


12. **文件失败原因进入审计**（2026-12-17，81.205 真机验收发现「拉取不存在的远端文件」只记 `status:"failed"`、没有任何原因）：
    - host 的 `FinishFile` / `FinishFileCmd` 增加 `reason` 参数，`auditFrame` 增加 `reason` 字段（`omitempty`）；`internal/host/sftp.go` 在三条失败路径上传入操作错误——句柄打开失败（`open` 错误）、传输收尾失败（关闭错误、传输中途的第一个 I/O 错误（例如磁盘写满）或 `os.Stat` 错误）、破坏性 `FileCmd` 执行失败（`Remove`/`Rmdir`/`Rename`/`Symlink`/`Link`/截断的错误）。`os.Stat` 失败时 `reason` 记 stat 错误文本，「无法读取文件」是 `sha256_skipped` 的值；没有具体错误可写时（短传）`reason` 用固定文案「传输未完成」，relay 重启结算的 `unknown` 记 `relay-restart`。成功路径传空串，旧 host 不发该字段，relay 原样透传载荷、console 缺字段按空原因处理，记录仍然有效。
    - 原因文本按 `internal/host/audit_reason.go` 清洗：只取错误本身（不含操作员命令原文），换行/制表符与其他控制字符及格式字符（如 bidi 覆盖符、零宽连接符）折叠成单个空格并保持单行、两端去空白，超过 200 字节按 UTF-8 字符边界截断并加「…（已截断）」标记；错误里的原生路径改写回审计记录的远端路径拼法，保持「只记远端路径」的既有边界。
    - console 的 `RecordFileResult` 解析可选 `reason` 并写入 JSONL 的 `reason` 字段；重放幂等与冲突判定同样比较 `reason`（同 id、同结果、不同原因记 `file-result-conflict` 并报错）。审计页新增「失败原因」列，`failed` 与 `unknown` 行显示原因（`relay-restart` 显示为「服务端重启结算（relay-restart）」），由 `html/template` 转义，错误文本不会被当标记。
    - 命令（exec）的失败原因**不进**审计：命令失败由退出码表达，把 stderr 写进审计会带出用户输入与可能的敏感信息，保持原口径。


13. **被中断的命令当场补记 unknown 结果**（2026-12-19，R1 全量评审修复 F9；修订第 10 条登记的「在途上限耗尽后硬暂停」边界）：
    - host 在 shell 通道被运维端关闭（Ctrl-C 中断）时，若会话仍存活，立即补发一条 `kind:"command"`、`phase:"result"`、`status:"unknown"`、`reason:"命令被中断"` 的审计帧（不带 `exit`），relay 落盘确认后清除该命令的在途记录并回 ack；不再等会话关闭时由清扫补 unknown。会话本身已结束时仍由关闭清扫负责。
    - 动机：原来每次中断都留下一条在途 start，累计 64 次后 relay 的每会话在途上限拒绝后续所有 start，host 收到 cmd-error 后硬暂停整个会话。host 侧单测（64 次中断后第 65 条命令执行成功）与整链集成用例（真实 relay + 真实 console AuditLog，断言 64 条 `status:"unknown"` + `reason`）都覆盖。
    - console 的 `RecordCommandResult` 接受可选 `status`/`reason`：`status:"unknown"` 时记录 unknown + 原因且不写 `exit`，重放幂等与冲突判定改为比较完整结果（退出码或状态+原因），审计页命令表新增「说明」列。
    - 命令（exec）的失败原因仍不进审计；本条只覆盖中断这一无退出码的非正常结果。


14. **破坏性 FileCmd 与传输共用槽位；relay 在途上限拒绝只拒本次操作**（2026-12-19，R1 全量评审修复 F10；修订第 10 条中「拒绝时向 host 回 audit-unavailable，host 进入 hardPause」的口径）：
    - host 的 `BeginFileCmd` 此前不占 `MaxOpenFileTransfers` 槽位，64 个打开传输 + 1 条 FileCmd 会让 relay 的 kind=file 每会话 64 条在途上限拒绝该 start；现在 `BeginFileCmd` 与 `BeginFile` 共用同一槽位并在 `FinishFileCmd` / `AbandonFile` 释放，合规 host 不会触发 relay 的在途上限。
    - relay 因在途上限拒绝 start 时发 `cmd-error {reason:"too-many-pending", kind, id}`（持久化失败仍是 `audit-unavailable`）；host 按 (kind, id) 路由给等待中的那次 begin，返回 `errAuditRefused` 并只拒绝该次操作，不设置 auditFail、不 soft/hard pause 整个会话；其他 cmd-error（含持久化失败、result-without-start）仍走原暂停路径。
    - 测试：host 端 BeginFileCmd 满额/释放/与 BeginFile 共用预算、按 key 路由的拒绝不暂停会话；relay 端拒绝帧载荷带 reason/kind/id；host readLoop 把 too-many-pending 与审计不可用分开。


15. **审计帧路径截断与超限只拒本次操作**（2026-12-19，R1 全量评审修复 F11）：
    - `path`/`target` 此前没有截断兜底：一个 60 KiB 级、或约 11 KiB 全为 `<`/`&`（JSON 转义 6 倍放大）的远端路径会把 file 审计帧顶过 `proto.MaxControlFrame`，`Dispatch.SendControl` 返回 `ErrControlFrameTooLarge`（帧根本没发出），`auditGate.abort` 置 `paused` 而永远等不到可解除该状态的 ack，会话进入不可恢复的软暂停。
    - 现在 `auditFilePaths` 与命令文本同口径限长（`auditPathBudget`/`auditTargetBudget` 合计留出帧信封余量，按 UTF-8 字符边界保留前缀并加「…（路径过长，已截断）」标记，start/result 使用同一份截断值）；`beginKind` 另外把 `ErrControlFrameTooLarge` 当调用方错误：`abortRefused` 清掉本次 pending start 并返回 `errAuditRecordTooLarge`，不置 paused/hardPaused。
    - 未加路径哈希字段（与命令文本的 `text_sha256` 不同）：审计只保留前缀与截断标记，理由与边界见 `docs/audit.md`（原 README「审计记录」）。
    - 测试：真实 SFTP 会话里拉取超长路径 → 该次传输失败、审计帧在 64 KiB 内、同会话后续传输仍可用；`beginKind` 直接投喂超限帧 → 返回 `errAuditRecordTooLarge`、门控不暂停、pending start 不残留。

16. **POSIX shell 选择按白名单回退**（2026-12-19，R1 全量评审修复 F14）：
    - 此前 `$SHELL` 原样使用（备案第 1 条的非交互长驻 shell）；csh/tcsh 等非 POSIX shell 对 `exec 9>&1`/`>&9` 的解析不同（csh 的 `>&` 是合并 stdout/stderr 到文件），哨兵永远不到达，第一条命令即挂起直到通道断开。
    - 现在只看 `$SHELL` 的程序名（basename）是否在白名单（sh/bash/dash/ksh/mksh/pdksh/lksh/zsh/posh/yash），不在则回退 `/bin/sh`；回退会在 host 日志与 host 窗口各提示一次「忽略不支持的 SHELL=…，改用 /bin/sh」，不静默。`--fresh` 的 `-c` 一次性命令与持久 shell 用同一选择。
    - 测试：`SHELL=/bin/csh` 时 `startPersistentShell` 启动的 shell 能完成命令并返回哨兵（修复前实测 3s 超时）；白名单表的逐项断言。

17. **push 改走只写打开，create 路径补大小核对**（2026-12-19，R1 全量评审修复 F15）：
    - 此前 agent 的 `PushWithOptions` 用 `p.Create`（读写打开），host 的 `OpenFile` 把带 create/truncate 标志的句柄记 `push` 但 `verifySize=false`；覆盖写时「最终文件大小 ≠ 已写最高偏移」的短传在审计里记 `completed`（如对 100 字节文件写 50 字节即关闭，记 completed/bytes=50），与 README「短传 → failed」表述不符。
    - 现在 agent push 改用 `p.OpenFile(remote, O_WRONLY|O_CREATE|O_TRUNC)`（只写打开，主机端走 `Filewrite` 并 `verifySize=true`）；host 的 `OpenFile` 对 push 类句柄（带 Creat/Trunc）同样开启大小核对（`rw` 句柄仍不核对）。
    - 边界（已写进 README）：SFTP 打开请求不携带期望大小，host 无法发现「客户端本打算写 N 字节、只写 M 字节即正常关闭」；这类句柄仍按实际到达内容记 `completed`（bytes/sha256 为实际内容）。短传核对覆盖的是存在参照的大小不一致：pull 对照磁盘文件、覆盖写对照文件现有大小。
    - 测试：raw SFTP 客户端对 100 字节文件 `OpenFile(O_RDWR|O_CREATE)` 写 50 字节即 Close，修复前记 completed/bytes=50，修复后记 failed/「传输未完成」；`TestPushOpensWriteOnly` 断言 push 的 SSH_FXP_OPEN pflags 为 WRITE|CREAT|TRUNC 且不带 READ（修复前 0x1b 带 READ）。

18. **build.sh 的 manifest 校验改为解析 PE 资源 + XML 校对**（2026-12-19，R1 全量评审修复 F18）：
    - 此前只对整份可执行文件做 `requireAdministrator` 的 ASCII/UTF-16 子串扫描：二进制里任何一处该字符串（Go 字符串常量、注释、旧资源）都能让它通过，无法证明它位于 `requestedExecutionLevel` 元素里，也查不出并存的 `asInvoker`。
    - 现在由 `build/check_manifest.py` 解析 PE 头与 `.rsrc` 资源目录树，取每个 `RT_MANIFEST`（type 24）资源体，按 XML 解析后要求每个 `requestedExecutionLevel` 都是 `level="requireAdministrator"` 且 `uiAccess="false"`，且资源文本中不出现 `asInvoker`/`highestAvailable`；没有 `RT_MANIFEST` 资源或解析失败直接报错。版本资源校验（精确 `RAW_VERSION` UTF-16LE）保持不变。
    - 测试：`build_manifest_test.go` 合成 PE fixture 覆盖合法 manifest、asInvoker + 干扰字符串、UTF-16LE 干扰串、`uiAccess="true"`、`highestAvailable`、多份 manifest 之一为 asInvoker、缺元素、非 XML、无资源目录、非 PE；另有真实 goversioninfo + `go build` 生成的产物（工具缺失时 skip）。本机注入实测：manifest 改成 `asInvoker`（附 `<!-- requireAdministrator -->` 注释）后 `build.sh` 以「manifest resource 1 requests level="asInvoker"」退出 1，同一产物跑旧子串检查仍通过；还原后 `build.sh` 输出 `manifest ok` 并通过。

19. **hello 的 os/arch/version 与 hostname 同口径清洗，控制台渲染再兜一层**（2026-12-19，R1 复评 N1）：
    - R1 评审修复只清洗了 hello 的 hostname（F5）：同一 hello 的 `os`/`arch`（及 `version`）仍原样进 `Store.Register`，而控制台「系统」列的 `platformLabel` 在未知组合时回退 `goos+"/"+goarch` 原样输出，`hostHelloProblem` 只查字段长度——恶意 host 可把控制字符与 bidi 覆盖符塞进 os/arch/version，在待批准列表里视觉伪装。
    - 现在 F5 的清洗函数改名导出为 `relay.SanitizeDisplayText`，hello 的 hostname/os/arch/version 四个展示字段在入库前统一走它；控制台的 `platformLabel` 在匹配与回退之前对 os/arch 再调一次同函数（幂等），使旧版本入库的脏值也进不了页面。
    - 测试：relay 侧 hello 带 U+202E/控制字符的 os/arch/version → 入库值为清洗后文本；console 侧直接以脏 os/arch 入库并渲染待批准列表 → 页面不含 U+202E，标签按清洗后的值显示（去掉任一层清洗，对应用例变红）。
    - 2026-12-19 P3 批（A2）：清洗下沉——`Store.Register` 对四个展示字段再清洗一次（幂等，绕过 hello 入口直接调 store 也得到干净值）；console `AuditLog.apply`（载入）与 `Sessions()`（渲染）对 `Hostname` 再清洗一次，升级前写入 audit.jsonl 的脏 hostname 不再进审计页。测试：`TestRegisterSanitizesDisplayFields`、`TestAuditPageSanitizesLegacyDirtyHostname`（去掉任一层清洗对应用例变红）。

20. **被中断的传输当场补记 unknown 结果**（2026-12-19，路线 3 复评 N2；与第 13 条对命令侧的同类修复）：
    - 此前 `fileTransfer.finish()` 的 interrupted 分支只调 `AbandonFile` 释放 host 侧槽位、不发 file result，relay 的在途记录要留到会话关闭才由清扫补 unknown；同一会话内累计 64 次中断传输后，relay 的每会话 file 在途上限会拒绝后续所有 file 类 start，进而触发 host 的暂停路径。
    - 现在 `AbandonFile(ctx, id, dir, path, reason)` 在会话仍存活（ctx 未取消）时与 `FinishFile` 同路发送 `kind:"file"`、`phase:"result"`、`status:"unknown"`、`reason:"传输被中断"` 的记录（不带 `bytes`/`sha256`，路径按既有口径截断），relay 落盘确认（ack）后清掉该传输的在途记录；会话本身已结束（ctx 已取消）时只释放本地槽位，仍由 relay 的关闭清扫补 unknown。
    - 测试：`TestInterruptedTransferReportsUnknownWhileSessionAlive`（中断后必须写出 status unknown / reason 传输被中断的 result 帧、槽位释放、门控不暂停、下一条传输可被接纳）、`TestInterruptedTransferAtSessionEndLeavesResultToSweep`（ctx 已取消时不写结果帧、只释放槽位）；`TestInterruptedTransfersReleaseOpenSlots` 改为按 relay 行为 ack 掉 unknown 结果。

21. **构建/发布校验收紧：版本资源结构校验、PE 资源遍历有界、发布地址 URL 解析**（2026-12-19，R1 第二轮复评 P2；修订第 18 条中「版本资源 UTF-16LE 校验」的口径）：
    - `build/check_version.py` 按 PE 版本资源结构严格校验：`VS_VERSION_INFO` 根节点须带合法的 52 字节 `VS_FIXEDFILEINFO`（signature 0xFEEF04BD、dwStrucVersion 0x00010000），`StringFileInfo` 必须是根的直接子节点，每张 StringTable 的 key 须是 8 位十六进制的语言/代码页，字段名大小写不敏感匹配（Windows 的读取也不区分大小写，小写 decoy 不能再被忽略），同表不得重复字段，每张合法 StringTable 都必须自身完整包含 `FileVersion` 与 `ProductVersion` 且值等于期望版本（2026-12-19 第三轮复评修正：多语言资源每语言一张完整表，同名同值跨表是正常结构要放行；把两字段拆到不同表、或某语言表值不一致仍拒绝）；`VarFileInfo` 及根下其它子树不参与字符串收集。此前 `seen` 跨表共用、递归任意层级找 `StringFileInfo`、不查表名/大小写/固定信息，分表拼字段、DECOY 表名、`VarFileInfo` 内嵌 `StringFileInfo`、小写错误版本字段、无效 `VS_FIXEDFILEINFO` 都会被接受。
    - 两份校验共用的 `build/pe_resources.py` 资源遍历有界：目录限 type/name/language 三级深度（语言层之下再遇目录判畸形），每个目录只能被引用一次（有已访问集合，拒绝自环与共享子图/重复子图），目录偏移、头部、条目数组与数据条目都必须落在 `.rsrc` 区内；任何畸形抛 `ResourceError`，不再是 `RecursionError` 或指数遍历（此前 856 字节、26 层的共享目录图 3 秒不返回）。
    - `.github/workflows/release.yml` 的 `QUICKRELAY_SERVER_URL` 形状校验改为在元数据步骤内嵌 python3 `urllib.parse.urlsplit` 真正解析：scheme 须为 http/https、`hostname` 非空、端口若出现须可解析且在 1–65535、拒绝 userinfo（含 `@`）与悬空冒号、整串不含空白；带端口/路径/查询串的合法地址（如 `https://relay.example.com:8443/base?x=1`）照常通过，trim 后的值照旧经 `server_url` 输出给 Build 步骤。此前只做前缀/字符串判断，`https://?x=1`、`https://:443`、`:wrong` 端口、`user:pass@` 都会通过。
    - 测试：`build_version_test.go` 追加结构畸形用例（分表拼字段、DECOY 表名、非十六进制/过短表 key、`VarFileInfo` 内嵌 `StringFileInfo`、小写字段错版本、小写 decoy 在前、同值重复、第二语言表仅含单字段、第二语言表值不一致、空/错签名/错长度/错结构版本的 `VS_FIXEDFILEINFO`）与完整中英双表正例（`TestVersionResourceCheckAcceptsMultipleCompleteStringTables`，第三轮复评前该正例实红），畸形用例修复前实红；`build_resource_walk_test.go` 对两个 checker 入口覆盖自环、共享子目录、语言层下嵌套、26 层共享链、目录/条目/数据条目越界共 14 个子用例（5s 预算），修复前 14/14 实红；`release_workflow_test.go` 追加 8 个畸形地址与 3 个合法地址（含端口+查询串、IPv6），修复前实红。真实 goversioninfo 产物通过、9.9.9 拒绝保持。

22. **发布门禁的服务端地址校验改与 host 同一 Go 解析器（internal/serverurl + cmd/checkurl）**（2026-12-19，R1 第三轮复评 P2；修订第 21 条中 python3 `urllib.parse` 的口径）：
    - python 的 `urlsplit` 比 host 实际用的 Go `net/url` 宽松：`https://relay.example.com\bad`（反斜杠坏 authority）、`https://relay.example.com/%zz`（坏百分号转义）、路径含 U+0001、`\x01` 前缀等值 python 校验放行且原样输出 `server_url`，而 Go `net/url.Parse` 分别报 invalid character in host name / invalid URL escape / invalid control character in URL——门禁与 host 真实口径不一致，畸形配置可进正式发布。
    - 现在新增 `internal/serverurl` 包：基于 `net/url.Parse` 并补齐它自身宽松处——空白与 C0 控制字符（含非 ASCII 空白）拒绝、反斜杠拒绝、scheme 白名单、`Hostname()` 非空、userinfo 拒绝、悬空冒号端口拒绝、端口须 1–65535、查询串只校验 `%` 转义是否合法（2026-12-19 第四轮复评修正：不用 `url.ParseQuery` 做表单语义解析——它自 Go 1.17 起拒绝未编码分号，会误拒合法地址如 `https://relay.example.test/base?x=a;b`；改用 `url.QueryUnescape` 只验转义，分号、裸 `&` 原样放行，原始 `RawQuery` 不改写）；错误信息不回显含 userinfo 的原串。host 的 `wsEndpoint` 改走 `serverurl.Parse`（允许 http/https/ws/wss，把 http→ws、https→wss 的映射留在 host），因此 host 现在也会在拨号前拒绝 userinfo、越界端口、路径空白等「能解析但拨不通」的地址；发布门禁在元数据步骤改调 `go run ./cmd/checkurl "$url"`（`serverurl.Parse`，只允许 http/https），不再用 python 手写规则；校验失败时不再把原始 `QUICKRELAY_SERVER_URL` 值回显进日志（避免 userinfo 凭据进 CI 日志）。
    - trim 后的原值输出给 Build 步骤不变：带端口+路径+查询串（`https://relay.example.com:8443/base?x=1`）、IPv6 字面量、大写 scheme 照常通过。
    - 测试：`release_workflow_test.go` 在 TestReleaseWorkflowRequiresServerURL 追加 5 类反例（反斜杠 authority、路径 `%zz`、路径控制字符、前缀控制字符、查询 `%zz`，修复前全部 exit 0 实红）、合法例补大写 scheme、并断言元数据块确实调用 `go run ./cmd/checkurl`（helper 改为从仓库根运行以匹配 GitHub 的 cwd）；`internal/serverurl` 与 `internal/host/serverurl_test.go` 覆盖全部拒绝/接受面与 host `wsEndpoint` 的接入（第四轮复评补分号查询串正例 `?x=a;b`、`?a=1;b=2&c=3`、截断转义 `%2` 负例，`release_workflow_test.go` 合法例补 `https://relay.example.com/base?x=a;b`；修复前三层实测均红）（其中拨号侧实测：旧 host 放行 userinfo、端口 65536、路径空白并会拼出 `wss://user:pass@…`，现在与门禁同样拒绝；控制字符、反斜杠、`%zz` 旧 host 本就被 `net/url.Parse` 拒绝，现在错误信息不含原串）。

23. **同一路径的写句柄改为立即拒绝，不在 SFTP 请求处理函数里等锁**（2026-12-19，PR #33 首轮 delta 复评 F1；此前该闸门只在 README「已知限制」有口径，本条补备案并改写其语义）：
    - host 的写路径闸门 `writePaths` 原先在 `transferHandler.begin` 里同步等待令牌。pkg/sftp 每条连接只有一个顺序命令 worker（OPEN/CLOSE/REMOVE/STAT 共用一个队列，READ/WRITE 另走 worker），所以同一子系统里第二个冲突 OPEN 会把该连接的 CLOSE 一起堵死：令牌只能由 CLOSE 释放，而释放令牌的 CLOSE 又排在被堵的 worker 后面，形成没有出口的循环（客户端此时连已经打开的句柄都关不掉）。跨子系统等待同样不安全：两条连接各持一个路径、各等对方的路径时会互相锁死（AB-BA）。
    - 现在闸门改成 try-lock：同一本地路径同一时刻仍只有一个写句柄（进程级互斥不变），冲突的写打开**立即**返回「同一路径正在被写入，请稍后重试」（`errPathGateBusy`），发生在申请审计槽位与打开文件之前，因此不写 start 记录、不截断目标文件；前一个句柄关闭后该路径重新可用。release 由 `sync.Once` 保护，重复释放不会误放开后来者的槽位（取代原先的双释放 panic）。
    - 取舍：跨子系统也选立即 busy，不选「可取消的等待」。等待需要 ctx 全程可控，而 `begin` 里在等待前后还要走审计握手（可长达 10s），任何在请求处理函数里的阻塞都会把该连接的命令队列停住；busy 让运维端自己重试，代价是同路径并发推送从排队变成报错，已在 README「已知限制」写明。
    - 测试：`TestSFTPConflictWriteOpenIsBusyNotDeadlock` 用真实 `sftp.NewRequestServer` + `sftp.NewClientPipe`（net.Pipe）跑 OPEN A → 同路径 OPEN（必须立刻 busy、无新增审计帧）→ CLOSE A 成功 → 同路径再次 OPEN 可写、通道仍可用；修复前该用例在 5s 处实测红（第二个 OPEN 不返回）。`TestConcurrentPushSamePathIsRefusedBusy` 覆盖同一子系统与另一子系统两个 handler 的冲突口径与「不截断、不写 start」；`internal/host/pathgate_test.go` 改为断言 busy/幂等释放/同时最多一个持有者。

24. **`--external-url` 带 fragment 时远程链接仍然可用（链接改用 net/url 构造）**（2026-12-19，PR #33 首轮 delta 复评 F2）：
    - 控制台原先用字符串拼接生成远程链接：`strings.TrimRight(external, "/") + "/#token=" + token`。`validateExternalURL` 允许基地址带 fragment（共享解析器 `internal/serverurl` 不禁），于是从文档页复制来的 `https://relay/#section` 会拼成 `https://relay/#section/#token=…`——整串只有第一个 fragment 有效，agent 的 `ParseRemoteLink` 要求 fragment 以 `token=` 开头，结果运维拿到的是一个必定报「无效远程链接」的链接。带查询串时同理会把 `/` 塞进 query 尾部。
    - 现在 `console.LinkFor` 用 `net/url` 构造：保留基地址的 scheme/host/端口/路径前缀/查询串（路径按转义原样保留并规范成恰好一个结尾 `/`），**覆盖**基地址的 fragment 为 `token=…`（同时清 `RawFragment`）。链接形状对没有 fragment 的基地址不变（仍是 `…/#token=…`），只修掉带 fragment 的情况。
    - agent 与 console 的两侧函数改为可导出调用（`agent.ParseRemoteLink`、`console.LinkFor`），以便一条契约测试跑完整链；解析规则本身不变。
    - 测试：`cmd/server` 的 `TestExternalURLLinkChainIsParsableByAgent` 串起 `validateExternalURL → LinkFor → ParseRemoteLink`，覆盖带 fragment 的基地址、路径前缀、端口+查询串、IPv6，断言最终链接解析出的 token 与 `/ws/agent` 端点正确（修复前该用例实测红：`agent: invalid remote link`）；`internal/console` 的 `TestLinkForKeepsBasePathAndOverridesFragment` 钉住链接字符串形状。

25. **REPL 的 stdin 读取在 stop 之后不再发起新的阻塞 Read**（2026-12-19，PR #33 首轮 delta 复评 F3；补强 F3 类修复）：
    - `stdinReader.scan` 原先是 `for scanner.Scan() { select { lines <- / <-stop } }`：退出前已经 pending 的那次 Read 返回一行且被交给缓冲 channel 之后，循环会再调一次 `scanner.Scan()`，发起一次没有任何人会再释放的阻塞 Read，goroutine 与 stdin 句柄就那样挂到进程结束（stopReading 的语义是「到下一个交接点放弃」，没有覆盖到下一次读取）。
    - 现在每次 `Scan` 之前先检查 stop（非阻塞 select），已停止就直接返回；pending 读返回的行仍会尝试交给 `lines`（有缓冲就交付），之后立即收尾。文档注释同步改为「下一次读取前后都会检查 stop」。
    - 测试：`TestStdinReaderDoesNotReadAgainAfterStop` 用计数 reader——第一次 Read 阻塞，释放后返回一整行，之后的 Read 计数并继续阻塞；断言 goroutine 结束时 Read 调用次数恰为 1（修复前实测红：reads = 2，goroutine 5s 不结束）。

26. **fresh 一次性 PowerShell 的 stderr 保持人类可读文本（-OutputFormat Text）**（2026-12-19，PR #33 首轮 delta 复评 F4）：
    - fresh 模式改用 `-EncodedCommand` 传框架脚本后，失败命令的 stderr 变成 CLIXML：PowerShell 把错误记录以 `#< CLIXML` / `<Objs ...>` 的形式序列化进 stderr 流，运维端看到的是一段 XML 包裹的错误，而不是错误文本。`-Command -`（stdin 脚本）与 `-Command <文本>` 不会这样，只有 `-EncodedCommand` 会。
    - 现在 `psFreshCommand` 显式加 `-OutputFormat Text`，同样的错误记录以纯文本到达 stderr。退出码口径不变：`$?`、`$LASTEXITCODE`、`$Error` 计数与 `-EncodedCommand` 时相同（已实测 `exit 7` 仍为 7、`Write-Error`/throw/语法错误仍为 1、成功仍为 0）。
    - 兜底已实际启用：Windows PowerShell 5.1 上 `-OutputFormat` 只覆盖成功流，错误流照样被序列化成 CLIXML，所以包装脚本自己把错误写成文本（见第 38 条）。
    - 测试：跨平台 `TestPowerShellFreshFailureStderrIsReadableText`（pwsh 7：断言 stderr 不以 `#< CLIXML` 开头、不含 `<Objs`、含可读错误文本，并断言 fresh 调用参数里带 `-OutputFormat Text`；修复前实测红）；Windows CI 的 `TestWindowsFreshPowerShellFailureStderrIsReadableText` 用真实 powershell.exe 5.1 覆盖同一组断言。

27. **relay 的在途文件记录在结果落盘后归零（补结算断言）**（2026-12-19，PR #33 首轮 delta 复评 F5；补强第 20 条与 C11 整链用例）：
    - relay 的每会话在途文件记录（`Handler.pending`，上限 64）在写结果时由 `finishAuditRecord` 里的 `trackPending(..., false)` 清掉。此前整链用例（C11）只能看到 audit.jsonl 里的 unknown 行，因此 relay 若忘了清在途记录，整链用例照样绿——而每会话 64 条的预算会被逐次耗尽，之后该会话的文件操作被拒。
    - 现在补一条包内结算用例（`internal/relay`，可直接读 `Handler.pending`）：注册 host、批准、接入 agent，发一条 file start（断言在途计数为 1），再发一条 `status:"unknown"` 的 file result（中断传输的回报口径），断言该会话的在途记录归零。用例对「跳过 `trackPending(..., false)`」这一变异敏感：去掉该调用后实测红（pending records after the result = 1, want 0）。
    - 整链用例的顺序不变：先断 SFTP 通道 → 观察 unknown → 最后释放 feed，feed 先放会让拷贝读到 EOF 正常结束，那是 completed 而不是 interrupted。

28. **注册被拒的重试分类用例改为事件驱动 + 可注入 backoff**（2026-12-19，PR #33 首轮 delta 复评 F6）：
    - 原用例用 `WakeBudget: 600ms` 并要求至少 2 次尝试，而生产首轮 backoff 是 500ms——只有「第一次尝试 + 500ms 退避」恰好塞进 600ms 才通过，机器稍慢即偶发失败。
    - 现在 `host.Config` 增加不导出字段 `retryBackoff`（0 取生产默认 500ms），`Connect` 用它替代硬编码的 500ms；用例注入 10ms，并靠 relay 侧每次尝试发出的通道事件驱动等待第二次尝试（不再猜时间）。「可重试分类」拆成两条断言：一条看到第二次尝试（说明没被当成永久拒绝），一条在 300ms 预算耗尽后返回「服务端在…未唤醒」文案；「永久拒绝只尝试一次」的断言原样保留。
    - 测试：`TestConnectRegistrationRefusalClassification`（可重试三种 reason 各自子用例）、`TestConnectRetryableRefusalEndsWithWakeBudgetMessage`；不再依赖真实 500ms 退避。

29. **写路径闸门的槽位随会话结束归还**（2026-12-19，PR #33 首轮 delta 复评 F7；修订第 23 条的闸门口径）：
    - 闸门的槽位原先只由句柄的 `Close` 归还。会话若在句柄还开着时结束（收尾卡在内核 I/O 里，如挂死的 NFS/SMB），这个槽位就永久占着：本进程内同一路径之后的每一次写打开都只会拿到 busy。
    - 现在 `pathGate.tryAcquire` 接收会话 ctx，并用 `context.AfterFunc(ctx, release)` 兜底：会话一死，槽位立即归还。release 本身由 `sync.Once` 包住，正常 `Close` 与 ctx 取消两条路径谁先到都只归还一次，不会双释放、也不会误放后来者的槽位。
    - 代价（已写进 README「已知限制」）：会话结束后，旧句柄若仍在内核 I/O 里，它的字节可能与新写入交错落盘——与「中断传输按 unknown 回报」是同一类权衡。
    - 测试：`TestPathGateSlotIsFreedWhenSessionDies`（会话 ctx 取消后另一会话立刻拿到槽位；去掉 `context.AfterFunc` 后实测红：waiting = 1 after the session died）。

30. **写打开前的等待可被通道结束取消，被取消的写入不截断目标文件**（2026-12-19，PR #33 首轮 delta 复评 F8；修订第 23 条与第 29 条的闸门口径）：
    - SFTP 子系统原先拿的是会话级 ctx（`sshd.go` 把 `s.ctx` 传进 `SFTPSubsystem`）：通道断了、句柄还没打开，等待仍在跑。一个 push 的写打开带着 `O_TRUNC`，等它终于拿到闸门与审计确认时会把目标文件截断，而这时客户端早就不在了——文件被清空、内容却一个字节都没传。
    - 现在子系统自己派生一层 ctx：`context.WithCancel` 出来的子系统 ctx 跟着通道走，通道一旦读不到东西（SSH 通道在缓冲区排空后才报 EOF，这就是最早的信号）就取消它，`server.Serve` 返回时也取消。请求处理函数等的是这层 ctx：审计握手被取消后立刻返回 `errPathGateCanceled`，不打开、不截断目标文件，闸门槽位也随之归还。
    - 会话级 ctx 仍然用于「结算」：被切断的传输要向 relay 报 unknown 结果（会话还活着时由 host 报，会话结束时由 relay 的关闭清扫兜底）。因此 handlers 同时持有两层 ctx：`ctx` 是子系统 ctx（开始阶段等它），`sessionCtx` 是会话 ctx（结算阶段用它）。
    - 破坏性 FileCmd（remove/rename/truncate 等）同理：开始阶段用子系统 ctx，通道已死就不再执行操作；操作已经执行的结算用会话 ctx。
    - 测试：`TestCancelledPushDoesNotOpenTargetFile`（会话 ctx 取消时不打开、不截断、槽位归还；去掉开始阶段后的 ctx 复查实测红）、`TestSFTPDroppedChannelDoesNotTruncateTarget`（整链：审计确认一直不回来时对端丢掉 SFTP 通道，子系统必须及时返回且目标文件内容不变、槽位归还；去掉通道级取消实测红：子系统 10s 不返回）。

31. **写路径闸门按路径归一识别同一个文件（大小写、软链接）**（2026-12-19，PR #33 首轮 delta 复评 F9；修订第 23 条的闸门口径）：
    - 闸门的键原先只做字面归一（`filepath.Clean` + Windows 小写）。别名因此绕过了互斥：同一路径的大小写写法（`/srv/Data` 与 `/srv/data`）在 macOS 上是同一个文件（APFS 与 HFS+ 卷默认大小写不敏感，除非卷被格式化成大小写敏感），却拿到两个槽位，两个写句柄照样互相踩；经软链接指向同一个文件的两条路径同理。
    - 现在键先解析符号链接：目标存在时用 `filepath.EvalSymlinks` 解析整条路径；目标还不存在时（push 会创建目标）解析父目录、保留 basename，父目录里的软链接照样被解析。解析之后再按平台折叠大小写：Windows 与 macOS 折叠（大小写不敏感是它们的默认卷格式），Linux 不折叠（大小写敏感，折叠会把两个不同文件当成同一个，白白拒绝一个写句柄）。
    - 边界（已写进代码注释与 README「已知限制」）：Windows 的短文件名（8.3，如 `PROGRA~1`）后来也能归一了（见第 60 条：键按文件系统的拼写取每一段）；剩下归不了的是硬链接——要归一得拿到文件索引而不是名字。经硬链接写同一个文件的两个写句柄不会被这把锁互斥，只剩操作系统自身的共享规则挡着。
    - 取舍：macOS 上若卷被格式化成大小写敏感，`a.txt` 与 `A.txt` 是两个文件，但闸门仍按同一个键处理——宁可误拒一次写，也不放两个写句柄去踩同一个文件。
    - 测试：`TestWriteLockKeyFoldsCaseAliases`（折叠规则按平台：Windows/darwin 折叠、Linux 不折叠；用 `writeLockKeyFor` 把规则做成参数，任何平台都能钉住三种平台的期望）、`TestWriteLockKeyResolvesSymlinkAliases`（软链接与目标同键；父目录是软链接且目标尚不存在时同键）、`TestWriteLockKeyCanonicalizesPaths`（同步更新为新规则）。三条用例在改前实测红。

32. **README 的在途上限拒绝文案与代码对齐**（2026-12-19，PR #33 首轮 delta 复评 F10）：
    - README 写的是英文 `too many open file transfers`，代码里的实际文案是 `internal/host/audit.go` 的 `errTooManyTransfers = errors.New("并发文件传输过多")`（这个错误会原样透给 SFTP 客户端，运维端看到的就是中文文案）。本条第 31 条之前的备案（第 11 条附近）本来就用的是中文文案，README 是唯一的例外。
    - 现在 README 改为「host 回「并发文件传输过多」」，与代码一致。
    - 纯文案修正，无行为变化，故不补测试。

33. **PowerShell 两种模式的注释改回 B1 之后的口径**（2026-12-19，PR #33 首轮 delta 复评 F11）：
    - `internal/host/powershell.go` 的 `psCommand` 注释仍写着「两种 shell 模式都从 stdin 读脚本（`-Command -`）」，`internal/host/shellproc_windows.go` 的 `freshExecCmd` 注释仍写着「脚本走 stdin 而不是命令行」。这是 B1 之前的话：fresh 模式改成 `-EncodedCommand` 之后，框架脚本（输出编码与退出码收尾）走命令行上的 base64，只有用户命令以 base64 单行走 stdin。
    - 现在两条注释改回实际口径：持久模式从 stdin 读脚本（`-Command -`，进程常驻），fresh 模式的框架脚本走 `-EncodedCommand`、用户命令走 stdin。
    - F9 的写闸门键边界（Windows 短文件名与硬链接无法按路径归一）已折进 `internal/host/pathgate.go` 的注释，见第 31 条。
    - 纯注释修正，无行为变化，故不补测试。

34. **审计载入路径的主机名清洗补测试钉住（结算重写不再把脏值写回文件）**（2026-12-19，PR #33 首轮 delta 复评 F12）：
    - `internal/console/auditlog.go` 的载入路径对每条 session 行做 `relay.SanitizeDisplayText(line.Hostname)`，把旧 relay（清洗存在之前）写下的主机名里的 bidi 覆盖符（U+202E）去掉。此前这条清洗没有任何测试钉住：把 `SanitizeDisplayText` 去掉，`TestAuditPageSanitizesLegacyDirtyHostname` 仍然绿——页面渲染层又清洗了一次。
    - 更要紧的是 `settleRunning`：它在载入后把每条未关闭的 session 重写成一条 closed 行，`Hostname` 直接取内存里的 `rec.Hostname`。清洗若被去掉，这条重写行就把脏主机名又写回 audit.jsonl，每次重启再脏一次（页面看不出来，日志采集看到的却是脏值）。
    - 现在补一条用例 `TestAuditSettleRunningDoesNotRewriteDirtyHostname`：先写一份带 U+202E 主机名的旧 session 行（状态非 closed，触发结算重写），打开审计日志后断言结算行带的是清洗后的主机名、结算之后追加的行里没有 U+202E、内存里的 session 主机名也是干净的。用例对「去掉载入路径的清洗」敏感（实测红：settled hostname = "PC\u202eevil"）。
    - 载入路径的历史行不改写（审计文件只追加），所以断言针对的是本次进程追加的行；这一点在用例注释里写明。
    - 只补测试，无行为变化。

35. **登录守卫的来源驱逐改用显式的 found 标记**（2026-12-19，PR #33 首轮 delta 复评 F13）：
    - `internal/console/auth.go` 的 `evictOldestSourceLocked` 原先用空字符串当「还没选中任何来源」的哨兵（`if oldestKey == "" || ...` 选中最旧、`if oldestKey != ""` 才删）。但空字符串本身是一个合法的来源键：`clientip.ClientIP` 在没有可用 `RemoteAddr` 时回退成空串。
    - 后果：空键的条目永远选不中（选中后 `oldestKey != ""` 不成立，删除被跳过），别的条目又会因为 `oldestKey == ""` 一直覆盖选择——来源表因此可能越过 `maxGuardSources` 上限，而不是腾出位置。
    - 现在用显式的 `found` 布尔标记代替哨兵：选中与删除都以它为准，空键与其他键一视同仁。
    - 测试：`TestLoginGuardEvictsEmptySourceKey`（空键条目是最旧的，驱逐后它必须被删掉、较新的来源必须留下、表必须少一条；改回旧写法实测红：the empty source key survived the eviction）。

36. **代码页恢复用例的失败路径不再漏掉常驻 PowerShell**（2026-12-19，PR #33 首轮 delta 复评 F14）：
    - `TestWindowsPersistentShellRestoresConsoleCodePage` 原先在 `startPersistentShell` 之后直接跑断言，只有走到用例末尾才调 `svc.stopPersistentShell(sh)`。中间任何一条断言失败（`t.Fatalf`）都会留着一个活的 powershell.exe——它占着与 CI 进程共享的控制台，并把输出代码页停在 65001，影响同一台机器上后续用例。
    - 现在起始处就注册 `t.Cleanup`（用 `stopped` 标记避免重复停止，与本文件 `TestWindowsPersistentPowerShellExitEndsShell` 的 `waited` 写法一致）：失败路径由 cleanup 收尾；正常路径仍显式停止并检查代码页是否恢复。
    - 这是用例自身的收尾修正，不改生产代码；泄漏本身不是断言，且该用例只在 Windows 上运行，故没有「改前会红」的失败可展示，验证为 `GOOS=windows go vet ./...` 通过 + Windows CI 跑该用例。

37. **agent 的 Session.Close 改为有界等待，不再同步等卡死的句柄关闭**（2026-12-19，PR #33 首轮 delta 复评 F15）：
    - `internal/agent/session.go` 的 `Close` 原先按顺序同步关闭 shell → sftp 会话 → sftp 客户端 → SSH 客户端 → streams → relay 连接。shell 通道在传输卡死时 `Close()` 会永久阻塞（中断路径正因为如此才把 shell 的关闭丢进 goroutine，见 `interruptExec`），而 `Close` 正在退出路径上：`cmd/agent/main.go` 的 `defer sess.Close()` 与 SIGTERM 看门狗都会走到它。结果就是：会话已经结束了，进程却退不出去，而且排在 shell 之后的 relay 连接根本没机会关闭。
    - 现在拆除整体放到后台，且每一项各自一个 goroutine：一个卡死的关闭既不挡住其它句柄，也不把 relay 连接留在身上。`Close` 只等 `closeGrace`（3 秒，与 `cmd/agent` 的 SIGTERM 看门狗 `signalGrace` 同值；做成变量便于测试缩短），到点就返回并结束会话；后台的拆除继续跑完，资源最终都会释放。
    - 测试：`TestCloseDoesNotWaitForeverOnShellClose`（shell 的 `Close` 卡住时 `Close` 仍按时返回、会话被标记结束、relay 连接照样被关、放开卡点后 shell 的关闭完成；改回原来的同步顺序关闭实测红：Close waited for the wedged shell channel）。

38. **F4 的 stderr 文本化补上 Windows PowerShell 5.1 路径（包装脚本自己写文本）**（2026-12-19，PR #33 首轮 delta 复评 F4 复评后的 CI 回环）：
    - 第 26 条只加了 `-OutputFormat Text`。本机 pwsh 7 实测有效，但 Windows CI 的 `powershell.exe` 5.1 仍然把错误序列化成 CLIXML（CI 实红：write-error / throw / cmdlet failure 三个子用例全挂）：5.1 上 `-OutputFormat` 只管成功流，错误流（以及首次加载模块的进度记录）照旧进 CLIXML 信封。
    - 现在包装脚本自己负责文本化，不再依赖宿主开关：用 `2>&1` 把命令的错误流并进管道，逐条 `ErrorRecord` 以 `[Console]::Error.WriteLine($_.ToString())` 写到 stderr，非错误对象原样流到 stdout；catch 分支同样直接写文本（`Write-Error -ErrorRecord` 正是被序列化的那条流）；进度记录关掉（`$ProgressPreference = 'SilentlyContinue'`）——5.1 会把它们放进同一个信封，而进度条本来就无法通过行协议呈现。
    - 退出码口径不变：`$Error` 照常被写入（重定向不影响它），`$LASTEXITCODE` 分支不变；本机 pwsh 7 的 fresh 行为用例（native 非零退出透传、`exit N`、stdin、多行、here-string、中文输出）全部照旧通过。
    - 测试：跨平台用例补上包装脚本形状断言（必须有 `2>&1` 与 `Console::Error` 文本写入、必须不再用 `Write-Error -ErrorRecord`、必须关进度、非错误输出必须原样透传），并新增「成功命令的 stderr 也是纯文本」子用例（5.1 上进度记录会打脸这一条）；Windows CI 的用例同步加成功命令子用例，用真实 `powershell.exe` 5.1 验证。

39. **Windows CI 的 shutdown 握手用例预算放宽（消除与 F1–F15 无关的偶发红）**（2026-12-19，F1–F15 提交后的 CI 回环）：
    - `TestShutdownAbortsIdleHandshake` 给 `shutdown()` 只有 2 秒预算，但被关闭的对端不读关闭帧，优雅关闭本身可能耗满 websocket 的 5 秒握手上限；同一份代码在 Windows CI 上偶发红（shutdown waited for the handshake timeout instead of aborting the idle connection），在 Linux 与同一 head 的另一次 CI 运行里都绿。该用例不在 F1–F15 范围内，本批也没有动它依赖的关闭逻辑。
    - 现在预算放宽到 15 秒（覆盖 websocket 优雅关闭上限 + 余量），要证明的东西不变：用例随后断言活跃 handler 数归零。把 `Handler.Shutdown()` 的中断去掉做变异检查，用例仍在 5 秒后红（active handlers after shutdown = 1, want 0）——「等待握手超时」这个回归仍被钉住。

40. **agent 的 Session.Close 取锁阶段也有界，shell 打开不再占着 shellMu**（2026-12-19，PR #33 二轮 delta 复评 G1）：
    - F15 只给「拆除」加了 3 秒上限，`Close` 开头仍是同步 `shellMu.Lock()` / `sftpMu.Lock()`：REPL 正在重新打开 shell 时（`beginExec` 持有 `shellMu` 跨过 `NewSession`/`StdinPipe`/`StdoutPipe`/`Shell`，这几步都在等对端应答），`Close` 会无限卡在互斥量上——连 relay 连接都关不掉，3 秒上限根本没机会生效。
    - 现在两处都改：`beginExec` 的打开动作移到 `shellMu` 之外（另加 `shellOpenMu` 串行化打开，避免开出两个 shell；`sftpMu` 侧的 `beginTransfer` 本来就是这么做的）；`Close` 取锁改成有界等待（`tryLockWithin`，最多 `detachLockTimeout`=100ms），拿不到锁就不摘句柄、直接进入后台拆除——SSH 客户端的关闭本来就会把通道全部收掉。
    - 顺带修好一个相关竞态：中断落在「shell 正在打开」的窗口时，旧代码会因为还没有通道而**丢掉**这次中断（`interruptExec` 见 `s.shell == nil` 就返回），命令照跑；现在中断会被记下，打开出来的 shell 被丢弃、命令报「当前命令已中断」，与 SFTP 子系统的既有形状一致。
    - 测试：`TestCloseDoesNotWaitForHeldShellLock`（模拟别人持有 `shellMu` 且不释放：`Close` 仍有界返回、会话被结束、relay 连接照常关闭；把 `Close` 的取锁改回同步 `Lock()` 实测红：Close waited for the held shell lock）。

41. **悬空软链接按链接目标归一键（写闸门不再被绕过）**（2026-12-19，PR #33 二轮 delta 复评 G2）：
    - 写闸门的键在目标还不存在时只解析父目录、保留 basename。悬空软链接因此出错：`/tmp/upload.bin` 指向尚不存在的 `data.bin`，第一次上锁的键是链接自己的写法；随后 `O_CREATE|O_TRUNC` 经链接把 `data.bin` 建出来，这时经目标路径再算键（EvalSymlinks 现在能解析了）得到的是另一个键——两个写句柄拿到不同槽位，可交错写同一个文件。
    - 现在 `resolvePathAliases` 在 `EvalSymlinks` 失败后先试 `os.Readlink`：末段是软链接就跟到目标（相对目标相对链接所在目录拼出来再 Clean），递归解析并带深度上限（`maxSymlinkDepth` = 8，防链接环——环会让 EvalSymlinks 报 ELOOP，深度上限让手动的跟随停下来）。于是悬空链接与它的目标路径得到同一个键，且目标被创建前后键保持一致。
    - 选的是「解析并为同一个键」而不是「拒绝悬空链接的写打开」：经链接写一个还没创建的文件是正当用法（推送前先建好链接），拒绝会把它弄坏；归一之后两端互斥的语义与已存在文件的软链接一致。残余的 TOCTOU（算键与打开之间链接被改指）与既有的「路径按字面归一」边界同类，已写进 README。
    - 仍然无法归一的边界（README「已知限制」）：Windows 的硬链接——要归一得拿文件索引而不是名字。（8.3 短名后来也能归一了，见第 60 条。）
    - 测试：`TestPathGateDanglingSymlinkSharesSlot`（悬空链接与目标同键、闸门拒绝第二个写者）、`TestPathGateDanglingSymlinkRelativeTarget`（相对目标）、`TestPathGateSymlinkLoopIsBounded`（链接环不转圈）、`TestConcurrentPushThroughDanglingSymlinkIsRefusedBusy`（handler 级：先经链接打开、再经目标打开同一文件 → 第二个立刻 busy 且不打开目标）；回退到旧实现这三条（除环用例）实测红。

42. **审计 start 已持久化后再取消：结算 unknown 并归还宿主槽位**（2026-12-19，PR #33 二轮 delta 复评 G3；合并路线 4 的 R4-N11 与路线 3 的 N1）：
    - F8 在 `BeginFile` 之后复查 `h.ctx.Err()`，命中就 `release()` 并返回 `errPathGateCanceled`——只释放了路径闸门，**没有**结算审计。当 `BeginFile` 已经成功（relay 的 ack 与 ctx 的取消在闸门里赛跑，ack 赢了：`abort()` 发现 pending 已被 ack 删掉而返回 false，`beginKind` 返回 nil）时，宿主 `auditGate.openTransfers` 的槽位（每会话 64 个之一）留在原处，relay 的在途 file-start 也没有任何 result 清除——累计 64 次后该会话后续文件操作被拒。
    - 现在 `BeginFile` 成功（`err == nil`）而 ctx 已取消时，先 `AbandonFile(h.settleCtx(), id, dir, path, "会话或通道已结束")` 再返回：会话还活着 → 向 relay 发一条 unknown result 并释放宿主槽位；会话也没了 → 只释放槽位，在途记录交 relay 的关闭清扫兜底。`err != nil` 的早退保持现状（`BeginFile` 自己已经释放槽位，不重复结算）。
    - 测试：`TestCancelledBeginSettlesPersistedAuditStart`（用包一层 auditor 在 `BeginFile` 返回后立刻取消 ctx，即 ack 先到的确定性形状）：断言返回 `errPathGateCanceled`、未打开目标、目标内容不变、`gate.openTransfers` 归零、fake relay 收到的 result 帧与 start 帧同 id 且 `status: unknown`、`reason: 会话或通道已结束`；去掉 `AbandonFile` 调用实测红（host transfer slots = 1）。relay 侧的「result 落盘后清 pending」由 F5 的 `TestFileResultClearsPendingRecord` 钉住（真读 `Handler.pending`），两条合起来覆盖整链。


43. **可重试拒绝的注入 backoff 由唤醒预算钉住**（2026-12-19，PR #33 二轮 delta 复评 G4）：
    - F6 的 `TestConnectRegistrationRefusalClassification` 可重试子用例虽然注入了 10ms `retryBackoff`，但唤醒预算给的是 30 秒——生产默认 500ms 的退避（甚至指数翻倍后的几次）也完全装得下，所以注入一旦失效（要求第二次尝试时其实用的是生产 500ms），用例照样绿，注入没有被钉住。
    - 现在可重试子用例改成 200ms 唤醒预算 + 10ms 注入 backoff：预算明确低于生产默认 500ms、明确高于注入值；同步断言 `attempts >= 2`、返回「服务端在…内未唤醒」而不是版本不匹配、且 Connect 在预算耗尽时自行返回。「永久拒绝只试一次」的断言未动。
    - 自检：把生产默认 backoff 改回固定 500ms（忽略注入），三个可重试子用例全部变红（transient refusal was attempted 1 time(s) inside the 200ms wake budget），恢复后全绿。生产默认值 500ms 未改动。
    - 顺带删掉 `refusalRelay` 里已无人消费的 `seen` 通道（原先用它等第二次尝试，现在同步等 Connect 返回即可）。

44. **REPL 扫描的停止检查下沉到每一次底层读**（2026-12-19，PR #33 二轮 delta 复评 G5）：
    - F3 把停止检查放到了 `scanner.Scan()` 之前和行交付之前，钉住的是「整行」的情况。但 `bufio.Scanner` 会一直读到凑齐一整行为止：若停止之后那个在途的读返回的是**半行**（没有换行），扫描器会为了补齐这行再发起一次读——这次读没有任何人再拥有，扫描 goroutine 就此挂住，直到进程结束。
    - 现在 REPL 输入改经一层 `stopReader` 读取：每次读之前先看停止信号，停了直接返回 `io.EOF`。于是在途读返回半行后，扫描器补齐请求的那次读根本不会下发到底层输入，扫描 goroutine 立刻收尾。
    - 边界不变：`stopReading` 仍然无法打断**已经卡在底层读里**的那一次（那需要关闭输入，而输入归调用方所有）；它保证的是「那次读返回之后不再发起新的读」。
    - 测试：`TestStdinReaderStopsAfterPartialLine`（在途读返回半行后不得再读：底层读次数恰为 1、扫描 goroutine 退出）；去掉 `stopReader` 实测红（reads = 2，goroutine 未退出）。F3 的整行用例仍绿。

45. **原生命令的 stderr 诊断不再算失败（退出码口径分清「诊断」与「错误」）**（2026-12-19，PR #33 二轮 delta 复评 G6）：
    - 旧口径是「`$Error` 里有过错误记录就退出 1」。原生命令往 stderr 写的诊断在 Windows PowerShell 5.1 上会变成 `NativeCommandError` 记录（并翻转 `$?`），于是「只打印了一条诊断、退出码 0」的原生命令被报成失败——运维看到的是一次并不存在的失败。
    - 现在退出码按四步判定：① 原生命令 `$LASTEXITCODE` 非 0 原样透传；② 否则 `$Error` 里有**非** `NativeCommandError` 的记录（即 cmdlet 失败、`throw` 等真正的 PowerShell 错误）判 1；③ 否则若原生命令跑过且成功，按它的退出码判成功（不再看最后一条语句的 `$?`，5.1 的诊断会翻转它）；④ 其余按最后一条语句的成功状态判 0 或 1。
    - `$Error` 的清空口径不变（每条命令前清空，不依赖 256 条滚动缓冲的差值），新增的只是把原生命令的诊断记录从计数里剔除（按 `FullyQualifiedErrorId` 前缀 `NativeCommandError` 过滤）。
    - 错误文本仍是纯文本：5.1 上包装脚本照旧把错误记录逐条以 `[Console]::Error.WriteLine($_.ToString())` 写进 stderr，原生命令的诊断也走同一条路（它同样是 ErrorRecord）。
    - 测试：跨平台用例 `TestPowerShellNativeStderrIsNotAFailure`（pwsh 7 的 fresh 与 persistent 两条路径：退出码 0、诊断文本在 stderr 上）；Windows 用例 `TestWindowsPowerShellNativeStderrIsNotAFailure`（真实 powershell.exe 5.1 的 fresh 与 persistent 两条路径：`cmd /c "echo ... 1>&2 & exit /b 0"` 退出码 0、stderr 里有诊断文本且不是 CLIXML）。pwsh 7 的既有退出码用例（`TestPowerShellExitSemantics`、`TestPowerShellFreshCommandRunsOverStdin`、`TestPowerShellErrorBufferFullStillFails`）全部照旧通过。
    - 旧规则在 5.1 形状下的失效已单独演算：把 `NativeCommandError` 记进 `$Error` 并把 `$?` 置为 false，旧规则算出 1、新规则算出 0。

46. **路径写锁的归还时机跟着 SFTP 通道走，README 口径改准**（2026-12-19，PR #33 二轮 delta 复评 G7）：
    - README 原写「会话结束时（哪怕句柄还开着……）该路径的写锁一并归还」，实现却把锁挂在 SFTP 子系统上下文（通道）上：客户端只关掉 SFTP 通道（会话还在）、或连接断开导致通道结束，锁就已经归还；多通道会话里某个通道结束，也只归还该通道自己的句柄持有的锁。
    - 选 (b)：保持实现（通道结束即归还正是 F7/F8 要的语义——通道没了就没人再拥有那个写句柄），把 README 改成「SFTP 通道关闭或会话结束时（哪怕句柄还开着、收尾卡在内核 I/O 里）该路径的写锁一并归还」，并把「所以会话结束后」改成「所以此后」。
    - 测试：`TestPathSlotIsFreedWhenSFTPChannelEnds`（通道上下文结束、会话上下文仍活着：槽位归还、另一会话立刻能拿到；随后旧句柄的 Close 不会释放新持有者的槽位）。把 `tryAcquire` 的上下文换成 `sessionCtx` 做变异检查，用例实测红（path slot has 1 refs after the channel ended）。

47. **路径写锁在数据句柄关闭时就归还，不再等审计结果确认**（2026-12-19，PR #33 二轮 delta 复评 G11）：
    - 原实现把「归还写锁」放在 `Close()` 里 `finish()` 返回之后，也就是等 relay 确认了审计结果才归还。审计确认可能耗时（relay 慢、结果帧在途），而它与路径锁毫无关系：这期间数据句柄已经关了，没有任何写入会与这次传输交错，锁却还占着——同一路径的立即重试因此被拒成「同一路径正在被写入」，是一个假 busy。
    - 现在 `releasePath` 挪进 `finish()`，紧跟 `closeTransferFiles` 之后：数据句柄一关就归还。释放仍是幂等的（闸门里的 `sync.Once`），所以通道/会话先结束时的 `context.AfterFunc` 释放与这里的释放不会双放。
    - README 口径同步：「前一个句柄关闭后该路径可以再次写入」→ 「数据句柄关闭时该路径的写锁即归还，可以再次写入（不必等 relay 确认审计结果……）」。
    - 测试：`TestPathSlotIsFreedWhenTheDataHandleCloses`（用阻塞的 `FinishFile` 卡住审计确认：数据句柄关闭后槽位已归零、同路径的立即重试不被拒）。把释放挪回 `finish()` 之后实测红（path slot has 1 refs while the audit result is pending）。

48. **归还路径槽位时顺手注销上下文上的 AfterFunc 注册**（2026-12-19，PR #33 二轮 delta 复评 G8）：
    - F7 的「会话/通道死掉就归还槽位」靠 `context.AfterFunc(ctx, release)` 注册在子系统上下文上。`context.AfterFunc` 返回的注销函数原先被丢掉，而注册会一直挂在上下文上直到上下文结束（或主动注销）：子系统上下文与 SFTP 通道同寿，于是通道上每传一个文件就留下一条永远用不上的注册（约 262 字节），无上限累积。
    - 现在保留 `stop := context.AfterFunc(ctx, release)`，在 release 的 `sync.Once` 里、删除槽位之前调用 `stop()`：槽位一归还，上下文就不再持有它的回调。`stop` 变量由闸门的互斥量保护——ctx 已经结束的话，`context.AfterFunc` 会立刻在自己的 goroutine 里跑 release，可能早于 tryAcquire 存好 stop 函数。
    - 测试：`TestPathGateStopsTheContextRegistrationOnRelease`（用一个自己实现 `AfterFunc(func()) func() bool` 的上下文统计在册注册数：持有槽位时为 1、release 后为 0、重复 release 不再动上下文）。把 stop 丢掉做变异检查，用例实测红（context holds 1 AfterFunc registrations after the slot was released）。

49. **cmd/server 里关于远程链接的两处注释改回实际语义（G9）**（2026-12-19，PR #33 二轮 delta 复评 G9）：
    - F2 之后 `console.LinkFor` 用 net/url 构造链接：base 自带的 fragment 被**覆盖**成 `token=…`，不是接在 base 后面（拼出来的 `#section/#token=…` 是一个 fragment，不以 `token=` 开头，agent 会拒收）。`cmd/server/main.go` 的 `validateExternalURL` 注释和 `cmd/server/main_test.go` 的用例注释仍写着「linkFor 把 token fragment 接在 base 后面」，与实现相反。
    - 两处注释改成实际语义：base 自带的 fragment 被 `console.LinkFor` 覆盖成 `token=…`，永远不会被拼接追加。
    - 纯注释改动，不改行为，因此没有「改前会红」的用例；验证为 `go build ./...` + `go vet ./...` + `cmd/server` 包测试通过。

50. **被写闸门拒绝的写打开不记审计，写进 README 的审计记录口径（G10）**（2026-12-19，PR #33 二轮 delta 复评 G10）：
    - 并发写闸门在 `BeginFile` 之前就把冲突的写打开拒掉（返回「同一路径正在被写入，请稍后重试」），因此这次尝试既不产生 `file-start`，也不产生 `file-result`，relay 的在途记录也不占。这是有意的口径：该尝试没有改动文件系统、没有开始传输，记一条 failed 只会给审计页添噪音，还要额外保证它不消耗 relay 的在途计数。
    - 选「写进文档」：`docs/audit.md`（原 README「审计记录」）的 `file-start` 一段补一句——被并发写闸门拒绝的写打开不记审计（该尝试未改动文件系统、未开始传输，不产生 `file-start` / `file-result`，也不占 relay 的在途文件记录）。
    - 纯文档补充，不改行为；写闸门「拒绝时不打开、不截断目标」的行为已由 `TestConcurrentPushThroughDanglingSymlinkIsRefusedBusy` 等用例钉住。

51. **路径写锁改到传输自校验（stat/sha256）之后、审计结果之前归还**（2026-12-19，PR #33 三轮 delta 复评 H1）：
    - G11 把 `releasePath` 挪到 `closeTransferFiles` 之后立刻归还，结果是同一路径的第二个写者能在「数据句柄已关、stat/sha256 还没算完」的窗口拿到槽位并 `O_TRUNC` 打开同一文件：第一个传输的审计记录会描述一个既不是本次传输字节、也不是盘上文件的状态（48 MiB 那笔：bytes=50331648，记录的 sha256 是前缀哈希，盘上文件 0 字节；大小核对甚至会把传输报成短传）。G11 之前哈希在锁内算，必然正确；这个窗口随文件大小增长（48 MiB 约 0.1s）。
    - 现在 `releasePath` 挪到自校验之后：`finish()` 里 stat / 大小核对 / `hashFileContent` 都在锁内完成，`t.releasePathSlot()` 紧跟在 switch 之后、`t.audit.FinishFile(...)` 之前；中断分支（`AbandonFile`）也在结算前归还（中断传输本就没有哈希）。审计结果的确认等待仍不占路径锁，N6/G11 的「同路径立即重试被误报 busy」保持关闭——代价只是归还点从「审计结果确认」变成「传输自校验结束」。
    - README 口径同步：「数据句柄关闭时该路径的写锁即归还」→「传输自校验（stat/sha256）结束后该路径的写锁即归还」，并写明为什么不能更早。
    - 测试：`TestTransferChecksumIsComputedUnderThePathLock`（48 MiB push；第二个写者轮询抢槽位并一拿到就 `O_TRUNC`；断言第一条记录的 status=completed、bytes=48 MiB、sha256 等于内容哈希）。把 `releasePathSlot()` 挪回 `closeTransferFiles` 之后做变异检查，用例实测红（记录的 sha256 是前缀哈希 377c7b…，不是内容哈希 bb18a4…）。
    - G11 的用例改名为 `TestPathSlotIsFreedBeforeTheAuditResultIsConfirmed`（只改名字与注释以对齐新归还点）：阻塞 `FinishFile` 断言自校验结束后、审计结果未确认时槽位已归还且同路径立即重试不被拒——N6 的断言原样保留。

52. **shell 打开与装上之间不再有吞掉中断的窗口**（2026-12-19，PR #33 三轮 delta 复评 H2）：
    - `beginExec` 原先把「读中断标志 + 清除 opening 状态」和「把 shell 装上 + 置 executing」放在两段临界区之间。Ctrl-C 恰好落在两段之间时，会话看起来是空闲的（既不在 opening、也没有命令在执行），`interruptExec` 的守卫两个条件都不成立 → 中断既不记录也不关通道，这次 Ctrl-C 被吞掉，随后命令照常执行（运维以为中断了，命令却跑完了）。
    - 现在两件事合成同一段临界区：读完 `interrupted`、判 `closing`、装上 `s.shell`/`s.in`/`s.reader`、置 `executing`、清 `opening` 全在一把锁里，`opening` 状态一直覆盖到 shell 装上为止。于是「打开在飞但会话看起来空闲」这个状态不再存在，中断要么被 opener 读到（命令被拒绝）、要么落在装好之后的 shell 上（通道被关、命令被打断）。
    - 为了能测这个窗口，`Session` 加了一个测试接缝 `openShellFn`（生产环境为 nil，走 `openShell`）：用例用它伪造「shell 已经打开、还没装上」的时序。
    - 测试：`TestInterruptWhileTheShellOpensIsNotSwallowed`（用例在会话看起来空闲的那一刻发中断，否则在装好之后发；断言中断被兑现——命令被拒绝或被记下——、shell 通道被关、装上的 shell 被摘掉）。把旧结构还原并在窗口里发一次中断（等价于窗口被放大到能稳定命中）做变异检查，用例实测红（the interrupt was swallowed: the session looked idle while the shell was opening）。
    - README 补一句：命令正在打开 shell 时落下的 Ctrl-C 同样会被记住，这次命令不会照常执行。

53. **退出码第三判据的边界写进文档（不改行为）**（2026-12-19，PR #33 三轮 delta 复评 H3）：
    - G6 的第三判据是「没有原生命令时，最后一条语句失败才算失败」。于是 `bash -c 'exit 0'; Get-Item /x -ErrorAction Ignore` 这类命令报 0：原生命令退出码 0（非 0 才透传），`-ErrorAction Ignore` 把错误记录整个吞掉（`$Error` 里没有非 native 错误），最后一条语句的成功状态也不作数。方向是安全的——只会把失败放宽成成功，不会把成功报成失败。
    - 选「写进文档」而不是收紧：唯一剩下的信号是最后一条语句的成功状态（`$?`），而 Windows PowerShell 5.1 会因原生命令的 stderr 诊断翻转 `$?`；拿 `$?` 当失败信号，会把「只打印了一条诊断、退出码 0」的成功命令报成失败，正好破坏 G6 的既有语义。fresh 路径能看见原生命令的诊断（错误流并进了管道），persistent 路径看不见（诊断直接进了进程的 stderr），两条路径也就无法用同一条规则收紧。
    - README 的退出码口径补一句边界：先跑过原生命令且其退出码为 0 时，后续语句的失败若没有写进 `$Error`（例如 `-ErrorAction Ignore`）不计入失败判定，这条命令仍报 0。
    - 测试：`TestPowerShellSilentlyIgnoredFailureAfterNativeSuccess`（pwsh 7：原生命令成功 + `-ErrorAction Ignore` 的失败 → 退出码 0、stderr 里没有那条被忽略的错误文本）；`TestWindowsPowerShellSilentlyIgnoredFailureAfterNativeSuccess`（真实 powershell.exe 5.1 同一条边界）。

54. **写锁的路径键按文件系统的顺序逐段解析（嵌套软链接里的 `..`）**（2026-12-19，PR #33 三轮 delta 复评 H4）：
    - G2 的键解析在软链接目标里遇到相对路径时先 `filepath.Clean` 再递归。真实文件系统不这么干：`alias -> jump/../target.bin`、`jump -> real/sub` 时，内核先展开 alias（目标是 jump/../target.bin），再展开 jump（→ real/sub），最后才处理 `..`（从 real/sub 退回 real）——文件是 `real/target.bin`。提前 Clean 把键算成了根目录下的 `target.bin`，与真实目标的键不同 → 经 alias 与经真实目标两个写句柄都获准并打开同一文件，可截断/交错写。
    - 现在 `resolvePathAliases` 改成逐个路径分量按 symlink 语义处理：遇到软链就把它替换成目标继续走（相对目标相对链接所在目录、绝对目标从根重来），`..` 作用在**已解析**的前缀上而不是名字上；路径已存在时仍走 `filepath.EvalSymlinks`（它就是文件系统的语义），不存在时走新的逐段 walk。深度上限（8 跳）与防环保留。
    - 测试：`TestPathGateNestedAliasWithDotDotSharesSlot`（键级：alias 与真实目标同键、闸门拒绝第二个写者）、`TestConcurrentPushThroughNestedAliasIsRefusedBusy`（handler 级：经 alias 打开的句柄还在时，经真实目标的第二次 begin 立刻 busy 且不打开目标）。把旧的 Clean-then-recurse 实现还原做变异检查，两条用例实测红（键算成 `<dir>/target.bin` 而不是 `<dir>/real/target.bin`；第二个 begin 成功）。
    - README 补一句：归一按文件系统的顺序逐段进行（先解析分量里的软链接，再处理 `..`）。

55. **Windows 的 G6 stderr 用例去掉 bytes.Buffer 的并发读写**（2026-12-19，PR #33 三轮 delta 复评 H5）：
    - `TestWindowsPowerShellNativeStderrIsNotAFailure` 的 persistent 子用例让一个 goroutine 用 `io.Copy` 往 `bytes.Buffer` 里灌持久 shell 的 stderr，测试 goroutine 同时调 `errBuf.String()` 轮询诊断文本。`bytes.Buffer` 不支持并发读写：`-race` 会报 `bytes.(*Buffer).String` 与 `bytes.(*Buffer).ReadFrom` 并发读写，非 race 下也可能读到不一致内容。
    - 现在用互斥保护的 `lockedBuffer`（`internal/host/powershell_test.go`，跨平台文件，Windows 用例直接用）承接后台读协程的写入；并且在断言前先停掉 shell、等 stderr 读协程退出（`stderrDone`），用例不再留下后台读协程。
    - 验证：本机没有 powershell.exe，用等价构造自检——同样的「后台协程写、测试协程读」形状在 `bytes.Buffer` 上 `-race` 实测报竞态（`bytes.(*Buffer).String` vs `bytes.(*Buffer).WriteString`），换成 `lockedBuffer` 后干净；Windows 上由 CI 的 windows job（`go test ./... -race -count=1`）实跑这条 Windows-only 用例。
    - 只改测试代码，不改行为，也就没有 README 口径要同步。

56. **真实 PowerShell 错误改在错误流里逐条计数，不再只靠 `$Error` 的滚动缓冲**（2026-12-19，PR #33 三轮 delta 复评 H6）：
    - G6 的判据是「过滤掉 `NativeCommandError` 之后 `$Error` 里还有没有记录」。`$Error` 是 256 条上限的滚动缓冲，而 Windows PowerShell 5.1 上原生命令的 stderr 会变成 `NativeCommandError` 记录写进这个缓冲：命令先产生一个真实 `Write-Error`，随后一个退出码 0 但往 stderr 写了 256 行以上诊断的原生命令，就能把那条真实错误挤出缓冲，过滤后 `$__qr_errs` 为 0、`$LASTEXITCODE` 为 0 → 真实错误被吞，命令报成功。
    - 现在 fresh 包装在错误流里逐条计数真实的 PowerShell 错误（`$global:__qr_real_errors`：并进管道的每条非 `NativeCommandError` 的 ErrorRecord 记 1，catch 分支的终止错误也记 1），判据取「错误流计数」与「`$Error` 过滤后计数」的**较大值**。取较大值而不是只用错误流：`$Error` 那一路要留着，因为 `-ErrorAction SilentlyContinue` 压掉的错误根本不会流进管道，但仍落在 `$Error` 里（既有 `TestPowerShellErrorBufferFullStillFails` 依赖它）。
    - persistent 包装当时不变：它没有并流，原生命令的 stderr 直接进进程 stderr、不会进 `$Error`。**「persistent 路径不存在这个竞争」这句要收窄**：persistent 路径不会被**原生命令的 stderr** 灌满这个缓冲（真实 powershell.exe 5.1 实测：只有被并进错误流的原生 stderr 才变成 `NativeCommandError` 记录，persistent 包装不并流），但**任何** 256+ 条错误记录同样能把早先的真实错误挤出这个缓冲——第 63 条按这个口径修掉。
    - 测试：跨平台 `TestPowerShellRealErrorSurvivesNativeStderrFlood`（第一例：真实错误 + 原生命令 300 行 stderr，期望 1——pwsh 7 上原生命令的 stderr 不进 `$Error`，本来就过；Windows job 在 5.1 上跑这一例；第二例：把 5.1 的形状搬到任何 host 上复现——真实错误之后用 `NativeCommandError` 记录灌满 `$Error`，期望仍是 1）；Windows `TestWindowsPowerShellRealErrorSurvivesNativeStderrFlood`（真实 powershell.exe 5.1：`Write-Error` + `cmd /c "for /l %i in (1,1,300) do @echo noise 1>&2"`，期望 1）。
    - 变异检查：去掉判据里「取较大值」那一行后，本机复现 5.1 形状的那一例实测红（exit = 0，want 1，stderr 里只有 `real-boom`）。
    - README 的退出码口径补一句：真实 PowerShell 错误按错误流逐条计数，取两者较大值。
    - 六轮补（L7）：`TestPowerShellRealErrorSurvivesNativeStderrFlood` 的第二例注释写「挤出 256 条缓冲」，实现却是 `$Error.Clear()` 再 `$Error.Add(NativeCommandError)`——Add 不淘汰，模拟的是「真实错误已被清掉/挤出、缓冲只剩原生诊断记录」的饱和形状。注释按实现改准。

57. **Windows 的 stderr 语义用例不再依赖 console 码页，CI 用 `-v` 让每条用例可见**（2026-12-19，PR #33 三轮 delta 复评 H7）：
    - 上一轮（G6/F4）新加的 Windows-only 用例（`TestWindowsPowerShellNativeStderrIsNotAFailure`、`TestWindowsPowerShellSilentlyIgnoredFailureAfterNativeSuccess`、`TestWindowsPowerShellRealErrorSurvivesNativeStderrFlood`）都先调 `resetConsoleCodePage(t)`。这个准备在没有控制台的机器上会 `t.Skip`，而 CI 的 windows job 跑的是 `go test ./... -race -count=1`（没有 `-v`）：跳过的用例和跑过的用例在日志里长得一样（包级 `ok`），于是「这条用例在 CI 里到底执行了没有」不可核查——语义钉子可能一直没被真正跑过。
    - 现在这些 stderr 语义用例不再调 `resetConsoleCodePage(t)`：它们断言的是退出码和 stderr 上的纯 ASCII 文本，本来就不依赖码页；码页相关的部分留在 `TestWindowsPersistentShellRestoresConsoleCodePage` 这条专门用例里。同理 `TestWindowsFreshPowerShellFailureStderrIsReadableText`（F4 的 stderr 文本用例）也去掉了码页准备。
    - CI 侧选做法 (a)：给 windows job 的测试命令加 `-v`。理由：日志里能逐条看到 `--- PASS` / `--- SKIP`，跳过和执行在日志里立刻分得开，不需要额外的标记机制；`-v` 只影响日志输出量，不增加用例执行时间（本 job 的用例数固定，windows job 的耗时主要由 PowerShell 子进程启动决定）。
    - 怎么确认的：F4 那一轮里 `resetConsoleCodePage` 在 GitHub runner 上并没有跳过（F4 的 Windows 用例在 CI 上真的变红过），所以码页准备路径在那台 runner 上是通的；这次改动的目的是让「跳过」这件事本身不再可能发生（用例不再依赖码页），而不是修一个当时正在发生的跳过。
    - 只改测试代码与 CI 配置，不改行为，也就没有 README 口径要同步。

58. **取消的写入在结算审计记录之前就归还路径写锁**（2026-12-20，PR #33 三轮 delta 复评 H8）：
    - G3 分支（审计握手拿到 id、随后通道或会话结束）里 `AbandonFile` 在 `release()` 之前调用。`AbandonFile` 要等 relay 的确认（audit 超时窗口内），这段等待期间路径写锁仍被这次**已经取消**的传输占着：同一路径的后续写入被误报成「同一路径正在被写入，请稍后重试」。
    - 现在先 `release()` 再 `AbandonFile`。这次传输从未打开过目标文件（open 在后面），它的字节不可能落到该路径上，写锁对它已无义务。
    - 测试：`TestCancelledBeginReleasesPathSlotBeforeSettlingTheRecord`（`internal/host/sftp_test.go`）。用一个 Done 永不关闭、但 `Err()` 报取消的上下文（`cancelErrCtx`）：路径闸门靠 `context.AfterFunc` 归还写锁，而该回调只在 Done 关闭时才触发，所以测试里闸门自身的归还不会发生，观察到的只有 `begin()` 自己那次显式 `release()`。审计器在 `AbandonFile` 里阻塞（模拟 relay 确认慢），在它阻塞期间另一次对同一路径的 `begin` 必须成功拿到写锁。
    - 变异检查：把 `release()` 放回 `AbandonFile` 之后，该用例实测红（后续写入被拒：`同一路径正在被写入，请稍后重试`）。

59. **自检（stat/sha256）期间通道或会话结束的传输按 unknown 回报，不带 sha256**（2026-12-20，PR #33 三轮 delta 复评 H9）：
    - 路径写锁的自动归还是挂在**通道上下文**上的（`pathgate.tryAcquire` 里的 `context.AfterFunc`）：通道或会话一结束，闸门就把写锁还回去，哪怕这次传输的数据句柄还开着、正在算 sha256。于是算哈希的这段时间里，同路径的后来写者可以拿锁、截断文件；算出来的 sha256 描述的是**后来写者**的字节，不是本次传输的字节，而记录仍写 `completed`——审计记录与盘上的文件对不上（这是 H1 修好之后剩下的另一半：H1 保证哈希在写锁持有期间算，H9 保证算哈希期间写锁不会被通道结束悄悄拿走）。
    - 现在 `fileTransfer` 带着通道上下文（`channelCtx`，只有持写锁的 `push`/`rw` 有；只读 `pull` 不持写锁，通道结束不改变它读到的内容），`finish()` 在自检**之前**与自检**之后**各判一次：判据是上下文的 Done 通道关没关（不是 `Err()`——闸门的归还回调也只看 Done，`Err()` 报了错但 Done 没关的上下文并没有把写锁还回去，文件仍是本次传输的）。任一次判定为「写锁已归还」就把结果按 `status: unknown`、`reason: 会话或通道已结束，结果无法核实` 回报（不带 `bytes`/`sha256`），而不是当成 `completed`。
    - 与既有中断路径合并成同一个判据（`unverifiedReason`）：`interrupted`（连接断了、句柄还开着）先判，其次判写锁是否已归还；两条路都走 `abandon()`：先归还写锁、再 `AbandonFile` 回报 unknown，避免像 H8 那样拿着写锁等 relay 确认。
    - 只读 `pull` 不受影响：它不持写锁，`slotLost()` 对它恒为 false；`pull` 的未知结果仍只由 `interrupted` 触发。
    - 测试（`internal/host/sftp_test.go`）：`TestChannelEndDuringChecksumKeepsResultUnverified`（用可替换的 `hashFile` 钩子让哈希阻塞到通道结束，断言不产生 `completed` 记录、只产生一条带该 reason 的 unknown）、`TestChannelEndBeforeChecksumKeepsResultUnverified`（通道在自检前就结束，断言按该 reason 回报 unknown 且校验和根本没去算）、`TestNormalCompletionKeepsItsChecksum`（通道健在的传输仍记 `completed` 与正确的 sha256）。
    - 变异检查：两处判定各自都有用例能红——只去掉 `finish()` 开头那处（`unverifiedReason` 里的 `slotLost`），`TestChannelEndBeforeChecksumKeepsResultUnverified` 实测红（通道已结束仍去算了校验和）；只去掉自检之后那处，`TestChannelEndDuringChecksumKeepsResultUnverified` 实测红（记录成了 `completed`，sha256 是后来写者文件的哈希）；两处都去掉，两条用例同时红；`TestNormalCompletionKeepsItsChecksum` 在三种变异下都绿。

60. **写锁的路径键在 Windows 上按文件系统的拼写归一（H4 的 Windows 回归）**（2026-12-20，PR #33 三轮 delta 复评）：
    - H4 的逐段 walk 有两处只在 Windows 上犯的错，症状都是「同一个文件算出两个键」，闸门因此把两个写者放进了同一个文件：
      - **8.3 短名**：Windows 上 CI 的临时目录是 `C:\Users\RUNNER~1\...`（`runneradmin` 的短名）。`filepath.EvalSymlinks` 会把每一段换成文件系统用的拼写（它内部用 `FindFirstFile`），但它要求整条路径都存在，而推送的目标文件恰恰还不存在，于是落到逐段 walk；walk 只认软链接、不查拼写，短名留了下来 → 同一条路径在「文件还不存在」与「文件已经存在」两种状态下算出两个键 → 闸门以为两个写者写的是两个文件，第二个写者被放行。
      - **软链目标的盘符**：Windows 的 `os.Readlink` 返回的是 NT 路径（`\??\C:\...` 归一化成 `C:\...`），旧代码遇到绝对目标时把根重置成 `string(filepath.Separator)`（`\`），盘符被丢掉 → 经软链到达的路径键变成 `\users\...`，和直达路径的 `c:\users\...` 不是同一个键。
    - 现在：逐段 walk 在每一段不是软链接时问一次文件系统这段的拼写（Windows 用 `FindFirstFile` 取长名与真实大小写，POSIX 没有第二个拼写，保持原样）；绝对目标按它自己的根重来（Windows 保留盘符 `C:\`，POSIX 是 `/`）。
    - 测试：`TestWriteLockKeyDoesNotDependOnTheFileExisting`（文件出现前后键不变）、`TestWriteLockKeyFoldsTheParentOfAMissingFile`（经软链目录与经真实目录，文件存在前后都同键）。这两条在 macOS 上本来就绿（那里没有第二个拼写），是把「键不随文件是否存在而变」这条不变量钉住；Windows CI 上没有这次修复时，两条连同 H4 之前的 8 条用例实测红（见下）。
    - README 的「已知限制」相应收窄：8.3 短名现在能归一（键取长名），剩下归不了的是硬链接（要归一得拿文件索引而不是名字）。

61. **中断命令的审计记录按命令 id 匹配，不按记录顺序**（2026-12-20，PR #33 三轮 delta 复评）：
    - `TestInterruptedCommandsClearAuditPending` 断言前 64 条命令结果都是 `status: unknown`，用的是记录在列表里的位置。每个被中断的命令跑在自己的通道上，host 在通道关闭时才回报结果，所以后一条命令的结果完全可能先写进列表——CI 上实测红过一次（列表里第 64 条是第 65 条命令的结果 `id:65`）。
    - 现在按命令 id（记录里的 `id` 字段就是协议的命令 id）匹配：id 1..64 各自都要有一条 unknown 结果，缺一条就报错。顺序不再被当成语义。

62. **路径键不再先 Clean，软链后的 `..` 按文件系统解析**（2026-12-20，PR #33 四轮 delta 复评 I1）：
    - `writeLockKeyFor` 在解析前先 `filepath.Clean(path)` 了一遍，于是 H4 新写的逐段 walk 永远看不到那个 `..`：H4 的注释已经写明「先 Clean 会把 `…/a/link/../f.bin` 算成 `…/a/f.bin`，一个文件两个键 → 两个写句柄可能交错写」，代码却还在上游先 Clean 了一遍。
    - 文件系统的解析顺序是逐个分量的：软链接先展开，`..` 再作用在**已解析**的前缀上。`a/link -> a/real/sub` 时 `a/link/../f.bin` 是 `a/real/f.bin`，Clean 把它算成 `a/f.bin` → 两个写句柄拿到两个不同的键、同时打开同一个文件、各自 O_TRUNC、字节交错，没有任何报错。
    - 现在 `writeLockKeyFor` 把路径原样交给解析：`.` 分量、重复分隔符、末尾分隔符由解析自己处理，`..` 按已解析的前缀回退（`filepath.EvalSymlinks` 成功时它自己会 Clean 结果）。
    - 测试：`TestPathGateSymlinkThenDotDotSharesSlot`（键级：两种拼写同键、闸门拒绝第二个写者）、`TestConcurrentPushThroughSymlinkThenDotDotIsRefusedBusy`（handler 级：第二个 begin 立刻 busy 且没有打开/截断目标文件）、`TestWriteLockKeyIgnoresRedundantSeparators`（重复分隔符、`./`、末尾分隔符与普通 `..` 的写法仍归一到同一个键）。
    - 变异检查：把 `filepath.Clean` 加回去，前两条用例实测红（键算成 `a/f.bin` 而不是 `a/real/f.bin`；第二个 begin 成功）。
    - 可达性说明：pkg/sftp 的服务层（`requestFromPacket`）把每条进来的路径都先 `Clean` 一遍，客户端发的 `..` 到不了闸门；这是闸门自身的键契约缺陷，不是一条能直接从客户端打进来的数据损坏路径。

63. **persistent 路径也按错误流逐条计数真实 PowerShell 错误**（2026-12-20，PR #33 四轮 delta 复评 I2）：
    - 第 56 条（H6）只在 fresh 包装里落了这个计数，persistent 包装（agent 命令的默认模式）仍只看 `$Error` 的 256 条滚动缓冲。第 56 条当时写的「persistent 路径不存在这个竞争」是错的——但按第 65 条更正后的口径：persistent 路径不会**被原生命令的 stderr** 灌满这个缓冲（它不并流，原生 stderr 直通进程 stderr），而**任何**主机上 256+ 条错误记录同样能把早先的真实错误挤出缓冲。
    - 复现（persistent）：`Write-Error 'real-boom'` 之后用 256+ 条错误记录灌满 `$Error`，persistent 包装给出 `exit = 0`（stderr 里能看到 real-boom 的文本，退出码却是成功）。
    - persistent 不能像 fresh 那样把错误流整体并进管道：persistent 是交互式会话，stdout 要原样回给 agent，错误流也不能被改写（5.1 上它是 CLIXML）。现在改用 `-ErrorVariable` 这个公共参数在命令执行时收集错误记录：包装在命令前把 `$PSDefaultParameterValues['*:ErrorVariable']` 指到 `'+global:__qr_caught'`（名字带 `global:` 前缀，命令在嵌套作用域里跑时也追加到同一处），命令后按 `NativeCommandError*` 过滤计数，再把默认值原样还回去（命令自己改过这个默认值就保留它自己的）。错误流、stdout 与退出码语义都不变。
    - 边界不变：`-ErrorAction Ignore` 吞掉的错误既不进 `$Error` 也不被 `-ErrorVariable` 收集（cmdlet 根本没报它），所以「原生命令成功后的被忽略失败仍报 0」这条既有边界照旧；`-ErrorAction SilentlyContinue` 压掉的错误仍落在 `$Error` 里，也被收集，判定一致。
    - 测试：跨平台 `TestPowerShellRealErrorSurvivesNativeStderrFlood` 现在 fresh 与 persistent 两条路径都跑两个形状（真实错误 + 原生命令 300 行 stderr；真实错误 + 用 `NativeCommandError` 记录灌满 `$Error`）；`TestPowerShellSilentlyIgnoredFailureAfterNativeSuccess` 加上 persistent 那一侧；Windows `TestWindowsPowerShellRealErrorSurvivesNativeStderrFlood` 加 persistent 子用例（真实 powershell.exe 5.1：Write-Error + cmd /c 300 行 stderr，期望 1）。
    - 变异检查：把 persistent 的捕获去掉（回到 HEAD 的包装），persistent 那一侧实测红（`exit = 0, want 1`，stderr 里有 real-boom）。
    - 更正：第 56 条（H6）的提交信息里那句「persistent 包装不变……那里不存在这个竞争」不成立，本条更正；该结论以本条为准。

64. **退出码判据用的计数器不再受用户赋值影响（J1）**（2026-12-20，PR #33 四轮 delta 复评）：
    - 现象：运维在持久会话里执行 `$global:__qr_real_errors = 5` → 该命令自己退出 1，之后**同会话每条命令**都退出 1，直到 shell 重启。
    - **I2 之后这条已经关掉了**（核实结论与依据）：persistent 包装现在每条命令都用 `-ErrorVariable` 收集错误记录，并在命令结束后**重算** `$global:__qr_real_errors`（capture 起点还把 `$global:__qr_caught` 重置为空），所以用户对计数器的赋值在命令结束时被覆盖，进不到下一条命令——同会话里下一条干净命令实测退出 0。
    - 还剩两处残留（本次补掉）：用户给 `$global:__qr_caught` 赋值时，capture 结束的重算把那个值当成了错误记录（过滤器只排 `NativeCommandError*`），于是**赋值的那条命令自己**退出 1；fresh 包装的计数器是命令执行期间累加的，用户在命令里给 `$global:__qr_real_errors` 赋值会让它被当成错误计数，那条命令退出 1（fresh 是一次性进程，不会污染后续会话）。
    - 现在两处都只数真的错误记录：重算时用 `$_ -is [System.Management.Automation.ErrorRecord]` 过滤；fresh 包装改成把记录收进列表、命令结束后再算次数，与 persistent 一致。
    - 测试：跨平台 `TestPowerShellErrorCountSurvivesAUserAssignment`（persistent 与 fresh 两条路径 × 两个赋值：赋值的那条命令退出 0、下一条干净命令退出 0）；Windows `TestWindowsPowerShellErrorCountSurvivesAUserAssignment`（真实 powershell.exe 的持久会话，同一形状）。
    - 变异检查：回到 I2 的实现，fresh 的 `$global:__qr_real_errors = 5` 与 persistent 的 `$global:__qr_caught = 5` 两条实测红（都是退出 1）。

65. **退出码口径的文档收口（J2）**（2026-12-20，PR #33 四轮 delta 复评）：
    - README 的退出码段与 `powershell.go` 上方注释原来都写着「Windows PowerShell 5.1 上原生命令的 stderr 会往里塞 `NativeCommandError` 记录」，缺前提。**这个前提在真实 powershell.exe 5.1 上实测过**：只有**被并进错误流**的原生 stderr 才变成 `NativeCommandError` 记录——fresh 包装并流 ✓；persistent 包装不并流（原生命令的 stderr 直通进程 stderr，5.1 实测 `$Error` 里没有这种记录）；pwsh 7 在并流时同样生成 `NativeCommandError` 记录（`ErrorRecord`，只是不进 `$Error`），不并流时原生命令的 stderr 直通为文本。现在两处都按这个口径写。
    - 同时写清这条只影响 `$Error` 那一路判定：persistent 路径改用 `-ErrorVariable` 逐条收集，已经不依赖 `$Error` 的滚动缓冲；fresh 路径把错误流并进管道后逐条数。判据仍取两者的较大值。而「256+ 条错误记录把早先的真实错误挤出缓冲」这一条对两条路径都成立（任何主机）。
    - 「边界」段（`-ErrorAction Ignore` 吞掉的失败仍报 0）不变——I2 已加 persistent 侧用例钉住（第 63 条）。
    - 备案第 56 条已由 I2 就地更正（并按上面的实测口径收窄），第 62/63/64 条与本条自洽：三处对同一机制给的是同一个结论。
    - Windows 用例钉住前提（两条都在 fresh 路径上，因为前提只在那里成立）：`TestWindowsPowerShellNativeStderrReachesTheErrorBuffer`（5.1 上原生命令写 stderr 后 `$Error` 里有 `NativeCommandError` 记录）、`TestWindowsPowerShellNativeStderrFloodsTheErrorBuffer`（300 行诊断把早先的真实错误挤出缓冲，而包装自己的计数仍然看得见它，命令仍然退出 1）。

66. **路径键归一在长路径（超过 MAX_PATH）上不再靠裸调用硬扛（J4）**（2026-12-20，PR #33 四轮 delta 复评）：
    - `canonicalComponent` 用裸的 `syscall.FindFirstFile` 查分段的长名，而 Win32 的这个调用只认 MAX_PATH（260 字符）：路径更深时它可能失败 → 该分段保留原拼写 → 8.3 短名与长名又算出两个键（第 60 条修的洞在深路径上重现）。
    - `\\?\` 前缀能解开长度限制，但它同时关掉短名展开，不能用来做这次查询；所以长路径改为列父目录（`os.ReadDir` 自己会加前缀 ✓）再按名字匹配（Windows 的名字比较不区分大小写 ✓）。
    - 实测说明：这条是**推断出来的**，在 CI 的 windows runner（Windows 11 镜像，长路径已启用）上，裸的 `FindFirstFile` 在 376 字符的路径上仍然成功，所以用例在修复前后都是绿的——它钉的是「归一在长路径上仍然成立」，而在没有启用长路径的机器上（裸调用会失败）没有这条兜底就会静默失效。
    - 测试：`TestCanonicalComponentResolvesLongPaths`（Windows：超过 260 字符的深路径上归一仍然成立，且深路径的键里看不到短名）。

67. **含通配符的路径分量不做归一（J5）**（2026-12-20，PR #33 四轮 delta 复评）：
    - `FindFirstFile` 收的是模式：分量里的 `*` / `?` 会匹配到别的文件上，查回来的是那个文件的名字——一条路径的键就落到了另一条路径上（第二个写者被误拒；不会绕锁）。
    - 现在归一前先看分量里有没有 `*` / `?`，有就原样保留。
    - 测试：`TestCanonicalComponentKeepsWildcardComponents`（Windows：含通配符的分量原样保留，且模式路径的键不等于它匹配到的文件的键）。
    - 变异检查：Windows CI 实测红（`canonicalComponent("...\*.bin") = "a.bin"`）——修复前这条用例在 CI 上真的失败过。
    - 五轮补（K5）：Win32 的模式字符除 `*` / `?` 外还有 `"`（DOS_DOT）、`<`（DOS_STAR）、`>`（DOS_QM）（[MS-FSA] 2.1.4.4），同样会让键落到被匹配的文件上。代码与用例补上这三个字符；缺口是已验证的（旧代码只查 `*?`），Windows 上的匹配行为是推断（本机非 Windows），用例钉的是「这些字符永不当作模式」这条契约。
    - 六轮补（L3）：`pathgate_windows.go` 里 `canonicalComponent` 与 `readDirEntryName` 各被追加成了两段重复的 doc 注释（J4 与 K5 各加了一套）；合并成一段，wildcard 段写全 `*?"<>` 字符集，避免读者按旧口径理解守卫。只改注释。

68. **CI 的 check job 也用 -v 跑测试（J6）**（2026-12-20，PR #33 四轮 delta 复评）：
    - 上一轮只在 windows job 上加了 `-v`，check job 里 POSIX 用例的静默 skip（例如没有软链权限时的 `t.Skipf`）仍然看不出来——包级 `ok` 一样。
    - 现在 check job 的 `go test ./... -race -count=1` 也加 `-v`，与 windows job 一致。选 `-v` 而不是 `-json`：`-json` 的输出还得再解析一遍才看得出跳过，`-v` 的 `--- PASS` / `--- SKIP` 直接可读；日志量与耗时可以接受——windows job 加 `-v` 后整 job 45–64s，check job 的用例更多但同量级，离 20 分钟的超时很远。

本备案为冻结计划的正式组成部分，实现以备案后语义为准。

69. **fresh 包装的错误收集改用有上限的 List（K1）**（2026-12-21，PR #33 五轮 delta 复评）：
    - J1 把 fresh 包装的错误计数改成了「把记录收进数组」，实现是每条错误做一次 `$list = $list + @($_)`：每次都复制整个数组，工作量随错误条数平方增长（本机 pwsh 7.5.4 直接测量：20000 次纯拼接 7–10s；整个 fresh 包装跑 20000 条可见错误，改前 82–134s，改后 16–36s）。
    - 另外两个问题：用户命令里 `$global:__qr_caught = 5` 之后再来一条 `Write-Error`，收集代码的 `.Add`/`+` 会抛 `op_Addition` 的内部错误，把命令自己的错误文本顶掉（退出码碰巧仍是 1，但 stderr 上是包装源码与内部错误）；收集没有上限，20000 条错误全留在数组里，而判据只需要「有没有」。
    - 现在改用 `[System.Collections.Generic.List[object]]` 逐条 `.Add()`，收集前判「变量仍是包装自己的 List 且条数 < 64」：容器被命令改成别的类型时跳过收集、判定退回 `$Error` 那一路，真实错误文本照常写 stderr；条数封顶 64（判据只看 > 0）。
    - persistent 路径的 `-ErrorVariable` 本身无法封顶：收集量在单条命令内随错误条数线性增长，命令结束由收尾清掉（下一条命令的 capture start 也会重置）。`psErrorCount` 改成原地遍历计数、不再把整表过滤成新数组。这条边界写进了 README 的退出码段。
    - 测试：`TestPowerShellFreshErrorCollectionIsBounded`（5000 条错误在宽松时限内完成且退出 1；200 条错误时命令内读到的收集条数是 `count=64`；用户赋值后错误文本保留、无 `op_Addition`）。其中「封顶」一例在旧实现上实测红（`count=200`）、「用户赋值」一例实测红（stderr 缺 `boom-k1`、带 `op_Addition`）；「5000 条」一例是存活时限、不是红绿判据（旧实现在 20000 条的实测里也落在时限内，见上；用例从 20000 降到 5000 是为了少给整个测试套件加压），确定性的防护是封顶那一例——封顶后每条错误的工作量是 O(1)，平方项不可能回来。

70. **`$PSDefaultParameterValues` 被置空/删除后会话不再整条假失败（K2）**（2026-12-21，PR #33 五轮 delta 复评）：
    - persistent 包装的 capture start/end 直接对 `$PSDefaultParameterValues` 做下标访问。运维在会话里执行 `$PSDefaultParameterValues = $null` 或 `Remove-Variable PSDefaultParameterValues` 之后，包装自己抛 `Cannot index into a null array`，这个错误进 `$Error`，于是**该条及之后每条**命令都退出 1，stderr 还多出包装源码片段——方向是假失败。
    - 现在 capture start 先判 `$PSDefaultParameterValues -is [System.Collections.IDictionary]`：是字典才保存旧值、设 `*:ErrorVariable` 默认值并记下已设置；不是（`$null`、被删、被赋成别的类型）就跳过设置，判定退回 `$Error` 那一路（非原生错误照样看得见）。capture end 用同一个标志判「要不要还原」，并再判一次字典类型——命令执行期间把自动变量换成非字典时不能还能索引它。
    - `= @{}`、`.Clear()`、`.Remove(...)` 与 `= "oops"`/`= 5`（类型转换失败、状态不变）本来就没问题；`= $null` 与 `Remove-Variable` 两种形状现在也安全，设回字典后捕获继续工作。
    - 测试：`TestPowerShellErrorCaptureSurvivesANulledDefaultParameterDictionary`（nulled / removed 两种形状各跑一个持久会话：置空那条命令与随后的干净命令退出 0、捕获关闭期间 `Write-Error` 仍退出 1、设回 `@{}` 后 `Write-Error` 仍退出 1，且 stderr 里没有 `NullArray`）。旧实现上两例实测红（置空那条命令本身退出 1，stderr 是 `Cannot index into a null array`）。
    - 六轮补（L2）：这个 fallback 只在备案里写了，README 缺——捕获停用期间原生命令 stderr 的洪峰与 256+ 条错误记录的保护同样失效，直到设回字典。README 退出码段补上这句，与本条口径一致。

71. **被用户 catch 的 `-EA Stop` 终止错误在错误洪峰下仍算失败（K3）**（2026-12-21，PR #33 五轮 delta 复评）：
    - persistent 的 `-ErrorVariable` 对「命令自己 catch 住的 `-ErrorAction Stop` 终止错误」交给变量的是 `System.Management.Automation.ActionPreferenceStopException`（pwsh 7.5.4 实测；`FullyQualifiedErrorId` 为空），不是 `ErrorRecord`。旧过滤只认 `ErrorRecord`，于是这条被丢掉；命令随后再 `$Error.Clear()` 并灌入 256+ 条错误记录时，`$Error` 那一路也被挤空，两边都数不到 → 退出 0。没有洪峰时靠 `$Error` 那一路仍是 1，所以是「残差」而不是彻底吞掉。
    - 现在 `psErrorCount` 同时接受 `ActionPreferenceStopException`。同一个改动对 fresh 的 catch 分支也有意义：外层 catch 收到的是 `ErrorRecord`（实测），未 catch 的终止错误本来就能数到。
    - 评估了两个收不到的边界，写进 README 时最初把口径写错（L1 更正）：用户 catch 的 `throw` 在 `-ErrorVariable` 里没有记录（实测 0 条）、也不进错误流，但接住它的终止错误本身仍写进 `$Error`——没有洪峰时 `$Error` 那一路报 1，只有洪峰把它挤出缓冲后才按成功算（0），与 `-EA Ignore`（任何情况都 0）不同类。另外 persistent 下用户 catch `-EA Stop` 后自己 `$Error.Clear()`，`-ErrorVariable` 的收集不受清空影响，同一命令仍报 1，而 fresh 清空后报 0：两路都有收集机制的差异，不是判定口径不一致。
    - 没有把 `-ErrorVariable` 默认值机制加到 fresh：那会把每条错误同时收两路（管道一遍、`-ErrorVariable` 一遍），而 `-ErrorVariable` 本身无法封顶，正好把 K1 刚给 fresh 加上的 64 条上限打穿；只影响一次性进程，代价与收益不成比例。
    - 测试：`TestPowerShellCaughtTerminatingErrorSurvivesAnErrorFlood`（persistent 无洪峰 / 有洪峰都退出 1；fresh 无洪峰退出 1；fresh 有洪峰按已知限制退出 0，用例注释写明改行为时要同步 README）。旧实现在 persistent 洪峰一例上实测红（exit = 0, want 1）。

72. **5.1 persistent 上真正会灌满 `$Error` 的形状补上用例（K4）**（2026-12-21，PR #33 五轮 delta 复评）：
    - `TestWindowsPowerShellRealErrorSurvivesNativeStderrFlood` 原有的 persistent 子用例（`Write-Error` + `cmd /c` 300 行 stderr，不并流）在 5.1 上**不修 I2 也会过**（四轮 CI c081ef4 实测 `native=0`、`still=1`）：persistent 包装不并流，原生 stderr 不进 `$Error`。它钉不住 I2 的 `-ErrorVariable` 捕获。
    - 5.1 persistent 下能把 `$Error` 灌满的形状是命令自己 `2>&1`：新增子用例 `persistent/command merges stderr`（`Write-Error "real-boom"; cmd /c "…300 行 stderr…" 2>&1 | Out-Null`，断言退出 1、stderr 里有 real-boom）。原不并流子用例保留作对照，注释按 J2 口径改准（只有并流的原生 stderr 才成记录）。
    - 本机没有 5.1，红绿由 CI windows job 实跑；回退 I2（去掉 `-ErrorVariable` 捕获）时该形状应失败，依据是同一条记录只能靠捕获看见——与跨平台「错误缓冲被原生诊断记录灌满」一例同理（那一条在回退时实测红过）。

73. **≥260 字符路径上的 8.3 短名不归一是已知边界（K6）**（2026-12-21，PR #33 五轮 delta 复评）：
    - J4 的长路径兜底是「`FindFirstFile` 失败时列父目录、按长名不区分大小写匹配」。列目录（`os.ReadDir`）只给长名，所以一条 ≥260 字符路径上若某段用 8.3 短名拼写，该段保留原样 → 同一文件长短名两种拼法算出两个键（与第 60 条修的洞同类，只在深路径段上；不绕锁，只放宽互斥）。
    - 两条路都评估过：① 回退时对目录项再取短名做二次匹配——目录项列表里没有短名，`FindFirstFile` 恰好就是在这条路径上失败才走的兜底，`GetShortPathNameW` 要另绑 kernel32、且 8.3 名是否生成取决于卷设置，CI 上构造不出稳定会红的用例；② 写进已知边界。
    - 选 ②：这条边界与硬链接同类（归一需要文件索引而不是名字），代价是深路径段的互斥可能放宽，不会绕锁。README 的写锁段与 `readDirEntryName` 的注释写明这个限制。
    - 六轮补（L5）：README 那句原来写「深度超过 260 字符」，同句前面已是「达到或超过 260 字符的路径」，而「深度」会被读成目录层级；改为「路径长度达到或超过 260 字符」。

74. **用户自己的 `*:ErrorVariable` 默认值在命令执行期间被包装顶掉，写进已知边界（K7）**（2026-12-21，PR #33 五轮 delta 复评）：
    - persistent 包装用 `$PSDefaultParameterValues['*:ErrorVariable'] = '+global:__qr_caught'` 收集错误。运维若自己设过 `$PSDefaultParameterValues['*:ErrorVariable'] = '+usrvar'`，命令执行期间这个默认值被包装换成自己的名字，用户的 `$usrvar` 收不到错误；命令结束后包装还原原值，后续命令仍按用户的设置走。
    - `-ErrorVariable` 只接受一个变量名，没有办法「保留用户的名字并另行收集」，所以两条路都不两全：① 写进已知边界；② 发现用户已有默认值就不覆盖（代价是该会话的洪峰保护退回 `$Error` 一路）。路线 2/3 都倾向 ①，选 ①。
    - README 的退出码段与 `psErrorCaptureStart` 上方注释写明这条固有影子。
    - 六轮补（L6，pwsh 7.5.4 实测）：运维设的是 cmdlet 特有的键（`$PSDefaultParameterValues['Get-Item:ErrorVariable'] = '+global:usrvar'`）时，PowerShell 把它和包装的通配默认值视为冲突，「这些默认值已被忽略」，并每次匹配的 cmdlet 调用都往命令的 stdout 打一条 `WARNING: Multiple different default values are defined in $PSDefaultParameterValues for the parameter matching the following name or alias: ErrorVariable. These defaults have been ignored.`（实测 1/2/3 次 `Get-Item` 调用对应 1/2/3 条）。实测结果：设键那条命令退出 0；随后 `Get-Item`（`-ErrorAction SilentlyContinue`）那一版退出 1（靠 `$Error` 那一路，捕获没收到）；再 `$Error.Clear()` + 256 条记录洪峰后退出 0（捕获漏掉、缓冲又被挤空）；干净命令仍 0。README 与注释按这个实测补上「漏捕获 + WARNING 混进 stdout」这条边界。
    - 七轮定论（M4，pwsh 7.5.4 精确探针，两种写入顺序）：设
      `$PSDefaultParameterValues['Get-Item:ErrorVariable'] = '+global:usrvar'` 之后跑一条触发
      `Get-Item` 错误的命令。专有键先设、包装随后写通配键（A）：`exits=[0 1 0] warnings=1 usr=0 usrType=null caught=0 err=1`；专有键在命令内后设（B）：`exits=[1 0] warnings=1 usr=0 usrType=null caught=0 err=1`。结论：两套默认值都被忽略——**专有键自己也没有收集**（`$global:usrvar` 是 null，什么都没收到），包装的捕获同样收不到；错误只留在 `$Error`，所以没有洪峰时退出 1、洪峰把它挤出后退出 0。1/2/3 次调用分别出现 1/2/3 条 WARNING。路线 4 的 `usr=1` 是 `@($null).Count` 的读数假象（`@($null)` 长度为 1），按本条为准。

75. **四处旧前提跟 J2 更正同步，pwsh 7 的表述按实测改准（K8）**（2026-12-21，PR #33 五轮 delta 复评）：
    - 与 J2 更正后的口径打架的地方：备案第 63 条的开头仍写「5.1 上原生命令的 stderr 变成 NativeCommandError 记录写进 $Error，256 行诊断就能把早先的真实错误挤出缓冲」（persistent 不并流，不会被原生 stderr 灌满）；`psErrorCaptureStart` 上方注释写「on 5.1 the native stderr fills the buffer」缺「并流时」；`powershell_test.go` 的 H6 用例注释同样缺限定。三处统一成：5.1 并流 ✓ / persistent 不并流 ✗ / 任何主机 256+ 条错误记录都能挤掉缓冲；persistent 的判定靠 `-ErrorVariable`，不依赖这条前提。
    - pwsh 7 的表述原来写「两种情况都不产生这种记录（原生命令的 stderr 是文本）」。实测（pwsh 7.5.4）并流时同样生成 `NativeCommandError` 记录（`type=ErrorRecord`，`fqid=NativeCommandError`），只是**不进 `$Error`**；不并流时直通文本。fresh 包装的 `NativeCommandError*` 过滤在 pwsh 7 上也靠这条排除原生 stderr。顶部注释与第 65 条按这个口径改。
    - `powershell_windows_test.go` 的父测试与 persistent 子用例注释按 K4 改准（只有并流的原生 stderr 才成记录）。README 退出码段核过，已与这个口径一致，不改。
    - 只改注释与文档，不改行为。
    - 六轮补（L4）：`powershell_windows_test.go` 的 `TestWindowsPowerShellNativeStderrReachesTheErrorBuffer` 注释还留着「pwsh 7 的并流 stderr 直通为文本」的旧口径，按本条改准。

76. **两条既有脆用例改成事件驱动同步（L8）**（2026-12-21，PR #33 六轮 delta 复评）：
    - `TestLoginInflightVerificationBudget`（console）：用 `time.Sleep(100ms)` 当作「多余的尝试已被拒绝」的同步。机器负载高时，8 个超出预算的请求可能在窗口内还没被调度到，测试放开两路验证后它们才到，此时槽位已空 → 被放行 → `redirects=9 throttled=1` 型假红。现在改成「在持有两个槽位期间等待 8 个 429 响应」：还在等槽位的请求产生不了响应，所以此刻收到的都只能是预算的裁决；放开两路之后只等 2 个重定向。没有墙钟窗口参与同步（超时只是失败上限）。
    - `TestDisconnectKillsRunningCommand/{persistent,fresh}`（host）：`waitServe` 原本用一个 5s 截止时间同时覆盖「relay 把断开送到 host」和「Serve 做完本地收尾」。实测正常收尾约 1.5ms（3 次单跑；72 个 CPU hog 下 5 次，最慢 84ms），整包并发时一旦第一段被拖慢，第二段就被误报成 `Serve did not return`。现在先等 `conn.Done()`（连接关闭这个确切事件，10s 上限），再做产品断言（进程被杀死、unknown 审计记录），最后用 30s 的存活检查确保 Serve 返回——最后这步是 liveness，不是时序断言。
    - 复现情况：console 用例在并发 host 包 `-race` 负载下跑了 40 次同进程 + 20 次新进程，0 失败；host 的 5s 超时在 3 次单跑（1.5ms 量级）与 5 次 72-hog 运行（最慢 84ms）里都没复现。假红机制如上；两条都按「事件驱动」改写，验证方式是同样的负载场景重跑 0 失败，再加整包 `go test ./... -race -count=1` 三次全绿（两次常态、一次 16 个 CPU hog 下，host 包 253s）。
    - 两条都不是产品时序问题：产品侧的收尾事件（连接关闭、进程被杀、审计 unknown）都有独立断言，未改产品代码。
