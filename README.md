# QuickRelay

开源远程运维临时隧道：用户机免安装 host 客户端、Web 控制台一次性配对、会话 TTL 自动拆除，运维 Agent 拿一个远程链接即可零密钥接入管理员 shell。用户机启动后，窗口上显示一次性配对码：

[![release](https://github.com/MisonL/quickrelay/actions/workflows/release.yml/badge.svg)](https://github.com/MisonL/quickrelay/actions/workflows/release.yml) [![ci](https://github.com/MisonL/quickrelay/actions/workflows/ci.yml/badge.svg)](https://github.com/MisonL/quickrelay/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8)](https://go.dev) [![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE) [![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-555)](https://github.com/MisonL/quickrelay/releases)

```
配对码 A4F2-9K · 等待运维接入
请把配对码告诉运维人员；接入期间请不要关闭本窗口。
```

## 特性一览

| 特性 | 说明 |
| --- | --- |
| 用户机免安装 | host 为单个可执行文件，内嵌 SSH server，通道内是管理员 shell |
| 一次性配对与加密数据面 | 控制台配对码批准 + 一次性远程链接接入；数据面端到端加密、会话 TTL 自动拆除、会话命令、文件传输留审计——完整口径见「架构」「安全边界」「配置」与「审计」 |

## 快速开始

前置依赖：Docker（步骤 1）或 Go 1.26（`go.mod` 要求 Go 1.26.0，步骤 2、3 本地构建）、现代浏览器（控制台）、用户机管理员权限（host 需要管理员 shell，各平台提权与启动口径见 [`docs/config.md`](docs/config.md)「host 参数」）。

```sh
# 1. 启动服务端（本机演示；生产请按 docs 部署到容器或 PaaS）
docker build -t quickrelay-server . && docker run --rm -p 127.0.0.1:8080:8080 -e QUICKRELAY_EXTERNAL_URL=http://localhost:8080 -e ADMIN_PASSWORD=demo-pass quickrelay-server
# 2. 另开终端运行用户机客户端（需要管理员权限：发布产物带 UAC manifest 启动即弹提权；go build 产物没有 manifest 也不做运行时提权，请以管理员身份启动，见上方前置依赖）
go build -o host ./cmd/host && ./host --server http://localhost:8080
# 3. 浏览器打开 http://localhost:8080/login 登录，向用户索取其窗口上的配对码并输入批准会话，把页面展示的远程链接（http://localhost:8080/#token=<令牌>）交给 Agent
go build -o agent ./cmd/agent && ./agent connect 'http://localhost:8080/#token=<令牌>'
```

批准后 Agent 进入 REPL：`exec <命令>`、`push <本地> <远程>`、`pull <远程> <本地>`、`quit`；一次性进程用连接级 `agent connect ... --fresh`，或在 JSON 请求里写 `{"op":"exec","fresh":true,"cmd":"..."}`，裸行糖不支持 `--fresh`；远程链接一次性有效，会话默认 30 分钟后自动拆除。输出分块、响应上限与请求 `id` 去重口径见 [`docs/config.md`](docs/config.md)「Agent REPL 与协议」。

## 架构

```mermaid
flowchart LR
  U[用户机 host] -- 出站 wss --> E[边缘 TLS<br/>nginx / Caddy / PaaS / Cloudflare]
  A[运维侧 agent] -- wss --> E
  E -- 明文 HTTP/WS --> R[relay + Web 控制台]
  B[运维浏览器] -- https --> E
```

- relay 与 Web 控制台是同一个进程，只监听明文 HTTP/WS，TLS 交给边缘终结，因此 Docker 自托管和免费 PaaS 都能部署。host 在用户机内嵌 SSH server，通道内是管理员 shell；SSH 载荷在正常转发时端到端加密，relay 只做字节桥接，不解析命令内容。host 与 agent 各生成临时 ed25519 密钥：host 公钥在注册时绑定会话，agent 通过 `ready` 帧拿到并严格执行 HostKeyCallback，不匹配就不打开命令通道。授权链路：控制台管理员口令 -> 向用户索取其窗口上的配对码并输入批准 -> 一次性远程链接（短期 token，走首帧提交）-> Agent 零密钥接入。

### 审计

审计文件是 `<data-dir>/audit.jsonl`（默认 `data/audit.jsonl`），每行一个 JSON 对象，按 `kind` 区分：`session`、`command-start`、`command-result`、`file-start`、`file-result`、`console`；`command-start` / `file-start` 写盘并 fsync 成功后才回 ack，未确认前 host 不执行命令、不开启受审计的传输或破坏性文件操作（唯一的预检例外在 agent 侧：`push` 在闸门之前还会探测目标是否存在、按需创建远端父目录，见「已知限制」与 [`docs/known-limitations.md`](docs/known-limitations.md)）。逐字段口径（`reason` 清洗与固定文案、sha256 未计算原因与 256 MiB 上限、路径截断标记、短传判定、写闸门不记审计、旧日志兼容、不审计的请求、审计页各列）见 [`docs/audit.md`](docs/audit.md)。

> [!WARNING]
> 命令全文、远端路径、改名/链接的 `target` 与文件失败原因按设计明文写入 `<data-dir>/audit.jsonl`，`data/` 需按敏感数据目录保护和备份。配对码不写入审计，token 与远程链接不写入审计，服务端日志只记 SHA-256 前 8 字节指纹。

## 配置

| flag | 环境变量 | 默认 | 说明 |
| --- | --- | --- | --- |
| `--port` | `PORT` | 8080 | 明文 HTTP/WS 监听端口；非法值启动失败，显式 `--port` 优先于 `PORT` |
| `--external-url` | `QUICKRELAY_EXTERNAL_URL` | 必填 | 对外基地址，用于生成远程链接；`https://` 时控制台 cookie 带 Secure，`http://` 仅建议内网使用 |
| — | `ADMIN_PASSWORD` | 必填 | 控制台管理员口令（argon2id 校验），只从环境变量读取 |
| `--downloads-dir` | `QUICKRELAY_DOWNLOADS_DIR` | 空 | 客户端二进制目录，提供下载页与 SHA-256 |
| `--data-dir` | `QUICKRELAY_DATA_DIR` | `data` | 审计 JSON Lines 落盘目录，不存在时以 0700 创建 |
| `--session-ttl` | | 30m | 会话寿命，从批准时刻起算，到期自动拆除 |
| `--token-ttl` | | 5m | 一次性令牌有效期，且不超过会话剩余期限 |
| `--code-ttl` | | 10m | 配对码有效期；过期后 pending 会话被回收 |
| `--handshake-timeout` | `QUICKRELAY_HANDSHAKE_TIMEOUT` | 30s | host/agent 首帧握手超时，超时即断开并释放预算 |
| `--max-inflight-handshakes` | `QUICKRELAY_MAX_INFLIGHT_HANDSHAKES` | 128 | 在途握手（upgrade 后未发首帧）的全局上限，host 与 agent 各自计数 |
| `--max-handshakes-per-source` | `QUICKRELAY_MAX_HANDSHAKES_PER_SOURCE` | 16 | 在途握手的每来源上限，host 与 agent 各自计数 |
| `--register-burst` | `QUICKRELAY_REGISTER_BURST` | 5 | 每来源注册令牌桶容量 |
| `--register-refill` | `QUICKRELAY_REGISTER_REFILL` | 10s | 每来源补回一个注册令牌的时间 |
| `--max-pending` | `QUICKRELAY_MAX_PENDING` | 100 | 待批准会话全局上限 |
| `--max-auth-failures` | `QUICKRELAY_MAX_AUTH_FAILURES` | 10 | 每来源每分钟允许的 agent 认证失败次数，超过后该来源的升级请求直接 429 |
| `--heartbeat-interval` | `QUICKRELAY_HEARTBEAT_INTERVAL` | 30s | 对已建立会话的 host/agent 发送心跳 ping 的间隔 |
| `--heartbeat-timeout` | `QUICKRELAY_HEARTBEAT_TIMEOUT` | 10s | 单次心跳的 ping 写与等待 pong 各自的上限；极慢链路需按链路调大 |
| `--trusted-proxy-header` | `QUICKRELAY_TRUSTED_PROXY_HEADER` | 空 | 可信反代转发头开关，默认忽略；开启条件与覆盖要求见下指向 |

服务端配置走 flag 与环境变量；配置优先级（显式 flag 优先于 `QUICKRELAY_*` 环境变量，非法值直接启动失败，三个 TTL 只有 flag 且必须为正时长）、实例内存建议，以及 host 与 agent 的参数说明，见 [`docs/config.md`](docs/config.md)；上表各 flag 被省略的完整说明在「服务端 flag 细节」。

## 安全边界

- 反目标（本项目不做）：加壳、混淆、隐藏进程、注入、写注册表持久化、装系统服务、静默自启动。
- 限速与握手预算按入口与来源分开计数，来源地址默认取连接对端，只有显式开启 `--trusted-proxy-header` 才信任反代写入的转发头；日志不得出现配对码、token 或远程链接明文，只记 SHA-256 指纹前 8 字节。配对码与远程链接均一次性，重放、过期、伪造都会被拒绝；控制台待接入列表不显示配对码；未登录无法批准会话或查看下载清单，`/dl` 分享链接、cookie 撤销与共享浏览器口径等细节见 [`docs/threat-model.md`](docs/threat-model.md)。
- host 只接受控制台批准的 Agent 公钥，SSH host key 是启动时生成的临时密钥；agent 只认 relay 在 `ready` 帧转发的 host 公钥。
- 持久 shell（POSIX）只接受能跑哨兵 wrapper 的 POSIX shell，其他 shell 回退 `/bin/sh`；哨兵 marker 机制只避免命令误读包装行，不防已授权运维伪造，完整口径见 [`docs/threat-model.md`](docs/threat-model.md)。
- 控制面（配对码、机器名、审计文本、公钥）对边缘/服务端可见，数据面加密只在正常转发时成立，完整边界见 [`docs/threat-model.md`](docs/threat-model.md)；发布二进制不做代码签名，release 工作流预留可选签名步骤槽位，无签名前提下的误报对策见 `docs/2026-12-15-remote-ops-tunnel-design.md`，秘密扫描告警的复核记录见 [`docs/secret-scan.md`](docs/secret-scan.md)。

## 已知限制
以下为摘要，每条完整正文逐字见 [`docs/known-limitations.md`](docs/known-limitations.md)。

- relay 会话状态保存在单进程内存里，只支持单副本部署；免费 PaaS 的休眠/缩容会中断隧道，需要常驻实例。
- 审计是单文件 JSONL 追加、无轮转、启动时全量加载，长期运行需外部归档，载入时超限与坏行跳过，短写在落盘侧回滚到最后完整记录边界（回滚本身失败则进入不可信态、拒绝后续写入直到重启），文件尾部缺行尾换行时载入自愈：可解析的补回换行保留、解析不了的才回截并记服务端日志；传输的本地 I/O 卡在不会返回的内核系统调用里时 unknown 回报延后，占住每会话 64 条在途文件记录之一，会话结束由 relay 关闭清扫兜底。
- 服务端在注册确认帧里没有声明 `file-audit` 能力时，新 host 在打开传输文件或执行纳入审计的破坏性文件命令之前拒绝文件操作并提示升级服务端后重新启动 host，命令操作不受影响（被拒的 push 只剩只读探测——目标与各缺失父目录各一次 `Stat`、再加最深那个已存在的父目录一次 `Stat`、`Mkdir` 被拒后一次 `Lstat` 回查，次数随路径深度而定；父目录创建与 chmod/utimes 类元数据写入随同一判定被拒；当前 host 不自动重连）；判定只看握手时 relay 回显的 `capabilities`，旧 host 接新 relay 行为不变（见「relay 未声明 file-audit 能力时的文件操作拒绝」）。
- 持久 shell 中后台方式（`&`）启动的进程 stdout 会归到之后执行的命令；后台任务建议用 `--fresh` 或把输出重定向到文件，但 `--fresh` 的命令本身两端都随会话结束被回收（Windows 走 Job Object，POSIX 走进程组 SIGKILL）；它已结束留下的进程两端不同——Windows 一并随 Job 终止，POSIX 没人杀、能活过会话（自行脱离进程组的后代同样如此），host 被强杀时的残留再按平台分列（见「强杀与崩溃路径的进程回收」）。
- 同路径写句柄互斥（写闸门）：同一时刻只允许一个写句柄，冲突立即失败不排队，锁在传输自校验结束后归还；Windows 短文件名可归一、硬链接不能，SFTP 通道或会话结束即归还写锁，只读 `pull` 与破坏性操作不参与锁。
- Windows 持久 PowerShell 中命令以 `exit N` 结束会结束整个 PowerShell 进程，后续命令在新进程执行；退出码判定边界（原生 stderr 并流、`$Error` 滚动缓冲、`-ErrorVariable` 捕获）见 [`docs/known-limitations.md`](docs/known-limitations.md)。
- Windows fresh 一次性 PowerShell 经 `-EncodedCommand` 传框架脚本、命令文本走 stdin，不受 32767 命令行上限，错误记录以纯文本写 stderr 避免 CLIXML（细节见 docs）。
- Windows PowerShell 代码页与 stdin：子进程输出代码页临时切 UTF-8 后恢复；持久模式执行期间 `[Console]::In` 换成空读取器，原生子进程仍可能读到后续包装行（细节见 docs）。

## 部署与构建

- 局域网内想跳过 Docker 直接试跑，按 [`docs/deploy-lan.md`](docs/deploy-lan.md) 用 `build.sh` 构建、systemd 常驻，并把内网地址烧进 host；同一套步骤包含端口冲突处理与端到端验收清单。自托管：`deploy/docker-compose.yml`、`deploy/nginx.conf.tmpl`、`deploy/Caddyfile.tmpl`；免费 PaaS：[`docs/deploy-paas.md`](docs/deploy-paas.md)（Fly.io、Railway、Render、Koyeb）；域名与证书：[`docs/deploy-domain.md`](docs/deploy-domain.md)（Cloudflare、阿里云 DNS、DNSPod，任意可解析域名均可）。
- 升级顺序：先升 relay+console（同一 server 二进制），再升 host/agent，两个版本不要混跑；心跳与文件审计都已做能力协商（心跳看 `capabilities` 里是否含 `pong`，文件审计看是否含 `file-audit`），先升 relay 不会把未升级客户端的会话在心跳后掐断；服务端未声明 `file-audit` 时文件操作被明确拒绝（提示升级服务端后重新启动 host）而不是静默写错审计，命令不受影响；确实无法先升服务端的，host 可显式开 `--allow-legacy-file-audit` 放行本会话文件操作（对更老的服务端会以写错审计为代价，窗口有两行握手提示），完整口径见 [「升级顺序」小节](docs/deploy-lan.md#升级顺序)。**HTTP（无 TLS）形态仅建议内网使用，控制台口令与数据明文过网。**

```sh
go build ./...
go test ./... -race
gofmt -l .
```

`gofmt -l .` 必须为空输出。平台矩阵：host 与 agent 出 Windows amd64、macOS arm64/amd64、Linux amd64/arm64，server 出 Linux amd64；CI 明细、`build.sh` 产物校验、发布工作流、版本与发布口径、Docker 自托管与下载目录，逐字见 [`docs/build.md`](docs/build.md)；面向用户的变更记录见 [`CHANGELOG.md`](CHANGELOG.md)。

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [`docs/known-limitations.md`](docs/known-limitations.md)、[`docs/build.md`](docs/build.md) | 「已知限制」每条的完整正文；CI 明细、build.sh 产物与校验、Windows 产物版本属性规范与清单（IP-Guard 加白依据）、发布工作流、Docker 下载目录 |
| [`docs/audit.md`](docs/audit.md)、[`docs/config.md`](docs/config.md)、[`docs/i18n.md`](docs/i18n.md) | 审计记录：各 `kind` 字段、路径截断与短传口径、控制台审计页与保留期；配置优先级、服务端 flag 细节、实例内存建议、Agent REPL 与协议、host 与 agent 参数说明；用户可见文案表（`internal/msg`）、不翻译判据与多语言扩展点 |
| [`docs/deploy-lan.md`](docs/deploy-lan.md)、[`docs/deploy-paas.md`](docs/deploy-paas.md)、[`docs/deploy-domain.md`](docs/deploy-domain.md) | 局域网单机部署：systemd 直跑、明文 HTTP、端口冲突、端到端验收、升级顺序；免费 PaaS 部署（Fly.io、Railway、Render、Koyeb）；域名与证书（Cloudflare、阿里云 DNS、DNSPod） |
| [`docs/threat-model.md`](docs/threat-model.md)、[`docs/secret-scan.md`](docs/secret-scan.md) | 威胁模型与信任边界；秘密扫描告警复核记录 |
| [`docs/2026-12-15-remote-ops-tunnel-design.md`](docs/2026-12-15-remote-ops-tunnel-design.md)、[`docs/2026-12-15-remote-ops-tunnel-plan.md`](docs/2026-12-15-remote-ops-tunnel-plan.md)、[`docs/phase2-longterm-client.md`](docs/phase2-longterm-client.md) | 设计与实施记录：设计文档、实施计划（含实现偏差备案）；二期长期受管客户端调研（待评审）；[`deploy/`](deploy/) 目录含 docker-compose、nginx 与 Caddy 模板 |
License：MIT，见 [LICENSE](LICENSE)。
