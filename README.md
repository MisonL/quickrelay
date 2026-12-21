# QuickRelay

开源远程运维临时隧道：用户机免安装 host 客户端、Web 控制台一次性配对、会话 TTL 自动拆除，运维 Agent 拿一个远程链接即可零密钥接入管理员 shell。

[![release](https://github.com/MisonL/quickrelay/actions/workflows/release.yml/badge.svg)](https://github.com/MisonL/quickrelay/actions/workflows/release.yml)
[![ci](https://github.com/MisonL/quickrelay/actions/workflows/ci.yml/badge.svg)](https://github.com/MisonL/quickrelay/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8)](https://go.dev)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-555)](https://github.com/MisonL/quickrelay/releases)

```
配对码 A4F2-9K · 等待运维接入
请把配对码告诉运维人员；接入期间请不要关闭本窗口。
```

## 快速开始

```sh
# 1. 启动服务端（本机演示；生产请按 docs 部署到容器或 PaaS）
docker build -t quickrelay-server . && docker run --rm -p 127.0.0.1:8080:8080 \
  -e QUICKRELAY_EXTERNAL_URL=http://localhost:8080 -e ADMIN_PASSWORD=demo-pass quickrelay-server

# 2. 另开终端运行用户机客户端（需要管理员权限：发布产物带 UAC manifest 启动即弹提权；go build 产物没有 manifest 也不做运行时提权，请以管理员身份启动，见下）
go build -o host ./cmd/host && ./host --server http://localhost:8080

# 3. 浏览器打开 http://localhost:8080/login 登录，向用户索取其窗口上的配对码并输入批准会话，
#    把页面展示的远程链接（http://localhost:8080/#token=<令牌>）交给 Agent
go build -o agent ./cmd/agent && ./agent connect 'http://localhost:8080/#token=<令牌>'
```

批准后 Agent 进入 REPL：`exec <命令>`、`push <本地> <远程>`、`pull <远程> <本地>`、`quit`。一次性进程用连接级 `agent connect ... --fresh`，或在 JSON 请求里写 `{"op":"exec","fresh":true,"cmd":"..."}`；裸行糖不支持 `--fresh`。远程链接一次性有效，会话默认 30 分钟后自动拆除；任一端断线立即拆除，没有重连窗口。命令输出（stdout/stderr）以 JSON 行分批回传，单行超过 16 KiB 的输出按固定大小分块发送，不按换行累积缓冲，字节内容与顺序保持不变；agent 拒收超过 1 MiB 的单条响应行。JSON 请求可带 `id`：缺省时 agent 自增分配，显式 ID 在同一会话内去重，重复 ID 被拒绝执行（只记最近 1024 个请求 ID，更早的重复不再拦截）。

Docker 自托管要提供下载页时，把 `build.sh` 生成的 `dist/` 挂到容器的 `/srv/downloads`：容器内的 `QUICKRELAY_DOWNLOADS_DIR=/srv/downloads` 由 `deploy/docker-compose.yml` 设置（`Dockerfile` 本身只设 `QUICKRELAY_DATA_DIR`），宿主机目录由 `QUICKRELAY_HOST_DOWNLOADS_DIR` 指定，`deploy/docker-compose.yml` 默认取仓库根目录的 `../dist`。

局域网内想跳过 Docker 直接试跑，按 [`docs/deploy-lan.md`](docs/deploy-lan.md) 用 `build.sh` 构建、systemd 常驻，并把内网地址烧进 host；同一套步骤包含端口冲突处理与端到端验收清单。

## 架构

```mermaid
flowchart LR
  U[用户机 host] -- 出站 wss --> E[边缘 TLS<br/>nginx / Caddy / PaaS / Cloudflare]
  A[运维侧 agent] -- wss --> E
  E -- 明文 HTTP/WS --> R[relay + Web 控制台]
  B[运维浏览器] -- https --> E
```

- relay 与 Web 控制台是同一个进程，只监听明文 HTTP/WS，TLS 交给边缘终结，因此 Docker 自托管和免费 PaaS 都能部署。
- host 在用户机内嵌 SSH server，通道内是管理员 shell；SSH 载荷在正常转发时端到端加密，relay 只做字节桥接，不解析命令内容。host 与 agent 各生成临时 ed25519 密钥：host 公钥在注册时绑定会话，agent 通过 `ready` 帧拿到并严格执行 HostKeyCallback，不匹配就不打开命令通道。
- 授权链路：控制台管理员口令 -> 向用户索取其窗口上的配对码并输入批准（控制台列表不显示配对码）-> 一次性远程链接（短期 token，走首帧提交）-> Agent 零密钥接入。
- 审计落在服务端 `data/audit.jsonl`（会话事件、控制台操作、命令 start/result、文件传输与破坏性文件操作的 start/result），写盘并 fsync 后才回 ack；未确认时 host 暂停执行命令与文件传输，断线中断的记录记为「结果未知」。命令/文件审计的锁按会话分：同一会话的 start/result 与其在途记录串在会话自己的一把锁上，不同会话的 fsync 互不等待（写盘本体共用一把单写者锁，只覆盖写入这一步，不等 fsync），慢盘只拖住它自己的会话。relay 正常停机时按 `relay-shutdown` 关闭全部会话，重启时把上一进程遗留的 running 记录结算为 unknown、未关闭会话记 `relay-restart`。各类记录的字段、文件操作口径与已知边界见下文「审计记录」；用户机本地零残留。

## 审计记录

审计文件是 `<data-dir>/audit.jsonl`（默认 `data/audit.jsonl`），每行一个 JSON 对象，按 `kind` 区分：

- `session`：会话生命周期事件 `registered` / `approved` / `closed`，带会话 ID、机器名和状态；关闭事件带 `reason`：`code-expired`、`ttl`、`agent-quit`（运维端正常退出）、`agent-lost`（运维端异常断开）、`host-lost`（host 断开）、`stream-backpressure`（输出洪峰超过 relay 流缓冲预算）、`control-overflow` / `control-send-overflow`（控制通道过载），以及 relay 停机与重启时的 `relay-shutdown` / `relay-restart`。同一会话的这三条记录按事件顺序落盘（`registered` → `approved` → `closed`）：`registered` / `approved` 在后台派发、`closed` 在会话关闭时同步写，relay 按会话串成一条链，后一个回调等前一个返回，慢盘上的 `closed` 不会插在 `approved` 前面。机器名与 os/arch/version 在 host hello 入口与 `Store.Register` 两处按同一口径清洗（幂等）：控制字符与 `Cf` 类格式字符（含 bidi 覆盖符 U+202E 等）剔除，空白与行/段分隔符折叠为单个空格，可见字符（ASCII、中文、标点）原样保留；控制台、审计页与 `audit.jsonl` 使用同一份清洗后的值。控制台「系统」列渲染 os/arch 时再按同一函数清洗一次（未知组合回退成 `os/arch` 文本，也不带原样字符），旧版入库的值同样不会出现在待批准列表里；审计记录载入与 `Sessions()` 渲染旧 `audit.jsonl` 的 hostname 时同样再清洗一次，升级前写入的脏 hostname 不会出现在审计页。
- `command-start`：命令开始，带会话 ID、命令 ID、命令文本 `text` 与全文 `text_sha256`。`text` 在 JSON 转义后超过控制帧预算时截断（约 62 KiB 纯文本以内全文记录，引号/反斜杠等转义字符会提前触顶；截断保留约 8 KiB 前缀和截断标记），`text_sha256` 始终是全文哈希。写盘并 fsync 成功后才回 ack，未确认前 host 不执行。
- `command-result`：命令结果，带命令 ID 和退出码 `exit`；成功命令也显式写 `"exit":0`。被中断的命令（运维端 Ctrl-C 关闭 shell 通道、命令被终止而会话仍存活）由 host 当场回报一条 `status` 为 `unknown`、`reason` 为「命令被中断」的 result 记录（没有 `exit`），relay 据此清掉该命令的在途审计记录，会话继续可用；其他在结果回报前会话已断开的命令由 relay 在会话关闭时记 `status` 为 `unknown`，同样没有 `exit`。旧日志里 `completed` 结果缺 `exit` 时按 0 读取；旧版 host 不回报中断结果，由会话关闭清扫补 unknown。
- `file-start`：文件传输或破坏性文件操作开始。`dir` 是方向或操作：`push`（上传）/ `pull`（下载），以及 `remove`、`rmdir`、`rename`、`truncate`（带 Size 的 `Setstat`）、`symlink`、`link`；`path` 是远端路径，改名与链接另记 `target`。`path` 与 `target` 与命令文本同口径限长：JSON 转义后超过审计帧预算（帧上限 64 KiB，`<`、`&` 等转义字符会提前触顶）时按 UTF-8 字符边界保留前缀并加「…（路径过长，已截断）」标记，start 与 result 用同一份截断值；路径不记哈希。随机读写的句柄记 `rw`；其中带 create/truncate 标志的按 `push` 记并做与只写打开相同的大小核对。agent 的 `push` 用只写打开（`O_WRONLY|O_CREATE|O_TRUNC`），因此走只写 `Filewrite` 路径，改名前经 `Create()` 的读写句柄记 `push` 但无法核对。写盘并 fsync 成功后才返回文件句柄或执行操作，未确认前不传输、不改文件系统。被并发写闸门拒绝的写打开不记审计：该尝试没有改动文件系统、也没有开始传输，因此既不产生 `file-start` / `file-result` 记录，也不占 relay 的在途文件记录（详见「已知限制」里的写闸门一段）。
- `file-result`：传输或操作的结果，状态为 `completed` / `failed`；`failed` 另带 `reason`（失败原因，见下）。传输类（`push` / `pull` / `rw`）带 `bytes` 和 `sha256`（被中断的 `unknown` 结果除外，见下）；`rw` 的 `bytes` 是双向读写的 I/O 量，不做文件大小核对。句柄打开失败（open 失败、没有数据流动）的传输只记 `status: failed`、`bytes: 0`，不带 `sha256` / `sha256_skipped`，页面 sha256 列显示「-」。打开成功的传输里，文件超过 256 MiB 记 `sha256_skipped: 超过 256 MiB`、状态仍为 `completed`；传输中途失败记 `sha256_skipped: 传输未完成`、状态为 `failed`，`reason` 取第一个 I/O 错误原文（经清洗），没有错误文本可引用时（短传）才记固定文案「传输未完成」。短传的判定是「文件最终大小 ≠ 本次句柄移动数据的最高偏移」：`pull` 提前停止读取（磁盘文件是参照），以及 `push`/create 句柄写入少于文件已有范围的覆盖写（含 agent 的 `push` 走只写打开后的路径）。SFTP 打开请求不携带期望大小，host 无从核对「客户端本打算写 N 字节、只写 M 字节就正常关闭」这种客户端主动短写——这种句柄仍记 `completed`，`bytes` 与 `sha256` 是实际到达的内容（agent 的 `push` 以本地文件大小为参照，可在关闭句柄前用 FSTAT 与远端大小比对自行发现，本实现目前只依赖 host 侧核对，未在 agent 端加此比对）。`无法读取文件` 分两种：文件信息（`os.Stat`）读不到时状态为 `failed`；传输已完成、只是计算 sha256 时内容读不出来时状态仍为 `completed`，页面显示「完成」+「未计算（无法读取文件）」。以上记录控制台 sha256 列都显示「未计算（原因）」。破坏性操作（`remove`、`rmdir`、`rename`、`truncate`、`symlink`、`link`）只记 `status`，不带 `bytes` / `sha256`，页面这两列显示「-」。会话仍存活时被中断的传输（agent 侧 Ctrl-C 关闭 SFTP 子系统，或 SFTP 通道先断开）由 host 在句柄清理时回报一条 `status: unknown`、`reason: 传输被中断` 的 `file-result` 记录（不带 `bytes`/`sha256`），relay 落盘后清除该传输的在途记录，会话继续可用。自检（stat/sha256）开始前、进行中或结束后 SFTP 通道或会话结束的传输同样回报 `status: unknown`：`reason` 记 `会话或通道已结束，结果无法核实`，因为路径写锁随通道一起归还、后来的写者可能已替换该文件，盘上的内容不再能算作本次传输的（读锁不参与这个判定：只读 `pull` 不持写锁，通道结束不改变它读到的东西）。还没打开文件就被取消的传输（审计确认拿到时通道或会话恰好结束）同样回报一条 `status: unknown`、`reason: 会话或通道已结束` 的 `file-result`，宿主的传输槽位与 relay 的在途记录一起归还。回报时点是句柄清理，不是通道关闭的那一刻：pkg/sftp 的 `Serve` 先等在途请求工作协程退出（`wg.Wait`）再遍历未关闭句柄调 `TransferError`/`Close`，所以传输的本地 I/O 若卡在不会返回的内核系统调用里（打开无写端的 FIFO、挂死的 NFS/SMB 等），句柄清理会一直等到系统调用返回，unknown 结果与 relay 在途记录的清除随之延后，该 id 继续占住每会话 64 条在途文件记录之一；累计 64 条后该会话的新文件操作与传输被拒（host 回「并发文件传输过多」），直到卡住的系统调用返回或会话结束（会话关闭时 relay 的关闭清扫补记 unknown）——这是已知边界，见「已知限制」；结果回报前会话已断开时记 `status` 为 `unknown`，只保留方向/操作、路径和 `target`，由 relay 在会话关闭时补记；relay 重启结算出的 `unknown` 记 `reason: relay-restart`。`reason` 是一行失败原因，取自文件系统错误本身：换行、制表符等控制字符与 bidi 覆盖符等格式字符（`Cf`）折叠成单个空格，超过 200 字节按 UTF-8 字符边界截断并加「…（已截断）」标记（relay 入口与 console 落盘对 host 上报的 `reason` 再按同一口径兜底一次，异常 host 绕不过，见 `command-result` 的中断原因）；错误文本里的路径改写回审计记录的远端路径写法，不含操作员命令原文，也不写 host 侧的原生路径拼法。除文件系统错误本身外，`reason` 的固定值：relay 重启结算记 `relay-restart`；传输中途失败没有错误文本可引用时（短传）记固定文案「传输未完成」。旧版 host 不发 `reason`，缺字段不影响记录有效性，控制台只显示「失败」。只记远端路径，不记文件内容和 Agent 本地路径；目录枚举与元数据请求（`List`、`stat`，以及 `lstat`、`readlink`、`realpath` 等）、`mkdir` 与非 Size 的 `Setstat`（chmod/chown/时间等）不审计——带 Size 的 `Setstat` 即使同时带 chmod 也只记一条 `truncate`。审计不能证明没有枚举目录。
- `console`：控制台操作，`login-accepted`、`login-failed`、`login-throttled`、`logout`、`approve-failed`、`approve session <指纹>`、`reissue-failed`、`reissue session <指纹>`，以及重放/冲突标记 `command-start-replay`、`command-result-replay`、`command-result-conflict`、`file-start-replay`、`file-result-replay`、`file-result-conflict`。指纹是 SHA-256 前 8 字节（16 位十六进制）。

控制台 `/console/audit` 展示会话、命令与文件传输历史，但只保留最近 5 分钟关闭的会话（与 relay 的关闭会话保留期一致），完整历史以 `audit.jsonl` 为准。`audit.jsonl` 的时间戳一律为 UTC RFC3339；控制台与审计页的时间列同样按 UTC 显示并标注 `UTC`。每个会话的命令/文件表最多显示最近 200 条，更早记录查 `audit.jsonl`。命令表列为时间、命令、状态、退出码、说明（中断命令的原因，无则「-」）；文件表列为时间、操作/方向、远端路径、字节、sha256 前 16 位、状态、失败原因（无原因显示「-」）；失败原因按 HTML 转义渲染，错误文本不会被当成标记。命令全文、远端路径、改名/链接的 `target` 与文件失败原因按设计明文写入 `<data-dir>/audit.jsonl`，`data/` 需按敏感数据目录保护和备份；配对码不写入审计，token 与远程链接不写入审计，服务端日志只记 SHA-256 前 8 字节指纹。

## 配置

服务端（`cmd/server`，配置走 flag 与环境变量；管理员口令只从环境变量读取）：

| flag | 环境变量 | 默认 | 说明 |
| --- | --- | --- | --- |
| `--port` | `PORT` | 8080 | 明文 HTTP/WS 监听端口。`PORT` 非数字或不在 1–65535 时启动失败，不再静默回落到 8080；显式 `--port` 优先（此时不解析 `PORT`），同样校验范围。监听失败（端口被占用、特权端口无权限）以退出码 1 结束，systemd 等监督器能识别为启动失败 |
| `--external-url` | `QUICKRELAY_EXTERNAL_URL` | 必填 | 对外基地址，用于生成远程链接；校验与 host/发布门禁同走 `internal/serverurl`（拒绝 userinfo、越界端口、空白/控制/格式字符、非 ASCII 主机名与坏百分号转义，允许带 fragment），不合规启动失败；`https://` 时控制台 cookie 带 Secure，`http://` 仅建议内网使用 |
| — | `ADMIN_PASSWORD` | 必填 | 控制台管理员口令（argon2id 校验）。只从环境变量读取，没有同名 flag，避免口令出现在 `ps` 的命令行里 |
| `--downloads-dir` | `QUICKRELAY_DOWNLOADS_DIR` | 空 | 客户端二进制目录，提供下载页与 SHA-256 |
| `--data-dir` | `QUICKRELAY_DATA_DIR` | `data` | 审计 JSON Lines 落盘目录。不存在时以 0700 创建；已存在时启动收紧到 0700，只改目录本身，不递归改里面的文件 |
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
| `--heartbeat-timeout` | `QUICKRELAY_HEARTBEAT_TIMEOUT` | 10s | 单次心跳的 ping 写与等待 pong 各自的上限；写失败或等不到 pong 时以 `heartbeat-timeout` 关闭该对端，写入会话关闭原因并通知另一侧。只对 hello 里声明 `capabilities:["pong"]` 的新对端等待 pong；未声明的旧 host/agent 保持「ping 写成功即存活」的旧语义。ping/pong 与 32 KiB 流帧共用单写队列，极慢链路（约 <3–5 KB/s 或严重拥塞）可能 10s 内发不出或回不来而误关活跃会话，需按链路调大这两个值 |
| `--trusted-proxy-header` | `QUICKRELAY_TRUSTED_PROXY_HEADER` | 空 | 仅单层可信反代可开启；只取该头最右一跳（反代写入值），默认忽略。`deploy/docker-compose.yml` 默认设为 `X-Forwarded-For`，用单横线插值 `${QUICKRELAY_TRUSTED_PROXY_HEADER-X-Forwarded-For}`：变量未设置才取默认，显式设为空串即关闭信任（直连、或边缘不改写 XFF 的部署必须这样关）。随附 nginx/Caddy 模板均覆盖该头。为空时启动打单 key 限速 warning；非空时打一条 info，要求边缘覆盖该头、不可多级透传 |

配置优先级：显式给出的 flag 优先，且不再解析对应环境变量（环境变量写错也不影响显式 flag）；未给 flag 时读同名 `QUICKRELAY_*` 环境变量；都没给用默认值。实际生效的值非法（如 `--max-pending 0`、`--session-ttl 0` / `-1s`、`--token-ttl 0`、`--code-ttl 0`、时长缺单位、环境变量不是整数）会直接启动失败，不会静默退回默认值。三个 TTL 时间（`--session-ttl`、`--token-ttl`、`--code-ttl`）只有 flag、没有环境变量，必须是正时长。

实例内存最低建议 256 MiB：控制台登录的 argon2id 单次工作区 32 MiB、在途上限 2（哈希状态上限 64 MiB，不是进程峰值）；20 个并发错误口令下进程峰值实测约 150–190 MiB（linux/amd64 容器，192 MiB 限制下七次采样 151.7–186.1 MiB）。192 MiB 实例可用但余量很小，需自行压测确认；128 MiB 实例必须设 `GOMEMLIMIT=64MiB`（实测峰值约 85 MiB）并复测。控制台请求由服务端限时 30 秒、请求体读超时 25 秒、表单体上限 64 KiB；`/dl/` 下载流豁免请求限时；前置反代仍应配置自己的并发连接数与超时。

用户机（`cmd/host`）：正式产物用构建期 `-ldflags` 烧录服务端地址；`--print-server` 打印解析后的生效地址（给了 `--server` 或 `QUICKRELAY_SERVER` 时是覆盖值，否则是烧录值；两者都没有时退出码 2 并在 stderr 说明）；host 不接受位置参数，多余的位置参数报错并以退出码 2 结束（不会静默忽略，也不会让后面的 flag 不生效）。注册被服务端拒绝时：hello 被判协议不匹配（版本或构建不一致）属不可重试，立即报错；限速、待批准会话过多等容量类拒绝会在唤醒预算（默认 90s，`--wake-budget` 可调）内退避重试。拨号前 host 与发布门禁共用 `internal/serverurl`（基于 `net/url`）校验服务端地址：scheme 限 http/https（调试也接受 ws/wss）、主机名非空且须为 ASCII（国际化域名用 punycode `xn--` 形式，`例え.jp` 这类非 ASCII 主机名会让 `u.String()` 百分号编码后解析必败）、端口若出现须在 1–65535、不允许 userinfo、不含空白/控制字符/格式字符（`Cf`，如零宽空格 U+200B、BOM U+FEFF、U+202E）/反斜杠与坏百分号转义、整串不超过 2048 字节，不合规直接报错退出，不会带着坏地址去拨号。`--session-ttl`（默认 30m）是 relay 未给 deadline 时的兜底。`--audit-timeout` 默认 10s：新命令/传输最多等这么久让前一条审计结果落盘确认（连续下发时 ack 可能仍在途中），等待超时只拒绝本次操作、不暂停会话；准入等待与 start ack 两段各约 `--audit-timeout`，控制帧写入本身另有 10s 上限，理论最坏约 2×`--audit-timeout` + 10s（默认约 30s）；只有 ack 超时或审计通道失败才暂停命令与文件传输；relay 因每会话在途审计记录已满（文件/破坏性文件操作 64 条、命令 64 条）拒绝某次 start 时只拒绝该次操作并返回可读错误，不暂停会话；host 本地对内容传输与破坏性文件操作（remove/rename/truncate 等）共用同一个 64 槽位上限，合规 host 不会触发 relay 的在途上限；审计帧本身超过控制帧上限（host 侧截断后仍超限）时同样只拒绝该次操作、不暂停会话。`--wake-budget` 控制初始注册退避重试的总预算（默认 0 表示使用内置 90s），PaaS 冷启动较慢时可显式调大，调小则更快失败退出。macOS/Linux 非 root 时通过 `sudo` 重启自身，需要本机已安装并可用 `sudo`（不提供 doas/pkexec 兜底；没有 sudo 的环境会报「无法启动提权程序 sudo」，请直接用 root 运行 host）；提权重启时已解析的服务端地址会作为显式 `--server <地址>` 参数传给子进程，不依赖会被 sudo 默认 `env_reset` 清掉的 `QUICKRELAY_SERVER` 环境变量；Windows 发布产物内置 `requireAdministrator` manifest，双击即弹 UAC，没有运行时提权兜底；`go build` 产物不带 manifest，`IsElevated` 按 manifest 契约恒为 true、不会 relaunch，非管理员终端启动时管理员操作会直接 Access Denied——开发/自建产物请从管理员终端启动（或直接用 `build.sh` 的产物）。

Agent（`cmd/agent`）：`agent connect [--fresh] <远程链接>`（`--fresh` 可写在链接前或后；多余的位置参数报错并以退出码 2 结束），链接只在本地解析，令牌不进 URI；解析失败、token 被拒或 host key 不匹配时在执行任何命令前终止，前两类以退出码 2 结束。会话期间 Ctrl-C 中断当前命令或传输：传输（push/pull）被中断时报「当前传输已中断」，会话保持可用，下一次传输重新打开 SFTP 子系统。命令正在打开 shell 时（第一条命令，或上一次中断后重新打开）落下的 Ctrl-C 同样会被记住——这次命令不会照常执行：要么被当场拒绝，要么刚跑起来就被打断，不会出现「按了 Ctrl-C、命令却跑完了」。SIGTERM 正常结束会话（发 `bye`、退出码 0）；Terminate 会同时打断在途命令与传输，若 REPL 循环在 3 秒内仍未返回（例如卡在写输出上），进程强制退出（退出码 1），不会一直挂着。会话拆除（`Close`，REPL 退出与 SIGTERM 都会走到）同样有 3 秒上限：各句柄的关闭放到后台并行进行，卡住的通道关闭既不会拖住进程退出，也不会把与 relay 的连接留在那里不关；超过上限后拆除仍在后台跑完，资源最终都会释放。agent 的 SSH 握手自带 10 秒上限（与 `--handshake-timeout` 无关，后者只管 relay 侧首帧）：host 已连上 relay 却不回 SSH banner 时，agent 到点报错退出，不会一直等在桥接的字节流上；`connect` 的调用方 ctx 更早到期时以 ctx 为准。

## 安全边界

- 反目标（本项目不做）：加壳、混淆、隐藏进程、注入、写注册表持久化、装系统服务、静默自启动。
- 限速与握手预算按入口与来源分开计数：`/ws/host` 与 `/ws/agent` 的在途握手预算各自独立，一个入口被半开连接打满不会让另一个入口 429；来源地址默认取连接对端，只有显式开启 `--trusted-proxy-header` 才信任反代写入的转发头（默认部署方式见「配置」与 `docs/deploy-*.md`）。
- 日志不得出现配对码、token 或远程链接明文，只记 SHA-256 指纹前 8 字节。
- 配对码与远程链接均一次性；重放、过期、伪造都会被拒绝。控制台待接入列表不显示配对码，运维必须向用户索取其窗口上的码后再批准。未登录无法批准会话或查看下载清单；`/dl` 分享链接按设计公开，只提供清单内的文件名（隐藏文件不列出），并做白名单与穿越防护。
- 退出登录只清当前浏览器的控制台 cookie；服务端不维护撤销列表，已泄露的签名 cookie 在 12 小时到期或 relay 重启前仍有效。共享浏览器用完后应关闭，发现泄露时重启 relay 使其全部失效。
- host 只接受控制台批准的 Agent 公钥，SSH host key 是启动时生成的临时密钥；agent 只认 relay 在 `ready` 帧转发的 host 公钥。
- 持久 shell（POSIX）使用 `$SHELL`，但只接受能跑哨兵 wrapper 的 POSIX shell（sh/bash/dash/ksh/mksh/pdksh/lksh/zsh/posh/yash）；`$SHELL` 指向 csh/tcsh、fish 等其他 shell 时回退 `/bin/sh`，并在 host 日志与窗口提示一次。持久 shell 执行命令时命令的 stdin 重定向到 `/dev/null`（exec 协议本身不带 stdin），wrapper 的哨兵行走独立 fd 9（原始 stdout 的副本），由 host 校验会话 marker 后从输出中剥离，不会出现在返回给 agent 的 stdout/stderr 里。marker 不是针对已授权运维的安全边界——运维本来就能执行任意命令；同一 shell 进程内的命令仍可能通过 shell 自己保留的原 stdin fd（如 bash/zsh/sh 的 `/dev/fd/10`）读到 marker，伪造哨兵行提前结束命令或伪造退出码。该机制只避免命令无意读走后续 wrapper 行，不防主动伪造。
- 控制面（配对码、机器名、审计文本、公钥）对边缘/服务端可见，数据面加密只在正常转发时成立；完整边界见 [`docs/threat-model.md`](docs/threat-model.md)。
- 发布二进制不做代码签名，release 工作流预留可选签名步骤槽位；无签名前提下的误报对策见 `docs/2026-12-15-remote-ops-tunnel-design.md`。
- 秘密扫描告警的复核记录见 [`docs/secret-scan.md`](docs/secret-scan.md)。

已知限制：relay 的会话状态保存在单进程内存里，只支持单副本部署；免费 PaaS 的休眠/缩容会中断隧道，需要常驻实例。审计是单文件 JSONL 追加、无轮转，启动时全量加载，适合单实例与有限历史，长期运行需要外部归档；载入时单行超过 4 MiB 的记录会跳过并在服务端日志记一条（不整份失败，后续记录照常载入），解析不了的行同样跳过。传输的 unknown 结果在句柄清理时回报，传输的本地 I/O 卡在不会返回的内核系统调用里（打开无写端的 FIFO、挂死的 NFS/SMB 等）时，句柄清理与该 unknown 回报会一直延后到系统调用返回，期间该传输占住 relay 每会话 64 条在途文件记录之一，累计满后该会话的文件操作被拒；会话结束由 relay 的关闭清扫兜底补记 unknown。持久 shell 中以后台方式（`&`）启动的进程，其 stdout 会归到之后执行的命令；stderr 只在命令执行期间归当前命令，空闲期到达会被丢弃。后台任务建议用 `--fresh`（连接级 `agent connect --fresh` 或 JSON 请求 `"fresh":true`）或把输出重定向到文件。同一 host 进程内，指向同一本地路径的写句柄（`push` 与读写模式 `rw`）互斥：同一时刻只允许一个写句柄，冲突的写打开立即失败并返回「同一路径正在被写入，请稍后重试」（不排队等待，免得把同一 SFTP 通道上本该及时执行的 `CLOSE` 堵死）；传输自校验（stat/sha256）结束后该路径的写锁即归还，可以再次写入（不能更早：数据句柄关了但哈希还没算完时放第二个写者进来，它一截断文件，审计记录里的 sha256 就既不是本次传输的字节、也不是盘上的文件；也不必等 relay 确认审计结果：结果确认与路径锁无关，握着锁等确认只会把同路径的立即重试误报成「同一路径正在被写入」）；写打开之前还有一道审计确认等待（`--audit-timeout` 兜底），这道等待跟着 SFTP 子系统自己的上下文走：会话结束或 SFTP 通道关闭（子系统随之结束）都会取消它，取消后本次写入不打开、也不截断目标文件，路径写锁在把这条 unknown 记录回报给 relay 之前就归还（不占着锁等 relay 的确认，同路径的立即重试不会被误报成「同一路径正在被写入」）；这把锁靠路径归一识别同一个文件：解析软链接，目标还不存在时解析父目录，悬空软链接（指向还不存在的目标）按链接目标归一键，所以经链接写和直接写目标路径互斥；归一按文件系统的顺序逐段进行（先解析分量里的软链接，再处理 `..`，所以 `alias -> jump/../target.bin` 这类嵌套写法算到的是软链接真正指向的文件）；Windows 上每一段按文件系统的拼写取（8.3 短名取长名），同一个文件不会因为名字的两种拼法算出两个键；例外是达到或超过 260 字符（MAX_PATH）的路径：归一在那一层退回列父目录按长名匹配，列目录只拿得到长名，所以深路径段上的 8.3 短名拼法不归一，同一文件用短名与长名两种写法会算出两个键（路径长度达到或超过 260 字符、且某一段用短名拼写时；与本段末尾的硬链接同类，不绕锁，只放宽互斥）；Windows 与 macOS 默认大小写不敏感（APFS/HFS+ 卷），所以大小写不同的写法算同一个文件，Linux 大小写敏感、不折叠。Windows 的短文件名（8.3，如 `PROGRA~1`）也能归一（键取长名）；剩下归不了的是硬链接——要归一得拿到文件索引而不是名字，经硬链接写同一个文件的两个写句柄不会被这把锁互斥；SFTP 通道关闭或会话结束时（哪怕句柄还开着、收尾卡在内核 I/O 里）该路径的写锁一并归还，所以此后旧句柄可能与新写入交错落盘（与「中断传输按 unknown 回报」同一类权衡）；走完数据句柄关闭、正在算 sha256 时通道/会话结束的传输因此也可能读到替换后的文件，这类记录按 `unknown`（`reason: 会话或通道已结束，结果无法核实`）回报、不带 `sha256`，不再当成 `completed`；只读 `pull` 与破坏性操作（`remove`、`rename`、`truncate` 等）不参与这把锁，它们与在途写句柄的先后仍由客户端自己排序。Windows 持久 PowerShell 中命令以 `exit N` 结束会结束整个 PowerShell 进程（host 以进程退出码作为该命令的退出码，后续命令在新的 PowerShell 进程里执行，变量、函数与当前目录不保留）；PowerShell 命令的退出码口径：原生命令非 0 的 `$LASTEXITCODE` 原样透传；原生命令自己的 stderr 诊断不算 PowerShell 错误（`NativeCommandError` 记录不计入 `$Error`），原生命令退出码为 0 即为成功，即使它往 stderr 写过诊断（Windows PowerShell 5.1 会因这类诊断翻转 `$?`，包装脚本按上述口径忽略该翻转）；其余情况下命令执行期间只要往 `$Error` 写入过错误记录（host 在每条命令前清空 `$Error`，不依赖有 256 条上限的滚动缓冲差值）或最后一条语句失败即为 1，其余为 0；命令里的真实 PowerShell 错误还按错误流逐条计数（fresh 模式把错误流并进管道后逐条数、只保留前 64 条——判据只看有没有错误；persistent 模式用 `-ErrorVariable` 在命令执行时收集每条命令自己报的错，不动错误流，也不依赖 `$Error` 的滚动缓冲；`-ErrorVariable` 无法在收集时封顶，收集量在单条命令内随错误条数线性增长、命令结束即释放；捕获依赖 `$PSDefaultParameterValues` 是字典：运维把它置空（`= $null`）或删除（`Remove-Variable`）期间捕获停用，判定退回 `$Error` 那一路（原生命令 stderr 的洪峰与 256+ 条错误记录的保护随之失效），把它设回字典后恢复；捕获期间 `*:ErrorVariable` 默认值归包装所有，运维自己设的同名默认值在那条命令执行期间收不到错误，命令结束后还原为原值；若运维设的是 cmdlet 特有的键（如 `$PSDefaultParameterValues['Get-Item:ErrorVariable']`），PowerShell 认为同一个参数有两套默认值、两套都被忽略（专有键自己也收不到，运维的变量保持为空；先设专有键、或包装先写通配键，两种写入顺序结果相同），并每次匹配的 cmdlet 调用都往命令输出（stdout）打一条 `WARNING: Multiple different default values ...`（同一命令里调用 N 次就 N 条），那个 cmdlet 的错误记录因此漏捕获、判定退回 `$Error` 那一路——没有洪峰仍报失败，洪峰把记录挤出后按成功算），判定取两者的较大值——`$Error` 是 256 条上限的滚动缓冲，Windows PowerShell 5.1 上原生命令的 stderr **被并进错误流时**会变成 `NativeCommandError` 记录塞进这个缓冲（fresh 包装就是这种情况：它把错误流并进管道后逐条数），256 行诊断就能把早先的真实错误挤出缓冲，只看 `$Error` 那一路会把它漏掉；persistent 包装不并流，原生 stderr 直通进程 stderr、不产生这种记录，但它也不依赖这个缓冲（`-ErrorVariable` 逐条收集），任何主机上 256+ 条真实错误记录同样能把它挤掉；用户在自己命令里用 try/catch 接住的 `-ErrorAction Stop` 终止错误，在 persistent 模式下按 `-ErrorVariable` 收到的 `ActionPreferenceStopException` 计数，洪峰把 `$Error` 里的记录挤掉也仍算失败；这条收集不依赖 `$Error`，所以 persistent 下命令接住它之后自己 `$Error.Clear()`，该命令仍报失败（1），而 fresh 没有这条收集、清空后按成功算（0）——同一命令两路结论不同；用户接住的 `throw` 两边都收集不到（`-ErrorVariable` 里没有记录，也不进错误流），但接住它的终止错误本身仍写进 `$Error`：没有洪峰时由 `$Error` 那一路报 1，洪峰把它挤出缓冲后才按成功算（0），与下面的 `-ErrorAction Ignore`（任何情况都 0）不同类；fresh 模式没有 `-ErrorVariable` 收集、用户接住的终止错误也不进错误流，洪峰把 `$Error` 里那条记录挤出后判成功（已知限制；没有洪峰时 `$Error` 那一路仍报失败）；边界：先跑过原生命令且其退出码为 0 时，后续语句的失败若没有写进 `$Error`（例如 `-ErrorAction Ignore` 把错误记录整个吞掉）不计入失败判定，这条命令仍报 0——这条边界是刻意留着的：唯一剩下的信号是最后一条语句的成功状态，而 Windows PowerShell 5.1 会因原生命令的 stderr 诊断翻转它，拿它当失败信号会把「只打印了一条诊断、退出码 0」的成功命令报成失败；包装行出错（语法错误、`throw`）时 PS 5.1 报错信息里的「所在位置」指向含 base64 的 host 包装行（可能回显在错误文本里），错误仍返回给发起该命令的运维端，不写 host 日志。Windows 的 PowerShell 子进程启动时会把共享控制台的输出代码页切到 UTF-8（中文输出需要，且原生子进程继承该代码页），host 在最后一个子进程结束后把输出代码页恢复成启动前的值（没有控制台时不做任何事；期间若命令自己用 `chcp` 改过代码页，则保留命令的结果不覆盖）。Windows 的 `--fresh` 一次性 PowerShell 的框架脚本（输出编码与退出码收尾）经 `-EncodedCommand` 传入，命令文本以 base64 单行经 stdin 交给框架脚本、框架脚本在执行前把 stdin 读尽（命令自己读 stdin 拿到 EOF，吞不掉退出码收尾），不走 `-Command <脚本>` 的命令行参数，因此不受 CreateProcess 32767 字符命令行上限限制，协议允许的 60 KiB 命令在 fresh 模式同样可执行。fresh 模式额外带 `-OutputFormat Text`，并且包装脚本自己把错误记录以纯文本写进 stderr：`-EncodedCommand` 传入的脚本若不声明文本输出，PowerShell 会把错误记录（以及首次加载模块的进度记录）以 CLIXML（`#< CLIXML` / `<Objs ...>`）序列化进 stderr，运维端读不懂。`-OutputFormat Text` 在 pwsh 上能覆盖成功流，但在 Windows PowerShell 5.1 上只覆盖成功流、错误流照样被序列化成 CLIXML，所以包装脚本把命令的错误流并进管道（`2>&1`）、逐条以 `[Console]::Error.WriteLine($_.ToString())` 写到 stderr（catch 分支同理），非错误输出原样流到 stdout，并关掉进度记录（`$ProgressPreference = 'SilentlyContinue'`，5.1 会把它们放进同一个 CLIXML 信封）。这一步只改错误文本的呈现方式，退出码口径见上。持久 PowerShell 的命令执行期间 `[Console]::In` 被临时换成空读取器并随后恢复（同 POSIX 包装的 `</dev/null` 思路）：命令里读 stdin 拿到 EOF，不会吞掉包装的 epilogue 与哨兵行；但原生子进程继承真实 stdin 句柄仍可能直接读到后续包装行（与 POSIX 保留 `/dev/fd/10` 的例外同类，不是面向已授权运维的安全边界）。

## 部署

- 自托管：`deploy/docker-compose.yml`、`deploy/nginx.conf.tmpl`、`deploy/Caddyfile.tmpl`
- 局域网单机（systemd 直跑、明文 HTTP）：`docs/deploy-lan.md`
- 免费 PaaS：`docs/deploy-paas.md`（Fly.io、Railway、Render、Koyeb）
- 域名与证书：`docs/deploy-domain.md`（Cloudflare、阿里云 DNS、DNSPod，任意可解析域名均可）
- 威胁模型：`docs/threat-model.md`
- 设计与实施记录：`docs/2026-12-15-remote-ops-tunnel-design.md`、`docs/2026-12-15-remote-ops-tunnel-plan.md`
- 升级顺序：先升 relay，再升 host/agent。心跳已做能力协商：新 host/agent 在 hello 里声明 `capabilities:["pong"]`，新 relay 只对声明方等待 pong 并按超时关闭；未声明的旧 host/agent 退回旧语义（ping 写成功即存活，写失败仍关闭），所以先升 relay 不会把未升级客户端的会话在心跳后掐断。先升 host/agent 时，旧 relay 只检查 ping 写成功、不等待 pong，会忽略对端回的 pong，心跳同样兼容；但旧 relay 会把新 host 的文件审计帧当命令记录（且 ack 不带 kind，文件传输会被暂停），涉及文件审计的版本仍应先升 relay，两个版本不要混跑。升级顺序统一按「先升 relay+console（同一 server 二进制）再升 host/agent」执行，不要用新 host 接旧 server：旧 console 的 `command-result` 解析不认 `status`/`reason` 字段，新 host 在会话存活时上报的「命令被中断」结果帧（`status:"unknown"`、带 `reason`、无 `exit`）会被旧 console 落成 `completed` + `exit:0`（审计里中断命令被记成成功执行）；文件侧旧 console 能正确解析 `status:"unknown"` 的 file-result（不带 bytes/sha256），但命令侧的结果口径只有新 console 才对。relay 侧自身已拒绝无 start 的结果帧并清洗 reason，不依赖此顺序。新版 host 对服务地址的校验与发布门禁同口径（`internal/serverurl`）：带 userinfo 的地址（`https://user:pass@host` 或烧录值/`--server` 里含 `@`）、越界端口、空白/控制/格式字符、非 ASCII 主机名在启动时直接报错退出，不会去拨号——现场别误判为网络连不上；旧版 host 曾放行这类地址并表现为连接反复失败，升级后请删掉地址里的用户名密码或改用发布门禁校验过的烧录值。

局域网部署可以省略 TLS 边缘，直接用 `--external-url http://<内网地址>:8080` 对接明文 HTTP；此时控制台 cookie 不设 Secure（仅 `https://` 外部地址才设），登录后能正常进入控制台。**HTTP（无 TLS）形态仅建议内网使用，控制台口令与数据明文过网。**

## 构建与测试

```sh
go build ./...
go test ./...
gofmt -l .
```

`gofmt -l .` 必须为空输出。`go test ./... -race` 覆盖并发会话、令牌重放、审计两阶段与整链回归。CI（`.github/workflows/ci.yml`）在 push 与 pull_request 上跑 `go build ./...`、`go vet ./...`、`gofmt -l .`、`go test ./... -race -count=1` 与 `govulncheck ./...`，还会安装 build.sh 同款固定版本（v1.4.0）的 goversioninfo、用隔离的 `OUT=dist` 跑一次真实 `./build.sh`（含 manifest 与版本资源校验，资源生成坏掉在 CI 就红而不是等到 tag 发布才暴露），并在 `windows-latest` 上跑 `go vet ./...`、`go build ./...`、`go test ./... -race -count=1`（其中 `TestWindowsDisconnectKillsProcessTree` 用真实 PowerShell 子进程与 `OpenProcess`/`GetExitCodeProcess` 断言断线后进程树被任务杀干净），发布工作流的测试步骤同样带 `-race`；两个工作流都用 `check-latest` 取 Go 1.26 的最新补丁版本，标准库漏洞同样由 govulncheck 把关。直接依赖保持在无已知可达漏洞的版本上；升级后以 `govulncheck ./...` 无代码可达项为准。

```sh
# 发布构建：把部署 URL 烧进 host，文件带部署标记，并校验 UAC manifest
./build.sh --server-url https://relay.example.com --deploytag v0.1.0
./dist/host_darwin_amd64-v0.1.0 --print-server   # 回显生效的服务端地址（未被 --server/环境变量覆盖时即烧录值）
```

`build.sh` 交叉编译五个平台（Windows amd64、macOS arm64/amd64、Linux amd64/arm64）的 host 与 agent、Linux amd64 的 server，写入 `dist/` 并生成 `SHA256SUMS`；构建使用 `-trimpath`、固定依赖与无 cgo，可复现。manifest 校验由 `build/check_manifest.py` 解析 PE 资源目录里的 `RT_MANIFEST` 资源并按 XML 校对：`requestedExecutionLevel` 必须位于 `assembly（asm.v1）/trustInfo/security/requestedPrivileges`（asm.v3 命名空间）的完整层级上（只比本地名或平铺路径不算数），且必须是 `level="requireAdministrator" uiAccess="false"`，manifest 里不得出现 `asInvoker`/`highestAvailable`（只做子串扫描不可靠：二进制里任何一处 `requireAdministrator` 字样都会让它误过，也看不出它是否在 `requestedExecutionLevel` 元素里）。版本资源由 `build/check_version.py` 解析 `RT_VERSION` 资源里的 `VS_VERSION_INFO`：根节点须带合法的 52 字节 `VS_FIXEDFILEINFO`（signature 0xFEEF04BD、结构版本 0x00010000），`StringFileInfo` 必须是根的直接子节点，每张 StringTable 的 key 须是 8 位十六进制的语言/代码页，字段名大小写不敏感且同表不得重复，每张合法 StringTable 都必须自身完整包含 `FileVersion` 与 `ProductVersion` 且值等于 `RAW_VERSION`（多语言资源每语言一张完整表，同名跨表不算重复；把两字段拆到不同表仍拒绝；`VarFileInfo` 子树不参与匹配；整文件搜 UTF-16LE 版本串不可靠：其它资源或字符串常量里的 decoy 副本也会命中）。两份校验共用 `build/pe_resources.py` 的 PE 资源遍历：目录限 type/name/language 三级深度、同一目录只能被引用一次（拒绝自环与共享子图）、偏移与条目计数必须落在 `.rsrc` 区内，畸形直接报错而非递归溢出或指数遍历。`OUT` 环境变量可覆盖输出目录（默认 `dist`），解析真实路径后必须位于仓库内，且不能是空值、`/`、`$HOME`、仓库根、`.git` 或指向仓库外的软链；路径已存在时只接受专用产物目录名（`dist*`/`out*`/`artifacts*`/`release*`）且其中不含 git 跟踪的文件，否则（如 `OUT=cmd`、`OUT=build`、`OUT=internal`）在删除任何东西之前直接报错退出。

发布工作流（`.github/workflows/release.yml`）从仓库变量 `QUICKRELAY_SERVER_URL` 取服务端地址：先去除首尾空白再判空（纯空格/制表符视同未配置），非空值交给 `go run ./cmd/checkurl` 校验——它与 host 拨号用的是同一个解析器（`internal/serverurl` 包 `net/url`），要求 scheme 为 http/https、主机名非空且为 ASCII（国际化域名用 punycode `xn--`）、端口若出现必须是 1–65535 的数字、不允许带用户名密码（`@`）、不含空白/控制字符/格式字符（`Cf`）/反斜杠坏 authority/坏百分号转义、整串不超过 2048 字节（查询串只验百分号转义，不按表单语义拆键值，`?x=a;b` 这类未编码分号照常通过与原样保留），不满足则在构建前直接失败（校验口径与 host 实际能否拨通一致，不会出现「门禁通过、产物连不上」；错误文案只给固定分类，不回显原值片段——如端口位 token、scheme 前缀或 host——避免凭据形状片段进 CI 日志）；tag 触发时该变量为空会让工作流在构建前失败（避免产出启动即退出的 host）；`workflow_dispatch` 手动验证构建允许为空，但产物名会带 `noserverurl` 标记、运行摘要标注「未烧录服务端地址，不可交付」，且 Release 发布步骤以 `has_server_url == 'true'` 为前提，未烧录地址的构建不会发布 Release。构建步骤使用去除空白后的 `server_url` 输出值。

## License

MIT，见 [LICENSE](LICENSE)。
