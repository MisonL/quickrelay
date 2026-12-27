# QuickRelay 配置说明

服务端 flag 与环境变量总表见 [`README.md#配置`](../README.md#配置)。本文件收录配置优先级、实例内存建议，以及 host 与 agent 的参数说明；README「配置」表被瘦身掉的各 flag 完整说明在本文件「服务端 flag 细节」，Agent REPL 协议口径在「Agent REPL 与协议」。

## 服务端 flag 细节

服务端（`cmd/server`，配置走 flag 与环境变量；管理员口令只从环境变量读取）。README「配置」表的「说明」列只留一句结论，以下为被移出的完整说明，逐字保留（按 flag 归组，与表内行为同一口径）：

### `--port` / `PORT`

明文 HTTP/WS 监听端口。`PORT` 非数字或不在 1–65535 时启动失败，不再静默回落到 8080；显式 `--port` 优先（此时不解析 `PORT`），同样校验范围。监听失败（端口被占用、特权端口无权限）以退出码 1 结束，systemd 等监督器能识别为启动失败

### `--external-url` / `QUICKRELAY_EXTERNAL_URL`

对外基地址，用于生成远程链接；校验与 host/发布门禁同走 `internal/serverurl`（拒绝 userinfo、越界端口、空白/控制/格式字符、非 ASCII 主机名与坏百分号转义，允许带 fragment），不合规启动失败；`https://` 时控制台 cookie 带 Secure，`http://` 仅建议内网使用

### `ADMIN_PASSWORD`

控制台管理员口令（argon2id 校验）。只从环境变量读取，没有同名 flag，避免口令出现在 `ps` 的命令行里

### `--data-dir` / `QUICKRELAY_DATA_DIR`

审计 JSON Lines 落盘目录。不存在时以 0700 创建；已存在时启动收紧到 0700，只改目录本身，不递归改里面的文件

### `--heartbeat-timeout` / `QUICKRELAY_HEARTBEAT_TIMEOUT`

单次心跳的 ping 写与等待 pong 各自的上限；写失败或等不到 pong 时以 `heartbeat-timeout` 关闭该对端，写入会话关闭原因并通知另一侧。只对 hello 的 `capabilities` 列表包含 `pong` 的新对端等待 pong（host 与 agent 的列表都只有 `pong`；`file-audit` 不经 hello 声明，判定只看注册确认帧的回显）；列表里没有 `pong` 的旧 host/agent 保持「ping 写成功即存活」的旧语义。ping/pong 与 32 KiB 流帧共用单写队列，极慢链路（约 <3–5 KB/s 或严重拥塞）可能 10s 内发不出或回不来而误关活跃会话，需按链路调大这两个值

### `--trusted-proxy-header` / `QUICKRELAY_TRUSTED_PROXY_HEADER`

仅单层可信反代可开启；只取该头最右一跳（反代写入值），默认忽略。`deploy/docker-compose.yml` 默认设为 `X-Forwarded-For`，用单横线插值 `${QUICKRELAY_TRUSTED_PROXY_HEADER-X-Forwarded-For}`：变量未设置才取默认，显式设为空串即关闭信任（直连、或边缘不改写 XFF 的部署必须这样关）。随附 nginx/Caddy 模板均覆盖该头。为空时启动打一条「警告」（单 key 限速）；非空时打一条「提示」，要求边缘覆盖该头、不可多级透传

## 配置优先级

配置优先级：显式给出的 flag 优先，且不再解析对应环境变量（环境变量写错也不影响显式 flag）；未给 flag 时读同名 `QUICKRELAY_*` 环境变量；都没给用默认值。实际生效的值非法（如 `--max-pending 0`、`--session-ttl 0` / `-1s`、`--token-ttl 0`、`--code-ttl 0`、时长缺单位、环境变量不是整数）会直接启动失败，不会静默退回默认值。三个 TTL 时间（`--session-ttl`、`--token-ttl`、`--code-ttl`）只有 flag、没有环境变量，必须是正时长。

## 实例内存建议

实例内存最低建议 256 MiB：控制台登录的 argon2id 单次工作区 32 MiB、在途上限 2（哈希状态上限 64 MiB，不是进程峰值）；20 个并发错误口令下进程峰值实测约 150–190 MiB（linux/amd64 容器，192 MiB 限制下七次采样 151.7–186.1 MiB）。192 MiB 实例可用但余量很小，需自行压测确认；128 MiB 实例必须设 `GOMEMLIMIT=64MiB`（实测峰值约 85 MiB）并复测。控制台请求由服务端限时 30 秒、请求体读超时 25 秒、表单体上限 64 KiB；`/dl/` 下载流豁免请求限时；前置反代仍应配置自己的并发连接数与超时。

## host 参数

用户机管理员权限：host 需要管理员 shell；macOS/Linux 非 root 时通过 `sudo` 重启自身，Windows 发布产物弹出 UAC，`go build` 产物不带 manifest 也不做运行时提权，请以管理员身份启动

用户机（`cmd/host`）：正式产物用构建期 `-ldflags` 烧录服务端地址；`--print-server` 打印解析后的生效地址（给了 `--server` 或 `QUICKRELAY_SERVER` 时是覆盖值，否则是烧录值；两者都没有时退出码 2 并在 stderr 说明）；host 不接受位置参数，多余的位置参数报错并以退出码 2 结束（不会静默忽略，也不会让后面的 flag 不生效）。注册被服务端拒绝时：hello 被判协议不匹配（版本或构建不一致）属不可重试，立即报错；限速、待批准会话过多等容量类拒绝会在唤醒预算（默认 90s，`--wake-budget` 可调）内退避重试。拨号前 host 与发布门禁共用 `internal/serverurl`（基于 `net/url`）校验服务端地址：scheme 限 http/https（调试也接受 ws/wss）、主机名非空且须为 ASCII（国际化域名用 punycode `xn--` 形式，`例え.jp` 这类非 ASCII 主机名会让 `u.String()` 百分号编码后解析必败）、端口若出现须在 1–65535、不允许 userinfo、不含空白/控制字符/格式字符（`Cf`，如零宽空格 U+200B、BOM U+FEFF、U+202E）/反斜杠与坏百分号转义、整串不超过 2048 字节，不合规直接报错退出，不会带着坏地址去拨号。`--session-ttl`（默认 30m）是 relay 未给 deadline 时的兜底。`--audit-timeout` 默认 10s：新命令/传输最多等这么久让前一条审计结果落盘确认（连续下发时 ack 可能仍在途中），等待超时只拒绝本次操作、不暂停会话；准入等待与 start ack 两段各约 `--audit-timeout`，控制帧写入本身另有 10s 上限，理论最坏约 2×`--audit-timeout` + 10s（默认约 30s）；只有 ack 超时或审计通道失败才暂停命令与文件传输；relay 因每会话在途审计记录已满（文件/破坏性文件操作 64 条、命令 64 条）拒绝某次 start 时只拒绝该次操作并返回可读错误，不暂停会话；host 本地对内容传输与破坏性文件操作（remove/rename/truncate 等）共用同一个 64 槽位上限，合规 host 不会触发 relay 的在途上限；审计帧本身超过控制帧上限（host 侧截断后仍超限）时同样只拒绝该次操作、不暂停会话。`--wake-budget` 控制初始注册退避重试的总预算（默认 0 表示使用内置 90s），PaaS 冷启动较慢时可显式调大，调小则更快失败退出。`--allow-legacy-file-audit`（环境变量 `QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT`，只接受 true/1/false/0 或留空——精确匹配，大小写折叠与首尾空白裁剪都不做，`TRUE`、` true `、纯空白都算其他值启动失败；与其他数值环境变量不同，host 无条件校验该 env：即使显式给了旗标，坏值仍退 2，这是与 `cmd/server`「显式旗标优先、其 env 不解析」规则的有意差异）把「服务端未声明 `file-audit` 即拒绝文件操作」的默认判定改为本会话放行：给无法立即升级服务端的场景留出口，代价是对早于 kind 路由的服务端会写错文件审计记录并把会话误判成审计故障（口径见 [`docs/known-limitations.md`](known-limitations.md) 与 [`docs/deploy-lan.md`](deploy-lan.md)「升级顺序」）。macOS/Linux 非 root 时通过 `sudo` 重启自身，需要本机已安装并可用 `sudo`（不提供 doas/pkexec 兜底；没有 sudo 的环境会报「无法启动提权程序 sudo」，请直接用 root 运行 host）；提权重启时已解析的服务端地址会作为显式 `--server <地址>` 参数传给子进程，不依赖会被 sudo 默认 `env_reset` 清掉的 `QUICKRELAY_SERVER` 环境变量；`--allow-legacy-file-audit` 的生效值（env 默认与显式旗标折叠后的结果）同样以 `--allow-legacy-file-audit=<true|false>` 显式传给子进程，不依赖同样会被 `env_reset` 清掉的 `QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT`；同时传内部参数 `--launcher-pid <外层进程 pid>`：提权进程据此监视启动它的那个进程，对方结束后 1 秒内自行退出，避免外层 host 被强杀时留下一个没人管得着的 root 进程（机制与残留口径见 [`docs/known-limitations.md`](known-limitations.md)「强杀与崩溃路径的进程回收」）。这个参数不是运维可调项，也不遵守 `--server` 那条「调用方给的赢」：重执行时外层先剔掉继承参数里所有 `--launcher-pid` 写法（`--flag N`、`--flag=N`、单横线同算；空格分隔形式连值一起剔，值长什么样都不问——Go 的 flag 包对非 bool flag 无条件把下一个参数当值，所以 `--launcher-pid -5` 是一个参数，只剥名字会把 `-5` 变成子进程解析不了的孤儿 token），再写入自己算出的真实 pid，命令行上只会剩一个值——「0 解除看门狗」或「一个快死的 pid 让它自我退出」都不该由继承下来的参数决定。外层仍接受手工传入该参数（提权子进程与手工启动的 host 是同一个二进制、同一份 flag 解析代码，没有可靠办法区分），但它只决定本进程盯谁，不会再被传下去；外层自己算不出可信 pid（`<= 1`）时**完全不发**这个参数，提权子进程因此不装这层看门狗——宁可不装，也不把一个来路不明的 pid 交给它当自我终止的依据，所以那种取值下的行为是退回「这一层没闭合」，而不是退回「按错误的 pid 自杀」；Windows 发布产物内置 `requireAdministrator` manifest，双击即弹 UAC，没有运行时提权兜底；`go build` 产物不带 manifest，`IsElevated` 按 manifest 契约恒为 true、不会 relaunch，非管理员终端启动时管理员操作会直接 Access Denied——开发/自建产物请从管理员终端启动（或直接用 `build.sh` 的产物）。

## agent 参数

Agent（`cmd/agent`）：`agent connect [--fresh] <远程链接>`（`--fresh` 可写在链接前或后；多余的位置参数报错并以退出码 2 结束），链接只在本地解析，令牌不进 URI；解析失败、token 被拒或 host key 不匹配时在执行任何命令前终止，前两类以退出码 2 结束。会话期间 Ctrl-C 中断当前命令或传输：传输（push/pull）被中断时报「当前传输已中断」，会话保持可用，下一次传输重新打开 SFTP 子系统。命令正在打开 shell 时（第一条命令，或上一次中断后重新打开）落下的 Ctrl-C 同样会被记住——这次命令不会照常执行：要么被当场拒绝，要么刚跑起来就被打断，不会出现「按了 Ctrl-C、命令却跑完了」。SIGTERM 正常结束会话（发 `bye`、退出码 0）；Terminate 会同时打断在途命令与传输，排在信号之后、尚未开始的传输或命令直接按「已终止」拒绝——不向 host 发请求、不把命令字节写进缓存通道、也不写响应行，会话仍按正常结束而不额外报错（`--fresh` 单发命令走同一个入口，同样被拒）。若 REPL 循环在 3 秒内仍未返回（例如卡在写输出上），进程强制退出（退出码 1），不会一直挂着。会话拆除（`Close`，REPL 退出与 SIGTERM 都会走到）同样有 3 秒上限：各句柄的关闭放到后台并行进行，卡住的通道关闭既不会拖住进程退出，也不会把与 relay 的连接留在那里不关；超过上限后拆除仍在后台跑完，资源最终都会释放。agent 的 SSH 握手自带 10 秒上限（与 `--handshake-timeout` 无关，后者只管 relay 侧首帧）：host 已连上 relay 却不回 SSH banner 时，agent 到点报错退出，不会一直等在桥接的字节流上；`connect` 的调用方 ctx 更早到期时以 ctx 为准。

## Agent REPL 与协议

批准后 Agent 进入 REPL：`exec <命令>`、`push <本地> <远程>`、`pull <远程> <本地>`、`quit`。一次性进程用连接级 `agent connect ... --fresh`，或在 JSON 请求里写 `{"op":"exec","fresh":true,"cmd":"..."}`；裸行糖不支持 `--fresh`。远程链接一次性有效，会话默认 30 分钟后自动拆除；任一端断线立即拆除，没有重连窗口。命令输出（stdout/stderr）以 JSON 行分批回传，单行超过 16 KiB 的输出按固定大小分块发送，不按换行累积缓冲，字节内容与顺序保持不变；agent 拒收超过 1 MiB 的单条响应行。JSON 请求可带 `id`：缺省时 agent 自增分配，显式 ID 在同一会话内去重，重复 ID 被拒绝执行（只记最近 1024 个请求 ID，更早的重复不再拦截）。
