# QuickRelay 配置说明

服务端 flag 与环境变量总表见 [`README.md#配置`](../README.md#配置)。本文件收录配置优先级、实例内存建议，以及 host 与 agent 的参数说明。

## 配置优先级

配置优先级：显式给出的 flag 优先，且不再解析对应环境变量（环境变量写错也不影响显式 flag）；未给 flag 时读同名 `QUICKRELAY_*` 环境变量；都没给用默认值。实际生效的值非法（如 `--max-pending 0`、`--session-ttl 0` / `-1s`、`--token-ttl 0`、`--code-ttl 0`、时长缺单位、环境变量不是整数）会直接启动失败，不会静默退回默认值。三个 TTL 时间（`--session-ttl`、`--token-ttl`、`--code-ttl`）只有 flag、没有环境变量，必须是正时长。

## 实例内存建议

实例内存最低建议 256 MiB：控制台登录的 argon2id 单次工作区 32 MiB、在途上限 2（哈希状态上限 64 MiB，不是进程峰值）；20 个并发错误口令下进程峰值实测约 150–190 MiB（linux/amd64 容器，192 MiB 限制下七次采样 151.7–186.1 MiB）。192 MiB 实例可用但余量很小，需自行压测确认；128 MiB 实例必须设 `GOMEMLIMIT=64MiB`（实测峰值约 85 MiB）并复测。控制台请求由服务端限时 30 秒、请求体读超时 25 秒、表单体上限 64 KiB；`/dl/` 下载流豁免请求限时；前置反代仍应配置自己的并发连接数与超时。

## host 参数

用户机（`cmd/host`）：正式产物用构建期 `-ldflags` 烧录服务端地址；`--print-server` 打印解析后的生效地址（给了 `--server` 或 `QUICKRELAY_SERVER` 时是覆盖值，否则是烧录值；两者都没有时退出码 2 并在 stderr 说明）；host 不接受位置参数，多余的位置参数报错并以退出码 2 结束（不会静默忽略，也不会让后面的 flag 不生效）。注册被服务端拒绝时：hello 被判协议不匹配（版本或构建不一致）属不可重试，立即报错；限速、待批准会话过多等容量类拒绝会在唤醒预算（默认 90s，`--wake-budget` 可调）内退避重试。拨号前 host 与发布门禁共用 `internal/serverurl`（基于 `net/url`）校验服务端地址：scheme 限 http/https（调试也接受 ws/wss）、主机名非空且须为 ASCII（国际化域名用 punycode `xn--` 形式，`例え.jp` 这类非 ASCII 主机名会让 `u.String()` 百分号编码后解析必败）、端口若出现须在 1–65535、不允许 userinfo、不含空白/控制字符/格式字符（`Cf`，如零宽空格 U+200B、BOM U+FEFF、U+202E）/反斜杠与坏百分号转义、整串不超过 2048 字节，不合规直接报错退出，不会带着坏地址去拨号。`--session-ttl`（默认 30m）是 relay 未给 deadline 时的兜底。`--audit-timeout` 默认 10s：新命令/传输最多等这么久让前一条审计结果落盘确认（连续下发时 ack 可能仍在途中），等待超时只拒绝本次操作、不暂停会话；准入等待与 start ack 两段各约 `--audit-timeout`，控制帧写入本身另有 10s 上限，理论最坏约 2×`--audit-timeout` + 10s（默认约 30s）；只有 ack 超时或审计通道失败才暂停命令与文件传输；relay 因每会话在途审计记录已满（文件/破坏性文件操作 64 条、命令 64 条）拒绝某次 start 时只拒绝该次操作并返回可读错误，不暂停会话；host 本地对内容传输与破坏性文件操作（remove/rename/truncate 等）共用同一个 64 槽位上限，合规 host 不会触发 relay 的在途上限；审计帧本身超过控制帧上限（host 侧截断后仍超限）时同样只拒绝该次操作、不暂停会话。`--wake-budget` 控制初始注册退避重试的总预算（默认 0 表示使用内置 90s），PaaS 冷启动较慢时可显式调大，调小则更快失败退出。macOS/Linux 非 root 时通过 `sudo` 重启自身，需要本机已安装并可用 `sudo`（不提供 doas/pkexec 兜底；没有 sudo 的环境会报「无法启动提权程序 sudo」，请直接用 root 运行 host）；提权重启时已解析的服务端地址会作为显式 `--server <地址>` 参数传给子进程，不依赖会被 sudo 默认 `env_reset` 清掉的 `QUICKRELAY_SERVER` 环境变量；Windows 发布产物内置 `requireAdministrator` manifest，双击即弹 UAC，没有运行时提权兜底；`go build` 产物不带 manifest，`IsElevated` 按 manifest 契约恒为 true、不会 relaunch，非管理员终端启动时管理员操作会直接 Access Denied——开发/自建产物请从管理员终端启动（或直接用 `build.sh` 的产物）。

## agent 参数

Agent（`cmd/agent`）：`agent connect [--fresh] <远程链接>`（`--fresh` 可写在链接前或后；多余的位置参数报错并以退出码 2 结束），链接只在本地解析，令牌不进 URI；解析失败、token 被拒或 host key 不匹配时在执行任何命令前终止，前两类以退出码 2 结束。会话期间 Ctrl-C 中断当前命令或传输：传输（push/pull）被中断时报「当前传输已中断」，会话保持可用，下一次传输重新打开 SFTP 子系统。命令正在打开 shell 时（第一条命令，或上一次中断后重新打开）落下的 Ctrl-C 同样会被记住——这次命令不会照常执行：要么被当场拒绝，要么刚跑起来就被打断，不会出现「按了 Ctrl-C、命令却跑完了」。SIGTERM 正常结束会话（发 `bye`、退出码 0）；Terminate 会同时打断在途命令与传输，若 REPL 循环在 3 秒内仍未返回（例如卡在写输出上），进程强制退出（退出码 1），不会一直挂着。会话拆除（`Close`，REPL 退出与 SIGTERM 都会走到）同样有 3 秒上限：各句柄的关闭放到后台并行进行，卡住的通道关闭既不会拖住进程退出，也不会把与 relay 的连接留在那里不关；超过上限后拆除仍在后台跑完，资源最终都会释放。agent 的 SSH 握手自带 10 秒上限（与 `--handshake-timeout` 无关，后者只管 relay 侧首帧）：host 已连上 relay 却不回 SSH banner 时，agent 到点报错退出，不会一直等在桥接的字节流上；`connect` 的调用方 ctx 更早到期时以 ctx 为准。
