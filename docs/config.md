# QuickRelay 配置说明

服务端 flag 与环境变量总表见 [`README.md#配置`](../README.md#配置)。本文件收录配置优先级、实例内存建议，以及 host 与 agent 的参数说明。

## 配置优先级

配置优先级：显式给出的 flag 优先，且不再解析对应环境变量（环境变量写错也不影响显式 flag）；未给 flag 时读同名 `QUICKRELAY_*` 环境变量；都没给用默认值。实际生效的值非法（如 `--max-pending 0`、时长缺单位、环境变量不是整数）会直接启动失败，不会静默退回默认值。

## 实例内存建议

实例内存最低建议 256 MiB：控制台登录的 argon2id 单次工作区 32 MiB、在途上限 2（哈希状态上限 64 MiB，不是进程峰值）；20 个并发错误口令下进程峰值实测约 150–190 MiB（linux/amd64 容器，192 MiB 限制下七次采样 151.7–186.1 MiB）。192 MiB 实例可用但余量很小，需自行压测确认；128 MiB 实例必须设 `GOMEMLIMIT=64MiB`（实测峰值约 85 MiB）并复测。控制台请求由服务端限时 30 秒、请求体读超时 25 秒、表单体上限 64 KiB；`/dl/` 下载流豁免请求限时；前置反代仍应配置自己的并发连接数与超时。

## host 参数

用户机（`cmd/host`）：正式产物用构建期 `-ldflags` 烧录服务端地址；`--print-server` 打印烧录值，`--server` 或 `QUICKRELAY_SERVER` 只用于调试覆盖，两者都没有时退出码 2。`--session-ttl`（默认 30m）是 relay 未给 deadline 时的兜底。`--audit-timeout` 默认 10s：新命令/传输最多等这么久让前一条审计结果落盘确认（连续下发时 ack 可能仍在途中），等待超时只拒绝本次操作、不暂停会话；准入等待与 start ack 两段各约 `--audit-timeout`，控制帧写入本身另有 10s 上限，理论最坏约 2×`--audit-timeout` + 10s（默认约 30s）；只有 ack 超时或审计通道失败才暂停命令与文件传输。`--wake-budget` 控制初始注册退避重试的总预算（默认 0 表示使用内置 90s），PaaS 冷启动较慢时可显式调大，调小则更快失败退出。macOS/Linux 非 root 时通过 `sudo` 重启自身，需要本机已安装并可用 `sudo`（不提供 doas/pkexec 兜底；没有 sudo 的环境会报「无法启动提权程序 sudo」，请直接用 root 运行 host）；Windows 发布产物内置 `requireAdministrator` manifest，双击即弹 UAC，没有运行时提权兜底。

## agent 参数

Agent（`cmd/agent`）：`agent connect [--fresh] <远程链接>`（`--fresh` 可写在链接前或后；多余的位置参数报错并以退出码 2 结束），链接只在本地解析，令牌不进 URI；解析失败、token 被拒或 host key 不匹配时在执行任何命令前终止，前两类以退出码 2 结束。
