# QuickRelay

开源远程运维临时隧道：用户机免安装 host 客户端、Web 控制台一次性配对、会话 TTL 自动拆除，运维 Agent 拿一个远程链接即可零密钥接入管理员 shell。

[![release](https://github.com/MisonL/quickrelay/actions/workflows/release.yml/badge.svg)](https://github.com/MisonL/quickrelay/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.22-00ADD8)](https://go.dev)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-555)](https://github.com/MisonL/quickrelay/releases)

```
配对码 A4F2-9K · 等待运维接入
请把配对码告诉运维人员；接入期间请不要关闭本窗口。
```

## 快速开始

```sh
# 1. 启动服务端（本机演示；生产请按 docs 部署到容器或 PaaS）
docker build -t quickrelay-server . && docker run --rm -p 8080:8080 \
  -e QUICKRELAY_EXTERNAL_URL=http://localhost:8080 -e ADMIN_PASSWORD=demo-pass quickrelay-server

# 2. 另开终端运行用户机客户端（需要管理员权限，会请求提权）
go build -o host ./cmd/host && ./host --server http://localhost:8080

# 3. 浏览器打开 http://localhost:8080/login 登录并批准会话，把远程链接交给 Agent
go build -o agent ./cmd/agent && ./agent connect http://localhost:8080/r/<token>
```

批准后 Agent 进入 REPL：`exec <命令>`、`exec --fresh <命令>`、`push <本地> <远程>`、`pull <远程> <本地>`、`quit`。远程链接一次性有效，会话默认 30 分钟后自动拆除。

## 架构

```mermaid
flowchart LR
  U[用户机 host] -- 出站 wss --> E[边缘 TLS<br/>nginx / Caddy / PaaS / Cloudflare]
  A[运维侧 agent] -- wss --> E
  E -- 明文 HTTP/WS --> R[relay + Web 控制台]
  B[运维浏览器] -- https --> E
```

- relay 与 Web 控制台是同一个进程，只监听明文 HTTP/WS，TLS 交给边缘终结，因此 Docker 自托管和免费 PaaS 都能部署。
- host 在用户机内嵌 SSH server，通道内是管理员 shell；SSH 载荷端到端加密，relay 只做字节桥接，不解析命令内容。
- 授权链路：控制台管理员口令 -> 配对码批准 -> 一次性远程链接（短期 token）-> Agent 零密钥接入。
- 审计落在服务端 `data/audit.jsonl`（会话事件、控制台操作、执行过的命令），用户机本地零残留。

## 配置

服务端（`cmd/server`，flag 与环境变量等价）：

| flag | 环境变量 | 默认 | 说明 |
| --- | --- | --- | --- |
| `--port` | `PORT` | 8080 | 明文 HTTP/WS 监听端口 |
| `--external-url` | `QUICKRELAY_EXTERNAL_URL` | 必填 | 对外 HTTPS 基地址，用于生成远程链接 |
| `--admin-password` | `ADMIN_PASSWORD` | 必填 | 控制台管理员口令（argon2id 校验） |
| `--downloads-dir` | `QUICKRELAY_DOWNLOADS_DIR` | 空 | 客户端二进制目录，提供下载页与 SHA-256 |
| `--data-dir` | `QUICKRELAY_DATA_DIR` | `data` | 审计 JSON Lines 落盘目录 |
| `--session-ttl` | | 30m | 会话寿命，到期自动拆除 |
| `--token-ttl` | | 5m | 一次性远程链接有效期 |

用户机（`cmd/host`）：`--server` 或 `QUICKRELAY_SERVER`（必填）、`--session-ttl`（默认 30m）。macOS/Linux 非 root 时通过 `sudo` 重启自身；Windows 发布产物内置 `requireAdministrator` manifest，双击即弹 UAC。

Agent（`cmd/agent`）：`agent connect <远程链接> [--fresh]`，链接解析失败或 token 无效时以退出码 2 结束。

## 安全边界

- 反目标（本项目不做）：加壳、混淆、隐藏进程、注入、写注册表持久化、装系统服务、静默自启动。
- 日志不得出现配对码、token 或远程链接明文，只记 SHA-256 指纹前 8 字节。
- 配对码与远程链接均一次性；重放、过期、伪造都会被拒绝。未登录无法批准会话或下载客户端，下载路径禁止穿越。
- host 只接受控制台批准的 Agent 公钥，其余 SSH 认证一律拒绝。
- 发布二进制不做代码签名，release 工作流预留可选签名步骤槽位；无签名前提下的误报对策见 `docs/2026-12-15-remote-ops-tunnel-design.md`。

已知限制：relay 的会话状态保存在单进程内存里，只支持单副本部署；免费 PaaS 的休眠/缩容会中断隧道，需要常驻实例。

## 部署

- 自托管：`deploy/docker-compose.yml`、`deploy/nginx.conf.tmpl`、`deploy/Caddyfile.tmpl`
- 免费 PaaS：`docs/deploy-paas.md`（Fly.io、Railway、Render、Koyeb）
- 域名与证书：`docs/deploy-domain.md`（Cloudflare、阿里云 DNS、DNSPod，任意可解析域名均可）
- 设计与实施记录：`docs/2026-12-15-remote-ops-tunnel-design.md`、`docs/2026-12-15-remote-ops-tunnel-plan.md`

## 构建与测试

```sh
go build ./...
go test ./...
gofmt -l .
```

`gofmt -l .` 必须为空输出。`./build.sh` 交叉编译五个平台（Windows amd64、macOS arm64/amd64、Linux amd64/arm64）的 host 与 agent、Linux amd64 的 server，写入 `dist/` 并生成 `SHA256SUMS`；构建使用 `-trimpath`、固定依赖与无 cgo，可复现。

## License

MIT，见 [LICENSE](LICENSE)。