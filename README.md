# QuickRelay

开源远程运维临时隧道：用户机免安装 host 客户端、Web 控制台一次性配对、
TTL 自动拆除，运维 Agent 凭远程链接零密钥接入管理员 shell。

设计文档见 `docs/2026-12-15-remote-ops-tunnel-design.md`，实施计划见
`docs/2026-12-15-remote-ops-tunnel-plan.md`。

## 构建与测试

```sh
go build ./...
go test ./...
gofmt -l .
```

`gofmt -l .` 必须无输出。
