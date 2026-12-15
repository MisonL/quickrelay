# QuickRelay 项目约定

## 验证命令

每个改动完成前必须通过：

```sh
go build ./...
go test ./... -race
gofmt -l .
```

`gofmt -l .` 必须为空输出。

## 硬性约束

- 模块路径 `github.com/MisonL/quickrelay`，MIT License。
- 反目标（红线）：不加壳、不混淆、不隐藏进程、不写注册表持久化、不装系统服务、不注入；禁止静默自启动。
- 日志不得出现配对码、令牌、远程链接明文，只记 SHA-256 指纹前 8 字节。
- 所有配置走命令行 flag + 环境变量；真实域名/IP/口令不进仓库。
- 目标平台 Windows amd64（优先）、macOS arm64/amd64、Linux amd64/arm64，无 Win7/32 位。
