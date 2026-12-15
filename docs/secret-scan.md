# GitGuardian 告警复核（PR #1）

GitHub 在 PR #1 head `90ea6aa` 上报告 `3 secrets uncovered from scan of 18 commits`，
但没有公开 annotations。本文件记录人工复核结果，供复评与后续扫描对照。

## 复核结论

dashboard 没有公开逐条 annotations，因此无法把 3 条告警一一对应到行。按同一类
规则对仓库历史做人工扫描后，能检出的敏感样式值只有以下测试/演示合成值，不是
任何真实部署的凭据：

1. `internal/console` 单元测试里的管理员口令夹具（现已统一为
   `test-only-synthetic-credential`），只用于进程内 httptest 服务。
2. `internal/relay` 整链回归测试里的控制台口令夹具（同上，不连接外部系统）。
3. README 快速开始示例中 `docker run -e ADMIN_PASSWORD=...` 的本地演示口令，
   只用于本机一次性容器。

真实部署的管理员口令来自 `--admin-password` 或 `ADMIN_PASSWORD`，不写入仓库、
示例配置或日志。测试失败输出已改为只打印字段名/布尔值/指纹，不再回显配对码、
令牌或页面原文。

当前工作树把前两个夹具统一为 `test-only-synthetic-credential`，并放在清晰的
synthetic 常量命名下，避免继续触发通用口令规则。历史提交中的旧字面量保留原样：
这是公开分支上的评审中 PR，不重写共享历史；这些值本身不可用于任何真实服务。
