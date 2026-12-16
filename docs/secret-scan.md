# GitGuardian 告警复核（PR #1）

## 当前状态（未闭环）

GitGuardian 在 PR #1 上的 check 仍为 failure，摘要为
`3 secrets were uncovered from the scan of 22 commits`。GitHub 公开页面没有给出
逐条 annotations，仓库侧无法把 3 条命中一一对应到具体提交或代码行。本文件如实
记录这一现状：**3 条命中尚未逐条核实，不能宣称已经清零。**

## 已核查的部分

对当前工作树和可读的提交历史按同一类规则做了人工扫描，能确认的敏感样式值只有
测试与文档里的合成值：

1. console / relay 测试里的管理员口令夹具。当前工作树统一为
   `test-only-synthetic-credential`，只用于进程内 httptest 服务。
2. README 快速开始示例中 `docker run -e ADMIN_PASSWORD=...` 的本地演示口令，
   只用于本机一次性容器。

这些值不是任何部署的凭据，也不能用于真实服务；但它们**不一定**就是扫描器报告的
3 条命中。扫描器具体命中了哪三个值，需等 GitGuardian 的 annotations 或 dashboard
可见后才能确认并逐条留痕。

## 代码侧已做的约束

- 真实管理员口令只来自 `ADMIN_PASSWORD` 环境变量（服务端没有 `--admin-password`
  flag），不写入仓库、示例
  配置或日志；日志只记会话/令牌的 SHA-256 指纹。
- 测试失败消息只输出状态码、字段存在布尔、长度或指纹，不再回显配对码、token、
  页面原文或完整审计行。
- 历史提交不回写：这是公开分支上的评审中 PR，不重写共享历史；若后续确认命中，
  按扫描器给出的位置逐个评估，而不是改写已推送的提交。
