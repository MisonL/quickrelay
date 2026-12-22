package msg

import "fmt"

// Server-side copy: flag usage texts and startup errors printed by
// cmd/server before or at listen time. fatal() prefixes these with "server: ".
// Internal log lines (listening, shutdown, request errors) stay English and
// are documented as non-translated in docs/i18n.md.

// ServerPortEnvInt reports a non-numeric PORT.
func ServerPortEnvInt(err error) error {
	return fmt.Errorf("PORT 必须是整数：%w", err)
}

// ServerEnvInt reports a non-numeric integer environment override.
func ServerEnvInt(key string, err error) error {
	return fmt.Errorf("%s 必须是整数：%w", key, err)
}

// ServerEnvIntPositive reports a non-positive integer override.
func ServerEnvIntPositive(key string, v int) error {
	return fmt.Errorf("%s 必须为正数，当前为 %d", key, v)
}

// ServerEnvDuration reports an unparsable duration override.
func ServerEnvDuration(key string, err error) error {
	return fmt.Errorf("%s 必须是时长（如 30m）：%w", key, err)
}

// ServerEnvDurationPositive reports a non-positive duration override.
func ServerEnvDurationPositive(key string, v fmt.Stringer) error {
	return fmt.Errorf("%s 必须为正数，当前为 %s", key, v)
}

// ServerPortRange reports a listen port outside the TCP range.
func ServerPortRange(source string, port int) error {
	return fmt.Errorf("%s 必须在 1-65535 范围内，当前为 %d", source, port)
}

// ServerFlagMustBePositive reports a non-positive limit flag.
func ServerFlagMustBePositive(flag string) error {
	return fmt.Errorf("%s 必须为正数", flag)
}

// ServerMissingExternalURL reports the required external base URL.
func ServerMissingExternalURL() string {
	return "缺少 --external-url 或 QUICKRELAY_EXTERNAL_URL"
}

// ServerInvalidExternalURL wraps the shared serverurl validation failure.
func ServerInvalidExternalURL(err error) error {
	return fmt.Errorf("--external-url 无效：%w", err)
}

// ServerMissingAdminPassword reports the required password variable.
func ServerMissingAdminPassword() string {
	return "缺少 ADMIN_PASSWORD 环境变量"
}

// ServerScanDownloads wraps a failed download-directory scan.
func ServerScanDownloads(err error) error {
	return fmt.Errorf("扫描下载目录失败：%w", err)
}

// ServerCreateDataDir wraps a failed data-directory creation.
func ServerCreateDataDir(err error) error {
	return fmt.Errorf("创建数据目录失败：%w", err)
}

// ServerInspectDataDir wraps a failed data-directory stat.
func ServerInspectDataDir(err error) error {
	return fmt.Errorf("检查数据目录失败：%w", err)
}

// ServerDataDirSymlink refuses to chmod a symlinked data directory.
func ServerDataDirSymlink(dir string) error {
	return fmt.Errorf("数据目录 %q 是符号链接，拒绝修改其目标的权限", dir)
}

// ServerDataDirNotDir rejects a non-directory data path.
func ServerDataDirNotDir(dir string) error {
	return fmt.Errorf("数据目录 %q 不是目录", dir)
}

// ServerTightenDataDir wraps a failed chmod on the data directory.
func ServerTightenDataDir(err error) error {
	return fmt.Errorf("收紧数据目录权限失败：%w", err)
}

// ServerTrustedProxyWarning is the startup disclosure when no trusted proxy
// header is configured: every client behind the proxy shares one key.
func ServerTrustedProxyWarning() string {
	return "警告：QUICKRELAY_TRUSTED_PROXY_HEADER 为空；反向代理后的所有客户端共用一个限流键，单个匿名客户端就可能耗尽所有人的注册与握手配额。若前置只有一层受信代理且会覆盖该请求头，请设置 --trusted-proxy-header X-Forwarded-For（或 QUICKRELAY_TRUSTED_PROXY_HEADER）。"
}

// ServerTrustedProxyNotice is the startup disclosure for a configured
// trusted header.
func ServerTrustedProxyNotice(header string) string {
	return "提示：信任 " + header + " 作为客户端来源地址；前置边缘必须覆盖该请求头，绝不能追加客户端提供的值。不要在多跳代理或透传客户端值的 PaaS 路由后启用。"
}

// ServerUsageHeader is the first line of server --help.
func ServerUsageHeader() string {
	return "用法: server [选项]"
}

// ServerFlagPortUsage documents --port.
func ServerFlagPortUsage() string {
	return "明文 HTTP/WS 监听端口（TLS 由边缘层终结）"
}

// ServerFlagExternalURLUsage documents --external-url.
func ServerFlagExternalURLUsage() string {
	return "用于生成远程链接的对外基地址，例如 https://relay.example.com"
}

// ServerFlagDownloadsDirUsage documents --downloads-dir.
func ServerFlagDownloadsDirUsage() string {
	return "下载页提供的 host/agent 二进制所在目录"
}

// ServerFlagDataDirUsage documents --data-dir.
func ServerFlagDataDirUsage() string {
	return "持久化审计日志的目录"
}

// ServerFlagSessionTTLUsage documents --session-ttl.
func ServerFlagSessionTTLUsage() string {
	return "会话寿命，到期后自动结束"
}

// ServerFlagTokenTTLUsage documents --token-ttl.
func ServerFlagTokenTTLUsage() string {
	return "一次性远程链接令牌的有效期"
}

// ServerFlagCodeTTLUsage documents --code-ttl.
func ServerFlagCodeTTLUsage() string {
	return "配对码有效期，超时后待接入会话过期"
}

// ServerFlagTrustedProxyUsage documents --trusted-proxy-header.
func ServerFlagTrustedProxyUsage() string {
	return "受信代理携带真实客户端 IP 的可选请求头；留空则不信任任何转发头"
}

// ServerFlagHandshakeTimeoutUsage documents --handshake-timeout.
func ServerFlagHandshakeTimeoutUsage() string {
	return "host/agent 注册的首帧握手超时（QUICKRELAY_HANDSHAKE_TIMEOUT）"
}

// ServerFlagMaxInflightUsage documents --max-inflight-handshakes.
func ServerFlagMaxInflightUsage() string {
	return "等待首帧的升级连接全局上限，按端点分别计数（QUICKRELAY_MAX_INFLIGHT_HANDSHAKES）"
}

// ServerFlagMaxPerSourceUsage documents --max-handshakes-per-source.
func ServerFlagMaxPerSourceUsage() string {
	return "每个来源等待首帧的升级连接上限，按端点分别计数（QUICKRELAY_MAX_HANDSHAKES_PER_SOURCE）"
}

// ServerFlagRegisterBurstUsage documents --register-burst.
func ServerFlagRegisterBurstUsage() string {
	return "每个来源的注册令牌桶容量（QUICKRELAY_REGISTER_BURST）"
}

// ServerFlagRegisterRefillUsage documents --register-refill.
func ServerFlagRegisterRefillUsage() string {
	return "补充一个注册令牌所需时间（QUICKRELAY_REGISTER_REFILL）"
}

// ServerFlagMaxPendingUsage documents --max-pending.
func ServerFlagMaxPendingUsage() string {
	return "等待批准的会话上限（QUICKRELAY_MAX_PENDING）"
}

// ServerFlagMaxAuthFailuresUsage documents --max-auth-failures.
func ServerFlagMaxAuthFailuresUsage() string {
	return "每个来源每分钟允许的 agent 认证失败次数（QUICKRELAY_MAX_AUTH_FAILURES）"
}

// ServerFlagHeartbeatIntervalUsage documents --heartbeat-interval.
func ServerFlagHeartbeatIntervalUsage() string {
	return "在线 host/agent 对端的心跳 ping 间隔（QUICKRELAY_HEARTBEAT_INTERVAL）"
}

// ServerFlagHeartbeatTimeoutUsage documents --heartbeat-timeout.
func ServerFlagHeartbeatTimeoutUsage() string {
	return "心跳 ping 写入或等待 pong 的时限，超时后以 heartbeat-timeout 关闭对端（QUICKRELAY_HEARTBEAT_TIMEOUT）"
}
