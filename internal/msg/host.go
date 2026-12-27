package msg

import (
	"errors"
	"fmt"
)

// Host-window copy: everything a person running host sees in their terminal
// or console window, including the final session-end lines. Host errors
// carry the "host: " prefix inside these texts today; the prefix is part of
// the message and stays (cmd/host's diagnosticLine dedups it).

// HostExtraArgs rejects positional arguments to host.
func HostExtraArgs() error {
	return errors.New("host: 多余的参数：host 不接受位置参数（标志用法见 -h）")
}

// HostNoBakedPrintServer explains the --print-server failure without a baked
// or overridden address.
func HostNoBakedPrintServer() string {
	return "host: 本构建未烧录服务端地址"
}

// HostNoBakedServer explains a session start without any server address.
// The agent-less fallback in Connect uses the same wording so the two call
// sites cannot drift.
func HostNoBakedServer() string {
	return "host: 本构建未烧录服务端地址；请使用 --server-url 重新构建，或调试时传 --server"
}

// HostElevationRequested is printed before the elevation relaunch.
func HostElevationRequested() string {
	return "host: 需要管理员权限，正在请求提权…"
}

// HostHangupNotice is the final line when the host window/terminal closed.
func HostHangupNotice() string {
	return "窗口已关闭，会话已结束，当前命令已终止。"
}

// HostSessionEnded is the generic final stdout line.
func HostSessionEnded() string {
	return "会话已结束，本程序退出。"
}

// HostSessionEndedReason prefixes the end line with the relay's own note.
func HostSessionEndedReason(text string) string {
	return "会话已结束：" + text
}

// HostUsageHeader is the first line of host --help.
func HostUsageHeader() string {
	return "用法: host [选项]"
}

// HostFlagServerUsage documents --server.
func HostFlagServerUsage() string {
	return "仅调试用：覆盖构建时烧录的服务端地址（发布构建用 -ldflags 烧录）"
}

// HostFlagPrintServerUsage documents --print-server.
func HostFlagPrintServerUsage() string {
	return "打印解析后的服务端地址后退出"
}

// HostFlagSessionTTLUsage documents --session-ttl.
func HostFlagSessionTTLUsage() string {
	return "服务端未提供截止时间时的会话寿命兜底"
}

// HostFlagAuditTimeoutUsage documents --audit-timeout.
func HostFlagAuditTimeoutUsage() string {
	return "等待服务端审计确认的超时：新命令/传输最多等这么久让前一条结果落盘确认（超时只拒绝本次、不暂停）；start/result 确认超时则暂停命令与文件传输"
}

// HostFlagWakeBudgetUsage documents --wake-budget.
func HostFlagWakeBudgetUsage() string {
	return "初始注册退避重试的总预算（0 表示使用内置默认 90s）"
}

// HostFileAuditHandshakeNote is the two-line host-window note printed right
// after the pairing code when the relay's registered frame did not declare
// the file audit capability (item 225 entry 6, review X2). It names the path
// this session actually takes - refused by default, admitted when
// --allow-legacy-file-audit is on - so the negotiation outcome is visible when
// it is decided instead of only when a file operation fails, and an opted-in
// session can never look like a refused one. Since review Y11 it is two lines
// (state, then recovery or residual risk) so that every line stays within the
// host window's 60-rune copy budget and stays within 78 terminal columns
// (CJK copy costs two columns per rune), which is what keeps an 80-column
// terminal from wrapping them - the bounds are asserted in
// internal/host/nego_test.go (review Y22).
// It carries no pairing code and no token.
func HostFileAuditHandshakeNote(optedIn bool) []string {
	if optedIn {
		return []string{
			"file-audit 未声明：本会话已按 --allow-legacy-file-audit 放行文件操作",
			"风险：对面若是早于 kind 路由的服务端，审计记录会写错",
		}
	}
	return []string{
		"file-audit 未声明：本会话文件操作已被拒绝（命令不受影响）",
		"恢复：升级服务端后重启 host；应急可开 --allow-legacy-file-audit",
	}
}

// HostFlagAllowLegacyFileAuditUsage documents --allow-legacy-file-audit.
func HostFlagAllowLegacyFileAuditUsage() string {
	return "服务端未声明 file-audit 能力时仍放行文件操作：给无法立即升级的服务端留出口，代价是对早于 kind 路由的服务端会写错文件审计记录并把会话误判为审计故障（口径见 docs/known-limitations.md）"
}

// HostFlagLegacyEnvInvalid rejects a malformed QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT.
// The value is not echoed: an env slot is operator input like any other.
func HostFlagLegacyEnvInvalid() string {
	return "host: QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT 只接受 true/1/false/0 或留空，本次启动已拒绝"
}

// HostFlagLauncherPIDUsage documents --launcher-pid. The flag is an internal
// handoff (the sudo relaunch adds it), but Go's flag package advertises every
// registered flag, so it needs user-readable wording and must say it is not meant
// to be set by hand.
func HostFlagLauncherPIDUsage() string {
	return "内部使用：提权重执行自动传入的启动进程 PID，该进程结束后本程序随即退出（请勿手动设置）"
}

// HostLauncherGone is the final line when the process that started this elevated
// host died while the elevated copy was still running: the leftover would be a
// root-resident process with nobody left to end it.
func HostLauncherGone() string {
	return "host: 启动本程序的进程已结束，提权进程随之退出。"
}

// HostPauseHint asks the user to keep the Windows console readable.
func HostPauseHint() string {
	return "\n按回车键关闭窗口…"
}

// HostPairingHeader prints the pairing code line.
func HostPairingHeader(code string) string {
	return fmt.Sprintf("配对码 %s · 等待运维接入", code)
}

// HostPairingWait is the line under the pairing code.
func HostPairingWait() string {
	return "请把配对码告诉运维人员；接入期间请不要关闭本窗口。"
}

// HostAgentJoined confirms the operator connected (no deadline known).
func HostAgentJoined() string {
	return "运维已接入，会话进行中。"
}

// HostAgentJoinedUntil confirms the operator connected with a deadline.
func HostAgentJoinedUntil(deadline string) string {
	return fmt.Sprintf("运维已接入，会话进行中（截止 %s）。", deadline)
}

// HostAuditPaused explains a per-operation audit outage line.
func HostAuditPaused(reason string) string {
	return "审计通道不可用，已暂停执行新命令：" + reason
}

// HostAuditPausedAll is the hard-pause notice.
func HostAuditPausedAll() string {
	return "审计通道不可用，已暂停所有命令与文件传输"
}

// HostAuditPausedStart is the pause notice for a failed start write.
func HostAuditPausedStart() string {
	return "审计确认失败，已暂停接受新命令与文件传输"
}

// HostShellFallback explains an ignored SHELL override.
func HostShellFallback(rejected string) string {
	return fmt.Sprintf("忽略不支持的 SHELL=%s（会话哨兵依赖 POSIX shell 的 fd 9 重定向，csh/tcsh 等不适用），改用 /bin/sh", rejected)
}

// HostParseAgentKey wraps a failed agent public key parse.
func HostParseAgentKey(err error) error {
	return fmt.Errorf("host: 解析运维端公钥失败：%w", err)
}

// HostUnauthorizedKey rejects a key the relay did not forward.
func HostUnauthorizedKey() error {
	return errors.New("host: 未授权公钥，拒绝接入")
}

// HostSSHHandshake wraps a failed SSH handshake.
func HostSSHHandshake(err error) error {
	return fmt.Errorf("host: SSH 握手失败：%w", err)
}

// HostConnClosed reports the relay connection ending before approval.
func HostConnClosed() error {
	return errors.New("host: 与服务端的连接已断开")
}

// HostSessionExpired reports the local session deadline.
func HostSessionExpired() string {
	return "host: 会话已到时限"
}

// HostHandshakeEnded marks a handshake stopped by the session ending.
func HostHandshakeEnded() string {
	return "host: SSH 握手随会话结束而中止"
}

// HostRelayClosedSession carries the relay's wire close reason unchanged.
func HostRelayClosedSession(reason string) string {
	return "host: 服务端结束了会话：" + reason
}

// HostDialRelay wraps a transient dial error that stays retryable.
func HostDialRelay(err error) error {
	return fmt.Errorf("host: 连接服务端失败：%w", err)
}

// HostHintConnRefused is the permanent dial failure hint.
func HostHintConnRefused() string {
	return "服务端拒绝连接（服务未启动或地址、端口不对），不再重试"
}

// HostHintDNSNotFound is the permanent dial failure hint for a missing name.
func HostHintDNSNotFound() string {
	return "服务端域名无法解析，请检查服务端地址，不再重试"
}

// HostHintHTTPStatus is the permanent dial failure hint for a 4xx answer.
func HostHintHTTPStatus(status int) string {
	return fmt.Sprintf("服务端返回 HTTP %d，请检查服务端地址或边缘配置，不再重试", status)
}

// HostHintProtocolMismatch is the permanent refusal hint for a version skew.
func HostHintProtocolMismatch() string {
	return "服务端拒绝了注册（协议不匹配，检查 host 与服务端版本），不再重试"
}

// HostRegistrationRefused names a retryable refused registration.
func HostRegistrationRefused(reason string) error {
	return fmt.Errorf("host: 服务端拒绝了注册：%s", reason)
}

// HostRegistrationRefusedCause is the inner cause text of a permanent refusal.
func HostRegistrationRefusedCause(reason string) error {
	return fmt.Errorf("服务端拒绝注册：%s", reason)
}

// HostServerURLInvalid wraps the shared serverurl validation failure.
func HostServerURLInvalid(err error) error {
	return fmt.Errorf("host: 服务端地址无效：%w", err)
}

// HostGenerateKey wraps a host key generation failure.
func HostGenerateKey(err error) error {
	return fmt.Errorf("host: 生成主机密钥失败：%w", err)
}

// HostKeySigner wraps a signer construction failure.
func HostKeySigner(err error) error {
	return fmt.Errorf("host: 构建主机密钥签名器失败：%w", err)
}

// HostPublicKey wraps a public key encoding failure.
func HostPublicKey(err error) error {
	return fmt.Errorf("host: 编码主机公钥失败：%w", err)
}

// HostWakeTimeout reports the wake budget spent without a server answer.
func HostWakeTimeout(budget fmt.Stringer, attempts int, lastErr error) error {
	return fmt.Errorf("host: 服务端在 %s 内未唤醒（已重试 %d 次）: %w", budget, attempts, lastErr)
}

// HostWakeStatus is the retry line shown during the wake budget.
func HostWakeStatus(attempt int) string {
	return fmt.Sprintf("服务端唤醒中(第 %d 次尝试)", attempt)
}

// HostSendHello wraps a hello send failure.
func HostSendHello(err error) error {
	return fmt.Errorf("host: 发送注册信息失败：%w", err)
}

// HostReadRegistered wraps a registered-frame read failure.
func HostReadRegistered(err error) error {
	return fmt.Errorf("host: 等待注册确认失败：%w", err)
}

// HostUnexpectedFrame reports a wrong frame type from the relay.
func HostUnexpectedFrame(got, want string) error {
	return fmt.Errorf("host: 服务端返回了意外的消息类型 %q（期望 %q）", got, want)
}

// HostMalformedRegistered reports a registered frame that cannot be parsed.
func HostMalformedRegistered(err error) error {
	return fmt.Errorf("host: 注册确认消息格式错误：%v", err)
}

// HostConnectionLost wraps the read-loop failure that ends the session.
func HostConnectionLost(err error) error {
	return fmt.Errorf("host: 与服务端的连接断开：%w", err)
}

// HostMalformedPubkey reports an unparsable agent-pubkey frame.
func HostMalformedPubkey() error {
	return errors.New("host: 运维端公钥消息格式错误")
}

// HostSudoPrompt is the sudo prompt line.
func HostSudoPrompt() string {
	return "[QuickRelay] 需要管理员权限，请输入本机密码："
}

// HostResolveExe wraps a failure to locate the own binary.
func HostResolveExe(err error) error {
	return fmt.Errorf("host: 定位自身程序失败：%w", err)
}

// HostSudoLaunchFailed wraps a sudo that could not be started at all.
func HostSudoLaunchFailed(err error) error {
	return fmt.Errorf("host: 无法启动提权程序 sudo：%w", err)
}

// HostElevatedExit reports the elevated child's exit code.
func HostElevatedExit(code int) string {
	return fmt.Sprintf("host: 提权子进程退出码 %d", code)
}

// hostCloseNotices maps relay wire close reasons to the final-line wording.
// The wire reason values themselves are protocol text and never translate.
var hostCloseNotices = map[string]string{
	"code-expired": "配对码已过期，请重新运行本程序获取新配对码。",
	// "agent-quit" is the agent's orderly exit (quit/EOF sends bye); it must
	// read differently from an abnormal disconnect, which the relay reports
	// as "agent-lost".
	"agent-quit": "运维端已结束会话。",
	"agent-lost": "运维端已断开，会话结束。",
	// "host-lost" is the relay's view of the host side disconnecting; it is a
	// normal end (exit 0) and gets the same Chinese wording the agent sees.
	"host-lost": "用户端已断开，会话结束。",
	// "ttl" is the relay's own deadline teardown; the host normally returns
	// ErrSessionExpired first, but whichever side fires first must read the
	// same to the user.
	"ttl": "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。",
	// Output floods used to look like a peer disconnect; the relay now names
	// the backpressure guard. The hint tells the operator how to continue.
	"stream-backpressure": "输出量超过安全上限，会话已结束。请缩小输出范围（例如分页查看、用 grep 过滤或重定向到文件）后重新运行本程序。",
	// Control-queue overflows are relay-side resource protection, not an
	// action the host can retry in place; a fresh session is the next step.
	"control-overflow":      "控制通道过载，会话已结束。请重新运行本程序获取新配对码后重试。",
	"control-send-overflow": "控制通道过载，会话已结束。请重新运行本程序获取新配对码后重试。",
	// A relay restart or upgrade closes the session normally: act on it by
	// starting a fresh session.
	"relay-shutdown": "服务端已关闭会话（重启或升级），请重新运行本程序获取新配对码。",
	// Connection failures are not a normal end; each still names what to check.
	"heartbeat-timeout": "与服务端的连接心跳超时，会话已结束；请检查网络后重新运行本程序。",
	"read-failed":       "与服务端的连接已断开；请检查网络后重新运行本程序。",
}

// HostCloseNotice renders a recognized relay close reason for the host
// window. Unknown reasons report ok=false so the caller keeps its own text.
func HostCloseNotice(reason string) (string, bool) {
	text, ok := hostCloseNotices[reason]
	return text, ok
}

// HostSessionExpiredNotice is the ttl wording the host uses for its own
// deadline (the relay's "ttl" reason maps to the same text above).
func HostSessionExpiredNotice() string {
	return "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。"
}
