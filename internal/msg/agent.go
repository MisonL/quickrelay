package msg

import "fmt"

// Agent-side copy: what the operator sees in the agent terminal, plus the
// refusal lines the host produces for the agent's REPL and its SFTP transfers
// (the only reader of those is the operator terminal). Agent errors keep
// their "agent: " prefix inside the text; cmd/agent's agentError dedups it.

// HostCmdReplayConflict refuses a reused command id with different content.
func HostCmdReplayConflict() string {
	return "命令 ID 已绑定不同内容，拒绝重放"
}

// HostCmdReplayStale refuses an id whose result left the replay window.
func HostCmdReplayStale() string {
	return "旧命令 ID 的结果已不在回放窗口内，拒绝执行"
}

// HostCmdTooManyPending refuses while too many commands are in flight.
func HostCmdTooManyPending() string {
	return "未完成请求过多，请稍后重试"
}

// HostCmdBadJSON rejects an unparsable shell request line.
func HostCmdBadJSON() string {
	return "JSON 请求格式错误"
}

// HostCmdNeedsIDAndCmd rejects a shell request without id or cmd.
func HostCmdNeedsIDAndCmd() string {
	return "请求缺少 id 或 cmd"
}

// HostCmdWriteShell reports a failed write into the persistent shell's stdin.
func HostCmdWriteShell(err error) string {
	return fmt.Sprintf("写入 shell 标准输入失败：%v", err)
}

// HostCmdNotExecuted appends the refusal outcome to the audit reason.
func HostCmdNotExecuted(reason string) string {
	return reason + "，命令未执行"
}

// HostFileAuditUnsupported refuses a file-family operation before it starts
// when the relay's registered frame did not declare the file audit capability
// (proto.CapabilityFileAudit). The probe proves only that the peer did not
// declare it, so the copy must not assert the server is old or cannot audit
// files: a relay may route kind:"file" frames and simply not advertise them.
// It names the action (upgrade the server, then restart the host - there is
// no post-registration auto-reconnect, review X10) and the scope (commands
// keep working) instead of letting the operation stall into the generic
// audit-outage pause.
func HostFileAuditUnsupported() string {
	return "服务端未声明文件审计能力，文件操作已被拒绝；请升级服务端后重新启动 host（命令操作不受影响）"
}

// AgentInvalidLink rejects a value that is not a QuickRelay link.
func AgentInvalidLink() string {
	return "agent: 远程链接无效"
}

// AgentLinkRejectedByRelay marks a link the relay refused.
func AgentLinkRejectedByRelay() string {
	return "agent: 远程链接被服务端拒绝"
}

// AgentLinkRejectedReason names the relay's wire reason on a refused link.
func AgentLinkRejectedReason(reason string) string {
	return "agent: 远程链接被服务端拒绝：" + reason
}

// AgentHostKeyMismatch aborts a handshake with the wrong host key.
func AgentHostKeyMismatch() string {
	return "agent: 主机密钥与服务端转发的公钥不一致"
}

// AgentTargetExists refuses an overwrite without --force.
func AgentTargetExists() string {
	return "agent: 目标文件已存在"
}

// AgentTargetExistsAt names the existing target of a refused transfer and
// keeps the sentinel matchable through target.
func AgentTargetExistsAt(target error, path string) error {
	return fmt.Errorf("%w：%s（覆盖请加 --force）", target, path)
}

// AgentRemotePathIsDir rejects a push target that names a directory.
func AgentRemotePathIsDir(remote string) error {
	return fmt.Errorf("agent: 远程路径 %s 是目录；push 需要一个文件路径", remote)
}

// AgentOpenLocal wraps a failed local file open.
func AgentOpenLocal(path string, err error) error {
	return fmt.Errorf("agent: 打开本地文件 %s 失败：%w", path, err)
}

// AgentOpenRemote wraps a failed remote file open.
func AgentOpenRemote(path string, err error) error {
	return fmt.Errorf("agent: 打开远端文件 %s 失败：%w", path, err)
}

// AgentStatFailed wraps a failed existence check.
func AgentStatFailed(path string, err error) error {
	return fmt.Errorf("agent: 检查路径 %s 失败：%w", path, err)
}

// AgentMkdirRemote wraps a failed remote directory creation.
func AgentMkdirRemote(dir string, err error) error {
	return fmt.Errorf("agent: 创建远端目录 %s 失败：%w", dir, err)
}

// AgentMkdirLocal wraps a failed local directory creation.
func AgentMkdirLocal(dir string, err error) error {
	return fmt.Errorf("agent: 创建本地目录 %s 失败：%w", dir, err)
}

// AgentCreateFile wraps a failed destination open.
func AgentCreateFile(path string, err error) error {
	return fmt.Errorf("agent: 创建文件 %s 失败：%w", path, err)
}

// AgentUpload wraps a failed upload copy.
func AgentUpload(path string, err error) error {
	return fmt.Errorf("agent: 上传 %s 失败：%w", path, err)
}

// AgentDownload wraps a failed download copy.
func AgentDownload(path string, err error) error {
	return fmt.Errorf("agent: 下载 %s 失败：%w", path, err)
}

// AgentCloseFile wraps a failed file close after a transfer.
func AgentCloseFile(path string, err error) error {
	return fmt.Errorf("agent: 关闭文件 %s 失败：%w", path, err)
}

// AgentDialRelay wraps a failed relay dial.
func AgentDialRelay(err error) error {
	return fmt.Errorf("agent: 连接服务端失败：%w", err)
}

// AgentSendHello wraps a failed agent-hello send.
func AgentSendHello(err error) error {
	return fmt.Errorf("agent: 发送握手信息失败：%w", err)
}

// AgentReadReady wraps a failed ready-frame read.
func AgentReadReady(err error) error {
	return fmt.Errorf("agent: 等待接入确认失败：%w", err)
}

// AgentUnexpectedFrame reports a wrong frame type from the relay.
func AgentUnexpectedFrame(got, want string) error {
	return fmt.Errorf("agent: 服务端返回了意外的消息类型 %q（期望 %q）", got, want)
}

// AgentReadyMissingHostKey reports a ready frame without a pinned key.
func AgentReadyMissingHostKey(err error) error {
	return fmt.Errorf("agent: 接入确认消息缺少主机公钥：%v", err)
}

// AgentParseHostKey wraps a failed host public key parse.
func AgentParseHostKey(err error) error {
	return fmt.Errorf("agent: 解析主机公钥失败：%w", err)
}

// AgentSSHHandshake wraps a failed SSH handshake.
func AgentSSHHandshake(err error) error {
	return fmt.Errorf("agent: SSH 握手失败：%w", err)
}

// AgentOpenShell wraps a failed shell channel open.
func AgentOpenShell(err error) error {
	return fmt.Errorf("agent: 打开 shell 会话失败：%w", err)
}

// AgentShellStdin wraps a failed stdin pipe.
func AgentShellStdin(err error) error {
	return fmt.Errorf("agent: 打开 shell 标准输入失败：%w", err)
}

// AgentShellStdout wraps a failed stdout pipe.
func AgentShellStdout(err error) error {
	return fmt.Errorf("agent: 打开 shell 标准输出失败：%w", err)
}

// AgentRequestShell wraps a failed shell request.
func AgentRequestShell(err error) error {
	return fmt.Errorf("agent: 请求 shell 失败：%w", err)
}

// AgentGenerateKey wraps a failed ephemeral key generation.
func AgentGenerateKey(err error) error {
	return fmt.Errorf("agent: 生成临时密钥失败：%w", err)
}

// AgentKeySigner wraps a failed signer construction.
func AgentKeySigner(err error) error {
	return fmt.Errorf("agent: 构造密钥签名器失败：%w", err)
}

// AgentPublicKey wraps a failed public key encoding.
func AgentPublicKey(err error) error {
	return fmt.Errorf("agent: 编码临时公钥失败：%w", err)
}

// AgentWriteCommand wraps a failed command write to the shell.
func AgentWriteCommand(err error) error {
	return fmt.Errorf("agent: 下发命令失败：%w", err)
}

// AgentReadCommandOutput wraps a failed command-output read.
func AgentReadCommandOutput(err error) error {
	return fmt.Errorf("agent: 读取命令输出失败：%w", err)
}

// AgentStartSFTP wraps a failed SFTP subsystem start.
func AgentStartSFTP(err error) error {
	return fmt.Errorf("agent: 启动 SFTP 子系统失败：%w", err)
}

// AgentSFTPStdin wraps a failed SFTP subsystem stdin pipe.
func AgentSFTPStdin(err error) error {
	return fmt.Errorf("agent: 打开 SFTP 子系统标准输入失败：%w", err)
}

// AgentSFTPStdout wraps a failed SFTP subsystem stdout pipe.
func AgentSFTPStdout(err error) error {
	return fmt.Errorf("agent: 打开 SFTP 子系统标准输出失败：%w", err)
}

// AgentShellResponseTooLong refuses an over-long host response line.
func AgentShellResponseTooLong() string {
	return "agent: 响应行超过上限"
}

// AgentTerminated marks a normal SIGTERM end.
func AgentTerminated() string {
	return "agent: 已终止"
}

// AgentInterrupted marks a Ctrl-C interrupted operation.
func AgentInterrupted() string {
	return "agent: 当前命令已中断"
}

// AgentCommandTooLong is the refusal for a command over the local limit.
func AgentCommandTooLong() string {
	return "agent: 命令过长，超过 60 KiB 上限，请拆分后再执行"
}

// AgentCommandTooLongHint is the REPL response text for the same refusal.
func AgentCommandTooLongHint() string {
	return "命令过长，超过 60 KiB 上限，请拆分后再执行"
}

// AgentSessionClosed is the fallback for an unrecognized close reason.
func AgentSessionClosed(reason string) string {
	return "agent: 会话已结束：" + reason
}

// agentCloseNotices renders the relay close reasons an operator can act on.
// Anything not listed keeps the relay's own reason text.
var agentCloseNotices = map[string]string{
	"relay-shutdown":        "服务端关闭了本会话（重启或升级），请回控制台重新获取链接。",
	"ttl":                   "会话已到时限，请回控制台重新获取链接。",
	"host-lost":             "用户端已断开，会话结束。",
	"heartbeat-timeout":     "与服务端的连接心跳超时，请检查网络后重新获取链接。",
	"stream-backpressure":   "输出量过大，服务端已结束本次会话。",
	"control-overflow":      "控制消息积压，服务端已结束本次会话。",
	"control-send-overflow": "控制消息积压，服务端已结束本次会话。",
	"read-failed":           "与服务端的连接已断开，请检查网络后重新获取链接。",
	"relay-closed":          "服务端已关闭连接。",
}

// AgentCloseNotice renders a recognized close reason for the agent.
func AgentCloseNotice(reason string) (string, bool) {
	text, ok := agentCloseNotices[reason]
	return text, ok
}

// AgentTokenRejected renders a next-step hint for a refused link.
func AgentTokenRejected(reason string) string {
	switch reason {
	case "token-used":
		return "链接已被使用，请回控制台重新签发。"
	case "token-expired":
		return "链接已过期，请回控制台重新签发。"
	case "token-invalid":
		return "链接无效，请回控制台重新获取。"
	case "session-not-ready":
		return "会话尚未就绪，请稍后重试或回控制台重新获取链接。"
	default:
		return "远程链接被拒绝（" + reason + "），请回控制台重新获取链接。"
	}
}

// REPL response texts (one JSON line each).

// ReplDuplicateRequestID refuses a replayed request id.
func ReplDuplicateRequestID() string { return "请求 ID 已使用，拒绝重复执行" }

// ReplMissingCmd refuses an exec without a command.
func ReplMissingCmd() string { return "缺少 cmd" }

// ReplInterruptedCmd is the reserved response text for an interrupted exec.
func ReplInterruptedCmd() string { return "当前命令已中断" }

// ReplTransferError prefixes a transport failure in an exec response.
func ReplTransferError(err error) string { return "传输错误: " + err.Error() }

// ReplMissingPaths refuses a push/pull without local/remote.
func ReplMissingPaths() string { return "缺少 local/remote" }

// ReplInterruptedTransfer is the response for an interrupted transfer.
func ReplInterruptedTransfer() string { return "当前传输已中断" }

// ReplUnknownOp refuses an unknown JSON op.
func ReplUnknownOp(op string) string { return fmt.Sprintf("未知操作 %q", op) }

// ReplBadJSON rejects an unparsable JSON request line.
func ReplBadJSON(err error) string { return fmt.Sprintf("JSON 请求格式错误: %v", err) }

// ReplTransferUsage is the sugar-command usage line.
func ReplTransferUsage(op string) string {
	return fmt.Sprintf("用法: %s <本地> <远程> [--force]", op)
}

// ReplUnknownCommand rejects an unknown sugar command.
func ReplUnknownCommand(op string) string { return fmt.Sprintf("未知命令: %s", op) }

// CLI copy for cmd/agent.

// AgentUsage is the top-level usage block.
func AgentUsage() string {
	return `用法: agent connect [--fresh] <远程链接>

子命令:
  connect   使用控制台签发的一次性远程链接接入用户机
            --fresh：所有 exec 使用一次性进程，而不是持久 shell（可写在链接前或后）

会话内命令:
  裸行 exec <命令>（单行糖） | push <本地> <远程> [--force] | pull <远程> <本地> [--force] | quit
  --force：目标已存在时允许覆盖（默认拒绝）；JSON 请求用 "force":true
  JSON 行 {"op":"exec","id":1,"cmd":"多行脚本..."} 可承载完整多行命令
`
}

// AgentFlagFreshUsage documents --fresh.
func AgentFlagFreshUsage() string {
	return "所有 exec 使用一次性进程，而不是持久 shell"
}

// AgentMissingLink reports a connect without a remote link.
func AgentMissingLink() string { return "agent: 缺少远程链接" }

// AgentExtraArgs reports a second positional argument to connect.
func AgentExtraArgs() string {
	return "agent: 多余的参数，connect 只接受一个远程链接"
}

// AgentFlagParseFailed reports an unparsable connect flag.
func AgentFlagParseFailed() string {
	return "agent: 参数解析失败，请检查 --fresh 的写法"
}

// AgentUnknownSubcommand reports an unknown subcommand.
func AgentUnknownSubcommand(arg string) string {
	return fmt.Sprintf("agent: 未知子命令 %q", arg)
}
