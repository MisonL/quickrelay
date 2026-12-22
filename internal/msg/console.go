package msg

import "fmt"

// Console copy produced in Go: audit-table labels, HTTP error bodies and
// page helpers. The console pages themselves live in
// internal/console/templates/*.tmpl (the template layer is the console's
// page-copy table and is not duplicated here).
//
// Deliberately NOT here (fixed wording, see docs/i18n.md): the audit-file
// values quoted in docs/audit.md (传输未完成, 命令被中断, 无法读取文件, …)
// and the "未计算（原因）" display built from them.

// consoleDirLabels translates a file operation/direction code.
var consoleDirLabels = map[string]string{
	"push":     "上传",
	"pull":     "下载",
	"rw":       "读写",
	"remove":   "删除",
	"rmdir":    "删除目录",
	"rename":   "改名",
	"truncate": "截断",
	"symlink":  "符号链接",
	"link":     "硬链接",
}

// ConsoleDirLabel renders the transfer direction or operation for the
// console. Unknown codes stay as they came.
func ConsoleDirLabel(dir string) string {
	if label, ok := consoleDirLabels[dir]; ok {
		return label
	}
	return dir
}

// consoleFileStatusLabels translates a file record status.
var consoleFileStatusLabels = map[string]string{
	"completed": "完成",
	"failed":    "失败",
	"unknown":   "结果未知",
}

// ConsoleFileStatusLabel renders the file-transfer outcome.
func ConsoleFileStatusLabel(status string) string {
	if label, ok := consoleFileStatusLabels[status]; ok {
		return label
	}
	return status
}

// consoleCmdStatusLabels translates a command record status.
var consoleCmdStatusLabels = map[string]string{
	"completed": "完成",
	"running":   "执行中",
	"failed":    "失败",
	"unknown":   "结果未知",
}

// ConsoleCmdStatusLabel renders the command outcome.
func ConsoleCmdStatusLabel(status string) string {
	if label, ok := consoleCmdStatusLabels[status]; ok {
		return label
	}
	return status
}

// consoleReasonLabels translates a wire reason into the console's Chinese
// label. Session close reasons and the relay's own file settlement reasons
// share one table; a filesystem failure reason is not a code and is shown
// as recorded.
var consoleReasonLabels = map[string]string{
	"agent-quit":            "运维端正常结束",
	"agent-lost":            "运维端断开",
	"host-lost":             "用户端断开",
	"ttl":                   "到时限",
	"code-expired":          "配对码过期",
	"relay-shutdown":        "服务端关闭",
	"relay-restart":         "服务端重启结算",
	"heartbeat-timeout":     "心跳超时",
	"stream-backpressure":   "输出限流",
	"control-overflow":      "控制消息积压",
	"control-send-overflow": "控制消息积压",
	"read-failed":           "连接断开",
}

// ConsoleReasonLabel renders a known reason code as "label（code）" so
// operators can still match logs; an unknown reason stays as it came.
func ConsoleReasonLabel(reason string) string {
	if label, ok := consoleReasonLabels[reason]; ok {
		return label + "（" + reason + "）"
	}
	return reason
}

// ConsoleStatePending is the pending session state label.
func ConsoleStatePending() string { return "待接入" }

// ConsoleStateApproved is the approved session state label.
func ConsoleStateApproved() string { return "已批准（等待 Agent）" }

// ConsoleStateActive is the active session state label.
func ConsoleStateActive() string { return "进行中" }

// ConsoleStateClosed is the closed session state label.
func ConsoleStateClosed() string { return "已关闭" }

// ConsoleTTLMinutes renders a whole-minute link TTL.
func ConsoleTTLMinutes(minutes int) string {
	return fmt.Sprintf("有效期最长 %d 分钟", minutes)
}

// ConsoleTTLSeconds renders a whole-second link TTL.
func ConsoleTTLSeconds(seconds int) string {
	return fmt.Sprintf("有效期最长 %d 秒", seconds)
}

// ConsoleTTLDuration renders a non-round link TTL.
func ConsoleTTLDuration(d fmt.Stringer) string {
	return "有效期最长 " + d.String()
}

// ConsoleTTLServerDefault is the TTL note when the server value is not set.
func ConsoleTTLServerDefault() string { return "有效期以服务端配置为准" }

// ConsoleTimeUnparsable marks an audit timestamp that failed to parse.
func ConsoleTimeUnparsable(raw string) string { return raw + "（无法解析）" }

// ConsoleChecksumFile is the download page label for SHA256SUMS.
func ConsoleChecksumFile() string { return "校验文件" }

// ConsolePlatformOther is the download page label for unknown platforms.
func ConsolePlatformOther() string { return "其他" }

// ConsoleDownloadsDisabled is the download page note without a directory.
func ConsoleDownloadsDisabled() string {
	return "未配置客户端下载目录，本页面不提供下载。"
}

// ConsoleTimeout is the TimeoutHandler body for a slow console request.
func ConsoleTimeout() string { return "请求超时，请重试" }

// ConsoleErrBodyTooLarge answers a form body over the size cap.
func ConsoleErrBodyTooLarge() string { return "请求体超过上限" }

// ConsoleErrFormBad answers an unparsable form body.
func ConsoleErrFormBad() string { return "请求格式错误" }

// ConsoleErrUnauthenticated answers a state-changing request without a cookie.
func ConsoleErrUnauthenticated() string { return "未登录" }

// ConsoleErrCrossSite answers a POST without a same-origin Origin header.
func ConsoleErrCrossSite() string { return "跨站请求被拒绝" }

// ConsoleErrThrottled answers a rate-limited login attempt.
func ConsoleErrThrottled() string { return "尝试过于频繁，请稍后再试" }

// ConsoleErrLoginBusy answers a login when the verification budget is full.
func ConsoleErrLoginBusy() string { return "登录尝试并发过多，请稍后再试" }

// ConsoleErrWrongPassword is the login page error for a bad password.
func ConsoleErrWrongPassword() string { return "口令错误" }

// ConsoleErrMissingApproveFields answers an approve form missing inputs.
func ConsoleErrMissingApproveFields() string { return "缺少 session_id 或配对码" }

// ConsoleErrSessionNotFound answers an unknown session id.
func ConsoleErrSessionNotFound() string { return "会话不存在" }

// ConsoleErrCodeMismatch is the approve page error for a wrong code.
func ConsoleErrCodeMismatch() string { return "配对码错误，请与用户核对后重试" }

// ConsoleErrCodeExpired is the approve page error for an expired code.
func ConsoleErrCodeExpired() string {
	return "配对码已过期，请让用户重新启动客户端获取新码"
}

// ConsoleErrInvalidState is the approve page error for a non-pending session.
func ConsoleErrInvalidState() string {
	return "该会话已批准或已关闭，请刷新列表后重试；如需新建会话，请让用户重新运行 host。"
}

// ConsoleErrApproveFailed answers an unexpected approve failure.
func ConsoleErrApproveFailed() string { return "批准失败" }

// ConsoleErrMissingSessionID answers a reissue form without session_id.
func ConsoleErrMissingSessionID() string { return "缺少 session_id" }

// ConsoleErrReissueState explains which sessions can be reissued.
func ConsoleErrReissueState() string {
	return "只有待接入（已批准、尚未接入）的会话可以重签链接；进行中或已结束的会话不能重签。"
}

// ConsoleErrReissueFailed answers an unexpected reissue failure.
func ConsoleErrReissueFailed() string { return "重签失败" }

// ConsoleOpenAuditFailed wraps a failed audit-log open at startup.
func ConsoleOpenAuditFailed(err error) error {
	return fmt.Errorf("console: 打开审计日志失败：%w", err)
}

// ConsoleReadAuditFailed wraps a failed audit-log read at startup.
func ConsoleReadAuditFailed(err error) error {
	return fmt.Errorf("console: 读取审计日志失败：%w", err)
}
