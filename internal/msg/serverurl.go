// Package msg is the single table of user-facing copy (面向用户的文案).
//
// Rules (full inventory and rationale: docs/i18n.md):
//   - Every new user-visible string (host window, agent REPL, console page
//     text produced in Go, startup errors) belongs in this package, in the
//     file matching its surface (serverurl / host / agent / console / server).
//     Call sites must not carry bare user-visible literals.
//   - What is deliberately NOT here and must not be translated: protocol
//     wire values and close reasons, audit fixed texts recorded in
//     audit.jsonl (docs/audit.md quotes them verbatim), error sentinel
//     identities compared by errors.Is, internal log lines, panics, and
//     console page prose that lives in internal/console/templates/*.tmpl.
//   - Chinese copy keeps technical tokens untranslated: URL, flag names,
//     U+%04X, paths, commands, scheme/port values. Only the narrative part
//     is localized.
//   - Second-language extension point: each function below is the lookup
//     seam. Adding a locale means swapping these bodies for a
//     locale -> text map lookup inside this package; no call site outside
//     msg changes.
package msg

import (
	"errors"
	"fmt"
)

// Message text lives inside the accessor bodies on purpose: one file, one
// domain, greppable both in the source and in the produced output.

// ServerURLEmpty reports that no server URL was provided at all.
func ServerURLEmpty() error { return errors.New("服务端地址为空") }

// ServerURLTooLong bounds the raw server URL length.
func ServerURLTooLong(max int) error {
	return fmt.Errorf("服务端地址超过 %d 字节上限", max)
}

// ServerURLWhitespace names the whitespace codepoint that broke the value.
func ServerURLWhitespace(r rune) error {
	return fmt.Errorf("服务端地址包含空白字符（U+%04X）", r)
}

// ServerURLControl names the control character codepoint in the value.
func ServerURLControl(r rune) error {
	return fmt.Errorf("服务端地址包含控制字符（U+%04X）", r)
}

// ServerURLFormatChar names the format character (Cf) codepoint in the value.
func ServerURLFormatChar(r rune) error {
	return fmt.Errorf("服务端地址包含格式字符（U+%04X）", r)
}

// ServerURLBackslash rejects a backslash anywhere in the value.
func ServerURLBackslash() error { return errors.New("服务端地址包含反斜杠") }

// ServerURLUnparseable keeps net/url's failure to a safe category.
func ServerURLUnparseable(category string) error {
	return fmt.Errorf("服务端地址无法解析：%s", category)
}

// ServerURLBadScheme rejects a scheme outside the allow-list. The scheme
// value itself is never echoed (a pasted token could sit in it).
func ServerURLBadScheme(want string) error {
	return fmt.Errorf("服务端地址协议不支持（仅允许 %s）", want)
}

// ServerURLNoHost rejects a value without an authority.
func ServerURLNoHost() error { return errors.New("服务端地址缺少主机名") }

// ServerURLUserinfo rejects embedded credentials.
func ServerURLUserinfo() error {
	return fmt.Errorf("服务端地址不得携带凭据（userinfo）")
}

// ServerURLHostHasAt rejects an @ inside the host component.
func ServerURLHostHasAt() error {
	return fmt.Errorf("服务端地址的主机名不得包含 @")
}

// ServerURLEmptyHostname rejects a host that parses to an empty name.
func ServerURLEmptyHostname() error { return errors.New("服务端地址的主机名为空") }

// ServerURLNonASCIIHost rejects a hostname that no resolver can dial after
// u.String() percent-encodes it.
func ServerURLNonASCIIHost() error {
	return fmt.Errorf("服务端地址的主机名必须是 ASCII（国际化域名请使用 xn-- 开头的 punycode 形式）")
}

// ServerURLDanglingColon rejects a host that ends in ":" with no port.
func ServerURLDanglingColon() error {
	return fmt.Errorf("服务端地址的主机名以冒号结尾且缺少端口")
}

// ServerURLBadPort rejects a port token outside the 1-65535 range.
func ServerURLBadPort(port string) error {
	return fmt.Errorf("服务端地址端口 %q 超出 1-65535", port)
}

// ServerURLQueryEscape rejects a bad percent escape in the raw query.
func ServerURLQueryEscape(err error) error {
	return fmt.Errorf("服务端地址查询串包含无效的百分号转义：%v", err)
}

// URLEscapeCategory is the fixed-category text for a net/url escape failure.
func URLEscapeCategory() string { return "无效的 URL 转义" }

// URLControlCharCategory is the fixed-category text for a control character
// inside the value as parsed by net/url.
func URLControlCharCategory() string { return "URL 中包含无效控制字符" }

// URLPortCategory is the fixed-category text for a bad port token.
func URLPortCategory() string { return "无效的端口" }

// URLSchemeCategory is the fixed-category text for a missing scheme.
func URLSchemeCategory() string { return "缺少协议前缀" }

// URLFirstSegmentCategory is the fixed-category text for a colon in the
// first path segment.
func URLFirstSegmentCategory() string { return "路径首段不能包含冒号" }

// URLHostCharCategory is the fixed-category text for an invalid character
// in the host name.
func URLHostCharCategory() string { return "主机名包含无效字符" }

// URLMalformedCategory is the fallback fixed-category text.
func URLMalformedCategory() string { return "URL 格式错误" }
