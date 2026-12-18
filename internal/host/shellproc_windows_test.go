//go:build windows

package host

import (
	"io"
	"strings"
	"testing"
)

func TestPowerShellExitCodeDualSemantics(t *testing.T) {
	script := wrapShellCommand("Get-ChildItem", "uuid", 7)
	for _, want := range []string{
		"$global:LASTEXITCODE = $null",
		"$__qr_ok = $?",
		"$__qr_native = $LASTEXITCODE",
		"$null -ne $__qr_native",
		"$__qr_ok",
		"[scriptblock]::Create",
		"FromBase64String",
		"Write-Output",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("persistent-shell wrapper lacks %q:\n%s", want, script)
		}
	}
	for i := 0; i < len(script); i++ {
		if script[i] >= 0x80 {
			t.Fatalf("persistent-shell wrapper is not pure ASCII at byte %d: %q", i, script)
		}
	}
	// Fresh mode reads its script from stdin (`-Command -`), so the exit-code
	// framing lives in the child's stdin, not in the command line: a 60 KiB
	// command would not fit the 32767-character CreateProcess limit.
	fresh := freshExecCmd("Get-ChildItem")
	joined := strings.Join(fresh.Args, " ")
	if !strings.Contains(joined, "-NonInteractive") || !strings.Contains(joined, "-Command -") {
		t.Fatalf("fresh exec does not read its script from stdin: %v", fresh.Args)
	}
	if strings.Contains(joined, "Get-ChildItem") {
		t.Fatalf("fresh exec still carries the command on the command line: %v", fresh.Args)
	}
	stdin, ok := fresh.Stdin.(*strings.Reader)
	if !ok {
		t.Fatalf("fresh exec stdin is %T, want the framed script", fresh.Stdin)
	}
	data, err := io.ReadAll(stdin)
	if err != nil {
		t.Fatalf("read fresh exec stdin: %v", err)
	}
	freshScript := string(data)
	if !strings.Contains(freshScript, "$global:LASTEXITCODE = $null") || !strings.Contains(freshScript, "exit $__qr_exit") {
		t.Fatalf("fresh exec script does not apply dual exit semantics: %s", freshScript)
	}
	for _, want := range []string{psUTF8OutputStatement, "FromBase64String"} {
		if !strings.Contains(freshScript, want) {
			t.Fatalf("fresh exec script lacks %q: %s", want, freshScript)
		}
	}
}
