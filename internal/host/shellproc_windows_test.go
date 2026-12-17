//go:build windows

package host

import (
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
		"Write-Output",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("persistent-shell wrapper lacks %q:\n%s", want, script)
		}
	}
	fresh := freshExecCmd("Get-ChildItem")
	joined := strings.Join(fresh.Args, " ")
	if !strings.Contains(joined, "$global:LASTEXITCODE = $null") || !strings.Contains(joined, "exit $__qr_exit") {
		t.Fatalf("fresh exec does not apply dual exit semantics: %v", fresh.Args)
	}
	for _, want := range []string{"-NonInteractive", psUTF8OutputStatement} {
		if !strings.Contains(joined, want) {
			t.Fatalf("fresh exec lacks %q: %v", want, fresh.Args)
		}
	}
}
