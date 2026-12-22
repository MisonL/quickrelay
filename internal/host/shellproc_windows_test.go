//go:build windows

package host

import (
	"encoding/base64"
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
	// Fresh mode delivers its framing script through -EncodedCommand and reads
	// the user command from stdin as one base64 line: neither the framing nor
	// the command can ride the command line (CreateProcess caps it at 32767
	// characters), and a command that reads stdin cannot consume the wrapper
	// because the wrapper drained stdin first.
	fresh := freshExecCmd("Get-ChildItem")
	joined := strings.Join(fresh.Args, " ")
	if !strings.Contains(joined, "-NonInteractive") || !strings.Contains(joined, "-EncodedCommand") {
		t.Fatalf("fresh exec is not the -EncodedCommand invocation: %v", fresh.Args)
	}
	if strings.Contains(joined, "Get-ChildItem") {
		t.Fatalf("fresh exec still carries the command on the command line: %v", fresh.Args)
	}
	freshScript := decodePowerShellEncoded(t, fresh.Args[len(fresh.Args)-1])
	for _, want := range []string{"$global:LASTEXITCODE = $null", "exit $__qr_exit", psUTF8OutputStatement, "FromBase64String"} {
		if !strings.Contains(freshScript, want) {
			t.Fatalf("fresh wrapper lacks %q: %s", want, freshScript)
		}
	}
	stdin, ok := fresh.Stdin.(*strings.Reader)
	if !ok {
		t.Fatalf("fresh exec stdin is %T, want the base64 command line", fresh.Stdin)
	}
	data, err := io.ReadAll(stdin)
	if err != nil {
		t.Fatalf("read fresh exec stdin: %v", err)
	}
	if got, want := string(data), base64.StdEncoding.EncodeToString([]byte("Get-ChildItem"))+"\n"; got != want {
		t.Fatalf("fresh exec stdin = %q, want the base64 command line %q", got, want)
	}
}
