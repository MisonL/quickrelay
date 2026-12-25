package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/MisonL/quickrelay/internal/proto"
)

// lockedBuffer is a bytes.Buffer that a background reader can write while the
// test reads it. bytes.Buffer itself is not safe for concurrent use: the race
// detector flags a String call against a concurrent ReadFrom.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestPowerShellExitSemantics runs the generated wrappers against a real
// PowerShell when one is installed (pwsh 7 on macOS/Linux). It is skipped
// where no PowerShell exists; Windows CI runs the equivalent through
// powershell.exe.
func TestPowerShellExitSemantics(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}
	missing := t.TempDir() + "/definitely-missing"
	_, bashErr := exec.LookPath("bash")

	type psCase struct {
		name    string
		prefix  string
		command string
		want    int
	}
	cases := []psCase{
		{
			name:    "clean command exits zero",
			command: "Write-Output fine",
			want:    0,
		},
		{
			name:    "cmdlet failure followed by success is non-zero",
			command: fmt.Sprintf("Get-Item %s; Write-Output ok", psSingleQuote(missing)),
			want:    1,
		},
		{
			name:    "old errors do not leak into a clean command",
			prefix:  fmt.Sprintf("Get-Item %s -ErrorAction SilentlyContinue\n", psSingleQuote(missing)),
			command: "Write-Output clean",
			want:    0,
		},
	}
	if bashErr == nil {
		cases = append(cases,
			psCase{
				name:    "cmdlet failure before native success stays non-zero",
				command: fmt.Sprintf("Get-Item %s; bash -c 'exit 0'", psSingleQuote(missing)),
				want:    1,
			},
			psCase{
				name:    "native success before cmdlet failure stays non-zero",
				command: fmt.Sprintf("bash -c 'exit 0'; Get-Item %s", psSingleQuote(missing)),
				want:    1,
			},
			psCase{
				name:    "native non-zero exit passes through",
				command: "bash -c 'exit 3'; Write-Output done",
				want:    3,
			},
		)
	}

	for i, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			sentinel := fmt.Sprintf("__QRT_%d__", i)
			script := tc.prefix + psWrapCommand(tc.command, sentinel)
			// Each case starts a fresh pwsh, so the budget has to cover cold
			// start (observed 2.4-9.1s under load) as well as the command.
			// runFreshBounded keeps that budget and adds the tree kill and the
			// bounded pipe drain, so a child that never exits cannot hold Wait
			// open past the grace.
			out, _, err := runFreshBounded(t,
				exec.Command(pwsh, "-NoLogo", "-NoProfile", "-Command", script),
				script, true, 60*time.Second)
			if err != nil {
				t.Fatalf("pwsh failed: %v\n%s", err, out)
			}
			exit, ok := sentinelExit(out, sentinel)
			if !ok {
				t.Fatalf("no sentinel in output:\n%s", out)
			}
			if exit != tc.want {
				t.Fatalf("exit = %d, want %d\n%s", exit, tc.want, out)
			}
		})
	}
}

// psSingleQuote renders a value as a PowerShell single-quoted string literal.
// A single quote inside the value is escaped by doubling it; without this a
// temp path containing an apostrophe (TMPDIR) would terminate the literal and
// turn the whole statement into a parse error.
func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func sentinelExit(out, sentinel string) (int, bool) {
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimRight(lines[i], "\r")
		if !strings.HasPrefix(line, sentinel) {
			continue
		}
		exit, err := strconv.Atoi(strings.TrimPrefix(line, sentinel))
		if err != nil {
			return 0, false
		}
		return exit, true
	}
	return 0, false
}

// TestPowerShellCommandArgs pins the powershell.exe invocation shared by both
// modes. -NonInteractive keeps Windows PowerShell 5.1's piped stdin reader
// from adding $Error records; command text no longer depends on stdin decoding
// because psWrapCommand sends it as ASCII base64. This check runs where the
// Windows tests do not (CI is Linux).
func TestPowerShellCommandArgs(t *testing.T) {
	cmd := psCommand("-")
	if cmd.Args[0] != "powershell.exe" {
		t.Fatalf("psCommand executable = %q, want powershell.exe", cmd.Args[0])
	}
	for _, want := range []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command"} {
		found := false
		for _, arg := range cmd.Args[1:] {
			if arg == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("psCommand args %v lack %q", cmd.Args, want)
		}
	}
	if got := cmd.Args[len(cmd.Args)-1]; got != "-" {
		t.Fatalf("persistent psCommand script = %q, want -", got)
	}
	// The fresh invocation carries its framing in -EncodedCommand and the
	// command over stdin (one base64 line); the decoded wrapper must switch
	// the output encoding first.
	fresh := psFreshCommand("powershell.exe", "echo hi")
	if len(fresh.Args) < 4 || fresh.Args[len(fresh.Args)-2] != "-EncodedCommand" {
		t.Fatalf("fresh psCommand args = %v, want a trailing -EncodedCommand pair", fresh.Args)
	}
	if got := fresh.Args[len(fresh.Args)-4 : len(fresh.Args)-2]; len(got) != 2 || got[0] != "-OutputFormat" || got[1] != "Text" {
		t.Fatalf("fresh psCommand args = %v, want -OutputFormat Text before -EncodedCommand", fresh.Args)
	}
	if got := decodePowerShellEncoded(t, fresh.Args[len(fresh.Args)-1]); got != psFreshWrapper {
		t.Fatalf("fresh -EncodedCommand script = %q, want the fresh wrapper", got)
	}
	if fresh.Stdin == nil {
		t.Fatal("fresh psCommand has no stdin")
	}
	scriptBytes, err := io.ReadAll(fresh.Stdin)
	if err != nil {
		t.Fatalf("read fresh stdin: %v", err)
	}
	if got, want := string(scriptBytes), base64.StdEncoding.EncodeToString([]byte("echo hi"))+"\n"; got != want {
		t.Fatalf("fresh stdin = %q, want the base64 command line %q", got, want)
	}
	const wantUTF8 = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
	if !strings.HasPrefix(psFreshWrapper, wantUTF8+"\n") {
		t.Fatalf("fresh wrapper does not switch output encoding first:\n%s", psFreshWrapper)
	}
}

// decodePowerShellEncoded decodes the base64 UTF-16LE payload of an
// -EncodedCommand argument.
func decodePowerShellEncoded(t *testing.T, encoded string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode -EncodedCommand: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("-EncodedCommand payload has odd length %d, want UTF-16LE", len(raw))
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	return string(utf16.Decode(units))
}

// TestPowerShellScriptsSwitchConsoleToUTF8 checks the generated scripts carry
// the encoding switches on every platform, including CI where no PowerShell
// is installed to run them. The expected statement is spelled out as a literal
// here rather than compared against the production constant: comparing two
// production values proves nothing, and mutating the constant (UTF8 to ASCII,
// say) left the old check green.
func TestPowerShellScriptsSwitchConsoleToUTF8(t *testing.T) {
	const wantUTF8 = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
	if psUTF8ConsolePreamble != wantUTF8+"\n" {
		t.Fatalf("persistent preamble = %q, want %q", psUTF8ConsolePreamble, wantUTF8+"\n")
	}
	if strings.Count(psUTF8ConsolePreamble, "\n") != 1 {
		t.Fatalf("persistent preamble is not a single stdin line: %q", psUTF8ConsolePreamble)
	}
	// Windows PowerShell 5.1 creates its `-Command -` stdin reader with the
	// console code page at process start; switching [Console]::InputEncoding
	// afterwards does not change that reader and mutates the shared console
	// code page, so the preamble must not touch the input encoding.
	if strings.Contains(strings.ToLower(psUTF8ConsolePreamble), "inputencoding") {
		t.Fatalf("persistent preamble must not switch the console input encoding: %q", psUTF8ConsolePreamble)
	}
	fresh := psFreshWrapper
	if !strings.HasPrefix(fresh, wantUTF8+"\n") {
		t.Fatalf("fresh wrapper does not switch output encoding first:\n%s", fresh)
	}
	if strings.Count(fresh, wantUTF8) != 1 {
		t.Fatalf("fresh wrapper carries the encoding switch %d times, want exactly 1:\n%s", strings.Count(fresh, wantUTF8), fresh)
	}
	// The switch must run before the error set is reset, so a failure to
	// switch encoding can never count as a command error.
	if strings.Index(fresh, wantUTF8) > strings.Index(fresh, "$Error.Clear()") {
		t.Fatalf("fresh wrapper switches encoding after the error-set reset:\n%s", fresh)
	}
	if !strings.Contains(fresh, "$global:LASTEXITCODE = $null") || !strings.HasSuffix(fresh, "exit $__qr_exit\n") {
		t.Fatalf("fresh wrapper lost its exit semantics:\n%s", fresh)
	}
	// The wrapper must drain stdin before the command runs: that is what
	// keeps a stdin-reading command from consuming the framing.
	readAt := strings.Index(fresh, "[Console]::In.ReadToEnd()")
	if readAt < 0 || readAt > strings.Index(fresh, "$Error.Clear()") {
		t.Fatalf("fresh wrapper does not read stdin to EOF before running the command:\n%s", fresh)
	}
}

// TestPowerShellWrapCommandIsASCII checks that a persistent-shell command
// travels as one pure ASCII base64 line wrapped in a script block, so the
// console code page cannot corrupt it and multi-line commands stay intact.
func TestPowerShellWrapCommandIsASCII(t *testing.T) {
	command := "if ($true) {\nWrite-Output \"你好\"\n}"
	sentinel := "__QR_testuuid_1__"
	script := psWrapCommand(command, sentinel)
	for i := 0; i < len(script); i++ {
		if script[i] >= 0x80 {
			t.Fatalf("wrapped command is not pure ASCII at byte %d: %q", i, script)
		}
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(command))
	if !strings.Contains(script, encoded) {
		t.Fatalf("wrapped command does not carry the base64 payload:\n%s", script)
	}
	if strings.Contains(script, "你好") || strings.Contains(script, "if ($true)") {
		t.Fatalf("wrapped command carries the raw command text:\n%s", script)
	}
	lines := strings.Split(strings.TrimSuffix(script, "\n"), "\n")
	if len(lines) != 17 {
		t.Fatalf("wrapped command has %d lines, want 17 single-line statements:\n%s", len(lines), script)
	}
	// The failure test must not go back to a rolling-buffer count delta: past
	// 256 recorded errors $Error.Count stops growing, so a delta is always 0.
	if strings.Contains(script, "$__qr_error_base") {
		t.Fatalf("wrapped command measures errors with a count delta:\n%s", script)
	}
	for _, want := range []string{
		"$global:LASTEXITCODE = $null",
		"$Error.Clear()",
		"try { $__qr_in = [Console]::In; [Console]::SetIn([System.IO.TextReader]::Null); try { $__qr_sb = [scriptblock]::Create([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('" + encoded + "'))); . $__qr_sb } finally { [Console]::SetIn($__qr_in) } } catch { Write-Error -ErrorRecord $_ }",
		"$__qr_ok = $?",
		// The persistent wrapper counts the real errors where the cmdlet
		// reports them too: -ErrorVariable collects them for the whole
		// command, independent of the rolling $Error buffer (H9 复评 I2).
		"$global:__qr_caught = @()",
		// $PSDefaultParameterValues is user-owned, so the capture only sets
		// the default while it is a dictionary and restores it the same way
		// (K2).
		"$global:__qr_errvar_set = $PSDefaultParameterValues -is [System.Collections.IDictionary]",
		"if ($global:__qr_errvar_set) { $PSDefaultParameterValues['*:ErrorVariable'] = '+global:__qr_caught' }",
		// The count walks the collected records without copying them and
		// drops the list at command end (K1).
		"$global:__qr_real_errors = 0",
		"foreach ($__qr_e in $global:__qr_caught) { if (($__qr_e -is [System.Management.Automation.ErrorRecord] -and $__qr_e.FullyQualifiedErrorId -notlike 'NativeCommandError*') -or ($__qr_e -is [System.Management.Automation.ActionPreferenceStopException])) { $global:__qr_real_errors++ } }",
		"$global:__qr_caught = $null",
		"$__qr_native = $LASTEXITCODE",
		// The native command's own stderr diagnostics must not count as
		// PowerShell errors: they are not failures (G6).
		"$__qr_errs = @($Error | Where-Object { $_.FullyQualifiedErrorId -notlike 'NativeCommandError*' }).Count",
		// The real errors are also counted where they happen, so the
		// rolling $Error buffer cannot hide them (H6).
		"if ($null -ne $global:__qr_real_errors -and $global:__qr_real_errors -gt $__qr_errs) { $__qr_errs = $global:__qr_real_errors }",
		"Write-Output (\"`n\" + \"" + sentinel + "\" + $__qr_exit)",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("wrapped command lacks %q:\n%s", want, script)
		}
	}
}

// TestPowerShellFreshScriptUTF8 runs the fresh wrapper against pwsh 7 where it
// is installed. pwsh 7 is UTF-8 by default, so this proves the added switch
// does not disturb output or exit codes; the Windows PowerShell 5.1 code page
// failure itself is covered on a Windows machine.
func TestPowerShellFreshScriptUTF8(t *testing.T) {
	// A multi-line command must reach PowerShell as one encoded statement:
	// the wrapper script is fixed and the command travels as base64 on stdin,
	// so neither the -EncodedCommand argument nor stdin carries raw text that
	// a line-oriented reader could split.
	fresh := psFreshCommand("powershell.exe", "if ($true) {\nWrite-Output ml\n}")
	wrapper := decodePowerShellEncoded(t, fresh.Args[len(fresh.Args)-1])
	if strings.Contains(wrapper, "if ($true) {") {
		t.Fatalf("fresh wrapper embeds the raw command text:\n%s", wrapper)
	}
	stdinBytes, err := io.ReadAll(fresh.Stdin)
	if err != nil {
		t.Fatalf("read fresh stdin: %v", err)
	}
	if strings.Contains(string(stdinBytes), "if ($true) {") || strings.Count(string(stdinBytes), "\n") != 1 {
		t.Fatalf("fresh stdin is not one base64 line: %q", stdinBytes)
	}
	for i, line := range strings.Split(strings.TrimSuffix(wrapper, "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			t.Fatalf("fresh wrapper line %d is empty:\n%s", i+1, wrapper)
		}
	}

	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; fresh PowerShell encoding is covered on Windows")
	}
	out, exit := freshCommandOutput(t, pwsh, `Write-Output "你好"`)
	if exit != 0 {
		t.Fatalf("exit = %d, want 0\n%s", exit, out)
	}
	if !strings.Contains(out, "你好") {
		t.Fatalf("output lost Chinese text:\n%s", out)
	}
}

// TestPowerShellPersistentProtocolUTF8 runs the persistent-shell protocol (one
// UTF-8 preamble, then wrapped commands over `-Command -` stdin) against pwsh
// 7. It covers the protocol, the preamble's effect on $Error, and the exit
// rules; pwsh 7 has no cmd.exe and no GBK code page, so native-command and
// code page behavior is covered on Windows.
func TestPowerShellPersistentProtocolUTF8(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; the persistent PowerShell shell is covered on Windows")
	}
	cmd := exec.Command(pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-")
	// pwsh on Unix drives Console.ReadLine through terminfo and writes DECCKM
	// keypad sequences into a piped stdout. Windows PowerShell does not, so
	// this is test-runner noise, not protocol output.
	cmd.Env = append(os.Environ(), "TERM=dumb")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("pwsh stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("pwsh stdout: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start pwsh: %v", err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	if _, err := io.WriteString(stdin, psUTF8ConsolePreamble); err != nil {
		t.Fatalf("write utf8 preamble: %v", err)
	}
	sh := &persistentShell{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout)}
	sess := &pwshSession{sh: sh}

	// Wait for pwsh to finish its cold start before timing individual
	// commands: a fresh pwsh took 2.4-9.1s to start under load, which would
	// otherwise eat most of a per-command budget and make the first subtest
	// flaky. Once the warmup replies, the process is warm and every command
	// gets a short budget.
	ready := sess.run(t, "pwsh-test", 1, "echo ready", 60*time.Second, "pwsh startup")
	if ready.exit != 0 || !strings.Contains(ready.output, "ready") {
		t.Fatalf("pwsh warmup: exit %d output %q", ready.exit, ready.output)
	}

	type psStdinCase struct {
		name     string
		command  string
		wantOut  string
		wantExit int
	}
	cases := []psStdinCase{
		{name: "clean command exits zero", command: "echo hello", wantOut: "hello", wantExit: 0},
		{name: "chinese cmdlet output", command: `Write-Output "你好"`, wantOut: "你好", wantExit: 0},
		{name: "write-error exits one", command: `Write-Error "boom"`, wantExit: 1},
		{name: "cmdlet failure followed by success exits one", command: "Get-Item /definitely-missing-xyz; Write-Output ok", wantOut: "ok", wantExit: 1},
		{name: "multiline block runs", command: "if ($true) {\nWrite-Output ml\n}", wantOut: "ml", wantExit: 0},
		{name: "here-string runs", command: "$s = @'\nline one\n中文行\n'@\nWrite-Output $s", wantOut: "中文行", wantExit: 0},
		{name: "variable set persists", command: "$QR_PWSH_VAR = 42", wantExit: 0},
		{name: "variable read in next command", command: `Write-Output "var=$QR_PWSH_VAR"`, wantOut: "var=42", wantExit: 0},
		{name: "function persists across commands", command: `function Get-QrGreeting { param($n) "hi $n" }`, wantExit: 0},
		{name: "function call in next command", command: "Get-QrGreeting 世界", wantOut: "hi 世界", wantExit: 0},
		{name: "syntax error exits one", command: "if (", wantExit: 1},
		{name: "shell survives syntax error", command: "echo recovered", wantOut: "recovered", wantExit: 0},
		{name: "throw exits one", command: `throw "boom"`, wantExit: 1},
		{name: "shell survives throw", command: "echo alive", wantOut: "alive", wantExit: 0},
		// A command that reads stdin must not consume the wrapper's own
		// following lines (epilogue plus sentinel): the command block runs with
		// [Console]::In swapped to the null reader, like the POSIX wrapper's
		// `</dev/null`.
		{name: "clean command reading stdin still reports sentinel", command: "[Console]::In.ReadToEnd() | Out-Null; Write-Output hi", wantOut: "hi", wantExit: 0},
		{name: "command reading stdin sees EOF", command: `$x = [Console]::In.ReadToEnd(); Write-Output ("len=" + $x.Length)`, wantOut: "len=0", wantExit: 0},
		{name: "failing command reading stdin exits one", command: "Write-Error boom; [Console]::In.ReadToEnd() | Out-Null", wantExit: 1},
		{name: "shell still usable after a stdin read", command: "echo after-stdin", wantOut: "after-stdin", wantExit: 0},
	}
	if _, bashErr := exec.LookPath("bash"); bashErr == nil {
		cases = append(cases,
			psStdinCase{name: "native non-zero exit passes through", command: "bash -c 'exit 7'", wantExit: 7},
			psStdinCase{name: "native zero exit", command: "bash -c 'exit 0'", wantExit: 0},
			psStdinCase{name: "native failure followed by success keeps native exit", command: "bash -c 'exit 3'; Write-Output ok", wantOut: "ok", wantExit: 3},
		)
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := sess.run(t, "pwsh-test", uint64(i+2), tc.command, 10*time.Second, "command")
			if res.exit != tc.wantExit {
				t.Fatalf("exit = %d, want %d (output %q)", res.exit, tc.wantExit, res.output)
			}
			if tc.wantOut != "" && !strings.Contains(res.output, tc.wantOut) {
				t.Fatalf("output %q lacks %q", res.output, tc.wantOut)
			}
		})
	}
}

// pwshSession is one persistent PowerShell shell shared by the subtests of the
// cross-platform protocol test. A timed-out command leaves its reader
// goroutine blocked on sh.stdout, so the session remembers that timeout as
// unusable and later subtests skip instead of starting a second reader on the
// same bufio.Reader (which would be a data race and could steal their output).
type pwshSession struct {
	sh       *persistentShell
	unusable bool
	reason   string
}

// run drives one persistent PowerShell command with the same psWrapCommand
// framing the Windows persistent shell uses (the POSIX wrapShellCommand in
// shell_test.go is a different shell protocol). stage names the wait in
// timeout failures so a slow pwsh cold start can be told apart from a hung
// command.
func (s *pwshSession) run(t *testing.T, uuid string, seq uint64, command string, timeout time.Duration, stage string) shellResult {
	t.Helper()
	if s.unusable {
		t.Skipf("shell unusable after timeout: %s", s.reason)
	}
	sh := s.sh
	sentinel := sentinelPrefix + uuid + "_" + strconv.FormatUint(seq, 10) + "__"
	if _, err := io.WriteString(sh.stdin, psWrapCommand(command, sentinel)+"\n"); err != nil {
		t.Fatalf("write command: %v", err)
	}
	type lineResult struct {
		output string
		exit   int
		err    error
	}
	var mu sync.Mutex
	var partial strings.Builder
	done := make(chan lineResult, 1)
	go func() {
		for {
			line, err := sh.stdout.ReadString('\n')
			if line != "" {
				if gotSeq, exit, ok := parseSentinelLine(line, uuid); ok && gotSeq == seq {
					mu.Lock()
					out := partial.String()
					mu.Unlock()
					done <- lineResult{output: out, exit: exit}
					return
				}
				mu.Lock()
				partial.WriteString(line)
				mu.Unlock()
			}
			if err != nil {
				mu.Lock()
				out := partial.String()
				mu.Unlock()
				done <- lineResult{output: out, err: err}
				return
			}
		}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("read pwsh output: %v (output %q)", res.err, res.output)
		}
		return shellResult{output: res.output, exit: res.exit}
	case <-time.After(timeout):
		// Mark the session unusable before doing anything else: the reader
		// goroutine is still blocked in sh.stdout.ReadString, and a later
		// subtest must not start a second reader on the same bufio.Reader.
		s.unusable = true
		s.reason = fmt.Sprintf("%s: %q timed out after %s", stage, command, timeout)
		// Kill the shell and give the blocked reader a bounded window to
		// observe EOF and return. If something else still holds the stdout
		// pipe open (e.g. a child process), the session stays unusable so
		// nobody else reads sh.stdout concurrently.
		_ = sh.cmd.Process.Kill()
		mu.Lock()
		out := partial.String()
		mu.Unlock()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		t.Fatalf("timed out after %s during %s waiting for sentinel of command %q (partial output %q); shell marked unusable for later subtests", timeout, stage, command, out)
	}
	return shellResult{}
}

// TestPowerShellErrorBufferFullStillFails runs the persistent wrapper against
// a real PowerShell after $Error's 256-entry rolling buffer is full. The old
// rule compared $Error.Count with a baseline captured before the command; once
// the buffer is saturated both are 256, the delta is 0, and a failing cmdlet
// was reported as exit 0.
func TestPowerShellErrorBufferFullStillFails(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; the rolling $Error buffer is covered on Windows too")
	}
	cmd := exec.Command(pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-")
	cmd.Env = append(os.Environ(), "TERM=dumb")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("pwsh stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("pwsh stdout: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start pwsh: %v", err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	if _, err := io.WriteString(stdin, psUTF8ConsolePreamble); err != nil {
		t.Fatalf("write preamble: %v", err)
	}
	sess := &pwshSession{sh: &persistentShell{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout)}}

	// Saturate the 256-entry rolling buffer; the fill command itself is
	// expected to report failures (exit 1), only the state it leaves matters.
	sess.run(t, "ps-full", 1, `1..300 | ForEach-Object { Get-Item ("/definitely-missing-" + $_) -ErrorAction SilentlyContinue }`, 60*time.Second, "fill")

	failing := sess.run(t, "ps-full", 2, `Get-Item "/definitely-missing-full" -ErrorAction SilentlyContinue`, 10*time.Second, "failing cmdlet after full buffer")
	if failing.exit != 1 {
		t.Fatalf("failing cmdlet after the $Error buffer filled: exit = %d, want 1 (output %q)", failing.exit, failing.output)
	}
	// An error followed by a successful statement must also stay non-zero: the
	// final statement's $? alone is true and only the error record proves it
	// failed.
	errorThenOK := sess.run(t, "ps-full", 3, `Get-Item "/definitely-missing-full2" -ErrorAction SilentlyContinue; Write-Output ok`, 10*time.Second, "error then success after full buffer")
	if errorThenOK.exit != 1 {
		t.Fatalf("error followed by success after the $Error buffer filled: exit = %d, want 1 (output %q)", errorThenOK.exit, errorThenOK.output)
	}
	clean := sess.run(t, "ps-full", 4, `Write-Output clean`, 10*time.Second, "clean command after full buffer")
	if clean.exit != 0 {
		t.Fatalf("clean command after the $Error buffer filled: exit = %d, want 0 (output %q)", clean.exit, clean.output)
	}
}

// freshCommandTimeout is the wall-clock budget for one one-shot (fresh) command
// run through the helpers below: a command that stays alive without exiting is
// killed with its process tree at this bound and the test fails with the
// streams it did produce, instead of blocking the package until go test's
// global timeout (10m by default; the CI jobs allow 20m).
//
// Budget from measurements on the development machine (macOS amd64, 16
// threads, pwsh 7.5.4, go test -race, every fresh case shape run through
// psFreshCommand so the -EncodedCommand wrapper and its stdin route are
// included; the box carried loadavg 210-700 from other work through every pass,
// so these are pessimistic rather than quiet-machine numbers):
//
//	ambient pass:  trivial command 1.78-9.57s, slowest non-flood case 11.30s
//	               (Chinese here-string), 60 KiB near-cap 5.13s, the
//	               5000-error case 16.36-16.99s;
//	loaded pass:   with 12 CPU spinners started and verified alive, cold
//	               start 8.11-16.75s, near-cap 60 KiB 15.00s, the
//	               5000-error case 30.87s.
//
// 180s is 10.7x the slowest ordinary case measured (180/16.75) and 5.8x the
// slowest case in the suite (180/30.87) - the same margin
// persistentSequenceTimeout keeps. It also stays above the 120s wall-clock
// bound TestPowerShellFreshErrorCollectionIsBounded already documents for its
// 5000-error case, so a slow but finished run still reports that test's own
// message instead of a helper timeout. The Windows-only fresh cases
// (powershell.exe 5.1) take this budget unmeasured: no Windows host was
// available for this change, and the Windows CI job is the check.
const freshCommandTimeout = 180 * time.Second

// runFreshBounded runs a one-shot command the product's fresh builders produce
// (psFreshCommand, or freshExecCmd on Windows) and returns what it wrote.
//
// The bound needs a command created with a context: exec.Cmd calls Cancel and
// applies WaitDelay only then, and Start refuses a non-nil Cancel on a
// context-less command ("exec: command with a non-nil Cancel was not created
// with CommandContext", Go 1.27.5 os/exec). Both builders use exec.Command, so
// freshCommandContext rebuilds it under the deadline instead of running it in
// place; that also puts the child in its own process group on POSIX (product
// shellproc_posix.go already does this for the real exec path), so the timeout
// can kill the tree rather than only the shell.
//
// combine merges stderr into one stream the way exec.Cmd.CombinedOutput does
// (a single pipe, order preserved). label names the command in the timeout
// message: the fresh invocation carries the user command base64-encoded on
// stdin, so the argument vector alone does not say what hung.
//
// A timeout fails the test rather than returning a status for the caller to
// interpret: a killed child has no exit code the assertions mean, and returning
// one would let a case that expects a failure go green on a hang.
//
// Two layers of loudness, and only the first is guaranteed:
//   - the deadline while the child is still alive always reaches t.Fatalf above,
//     whatever the case asserts;
//   - a child that exits but leaves a grandchild holding the pipes does not
//     hang - Go closes the pipes at commandCancelGrace and returns
//     exec.ErrWaitDelay in place of the success it would have reported (the
//     real status survives as *exec.ExitError when the child failed: os/exec
//     substitutes ErrWaitDelay only when err == nil, Go 1.27.5). exitCode in
//     sshd.go turns any non-ExitError into 1, so a case expecting anything
//     other than 1 is caught by its exit-code assertion. A case that already
//     expects 1 is not caught there - 1 from a hang-recovery error reads the
//     same as 1 from the command failing (the Windows fresh cases such as
//     TestWindowsPowerShellRealErrorSurvivesNativeStderrFlood are the ones in
//     that position) - and only its stdout/stderr content assertions stand
//     guard, which is what keeps those cases honest rather than their exit code.
func runFreshBounded(t *testing.T, cmd *exec.Cmd, label string, combine bool, timeout time.Duration) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	bounded, err := freshCommandContext(ctx, cmd)
	if err != nil {
		t.Fatalf("bound fresh command %q: %v", truncForLog(label), err)
	}
	// lockedBuffer rather than bytes.Buffer: when the deadline fires the failure
	// message reads the buffers while the pipe-copy goroutines may still be
	// draining them, which the race detector flags on bytes.Buffer.
	var outBuf, errBuf lockedBuffer
	if combine {
		bounded.Stdout = &outBuf
		bounded.Stderr = &outBuf
	} else {
		bounded.Stdout = &outBuf
		bounded.Stderr = &errBuf
	}
	err = bounded.Run()
	out, errOut := outBuf.String(), errBuf.String()
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("fresh command did not exit within %s (process tree killed; wait error: %v)\n%s",
			timeout, err, freshTimeoutDetail(label, out, errOut))
	}
	if combine {
		return out, "", err
	}
	return out, errOut, err
}

// freshCommandContext rebuilds a builder-produced command under ctx. The
// builders set the child through the fields copied here, so anything else they
// start setting is refused instead of being silently dropped - a fresh command
// that quietly lost a descriptor would take a different path than the product's.
func freshCommandContext(ctx context.Context, cmd *exec.Cmd) (*exec.Cmd, error) {
	if cmd == nil {
		return nil, errors.New("the builder returned no command")
	}
	if cmd.Err != nil {
		return nil, fmt.Errorf("builder command %q: %w", cmd.Path, cmd.Err)
	}
	if cmd.Dir != "" || len(cmd.ExtraFiles) > 0 || cmd.Stdout != nil || cmd.Stderr != nil ||
		cmd.Cancel != nil || cmd.WaitDelay != 0 || cmd.Process != nil || cmd.ProcessState != nil {
		return nil, fmt.Errorf("builder command %q sets a field (Dir %q, %d ExtraFiles, Stdout/Stderr/Cancel/WaitDelay set, or already started) that freshCommandContext does not copy", cmd.Path, cmd.Dir, len(cmd.ExtraFiles))
	}
	bounded := exec.CommandContext(ctx, cmd.Path)
	// Copy the argument vector verbatim: the child's argv[0] is what the builder
	// put there, which is not always the resolved Path.
	bounded.Args = append([]string(nil), cmd.Args...)
	bounded.Env = cmd.Env
	bounded.Stdin = cmd.Stdin
	bounded.SysProcAttr = cmd.SysProcAttr
	if bounded.SysProcAttr == nil {
		// Setpgid so the timeout's group kill reaches grandchildren; on
		// Windows the field is empty and taskkill /T does the tree kill.
		bounded.SysProcAttr = commandSetpgidAttr()
	}
	bounded.Cancel = func() error { return killCommandTree(bounded) }
	bounded.WaitDelay = commandCancelGrace
	return bounded, nil
}

// freshTimeoutDetail describes a fresh command that outlived its budget: the
// command as sent, and the tail of each stream it did write.
func freshTimeoutDetail(label, stdout, stderr string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "command: %s\n", truncForLog(label))
	fmt.Fprintf(&b, "stdout tail (last %d lines, at most %d bytes):\n%s\n",
		commandTailLines, commandTailBytes,
		tailForLog(stdout, commandTailLines, commandTailBytes))
	fmt.Fprintf(&b, "stderr tail (last %d lines, at most %d bytes):\n%s",
		commandTailLines, commandTailBytes,
		tailForLog(stderr, commandTailLines, commandTailBytes))
	return b.String()
}

// runFreshCapture runs one fresh-mode command with stdout and stderr kept
// apart, the way the host's exec path relays them. It is bounded by
// freshCommandTimeout; see runFreshBounded.
func runFreshCapture(t *testing.T, exe, command string) (stdout, stderr string, exit int) {
	t.Helper()
	return runFreshCaptureWithin(t, exe, command, freshCommandTimeout)
}

// runFreshCaptureWithin is runFreshCapture with a caller-chosen budget. No
// regular case needs one today - freshCommandTimeout already clears the
// slowest measured command by 5.8x - but the timeout regression test proves the
// bound in seconds instead of waiting the default.
func runFreshCaptureWithin(t *testing.T, exe, command string, timeout time.Duration) (stdout, stderr string, exit int) {
	t.Helper()
	cmd := psFreshCommand(exe, command)
	cmd.Env = append(os.Environ(), "TERM=dumb")
	out, errOut, err := runFreshBounded(t, cmd, command, false, timeout)
	return out, errOut, exitCode(err)
}

// TestPowerShellFreshFailureStderrIsReadableText pins F4: after the fresh
// invocation moved to -EncodedCommand, PowerShell serialized the error stream
// written to a redirected stderr as CLIXML ("#< CLIXML" / "<Objs ..."), which
// is unreadable for the operator. The fresh invocation must ask for text
// output, and a failing command's stderr must carry the error message as plain
// text. pwsh 7 is exercised here; Windows PowerShell 5.1 (powershell.exe) is
// exercised by TestWindowsFreshPowerShellFailureStderrIsReadableText on the
// Windows CI job.
func TestPowerShellFreshFailureStderrIsReadableText(t *testing.T) {
	cmd := psFreshCommand("powershell.exe", `Write-Error "boom"`)
	found := false
	for i := 0; i+1 < len(cmd.Args); i++ {
		if cmd.Args[i] == "-OutputFormat" && cmd.Args[i+1] == "Text" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("fresh psCommand args %v lack -OutputFormat Text; stderr would come back as CLIXML", cmd.Args)
	}
	// -OutputFormat Text is not enough on Windows PowerShell 5.1, where it
	// covers the success stream only: the wrapper has to route the error
	// records to stderr as text itself, and must not push them back through
	// the error stream (that is the stream 5.1 serializes).
	wrapper := psFreshWrapper
	if !strings.Contains(wrapper, "2>&1") {
		t.Fatalf("fresh wrapper does not merge the command's error stream:\n%s", wrapper)
	}
	if !strings.Contains(wrapper, "[Console]::Error.WriteLine($_.ToString())") {
		t.Fatalf("fresh wrapper does not write error records as text to stderr:\n%s", wrapper)
	}
	if strings.Contains(wrapper, "Write-Error -ErrorRecord") {
		t.Fatalf("fresh wrapper still re-emits the caught error through the error stream:\n%s", wrapper)
	}
	if !strings.Contains(wrapper, "$ProgressPreference = 'SilentlyContinue'") {
		t.Fatalf("fresh wrapper does not silence progress records (5.1 serializes them into the same CLIXML envelope):\n%s", wrapper)
	}
	if !strings.Contains(wrapper, "} else { $_ }") {
		t.Fatalf("fresh wrapper does not pass non-error output through to stdout:\n%s", wrapper)
	}

	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; fresh PowerShell stderr is covered on Windows")
	}
	cases := []struct {
		name       string
		command    string
		wantText   string
		wantStdout string
	}{
		{name: "write-error", command: `Write-Error "boom-f4"`, wantText: "boom-f4"},
		{name: "throw", command: `throw "thrown-f4"`, wantText: "thrown-f4"},
		{name: "parse error", command: "if (", wantText: "if ("},
		{name: "cmdlet failure", command: "Get-Item /quickrelay-missing-f4", wantText: "quickrelay-missing-f4"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, exit := runFreshCapture(t, pwsh, tc.command)
			if exit != 1 {
				t.Fatalf("exit = %d, want 1 (stdout %q stderr %q)", exit, stdout, stderr)
			}
			if strings.HasPrefix(stderr, "#< CLIXML") || strings.Contains(stderr, "<Objs") {
				t.Fatalf("stderr is CLIXML-serialized:\n%s", stderr)
			}
			if !strings.Contains(stderr, tc.wantText) {
				t.Fatalf("stderr lacks readable error text %q:\n%s", tc.wantText, stderr)
			}
		})
	}

	// A successful command must not produce a CLIXML envelope either: on
	// Windows PowerShell 5.1 the progress records of the first module load
	// reach the redirected stderr inside the same envelope.
	t.Run("clean command keeps stderr plain", func(t *testing.T) {
		stdout, stderr, exit := runFreshCapture(t, pwsh, "Write-Output ok-f4")
		if exit != 0 {
			t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", exit, stdout, stderr)
		}
		if strings.HasPrefix(stderr, "#< CLIXML") || strings.Contains(stderr, "<Objs") {
			t.Fatalf("stderr of a clean command is CLIXML-serialized:\n%s", stderr)
		}
		if !strings.Contains(stdout, "ok-f4") {
			t.Fatalf("stdout lacks the command output: %q", stdout)
		}
	})
}

// TestPowerShellNativeStderrIsNotAFailure pins G6: a native command that
// writes to stderr but exits 0 is a successful command. Its stderr is a
// diagnostic, not a PowerShell error: Windows PowerShell 5.1 turns it into a
// NativeCommandError record and flips $?, so a command that only printed a
// diagnostic must not be reported as failed. The native exit code decides.
func TestPowerShellNativeStderrIsNotAFailure(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed; the native command under test needs it")
	}
	const diagnostic = "qr-native-diagnostic"
	command := fmt.Sprintf("bash -c 'echo %s 1>&2; exit 0'", diagnostic)

	t.Run("fresh", func(t *testing.T) {
		stdout, stderr, exit := runFreshCapture(t, pwsh, command)
		if exit != 0 {
			t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", exit, stdout, stderr)
		}
		if !strings.Contains(stderr, diagnostic) {
			t.Fatalf("stderr lacks the native diagnostic %q:\n%s", diagnostic, stderr)
		}
	})

	t.Run("persistent", func(t *testing.T) {
		const sentinel = "__QR_NATIVE_STDERR__"
		exits, stderr := runPersistentSequence(t, pwsh, []wrappedSequenceCommand{{command: command, sentinel: sentinel}})
		if exit := exits[sentinel]; exit != 0 {
			t.Fatalf("exit = %d, want 0 (stderr %q)", exit, truncForLog(stderr))
		}
		if !strings.Contains(stderr, diagnostic) {
			t.Fatalf("stderr lacks the native diagnostic %q:\n%s", diagnostic, truncForLog(stderr))
		}
	})
}

// TestPowerShellRealErrorSurvivesNativeStderrFlood pins H6: a real
// PowerShell error must stay visible even when the native command's stderr
// floods the rolling $Error buffer.
//
// On Windows PowerShell 5.1 a native stderr that is merged into the error
// stream becomes NativeCommandError records in $Error, and $Error keeps only
// the last 256 of them: 256 lines of native diagnostics push the real error
// out of the buffer, and a rule that only counts $Error finds nothing left
// and calls the command a success. The fresh wrapper therefore counts the
// real errors where they happen - in the merged pipeline - and the larger of
// the two counts decides.
//
// The first case is the plain command: on pwsh 7 the merged native stderr
// yields the same NativeCommandError records but they do not enter $Error,
// so it passes there either way, and the Windows job runs it on 5.1. The
// second case reproduces the outcome on any host: $Error is cleared (the
// real error is already gone, as when 5.1's diagnostics pushed it out) and
// then filled with NativeCommandError records. $Error.Add does not evict, so
// the case simulates the saturated buffer rather than the eviction itself;
// what it pins is that the real error stays visible through the wrapper's
// own capture.
func TestPowerShellRealErrorSurvivesNativeStderrFlood(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed; the native command under test needs it")
	}
	flood := "1..300 | ForEach-Object { $Error.Add([System.Management.Automation.ErrorRecord]::new([System.Exception]::new('noise'), 'NativeCommandError', 'NotSpecified', $null)) | Out-Null }"

	cases := []struct {
		name    string
		command string
	}{
		{
			name:    "native stderr after a real error",
			command: "Write-Error 'real-boom'; bash -c 'for i in $(seq 1 300); do echo noise 1>&2; done; exit 0'",
		},
		{
			// The saturated shape, reproducible anywhere: the real error
			// is cleared from $Error (the state after 256 native
			// diagnostics pushed it out) and the buffer is then filled
			// with NativeCommandError records; Add does not evict, so this
			// pins the outcome, not the eviction.
			name:    "error buffer flooded with native diagnostics",
			command: "Write-Error 'real-boom'; $Error.Clear(); " + flood + "; bash -c 'exit 0'",
		},
	}
	for _, tc := range cases {
		t.Run("fresh/"+tc.name, func(t *testing.T) {
			stdout, stderr, exit := runFreshCapture(t, pwsh, tc.command)
			if exit != 1 {
				t.Fatalf("exit = %d, want 1 (stdout %q stderr %q)", exit, stdout, stderr)
			}
			if !strings.Contains(stderr, "real-boom") {
				t.Fatalf("stderr lacks the real error text:\n%s", stderr)
			}
		})
		// The persistent wrapper counts the real errors where the cmdlet
		// reports them, so the same shape has to fail there too: the
		// persistent shell is the default mode for an agent command.
		t.Run("persistent/"+tc.name, func(t *testing.T) {
			const sentinel = "__QR_REAL_ERROR_FLOOD__"
			exits, stderr := runPersistentSequence(t, pwsh, []wrappedSequenceCommand{{command: tc.command, sentinel: sentinel}})
			if exit := exits[sentinel]; exit != 1 {
				t.Fatalf("exit = %d, want 1 (stderr %q)", exit, truncForLog(stderr))
			}
			if !strings.Contains(stderr, "real-boom") {
				t.Fatalf("stderr lacks the real error text:\n%s", truncForLog(stderr))
			}
		})
	}
}

// TestPowerShellSilentlyIgnoredFailureAfterNativeSuccess pins the boundary of
// the exit-code rules (H3): a native command that succeeded, followed by a
// statement that failed without writing anything into $Error, is still
// reported as a success. -ErrorAction Ignore suppresses the error record
// entirely, so neither rule two (an error in $Error) nor rule three (the
// last statement's success status) can see it - the native exit code is 0
// and stays authoritative.
//
// The boundary is documented in the README rather than closed: the only
// signal left is $?, and Windows PowerShell 5.1 flips $? for a native
// command's stderr, so counting $? as a failure would report a successful
// native command that merely printed a diagnostic as a failure.
func TestPowerShellSilentlyIgnoredFailureAfterNativeSuccess(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed; the native command under test needs it")
	}
	command := fmt.Sprintf("bash -c 'exit 0'; Get-Item %s -ErrorAction Ignore", psSingleQuote("/quickrelay-missing-h3"))

	stdout, stderr, exit := runFreshCapture(t, pwsh, command)
	if exit != 0 {
		t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", exit, stdout, stderr)
	}
	if strings.Contains(stderr, "quickrelay-missing-h3") {
		t.Fatalf("stderr carries the ignored error text:\n%s", stderr)
	}

	// The persistent wrapper collects the real errors of the command
	// through -ErrorVariable, and an error that -ErrorAction Ignore
	// swallowed is never reported - so the boundary holds there too.
	const sentinel = "__QR_IGNORED_FAILURE__"
	exits, stderr := runPersistentSequence(t, pwsh, []wrappedSequenceCommand{{command: command, sentinel: sentinel}})
	if exit := exits[sentinel]; exit != 0 {
		t.Fatalf("persistent exit = %d, want 0 (stderr %q)", exit, truncForLog(stderr))
	}
	if strings.Contains(stderr, "quickrelay-missing-h3") {
		t.Fatalf("persistent stderr carries the ignored error text:\n%s", truncForLog(stderr))
	}
}

// freshCommandOutput runs a one-shot PowerShell command through psFreshCommand,
// the same helper the Windows fresh path uses, against a real PowerShell where
// one is installed. It is bounded by freshCommandTimeout; see runFreshBounded.
func freshCommandOutput(t *testing.T, exe, command string) (string, int) {
	t.Helper()
	return freshCommandOutputWithin(t, exe, command, freshCommandTimeout)
}

// freshCommandOutputWithin is freshCommandOutput with a caller-chosen budget.
func freshCommandOutputWithin(t *testing.T, exe, command string, timeout time.Duration) (string, int) {
	t.Helper()
	cmd := psFreshCommand(exe, command)
	cmd.Env = append(os.Environ(), "TERM=dumb")
	out, _, err := runFreshBounded(t, cmd, command, true, timeout)
	return out, exitCode(err)
}

// TestPowerShellFreshCommandRunsOverStdin pins the fresh-mode invocation shape:
// a command may be up to proto.MaxCommandBytes (60 KiB), which cannot travel as
// a CreateProcess command-line argument (32767 characters), so the command goes
// to stdin as one ASCII base64 line while the fixed framing script rides
// -EncodedCommand. Multi-line and non-ASCII commands must still run, and a
// command that reads stdin must not disturb the exit code (the wrapper already
// drained stdin to EOF).
func TestPowerShellFreshCommandRunsOverStdin(t *testing.T) {
	cmd := psFreshCommand("powershell.exe", "echo hi")
	if len(cmd.Args) < 4 || cmd.Args[len(cmd.Args)-2] != "-EncodedCommand" {
		t.Fatalf("fresh psCommand args = %v, want a trailing -EncodedCommand pair", cmd.Args)
	}
	if got := cmd.Args[len(cmd.Args)-4 : len(cmd.Args)-2]; len(got) != 2 || got[0] != "-OutputFormat" || got[1] != "Text" {
		t.Fatalf("fresh psCommand args = %v, want -OutputFormat Text before -EncodedCommand", cmd.Args)
	}
	if len(cmd.Args[len(cmd.Args)-1]) > 32767 {
		t.Fatalf("fresh -EncodedCommand argument is %d characters, want under the CreateProcess cap", len(cmd.Args[len(cmd.Args)-1]))
	}
	if cmd.Stdin == nil {
		t.Fatal("fresh psCommand has no stdin; the command would have to ride the command line")
	}
	scriptBytes, err := io.ReadAll(cmd.Stdin)
	if err != nil {
		t.Fatalf("read fresh script stdin: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte("echo hi"))
	if strings.TrimSpace(string(scriptBytes)) != encoded {
		t.Fatalf("fresh stdin = %q, want the base64 command %q", scriptBytes, encoded)
	}

	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; fresh PowerShell stdin is covered on Windows")
	}
	type freshCase struct {
		name     string
		command  string
		wantOut  string
		wantExit int
	}
	cases := []freshCase{
		{name: "clean command", command: "echo hello", wantOut: "hello", wantExit: 0},
		{name: "chinese cmdlet output", command: `Write-Output "你好"`, wantOut: "你好", wantExit: 0},
		{name: "multiline block", command: "if ($true) {\nWrite-Output ml\n}", wantOut: "ml", wantExit: 0},
		{name: "here-string", command: "$s = @'\nline one\n中文行\n'@\nWrite-Output $s", wantOut: "中文行", wantExit: 0},
		{name: "write-error exits one", command: `Write-Error "boom"`, wantExit: 1},
		{name: "cmdlet failure then success exits one", command: "Get-Item /definitely-missing-xyz; Write-Output ok", wantOut: "ok", wantExit: 1},
		{name: "exit N ends the process with N", command: "exit 7", wantExit: 7},
		// A command reading stdin must not be able to consume the framing: the
		// wrapper drained stdin before executing it, so the read sees EOF and
		// the exit code is still computed from the command alone.
		{name: "clean command reading stdin exits zero", command: "[Console]::In.ReadToEnd() | Out-Null; Write-Output read-ok", wantOut: "read-ok", wantExit: 0},
		{name: "failing command reading stdin still exits one", command: "Write-Error boom; [Console]::In.ReadToEnd() | Out-Null", wantExit: 1},
		{name: "command reading stdin sees EOF", command: `$x = [Console]::In.ReadToEnd(); Write-Output ("len=" + $x.Length)`, wantOut: "len=0", wantExit: 0},
	}
	if _, bashErr := exec.LookPath("bash"); bashErr == nil {
		cases = append(cases,
			freshCase{name: "native non-zero exit passes through", command: "bash -c 'exit 7'", wantExit: 7},
			freshCase{name: "native zero exit", command: "bash -c 'exit 0'", wantExit: 0},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := freshCommandOutput(t, pwsh, tc.command)
			if code != tc.wantExit {
				t.Fatalf("exit = %d, want %d\n%s", code, tc.wantExit, out)
			}
			if tc.wantOut != "" && !strings.Contains(out, tc.wantOut) {
				t.Fatalf("output %q lacks %q", out, tc.wantOut)
			}
		})
	}

	// A command near the protocol cap must run: as a -Command argument this
	// alone would exceed the 32767-character CreateProcess limit.
	payload := strings.Repeat("x", proto.MaxCommandBytes-40)
	long := "Write-Output '" + payload + "'"
	out, code := freshCommandOutput(t, pwsh, long)
	if code != 0 {
		t.Fatalf("near-cap command exit = %d, want 0\n%s", code, out)
	}
	if n := strings.Count(out, "x"); n < len(payload) {
		t.Fatalf("near-cap command output carried %d bytes, want at least %d", n, len(payload))
	}
}

// TestPowerShellQuotedTempPath pins PowerShell single-quoted string literals
// built from temp paths: a TMPDIR containing an apostrophe must not break the
// wrapper syntax (an unterminated string turns the whole statement into a
// parse error, so a clean command would report exit 1).
func TestPowerShellQuotedTempPath(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}
	quotedDir := filepath.Join(t.TempDir(), "it's a temp dir")
	if err := os.MkdirAll(quotedDir, 0o755); err != nil {
		t.Fatalf("mkdir quoted dir: %v", err)
	}
	missing := quotedDir + "/definitely-missing"

	cases := []struct {
		name    string
		prefix  string
		command string
		want    int
	}{
		{
			name:    "quoted path in a failing command still yields 1",
			command: fmt.Sprintf("Get-Item %s; Write-Output ok", psSingleQuote(missing)),
			want:    1,
		},
		{
			name:    "quoted path error does not leak into a clean command",
			prefix:  fmt.Sprintf("Get-Item %s -ErrorAction SilentlyContinue\n", psSingleQuote(missing)),
			command: "Write-Output clean",
			want:    0,
		},
	}
	for i, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			sentinel := fmt.Sprintf("__QRQ_%d__", i)
			script := tc.prefix + psWrapCommand(tc.command, sentinel)
			// Same one-shot pwsh shape and budget as TestPowerShellExitSemantics
			// above, now through the bounded helper.
			out, _, err := runFreshBounded(t,
				exec.Command(pwsh, "-NoLogo", "-NoProfile", "-Command", script),
				script, true, 60*time.Second)
			if err != nil {
				t.Fatalf("pwsh failed: %v\n%s", err, out)
			}
			exit, ok := sentinelExit(out, sentinel)
			if !ok {
				t.Fatalf("no sentinel in output:\n%s", out)
			}
			if exit != tc.want {
				t.Fatalf("exit = %d, want %d\n%s", exit, tc.want, out)
			}
		})
	}
}

// TestPowerShellErrorCountSurvivesAUserAssignment pins J1: the exit-code
// rules read a global counter, and a command can assign to it. Both
// wrappers recompute that counter from the error records they collected
// after the command ran, so an assignment cannot reach the next command of
// the session - and it cannot fail the command that made it either.
func TestPowerShellErrorCountSurvivesAUserAssignment(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}
	assignments := []string{
		"$global:__qr_real_errors = 5",
		"$global:__qr_caught = 5",
	}
	for _, assign := range assignments {
		t.Run("persistent/"+assign, func(t *testing.T) {
			// Both commands run in one session: the assignment must not
			// reach the command after it.
			exits, stderr := runPersistentSequence(t, pwsh, []wrappedSequenceCommand{
				{command: assign, sentinel: "__QR_ASSIGN__"},
				{command: "Write-Output clean", sentinel: "__QR_CLEAN__"},
			})
			if assignExit := exits["__QR_ASSIGN__"]; assignExit != 0 {
				t.Fatalf("the assigning command exited %d, want 0 (stderr %q)", assignExit, truncForLog(stderr))
			}
			if cleanExit := exits["__QR_CLEAN__"]; cleanExit != 0 {
				t.Fatalf("the command after the assignment exited %d, want 0 (stderr %q)", cleanExit, truncForLog(stderr))
			}
		})
		t.Run("fresh/"+assign, func(t *testing.T) {
			stdout, stderr, exit := runFreshCapture(t, pwsh, assign)
			if exit != 0 {
				t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", exit, stdout, stderr)
			}
		})
	}
}

// truncForLog shortens an error text for a failure message.
func truncForLog(s string) string {
	if len(s) > 2000 {
		return s[:2000] + "...(truncated)"
	}
	return s
}

// TestPowerShellFreshErrorCollectionIsBounded pins K1: the fresh wrapper
// collects the real errors in a list that it adds to one by one, capped at a
// few dozen entries - the verdict only asks whether there was at least one
// error - and it leaves a command's own assignment to the collection variable
// alone.
func TestPowerShellFreshErrorCollectionIsBounded(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}

	// Many errors must finish and fail. This subtest is a liveness bound, not
	// a red/green timing check: most of the wall clock is PowerShell's own
	// per-error cost, so the old quadratic collection also stayed inside it in
	// a 20000-error run (82-134s against 16-36s with the list; pwsh 7.5.4 on
	// the development machine). The deterministic guard against the quadratic
	// shape is the cap below: with the collection capped the per-error work is
	// O(1) whatever the container. 5000 errors keep the subtest's own load
	// modest for the rest of the suite.
	t.Run("many errors finish and fail", func(t *testing.T) {
		const count = 5000
		command := fmt.Sprintf(`1..%d | ForEach-Object { Write-Error ("e" + $_) }`, count)
		start := time.Now()
		stdout, stderr, exit := runFreshCapture(t, pwsh, command)
		elapsed := time.Since(start)
		if exit != 1 {
			t.Fatalf("exit = %d, want 1 (stdout %q, %d bytes of stderr)", exit, stdout, len(stderr))
		}
		if !strings.Contains(stderr, fmt.Sprintf("e%d", count)) {
			t.Fatalf("stderr lacks the last error's text e%d (%d bytes of stderr)", count, len(stderr))
		}
		if elapsed > 120*time.Second {
			t.Fatalf("%d errors took %v through the fresh wrapper; the collection is expected to be linear", count, elapsed)
		}
	})

	// The collection stops at the cap: a command that reads the collection
	// during its own run sees the capped count, not one entry per error.
	t.Run("collection is capped", func(t *testing.T) {
		command := `1..200 | ForEach-Object { Write-Error ("e" + $_) }; Write-Output ("count=" + @($global:__qr_caught).Count)`
		stdout, stderr, exit := runFreshCapture(t, pwsh, command)
		if exit != 1 {
			t.Fatalf("exit = %d, want 1 (stdout %q stderr %q)", exit, stdout, truncForLog(stderr))
		}
		if !strings.Contains(stdout, "count=64") {
			t.Fatalf("the fresh collection is not capped at 64 entries: stdout %q", stdout)
		}
	})

	// A command that assigns to the collection variable must not turn the
	// add into an op_Addition error: the verdict comes from the $Error path
	// and the command's own error text still reaches stderr.
	t.Run("user assignment keeps the real error text", func(t *testing.T) {
		stdout, stderr, exit := runFreshCapture(t, pwsh, `$global:__qr_caught = 5; Write-Error "boom-k1"`)
		if exit != 1 {
			t.Fatalf("exit = %d, want 1 (stdout %q stderr %q)", exit, stdout, truncForLog(stderr))
		}
		if !strings.Contains(stderr, "boom-k1") {
			t.Fatalf("stderr lacks the command's own error text:\n%s", truncForLog(stderr))
		}
		if strings.Contains(stderr, "op_Addition") {
			t.Fatalf("stderr carries the wrapper's collection error:\n%s", truncForLog(stderr))
		}
	})
}

// wrappedSequenceCommand is one wrapped command of a persistent sequence, with
// the sentinel that carries its exit code.
type wrappedSequenceCommand struct {
	command  string
	sentinel string
}

// persistentSequenceTimeout is the default wall-clock budget for one
// runPersistentSequence call. Six tests call runPersistentSequence: seven
// call sites in this file, three of them inside loops that run twice, so a
// full run makes ten calls. Each call starts one fresh pwsh and runs its
// wrapped commands through it. Measured 1.6-10.4s per call under -race on
// the development machine (all ten calls were 1.6-2.2s in one quiet run; an
// earlier loaded run measured 6.1-10.4s), and the file's other fresh-pwsh
// budget (TestPowerShellExitSemantics) notes cold starts observed at
// 2.4-9.1s under load. 60s is about 6x the slowest measured call
// (60/10.4 = 5.8), leaving room for a loaded machine while a live pwsh that
// never exits fails the helper with diagnostics instead of hanging the
// package until go test's global timeout (10m by default).
const persistentSequenceTimeout = 60 * time.Second

// commandCancelGrace bounds how long Wait keeps waiting on the child's
// stdout/stderr pipes after a timeout kills the process tree: a grandchild
// that outlives the tree kill can hold them open after the child is gone, and
// Wait still returns at this bound. It serves both bounded helpers - the
// persistent sequence (runPersistentSequence) and the one-shot fresh command
// (runFreshBounded).
const commandCancelGrace = 3 * time.Second

// commandTreeKillGrace bounds the external tree-kill command Windows runs on
// timeout (taskkill /T) so a stuck killer cannot hold Cancel, and therefore
// Wait, past its own budget. POSIX does not spawn a killer: under a loaded
// machine pkill could miss this bound, leaving the grandchild alive and the
// timeout case red for the wrong reason, so POSIX sends SIGKILL to the group
// directly in killTestProcessGroup.
const commandTreeKillGrace = 2 * time.Second

// commandTailLines and commandTailBytes cap each stream in a timeout failure
// message: a hung child may have written far more than a test log can carry.
const (
	commandTailLines = 20
	commandTailBytes = 2000
)

// commandSetpgidAttr returns the SysProcAttr that puts a test child in its own
// process group. On POSIX it sets Setpgid so a timeout can kill the whole tree
// - the same shape product shellproc_posix.go uses for the shells it starts.
// Setpgid exists only in the POSIX syscall.SysProcAttr while this file also
// builds on Windows, so the field is set by name; on Windows it is absent and
// taskkill /T does the tree kill.
func commandSetpgidAttr() *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{}
	if field := reflect.ValueOf(attr).Elem().FieldByName("Setpgid"); field.IsValid() && field.Kind() == reflect.Bool {
		field.SetBool(true)
	}
	return attr
}

// killCommandTree kills the test child and, best effort, its descendants,
// without reaping the child: exec.Cmd.Wait stays the only waiter. It keeps
// taskkill /T on Windows on purpose: a test child has no job object of its own
// (the product's per-command jobs live inside internal/host's start path, which
// these helpers do not go through), so a pid-addressed tree kill is what a test
// has available here. On POSIX the
// group kill needs Setpgid from commandSetpgidAttr; without it - or when
// taskkill is missing or fails - the direct Kill still runs, a surviving
// grandchild can hold the pipes only until WaitDelay, and the function still
// returns at that bound without reaping the grandchild.
func killCommandTree(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if runtime.GOOS == "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), commandTreeKillGrace)
		defer cancel()
		_ = exec.CommandContext(ctx, "taskkill", "/F", "/T", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	} else {
		_ = killTestProcessGroup(cmd.Process.Pid)
	}
	return cmd.Process.Kill()
}

// runPersistentSequence runs every command in one persistent pwsh process and
// returns each command's exit code by sentinel, plus the process stderr. The
// whole sequence is bounded by persistentSequenceTimeout: a live pwsh that
// never exits is killed (with its process tree, best effort) at the deadline
// and reported with the sentinels that did arrive and the tail of both
// streams, so a hang shows the real state instead of a package-wide timeout
// panic.
func runPersistentSequence(t *testing.T, exe string, commands []wrappedSequenceCommand) (map[string]int, string) {
	t.Helper()
	return runPersistentSequenceWithin(t, exe, commands, persistentSequenceTimeout)
}

// runPersistentSequenceWithin is runPersistentSequence with a caller-chosen
// budget, so the timeout regression test can prove the bound in about two
// seconds instead of waiting the default 60s.
func runPersistentSequenceWithin(t *testing.T, exe string, commands []wrappedSequenceCommand, timeout time.Duration) (map[string]int, string) {
	t.Helper()
	lines := make([]string, 0, len(commands))
	for _, c := range commands {
		lines = append(lines, psWrapCommand(c.command, c.sentinel))
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", strings.Join(lines, "\n"))
	cmd.Env = append(os.Environ(), "TERM=dumb")
	cmd.SysProcAttr = commandSetpgidAttr()
	cmd.Cancel = func() error { return killCommandTree(cmd) }
	cmd.WaitDelay = commandCancelGrace
	// lockedBuffer rather than bytes.Buffer: when the deadline fires the
	// failure message reads the buffers while the pipe-copy goroutines may
	// still be draining them, which the race detector flags on bytes.Buffer.
	var outBuf, errBuf lockedBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	out, errOut := outBuf.String(), errBuf.String()
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("persistent pwsh sequence timed out after %s (process killed; wait error: %v)\n%s",
			timeout, err, persistentSequenceTimeoutDetail(commands, out, errOut))
	}
	if err != nil {
		t.Fatalf("pwsh failed: %v (stdout %q stderr %q)", err, out, errOut)
	}
	exits := make(map[string]int, len(commands))
	for _, c := range commands {
		exit, ok := sentinelExit(out, c.sentinel)
		if !ok {
			t.Fatalf("no sentinel %q in output:\n%s", c.sentinel, out)
		}
		exits[c.sentinel] = exit
	}
	return exits, errOut
}

// persistentSequenceTimeoutDetail describes a timed-out sequence: which
// sentinels arrived with which exit codes, the first command whose sentinel
// never arrived (the one that hung, or the first one a dead shell never
// reached), and the tail of stdout and stderr.
func persistentSequenceTimeoutDetail(commands []wrappedSequenceCommand, stdout, stderr string) string {
	var b strings.Builder
	received := make([]string, 0, len(commands))
	stuck := -1
	for i, c := range commands {
		exit, ok := sentinelExit(stdout, c.sentinel)
		if !ok {
			if stuck == -1 {
				stuck = i
			}
			continue
		}
		received = append(received, fmt.Sprintf("%s=%d", c.sentinel, exit))
	}
	if len(received) == 0 {
		b.WriteString("sentinels received: none\n")
	} else {
		fmt.Fprintf(&b, "sentinels received: %s\n", strings.Join(received, ", "))
	}
	if stuck == -1 {
		b.WriteString("all sentinels arrived but pwsh did not exit\n")
	} else {
		fmt.Fprintf(&b, "first missing sentinel: %s (command %q)\n", commands[stuck].sentinel, truncForLog(commands[stuck].command))
	}
	fmt.Fprintf(&b, "stdout tail (last %d lines, at most %d bytes):\n%s\n",
		commandTailLines, commandTailBytes,
		tailForLog(stdout, commandTailLines, commandTailBytes))
	fmt.Fprintf(&b, "stderr tail (last %d lines, at most %d bytes):\n%s",
		commandTailLines, commandTailBytes,
		tailForLog(stderr, commandTailLines, commandTailBytes))
	return b.String()
}

// tailForLog returns the last maxLines lines of s, capped at maxBytes by
// keeping the end, so a failure message stays readable when the child wrote
// far more than fits in a test log. The byte cap lands on a rune boundary, so
// a multi-byte line is never cut in half and the message stays valid UTF-8.
// It returns "(empty)" for an empty stream.
func tailForLog(s string, maxLines, maxBytes int) string {
	s = strings.TrimRight(s, "\r\n")
	if s == "" {
		return "(empty)"
	}
	lines := strings.Split(s, "\n")
	truncated := false
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
		truncated = true
	}
	out := strings.Join(lines, "\n")
	if len(out) > maxBytes {
		// Start at or after len(out)-maxBytes, moving forward to the next rune
		// boundary: starting mid-rune prints replacement garbage in the log.
		cut := len(out) - maxBytes
		for cut < len(out) && !utf8.RuneStart(out[cut]) {
			cut++
		}
		out = out[cut:]
		truncated = true
	}
	if truncated {
		return "...(truncated)\n" + out
	}
	return out
}

// TestTailForLogKeepsUTF8Boundary pins the failure-message tail on multi-byte
// text: the byte budget can cut in the middle of a rune, and a tail that
// starts mid-rune prints replacement garbage in the test log. The tail must
// stay valid UTF-8 and come from the end of the original stream.
func TestTailForLogKeepsUTF8Boundary(t *testing.T) {
	input := strings.Repeat("中", 10) + "😀" // 34 bytes; rune starts every 3 bytes, emoji at 30
	// A 17-byte budget cuts inside the fifth "中" (bytes 15-17), so a byte
	// slice would start the tail mid-rune.
	got := tailForLog(input, 20, 17)
	if !utf8.ValidString(got) {
		t.Fatalf("tail is not valid UTF-8: %q", got)
	}
	if strings.ContainsRune(got, utf8.RuneError) {
		t.Fatalf("tail carries the replacement rune: %q", got)
	}
	const marker = "...(truncated)\n"
	if !strings.HasPrefix(got, marker) {
		t.Fatalf("tail lacks the truncation marker: %q", got)
	}
	body := strings.TrimPrefix(got, marker)
	if !strings.HasSuffix(input, body) {
		t.Fatalf("tail %q is not the end of the input %q", body, input)
	}
	if want := "中中中中😀"; body != want {
		t.Fatalf("tail body = %q, want %q", body, want)
	}
	if len(body) > 17 {
		t.Fatalf("tail body is %d bytes, want at most the 17-byte budget", len(body))
	}
}

// TestPowerShellErrorCaptureSurvivesANulledDefaultParameterDictionary pins K2:
// $PSDefaultParameterValues is user-owned, and a command may set it to $null
// or remove it. The capture used to index the null value and raise a wrapper
// error that failed that command and every later command of the session. With
// the value gone the capture is skipped, the verdict falls back to the $Error
// count, and the session keeps working - including after the dictionary is
// restored.
func TestPowerShellErrorCaptureSurvivesANulledDefaultParameterDictionary(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}
	shapes := []struct {
		name  string
		setup string
	}{
		{name: "nulled", setup: `$PSDefaultParameterValues = $null`},
		{name: "removed", setup: `Remove-Variable PSDefaultParameterValues`},
	}
	for _, shape := range shapes {
		t.Run(shape.name, func(t *testing.T) {
			commands := []wrappedSequenceCommand{
				{command: shape.setup, sentinel: "__K2_SETUP__"},
				{command: `Write-Output clean`, sentinel: "__K2_CLEAN__"},
				{command: `Write-Error "boom-k2"`, sentinel: "__K2_ERR__"},
				{command: `$PSDefaultParameterValues = @{}`, sentinel: "__K2_RESET__"},
				{command: `Write-Error "boom-k2b"`, sentinel: "__K2_ERR2__"},
				{command: `Write-Output clean2`, sentinel: "__K2_CLEAN2__"},
			}
			exits, stderr := runPersistentSequence(t, pwsh, commands)
			want := []struct {
				sentinel string
				exit     int
				what     string
			}{
				{"__K2_SETUP__", 0, "setting $PSDefaultParameterValues itself"},
				{"__K2_CLEAN__", 0, "the clean command after the value was removed"},
				{"__K2_ERR__", 1, "an error while the capture is disabled"},
				{"__K2_RESET__", 0, "restoring the dictionary"},
				{"__K2_ERR2__", 1, "an error after the dictionary was restored"},
				{"__K2_CLEAN2__", 0, "the clean command after the restore"},
			}
			for _, w := range want {
				if got := exits[w.sentinel]; got != w.exit {
					t.Fatalf("%s: exit = %d, want %d (stderr %q)", w.what, got, w.exit, truncForLog(stderr))
				}
			}
			if strings.Contains(stderr, "NullArray") {
				t.Fatalf("stderr carries the wrapper's null-array error:\n%s", truncForLog(stderr))
			}
		})
	}
}

// nativeCommandErrorFlood fills $Error with NativeCommandError records the way
// Windows PowerShell 5.1 does for a merged native stderr, on any host.
const nativeCommandErrorFlood = "1..300 | ForEach-Object { $Error.Add([System.Management.Automation.ErrorRecord]::new([System.Exception]::new('noise'), 'NativeCommandError', 'NotSpecified', $null)) | Out-Null }"

// TestPowerShellCaughtTerminatingErrorSurvivesAnErrorFlood pins K3: an
// -ErrorAction Stop failure that the command catches itself is reported to
// -ErrorVariable as an ActionPreferenceStopException rather than an
// ErrorRecord. The persistent wrapper counts that type too, so a later flood
// that pushes the record out of $Error cannot drop the verdict to 0.
//
// The fresh path has no -ErrorVariable capture (the merged pipeline never sees
// an error the command caught), so there the flood still hides it - README
// lists that as a known limit, and the last subtest pins the boundary.
func TestPowerShellCaughtTerminatingErrorSurvivesAnErrorFlood(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}
	const caught = `try { Get-Item '/quickrelay-missing-k3' -ErrorAction Stop } catch {}`
	flooded := caught + "; $Error.Clear(); " + nativeCommandErrorFlood + "; Write-Output after-flood"

	t.Run("persistent/no flood", func(t *testing.T) {
		exits, stderr := runPersistentSequence(t, pwsh, []wrappedSequenceCommand{{command: caught, sentinel: "__K3_CLEAN__"}})
		if got := exits["__K3_CLEAN__"]; got != 1 {
			t.Fatalf("exit = %d, want 1 (stderr %q)", got, truncForLog(stderr))
		}
	})
	t.Run("persistent/flood", func(t *testing.T) {
		exits, stderr := runPersistentSequence(t, pwsh, []wrappedSequenceCommand{{command: flooded, sentinel: "__K3_FLOOD__"}})
		if got := exits["__K3_FLOOD__"]; got != 1 {
			t.Fatalf("the caught terminating error was lost under the flood: exit = %d, want 1 (stderr %q)", got, truncForLog(stderr))
		}
	})
	t.Run("fresh/no flood", func(t *testing.T) {
		stdout, stderr, exit := runFreshCapture(t, pwsh, caught)
		if exit != 1 {
			t.Fatalf("exit = %d, want 1 (stdout %q stderr %q)", exit, stdout, truncForLog(stderr))
		}
	})
	t.Run("fresh/flood is a known limit", func(t *testing.T) {
		// The merged pipeline never sees an error the command caught, and the
		// fresh wrapper has no -ErrorVariable capture, so the flood pushes the
		// only record out of $Error. README lists this boundary; if the fresh
		// path ever closes it, update this test and the README together.
		stdout, stderr, exit := runFreshCapture(t, pwsh, flooded)
		if exit != 0 {
			t.Fatalf("exit = %d: the fresh flood behaviour changed, update README instead of silently keeping this test (stdout %q stderr %q)", exit, stdout, truncForLog(stderr))
		}
	})
}

// qrPersistentSequenceTimeoutChildEnv marks the child test process of
// TestPowerShellPersistentSequenceTimeoutIsBounded; the child runs the helper
// with a 2s budget so the regular suite pays seconds, not the default 60s.
// The fake pwsh records its pid in qrPersistentSequenceFakePIDFileEnv so the
// parent can clean up a process a failed or injected run left behind.
const (
	qrPersistentSequenceTimeoutChildEnv = "QR_PERSISTENT_SEQUENCE_TIMEOUT_CHILD"
	qrPersistentSequenceFakePIDFileEnv  = "QR_PERSISTENT_SEQUENCE_FAKE_PIDFILE"
)

// TestPowerShellPersistentSequenceTimeoutIsBounded pins the timeout of
// runPersistentSequence: a fake pwsh that stays alive without printing a
// sentinel must make the helper fail within its budget with the received
// sentinels, the first missing command and the tails of both streams -
// instead of blocking until go test's package timeout. The helper reports
// through t.Fatalf, so the check runs in a child test process and the parent
// asserts on the child's exit code and output.
//
// POSIX only: the fake executable is a shell script. Windows has no shell
// script executable to plant here; it would need an equivalent blocking
// executable (for example a .cmd wrapper or a PowerShell sleep), and the
// timeout path is shared code. Windows CI still runs the PowerShell semantics
// tests.
func TestPowerShellPersistentSequenceTimeoutIsBounded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake pwsh is a POSIX shell script; the timeout path is covered on POSIX")
	}
	if os.Getenv(qrPersistentSequenceTimeoutChildEnv) == "1" {
		fake := filepath.Join(t.TempDir(), "fake-pwsh")
		script := fmt.Sprintf("#!/bin/sh\n"+
			"if [ -n \"$%[1]s\" ]; then echo $$ > \"$%[1]s\"; fi\n"+
			"echo 'fake-pwsh stdout line'\n"+
			"echo 'fake-pwsh stderr line' >&2\n"+
			"exec sleep 999\n", qrPersistentSequenceFakePIDFileEnv)
		if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
			t.Fatalf("write fake pwsh: %v", err)
		}
		// The fake pwsh prints both lines and then stays alive without a
		// sentinel. The helper must fail at the 2s budget with the diagnostics
		// the parent asserts on.
		runPersistentSequenceWithin(t, fake, []wrappedSequenceCommand{
			{command: "Write-Output first", sentinel: "__QR_TIMEOUT_FIRST__"},
			{command: "Write-Output second", sentinel: "__QR_TIMEOUT_SECOND__"},
		}, 2*time.Second)
		t.Fatal("runPersistentSequenceWithin returned; the fake pwsh never printed a sentinel")
	}

	// Parent: run the child test process and check it failed through the
	// helper's t.Fatalf with the diagnostics, within a bounded wall clock. A
	// helper without a timeout hangs the child; the 30s cap turns that red
	// instead of hanging this test too.
	pidFile := filepath.Join(t.TempDir(), "fake-pwsh.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0],
		"-test.run=^TestPowerShellPersistentSequenceTimeoutIsBounded$", "-test.count=1", "-test.v")
	child.Env = append(os.Environ(),
		qrPersistentSequenceTimeoutChildEnv+"=1",
		qrPersistentSequenceFakePIDFileEnv+"="+pidFile)
	start := time.Now()
	out, err := child.CombinedOutput()
	elapsed := time.Since(start)
	t.Cleanup(func() { killPersistentSequenceFakeFromPIDFile(t, pidFile) })
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("child test process did not exit within 30s; the sequence timeout did not bound the hang:\n%s", truncForLog(string(out)))
	}
	if err == nil {
		t.Fatalf("child test process exited 0; runPersistentSequence was expected to fail through t.Fatalf:\n%s", truncForLog(string(out)))
	}
	if elapsed > 20*time.Second {
		t.Fatalf("child test process took %s, want a failure near the 2s budget", elapsed)
	}
	output := string(out)
	for _, want := range []string{
		"--- FAIL: TestPowerShellPersistentSequenceTimeoutIsBounded",
		"persistent pwsh sequence timed out after 2s",
		"sentinels received: none",
		`first missing sentinel: __QR_TIMEOUT_FIRST__ (command "Write-Output first")`,
		"stdout tail",
		"fake-pwsh stdout line",
		"stderr tail",
		"fake-pwsh stderr line",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("child output lacks %q:\n%s", want, truncForLog(output))
		}
	}
}

// killPersistentSequenceFakeFromPIDFile kills the fake pwsh this test started
// if it outlived the child run (for example when the helper was injected
// without a timeout). It checks the command before signalling so a recycled
// pid is left alone.
func killPersistentSequenceFakeFromPIDFile(t *testing.T, pidFile string) {
	t.Helper()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	pid := strings.TrimSpace(string(data))
	if pid == "" {
		return
	}
	out, _ := exec.Command("ps", "-o", "command=", "-p", pid).Output()
	if !strings.Contains(string(out), "sleep 999") {
		return
	}
	_ = exec.Command("kill", "-9", pid).Run()
}

// qrFreshTimeoutChildEnv selects the child mode of
// TestPowerShellFreshCommandTimeoutIsBounded: the helper reports through
// t.Fatalf, so each mode runs in a child test process and the parent asserts on
// its exit code and output. The budgets are seconds-level so the regular suite
// pays seconds, not the default freshCommandTimeout.
// qrFreshHangPIDFileEnv is where the shell hang script records the background
// sleeper's pid, so the parent can check the process tree really was killed and
// clean up what a failing or injected run left behind.
const (
	qrFreshTimeoutChildEnv = "QR_FRESH_TIMEOUT_CHILD"
	qrFreshHangPIDFileEnv  = "QR_FRESH_HANG_PIDFILE"
)

// freshHangSleeperCommand is the background sleeper the hang script starts. It
// doubles as the identity check for that pid: the same string is what the script
// runs and what the tree-kill assertions look for in ps output, so the script and
// the judgement cannot drift apart.
const freshHangSleeperCommand = "sleep 600"

// freshHangShellCommand is a fresh command that never exits: it writes one
// stdout line, starts a sleeper in the background, records that child's pid and
// waits. The sleeper inherits the command's stdout and stderr pipes, so
// releasing them takes a process-tree kill: a timeout that only killed the shell
// would leave the sleeper holding the pipes until WaitDelay and running after the
// test returned.
func freshHangShellCommand() string {
	return "echo fresh-hang-marker; " + freshHangSleeperCommand + " & echo $! > \"$" + qrFreshHangPIDFileEnv + "\"; wait"
}

// freshHangPowerShellCommand is the same hang in the shape the product's fresh
// wrapper runs: an endless loop, so the wrapper never reaches its epilogue and
// the process stays alive.
const freshHangPowerShellCommand = "while ($true) { Start-Sleep -Milliseconds 200 }"

// TestPowerShellFreshCommandTimeoutIsBounded pins runFreshBounded: a fresh
// command that stays alive must fail the test at its budget with the command and
// the tails of both streams, and its process tree must be gone, instead of
// blocking the package until go test's global timeout (which is what an
// unbounded cmd.Run/CombinedOutput on the fresh path did - item 194, the fresh
// counterpart of the persistent-sequence bound in item 191).
//
// Two shapes, because the fresh path has two builders:
//   - shell/freshExecCmd runs the product's POSIX fresh builder directly, so the
//     hang does not wait on a PowerShell cold start and the leftover-process
//     check has a pid to look at. POSIX only: the hang script is shell syntax,
//     and on Windows the equivalent shape is the pwsh case below (freshExecCmd
//     there builds powershell.exe, which cannot run this script).
//   - pwsh/psFreshCommand runs the -EncodedCommand builder with a real
//     PowerShell, which is the invocation the Windows host uses in production. It
//     asserts the bound and the diagnostics only: the loop hangs inside the
//     shell itself, and a leftover check there would need PowerShell process
//     enumeration this file does not have.
func TestPowerShellFreshCommandTimeoutIsBounded(t *testing.T) {
	switch mode := os.Getenv(qrFreshTimeoutChildEnv); mode {
	case "shell":
		_, _, err := runFreshBounded(t, freshExecCmd(freshHangShellCommand()), freshHangShellCommand(), false, 5*time.Second)
		t.Fatalf("runFreshBounded returned without failing the test (err %v): the fresh command was not bounded", err)
	case "pwsh":
		pwsh, lookErr := exec.LookPath("pwsh")
		if lookErr != nil {
			t.Skip("pwsh not installed")
		}
		_, _, exit := runFreshCaptureWithin(t, pwsh, freshHangPowerShellCommand, 5*time.Second)
		t.Fatalf("runFreshCaptureWithin returned without failing the test (exit %d): the fresh command was not bounded", exit)
	case "":
		// Not the child: run the parent checks below.
	default:
		t.Fatalf("unknown %s mode %q", qrFreshTimeoutChildEnv, mode)
	}

	if runtime.GOOS == "windows" {
		t.Run("shell/freshExecCmd", func(t *testing.T) {
			t.Skip("the hang script is POSIX shell syntax; the pwsh case below covers the bounded fresh path on Windows")
		})
	} else {
		t.Run("shell/freshExecCmd", func(t *testing.T) {
			pidFile := filepath.Join(t.TempDir(), "hang-sleeper.pid")
			// Registered before the run: an injected or failing bound leaves the
			// sleeper behind, and the test process must not.
			t.Cleanup(func() { killFreshHangSleeperFromPIDFile(t, pidFile) })
			out := runFreshTimeoutChild(t, "shell", []string{qrFreshHangPIDFileEnv + "=" + pidFile},
				"fresh command did not exit within 5s",
				"stdout tail", "fresh-hang-marker",
				"stderr tail",
				"command: "+freshHangShellCommand())
			assertFreshHangTreeGone(t, pidFile, out)
		})
	}

	t.Run("pwsh/psFreshCommand", func(t *testing.T) {
		if _, err := exec.LookPath("pwsh"); err != nil {
			t.Skip("pwsh not installed; the fresh PowerShell invocation is covered on Windows")
		}
		runFreshTimeoutChild(t, "pwsh", nil,
			"fresh command did not exit within 5s",
			"command: "+freshHangPowerShellCommand,
			"stdout tail", "stderr tail")
	})
}

// runFreshTimeoutChild runs one child mode of the test above, returns its
// combined output, and checks it failed through the helper's timeout within a
// bounded wall clock. A helper without a deadline hangs the child, and the
// child's own exec.Cmd has no bound either, so the wall clock is what turns that
// into a red test instead of a package-wide timeout panic.
func runFreshTimeoutChild(t *testing.T, mode string, env []string, want ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0],
		"-test.run=^TestPowerShellFreshCommandTimeoutIsBounded$", "-test.count=1", "-test.v")
	child.Env = append(os.Environ(), qrFreshTimeoutChildEnv+"="+mode)
	child.Env = append(child.Env, env...)
	// The same bound the helper is supposed to apply, applied to the child: the
	// child test binary is what hangs when the helper has no deadline, and
	// killing only it leaves the hung PowerShell or shell behind as an orphan -
	// a pwsh outlived the capped child during the fault injection for this
	// change. Own process group plus the tree kill takes both.
	child.SysProcAttr = commandSetpgidAttr()
	child.Cancel = func() error { return killCommandTree(child) }
	child.WaitDelay = commandCancelGrace
	start := time.Now()
	out, err := child.CombinedOutput()
	elapsed := time.Since(start)
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("child test process did not exit within 90s; the fresh command timeout did not bound the hang:\n%s", truncForLog(string(out)))
	}
	if err == nil {
		t.Fatalf("child test process exited 0; the helper was expected to fail the child through t.Fatalf:\n%s", truncForLog(string(out)))
	}
	// The budget is 5s and WaitDelay adds 3s, so a healthy run is a few seconds
	// even on a loaded machine; 40s means the bound was not what stopped it.
	if elapsed > 40*time.Second {
		t.Fatalf("child test process took %s, want a failure near the 5s budget", elapsed)
	}
	output := string(out)
	for _, s := range append([]string{
		"--- FAIL: TestPowerShellFreshCommandTimeoutIsBounded",
	}, want...) {
		if !strings.Contains(output, s) {
			t.Fatalf("child output lacks %q:\n%s", s, truncForLog(output))
		}
	}
	return output
}

// freshHangSleeperAlive reports whether a `ps -o command= -p <pid>` output still
// names the hang script's sleeper.
//
// The command line, not just the pid, is the evidence: a pid that has already been
// recycled by an unrelated process would otherwise read as a surviving child and
// fail the test red for a tree kill that did work. Both callers use this one
// judgement, so the assertion and the cleanup cannot ask different questions about
// the same pid.
func freshHangSleeperAlive(psOutput string) bool {
	return strings.Contains(psOutput, freshHangSleeperCommand)
}

// TestFreshHangSleeperAlive pins the identity check on a recorded pid: the tree-kill
// assertion must fail when our sleeper is still running and must not fail when the
// pid has been recycled by an unrelated process, which is what a pid check without
// this judgement would do on a busy machine inside the test's own budget.
func TestFreshHangSleeperAlive(t *testing.T) {
	cases := []struct {
		name     string
		psOutput string
		want     bool
	}{
		{name: "sleeper still running", psOutput: freshHangSleeperCommand + "\n", want: true},
		{name: "pid recycled, no process listed", psOutput: "", want: false},
		{name: "pid taken over by another command", psOutput: "/usr/local/bin/pwsh -NoProfile -Command Write-Output hi\n", want: false},
		{name: "hang shell itself still running", psOutput: "/bin/sh -c echo fresh-hang-marker; " + freshHangSleeperCommand + " & echo $! > /tmp/p; wait\n", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := freshHangSleeperAlive(tc.psOutput); got != tc.want {
				t.Fatalf("freshHangSleeperAlive(%q) = %v, want %v", tc.psOutput, got, tc.want)
			}
		})
	}
}

// assertFreshHangTreeGone checks that the sleeper the hang script left behind is
// gone - the difference between killing the process tree and killing only the
// shell. A surviving sleeper also means the pipes were held until WaitDelay, so
// the timeout message and the wall clock above would already be off, but the pid
// check is the direct evidence.
func assertFreshHangTreeGone(t *testing.T, pidFile, childOutput string) {
	t.Helper()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("the hang script did not record its background pid (%v); it never reached the sleeper, so the tree kill was not exercised:\n%s", err, truncForLog(childOutput))
	}
	pid := strings.TrimSpace(string(data))
	if pid == "" {
		t.Fatalf("the recorded pid is empty:\n%s", truncForLog(childOutput))
	}
	out, _ := exec.Command("ps", "-o", "command=", "-p", pid).Output()
	psOutput := strings.TrimSpace(string(out))
	if freshHangSleeperAlive(psOutput) {
		t.Fatalf("the fresh command's child pid %s is still alive after the timeout (%s): the process tree was not killed", pid, psOutput)
	}
	// A pid that answers with some other command line is a recycled pid: our
	// sleeper is gone and the tree kill holds. Logged, not silent, because it is
	// the one case where this check cannot name the process it saw die.
	if psOutput != "" {
		t.Logf("pid %s now runs %q: the sleeper itself is gone, so the tree kill holds", pid, psOutput)
	}
}

// killFreshHangSleeperFromPIDFile kills the sleeper the hang script started if it
// outlived the run (for example when the tree kill was injected out). It checks
// the command before signalling so a recycled pid is left alone.
func killFreshHangSleeperFromPIDFile(t *testing.T, pidFile string) {
	t.Helper()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	pid := strings.TrimSpace(string(data))
	if pid == "" {
		return
	}
	out, _ := exec.Command("ps", "-o", "command=", "-p", pid).Output()
	if !freshHangSleeperAlive(string(out)) {
		return
	}
	_ = exec.Command("kill", "-9", pid).Run()
}
