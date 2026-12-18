package host

import (
	"encoding/base64"
	"os/exec"
)

// PowerShell command wrapping shared by the Windows shell backend and the
// cross-platform pwsh tests. The exit code follows three rules, in order:
//
//  1. A native command's non-zero $LASTEXITCODE passes through unchanged.
//  2. Otherwise, any error recorded while the command ran ($Error is cleared
//     immediately before it) yields 1, even if the final statement succeeded.
//  3. Otherwise the final statement's success status maps to 0 or 1.
//
// The command's own error set is measured by clearing $Error first rather than
// by subtracting a baseline count: $Error is a rolling buffer capped at 256
// entries, so once it is saturated the count stops growing and a count delta
// reports 0 for every later failure (reproduced on pwsh 7.5.4: after 300
// errors, `Get-Item <missing>` came back as exit 0). Clearing keeps the
// "errors from earlier commands never leak into the next result" property the
// baseline was there for, and survives the cap.
const psExitPrelude = "$__qr_ok = $?\n" +
	"$__qr_native = $LASTEXITCODE\n" +
	"$__qr_exit = if ($null -ne $__qr_native -and $__qr_native -ne 0) { $__qr_native } " +
	"elseif ($Error.Count -gt 0 -or -not $__qr_ok) { 1 } else { 0 }\n"

// Windows PowerShell 5.1 encodes redirected stdout in the console code page
// (GBK/936 on Chinese Windows) unless told otherwise, so the persistent shell
// switches the console output encoding to UTF-8 once before the first command.
// The console input encoding is deliberately left alone: `-Command -` creates
// its stdin reader with the console code page at process start and ignores a
// later [Console]::InputEncoding change, and the console code page is shared
// with every other process on the console. Commands instead travel over stdin
// as pure ASCII base64 lines (see psWrapCommand), which decode the same under
// any code page.
const (
	psUTF8OutputStatement = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
	// psUTF8ConsolePreamble is written once to the persistent shell's stdin
	// before the first command: it switches the stdout encoder and the console
	// code page native children inherit.
	psUTF8ConsolePreamble = psUTF8OutputStatement + "\n"
)

// psCommand builds a powershell.exe invocation for either the persistent
// shell (script "-") or a one-shot exec (script passed on the command line).
//
// In the persistent mode the script arrives line by line on a piped stdin;
// -NonInteractive is required there because Windows PowerShell 5.1 otherwise
// drives its interactive line reader, which raises an error on every read and
// adds $Error records that turn every clean cmdlet success into exit 1.
//
// The fresh mode passes the script as the -Command argument, so it never
// reads a script from stdin; -NonInteractive makes interactive prompts such as
// Read-Host or -Confirm fail fast instead of waiting on a stdin nobody writes
// (the exec protocol has no stdin), and keeps both modes on the same
// invocation.
func psCommand(script string) *exec.Cmd {
	return exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script)
}

// psExitScript frames one command with the error-set reset and the exit-code
// epilogue. $Error.Clear() runs inside the same statement sequence as the
// command, before it, so only this command's errors are visible to the epilogue.
func psExitScript(command string) string {
	return "$global:LASTEXITCODE = $null\n" +
		"$Error.Clear()\n" +
		command + "\n" +
		psExitPrelude
}

// psWrapCommand frames a persistent-shell command and appends the sentinel.
//
// Windows PowerShell 5.1 executes `-Command -` stdin line by line and decodes
// each line with the console code page, so the command is sent as one ASCII
// line: its UTF-8 bytes are base64-encoded, rebuilt into a script block inside
// PowerShell, and dot-sourced so variables, functions and the working
// directory persist across commands. Because every wrapper line is a complete
// single-line statement, multi-line commands (blocks, here-strings) work
// again, and a parse error or throw inside the command is caught and reported
// as a non-terminating error so the $Error delta rule yields exit 1 while the
// shell stays alive. A terminating `exit N` inside a command still ends the
// PowerShell process, as before.
func psWrapCommand(command, sentinel string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(command))
	script := "try { $__qr_sb = [scriptblock]::Create([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('" +
		encoded + "'))); . $__qr_sb } catch { Write-Error -ErrorRecord $_ }"
	return psExitScript(script) +
		"Write-Output (\"`n\" + \"" + sentinel + "\" + $__qr_exit)\n"
}

// psFreshScript frames a one-shot PowerShell invocation that exits with the
// computed code. A one-shot invocation has no stdin to decode, but its output
// still needs the UTF-8 switch: on Chinese Windows the default code page would
// deliver cmdlet and native output as GBK bytes.
func psFreshScript(command string) string {
	return psUTF8OutputStatement + "\n" + psExitScript(command) + "exit $__qr_exit\n"
}
