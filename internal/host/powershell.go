package host

import "os/exec"

// PowerShell command wrapping shared by the Windows shell backend and the
// cross-platform pwsh tests. The exit code follows three rules, in order:
//
//  1. A native command's non-zero $LASTEXITCODE passes through unchanged.
//  2. Otherwise, any error added by the script (the $Error count delta)
//     yields 1, even if the final statement succeeded.
//  3. Otherwise the final statement's success status maps to 0 or 1.
//
// The error baseline is captured immediately before the measured command, so
// errors left over from earlier commands never leak into the next result.
const psExitPrelude = "$__qr_ok = $?\n" +
	"$__qr_native = $LASTEXITCODE\n" +
	"$__qr_new_errors = $Error.Count - $__qr_error_base\n" +
	"$__qr_exit = if ($null -ne $__qr_native -and $__qr_native -ne 0) { $__qr_native } " +
	"elseif ($__qr_new_errors -gt 0 -or -not $__qr_ok) { 1 } else { 0 }\n"

// Windows PowerShell 5.1 talks to the console in the system ANSI/OEM code
// page (GBK on Chinese Windows) unless told otherwise, which misdecodes the
// UTF-8 commands the host writes to stdin and encodes output in the local
// code page. These switches run before any measured command, emit no output,
// and leave the error baseline untouched, so they cannot change exit codes.
const (
	psUTF8InputStatement  = "[Console]::InputEncoding=[System.Text.Encoding]::UTF8;"
	psUTF8OutputStatement = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
	// psUTF8ConsolePreamble is written once to the persistent shell's stdin
	// before the first command: it switches both the stdin decoder and the
	// stdout encoder, including the console code page native children inherit.
	psUTF8ConsolePreamble = psUTF8InputStatement + " " + psUTF8OutputStatement + "\n"
)

// psCommand builds a powershell.exe invocation for either the persistent
// shell (script "-") or a one-shot exec. -NonInteractive is required in both
// modes: Windows PowerShell 5.1 with a piped stdin otherwise drives its
// interactive line reader, which raises an error on every read (adding $Error
// records that turn every clean cmdlet success into exit 1) and decodes the
// host's UTF-8 commands with the console code page.
func psCommand(script string) *exec.Cmd {
	return exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script)
}

// psExitScript frames one command with the baseline and exit-code epilogue.
func psExitScript(command string) string {
	return "$global:LASTEXITCODE = $null\n" +
		"$__qr_error_base = $Error.Count\n" +
		command + "\n" +
		psExitPrelude
}

// psWrapCommand frames a persistent-shell command and appends the sentinel.
func psWrapCommand(command, sentinel string) string {
	return psExitScript(command) +
		"Write-Output (\"`n\" + \"" + sentinel + "\" + $__qr_exit)\n"
}

// psFreshScript frames a one-shot PowerShell invocation that exits with the
// computed code. A one-shot invocation has no stdin to decode, but its output
// still needs the UTF-8 switch: on Chinese Windows the default code page would
// deliver cmdlet and native output as GBK bytes.
func psFreshScript(command string) string {
	return psUTF8OutputStatement + "\n" + psExitScript(command) + "exit $__qr_exit\n"
}
