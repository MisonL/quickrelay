package host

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
// computed code.
func psFreshScript(command string) string {
	return psExitScript(command) + "exit $__qr_exit\n"
}
