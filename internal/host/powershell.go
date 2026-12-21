package host

import (
	"encoding/base64"
	"encoding/binary"
	"os/exec"
	"strings"
	"unicode/utf16"
)

// PowerShell command wrapping shared by the Windows shell backend and the
// cross-platform pwsh tests. The exit code follows these rules, in order:
//
//  1. A native command's non-zero $LASTEXITCODE passes through unchanged.
//  2. Otherwise, any PowerShell error recorded while the command ran ($Error
//     is cleared immediately before it) yields 1, even if the final statement
//     succeeded. A native command's own stderr diagnostics are not PowerShell
//     errors and are left out of that count.
//  3. Otherwise, when a native command ran and succeeded, the command is a
//     success: its exit code is authoritative and the final statement's
//     success status is not consulted. Windows PowerShell 5.1 flips $? when a
//     native command writes to stderr, so a command that only printed a
//     diagnostic would otherwise be reported as failed.
//  4. Otherwise the final statement's success status maps to 0 or 1.
//
// The command's own error set is measured by clearing $Error first rather than
// by subtracting a baseline count: $Error is a rolling buffer capped at 256
// entries, so once it is saturated the count stops growing and a count delta
// reports 0 for every later failure (reproduced on pwsh 7.5.4: after 300
// errors, `Get-Item <missing>` came back as exit 0). Clearing keeps the
// "errors from earlier commands never leak into the next result" property the
// baseline was there for, and survives the cap.
//
// The native diagnostics are filtered by their FullyQualifiedErrorId
// ("NativeCommandError"): that is the id a native command's stderr gets when
// it is merged into the error stream. Windows PowerShell 5.1 records those
// in $Error, so they would otherwise count as PowerShell failures; pwsh 7
// builds the same ErrorRecord for a merged stderr too but does not put it in
// $Error. Without a merged error stream the native stderr passes straight
// through to the process's stderr as text and no record is produced at all.
//
// The $Error count alone cannot be trusted: $Error is a rolling buffer
// capped at 256 entries, and on Windows PowerShell 5.1 the native command's
// stderr - when it is merged into the error stream - fills it with
// NativeCommandError records, so a real error from earlier in the command
// can be pushed out of the buffer by 256 lines of native diagnostics, and
// the filter then finds nothing left. Only a merged stderr produces those
// records: the persistent wrapper does not merge the native stderr, so it
// passes straight through to the process's stderr.
//
// So both wrappers count the real errors where they happen, and the larger
// of the two counts decides. The fresh wrapper merges the error stream into
// its pipeline and counts the records there (see psFreshErrorText); the
// persistent wrapper collects them through -ErrorVariable, which leaves the
// error stream alone (see psErrorCaptureStart). The $Error count stays in
// the rule because an error suppressed with -ErrorAction SilentlyContinue
// never reaches the pipeline but still lands in $Error.
const psExitPrelude = "$__qr_native = $LASTEXITCODE\n" +
	"$__qr_errs = @($Error | Where-Object { $_.FullyQualifiedErrorId -notlike 'NativeCommandError*' }).Count\n" +
	"if ($null -ne $global:__qr_real_errors -and $global:__qr_real_errors -gt $__qr_errs) { $__qr_errs = $global:__qr_real_errors }\n" +
	"$__qr_exit = if ($null -ne $__qr_native -and $__qr_native -ne 0) { $__qr_native } " +
	"elseif ($__qr_errs -gt 0) { 1 } " +
	"elseif (-not $__qr_ok -and $null -eq $__qr_native) { 1 } else { 0 }\n"

// Windows PowerShell 5.1 encodes redirected stdout in the console code page
// (GBK/936 on Chinese Windows) unless told otherwise, so the persistent shell
// switches the console output encoding to UTF-8 once before the first command.
// That switch lands on the shared console, not on the child alone, so the host
// records the code page before the child starts and puts it back once the
// child is gone (consolecp.go).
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

// psCommand builds a powershell.exe invocation for the persistent shell. Its
// script is read from stdin (`-Command -`) and the process stays open across
// commands. The fresh one-shot mode is built differently: its framing script
// rides the command line as a small -EncodedCommand and only the user command
// travels over stdin (see psFreshCommand).
//
// -NonInteractive is required because Windows PowerShell 5.1 otherwise drives
// its interactive line reader, which raises an error on every read and adds
// $Error records that turn every clean cmdlet success into exit 1. It also
// makes interactive prompts such as Read-Host or -Confirm fail fast.
//
// Nothing about the command may ride the command line any more: CreateProcess
// caps the whole command line at 32767 characters, while proto.MaxCommandBytes
// allows a 60 KiB command (and base64 makes the wrapper line longer still).
func psCommand(script string) *exec.Cmd {
	return exec.Command("powershell.exe", psArgs(script)...)
}

// psArgs is the powershell.exe argument list shared by the persistent and
// fresh invocations.
func psArgs(script string) []string {
	return []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script}
}

// psFreshCommand builds the one-shot PowerShell invocation for exe
// (powershell.exe on Windows, pwsh in the cross-platform tests). The framing
// script (output encoding, exit-code epilogue) rides the command line as a
// small -EncodedCommand, and the user command travels over stdin as one
// ASCII base64 line, so its size stays off the CreateProcess command line
// (proto.MaxCommandBytes is 60 KiB, while the command line caps at 32767
// characters) without the console code page being able to corrupt it.
//
// -OutputFormat Text asks for plain text output. It covers the success stream
// on pwsh, where the error stream is text by default anyway; on Windows
// PowerShell 5.1 it does not reach the error stream, so the wrapper routes
// the error records to stderr as text itself (see psFreshErrorText). The
// exit-code rules are unaffected either way: $?, $LASTEXITCODE and $Error are
// the same whether the error records are serialized or written as text.
//
// The stdin route needs the split: with `-Command -` the wrapper itself was
// the stdin script, so a command that read stdin (for example
// [Console]::In.ReadToEnd()) consumed the wrapper's own epilogue lines and
// the exit code was never computed (a failing command exited 0). The wrapper
// reads stdin to EOF before running the command, so the command's own reads
// see an exhausted stream instead of the framing.
func psFreshCommand(exe, command string) *exec.Cmd {
	cmd := exec.Command(exe,
		"-NoLogo", "-NoProfile", "-NonInteractive",
		"-OutputFormat", "Text",
		"-EncodedCommand", encodePowerShellCommand(psFreshWrapper))
	cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString([]byte(command)) + "\n")
	return cmd
}

// psErrorCaptureStart and psErrorCaptureEnd bracket the persistent wrapper's
// error capture.
//
// $Error is a rolling buffer capped at 256 entries, so a real error can be
// pushed out of it before the epilogue reads it: on Windows PowerShell 5.1
// the native stderr - when it is merged into the error stream - fills the
// buffer with NativeCommandError records, and on any host 256+ errors do
// the same. The fresh wrapper counts the real errors
// where they happen, in the merged pipeline (see psFreshErrorText). The
// persistent wrapper cannot merge the error stream into the pipeline without
// routing the command's stdout through it - the stdout has to reach the
// agent unchanged - so it counts them where the cmdlet reports them instead:
// -ErrorVariable collects the error records of every cmdlet the command
// runs, and the count does not depend on $Error's buffer.
//
// The variable name is fully qualified (global:) because a cmdlet that runs
// in a nested scope would otherwise append to a local copy of the variable
// and the count would be lost. The default is put back afterwards, so the
// command does not inherit it - and a command that set the default itself
// keeps its own value.
//
// $PSDefaultParameterValues is user-owned: a command may set it to $null or
// remove it, and indexing the null value raises a wrapper error that would
// fail that command and every later command of the session. The capture
// therefore only touches it when it is a dictionary, and the restore is
// skipped the same way; without the dictionary the verdict falls back to the
// $Error count (rule two), which still sees every non-native error.
//
// While the command runs, a *:ErrorVariable default the operator set
// themselves is shadowed by this capture: -ErrorVariable takes one name and
// the wrapper has to use it to see the records. The default is restored
// afterwards, so later commands see the operator's value again; the README's
// exit-code section lists the shadow as a known limit. A cmdlet-specific key
// (for example Get-Item:ErrorVariable) is worse: PowerShell treats the two
// defaults as conflicting and ignores both - the operator's variable stays
// empty too - and prints one WARNING per matching cmdlet invocation to the
// command's output. That cmdlet's errors then miss the capture, so the
// verdict falls back to the $Error count (pwsh 7.5.4 probe, both write
// orders: usr=0 caught=0 err=1, no flood still 1, after a 256-record flood
// 0).
//
// An error that -ErrorAction Ignore swallowed is not collected (the cmdlet
// never reports it), so the boundary the exit-code rules document - an
// ignored failure after a successful native command stays a success - still
// holds. An error that -ErrorAction SilentlyContinue swallowed is collected
// and lands in $Error as well, which is the same verdict either way.
// psErrorCount computes the number of real PowerShell errors from the
// records the wrapper collected. Only error records count: a command that
// assigns to the collected list itself must not turn into a failure. A
// terminating error the command caught itself is reported to -ErrorVariable
// as an ActionPreferenceStopException rather than an ErrorRecord (pwsh
// 7.5.4: `try { Get-Item <missing> -ErrorAction Stop } catch {}` hands the
// variable the exception, whose FullyQualifiedErrorId is empty), so that
// type counts too - otherwise a later error flood that pushes the record out
// of $Error would drop the verdict to 0. A `throw` the command caught
// reaches neither the variable nor the stream, but the terminating error
// still lands in $Error, so without a flood the $Error path reports it and a
// flood pushes the verdict back to 0; the fresh pipeline never sees a caught
// error at all. The README lists both boundaries, and the collection being
// independent of $Error is why `$Error.Clear()` after a caught -EA Stop
// keeps the persistent verdict at 1 while fresh reports 0. The records
// are walked in place instead of being filtered into a new array, so the
// epilogue does not copy the whole collection; the collection itself is
// dropped once the command ends (the next capture start would replace it
// anyway).
//
// The collected list is not bounded: -ErrorVariable appends on its own and
// has no cap, so it grows linearly with the errors of one command. That is
// the persistent path's documented boundary (README, known limits); the fresh
// wrapper bounds its own pipeline collection instead (psFreshErrorCap).
const psErrorCount = "$global:__qr_real_errors = 0\n" +
	"foreach ($__qr_e in $global:__qr_caught) { " +
	"if (($__qr_e -is [System.Management.Automation.ErrorRecord] -and $__qr_e.FullyQualifiedErrorId -notlike 'NativeCommandError*') -or " +
	"($__qr_e -is [System.Management.Automation.ActionPreferenceStopException])) { $global:__qr_real_errors++ } }\n" +
	"$global:__qr_caught = $null\n"

const psErrorCaptureStart = "$global:__qr_caught = @()\n" +
	"$global:__qr_errvar_set = $PSDefaultParameterValues -is [System.Collections.IDictionary]\n" +
	"$global:__qr_prev_errvar = if ($global:__qr_errvar_set) { $PSDefaultParameterValues['*:ErrorVariable'] } else { $null }\n" +
	"if ($global:__qr_errvar_set) { $PSDefaultParameterValues['*:ErrorVariable'] = '+global:__qr_caught' }\n"

const psErrorCaptureEnd = "if ($global:__qr_errvar_set -and $PSDefaultParameterValues -is [System.Collections.IDictionary] -and $PSDefaultParameterValues['*:ErrorVariable'] -eq '+global:__qr_caught') { " +
	"if ($null -eq $global:__qr_prev_errvar) { $PSDefaultParameterValues.Remove('*:ErrorVariable') } " +
	"else { $PSDefaultParameterValues['*:ErrorVariable'] = $global:__qr_prev_errvar } }\n" +
	psErrorCount

// psExitScript frames one command with the error-set reset and the exit-code
// epilogue. $Error.Clear() runs inside the same statement sequence as the
// command, before it, so only this command's errors are visible to the epilogue.
func psExitScript(command string) string {
	return "$global:LASTEXITCODE = $null\n" +
		"$Error.Clear()\n" +
		psErrorCaptureStart +
		command + "\n" +
		"$__qr_ok = $?\n" +
		psErrorCaptureEnd +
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
	return psExitScript(psDecodedCommandLine(command)) +
		"Write-Output (\"`n\" + \"" + sentinel + "\" + $__qr_exit)\n"
}

// psDecodedCommandLine frames one command as a single complete statement: its
// UTF-8 bytes are base64-encoded, rebuilt into a script block inside
// PowerShell and dot-sourced, so multi-line commands survive a line-by-line
// stdin reader and shell state persists in the persistent mode. A parse error
// or throw is caught and reported as a non-terminating error, so the epilogue
// yields exit 1 while the shell stays alive.
//
// The command runs with [Console]::In replaced by the null reader and restored
// afterwards. Without that, a command that reads its standard input
// (for example [Console]::In.ReadToEnd()) consumes the wrapper's own following
// lines — the epilogue and the sentinel — because the persistent shell takes
// its script from the same stdin pipe the host writes commands to; the command
// then never reports and every later command on the session hangs. The null
// reader is the PowerShell counterpart of the POSIX wrapper's `</dev/null`.
// Residual gap, same shape as the documented POSIX caveat: a native child
// process inherits the real handle and can still read the pipe, and shell
// internals that captured [Console]::In before the swap are unaffected.
func psDecodedCommandLine(command string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(command))
	return "try { $__qr_in = [Console]::In; [Console]::SetIn([System.IO.TextReader]::Null); " +
		"try { $__qr_sb = [scriptblock]::Create([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('" +
		encoded + "'))); . $__qr_sb } finally { [Console]::SetIn($__qr_in) } } catch { Write-Error -ErrorRecord $_ }"
}

// psFreshErrorText is the fresh wrapper's error routing.
//
// Windows PowerShell 5.1 serializes everything that reaches a redirected
// stderr as CLIXML ("#< CLIXML" / "<Objs ...>"), and there its -OutputFormat
// only covers the success stream: an operator would read an XML envelope
// instead of the error text. So the wrapper merges the command's error stream
// into the pipeline (2>&1), writes each ErrorRecord's text to stderr itself,
// and lets every other object flow to stdout unchanged. The catch branch
// writes text for the same reason: a Write-Error there would be serialized
// again. Progress records are silenced because 5.1 puts them in the same
// envelope, and a progress bar cannot be rendered through the line protocol
// anyway. pwsh 7 produces the same text either way, so one shape works on
// both hosts.
// The real errors are counted here, where they are seen: the pipeline sees
// every error record the command produced, and the count does not depend on
// $Error's 256-entry rolling buffer (see psExitPrelude). A native command's
// stderr diagnostics are counted apart: they are not PowerShell errors.
//
// The records go into a List and are added one by one: the array append this
// replaced (`$list = $list + @($_)`) copies the whole array per error, so the
// work grew with the square of the error count (direct measurement on pwsh
// 7.5.4: 20000 appends took 7-10s on their own, and the wrapper's 20000-error
// run took 82-134s against 16-36s with the list). The list is capped at
// psFreshErrorCap entries - the verdict only asks whether there was at least
// one error - and the collection only runs while the variable still holds the
// wrapper's own list: a command that assigns `$global:__qr_caught = 5` must
// not turn the add into an op_Addition error that replaces the command's own
// error text on stderr. With the collection skipped the verdict falls back to
// the $Error count, which still sees the error.
const psFreshErrorCap = "64"

const psFreshErrorText = "$ProgressPreference = 'SilentlyContinue'\n" +
	"$global:__qr_caught = [System.Collections.Generic.List[object]]::new()\n" +
	"try { $__qr_sb = [scriptblock]::Create($__qr_cmd); . $__qr_sb 2>&1 | " +
	"ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { " +
	"if ($_.FullyQualifiedErrorId -notlike 'NativeCommandError*') { " +
	"if ($global:__qr_caught -is [System.Collections.Generic.List[object]] -and $global:__qr_caught.Count -lt " + psFreshErrorCap + ") { $global:__qr_caught.Add($_) } }; " +
	"[Console]::Error.WriteLine($_.ToString()) } else { $_ } } } " +
	"catch { " +
	"if ($global:__qr_caught -is [System.Collections.Generic.List[object]] -and $global:__qr_caught.Count -lt " + psFreshErrorCap + ") { $global:__qr_caught.Add($_) }; " +
	"[Console]::Error.WriteLine($_.ToString()) }"

// psFreshWrapper is the one-shot framing script delivered through
// -EncodedCommand: it switches the output encoding to UTF-8 (on Chinese
// Windows the default code page would deliver cmdlet and native output as GBK
// bytes), reads the user command from stdin as one ASCII base64 line, decodes
// its UTF-8 bytes, resets the error set, runs it (with the error stream routed
// to plain text, see psFreshErrorText) and exits with the computed code.
// Reading stdin completely before the command runs is what keeps a
// stdin-reading command (or a native child that reads it) from consuming the
// framing: the stream is already at EOF.
const psFreshWrapper = psUTF8OutputStatement + "\n" +
	"$__qr_line = [Console]::In.ReadToEnd().Trim()\n" +
	"$__qr_cmd = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($__qr_line))\n" +
	"$global:LASTEXITCODE = $null\n" +
	"$Error.Clear()\n" +
	psFreshErrorText + "\n" +
	"$__qr_ok = $?\n" +
	psErrorCount +
	psExitPrelude +
	"exit $__qr_exit\n"

// encodePowerShellCommand encodes a script for -EncodedCommand: base64 of its
// UTF-16LE bytes, the shape both Windows PowerShell 5.1 and pwsh decode.
func encodePowerShellCommand(script string) string {
	units := utf16.Encode([]rune(script))
	raw := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(raw)
}
