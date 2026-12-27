// Command host is the install-free user-side client. It registers with the
// relay over an outbound WebSocket, shows the pairing code and then serves
// the operators' SSH session until it ends or the process is closed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/MisonL/quickrelay/internal/host"
	"github.com/MisonL/quickrelay/internal/msg"
)

func main() {
	code, ranSession := runWithSession(os.Args[1:], os.Stdout, os.Stderr)
	// On Windows a console program's window closes the moment the process
	// exits, so the final reason would vanish. pauseIfInteractive keeps an
	// interactive window open after a real run; quick exits (help,
	// --print-server, flag errors, the elevation launcher) do not pause, and
	// scripts or redirected output are unaffected.
	if ranSession {
		pauseIfInteractive()
	}
	os.Exit(code)
}

// Seams for tests: the exit-code paths must be observable without sudo and
// without a live relay.
var (
	hostIsElevated     = host.IsElevated
	hostEnsureElevated = host.EnsureElevated
	hostConnect        = host.Connect
	hostLauncherGuard  = host.LauncherGuard
	// exitProcess ends the process from the guard's callback, which runs while the
	// session is live and cannot unwind to main. Tests replace it to observe that
	// path; everywhere else it is os.Exit.
	exitProcess = os.Exit
)

// launcherGuardInterval is how often the elevated host checks whether the process
// that started it is still there. One second is the residue bound the elevated
// process can add on top of the kernel mechanisms (docs/known-limitations.md,
// 「强杀与崩溃路径的进程回收」); a slower poll would leave a root-resident host
// running longer after the user killed the window, a faster one costs a syscall
// per second for the whole session.
const launcherGuardInterval = time.Second

// closeNoticeWait bounds how long the final status line waits for the read
// loop to record the close reason before falling back to the generic line.
const closeNoticeWait = time.Second

// legacyFileAuditEnvDefault reads QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT into the
// flag default. Only the empty value and the exact lowercase literals
// true/1/false/0 are accepted - no case folding, no trimming: a typo like
// "yes" or "ture", a different spelling like "TRUE", or padding like " true "
// must fail at startup rather than quietly select the opposite of what the
// operator wrote (review Y3; the error copy in msg and the docs promise
// exactly this set).
func legacyFileAuditEnvDefault(raw string) (bool, error) {
	switch raw {
	case "":
		return false, nil
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, errors.New(msg.HostFlagLegacyEnvInvalid())
	}
}

// run is main without process exits so the early exit codes can be tested.
func run(args []string, stdout, stderr io.Writer) int {
	code, _ := runWithSession(args, stdout, stderr)
	return code
}

// runWithSession is run plus whether the exit follows a real run (a connect
// attempt or a session) rather than a quick-exit path (help, --print-server,
// flag errors, the elevation launcher). Only the former should hold an
// interactive Windows console open.
func runWithSession(args []string, stdout, stderr io.Writer) (int, bool) {
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), msg.HostUsageHeader())
		fs.PrintDefaults()
	}
	server := fs.String("server", os.Getenv("QUICKRELAY_SERVER"), msg.HostFlagServerUsage())
	printServer := fs.Bool("print-server", false, msg.HostFlagPrintServerUsage())
	sessionTTL := fs.Duration("session-ttl", 30*time.Minute, msg.HostFlagSessionTTLUsage())
	auditTimeout := fs.Duration("audit-timeout", 10*time.Second, msg.HostFlagAuditTimeoutUsage())
	wakeBudget := fs.Duration("wake-budget", 0, msg.HostFlagWakeBudgetUsage())
	launcherPID := fs.Int("launcher-pid", 0, msg.HostFlagLauncherPIDUsage())
	legacyDefault, legacyEnvErr := legacyFileAuditEnvDefault(os.Getenv("QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT"))
	allowLegacyFileAudit := fs.Bool("allow-legacy-file-audit", legacyDefault, msg.HostFlagAllowLegacyFileAuditUsage())
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, false
		}
		return 2, false
	}
	// A malformed environment value fails at startup instead of silently
	// selecting a default: whether the file family is gated is a decision an
	// operator must not get by accident. Unlike cmd/server's rule (an explicit
	// flag wins outright and its env slot is not even parsed), the host
	// validates the env slot unconditionally: a bad value exits 2 even when
	// --allow-legacy-file-audit is given explicitly, so a stale env slot is
	// surfaced at once rather than hiding behind the flag (review Y13; the
	// difference is stated in docs/config.md).
	if legacyEnvErr != nil {
		fmt.Fprintln(stderr, legacyEnvErr)
		return 2, false
	}
	// host takes no positional arguments. Go's flag package stops parsing at
	// the first one, so `host extra --print-server` would otherwise ignore
	// both the stray argument and every flag after it. Reject instead of
	// running with a silently different configuration; the argument itself is
	// not echoed.
	//
	// This rejection is also load-bearing for the sudo relaunch: host.withoutLauncherPID
	// drops the inherited --launcher-pid together with the token that follows it, and
	// it can only do that because no argument here can be a positional in disguise.
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, msg.HostExtraArgs())
		return 2, false
	}

	resolved := strings.TrimSpace(*server)
	if resolved == "" {
		resolved = strings.TrimSpace(host.DefaultServerURL)
	}
	if *printServer {
		if resolved == "" {
			fmt.Fprintln(stderr, msg.HostNoBakedPrintServer())
			return 2, false
		}
		fmt.Fprintln(stdout, resolved)
		return 0, false
	}
	if resolved == "" {
		fmt.Fprintln(stderr, msg.HostNoBakedServer())
		return 2, false
	}

	// The sudo relaunch carries the pid of the process that started it. If that
	// outer host is killed, the elevated copy would otherwise keep running as
	// root with nobody left to end it, so it watches the launcher and exits on
	// its own (item 225 entry 3, see host.LauncherGuard). An ordinary run passes
	// no value and arms nothing; the quick-exit paths above (--print-server, a
	// missing address) never get here, so a stray --launcher-pid cannot end a
	// run that was only going to print something.
	stopLauncherGuard := hostLauncherGuard(*launcherPID, launcherGuardInterval, func() {
		fmt.Fprintln(stderr, msg.HostLauncherGone())
		exitProcess(1)
	})
	defer stopLauncherGuard()

	if !hostIsElevated() {
		fmt.Fprintln(stderr, msg.HostElevationRequested())
		// sudo's default env_reset strips QUICKRELAY_SERVER, so the elevated
		// child would see no address and exit 2. Pass the resolved address as
		// an explicit --server flag instead (prepended so a user-supplied
		// --server later in args stays the effective value, same address).
		// The same stripping erases QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT, which
		// would silently flip the child back to the off default on a session
		// the operator opted in by env (review Y1): carry the outer process's
		// RESOLVED value (env default folded with any explicit flag) as
		// --allow-legacy-file-audit=<t|f>, prepended for the same reason - an
		// explicit flag later in args keeps winning.
		elevated := append([]string{
			"--server", resolved,
			fmt.Sprintf("--allow-legacy-file-audit=%t", *allowLegacyFileAudit),
		}, args...)
		handled, err := hostEnsureElevated(elevated)
		if err != nil {
			// A child that ran and exited non-zero already printed its own
			// reason; propagate its code without a misleading second line.
			var exitErr *host.ExitCodeError
			if errors.As(err, &exitErr) {
				return exitErr.Code, false
			}
			fmt.Fprintln(stderr, diagnosticLine(err))
			return 1, false
		}
		if handled {
			return 0, false
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	var hungUp atomic.Bool
	go func() {
		for sig := range sigCh {
			if sig == syscall.SIGHUP {
				hungUp.Store(true)
			}
			cancel()
			return
		}
	}()

	ui := host.ConsoleUI{Out: stdout}
	conn, err := hostConnect(ctx, host.Config{
		ServerURL: resolved, UI: ui, WakeBudget: *wakeBudget,
		AllowLegacyFileAudit: *allowLegacyFileAudit,
	})
	if err != nil {
		fmt.Fprintln(stderr, diagnosticLine(err))
		return 1, true
	}
	defer conn.Close()

	err = host.Serve(ctx, conn, host.Options{
		SessionTTL:   *sessionTTL,
		AuditTimeout: *auditTimeout,
		SFTP:         host.SFTPSubsystem,
		Logger:       log.New(stderr, "host: ", log.LstdFlags),
	})
	end := serveEndFor(hungUp.Load(), ctx.Err(), err, conn.ErrAfter)
	if end.stderr {
		fmt.Fprintln(stderr, end.line)
	} else {
		fmt.Fprintln(stdout, end.line)
	}
	return end.code, true
}

// serveEndFor renders the final report. A window close (SIGHUP) is its own
// normal end: Serve has already killed the running command tree, and the user
// may not see a normal end line, so it gets a dedicated hint.
func serveEndFor(hungUp bool, ctxErr, serveErr error, settled func(time.Duration) error) serveEnd {
	if hungUp {
		return serveEnd{line: hangupLine}
	}
	return classifyServeEnd(ctxErr, serveErr, settled)
}

// hangupLine is the final line when the host's window/terminal closed (SIGHUP):
// the session ends and any running command has been terminated.
var hangupLine = msg.HostHangupNotice()

// serveEnd is the final report after Serve returns.
type serveEnd struct {
	line   string
	stderr bool
	code   int
}

// classifyServeEnd maps Serve's return and the caller's context to the final
// line. A session that ran out of time (local deadline or the relay's "ttl")
// is a normal end whatever route reported it; a failure keeps the diagnostic
// on stderr with exit 1. A signal (Ctrl-C) keeps the generic line and skips
// the wait, so the process never stalls on exit. Only when the context is
// still alive does it wait (bounded) for the read loop to settle, because
// Serve can return before the relay's close reason lands. A settled reason
// follows the same exit-code policy as a direct error: the relay sends
// FrameClose before closing the stream, so a connection failure
// (heartbeat-timeout, read-failed, a lost relay connection) usually arrives
// here rather than as Serve's return value.
func classifyServeEnd(ctxErr, serveErr error, settled func(time.Duration) error) serveEnd {
	if ctxErr == nil && host.IsSessionEnd(serveErr) {
		return serveEnd{line: endLine(serveErr)}
	}
	if ctxErr == nil && serveErr != nil {
		return serveEnd{line: diagnosticLine(serveErr), stderr: true, code: 1}
	}
	var reason error
	if ctxErr == nil {
		reason = settled(closeNoticeWait)
	}
	// A signal can land inside the settle window; the read loop then stores
	// context.Canceled, which must not leak into the user-facing line.
	if errors.Is(reason, context.Canceled) {
		reason = nil
	}
	if reason != nil && !host.IsSessionEnd(reason) {
		return serveEnd{line: diagnosticLine(reason), stderr: true, code: 1}
	}
	return serveEnd{line: endLine(reason)}
}

// diagnosticLine puts exactly one "host: " prefix on a failure line; errors
// from the host package already carry it.
func diagnosticLine(err error) string {
	text := host.Diagnose(err)
	if strings.HasPrefix(text, "host: ") {
		return text
	}
	return "host: " + text
}

// endLine renders the final stdout line. An explained relay reason is a
// complete sentence on its own; anything else keeps the generic prefix.
func endLine(reason error) string {
	if reason == nil {
		return msg.HostSessionEnded()
	}
	text, known := host.CloseNotice(reason)
	if known {
		return text
	}
	return msg.HostSessionEndedReason(text)
}
