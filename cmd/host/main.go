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
	"syscall"
	"time"

	"github.com/MisonL/quickrelay/internal/host"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// Seams for tests: the exit-code paths must be observable without sudo and
// without a live relay.
var (
	hostIsElevated     = host.IsElevated
	hostEnsureElevated = host.EnsureElevated
	hostConnect        = host.Connect
)

// closeNoticeWait bounds how long the final status line waits for the read
// loop to record the close reason before falling back to the generic line.
const closeNoticeWait = time.Second

// run is main without process exits so the early exit codes can be tested.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", os.Getenv("QUICKRELAY_SERVER"), "debug-only relay override; release builds bake the URL with -ldflags")
	printServer := fs.Bool("print-server", false, "print the resolved relay URL and exit")
	sessionTTL := fs.Duration("session-ttl", 30*time.Minute, "fallback session lifetime when the relay supplies no deadline")
	auditTimeout := fs.Duration("audit-timeout", 10*time.Second, "how long to wait for a relay audit ack before pausing commands")
	wakeBudget := fs.Duration("wake-budget", 0, "how long to retry the initial registration while the relay wakes (0 uses the built-in default)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	resolved := strings.TrimSpace(*server)
	if resolved == "" {
		resolved = strings.TrimSpace(host.DefaultServerURL)
	}
	if *printServer {
		if resolved == "" {
			fmt.Fprintln(stderr, "host: 本构建未烧录服务端地址")
			return 2
		}
		fmt.Fprintln(stdout, resolved)
		return 0
	}
	if resolved == "" {
		fmt.Fprintln(stderr, "host: 本构建未烧录服务端地址；请使用 --server-url 重新构建，或调试时传 --server")
		return 2
	}

	if !hostIsElevated() {
		fmt.Fprintln(stderr, "host: 需要管理员权限，正在请求提权…")
		handled, err := hostEnsureElevated(args)
		if err != nil {
			fmt.Fprintln(stderr, "host: "+err.Error())
			return 1
		}
		if handled {
			return 0
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ui := host.ConsoleUI{Out: stdout}
	conn, err := hostConnect(ctx, host.Config{ServerURL: resolved, UI: ui, WakeBudget: *wakeBudget})
	if err != nil {
		fmt.Fprintln(stderr, "host: "+err.Error())
		return 1
	}
	defer conn.Close()

	err = host.Serve(ctx, conn, host.Options{
		SessionTTL:   *sessionTTL,
		AuditTimeout: *auditTimeout,
		SFTP:         host.SFTPSubsystem,
		Logger:       log.New(stderr, "host: ", log.LstdFlags),
	})
	if err != nil && ctx.Err() == nil {
		fmt.Fprintln(stderr, "host: "+host.Diagnose(err))
		return 1
	}
	// Print the final line the same way however Serve ended. Serve can return
	// before the read loop stored the relay's close reason, so wait for the
	// connection to settle (bounded by closeNoticeWait) before reading it; a
	// signal short-circuits that wait so Ctrl-C never stalls on the print.
	var reason error
	if ctx.Err() == nil {
		reason = conn.ErrAfter(closeNoticeWait)
	}
	fmt.Fprintln(stdout, endLine(reason))
	return 0
}

// endLine renders the final stdout line. An explained relay reason is a
// complete sentence on its own; anything else keeps the generic prefix.
func endLine(reason error) string {
	if reason == nil {
		return "会话已结束，本程序退出。"
	}
	text, known := host.CloseNotice(reason)
	if known {
		return text
	}
	return "会话已结束：" + text
}
