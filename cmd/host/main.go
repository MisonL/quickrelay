// Command host is the install-free user-side client. It registers with the
// relay over an outbound WebSocket, shows the pairing code and then serves
// the operators' SSH session until it ends or the process is closed.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MisonL/quickrelay/internal/host"
)

func main() {
	server := flag.String("server", os.Getenv("QUICKRELAY_SERVER"), "relay server base URL, e.g. https://relay.example.com")
	sessionTTL := flag.Duration("session-ttl", 30*time.Minute, "maximum session lifetime before the host exits")
	flag.Parse()
	if *server == "" {
		fmt.Fprintln(os.Stderr, "host: --server or QUICKRELAY_SERVER is required")
		os.Exit(2)
	}

	if !host.IsElevated() {
		fmt.Fprintln(os.Stderr, "host: 需要管理员权限，正在请求提权…")
		handled, err := host.EnsureElevated(os.Args[1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "host: "+err.Error())
			os.Exit(1)
		}
		if handled {
			return
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ui := host.ConsoleUI{Out: os.Stdout}
	conn, err := host.Connect(ctx, host.Config{ServerURL: *server, UI: ui})
	if err != nil {
		fmt.Fprintln(os.Stderr, "host: "+err.Error())
		os.Exit(1)
	}
	defer conn.Close()

	err = host.Serve(ctx, conn, host.Options{
		SessionTTL: *sessionTTL,
		Audit:      host.NewReporter(conn),
		SFTP:       host.SFTPSubsystem,
	})
	if err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "host: "+err.Error())
		os.Exit(1)
	}
	fmt.Fprintln(os.Stdout, "会话已结束，本程序退出。")
}
