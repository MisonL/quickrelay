// Command host is the install-free user-side client. It registers with the
// relay over an outbound WebSocket, shows the pairing code and then serves
// the operators' SSH session until it ends or the process is closed.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/MisonL/quickrelay/internal/host"
)

func main() {
	server := flag.String("server", os.Getenv("QUICKRELAY_SERVER"), "debug-only relay override; release builds bake the URL with -ldflags")
	printServer := flag.Bool("print-server", false, "print the resolved relay URL and exit")
	sessionTTL := flag.Duration("session-ttl", 30*time.Minute, "fallback session lifetime when the relay supplies no deadline")
	auditTimeout := flag.Duration("audit-timeout", 10*time.Second, "how long to wait for a relay audit ack before pausing commands")
	flag.Parse()

	resolved := strings.TrimSpace(*server)
	if resolved == "" {
		resolved = strings.TrimSpace(host.DefaultServerURL)
	}
	if *printServer {
		if resolved == "" {
			fmt.Fprintln(os.Stderr, "host: 本构建未烧录服务端地址")
			os.Exit(2)
		}
		fmt.Println(resolved)
		return
	}
	if resolved == "" {
		fmt.Fprintln(os.Stderr, "host: 本构建未烧录服务端地址；请使用 --server-url 重新构建，或调试时传 --server")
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
	conn, err := host.Connect(ctx, host.Config{ServerURL: resolved, UI: ui})
	if err != nil {
		fmt.Fprintln(os.Stderr, "host: "+err.Error())
		os.Exit(1)
	}
	defer conn.Close()

	err = host.Serve(ctx, conn, host.Options{
		SessionTTL:   *sessionTTL,
		AuditTimeout: *auditTimeout,
		SFTP:         host.SFTPSubsystem,
		Logger:       log.New(os.Stderr, "host: ", log.LstdFlags),
	})
	if err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "host: "+err.Error())
		os.Exit(1)
	}
	if reason := conn.Err(); reason != nil {
		fmt.Fprintln(os.Stdout, "会话已结束："+reason.Error())
	} else {
		fmt.Fprintln(os.Stdout, "会话已结束，本程序退出。")
	}
}
