// Command host is the install-free user-side client. It registers with the relay
// over an outbound WebSocket, shows the pairing code and then serves the
// operators' SSH session until it ends or the process is closed.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/MisonL/quickrelay/internal/host"
)

func main() {
	server := flag.String("server", os.Getenv("QUICKRELAY_SERVER"), "relay server base URL, e.g. https://relay.example.com")
	flag.Parse()
	if *server == "" {
		fmt.Fprintln(os.Stderr, "host: --server or QUICKRELAY_SERVER is required")
		os.Exit(2)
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

	if _, err := conn.WaitApproved(ctx); err != nil {
		if ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "host: "+err.Error())
			os.Exit(1)
		}
		return
	}
	fmt.Fprintln(os.Stdout, "运维已接入，会话结束后本程序会自动退出。")
	<-ctx.Done()
}
