// Command agent is the operator-side CLI. It carries no secrets: the
// authorisation material is the one-time remote link issued by the console.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/MisonL/quickrelay/internal/agent"
)

const usage = `用法: agent connect <远程链接> [--fresh]

子命令:
  connect   使用控制台签发的一次性远程链接接入用户机

会话内命令: exec [--fresh] <命令> | push <本地> <远程> [--force] |
pull <远程> <本地> [--force] | quit
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "connect":
		fs := flag.NewFlagSet("connect", flag.ExitOnError)
		fresh := fs.Bool("fresh", false, "在一次性进程中执行命令，而不是持久 shell")
		_ = fs.Parse(os.Args[2:])
		link := fs.Arg(0)
		if link == "" {
			fmt.Fprintln(os.Stderr, "agent: 缺少远程链接")
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		sess, err := agent.Connect(ctx, link)
		if err != nil {
			fmt.Fprintln(os.Stderr, "agent: "+err.Error())
			if errors.Is(err, agent.ErrInvalidRemoteLink) || errors.Is(err, agent.ErrTokenRejected) {
				os.Exit(2)
			}
			os.Exit(1)
		}
		defer sess.Close()
		sess.Fresh = *fresh
		if err := sess.Run(stdinReader{}, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "agent: "+err.Error())
			os.Exit(1)
		}
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "agent: 未知子命令 %q\n", os.Args[1])
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

type stdinReader struct{}

func (stdinReader) Read(p []byte) (int, error) { return os.Stdin.Read(p) }
