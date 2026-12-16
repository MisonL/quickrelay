// Command agent is the operator-side CLI. It carries no secrets: the
// authorisation material is the one-time remote link issued by the console.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/MisonL/quickrelay/internal/agent"
)

const usage = `用法: agent connect <远程链接> [--fresh]

子命令:
  connect   使用控制台签发的一次性远程链接接入用户机

会话内命令:
  裸行 exec <命令>（单行糖） | push <本地> <远程> | pull <远程> <本地> | quit
  JSON 行 {"op":"exec","id":1,"cmd":"多行脚本..."} 可承载完整多行命令
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// Seams for tests: the connect and session error paths map to exit codes.
var (
	agentConnect    = agent.Connect
	agentRunSession = func(sess *agent.Session, in io.Reader, out io.Writer) error {
		return sess.Run(in, out)
	}
)

// run is main without process exits so exit codes can be tested in-process.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "connect":
		fs := flag.NewFlagSet("connect", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fresh := fs.Bool("fresh", false, "所有 exec 使用一次性进程，而不是持久 shell")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		link := fs.Arg(0)
		if link == "" {
			fmt.Fprintln(stderr, "agent: 缺少远程链接")
			fmt.Fprint(stderr, usage)
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		sess, err := agentConnect(ctx, link)
		if err != nil {
			fmt.Fprintln(stderr, diagnosticError(err))
			if errors.Is(err, agent.ErrInvalidRemoteLink) || errors.Is(err, agent.ErrTokenRejected) {
				return 2
			}
			return 1
		}
		defer sess.Close()
		sess.Fresh = *fresh
		if err := agentRunSession(sess, stdin, stdout); err != nil {
			fmt.Fprintln(stderr, diagnosticError(err))
			return 1
		}
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "agent: 未知子命令 %q\n", args[0])
		fmt.Fprint(stderr, usage)
		return 2
	}
}

// diagnosticError puts exactly one "agent: " prefix on a failure line;
// errors from the agent package already carry it.
func diagnosticError(err error) string {
	text := err.Error()
	if strings.HasPrefix(text, "agent: ") {
		return text
	}
	return "agent: " + text
}
