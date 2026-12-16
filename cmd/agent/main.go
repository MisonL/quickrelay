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
	"time"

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
	// signalGrace bounds how long the SIGTERM path waits for the session loop to
	// stop before forcing the process out.
	signalGrace = 3 * time.Second
)

// agentError prefixes an error with "agent: " unless it already carries that
// prefix (or a more specific one), so internal errors do not double up as
// "agent: agent: …".
func agentError(err error) string {
	text := err.Error()
	if strings.HasPrefix(text, "agent: ") {
		return text
	}
	return "agent: " + text
}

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
			// A refused link carries a next-step hint; the connect-phase
			// context cancel (Ctrl-C/SIGTERM before the session exists) is not a
			// failure worth an error line beyond the message below.
			var tokenErr *agent.TokenError
			if errors.As(err, &tokenErr) {
				fmt.Fprintln(stderr, agentError(errors.New(agent.TokenRejectedNotice(tokenErr.Reason))))
			} else {
				fmt.Fprintln(stderr, agentError(err))
			}
			if errors.Is(err, agent.ErrInvalidRemoteLink) || errors.Is(err, agent.ErrTokenRejected) {
				return 2
			}
			return 1
		}
		defer sess.Close()
		sess.Fresh = *fresh

		// After the session is up, Ctrl-C interrupts the current command and
		// keeps the REPL open; SIGTERM sends a bye and ends the session
		// normally. The connect-phase notifier is stopped so it cannot race
		// these handlers.
		stop()
		handleSessionSignals(sess)

		if err := agentRunSession(sess, stdin, stdout); err != nil {
			if errors.Is(err, agent.ErrTerminated) {
				return 0
			}
			fmt.Fprintln(stderr, agentError(err))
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

// handleSessionSignals routes Ctrl-C to an interrupt of the current command and
// SIGTERM to a normal session end. A SIGTERM that the loop does not honour
// within signalGrace force-exits, so a wedged shell never traps the process.
// The returned channel closes once the handlers are installed, so tests can
// wait before sending a signal.
func handleSessionSignals(sess *agent.Session) (ready <-chan struct{}) {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	r := make(chan struct{})
	close(r)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-sess.Done():
				return
			case sig := <-ch:
				if sig == syscall.SIGTERM {
					go func() {
						sess.Terminate()
						select {
						case <-sess.Done():
						case <-time.After(signalGrace):
							os.Exit(1)
						}
					}()
					continue
				}
				sess.Interrupt()
			}
		}
	}()
	return r
}
