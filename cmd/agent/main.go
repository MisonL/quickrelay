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

const usage = `用法: agent connect [--fresh] <远程链接>

子命令:
  connect   使用控制台签发的一次性远程链接接入用户机
            --fresh：所有 exec 使用一次性进程，而不是持久 shell（可写在链接前或后）

会话内命令:
  裸行 exec <命令>（单行糖） | push <本地> <远程> [--force] | pull <远程> <本地> [--force] | quit
  --force：目标已存在时允许覆盖（默认拒绝）；JSON 请求用 "force":true
  JSON 行 {"op":"exec","id":1,"cmd":"多行脚本..."} 可承载完整多行命令
`

var (
	errMissingLink = errors.New("agent: 缺少远程链接")
	errExtraArgs   = errors.New("agent: 多余的参数，connect 只接受一个远程链接")
)

// parseConnectArgs parses the arguments after "connect". Go's flag package
// stops at the first positional argument, so `connect <link> --fresh` would
// otherwise leave --fresh as a second positional argument that is silently
// ignored. Flags are collected from anywhere before "--" and parsed first;
// everything after "--" is positional. More than one positional argument is
// an error instead of being dropped. Errors never echo argument values: a
// stray argument may still carry a one-time link.
func parseConnectArgs(fs *flag.FlagSet, args []string) (string, error) {
	var flags, positional []string
	afterDashDash := false
	for _, arg := range args {
		if afterDashDash {
			positional = append(positional, arg)
			continue
		}
		if arg == "--" {
			afterDashDash = true
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			continue
		}
		positional = append(positional, arg)
	}
	reordered := make([]string, 0, len(flags)+1+len(positional))
	reordered = append(reordered, flags...)
	reordered = append(reordered, "--")
	reordered = append(reordered, positional...)
	if err := fs.Parse(reordered); err != nil {
		return "", err
	}
	switch fs.NArg() {
	case 0:
		return "", errMissingLink
	case 1:
		if strings.TrimSpace(fs.Arg(0)) == "" {
			return "", errMissingLink
		}
		return fs.Arg(0), nil
	default:
		return "", errExtraArgs
	}
}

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
	// return before forcing the process out.
	signalGrace = 3 * time.Second
	// exitProcess is that force-exit. It is a seam so tests can watch the
	// fallback fire without ending the test binary.
	exitProcess = os.Exit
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
		// The flag package's own parse errors can echo the offending value
		// (for example --fresh=<link> echoes the whole link, token included),
		// so its output is discarded and only generic diagnostics are printed.
		fs.SetOutput(io.Discard)
		fresh := fs.Bool("fresh", false, "所有 exec 使用一次性进程，而不是持久 shell")
		link, err := parseConnectArgs(fs, args[1:])
		if err != nil {
			switch {
			case errors.Is(err, flag.ErrHelp):
				fmt.Fprint(stderr, usage)
			case errors.Is(err, errMissingLink), errors.Is(err, errExtraArgs):
				fmt.Fprintln(stderr, err)
				fmt.Fprint(stderr, usage)
			default:
				fmt.Fprintln(stderr, "agent: 参数解析失败，请检查 --fresh 的写法")
				fmt.Fprint(stderr, usage)
			}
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

// handleSessionSignals routes Ctrl-C to an interrupt of the current command or
// transfer and SIGTERM to a normal session end. A SIGTERM whose session loop has
// not returned within signalGrace force-exits, so a wedged transfer never traps
// the process. The returned channel closes once the handlers are installed, so
// tests can wait before sending a signal.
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
					go stopWedgedSession(sess)
					continue
				}
				sess.Interrupt()
			}
		}
	}()
	return r
}

// stopWedgedSession ends the session on SIGTERM and guarantees the process goes
// down even if the REPL loop never returns. The fallback timer is armed before
// Terminate, which can itself block (best-effort bye, channel closes), and it
// waits on RunDone rather than Done: Terminate closes Done itself, so Done says
// nothing about whether the loop stopped.
func stopWedgedSession(sess *agent.Session) {
	deadline := time.After(signalGrace)
	go sess.Terminate()
	select {
	case <-sess.RunDone():
	case <-deadline:
		exitProcess(1)
	}
}
