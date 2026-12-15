package agent

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Run reads REPL commands line by line until EOF or "quit". It is safe to
// drive from a pipe: stdin lines and stdout output are the only interface.
func (s *Session) Run(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		switch fields[0] {
		case "quit", "exit":
			return nil
		case "exec":
			s.runExec(line, out)
		case "push", "pull":
			s.runTransfer(fields, out)
		default:
			fmt.Fprintf(out, "未知命令: %s\n", fields[0])
		}
	}
	return scanner.Err()
}

func (s *Session) runExec(line string, out io.Writer) {
	rest := strings.TrimSpace(strings.TrimPrefix(line, "exec"))
	fresh := s.Fresh
	if strings.HasPrefix(rest, "--fresh ") {
		fresh = true
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "--fresh"))
	}
	if rest == "" {
		fmt.Fprintln(out, "用法: exec [--fresh] <命令>")
		return
	}
	var exit int
	var err error
	if fresh {
		errOut := s.Stderr
		if errOut == nil {
			errOut = io.Discard
		}
		exit, err = s.ExecFresh(rest, out, errOut)
	} else {
		exit, err = s.Exec(rest, out)
	}
	if err != nil {
		fmt.Fprintf(out, "error: %v\n", err)
		return
	}
	fmt.Fprintf(out, "[exit=%d]\n", exit)
}

func (s *Session) runTransfer(fields []string, out io.Writer) {
	args := fields[1:]
	force := false
	if len(args) > 0 && args[len(args)-1] == "--force" {
		force = true
		args = args[:len(args)-1]
	}
	if len(args) != 2 {
		fmt.Fprintf(out, "用法: %s <本地> <远程> [--force]\n", fields[0])
		return
	}
	if fields[0] == "push" {
		if err := s.Push(args[0], args[1], force); err != nil {
			fmt.Fprintf(out, "error: %v\n", err)
			return
		}
		fmt.Fprintf(out, "已上传 %s -> %s\n", args[0], args[1])
		return
	}
	if err := s.Pull(args[0], args[1], force); err != nil {
		fmt.Fprintf(out, "error: %v\n", err)
		return
	}
	fmt.Fprintf(out, "已下载 %s -> %s\n", args[0], args[1])
}
