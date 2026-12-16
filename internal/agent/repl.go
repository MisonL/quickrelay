package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Request is one REPL command. JSON lines carry the full form; the sugar
// forms "exec ...", "push ...", "pull ..." and "quit" are expanded locally.
type Request struct {
	Op     string `json:"op"`
	ID     uint64 `json:"id,omitempty"`
	Cmd    string `json:"cmd,omitempty"`
	Local  string `json:"local,omitempty"`
	Remote string `json:"remote,omitempty"`
	Force  bool   `json:"force,omitempty"`
	Fresh  bool   `json:"fresh,omitempty"`
}

type response struct {
	ID     uint64 `json:"id"`
	Op     string `json:"op,omitempty"`
	Done   bool   `json:"done"`
	Local  string `json:"local,omitempty"`
	Remote string `json:"remote,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Run reads REPL requests line by line until EOF or quit. Exec output is
// passed through as the host's raw JSON lines; push/pull/errors are answered
// with one JSON response line. It works the same over a pipe as a terminal.
func (s *Session) Run(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		req, quit, err := parseRequest(line)
		if err != nil {
			writeResponse(out, response{Error: err.Error()})
			continue
		}
		if quit {
			// Name the close reason for the relay; a transport failure
			// earlier in the session must survive an explicit quit.
			s.sendBye()
			return s.takeSessionErr()
		}
		s.dispatch(req, out)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	// EOF is an orderly end of input (for example a closed stdin pipe), so it
	// names the close reason the same way quit does; a dropped connection is
	// reported by the session error path instead.
	s.sendBye()
	return s.takeSessionErr()
}

// dispatch handles one request. The agent assigns a missing id and refuses
// an explicit id that was already used, so a client retry cannot silently
// execute a command twice.
func (s *Session) dispatch(req Request, out io.Writer) {
	s.mu.Lock()
	if req.ID == 0 {
		s.seq++
		req.ID = s.seq
	} else if req.ID > s.seq {
		s.seq = req.ID
	}
	if _, used := s.usedIDs[req.ID]; used {
		s.mu.Unlock()
		writeResponse(out, response{ID: req.ID, Op: req.Op, Done: true, Error: "请求 ID 已使用，拒绝重复执行"})
		return
	}
	s.usedIDs[req.ID] = struct{}{}
	s.mu.Unlock()

	switch req.Op {
	case "exec":
		if req.Cmd == "" {
			writeResponse(out, response{ID: req.ID, Op: "exec", Done: true, Error: "缺少 cmd"})
			return
		}
		if _, err := s.execWithID(req.ID, req.Cmd, s.Fresh || req.Fresh, out); err != nil {
			var hostErr *commandError
			if errors.As(err, &hostErr) {
				// The host's {id,error} line was already streamed.
				return
			}
			if errors.Is(err, ErrCommandTooLong) {
				// A local refusal, not a transport failure: name the limit and
				// keep the session open.
				writeResponse(out, response{ID: req.ID, Op: "exec", Done: true, Error: "命令过长，超过 60 KiB 上限，请拆分后再执行"})
				return
			}
			writeResponse(out, response{ID: req.ID, Op: "exec", Done: true, Error: "传输错误: " + err.Error()})
			s.setSessionErr(err)
		}
	case "push", "pull":
		var err error
		if req.Local == "" || req.Remote == "" {
			writeResponse(out, response{ID: req.ID, Op: req.Op, Done: true, Error: "缺少 local/remote"})
			return
		}
		if req.Op == "push" {
			err = s.Push(req.Local, req.Remote, req.Force)
		} else {
			err = s.Pull(req.Remote, req.Local, req.Force)
		}
		resp := response{ID: req.ID, Op: req.Op, Done: true, Local: req.Local, Remote: req.Remote}
		if err != nil {
			resp.Error = err.Error()
		}
		writeResponse(out, resp)
	default:
		writeResponse(out, response{ID: req.ID, Done: true, Error: fmt.Sprintf("未知操作 %q", req.Op)})
	}
}

// parseRequest accepts a JSON request line or a one-line sugar command.
func parseRequest(line string) (req Request, quit bool, err error) {
	if strings.HasPrefix(line, "{") {
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			return Request{}, false, fmt.Errorf("JSON 请求格式错误: %v", err)
		}
		if req.Op == "quit" || req.Op == "exit" {
			return Request{}, true, nil
		}
		return req, false, nil
	}
	fields := strings.Fields(line)
	switch fields[0] {
	case "quit", "exit":
		return Request{}, true, nil
	case "exec":
		return Request{Op: "exec", Cmd: strings.TrimSpace(strings.TrimPrefix(line, "exec"))}, false, nil
	case "push", "pull":
		args := fields[1:]
		force := false
		if len(args) > 0 && args[len(args)-1] == "--force" {
			force = true
			args = args[:len(args)-1]
		}
		if len(args) != 2 {
			return Request{}, false, fmt.Errorf("用法: %s <本地> <远程> [--force]", fields[0])
		}
		if fields[0] == "push" {
			return Request{Op: "push", Local: args[0], Remote: args[1], Force: force}, false, nil
		}
		return Request{Op: "pull", Local: args[1], Remote: args[0], Force: force}, false, nil
	default:
		return Request{}, false, fmt.Errorf("未知命令: %s", fields[0])
	}
}

func writeResponse(w io.Writer, resp response) {
	raw, err := json.Marshal(resp)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	_, _ = w.Write(raw)
}
