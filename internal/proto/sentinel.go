package proto

import (
	"strconv"
	"strings"
)

// SentinelPrefix marks the end-of-command line that the host shell backend
// appends after every persistent-shell command.
const SentinelPrefix = "__QR_"

// ShellCommand is the JSON line the agent writes to the persistent shell
// channel to execute one command.
type ShellCommand struct {
	Cmd string `json:"cmd"`
	Seq uint64 `json:"seq"`
}

// SentinelLine renders the marker line body (without trailing newline) for
// one command sequence number and exit code.
func SentinelLine(uuid string, seq uint64, exit int) string {
	var b strings.Builder
	b.WriteString(SentinelPrefix)
	b.WriteString(uuid)
	b.WriteByte('_')
	b.WriteString(strconv.FormatUint(seq, 10))
	b.WriteString("__")
	b.WriteString(strconv.Itoa(exit))
	return b.String()
}

// ParseSentinelLine recognises a host marker line and extracts the command
// sequence number and exit code.
func ParseSentinelLine(line string) (seq uint64, exit int, ok bool) {
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, SentinelPrefix) {
		return 0, 0, false
	}
	rest := strings.TrimPrefix(line, SentinelPrefix)
	parts := strings.Split(rest, "__")
	if len(parts) != 2 {
		return 0, 0, false
	}
	exit, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, 0, false
	}
	sep := strings.LastIndex(parts[0], "_")
	if sep < 0 {
		return 0, 0, false
	}
	seq, err = strconv.ParseUint(parts[0][sep+1:], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return seq, exit, true
}
