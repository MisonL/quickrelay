package host

import (
	"strconv"
	"strings"
)

// sentinelPrefix marks the host-owned end-of-command line appended to every
// persistent-shell command. Only the host writes and parses it; the agent
// never sees the marker.
const sentinelPrefix = "__QR_"

// sentinelLine renders the marker line body for one command and exit code.
func sentinelLine(uuid string, seq uint64, exit int) string {
	var b strings.Builder
	b.WriteString(sentinelPrefix)
	b.WriteString(uuid)
	b.WriteByte('_')
	b.WriteString(strconv.FormatUint(seq, 10))
	b.WriteString("__")
	b.WriteString(strconv.Itoa(exit))
	return b.String()
}

// parseSentinelLine recognises a host marker line and returns the command
// sequence number and exit code.
func parseSentinelLine(line string) (seq uint64, exit int, ok bool) {
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, sentinelPrefix) {
		return 0, 0, false
	}
	rest := strings.TrimPrefix(line, sentinelPrefix)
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
