package host

import (
	"strconv"
	"strings"
)

// sentinelPrefix marks the host-owned end-of-command line appended to every
// persistent-shell command. Only the host writes and parses it; the agent
// never sees the marker.
const sentinelPrefix = "__QR_"

// parseSentinelLine recognises the host marker line for one session marker
// (the random uuid generated per session) and returns the command sequence
// number and exit code. The marker must match the session's own, which filters
// out sentinel-shaped lines a command echoes without knowing the marker. The
// marker is not a secret from commands in the same shell process (they can
// read the shell's saved original stdin), so this check is a parser guard, not
// a forgery boundary.
func parseSentinelLine(line, marker string) (seq uint64, exit int, ok bool) {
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
	if parts[0][:sep] != marker {
		return 0, 0, false
	}
	seq, err = strconv.ParseUint(parts[0][sep+1:], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return seq, exit, true
}
