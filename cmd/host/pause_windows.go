//go:build windows

package main

import (
	"bufio"
	"fmt"
	"os"

	"github.com/MisonL/quickrelay/internal/msg"
)

// pauseIfInteractive keeps a double-clicked console window open so the final
// reason line is readable before the window closes with the process. It only
// pauses when both stdin and stdout are interactive consoles: a script, a
// redirected pipe on either side, or a service host is not paused, and the
// caller only invokes it after a real run (not for --print-server, -h, flag
// errors or the elevation launcher).
//
// Detection uses the file mode rather than a terminal ioctl so this build
// needs no extra dependency. On a real Windows console stdin/stdout are
// character devices; under a pipe or file redirect they are not.
func pauseIfInteractive() {
	if !isConsole(os.Stdin) || !isConsole(os.Stdout) {
		return
	}
	fmt.Fprint(os.Stdout, msg.HostPauseHint())
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

// isConsole reports whether f is an interactive console handle.
func isConsole(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
