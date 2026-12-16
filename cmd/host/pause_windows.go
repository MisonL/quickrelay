//go:build windows

package main

import (
	"bufio"
	"fmt"
	"os"
)

// pauseIfInteractive keeps a double-clicked console window open so the final
// reason line is readable before the window closes with the process. It only
// pauses when stdin is an interactive console (a character device); a script,
// a redirected pipe, or a service host is not paused.
//
// Detection uses the stdin mode rather than a terminal ioctl so this build
// needs no extra dependency. On a real Windows console stdin is a character
// device; under a pipe or file redirect it is not.
func pauseIfInteractive(code int) {
	if !stdinIsConsole() {
		return
	}
	fmt.Fprintf(os.Stdout, "\n按回车键关闭窗口…")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

// stdinIsConsole reports whether stdin is an interactive console handle.
func stdinIsConsole() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
