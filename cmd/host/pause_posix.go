//go:build !windows

package main

// pauseIfInteractive is a no-op on POSIX: the shell that launched host keeps
// the terminal open, so the final line is not lost.
func pauseIfInteractive(int) {}
