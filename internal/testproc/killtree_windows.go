//go:build windows

package testproc

import (
	"context"
	"os/exec"
	"strconv"
)

// killProcessGroup kills the whole tree rooted at pid with taskkill /F /T,
// bounded by killGrace so a stuck taskkill cannot hold Cancel (and therefore
// Wait) past its budget. Unlike the POSIX build, which signals the process
// group with a direct syscall, Windows has no group signal for this and needs
// the external tool; a missing or failing taskkill is returned as an error, so
// killTree sets TreeKilled=false and the timeout message says only the direct
// child was killed.
func killProcessGroup(pid int) error {
	ctx, cancel := context.WithTimeout(context.Background(), killGrace)
	defer cancel()
	return exec.CommandContext(ctx, "taskkill", "/F", "/T", "/PID", strconv.Itoa(pid)).Run()
}
