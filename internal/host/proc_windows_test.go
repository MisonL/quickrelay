//go:build windows

package host

import (
	"errors"
	"syscall"
)

const (
	// PROCESS_QUERY_LIMITED_INFORMATION is the least right that still allows
	// GetExitCodeProcess; it is not exported by package syscall.
	processQueryLimitedInformation = 0x1000
	// STILL_ACTIVE is the exit code GetExitCodeProcess reports for a running
	// process; not exported by package syscall either.
	stillActive = 259
	// errorInvalidParameter is what OpenProcess reports for a pid that no
	// longer names a process (ERROR_INVALID_PARAMETER).
	errorInvalidParameter = syscall.Errno(87)
)

// processGone reports whether the probe process no longer exists. A process
// that exited but was not reaped yet reports its exit code, not STILL_ACTIVE,
// so it counts as gone; a pid that no longer names any process fails
// OpenProcess with ERROR_INVALID_PARAMETER.
func processGone(pid int) bool {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		// Access denied would mean the process exists but belongs to someone
		// else; the probes are our own children, so a failure here is a gone
		// pid. Anything else (out of handles, …) is treated as alive so a
		// broken query cannot hide a surviving process.
		return errors.Is(err, errorInvalidParameter)
	}
	defer syscall.CloseHandle(h)
	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code != stillActive
}

// killTestProcessGroup is the POSIX process-group kill; Windows goes through
// taskkill /T in killCommandTree instead.
func killTestProcessGroup(pid int) error { return nil }
