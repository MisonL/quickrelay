//go:build !windows

package host

// noConsoleCodePage stands in for the Win32 console on POSIX systems: there is
// no console output code page, so the tracker sees "no console" and the
// restore is a no-op.
type noConsoleCodePage struct{}

func (noConsoleCodePage) current() uint32 { return 0 }

func (noConsoleCodePage) set(uint32) {}

// consoleCodePages is the process-wide console code page tracker.
var consoleCodePages = &consoleCodePageState{page: noConsoleCodePage{}}
