//go:build windows

package host

import "time"

// LauncherGuard is inert on Windows. There is no relaunch to watch: elevation
// happens at process start through the embedded requireAdministrator manifest
// (see elevate_windows.go), so the elevated process is the one the user started
// and nothing here created a second, longer-lived privileged copy of itself.
// The parent-death reclamation that matters on Windows is the command trees, and
// those are covered by the job objects in shellproc_job_windows.go.
func LauncherGuard(launcherPID int, interval time.Duration, onGone func()) (stop func()) {
	return func() {}
}
