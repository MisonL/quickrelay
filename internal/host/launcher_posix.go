//go:build !windows

package host

import (
	"time"
)

// LauncherGuard watches the process that started this elevated host and calls
// onGone once when that launcher is gone.
//
// This is a placeholder: the contract and the failing cases land first, the
// implementation comes in the next commit, so launcher_guard_test.go is red
// against this body rather than failing to compile.
func LauncherGuard(launcherPID int, interval time.Duration, onGone func()) (stop func()) {
	return func() {}
}
