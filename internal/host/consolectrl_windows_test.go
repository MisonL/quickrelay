//go:build windows

package host

import "testing"

// TestConsoleCtrlHandlerRunsKill verifies the Windows console-close hook runs
// the session's kill callback for a close/Ctrl-C event. Execution of the real
// SetConsoleCtrlHandler path is a real-machine check; this pins the dispatch.
func TestConsoleCtrlHandlerRunsKill(t *testing.T) {
	stop := installConsoleCloseHook(func() {})
	defer stop()

	tests := []struct {
		name     string
		event    uint32
		wantKill bool
	}{
		{"ctrl-c", ctrlCEvent, true},
		{"ctrl-break", ctrlBreakEvent, true},
		{"close", ctrlCloseEvent, true},
		{"logoff", ctrlLogoffEvent, true},
		{"shutdown", ctrlShutdownEvent, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			stop()
			stop = installConsoleCloseHook(func() { called = true })
			consoleCtrlHandler(tc.event)
			if called != tc.wantKill {
				t.Fatalf("event %d: kill called = %v, want %v", tc.event, called, tc.wantKill)
			}
		})
	}
}
