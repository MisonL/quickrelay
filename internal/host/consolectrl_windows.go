//go:build windows

package host

import (
	"sync"
	"syscall"
)

// Windows console control events a handler can receive (subset).
const (
	ctrlCEvent        = 0 // Ctrl-C
	ctrlBreakEvent    = 1 // Ctrl-Break
	ctrlCloseEvent    = 2 // console window closed
	ctrlLogoffEvent   = 5 // user logoff
	ctrlShutdownEvent = 6 // system shutdown
)

var (
	kernel32dll               = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleCtrlHandler = kernel32dll.NewProc("SetConsoleCtrlHandler")

	consoleHookMu   sync.Mutex
	consoleHookKill func()
	consoleHookStop uintptr
)

// consoleCtrlHandler is called by the OS on a console control event. For a
// close/logoff/shutdown it runs the session's kill hook (so the tracked process
// tree does not outlive the window) and then lets the default handling run so
// the process still terminates.
//
// It is a process-wide handler installed for the lifetime of one Serve call;
// the host serves one session at a time.
func consoleCtrlHandler(event uint32) uintptr {
	switch event {
	case ctrlCEvent, ctrlBreakEvent, ctrlCloseEvent, ctrlLogoffEvent, ctrlShutdownEvent:
		consoleHookMu.Lock()
		kill := consoleHookKill
		consoleHookMu.Unlock()
		if kill != nil {
			kill()
		}
	}
	// Returning 0 lets the next handler (the default) run; a console close
	// then ends the process after the hook has killed the child tree.
	return 0
}

// installConsoleCloseHook registers a SetConsoleCtrlHandler callback that runs
// kill on a console close/Ctrl-C, and returns a stop function that removes it.
func installConsoleCloseHook(kill func()) (stop func()) {
	cb := syscall.NewCallback(consoleCtrlHandler)
	consoleHookMu.Lock()
	consoleHookKill = kill
	if consoleHookStop == 0 {
		r, _, _ := procSetConsoleCtrlHandler.Call(cb, 1)
		if r != 0 {
			consoleHookStop = cb
		}
	}
	consoleHookMu.Unlock()
	return func() {
		consoleHookMu.Lock()
		defer consoleHookMu.Unlock()
		consoleHookKill = nil
		if consoleHookStop != 0 {
			_, _, _ = procSetConsoleCtrlHandler.Call(consoleHookStop, 0)
			consoleHookStop = 0
		}
	}
}
