//go:build windows

package host

// procGetConsoleOutputCP and procSetConsoleOutputCP back the console output
// code page save/restore around PowerShell children; kernel32dll is declared
// in consolectrl_windows.go.
var (
	procGetConsoleOutputCP = kernel32dll.NewProc("GetConsoleOutputCP")
	procSetConsoleOutputCP = kernel32dll.NewProc("SetConsoleOutputCP")
)

// winConsoleCodePage is the Win32 console behind the code page seam.
type winConsoleCodePage struct{}

// current returns the output code page of the console the host is attached
// to, 0 when there is none.
func (winConsoleCodePage) current() uint32 {
	cp, _, _ := procGetConsoleOutputCP.Call()
	return uint32(cp)
}

// set switches the output code page of the attached console. It fails when
// no console is attached, which is the same situation current reports as 0.
func (winConsoleCodePage) set(cp uint32) {
	_, _, _ = procSetConsoleOutputCP.Call(uintptr(cp))
}

// consoleCodePages is the process-wide console code page tracker.
var consoleCodePages = &consoleCodePageState{page: winConsoleCodePage{}}
