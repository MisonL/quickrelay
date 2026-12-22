package host

import "sync"

// utf8ConsoleOutputCP is the Win32 code page of [System.Text.Encoding]::UTF8,
// the value the PowerShell wrappers switch the console output code page to.
const utf8ConsoleOutputCP = 65001

// consoleCodePage is the part of the Win32 console API the host needs to
// observe and restore the console output code page. The code page belongs to
// the console, not to a process: every process attached to it shares the
// value, so a child that changes it changes it for the host too.
type consoleCodePage interface {
	// current returns the console output code page, 0 when no console is
	// attached.
	current() uint32
	// set switches the console output code page.
	set(cp uint32)
}

// consoleOutputCPRestore decides whether the host must put the console output
// code page back after a PowerShell child is gone. original is the code page
// the host read before the child started; current is what it reads after the
// child exited or was killed.
//
// The child cannot undo the change on the host's behalf: teardown is a forced
// kill, and a command may end the shell with `exit N`. Three situations leave
// the console alone:
//   - original is 0: no console is attached (GetConsoleOutputCP returns 0),
//     so there is no shared code page to restore; a child without an
//     inherited console owns a private one that dies with it.
//   - current is not 65001: the switch never took effect, or something else
//     (a command running chcp) moved the code page afterwards. Putting the old
//     value back would override a change somebody asked for.
//   - current equals original: the console is already where it was.
func consoleOutputCPRestore(original, current uint32) (uint32, bool) {
	if original == 0 || current == original || current != utf8ConsoleOutputCP {
		return 0, false
	}
	return original, true
}

// consoleCodePageState tracks the console output code page across the
// PowerShell children the host starts. Each child switches the code page to
// UTF-8 (the wrapper does it for correct Chinese output, and native commands
// inherit it), and the host puts the original value back once the last child
// is gone.
//
// The counter matters: two children can overlap (a fresh exec while a
// persistent shell is alive). Restoring while one of them still runs would
// put its native commands back on the old code page, so the restore waits for
// the last holder.
type consoleCodePageState struct {
	mu       sync.Mutex
	page     consoleCodePage
	original uint32
	holders  int
}

// acquire records the console output code page before a child starts and
// returns the release function to call once the child is gone. The release
// function is safe to call more than once.
func (s *consoleCodePageState) acquire() func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.holders == 0 {
		s.original = s.page.current()
	}
	s.holders++
	var once sync.Once
	return func() {
		once.Do(s.release)
	}
}

// leaseHolders reports how many PowerShell children currently hold the
// console code page. Tests use it to check that every teardown path hands the
// lease back.
func (s *consoleCodePageState) leaseHolders() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.holders
}

// release gives back one holder and restores the original code page when the
// last one is gone.
func (s *consoleCodePageState) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.holders == 0 {
		return
	}
	s.holders--
	if s.holders > 0 {
		return
	}
	original := s.original
	s.original = 0
	if want, ok := consoleOutputCPRestore(original, s.page.current()); ok {
		s.page.set(want)
	}
}
