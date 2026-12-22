package host

import (
	"github.com/MisonL/quickrelay/internal/msg"
)

// ExitCodeError reports that the elevated child ran and exited with Code. The
// parent must exit with the same code and print nothing further: the child
// already reported its own outcome, so a second line reads as a sudo failure
// when the real cause was, for example, a refused link or an unreachable relay.
type ExitCodeError struct{ Code int }

func (e *ExitCodeError) Error() string {
	return msg.HostElevatedExit(e.Code)
}
