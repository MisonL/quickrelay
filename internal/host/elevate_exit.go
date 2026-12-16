package host

import "fmt"

// ExitCodeError reports that the elevated child ran and exited with Code. The
// parent must exit with the same code and print nothing further: the child
// already reported its own outcome, so a second line reads as a sudo failure
// when the real cause was, for example, a refused link or an unreachable relay.
type ExitCodeError struct{ Code int }

func (e *ExitCodeError) Error() string {
	return fmt.Sprintf("host: 提权子进程退出码 %d", e.Code)
}
