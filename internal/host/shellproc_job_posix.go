//go:build !windows

package host

import "os/exec"

// startCommand is the POSIX counterpart of the Windows job-object start: no
// scope object exists here, so the command is started as it always was and
// parent-death reclamation comes from the Pdeathsig attribute (Linux only, see
// shellproc_attr_linux.go).
func startCommand(cmd *exec.Cmd) error { return cmd.Start() }

// commandScopes has nothing to keep on POSIX: a command is reclaimed by the
// process-group signal and there is no handle to hold open for the leftovers of
// one that finished on its own. The zero value is ready to use, which is what
// lets sshd.go call these methods on every platform.
type commandScopes struct{}

func (s *commandScopes) detach(cmd *exec.Cmd) {}

func (s *commandScopes) releaseAll() {}
