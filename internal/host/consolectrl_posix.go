//go:build !windows

package host

// installConsoleCloseHook is a no-op on POSIX: the host handles SIGHUP,
// SIGINT and SIGTERM by cancelling the session context, which kills the
// tracked process tree through the normal teardown path.
func installConsoleCloseHook(kill func()) (stop func()) {
	return func() {}
}
