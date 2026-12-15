//go:build windows

package host

// Windows elevation is provided exclusively by the requireAdministrator
// manifest embedded into release binaries. There is no runtime UAC fallback;
// development builds without the manifest run in an already elevated shell.

// IsElevated reports the manifest contract: the process is assumed elevated.
func IsElevated() bool { return true }

// EnsureElevated is a no-op on Windows.
func EnsureElevated(args []string) (bool, error) { return false, nil }
