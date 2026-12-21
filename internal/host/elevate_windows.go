//go:build windows

package host

// Windows elevation is provided exclusively by the requireAdministrator
// manifest embedded into release binaries (build.sh injects it through
// goversioninfo). There is no runtime UAC fallback and no real token check:
// a go build product carries no manifest and Windows starts it at the
// caller's integrity level, so it has to be launched from an elevated shell
// or its administrator operations fail with Access Denied. IsElevated stays
// true because the manifest, when present, has already made the process
// elevated before main runs; reporting false here would only print a
// misleading "requesting elevation" line that EnsureElevated cannot act on.

// IsElevated reports the manifest contract: the process is assumed elevated.
// This holds only for binaries built with the embedded manifest; see the
// package comment.
func IsElevated() bool { return true }

// EnsureElevated is a no-op on Windows: elevation happens at process start
// through the manifest (UAC prompt), never by relaunching.
func EnsureElevated(args []string) (bool, error) { return false, nil }
