//go:build !windows

package host

// canonicalComponent returns the spelling the filesystem uses for one path
// component. Only Windows has more than one spelling for a name - the 8.3
// short name (RUNNER~1) beside the long one (runneradmin) - so everywhere
// else the name as written is the name.
func canonicalComponent(path string) (string, bool) {
	return "", false
}
