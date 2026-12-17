package agent

import (
	"path"
	"testing"
)

// TestRemoteParentDirMatchesPathDirOnPOSIX pins that SFTP/POSIX remote paths
// resolve exactly as path.Dir did before the Windows fix.
func TestRemoteParentDirMatchesPathDirOnPOSIX(t *testing.T) {
	for _, remote := range []string{"/srv/a/b", "/srv/a/b/file", "/C:/a/b", "/C:/a/b/file", "/srv/file", "/file", "file", "."} {
		if got, want := remoteParentDir(remote), path.Dir(remote); got != want {
			t.Fatalf("remoteParentDir(%q) = %q, want path.Dir %q", remote, got, want)
		}
	}
}

func TestRemoteParentDir(t *testing.T) {
	cases := []struct {
		name   string
		remote string
		want   string
	}{
		// SFTP paths normalised by the client: POSIX paths on every platform.
		{"sftp windows drive", "/C:/a/b/file", "/C:/a/b"},
		{"posix nested", "/srv/a/b/file", "/srv/a/b"},
		// Windows-native paths passed by an agent running on Windows.
		{"windows drive", `C:\a\b\file`, "C:/a/b"},
		{"unc", `\\srv\share\file.txt`, "/srv/share"},
		// No parent directory to create; callers skip MkdirAll for "." and "/".
		{"posix single", "/srv/file", "/srv"},
		{"posix root", "/file", "/"},
		{"bare name", "file", "."},
		{"drive relative", "C:file", "."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := remoteParentDir(tc.remote); got != tc.want {
				t.Fatalf("remoteParentDir(%q) = %q, want %q", tc.remote, got, tc.want)
			}
		})
	}
}
