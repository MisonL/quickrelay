//go:build windows

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MisonL/quickrelay/internal/agent"
)

// TestSFTPWindowsDrivePathTransfer exercises the full push/pull round trip
// with a POSIX-style "/C:/..." remote path, which the host must map back to
// the Windows local path for hashing and the size check.
func TestSFTPWindowsDrivePathTransfer(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)

	localDir := t.TempDir()
	remoteDir := "/" + filepath.ToSlash(localDir)
	src := filepath.Join(localDir, "upload.txt")
	content := []byte("windows drive path audit\n")
	if err := os.WriteFile(src, content, 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remote := remoteDir + "/remote/upload.txt"
	if err := agent.Push(client, src, remote); err != nil {
		t.Fatalf("Push: %v", err)
	}
	pulled := filepath.Join(localDir, "pulled.txt")
	if err := agent.Pull(client, remote, pulled); err != nil {
		t.Fatalf("Pull: %v", err)
	}

	waitFileAudit(t, rig.audit, 2, 2, 0)
	starts, results := rig.audit.fileTransferRecords()
	if len(starts) != 2 || len(results) != 2 {
		t.Fatalf("file records = %d starts / %d results, want 2/2", len(starts), len(results))
	}
	for _, result := range results {
		if result.Path != remote {
			t.Fatalf("audited path = %q, want the remote SFTP path %q", result.Path, remote)
		}
		if result.Status != "completed" {
			t.Fatalf("drive-path transfer status = %q, want completed", result.Status)
		}
	}
}

// TestWindowsRealPathDrivePrefix pins the SFTP form of a Windows real path: a
// POSIX client treats "C:/srv" as relative, so the drive prefix needs a
// leading slash.
func TestWindowsRealPathDrivePrefix(t *testing.T) {
	cases := []struct{ in, want string }{
		{`C:\srv\data`, "/C:/srv/data"},
		{`D:\`, "/D:/"},
		{`\\server\share\file.txt`, "//server/share/file.txt"},
	}
	for _, c := range cases {
		if got := realPath(c.in); got != c.want {
			t.Errorf("realPath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	got, err := localFileSystem{}.RealPath(`C:\srv\data`)
	if err != nil {
		t.Fatalf("RealPath: %v", err)
	}
	if got != "/C:/srv/data" {
		t.Fatalf("RealPath = %q, want /C:/srv/data", got)
	}
}

// TestSFTPWindowsFailureReasonUsesRemoteSpelling covers the Windows half of
// the failure reason: the audit records the path in the remote spelling
// ("/C:/...") and never in the host's own spelling ("C:\..."). The POSIX side
// cannot check this at all, because there both spellings are the same string,
// so the rewrite never triggers.
func TestSFTPWindowsFailureReasonUsesRemoteSpelling(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)

	// The SFTP path is POSIX-style on every platform: "/C:/..." on Windows.
	missing := realPath(filepath.Join(t.TempDir(), "no-such-file.bin"))
	if _, err := client.Open(missing); err == nil {
		t.Fatal("opening a missing remote file succeeded")
	}
	waitFileAudit(t, rig.audit, 1, 1, 0)
	_, results := rig.audit.fileTransferRecords()
	var failed *auditFrame
	for i := range results {
		if results[i].Status == "failed" {
			failed = &results[i]
			break
		}
	}
	if failed == nil {
		t.Fatalf("file results = %+v, want a failed one", results)
	}
	reason := failed.Reason
	if reason == "" {
		t.Fatal("failed open recorded no reason")
	}
	if len(reason) > maxAuditReasonBytes {
		t.Fatalf("reason length = %d bytes, want <= %d", len(reason), maxAuditReasonBytes)
	}
	if !strings.Contains(reason, missing) {
		t.Fatalf("reason = %q, want it to name the remote path %q", reason, missing)
	}
	native := localPath(missing)
	if strings.Contains(reason, native) {
		t.Fatalf("reason = %q, want the remote spelling instead of the native %q", reason, native)
	}
	// The native drive prefix ("C:\") must not leak either.
	if drive := filepath.VolumeName(native); drive != "" && strings.Contains(reason, drive+`\`) {
		t.Fatalf("reason = %q, want no native drive prefix %q", reason, drive+`\`)
	}
}
