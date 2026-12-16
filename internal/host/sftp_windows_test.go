//go:build windows

package host

import (
	"os"
	"path/filepath"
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
