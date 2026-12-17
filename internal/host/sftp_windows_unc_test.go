//go:build windows

package host

// These tests exercise the SFTP server stack over a real SMB stack: each test
// publishes a temporary directory as a dedicated share with `net share` and
// then pushes/pulls through the canonical UNC forms, `\\127.0.0.1\share` and
// `\\<hostname>\share`. The unit tests pin the request-shape decisions with an
// in-memory FS; this file verifies that the same decisions hold when the
// requests reach a real SMB server.
//
// GitHub-hosted Windows runners run as administrators with UAC disabled, so
// `net share` works there as well as on a real test machine. A share that
// cannot be created fails the test with the command output instead of being
// skipped, because a silent pass here would leave the real-UNC path untested.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/agent"
)

// shareSeq keeps temporary share names unique within one test binary run (both
// between tests in this file and against a previous run that lost its share).
var shareSeq atomic.Int64

// createTestShare publishes dir as a temporary SMB share granting Everyone
// full share permission; NTFS permissions still come from dir's own ACL (the
// temp directory belongs to the test user). The share is removed in cleanup
// before t.TempDir removes the directory, because t.Cleanup runs last-in
// first-out.
func createTestShare(t *testing.T, dir string) string {
	t.Helper()
	name := fmt.Sprintf("qrunctest%d_%d", os.Getpid(), shareSeq.Add(1))
	out, err := exec.Command("net", "share", name+"="+dir, "/GRANT:Everyone,FULL").CombinedOutput()
	if err != nil {
		t.Fatalf("create SMB share %q for %q: %v\nnet share output:\n%s\n"+
			"these tests need an elevated process (net share requires administrator rights) "+
			"and a running Server (LanmanServer) service", name, dir, err, out)
	}
	t.Cleanup(func() {
		out, err := exec.Command("net", "share", name, "/delete", "/y").CombinedOutput()
		if err != nil {
			t.Logf("delete SMB share %q: %v\nnet share output:\n%s", name, err, out)
		}
	})
	return name
}

// requireShareRoot fails with a clear message when the share root is not
// reachable over SMB in the given server-name form. This is a hard failure,
// not a skip: the real machine is expected to reach both forms, and a silent
// skip would hide the untested path.
func requireShareRoot(t *testing.T, server, share string) string {
	t.Helper()
	root := `\\` + server + `\` + share
	info, err := os.Stat(root)
	if err != nil {
		t.Fatalf("SMB share root %q is not reachable from this process: %v\n"+
			"the share was created successfully, so this is the SMB loopback/name-resolution path", root, err)
	}
	if !info.IsDir() {
		t.Fatalf("SMB share root %q is not a directory", root)
	}
	return root
}

// TestSFTPWindowsUNCSharePushPull runs the full push/pull round trip through a
// real SMB share in both canonical server-name forms. The push targets a
// brand-new nested directory, so it exercises remoteParentDir's native UNC
// branch, the client's MkdirAll and real SMB directory creation.
//
// The request server cleans every client path with
// filepath.ToSlash(filepath.Clean(path)) (pkg/sftp v1.13.6 cleanPathWithBase,
// request-server.go line 331, and request.go line 174 for per-request paths).
// On Windows filepath.Clean keeps `\\server\share` as the volume prefix
// (internal/filepathlite/path_windows.go volumeNameLen), so a native request
// `\\server\share\newdir\a\b\file` reaches the handlers, and the audit, as
// `//server/share/newdir/a/b/file`. localPath maps that back to the native
// `\\server\share\...` form the real SMB stack needs, which is why the transfer
// can stat and hash the file it wrote.
func TestSFTPWindowsUNCSharePushPull(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatalf("os.Hostname: %v", err)
	}
	shareName := createTestShare(t, t.TempDir())
	content := []byte("UNC 共享内容 first line\nsecond line\n\x00\xffbinary tail")

	forms := []struct {
		name   string
		server string
	}{
		{name: "loopback", server: "127.0.0.1"},
		{name: "hostname", server: hostname},
	}
	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			shareRoot := requireShareRoot(t, form.server, shareName)
			rig := newSecureRig(t)
			client := dialSFTP(t, rig)

			localSrc := filepath.Join(t.TempDir(), "unc-source.bin")
			if err := os.WriteFile(localSrc, content, 0o644); err != nil {
				t.Fatalf("write source: %v", err)
			}

			// A native UNC push target under a directory that does not exist yet.
			remote := shareRoot + `\newdir\a\b\unc-` + form.name + `.bin`
			if err := agent.Push(client, localSrc, remote); err != nil {
				t.Fatalf("Push to %q: %v", remote, err)
			}
			got, err := os.ReadFile(remote)
			if err != nil {
				t.Fatalf("read pushed file over SMB: %v", err)
			}
			if !bytes.Equal(got, content) {
				t.Fatalf("pushed content over SMB = %q, want %q", got, content)
			}

			pulled := filepath.Join(t.TempDir(), "unc-pulled.bin")
			if err := agent.Pull(client, remote, pulled); err != nil {
				t.Fatalf("Pull from %q: %v", remote, err)
			}
			back, err := os.ReadFile(pulled)
			if err != nil {
				t.Fatalf("read pulled file: %v", err)
			}
			if !bytes.Equal(back, content) {
				t.Fatalf("pulled content = %q, want %q", back, content)
			}

			// The audit records the SFTP spelling, not the native one.
			wantPath := "//" + form.server + "/" + shareName + "/newdir/a/b/unc-" + form.name + ".bin"
			if localPath(wantPath) != remote {
				t.Fatalf("localPath(%q) = %q, want the native UNC path %q", wantPath, localPath(wantPath), remote)
			}

			waitFileAudit(t, rig.audit, 2, 2, 0)
			starts, results := rig.audit.fileTransferRecords()
			if len(starts) != 2 || len(results) != 2 {
				t.Fatalf("file records = %d starts / %d results, want 2/2", len(starts), len(results))
			}
			byID := make(map[uint64]auditFrame, len(results))
			for _, result := range results {
				byID[result.ID] = result
			}
			sum := sha256.Sum256(content)
			wantSHA := hex.EncodeToString(sum[:])
			dirs := make(map[string]bool, 2)
			for _, start := range starts {
				if start.Kind != auditKindFile || start.Phase != "start" {
					t.Fatalf("file start = %+v", start)
				}
				if start.Path != wantPath {
					t.Fatalf("%s audit start path = %q, want the cleaned SFTP form %q", start.Dir, start.Path, wantPath)
				}
				if strings.Contains(start.Path, `\`) {
					t.Fatalf("audit path %q carries a backslash; the audit must use the POSIX spelling", start.Path)
				}
				dirs[start.Dir] = true
				result, ok := byID[start.ID]
				if !ok {
					t.Fatalf("no file result for transfer id %d", start.ID)
				}
				if result.Phase != "result" || result.Dir != start.Dir || result.Path != wantPath {
					t.Fatalf("file result = %+v (start %+v)", result, start)
				}
				if result.Status != "completed" || result.Reason != "" {
					t.Fatalf("%s result status = %q reason = %q, want completed without a reason", start.Dir, result.Status, result.Reason)
				}
				if result.Bytes != int64(len(content)) || result.SHA256 != wantSHA {
					t.Fatalf("%s result bytes = %d sha256 = %q, want %d/%q", start.Dir, result.Bytes, result.SHA256, len(content), wantSHA)
				}
			}
			if !dirs["push"] || !dirs["pull"] {
				t.Fatalf("transfer directions = %v, want push and pull", dirs)
			}

			// RealPath returns the same canonical form on the real SMB path.
			real, err := client.RealPath(remote)
			if err != nil {
				t.Fatalf("RealPath(%q): %v", remote, err)
			}
			if real != wantPath {
				t.Fatalf("RealPath(%q) = %q, want %q", remote, real, wantPath)
			}
		})
	}
}

// TestSFTPWindowsUNCShareRootPushTarget pins the real-SMB half of the share
// root rules: without force the Stat guard refuses the directory, and with
// force MkdirAll fails on the share root's parent and no Create reaches the
// server. The unit test pins the same wire behavior against an in-memory FS;
// here the failure must also be the real stack's, and the share must be left
// untouched.
func TestSFTPWindowsUNCShareRootPushTarget(t *testing.T) {
	shareDir := t.TempDir()
	shareName := createTestShare(t, shareDir)
	const server = "127.0.0.1"
	shareRoot := requireShareRoot(t, server, shareName)

	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	localSrc := filepath.Join(t.TempDir(), "root-target.bin")
	if err := os.WriteFile(localSrc, []byte("payload"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}

	err := agent.Push(client, localSrc, shareRoot)
	if !errors.Is(err, agent.ErrTargetExists) {
		t.Fatalf("Push to the share root without force = %v, want ErrTargetExists", err)
	}

	err = agent.PushWithOptions(client, localSrc, shareRoot, agent.TransferOptions{Force: true})
	if err == nil || !strings.Contains(err.Error(), "create remote directory //"+server) {
		t.Fatalf("forced Push to the share root = %v, want an MkdirAll failure naming //%s", err, server)
	}

	// Nothing was transferred and nothing was created inside the share.
	time.Sleep(150 * time.Millisecond)
	if starts, results, unknowns := rig.audit.fileCounts(); starts != 0 || results != 0 || unknowns != 0 {
		t.Fatalf("share-root push produced file audit records: %d/%d/%d", starts, results, unknowns)
	}
	entries, err := os.ReadDir(shareDir)
	if err != nil {
		t.Fatalf("read share directory: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("share-root push created entries %v, want none", names)
	}
}

// TestSFTPWindowsUNCWriteDeniedDirPushFails covers the failure path on a real
// SMB share: a directory whose ACL denies creating files and subdirectories
// makes the push fail at Create time (not at MkdirAll, because the directory
// exists). The start record is already durable, so the failure has to reach
// the audit as a failed result with a one-line reason that names the file in
// the SFTP spelling.
func TestSFTPWindowsUNCWriteDeniedDirPushFails(t *testing.T) {
	shareDir := t.TempDir()
	shareName := createTestShare(t, shareDir)
	const server = "127.0.0.1"
	shareRoot := requireShareRoot(t, server, shareName)

	denied := filepath.Join(shareDir, "denied")
	if err := os.Mkdir(denied, 0o755); err != nil {
		t.Fatalf("create denied directory: %v", err)
	}
	// *S-1-1-0 is the well-known Everyone SID, so the ACL text does not depend
	// on the system language. WD and AD deny creating files and subdirectories
	// while leaving list/read access intact, which is what the push needs to
	// reach Create and fail there.
	if out, err := exec.Command("icacls", denied, "/deny", "*S-1-1-0:(WD,AD)").CombinedOutput(); err != nil {
		t.Fatalf("icacls deny on %q: %v\n%s", denied, err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("icacls", denied, "/remove:d", "*S-1-1-0").CombinedOutput(); err != nil {
			t.Logf("icacls remove deny on %q: %v\n%s", denied, err, out)
		}
	})

	// Canary: the deny must actually block a create, or the push below would
	// pass for the wrong reason.
	if err := os.WriteFile(filepath.Join(denied, "probe.txt"), []byte("x"), 0o644); err == nil {
		_ = os.Remove(filepath.Join(denied, "probe.txt"))
		t.Fatalf("deny write ACL on %q did not take effect", denied)
	}

	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	localSrc := filepath.Join(t.TempDir(), "denied-source.bin")
	if err := os.WriteFile(localSrc, []byte("payload"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remote := shareRoot + `\denied\blocked.bin`
	if err := agent.Push(client, localSrc, remote); err == nil {
		t.Fatal("push into a write-denied directory succeeded")
	}

	waitFileAudit(t, rig.audit, 1, 1, 0)
	starts, results := rig.audit.fileTransferRecords()
	if len(starts) != 1 || len(results) != 1 {
		t.Fatalf("file records = %d starts / %d results, want 1/1", len(starts), len(results))
	}
	wantPath := "//" + server + "/" + shareName + "/denied/blocked.bin"
	if starts[0].Dir != "push" || starts[0].Path != wantPath {
		t.Fatalf("failed push start = %+v, want dir push path %q", starts[0], wantPath)
	}
	result := results[0]
	if result.ID != starts[0].ID || result.Dir != "push" || result.Path != wantPath {
		t.Fatalf("failed push result = %+v, want the matching push record for %q", result, wantPath)
	}
	if result.Status != "failed" {
		t.Fatalf("failed push status = %q, want failed", result.Status)
	}
	if result.Reason == "" {
		t.Fatal("failed push recorded no reason")
	}
	assertSingleLineReason(t, result.Reason, wantPath)
	// The reason names the SFTP spelling, never the native UNC path; the
	// share root alone is enough to catch a leaked native form.
	if native := `\\` + server + `\` + shareName; strings.Contains(result.Reason, native) {
		t.Fatalf("reason = %q, want the SFTP spelling, not the native UNC prefix %q", result.Reason, native)
	}
}
