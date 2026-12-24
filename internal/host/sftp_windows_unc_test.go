//go:build windows

package host

// These tests exercise the SFTP server stack over a real SMB stack: each test
// publishes a temporary directory as a dedicated share with `net share` and
// then pushes/pulls through the canonical UNC forms, `\\127.0.0.1\share` and
// `\\<hostname>\share`. The unit tests pin the request-shape decisions with an
// in-memory FS; this file verifies that the same decisions hold when the
// requests reach a real SMB server.
//
// The tests need an administrator process (net share requires administrator
// rights) and a running Server (LanmanServer) service. That is the environment
// of the real test machine; the same setup would let them run on an
// administrator Windows CI runner if a windows job is enabled later. A share
// that cannot be created fails the test with the command output instead of
// being skipped, because a silent pass here would leave the real-UNC path
// untested.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/agent"
	"github.com/MisonL/quickrelay/internal/testproc"
)

// Budgets for the SMB fixture calls (item 209, the sftp_windows_unc counterpart
// of the item 202 bounded calls elsewhere): every external command here is a
// local call - `whoami` prints a name, `net share` and `icacls` are one RPC to
// LanmanServer / one ACL write. Measured on the CI windows runner these tests
// run their whole bodies (two shares, push, pull, audit assertions) in 0.14-0.29s
// end to end, so a single call costs tens of milliseconds; 30s sits three orders
// of magnitude above the normal case and still fails a wedged SMB stack - or a
// cleanup call that would otherwise hang the package into the go test global
// timeout while leaving the share and the deny ACL behind.
const (
	whoamiBudget           = 30 * time.Second
	netShareCreateBudget   = 30 * time.Second
	netShareDeleteBudget   = 30 * time.Second
	icaclsDenyBudget       = 30 * time.Second
	icaclsRemoveDenyBudget = 30 * time.Second
)

// shareSeq keeps temporary share names unique within one test binary run (both
// between tests in this file and against a previous run that lost its share).
var shareSeq atomic.Int64

// shareIdentity returns the current process's Windows account in the
// DOMAIN\name form that `net share /GRANT:` takes. The share is granted to
// this account instead of Everyone: the Everyone group's display name is
// localized (German is "Jeder"), so hardcoding "Everyone" would break on
// non-English systems, while an account name resolved from the running
// process matches every locale without a new system call. Granting one
// identity also keeps the share no broader than the test needs.
func shareIdentity(t *testing.T) string {
	t.Helper()
	res := testproc.RunQuiet(testproc.Options{Budget: whoamiBudget}, "whoami")
	if res.Err == nil {
		if name := strings.TrimSpace(string(res.Stdout)); name != "" {
			return name
		}
	}
	if user := os.Getenv("USERNAME"); user != "" {
		if domain := os.Getenv("USERDOMAIN"); domain != "" {
			return domain + `\` + user
		}
		return user
	}
	t.Fatalf("resolve the current Windows account for the share grant: whoami failed (killed at budget: %v): %v", res.TimedOut, res.Err)
	return ""
}

// createTestShare publishes dir as a temporary SMB share granting the current
// account full share permission; NTFS permissions still come from dir's own
// ACL (the temp directory belongs to the test user). The share is removed in
// cleanup before t.TempDir removes the directory, because t.Cleanup runs
// last-in first-out.
func createTestShare(t *testing.T, dir string) string {
	t.Helper()
	name := fmt.Sprintf("qrunctest%d_%d", os.Getpid(), shareSeq.Add(1))
	grant := shareIdentity(t)
	res := testproc.RunQuiet(testproc.Options{Budget: netShareCreateBudget},
		"net", "share", name+"="+dir, "/GRANT:"+grant+",FULL")
	if res.Err != nil {
		t.Fatalf("create SMB share %q for %q granted to %q: %v (killed at budget: %v)\nnet share output:\n%s\n"+
			"these tests need an elevated process (net share requires administrator rights) "+
			"and a running Server (LanmanServer) service", name, dir, grant, res.Err, res.TimedOut, res.Combined())
	}
	t.Cleanup(func() {
		// The delete runs bounded for a second reason beyond the budget above:
		// cleanup hangs are invisible to the test that already passed, but they
		// still hold the package open, and an undeleted share pollutes the next
		// run. A timeout here is logged (the test itself succeeded).
		del := testproc.RunQuiet(testproc.Options{Budget: netShareDeleteBudget},
			"net", "share", name, "/delete", "/y")
		if del.Err != nil {
			t.Logf("delete SMB share %q: %v (killed at budget: %v)\nnet share output:\n%s",
				name, del.Err, del.TimedOut, del.Combined())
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
// filepath.ToSlash(filepath.Clean(path)) through pkg/sftp's cleanPathWithBase
// (v1.13.13, the version go.mod pins), for every path a request carries. On
// Windows filepath.Clean keeps `\\server\share` as the volume prefix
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
	if err == nil || !strings.Contains(err.Error(), "创建远端目录 //"+server) {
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
	deny := testproc.RunQuiet(testproc.Options{Budget: icaclsDenyBudget},
		"icacls", denied, "/deny", "*S-1-1-0:(WD,AD)")
	if deny.Err != nil {
		t.Fatalf("icacls deny on %q: %v (killed at budget: %v)\n%s", denied, deny.Err, deny.TimedOut, deny.Combined())
	}
	t.Cleanup(func() {
		// Bounded for the same reason as the share delete: a hung cleanup would
		// keep the deny ACL on disk for the next run while holding the package.
		remove := testproc.RunQuiet(testproc.Options{Budget: icaclsRemoveDenyBudget},
			"icacls", denied, "/remove:d", "*S-1-1-0")
		if remove.Err != nil {
			t.Logf("icacls remove deny on %q: %v (killed at budget: %v)\n%s",
				denied, remove.Err, remove.TimedOut, remove.Combined())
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
	// auditReason rewrites the native path inside the SMB error text back to
	// the SFTP spelling; the rewrite must fire on the real error message, so
	// the reason names the full audited path.
	if !strings.Contains(result.Reason, wantPath) {
		t.Fatalf("reason = %q, want it to name the audited SFTP path %q", result.Reason, wantPath)
	}
	assertSingleLineReason(t, result.Reason, wantPath)
	// The reason names the SFTP spelling, never the native UNC path; the
	// share root alone is enough to catch a leaked native form.
	if native := `\\` + server + `\` + shareName; strings.Contains(result.Reason, native) {
		t.Fatalf("reason = %q, want the SFTP spelling, not the native UNC prefix %q", result.Reason, native)
	}
}

// writeStubNetCmd drops a stub net.cmd into dir that stands in for the real
// net.exe for PATH-resolved calls (Go resolves a bare "net" against PATH
// first, and the stub directory goes in front of the real one). Share
// creation succeeds and is recorded; the /delete call records the share name
// it was handed and then pings for the hang duration - the "LanmanServer
// wedged during cleanup" shape this test simulates.
func writeStubNetCmd(t *testing.T, dir, marker string, hang time.Duration) {
	t.Helper()
	// ping -n N sleeps roughly N-1 seconds; +1 keeps the stub alive clearly
	// past any of the fixture budgets so an unbounded cleanup cannot slip past
	// the assertion below.
	pingN := int(hang/time.Second) + 1
	script := strings.Join([]string{
		"@echo off",
		`if /i not "%~1"=="share" exit /b 1`,
		`if /i not "%~3"=="/delete" goto create`,
		`echo delete-attempted %~2>>"` + marker + `"`,
		"ping -n " + strconv.Itoa(pingN) + " 127.0.0.1 >nul",
		"exit /b 0",
		":create",
		`echo created %~2>>"` + marker + `"`,
		"exit /b 0",
	}, "\r\n") + "\r\n"
	if err := os.WriteFile(filepath.Join(dir, "net.cmd"), []byte(script), 0o644); err != nil {
		t.Fatalf("write stub net.cmd: %v", err)
	}
}

// TestUncFixtureCleanupIsBounded pins the item 209 bound on the share fixture
// itself with an injected hang: the stub net (first on PATH) creates the share
// happily but hangs ~90s on the /delete cleanup. The cleanup must return at
// its budget (testproc kills the stub's process tree) so the test ends shortly
// after the budget, and the marker must show the delete was attempted on
// exactly the share name createTestShare minted - an unbounded cleanup, which
// is what these fixtures called before item 209, sits through the whole hang
// instead: the package pays it in wall clock (red at any threshold below the
// stub's hang) and the go-test global timeout is what eventually kills the
// run with every other case's outcome. The stub writes only inside its own
// temp dir, so no real share ever exists and nothing survives the test; on a
// bounded-but-tree-kill-failed run a leftover ping exits on its own within
// the stub's 90s.
func TestUncFixtureCleanupIsBounded(t *testing.T) {
	stubDir := t.TempDir()
	marker := filepath.Join(stubDir, "calls.log")
	const stubHang = 90 * time.Second
	writeStubNetCmd(t, stubDir, marker, stubHang)
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	var shareName string
	start := time.Now()
	// Registered before createTestShare's own cleanup so LIFO ordering runs it
	// after the bounded delete attempt finishes (either killed at budget or,
	// before the bound, after the stub's full hang).
	t.Cleanup(func() {
		elapsed := time.Since(start)
		limit := netShareDeleteBudget + testproc.DefaultGrace + 20*time.Second
		if elapsed > limit {
			t.Errorf("fixture teardown took %s, want at most %s: the cleanup net call is not bounded (the stub hung %s)", elapsed, limit, stubHang)
		}
		raw, err := os.ReadFile(marker)
		if err != nil {
			t.Errorf("read stub call marker: %v", err)
			return
		}
		log := string(raw)
		// The batch parser splits arguments on `=` too, so the create line
		// records the share name only (name=path arrives as two tokens) -
		// the name alone is the identity the cleanup must target, which is
		// what this pins. Order matters: the delete attempt must follow the
		// create, both for the name createTestShare minted.
		createdAt := strings.Index(log, "created "+shareName)
		deletedAt := strings.Index(log, "delete-attempted "+shareName)
		if createdAt < 0 {
			t.Errorf("stub create call missing for share %q in %q", shareName, log)
		}
		if deletedAt < 0 {
			t.Errorf("cleanup never attempted the share name %q it created (marker %q)", shareName, log)
		}
		if createdAt >= 0 && deletedAt >= 0 && createdAt > deletedAt {
			t.Errorf("cleanup attempted %q before the create was recorded (marker %q)", shareName, log)
		}
	})

	shareName = createTestShare(t, t.TempDir())
}
