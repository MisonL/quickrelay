package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/agent"
)

func dialSFTP(t *testing.T, rig *secureRig) *sftp.Client {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(rig.signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(rig.agentD.Stream(), "quickrelay", cfg)
	if err != nil {
		t.Fatalf("ssh handshake: %v", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	t.Cleanup(func() { client.Close() })
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	t.Cleanup(func() { sftpClient.Close() })
	return sftpClient
}

func TestSFTPPushPull(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell/path assertions; Windows covered on a real machine")
	}
	rig := newSecureRig(t)

	client := dialSFTP(t, rig)
	root := t.TempDir()

	localSrc := filepath.Join(root, "源文件 中文.txt")
	content := []byte("第一行：中文内容\nsecond line\n\x00binary\xfftail")
	if err := os.WriteFile(localSrc, content, 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remotePath := filepath.Join(root, "sub", "目录", "remote.txt")
	if err := agent.Push(client, localSrc, remotePath); err != nil {
		t.Fatalf("Push: %v", err)
	}
	got, err := os.ReadFile(remotePath)
	if err != nil {
		t.Fatalf("read remote file: %v", err)
	}
	if string(got) != string(content) {
		t.Fatalf("remote content mismatch: %q", got)
	}

	pulledPath := filepath.Join(root, "pulled.txt")
	if err := agent.Pull(client, remotePath, pulledPath); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	back, err := os.ReadFile(pulledPath)
	if err != nil {
		t.Fatalf("read pulled file: %v", err)
	}
	if string(back) != string(content) {
		t.Fatalf("pulled content mismatch: %q", back)
	}
}

func TestSFTPOverwriteGuard(t *testing.T) {
	rig := newSecureRig(t)

	client := dialSFTP(t, rig)
	root := t.TempDir()
	local := filepath.Join(root, "src.txt")
	if err := os.WriteFile(local, []byte("new-content"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remote := filepath.Join(root, "existing.txt")
	if err := os.WriteFile(remote, []byte("old-content"), 0o644); err != nil {
		t.Fatalf("write existing: %v", err)
	}

	err := agent.Push(client, local, remote)
	if err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("Push over existing file error = %v, want exists error", err)
	}
	if got, _ := os.ReadFile(remote); string(got) != "old-content" {
		t.Fatalf("existing file modified without force: %q", got)
	}

	if err := agent.PushWithOptions(client, local, remote, agent.TransferOptions{Force: true}); err != nil {
		t.Fatalf("forced Push: %v", err)
	}
	if got, _ := os.ReadFile(remote); string(got) != "new-content" {
		t.Fatalf("forced overwrite content = %q", got)
	}

	localExist := filepath.Join(root, "local-exists.txt")
	if err := os.WriteFile(localExist, []byte("local-old"), 0o644); err != nil {
		t.Fatalf("write local existing: %v", err)
	}
	err = agent.Pull(client, remote, localExist)
	if err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("Pull over existing local file error = %v, want exists error", err)
	}
	if got, _ := os.ReadFile(localExist); string(got) != "local-old" {
		t.Fatalf("local existing file modified without force: %q", got)
	}
	if err := agent.PullWithOptions(client, remote, localExist, agent.TransferOptions{Force: true}); err != nil {
		t.Fatalf("forced Pull: %v", err)
	}
	if got, _ := os.ReadFile(localExist); string(got) != "new-content" {
		t.Fatalf("forced pull content = %q", got)
	}
}

func waitFileAudit(t *testing.T, sink *testAuditSink, starts, results, unknowns int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s, r, u := sink.fileCounts()
		if s >= starts && r >= results && u >= unknowns {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	s, r, u := sink.fileCounts()
	t.Fatalf("file audit counts = %d starts / %d results / %d unknowns, want >= %d/%d/%d", s, r, u, starts, results, unknowns)
}

func TestSFTPFileTransfersAreAudited(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path assertions; Windows covered on a real machine")
	}
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()

	localSrc := filepath.Join(root, "source.txt")
	content := []byte("审计内容 first line\nsecond line with bytes\n")
	if err := os.WriteFile(localSrc, content, 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remotePath := filepath.Join(root, "remote", "transferred.txt")
	if err := agent.Push(client, localSrc, remotePath); err != nil {
		t.Fatalf("Push: %v", err)
	}
	pulledPath := filepath.Join(root, "pulled.txt")
	if err := agent.Pull(client, remotePath, pulledPath); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	waitFileAudit(t, rig.audit, 2, 2, 0)

	sum := sha256.Sum256(content)
	wantSHA := hex.EncodeToString(sum[:])
	starts, results := rig.audit.fileTransferRecords()
	if len(starts) != 2 || len(results) != 2 {
		t.Fatalf("file records = %d/%d, want 2/2", len(starts), len(results))
	}

	byID := make(map[uint64]auditFrame, len(results))
	for _, result := range results {
		byID[result.ID] = result
	}
	seenDir := make(map[string]bool)
	for _, start := range starts {
		if start.Kind != auditKindFile || start.Phase != "start" || start.Path != remotePath {
			t.Fatalf("file start = %+v", start)
		}
		if start.Text != "" || start.Bytes != 0 || start.SHA256 != "" {
			t.Fatalf("file start carries transfer result fields: %+v", start)
		}
		seenDir[start.Dir] = true
		result, ok := byID[start.ID]
		if !ok {
			t.Fatalf("no file result for transfer id %d", start.ID)
		}
		if result.Kind != auditKindFile || result.Phase != "result" || result.Dir != start.Dir || result.Path != remotePath {
			t.Fatalf("file result = %+v (start %+v)", result, start)
		}
		if result.Bytes != int64(len(content)) {
			t.Fatalf("%s bytes = %d, want %d", start.Dir, result.Bytes, len(content))
		}
		if result.SHA256 != wantSHA {
			t.Fatalf("%s sha256 = %q, want %q", start.Dir, result.SHA256, wantSHA)
		}
		if result.Status != "completed" || result.SHA256Skipped != "" {
			t.Fatalf("%s result status = %q skipped = %q", start.Dir, result.Status, result.SHA256Skipped)
		}
	}
	if !seenDir["push"] || !seenDir["pull"] {
		t.Fatalf("transfer directions = %v, want push and pull", seenDir)
	}

	// The audit records must never carry file content or an agent-local path.
	raw, _ := json.Marshal(append(starts, results...))
	for _, secret := range []string{string(content), localSrc, pulledPath} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("file audit payload leaks local data")
		}
	}
}

func TestSFTPTransferRefusedWhenStartAuditFails(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()
	local := filepath.Join(root, "src.txt")
	if err := os.WriteFile(local, []byte("blocked"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remote := filepath.Join(root, "must-not-exist.txt")
	rig.audit.setFileFailures(true, false)

	err := agent.Push(client, local, remote)
	if err == nil || !strings.Contains(err.Error(), "审计通道不可用") {
		t.Fatalf("Push error = %v, want the audit-unavailable refusal", err)
	}
	if _, statErr := os.Stat(remote); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("transfer started without a durable start record: stat err = %v", statErr)
	}

	// The session stays paused after the audit failure.
	rig.audit.setFileFailures(false, false)
	if err := agent.Push(client, local, remote); err == nil || !strings.Contains(err.Error(), "审计") {
		t.Fatalf("Push after audit failure = %v, want refusal", err)
	}
}

func TestSFTPTransferRefusedAfterResultAuditFails(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()
	local := filepath.Join(root, "src.txt")
	if err := os.WriteFile(local, []byte("data"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remote := filepath.Join(root, "first.txt")
	rig.audit.setFileFailures(false, true)

	err := agent.Push(client, local, remote)
	if err == nil || !strings.Contains(err.Error(), "审计记录写入失败") {
		t.Fatalf("Push error = %v, want the result-audit failure", err)
	}

	// The next transfer is refused under the same pause semantics.
	rig.audit.setFileFailures(false, false)
	second := filepath.Join(root, "second.txt")
	if err := agent.Push(client, local, second); err == nil || !strings.Contains(err.Error(), "审计通道不可用") {
		t.Fatalf("second Push = %v, want the audit-unavailable refusal", err)
	}
}

func TestSFTPDisconnectLeavesUnknownFileTransfer(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	remote := filepath.Join(t.TempDir(), "partial.bin")

	f, err := client.Create(remote)
	if err != nil {
		t.Fatalf("create remote: %v", err)
	}
	if _, err := f.Write(bytes.Repeat([]byte("x"), 4096)); err != nil {
		t.Fatalf("write partial data: %v", err)
	}
	waitFileAudit(t, rig.audit, 1, 0, 0)
	starts, _ := rig.audit.fileTransferRecords()
	if len(starts) != 1 || starts[0].Dir != "push" || starts[0].Path != remote {
		t.Fatalf("file start = %+v", starts)
	}
	id := starts[0].ID

	_ = rig.agentWS.Close(websocket.StatusNormalClosure, "cut transfer")
	waitServe(t, rig)

	deadline := time.Now().Add(3 * time.Second)
	var unknown []uint64
	for time.Now().Before(deadline) {
		unknown = rig.audit.unknownFileIDs()
		if len(unknown) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(unknown) != 1 || unknown[0] != id {
		t.Fatalf("unknown file ids = %v, want [%d]", unknown, id)
	}
	if _, results, _ := rig.audit.fileCounts(); results != 0 {
		t.Fatalf("interrupted transfer produced %d file results, want none", results)
	}
}

func TestSFTPAbortedPullIsRecordedAsFailed(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()

	remote := filepath.Join(root, "full.txt")
	if err := os.WriteFile(remote, []byte("0123456789"), 0o644); err != nil {
		t.Fatalf("write remote: %v", err)
	}
	f, err := client.Open(remote)
	if err != nil {
		t.Fatalf("open remote: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := f.Read(buf); err != nil {
		t.Fatalf("partial read: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close partial download: %v", err)
	}

	waitFileAudit(t, rig.audit, 1, 1, 0)
	_, results := rig.audit.fileTransferRecords()
	if len(results) != 1 {
		t.Fatalf("file results = %+v", results)
	}
	result := results[0]
	if result.Dir != "pull" || result.Bytes != 4 || result.Status != "failed" {
		t.Fatalf("partial pull result = %+v, want 4 bytes failed", result)
	}
	if result.SHA256 != "" || result.SHA256Skipped != "传输未完成" {
		t.Fatalf("partial pull checksum = %q skipped = %q", result.SHA256, result.SHA256Skipped)
	}
}
