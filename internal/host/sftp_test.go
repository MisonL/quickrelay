package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/agent"
	"github.com/MisonL/quickrelay/internal/proto"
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
	if err == nil || !strings.Contains(err.Error(), "目标文件已存在") {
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
	if err == nil || !strings.Contains(err.Error(), "目标文件已存在") {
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

// waitFileAudit is the file-transfer twin of waitAudit: it polls (for up to
// 3s) until the sink has recorded at least the given number of file start /
// result / unknown records. Same constraint - the comparison is a lower bound
// (s >= starts && r >= results && u >= unknowns), so results=0 says nothing
// about extra records. Exact-set checks must read fileTransferRecords() or
// fileResultPayloads() themselves.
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

// TestSFTPLargePullIsAuditedAsCompleted covers the pkg/sftp client's
// concurrent pre-reads: for files larger than maxPacket (32 KiB) the client
// keeps issuing reads past EOF, and those probe reads return (0, io.EOF).
// They move no data and must not stretch the transfer's tracked range, or a
// complete pull closes as "failed" with "传输未完成". The sizes cover both an
// exact maxPacket multiple and a final partial chunk, whose ReadAt returns
// (n > 0, io.EOF).
func TestSFTPLargePullIsAuditedAsCompleted(t *testing.T) {
	cases := []struct {
		name string
		size int
	}{
		{name: "maxPacket multiple", size: 256 << 10},
		{name: "partial final chunk", size: 100000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rig := newSecureRig(t)
			client := dialSFTP(t, rig)
			root := t.TempDir()

			content := make([]byte, tc.size)
			x := uint32(0x9e3779b9)
			for i := range content {
				x = x*1664525 + 1013904223
				content[i] = byte(x >> 24)
			}
			localSrc := filepath.Join(root, "large-source.bin")
			if err := os.WriteFile(localSrc, content, 0o644); err != nil {
				t.Fatalf("write source: %v", err)
			}
			// The SFTP path is POSIX-style on every platform: "/C:/..." on Windows.
			remotePath := realPath(localSrc)

			pulledPath := filepath.Join(root, "large-pulled.bin")
			if err := agent.Pull(client, remotePath, pulledPath); err != nil {
				t.Fatalf("Pull: %v", err)
			}
			back, err := os.ReadFile(pulledPath)
			if err != nil {
				t.Fatalf("read pulled file: %v", err)
			}
			if !bytes.Equal(back, content) {
				t.Fatalf("pulled content mismatch: got %d bytes, want %d", len(back), len(content))
			}

			waitFileAudit(t, rig.audit, 1, 1, 0)
			_, results := rig.audit.fileTransferRecords()
			if len(results) != 1 {
				t.Fatalf("file results = %+v", results)
			}
			result := results[0]
			if result.Dir != "pull" || result.Status != "completed" {
				t.Fatalf("large pull result = dir %q status %q skipped %q, want pull/completed", result.Dir, result.Status, result.SHA256Skipped)
			}
			if result.Bytes != int64(len(content)) {
				t.Fatalf("large pull bytes = %d, want %d", result.Bytes, len(content))
			}
			sum := sha256.Sum256(content)
			if wantSHA := hex.EncodeToString(sum[:]); result.SHA256 != wantSHA {
				t.Fatalf("large pull sha256 = %q, want %q", result.SHA256, wantSHA)
			}
			if result.SHA256Skipped != "" {
				t.Fatalf("large pull sha256_skipped = %q, want empty", result.SHA256Skipped)
			}
		})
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
	// The SFTP path is POSIX-style on every platform: "/C:/..." on Windows.
	remote := realPath(filepath.Join(t.TempDir(), "partial.bin"))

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
	// The short transfer is the reason the record failed; the console shows it
	// next to the status.
	if result.Reason != "传输未完成" {
		t.Fatalf("partial pull reason = %q, want 传输未完成", result.Reason)
	}
}

// TestSFTPCreateShortOverwriteIsRecordedAsFailed covers the read-write handle
// that pkg/sftp's Client.Create uses (creat/trunc flags => audited as "push"):
// a client that opens an existing file without truncating, writes fewer bytes
// than the file holds and closes must be recorded failed like the write-only
// path, not completed.
func TestSFTPCreateShortOverwriteIsRecordedAsFailed(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()

	remote := filepath.Join(root, "existing.bin")
	if err := os.WriteFile(remote, make([]byte, 100), 0o644); err != nil {
		t.Fatalf("seed remote: %v", err)
	}
	f, err := client.OpenFile(remote, os.O_RDWR|os.O_CREATE)
	if err != nil {
		t.Fatalf("open read-write: %v", err)
	}
	if _, err := f.Write(make([]byte, 50)); err != nil {
		t.Fatalf("partial write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close partial overwrite: %v", err)
	}

	waitFileAudit(t, rig.audit, 1, 1, 0)
	_, results := rig.audit.fileTransferRecords()
	if len(results) != 1 {
		t.Fatalf("file results = %+v", results)
	}
	result := results[0]
	if result.Dir != "push" || result.Status != "failed" {
		t.Fatalf("short create overwrite result = %+v, want dir push, status failed", result)
	}
	if result.SHA256 != "" || result.SHA256Skipped != "传输未完成" || result.Reason != "传输未完成" {
		t.Fatalf("short create overwrite checksum = %q skipped = %q reason = %q", result.SHA256, result.SHA256Skipped, result.Reason)
	}
}

type stubAuditor struct {
	beginErr   error
	failFinish bool
	cmdStarts  []auditFrame
	finished   []auditFrame
	fileStarts int
	abandoned  int
	// onBegin runs inside BeginFile, so a test can end the session or the
	// channel while the audit handshake is still in flight.
	onBegin func()
	// abandoned records the transfers settled without an outcome.
	abandonedPaths []string
}

func (s *stubAuditor) BeginFile(context.Context, string, string) (uint64, error) {
	if s.beginErr != nil {
		return 0, s.beginErr
	}
	s.fileStarts++
	if s.onBegin != nil {
		s.onBegin()
	}
	return 7, nil
}

func (s *stubAuditor) FinishFile(_ context.Context, id uint64, dir, path string, bytes int64, sha, skipped, status, reason string) bool {
	s.finished = append(s.finished, auditFrame{
		Kind: auditKindFile, Phase: "result", ID: id, Dir: dir, Path: path,
		Bytes: bytes, SHA256: sha, SHA256Skipped: skipped, Status: status, Reason: reason,
	})
	return !s.failFinish
}

func (s *stubAuditor) BeginFileCmd(_ context.Context, op, path, target string) (uint64, error) {
	if s.beginErr != nil {
		return 0, s.beginErr
	}
	s.cmdStarts = append(s.cmdStarts, auditFrame{
		Kind: auditKindFile, Phase: "start", ID: 9, Dir: op, Path: path, Target: target,
	})
	return 9, nil
}

func (s *stubAuditor) FinishFileCmd(_ context.Context, id uint64, op, path, target, status, reason string) bool {
	s.finished = append(s.finished, auditFrame{
		Kind: auditKindFile, Phase: "result", ID: id, Dir: op, Path: path, Target: target, Status: status, Reason: reason,
	})
	return !s.failFinish
}

func (s *stubAuditor) AbandonFile(_ context.Context, _ uint64, _ string, path, reason string) {
	s.abandoned++
	s.abandonedPaths = append(s.abandonedPaths, path+": "+reason)
}

// FileFamilyAllowed keeps these tests on the negotiated side of the gate;
// refusal-of-the-family behaviour is pinned in nego_sftp_test.go.
func (s *stubAuditor) FileFamilyAllowed() bool { return true }

func TestLocalPath(t *testing.T) {
	cases := []struct{ in, windows string }{
		// A drive-less POSIX path maps to a root-relative path on the current
		// drive on Windows; the host cannot know which drive was meant.
		{"/srv/data.bin", `\srv\data.bin`},
		{"/C:/dir/file.txt", `C:\dir\file.txt`},
		{`C:\dir\file.txt`, `C:\dir\file.txt`},
		{"C:/dir/file.txt", `C:\dir\file.txt`},
		{"//server/share/file.txt", `\\server\share\file.txt`},
		{"relative/dir/file.txt", `relative\dir\file.txt`},
		{"/C:", `C:\`},
	}
	for _, c := range cases {
		want := c.in
		if runtime.GOOS == "windows" {
			want = c.windows
		}
		if got := localPath(c.in); got != want {
			t.Errorf("localPath(%q) = %q on %s, want %q", c.in, got, runtime.GOOS, want)
		}
	}
}

func TestTransferKeepsRemotePathAndLocalPathSeparate(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "data.bin")
	// The SFTP path is POSIX-style on every platform: "/C:/..." on Windows.
	remote := realPath(local)
	auditor := &stubAuditor{}
	h := &transferHandler{ctx: context.Background(), audit: auditor, fs: localFileSystem{}}
	tr, err := h.begin("push", true, sftp.NewRequest("Put", remote), func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.Create(local)
		if err != nil {
			return nil, nil, err
		}
		return f, nil, nil
	})
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	if tr.remote != remote {
		t.Fatalf("transfer remote = %q, want %q", tr.remote, remote)
	}
	if tr.local != localPath(remote) {
		t.Fatalf("transfer local = %q, want %q", tr.local, localPath(remote))
	}
}

func TestBeginTransferBackpressureMessage(t *testing.T) {
	backpressure := &backpressureError{timeout: 10 * time.Second}
	h := &transferHandler{ctx: context.Background(), audit: &stubAuditor{beginErr: backpressure}}
	r := sftp.NewRequest("Put", "/srv/x")
	_, err := h.begin("push", true, r, func() (io.WriterAt, io.ReaderAt, error) { return nil, nil, nil })
	// The message must show that a bounded wait happened and name its bound.
	if err == nil || !strings.Contains(err.Error(), "上一条审计结果在 10s 内未落盘确认") || !strings.Contains(err.Error(), "本次传输被拒") {
		t.Fatalf("backpressure error = %v", err)
	}
	if !errors.Is(err, errAuditBackpressure) {
		t.Fatalf("backpressure error does not match the sentinel: %v", err)
	}
	cmder := &auditedFileCmder{ctx: context.Background(), audit: &stubAuditor{beginErr: backpressure}, fs: localFileSystem{}}
	if err := cmder.Filecmd(sftp.NewRequest("Remove", "/srv/x")); err == nil || !strings.Contains(err.Error(), "10s") || !strings.Contains(err.Error(), "本次操作被拒") {
		t.Fatalf("file command backpressure error = %v", err)
	}

	h.audit = &stubAuditor{beginErr: errAuditUnavailable}
	if _, err := h.begin("push", true, r, func() (io.WriterAt, io.ReaderAt, error) { return nil, nil, nil }); err == nil || !strings.Contains(err.Error(), "审计通道不可用") {
		t.Fatalf("unavailable error = %v", err)
	}
}

func TestSFTPStartTimeoutRefusesTransfer(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, 40*time.Millisecond)
	serverSide, clientSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = SFTPSubsystem(ctx, &pipeChannel{Conn: serverSide, stderr: discardReadWriter{}}, gate)
	}()
	client, err := sftp.NewClientPipe(clientSide, clientSide)
	if err != nil {
		t.Fatalf("sftp client pipe: %v", err)
	}
	defer client.Close()

	remote := filepath.Join(t.TempDir(), "blocked.txt")
	if err := os.WriteFile(remote, []byte("readable"), 0o644); err != nil {
		t.Fatalf("write remote: %v", err)
	}
	if _, err := client.Open(remote); err == nil || !strings.Contains(err.Error(), "审计通道不可用") {
		t.Fatalf("Open during a start-ack timeout = %v, want the audit-unavailable refusal", err)
	}
}

type pipeChannel struct {
	net.Conn
	stderr io.ReadWriter
}

func (c *pipeChannel) CloseWrite() error                              { return c.Conn.Close() }
func (c *pipeChannel) SendRequest(string, bool, []byte) (bool, error) { return false, nil }
func (c *pipeChannel) Stderr() io.ReadWriter                          { return c.stderr }

type discardReadWriter struct{}

func (discardReadWriter) Read([]byte) (int, error)    { return 0, io.EOF }
func (discardReadWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestSFTPLargeTransferSkipsHash(t *testing.T) {
	old := MaxHashedFileSize
	MaxHashedFileSize = 4
	defer func() { MaxHashedFileSize = old }()

	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	dir := t.TempDir()
	local := filepath.Join(dir, "big.txt")
	content := []byte("more than four bytes")
	if err := os.WriteFile(local, content, 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remote := filepath.Join(dir, "remote-big.txt")
	if err := agent.Push(client, local, remote); err != nil {
		t.Fatalf("Push: %v", err)
	}
	waitFileAudit(t, rig.audit, 1, 1, 0)
	_, results := rig.audit.fileTransferRecords()
	if len(results) != 1 {
		t.Fatalf("file results = %+v", results)
	}
	result := results[0]
	if result.Status != "completed" || result.Bytes != int64(len(content)) {
		t.Fatalf("large result = %+v", result)
	}
	if result.SHA256 != "" || result.SHA256Skipped != "超过 256 MiB" {
		t.Fatalf("large checksum = %q skipped %q, want skipped above the limit", result.SHA256, result.SHA256Skipped)
	}
}

func TestSFTPOpenFileReadWrite(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	remote := filepath.Join(t.TempDir(), "random.bin")
	if err := os.WriteFile(remote, []byte("abcdefghij"), 0o644); err != nil {
		t.Fatalf("write remote: %v", err)
	}

	f, err := client.OpenFile(remote, os.O_RDWR)
	if err != nil {
		t.Fatalf("OpenFile O_RDWR: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := f.ReadAt(buf, 0); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt: %v", err)
	}
	if _, err := f.WriteAt([]byte("XY"), 2); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got, err := os.ReadFile(remote)
	if err != nil {
		t.Fatalf("read remote: %v", err)
	}
	if string(got) != "abXYefghij" {
		t.Fatalf("read-write content = %q", got)
	}

	waitFileAudit(t, rig.audit, 1, 1, 0)
	starts, results := rig.audit.fileTransferRecords()
	if len(starts) != 1 || starts[0].Dir != "rw" {
		t.Fatalf("read-write start = %+v", starts)
	}
	if len(results) != 1 || results[0].Status != "completed" || results[0].Dir != "rw" {
		t.Fatalf("read-write result = %+v", results)
	}
}

func TestSFTPFileCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode assertions; Windows covered on a real machine")
	}
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")

	if err := client.Mkdir(sub); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	entries, err := client.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	found := false
	for _, entry := range entries {
		if entry.Name() == "sub" && entry.IsDir() {
			found = true
		}
	}
	if !found {
		t.Fatalf("ReadDir did not list the new directory")
	}
	if info, err := client.Stat(sub); err != nil || !info.IsDir() {
		t.Fatalf("Stat = %+v, %v", info, err)
	}

	first := filepath.Join(dir, "first.txt")
	f, err := client.Create(first)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := f.Write([]byte("123456")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	second := filepath.Join(dir, "second.txt")
	if err := client.Rename(first, second); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := client.Truncate(second, 3); err != nil {
		t.Fatalf("Truncate: %v", err)
	}
	if err := client.Chmod(second, 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	stamp := time.Unix(1700000000, 0)
	if err := client.Chtimes(second, stamp, stamp); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	info, err := os.Stat(second)
	if err != nil {
		t.Fatalf("stat renamed: %v", err)
	}
	if info.Size() != 3 || info.Mode().Perm() != 0o600 || !info.ModTime().Equal(stamp) {
		t.Fatalf("setstat result = size %d mode %v mtime %v", info.Size(), info.Mode().Perm(), info.ModTime())
	}
	content, _ := os.ReadFile(second)
	if string(content) != "123" {
		t.Fatalf("truncated content = %q", content)
	}

	if err := client.Remove(second); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := client.RemoveDirectory(sub); err != nil {
		t.Fatalf("RemoveDirectory: %v", err)
	}
}

func TestSFTPOpenFailureReportsAuditFailure(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	rig.audit.setFileFailures(false, true)

	missing := filepath.Join(t.TempDir(), "missing.txt")
	_, err := client.Open(missing)
	if err == nil || !strings.Contains(err.Error(), "审计记录写入失败") {
		t.Fatalf("open failure with a failed result record = %v, want the audit-result error", err)
	}
}

// TestTransferFinishesOnLocalPathNotAuditPath pins the Windows mapping fix:
// the audit path may be a remote SFTP path ("/C:/...") that does not exist as
// a local path, while stat/hash must use the mapped local path.
func TestTransferFinishesOnLocalPathNotAuditPath(t *testing.T) {
	local := filepath.Join(t.TempDir(), "content.bin")
	content := []byte("content")
	if err := os.WriteFile(local, content, 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	f, err := os.OpenFile(local, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	const remote = "/C:/definitely/not/a/local/path.bin"
	auditor := &stubAuditor{}
	tr := newFileTransfer(context.Background(), auditor, "push", true, remote, local, 1, f, nil)
	if _, err := tr.WriteAt(content, 0); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(auditor.finished) != 1 {
		t.Fatalf("finished records = %+v", auditor.finished)
	}
	record := auditor.finished[0]
	if record.Status != "completed" {
		t.Fatalf("status = %q, want completed (stat/hash must use %q, not the audit path)", record.Status, local)
	}
	sum := sha256.Sum256(content)
	if record.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha256 = %q", record.SHA256)
	}
	if record.Path != remote {
		t.Fatalf("audit path = %q, want the remote SFTP path %q", record.Path, remote)
	}
}

// TestRealPathKeepsPOSIXShape checks the non-Windows half of realPath: an
// absolute local path is already a valid SFTP path.
func TestRealPathKeepsPOSIXShape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows covered by TestWindowsRealPathDrivePrefix")
	}
	dir := t.TempDir()
	got, err := localFileSystem{}.RealPath(dir)
	if err != nil {
		t.Fatalf("RealPath: %v", err)
	}
	if got != filepath.ToSlash(dir) {
		t.Fatalf("RealPath(%q) = %q, want %q", dir, got, filepath.ToSlash(dir))
	}
}

// TestTransferSizeCheckUsesMaxOffset covers a resumed or sparse upload: the
// client writes only the tail of an existing file, so cumulative bytes are
// smaller than the file and a byte-total comparison would report failure.
func TestTransferSizeCheckUsesMaxOffset(t *testing.T) {
	local := filepath.Join(t.TempDir(), "resumed.bin")
	if err := os.WriteFile(local, make([]byte, 100), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	f, err := os.OpenFile(local, os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	auditor := &stubAuditor{}
	tr := newFileTransfer(context.Background(), auditor, "push", true, filepath.ToSlash(local), local, 1, f, nil)
	if _, err := tr.WriteAt([]byte("0123456789"), 90); err != nil {
		t.Fatalf("WriteAt tail: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(auditor.finished) != 1 {
		t.Fatalf("finished records = %+v", auditor.finished)
	}
	if got := auditor.finished[0]; got.Status != "completed" || got.Bytes != 10 {
		t.Fatalf("resumed result = %+v, want completed with 10 bytes", got)
	}
}

// TestTransferShortWriteStillFails keeps the short-write guard honest: when
// the highest offset written is below the file size, the result is failed.
func TestTransferShortWriteStillFails(t *testing.T) {
	local := filepath.Join(t.TempDir(), "short.bin")
	if err := os.WriteFile(local, make([]byte, 100), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	f, err := os.OpenFile(local, os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	auditor := &stubAuditor{}
	tr := newFileTransfer(context.Background(), auditor, "push", true, filepath.ToSlash(local), local, 1, f, nil)
	if _, err := tr.WriteAt(make([]byte, 50), 0); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := auditor.finished[0]; got.Status != "failed" {
		t.Fatalf("short write status = %q, want failed", got.Status)
	}
}

// TestTransferZeroByteReadPastEOFStillCompletes covers the probe reads that
// pkg/sftp's concurrent WriteTo issues past EOF: the server sees ReadAt
// return (0, io.EOF) at an offset beyond the file. That probe moves no data
// and must not extend the tracked range; the fully read file still closes as
// completed with only the bytes actually read.
func TestTransferZeroByteReadPastEOFStillCompletes(t *testing.T) {
	local := filepath.Join(t.TempDir(), "probe.bin")
	content := make([]byte, 100)
	for i := range content {
		content[i] = byte(i)
	}
	if err := os.WriteFile(local, content, 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	f, err := os.Open(local)
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	auditor := &stubAuditor{}
	tr := newFileTransfer(context.Background(), auditor, "pull", true, filepath.ToSlash(local), local, 1, nil, f)
	if n, err := tr.ReadAt(make([]byte, len(content)), 0); n != len(content) || err != nil {
		t.Fatalf("ReadAt full = %d, %v, want %d, nil", n, err, len(content))
	}
	if n, err := tr.ReadAt(make([]byte, 16), 200); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt past EOF = %d, %v, want 0, io.EOF", n, err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(auditor.finished) != 1 {
		t.Fatalf("finished records = %+v", auditor.finished)
	}
	got := auditor.finished[0]
	if got.Status != "completed" || got.Bytes != int64(len(content)) {
		t.Fatalf("probe read result = status %q bytes %d skipped %q, want completed with %d bytes", got.Status, got.Bytes, got.SHA256Skipped, len(content))
	}
	sum := sha256.Sum256(content)
	if got.SHA256 != hex.EncodeToString(sum[:]) || got.SHA256Skipped != "" {
		t.Fatalf("probe read checksum = %q skipped = %q", got.SHA256, got.SHA256Skipped)
	}
}

// TestTransferZeroByteWritePastEOFDoesNotStretchRange mirrors the read case
// for the write path: a zero-length write at an offset beyond the file moves
// no data and must not extend the tracked range or count bytes.
func TestTransferZeroByteWritePastEOFDoesNotStretchRange(t *testing.T) {
	local := filepath.Join(t.TempDir(), "zero-write.bin")
	if err := os.WriteFile(local, make([]byte, 100), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	f, err := os.OpenFile(local, os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	auditor := &stubAuditor{}
	tr := newFileTransfer(context.Background(), auditor, "push", true, filepath.ToSlash(local), local, 1, f, nil)
	if n, err := tr.WriteAt(make([]byte, 100), 0); n != 100 || err != nil {
		t.Fatalf("WriteAt full = %d, %v, want 100, nil", n, err)
	}
	if n, err := tr.WriteAt([]byte{}, 200); n != 0 || err != nil {
		t.Fatalf("WriteAt past EOF = %d, %v, want 0, nil", n, err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(auditor.finished) != 1 {
		t.Fatalf("finished records = %+v", auditor.finished)
	}
	got := auditor.finished[0]
	if got.Status != "completed" || got.Bytes != 100 {
		t.Fatalf("zero write result = status %q bytes %d skipped %q, want completed with 100 bytes", got.Status, got.Bytes, got.SHA256Skipped)
	}
}

// TestSetstatWithoutAttributesReturnsError covers the malformed Setstat path:
// a request with no attributes must fail with a clear error instead of a
// silent success.
func TestSetstatWithoutAttributesReturnsError(t *testing.T) {
	err := setstat(&sftp.Request{Method: "Setstat", Filepath: filepath.Join(t.TempDir(), "x"), Attrs: []byte{0x01}})
	if err == nil || !strings.Contains(err.Error(), "without attributes") {
		t.Fatalf("setstat without attributes = %v, want an explicit attributes error", err)
	}
}

// TestBeginTransferSurfacesOpenLimitError checks that the per-session open
// cap reaches the operator as its own error instead of being flattened into
// "audit channel unavailable".
func TestBeginTransferSurfacesOpenLimitError(t *testing.T) {
	h := &transferHandler{ctx: context.Background(), audit: &stubAuditor{beginErr: errTooManyTransfers}, fs: localFileSystem{}}
	_, err := h.begin("push", true, sftp.NewRequest("Put", "/srv/nope.bin"), func() (io.WriterAt, io.ReaderAt, error) {
		t.Fatal("open ran for a refused transfer")
		return nil, nil, nil
	})
	if !errors.Is(err, errTooManyTransfers) {
		t.Fatalf("begin error = %v, want errTooManyTransfers", err)
	}
}

// TestSFTPDestructiveFileCommandsAreAudited covers the FileCmd operations the
// owner chose to audit: remove, rmdir, rename, truncate, symlink and link.
func TestSFTPDestructiveFileCommandsAreAudited(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/link semantics; Windows covered on a real machine")
	}
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()

	victim := filepath.Join(root, "victim.txt")
	if err := os.WriteFile(victim, []byte("gone"), 0o644); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	if err := client.Remove(victim); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	oldDir := filepath.Join(root, "olddir")
	if err := os.Mkdir(oldDir, 0o755); err != nil {
		t.Fatalf("mkdir olddir: %v", err)
	}
	if err := client.RemoveDirectory(oldDir); err != nil {
		t.Fatalf("RemoveDirectory: %v", err)
	}

	src := filepath.Join(root, "a.bin")
	if err := os.WriteFile(src, []byte("content"), 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}
	dst := filepath.Join(root, "b.bin")
	if err := client.Rename(src, dst); err != nil {
		t.Fatalf("Rename: %v", err)
	}

	trunc := filepath.Join(root, "trunc.bin")
	if err := os.WriteFile(trunc, []byte("0123456789"), 0o644); err != nil {
		t.Fatalf("write trunc: %v", err)
	}
	if err := client.Truncate(trunc, 3); err != nil {
		t.Fatalf("Truncate: %v", err)
	}

	link := filepath.Join(root, "link.bin")
	if err := client.Symlink(trunc, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	hard := filepath.Join(root, "hard.bin")
	if err := client.Link(trunc, hard); err != nil {
		t.Fatalf("Link: %v", err)
	}

	waitFileAudit(t, rig.audit, 6, 6, 0)
	starts, results := rig.audit.fileTransferRecords()
	if len(starts) != 6 || len(results) != 6 {
		t.Fatalf("file records = %d starts / %d results, want 6/6", len(starts), len(results))
	}
	byStart := make(map[string]auditFrame, len(starts))
	for _, start := range starts {
		if start.Kind != auditKindFile || start.Phase != "start" {
			t.Fatalf("start record = %+v", start)
		}
		byStart[start.Dir] = start
	}
	want := map[string]struct{ path, target string }{
		"remove":   {victim, ""},
		"rmdir":    {oldDir, ""},
		"rename":   {src, dst},
		"truncate": {trunc, ""},
		"symlink":  {link, trunc},
		"link":     {hard, trunc},
	}
	for op, exp := range want {
		got, ok := byStart[op]
		if !ok {
			t.Fatalf("no audit start for %q (starts=%+v)", op, starts)
		}
		if got.Path != exp.path || got.Target != exp.target {
			t.Errorf("%s start path/target = %q/%q, want %q/%q", op, got.Path, got.Target, exp.path, exp.target)
		}
		if got.Bytes != 0 || got.SHA256 != "" || got.SHA256Skipped != "" {
			t.Errorf("%s start carries content fields: %+v", op, got)
		}
	}
	for _, result := range results {
		if result.Status != "completed" {
			t.Errorf("%s result status = %q, want completed", result.Dir, result.Status)
		}
		if result.Bytes != 0 || result.SHA256 != "" {
			t.Errorf("%s result carries content fields: %+v", result.Dir, result)
		}
	}

	// The operations really ran.
	if _, err := os.Stat(victim); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("victim still exists: %v", err)
	}
	if _, err := os.Stat(oldDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rmdir target still exists: %v", err)
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rename source still exists: %v", err)
	}
	if info, err := os.Stat(dst); err != nil || info.Size() != 7 {
		t.Fatalf("rename target = %+v, %v", info, err)
	}
	if info, err := os.Stat(trunc); err != nil || info.Size() != 3 {
		t.Fatalf("truncate result = %+v, %v", info, err)
	}
	if target, err := os.Readlink(link); err != nil || target != trunc {
		t.Fatalf("symlink target = %q, %v", target, err)
	}
	if info, err := os.Stat(hard); err != nil || info.Size() != 3 {
		t.Fatalf("hardlink = %+v, %v", info, err)
	}
}

// TestSFTPNonDestructiveCommandsStayUnaudited pins the boundary: mkdir,
// directory listing/stat and non-size Setstat (chmod, times) produce no file
// audit records.
func TestSFTPNonDestructiveCommandsStayUnaudited(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()

	file := filepath.Join(root, "plain.txt")
	if err := os.WriteFile(file, []byte("plain"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	sub := filepath.Join(root, "sub")
	if err := client.Mkdir(sub); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := client.ReadDir(root); err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if _, err := client.Stat(file); err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if err := client.Chmod(file, 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	stamp := time.Unix(1700000000, 0)
	if err := client.Chtimes(file, stamp, stamp); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	// Give the relay goroutines a moment; nothing should ever be recorded.
	time.Sleep(150 * time.Millisecond)
	if starts, results, unknowns := rig.audit.fileCounts(); starts != 0 || results != 0 || unknowns != 0 {
		t.Fatalf("non-destructive commands produced audit records: %d/%d/%d", starts, results, unknowns)
	}
}

// TestSFTPDestructiveCommandRefusedWhenStartFails covers the first invariant:
// a Remove whose start record cannot be persisted must not touch the file.
func TestSFTPDestructiveCommandRefusedWhenStartFails(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	rig.audit.setFileFailures(true, false)

	err := client.Remove(victim)
	if err == nil || !strings.Contains(err.Error(), "审计通道不可用") {
		t.Fatalf("Remove with a failed start audit = %v, want the audit-unavailable error", err)
	}
	if _, statErr := os.Stat(victim); statErr != nil {
		t.Fatalf("file was removed before its audit start was confirmed: %v", statErr)
	}
}

// TestSFTPDestructiveCommandResultFailurePauses covers the second invariant:
// the operation runs before the result is persisted, so a failed result means
// the operation happened and later operations are refused.
func TestSFTPDestructiveCommandResultFailurePauses(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()
	first := filepath.Join(root, "first.txt")
	second := filepath.Join(root, "second.txt")
	targets := []string{
		filepath.Join(root, "first-moved.txt"),
		filepath.Join(root, "second-moved.txt"),
	}
	for _, p := range []string{first, second} {
		if err := os.WriteFile(p, []byte("data"), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	rig.audit.setFileFailures(false, true)

	// Rename, not Remove: the sftp client retries a failed Remove as rmdir,
	// which would replace the result-audit error with the pause refusal.
	err := client.Rename(first, targets[0])
	if err == nil || !strings.Contains(err.Error(), "操作已执行，但审计确认失败") {
		t.Fatalf("Rename with a failed result audit = %v, want the executed-but-unconfirmed error", err)
	}
	if _, statErr := os.Stat(first); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("operation did not run before its result was recorded: %v", statErr)
	}
	if _, statErr := os.Stat(targets[0]); statErr != nil {
		t.Fatalf("rename target missing after a failed result audit: %v", statErr)
	}

	err = client.Rename(second, targets[1])
	if err == nil {
		t.Fatal("later operation succeeded after a failed result audit")
	}
	if _, statErr := os.Stat(second); statErr != nil {
		t.Fatalf("later operation ran despite the audit pause: %v", statErr)
	}
	if starts, _, _ := rig.audit.fileCounts(); starts != 1 {
		t.Fatalf("audited starts = %d, want 1 (the refused second start must not reach the relay)", starts)
	}
}

// TestFileCommandBlocksUntilStartAcked covers the FileCmd path directly: the
// operation must not touch the filesystem until the start record is durable.
func TestFileCommandBlocksUntilStartAcked(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)
	file := filepath.Join(t.TempDir(), "blocked.txt")
	if err := os.WriteFile(file, []byte("keep"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	// The SFTP path is POSIX-style on every platform: "/C:/..." on Windows.
	remote := realPath(file)
	cmder := &auditedFileCmder{ctx: context.Background(), audit: gate, fs: localFileSystem{}}

	// Baseline before the goroutine starts: a sample taken after the launch can
	// already include the start frame, leaving the wait below one frame short
	// forever.
	before := len(fc.snapshot())
	done := make(chan error, 1)
	go func() { done <- cmder.Filecmd(sftp.NewRequest("Remove", remote)) }()

	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) == before {
		select {
		case err := <-done:
			t.Fatalf("Filecmd returned %v without sending a start frame", err)
		default:
			t.Fatal("file command start frame was not sent")
		}
	}
	start := decodeAudit(t, frames[len(frames)-1])
	if start.Dir != "remove" || start.Path != remote {
		t.Fatalf("start frame = %+v, want dir remove path %q", start, remote)
	}

	select {
	case err := <-done:
		t.Fatalf("Filecmd returned %v before its start was acknowledged", err)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("file changed before the start ack: %v", err)
	}

	gate.ack(context.Background(), auditKindFile, start.ID, "start")
	afterStart := len(frames)
	deadline = time.Now().Add(time.Second)
	for len(fc.snapshot()) <= afterStart && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames = fc.snapshot()
	if len(frames) <= afterStart {
		t.Fatal("file command result frame was not sent after the start ack")
	}
	result := decodeAudit(t, frames[len(frames)-1])
	if result.Phase != "result" || result.Status != "completed" {
		t.Fatalf("result frame = %+v", result)
	}
	gate.ack(context.Background(), auditKindFile, start.ID, "result")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Filecmd: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Filecmd did not return after the result ack")
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file was not removed after the operation completed: %v", err)
	}
}

// TestSFTPFileCommandFailureIsAudited covers a destructive command that fails:
// it still produces a start/result pair and the result says failed.
func TestSFTPFileCommandFailureIsAudited(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	// The SFTP path is POSIX-style on every platform: "/C:/..." on Windows.
	missing := realPath(filepath.Join(t.TempDir(), "missing.txt"))

	if err := client.Remove(missing); err == nil {
		t.Fatal("Remove of a missing path succeeded")
	}
	waitFileAudit(t, rig.audit, 1, 1, 0)
	starts, results := rig.audit.fileTransferRecords()
	// pkg/sftp's Client.Remove falls back to Rmdir when the remove fails, so a
	// missing path can arrive as two requests. Each request must still get a
	// matching start/result pair, every result must say failed, and the remove
	// attempt itself must be recorded.
	if len(starts) == 0 || len(results) != len(starts) {
		t.Fatalf("starts = %+v, results = %+v, want a matching result per start", starts, results)
	}
	sawRemove := false
	for i, start := range starts {
		result := results[i]
		if result.Phase != "result" || result.ID != start.ID || result.Dir != start.Dir || result.Status != "failed" {
			t.Fatalf("start %+v matched result %+v, want failed result for the same request", start, result)
		}
		if start.Dir == "remove" && start.Path == missing {
			sawRemove = true
		}
	}
	if !sawRemove {
		t.Fatalf("starts = %+v, want a remove start for %q", starts, missing)
	}
}

// TestSFTPPosixRenameIsAudited covers PosixRename separately from Rename.
func TestSFTPPosixRenameIsAudited(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path assertions; Windows covered on a real machine")
	}
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()
	src := filepath.Join(root, "posix-a.txt")
	dst := filepath.Join(root, "posix-b.txt")
	if err := os.WriteFile(src, []byte("data"), 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}
	if err := client.PosixRename(src, dst); err != nil {
		t.Fatalf("PosixRename: %v", err)
	}
	waitFileAudit(t, rig.audit, 1, 1, 0)
	starts, results := rig.audit.fileTransferRecords()
	if len(starts) != 1 || starts[0].Dir != "rename" || starts[0].Path != src || starts[0].Target != dst {
		t.Fatalf("starts = %+v, want one rename start %q -> %q", starts, src, dst)
	}
	if len(results) != 1 || results[0].Status != "completed" {
		t.Fatalf("results = %+v, want one completed result", results)
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("PosixRename target missing: %v", err)
	}
}

// assertSingleLineReason checks a recorded failure reason is a usable one-line
// diagnostic: no control characters, within the length bound, naming the path in
// the spelling the audit records rather than the host's own.
func assertSingleLineReason(t *testing.T, reason, sftpPath string) {
	t.Helper()
	for _, r := range reason {
		if unicode.IsControl(r) {
			t.Fatalf("reason %q carries control character %q", reason, r)
		}
	}
	if len(reason) > maxAuditReasonBytes {
		t.Fatalf("reason length = %d bytes, want <= %d", len(reason), maxAuditReasonBytes)
	}
	if !strings.Contains(reason, filepath.Base(sftpPath)) {
		t.Fatalf("reason = %q, want it to name %q", reason, sftpPath)
	}
	// The native spelling differs from the SFTP spelling only on Windows
	// (a drive letter and backslashes); on POSIX both are the same string,
	// so this check never fires there. The Windows half is covered by
	// TestSFTPWindowsFailureReasonUsesRemoteSpelling.
	if native := localPath(sftpPath); native != sftpPath && strings.Contains(reason, native) {
		t.Fatalf("reason = %q, want the SFTP path instead of the native spelling %q", reason, native)
	}
}

// TestSFTPOpenFailureRecordsReason covers the acceptance finding that a failed
// transfer was audited as "failed" with nothing to say why. The reason has to
// reach the relay on the wire, under the field name the console parses: the
// payload is passed through unparsed, so a field that only exists in this
// package's struct would be dropped in silence.
func TestSFTPOpenFailureRecordsReason(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	// The SFTP path is POSIX-style on every platform: "/C:/..." on Windows.
	missing := realPath(filepath.Join(t.TempDir(), "no-such-file.bin"))

	if _, err := client.Open(missing); err == nil {
		t.Fatal("opening a missing remote file succeeded")
	}
	waitFileAudit(t, rig.audit, 1, 1, 0)
	_, results := rig.audit.fileTransferRecords()
	if len(results) != 1 {
		t.Fatalf("results = %+v, want one", results)
	}
	result := results[0]
	if result.Status != "failed" {
		t.Fatalf("status = %q, want failed", result.Status)
	}
	if result.Reason == "" {
		t.Fatal("failed open recorded no reason")
	}
	assertSingleLineReason(t, result.Reason, missing)

	payloads := rig.audit.fileResultPayloads()
	if len(payloads) != 1 {
		t.Fatalf("raw file-result payloads = %d, want 1", len(payloads))
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payloads[0], &fields); err != nil {
		t.Fatalf("decode file-result payload: %v", err)
	}
	rawReason, ok := fields["reason"]
	if !ok {
		t.Fatalf("payload %s has no reason field", payloads[0])
	}
	var wireReason string
	if err := json.Unmarshal(rawReason, &wireReason); err != nil {
		t.Fatalf("reason is not a JSON string: %s", rawReason)
	}
	if wireReason != result.Reason {
		t.Fatalf("wire reason = %q, decoded reason = %q", wireReason, result.Reason)
	}
}

// TestSFTPFileCommandFailureRecordsReason covers the destructive-command path:
// a failed remove must record why it failed.
func TestSFTPFileCommandFailureRecordsReason(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	missing := realPath(filepath.Join(t.TempDir(), "gone.txt"))

	if err := client.Remove(missing); err == nil {
		t.Fatal("Remove of a missing path succeeded")
	}
	waitFileAudit(t, rig.audit, 1, 1, 0)
	_, results := rig.audit.fileTransferRecords()
	// pkg/sftp's Client.Remove falls back to Rmdir, so one remove attempt can
	// arrive as two requests. Every failed one must carry a reason.
	failed := 0
	for _, result := range results {
		if result.Status != "failed" {
			continue
		}
		failed++
		if result.Reason == "" {
			t.Fatalf("failed %s command recorded no reason: %+v", result.Dir, result)
		}
		assertSingleLineReason(t, result.Reason, missing)
	}
	if failed == 0 {
		t.Fatalf("results = %+v, want at least one failed record", results)
	}
}

// TestSFTPCompletedRecordsNoReason pins the success path: a completed transfer
// or file command records no reason, so an old and a new host read the same.
func TestSFTPCompletedRecordsNoReason(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()
	src := filepath.Join(root, "src.txt")
	if err := os.WriteFile(src, []byte("payload"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remote := realPath(filepath.Join(root, "pushed.txt"))
	if err := agent.Push(client, src, remote); err != nil {
		t.Fatalf("Push: %v", err)
	}
	if err := client.Remove(remote); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	waitFileAudit(t, rig.audit, 2, 2, 0)
	_, results := rig.audit.fileTransferRecords()
	if len(results) < 2 {
		t.Fatalf("results = %+v, want at least two", results)
	}
	for _, result := range results {
		if result.Status != "completed" {
			continue
		}
		if result.Reason != "" {
			t.Fatalf("completed %s result recorded reason %q, want none", result.Dir, result.Reason)
		}
	}
}

// failingCloser is a file handle whose Close fails, so the transfer's
// close-error branch can be reached without a real I/O fault.
type failingCloser struct {
	*os.File
	closeErr error
}

func (f *failingCloser) Close() error {
	_ = f.File.Close()
	return f.closeErr
}

// failingWriter is a writer that fails every write, so the transfer can
// record the I/O error that stopped it.
type failingWriter struct {
	err error
}

func (w *failingWriter) WriteAt(p []byte, off int64) (int, error) { return 0, w.err }

// TestTransferCloseErrorRecordsReason covers the first of the two branches
// that used to have no test: the handle cannot be closed, so the transfer
// failed and the close error has to say why.
func TestTransferCloseErrorRecordsReason(t *testing.T) {
	local := filepath.Join(t.TempDir(), "close-error.bin")
	if err := os.WriteFile(local, []byte("data"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	f, err := os.OpenFile(local, os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	auditor := &stubAuditor{}
	handle := &failingCloser{File: f, closeErr: errors.New("device is busy")}
	tr := newFileTransfer(context.Background(), auditor, "push", true, filepath.ToSlash(local), local, 1, handle, nil)
	if _, err := tr.WriteAt([]byte("data"), 0); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(auditor.finished) != 1 {
		t.Fatalf("finished records = %+v", auditor.finished)
	}
	got := auditor.finished[0]
	if got.Status != "failed" {
		t.Fatalf("close-error result = %+v, want failed", got)
	}
	if got.SHA256Skipped != "传输未完成" {
		t.Fatalf("close-error skipped = %q, want 传输未完成", got.SHA256Skipped)
	}
	if got.Reason != "device is busy" {
		t.Fatalf("close-error reason = %q, want the close error text", got.Reason)
	}
}

// TestTransferStatErrorRecordsReason covers the second untested branch: the
// file cannot be stat'ed, so the audit cannot hash it either and has to say
// that the file could not be read.
func TestTransferStatErrorRecordsReason(t *testing.T) {
	handleFile := filepath.Join(t.TempDir(), "handle.bin")
	if err := os.WriteFile(handleFile, []byte("data"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	f, err := os.OpenFile(handleFile, os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	// The handle is open on a real file, but the path the audit stats is
	// gone: the transfer cannot read the file it claims to have written.
	missing := filepath.Join(t.TempDir(), "gone", "vanished.bin")
	auditor := &stubAuditor{}
	tr := newFileTransfer(context.Background(), auditor, "push", true, filepath.ToSlash(missing), missing, 1, f, nil)
	if _, err := tr.WriteAt([]byte("data"), 0); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(auditor.finished) != 1 {
		t.Fatalf("finished records = %+v", auditor.finished)
	}
	got := auditor.finished[0]
	if got.Status != "failed" {
		t.Fatalf("stat-error result = %+v, want failed", got)
	}
	if got.SHA256Skipped != "无法读取文件" {
		t.Fatalf("stat-error skipped = %q, want 无法读取文件", got.SHA256Skipped)
	}
	if got.Reason == "" {
		t.Fatal("stat-error result recorded no reason")
	}
	assertSingleLineReason(t, got.Reason, filepath.ToSlash(missing))
}

// TestTransferIOErrorRecordsReason covers the mid-transfer failure: the
// transfer stopped on an I/O error, so the reason has to carry that error
// instead of the generic "传输未完成". The checksum wording does not change.
func TestTransferIOErrorRecordsReason(t *testing.T) {
	local := filepath.Join(t.TempDir(), "full-disk.bin")
	auditor := &stubAuditor{}
	tr := newFileTransfer(context.Background(), auditor, "push", true, filepath.ToSlash(local), local, 1,
		&failingWriter{err: errors.New("no space left on device")}, nil)
	if _, err := tr.WriteAt([]byte("payload"), 0); err == nil {
		t.Fatal("WriteAt on a failing writer returned no error")
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(auditor.finished) != 1 {
		t.Fatalf("finished records = %+v", auditor.finished)
	}
	got := auditor.finished[0]
	if got.Status != "failed" {
		t.Fatalf("io-error result = %+v, want failed", got)
	}
	if got.SHA256Skipped != "传输未完成" {
		t.Fatalf("io-error skipped = %q, want 传输未完成", got.SHA256Skipped)
	}
	if got.Reason != "no space left on device" {
		t.Fatalf("io-error reason = %q, want the I/O error text", got.Reason)
	}
}

// fileStartPayloads snapshots the raw file-start audit payloads.
func (s *testAuditSink) fileStartPayloads() []json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]json.RawMessage(nil), s.fileStartRaw...)
}

// TestSFTPOverlongPathKeepsSessionUsable covers an over-long remote path in the
// audit frame. A path that fits one SFTP packet can still blow the 64 KiB
// control-frame budget once JSON-escaped (every < or > becomes six bytes):
// Dispatch refuses the frame without sending it, so no ack can ever clear the
// pause the abort sets, and the whole session stayed softly paused for good.
// The audit frame now truncates path/target like the command text, so the
// transfer fails on its own merits and the session keeps working.
func TestSFTPOverlongPathKeepsSessionUsable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path assertions")
	}
	rig := newSecureRig(t)
	client := dialSFTP(t, rig)
	root := t.TempDir()

	long := filepath.Join(root, "/"+strings.Repeat("<>", 10<<10))
	local := filepath.Join(root, "out.bin")
	if err := agent.Pull(client, long, local); err == nil {
		t.Fatal("pull with an over-long path unexpectedly succeeded")
	}
	waitFileAudit(t, rig.audit, 1, 1, 0)

	// The session must still work: a second transfer over the same session
	// goes through the same audit gate.
	realPath := filepath.Join(root, "real.txt")
	if err := os.WriteFile(realPath, []byte("still-usable"), 0o644); err != nil {
		t.Fatalf("write real file: %v", err)
	}
	pulled := filepath.Join(root, "pulled.txt")
	if err := agent.Pull(client, realPath, pulled); err != nil {
		t.Fatalf("pull after an over-long path pull: %v", err)
	}
	if got, _ := os.ReadFile(pulled); string(got) != "still-usable" {
		t.Fatalf("pulled content after over-long path = %q", got)
	}
	waitFileAudit(t, rig.audit, 2, 2, 0)

	starts := rig.audit.fileStartPayloads()
	if len(starts) != 2 {
		t.Fatalf("file start records = %d, want 2", len(starts))
	}
	if len(starts[0]) > proto.MaxControlFrame-128 {
		t.Fatalf("file start payload is %d bytes, want inside the %d byte control frame", len(starts[0]), proto.MaxControlFrame)
	}
	var frame auditFrame
	if err := json.Unmarshal(starts[0], &frame); err != nil {
		t.Fatalf("decode file start: %v", err)
	}
	if !strings.HasSuffix(frame.Path, truncatedPathMarker) {
		t.Fatalf("over-long path was not truncated with the marker: len=%d tail=%q", len(frame.Path), suffixOf(frame.Path, 40))
	}
	if !strings.HasPrefix(frame.Path, root) {
		t.Fatalf("truncated path lost its prefix: %q", suffixOf(frame.Path, 0))
	}
}

func suffixOf(s string, n int) string {
	if n == 0 || len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// TestInterruptedTransferReportsUnknownWhileSessionAlive pins the audit
// outcome of a transfer whose SFTP connection dropped while the session is
// still alive: the host must report an unknown result naming the interruption,
// so the relay clears the pending record instead of holding it until the
// session closes. Left holding, every interrupt consumed one of the relay's 64
// per-session pending file records until every later file start was refused.
func TestInterruptedTransferReportsUnknownWhileSessionAlive(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 2*time.Second)
	id := beginFileWithAck(t, gate, fc, "/srv/drop.bin")

	tr := newFileTransfer(context.Background(), gate, "push", true, "/srv/drop.bin", localPath("/srv/drop.bin"), id, nil, nil)
	tr.TransferError(errors.New("connection dropped"))

	done := make(chan error, 1)
	go func() { done <- tr.Close() }()

	deadline := time.Now().Add(2 * time.Second)
	var result auditFrame
	for result.Phase == "" {
		for _, f := range fc.snapshot() {
			a := decodeAudit(t, f)
			if a.Phase == "result" && a.ID == id {
				result = a
			}
		}
		if result.Phase != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("interrupted transfer wrote no result frame")
		}
		time.Sleep(time.Millisecond)
	}
	if result.Kind != auditKindFile || result.Status != "unknown" || result.Reason != "传输被中断" {
		t.Fatalf("interrupted result = %+v, want kind file, status unknown, reason 传输被中断", result)
	}
	if result.Dir != "push" || result.Path != "/srv/drop.bin" {
		t.Fatalf("interrupted result lost dir/path: %+v", result)
	}
	if result.Bytes != 0 || result.SHA256 != "" {
		t.Fatalf("interrupted result must not claim bytes or a checksum: %+v", result)
	}
	gate.ack(context.Background(), auditKindFile, id, "result")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return after the result ack")
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Fatalf("open transfers = %d, want 0 after the interrupted transfer", got)
	}
	gate.mu.Lock()
	paused := gate.paused || gate.hardPaused
	gate.mu.Unlock()
	if paused {
		t.Fatal("reporting an interrupted transfer paused the gate")
	}
	// The next transfer is admitted normally.
	_ = beginFileWithAck(t, gate, fc, "/srv/next.bin")
}

// TestInterruptedTransferAtSessionEndLeavesResultToSweep keeps the other half
// of the rule: when the session itself is ending the close sweep owns the
// unknown record, so the host writes no result and only frees its slot.
func TestInterruptedTransferAtSessionEndLeavesResultToSweep(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)
	id := beginFileWithAck(t, gate, fc, "/srv/dying.bin")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tr := newFileTransfer(ctx, gate, "pull", true, "/srv/dying.bin", localPath("/srv/dying.bin"), id, nil, nil)
	tr.TransferError(errors.New("connection dropped"))
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for _, f := range fc.snapshot() {
		a := decodeAudit(t, f)
		if a.Phase == "result" && a.ID == id {
			t.Fatalf("a session that is ending wrote its own result: %+v", a)
		}
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Fatalf("open transfers = %d, want 0", got)
	}
}

// TestConcurrentPushSamePathIsRefusedBusy pins the per-path write gate on the
// transfer path after F1: while one write handle for a local path is open, a
// second push to the same path (from the same subsystem or another one in the
// same host process) is refused at once with errPathGateBusy, without opening
// (and therefore without truncating) the file and without writing an audit
// start record. Once the first handle closes, the path is open again.
func TestConcurrentPushSamePathIsRefusedBusy(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	remote := realPath(local)
	key := writeLockKey(local)
	auditor := &stubAuditor{}
	h1 := &transferHandler{ctx: context.Background(), audit: auditor, fs: localFileSystem{}}
	// A second handler stands in for another SFTP subsystem (channel) of the
	// same host process: the gate is process-wide, so it contends too.
	h2 := &transferHandler{ctx: context.Background(), audit: auditor, fs: localFileSystem{}}

	open := func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	}
	tr1, err := h1.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("first begin: %v", err)
	}
	if _, err := tr1.WriteAt([]byte("AAAA"), 0); err != nil {
		t.Fatalf("first write: %v", err)
	}

	for _, tc := range []struct {
		name string
		h    *transferHandler
	}{{"same subsystem", h1}, {"other subsystem", h2}} {
		opened := false
		tr2, err := tc.h.begin("push", true, sftp.NewRequest("Put", remote), func() (io.WriterAt, io.ReaderAt, error) {
			opened = true
			return open()
		})
		if tr2 != nil {
			_ = tr2.Close()
			t.Fatalf("%s: second begin succeeded while the first handle was open", tc.name)
		}
		if !errors.Is(err, errPathGateBusy) {
			t.Fatalf("%s: second begin = %v, want errPathGateBusy", tc.name, err)
		}
		if opened {
			t.Fatalf("%s: contended begin opened (and truncated) the file", tc.name)
		}
	}
	if got := writePaths.waiting(key); got != 1 {
		t.Fatalf("path gate refs = %d with one holder and refused contenders, want 1", got)
	}
	if got := auditor.fileStarts; got != 1 {
		t.Fatalf("audit starts = %d, want only the first handle's start record", got)
	}
	if got := auditor.abandoned; got != 0 {
		t.Fatalf("audit abandon count = %d, want 0", got)
	}

	if err := tr1.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if got := writePaths.waiting(key); got != 0 {
		t.Fatalf("path slot still has %d refs after the handle closed", got)
	}

	tr3, err := h2.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("begin after the first handle closed: %v", err)
	}
	if _, err := tr3.WriteAt([]byte("BB"), 0); err != nil {
		t.Fatalf("second transfer write: %v", err)
	}
	if err := tr3.Close(); err != nil {
		t.Fatalf("second transfer close: %v", err)
	}
	raw, err := os.ReadFile(local)
	if err != nil {
		t.Fatalf("read final content: %v", err)
	}
	if string(raw) != "BB" {
		t.Fatalf("final content = %q, want the second transfer alone (no interleaving)", raw)
	}
}

// TestCancelledPushDoesNotOpenTargetFile pins F8: a write handle whose
// session (or SFTP channel) ends while the audit handshake is still in
// flight must not open the target. Opening a push handle truncates the
// file, so a transfer that can never finish would otherwise wipe the
// previous content; the path slot must be handed back as well.
//
// The only wait left inside the request handler after F1 (the path gate is a
// try-lock now) is the audit handshake, so that is where the cancellation is
// injected.
func TestCancelledPushDoesNotOpenTargetFile(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("previous content"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	remote := realPath(local)
	key := writeLockKey(local)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	auditor := &stubAuditor{onBegin: cancel}
	h := &transferHandler{ctx: ctx, audit: auditor, fs: localFileSystem{}}

	opened := false
	tr, err := h.begin("push", true, sftp.NewRequest("Put", remote), func() (io.WriterAt, io.ReaderAt, error) {
		opened = true
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	})
	if tr != nil {
		_ = tr.Close()
		t.Fatal("cancelled push returned a transfer")
	}
	if !errors.Is(err, errPathGateCanceled) {
		t.Fatalf("cancelled push = %v, want errPathGateCanceled", err)
	}
	if opened {
		t.Fatal("cancelled push opened (and truncated) the target file")
	}
	raw, err := os.ReadFile(local)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if string(raw) != "previous content" {
		t.Fatalf("target content = %q, want the previous content untouched", raw)
	}
	if got := writePaths.waiting(key); got != 0 {
		t.Fatalf("path slot still has %d refs after the cancelled push, want 0", got)
	}
}

// TestReadOnlyPullDoesNotTakePathGate pins that read-only pulls are not
// serialised behind a write handle: only write-intent handles take the gate.
func TestReadOnlyPullDoesNotTakePathGate(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "read.bin")
	if err := os.WriteFile(local, []byte("data"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	remote := realPath(local)
	key := writeLockKey(local)
	auditor := &stubAuditor{}
	h := &transferHandler{ctx: context.Background(), audit: auditor, fs: localFileSystem{}}

	tr, err := h.begin("pull", true, sftp.NewRequest("Get", remote), func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.Open(local)
		return nil, f, err
	})
	if err != nil {
		t.Fatalf("pull begin: %v", err)
	}
	defer tr.Close()
	if got := writePaths.waiting(key); got != 0 {
		t.Fatalf("pull registered on the write gate: %d refs", got)
	}
}

// startAuditAutoAck acknowledges every audit frame the fake relay receives, so
// an auditGate driven over a real SFTP connection behaves like a healthy
// relay. The returned function stops the pump.
func startAuditAutoAck(t *testing.T, gate *auditGate, fc *fakeFC) func() {
	t.Helper()
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		pumped := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			frames := fc.snapshot()
			for ; pumped < len(frames); pumped++ {
				var a auditFrame
				if err := json.Unmarshal(frames[pumped].JSON, &a); err == nil && a.ID != 0 {
					gate.ack(context.Background(), a.Kind, a.ID, a.Phase)
				}
			}
			time.Sleep(time.Millisecond)
		}
	}()
	return func() {
		close(stop)
		<-stopped
	}
}

// TestSFTPConflictWriteOpenIsBusyNotDeadlock is the F1 wire-level regression,
// run through the real pkg/sftp request server and client. pkg/sftp serves
// every non-READ/WRITE packet (OPEN, CLOSE, REMOVE, STAT) on one sequential
// command worker per connection, so a write OPEN that blocked inside the path
// gate also blocked the very CLOSE that would free the gate: the second OPEN of
// a contended path wedged the whole channel instead of failing, and the client
// could not even close the handle it already had. The gate must refuse a
// contended write OPEN immediately and leave the channel usable.
func TestSFTPConflictWriteOpenIsBusyNotDeadlock(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "contended.bin")
	remote := realPath(target)

	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 5*time.Second)
	stopAck := startAuditAutoAck(t, gate, fc)
	defer stopAck()

	serverSide, clientSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = SFTPSubsystem(ctx, &pipeChannel{Conn: serverSide, stderr: discardReadWriter{}}, gate)
	}()
	client, err := sftp.NewClientPipe(clientSide, clientSide)
	if err != nil {
		t.Fatalf("sftp client pipe: %v", err)
	}
	defer client.Close()

	first, err := client.Create(remote)
	if err != nil {
		t.Fatalf("first Create: %v", err)
	}
	if _, err := first.Write([]byte("AAAA")); err != nil {
		t.Fatalf("first write: %v", err)
	}

	// Nothing here releases the slot before the CLOSE below, so a gate that
	// waits in the handler never returns from this OPEN.
	// Sample the frame baseline before the launch: sampling after the launch
	// can already count a start frame a regressed guard writes before the
	// refusal, which would move that frame into the baseline and quietly void
	// the "refused before the start record" assertion below (same reason
	// beginFileCmdAcked samples first).
	framesBefore := len(fc.snapshot())
	refused := make(chan error, 1)
	go func() {
		f, err := client.Create(remote)
		if f != nil {
			_ = f.Close()
		}
		refused <- err
	}()
	select {
	case err := <-refused:
		if err == nil || !strings.Contains(err.Error(), "同一路径正在被写入") {
			t.Fatalf("contended Create = %v, want the busy refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("contended Create did not return: the write gate blocks inside the SFTP request handler")
	}
	if got := len(fc.snapshot()); got != framesBefore {
		t.Fatalf("contended Create wrote %d audit frames, want 0: it must be refused before the start record", got-framesBefore)
	}

	// CLOSE is dispatched by the same worker that just refused the OPEN; a
	// parked worker would hang here instead.
	if err := first.Close(); err != nil {
		t.Fatalf("close first handle: %v", err)
	}
	if got := writePaths.waiting(writeLockKey(target)); got != 0 {
		t.Fatalf("path slot has %d refs after the handle closed, want 0", got)
	}

	// The channel and the path both stay usable.
	second, err := client.Create(remote)
	if err != nil {
		t.Fatalf("Create after the first handle closed: %v", err)
	}
	if _, err := second.Write([]byte("BB")); err != nil {
		t.Fatalf("second write: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read final content: %v", err)
	}
	if string(raw) != "BB" {
		t.Fatalf("final content = %q, want the second transfer alone", raw)
	}
}

// TestSFTPDroppedChannelDoesNotTruncateTarget pins F8 at the wire level: a
// push whose audit handshake is still in flight when the peer drops the SFTP
// channel must not open the target. Opening a push handle truncates the
// file, so a transfer whose channel is gone would wipe the previous content
// even though not a single byte was transferred. The path slot has to come
// back with it.
//
// The handshake is left pending on purpose (the relay never acknowledges it),
// so the channel ending is the only way out of the wait.
func TestSFTPDroppedChannelDoesNotTruncateTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "dropped.bin")
	if err := os.WriteFile(target, []byte("previous content"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	remote := realPath(target)

	conn, fc := newAuditTestConn()
	// No acknowledgement is ever sent, so the handshake stays pending.
	gate := newAuditGate(conn, 30*time.Second)

	serverSide, clientSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = SFTPSubsystem(ctx, &pipeChannel{Conn: serverSide, stderr: discardReadWriter{}}, gate)
	}()
	client, err := sftp.NewClientPipe(clientSide, clientSide)
	if err != nil {
		t.Fatalf("sftp client pipe: %v", err)
	}
	openErr := make(chan error, 1)
	go func() {
		f, err := client.Create(remote)
		if f != nil {
			_ = f.Close()
		}
		openErr <- err
	}()

	// Wait for the start record to reach the relay: the OPEN is on the wire
	// and the handshake is pending.
	deadline := time.Now().Add(5 * time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc.snapshot()) == 0 {
		t.Fatal("the push never reached the audit gate")
	}

	// The peer drops the channel while the handshake is still pending.
	if err := client.Close(); err != nil {
		t.Fatalf("close client: %v", err)
	}
	select {
	case <-served:
	case <-time.After(10 * time.Second):
		t.Fatal("the subsystem did not return after the channel was dropped")
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if string(raw) != "previous content" {
		t.Fatalf("target content = %q, want the previous content untouched", raw)
	}
	if got := writePaths.waiting(writeLockKey(target)); got != 0 {
		t.Fatalf("path slot has %d refs after the channel was dropped, want 0", got)
	}
}

// TestConcurrentPushThroughDanglingSymlinkIsRefusedBusy pins G2 at the
// handler level: a write handle opened through a dangling symlink and one
// opened through that symlink's target name the same file, so the second
// must be refused with errPathGateBusy instead of interleaving bytes.
//
// The first begin creates the target through the link (O_CREATE on the
// dangling link creates its target), so by the time the second begin runs the
// target exists: both spellings have to produce the same key for the gate to
// catch it.
func TestConcurrentPushThroughDanglingSymlinkIsRefusedBusy(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "data.bin")
	link := filepath.Join(dir, "upload.bin")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	auditor := &stubAuditor{}
	h := &transferHandler{ctx: context.Background(), audit: auditor, fs: localFileSystem{}}

	open := func(path string) func() (io.WriterAt, io.ReaderAt, error) {
		return func() (io.WriterAt, io.ReaderAt, error) {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			return f, nil, err
		}
	}
	tr1, err := h.begin("push", true, sftp.NewRequest("Put", realPath(link)), open(link))
	if err != nil {
		t.Fatalf("first begin through the dangling link: %v", err)
	}

	opened := false
	tr2, err := h.begin("push", true, sftp.NewRequest("Put", realPath(target)), func() (io.WriterAt, io.ReaderAt, error) {
		opened = true
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	})
	if tr2 != nil {
		_ = tr2.Close()
		t.Fatal("second begin through the target succeeded while the link handle was open")
	}
	if !errors.Is(err, errPathGateBusy) {
		t.Fatalf("second begin = %v, want errPathGateBusy", err)
	}
	if opened {
		t.Fatal("contended begin opened (and truncated) the target file")
	}
	if err := tr1.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
}

// cancelAfterBeginAuditor ends the session context right after the audit
// start was acknowledged: the start record is durable on the relay and the
// transfer is cut off before the file is opened. It is the deterministic
// shape of the race where the relay's acknowledgement and the context's
// cancellation land together.
type cancelAfterBeginAuditor struct {
	inner  FileAuditor
	cancel context.CancelFunc
}

func (c *cancelAfterBeginAuditor) BeginFile(ctx context.Context, dir, path string) (uint64, error) {
	id, err := c.inner.BeginFile(ctx, dir, path)
	if err == nil {
		c.cancel()
	}
	return id, err
}

func (c *cancelAfterBeginAuditor) FinishFile(ctx context.Context, id uint64, dir, path string, bytes int64, sha, skipped, status, reason string) bool {
	return c.inner.FinishFile(ctx, id, dir, path, bytes, sha, skipped, status, reason)
}

func (c *cancelAfterBeginAuditor) BeginFileCmd(ctx context.Context, op, path, target string) (uint64, error) {
	id, err := c.inner.BeginFileCmd(ctx, op, path, target)
	if err == nil {
		c.cancel()
	}
	return id, err
}

func (c *cancelAfterBeginAuditor) FinishFileCmd(ctx context.Context, id uint64, op, path, target, status, reason string) bool {
	return c.inner.FinishFileCmd(ctx, id, op, path, target, status, reason)
}

func (c *cancelAfterBeginAuditor) AbandonFile(ctx context.Context, id uint64, dir, path, reason string) {
	c.inner.AbandonFile(ctx, id, dir, path, reason)
}

func (c *cancelAfterBeginAuditor) FileFamilyAllowed() bool { return c.inner.FileFamilyAllowed() }

// TestCancelledBeginSettlesPersistedAuditStart pins G3: when the audit start
// record was already acknowledged and the session (or channel) ends right
// after, the transfer must still be settled. The host's transfer slot and the
// relay's pending record both leak otherwise: the slot is one of the
// session's 64, and a pending record that is never cleared blocks the
// session's file operations once 64 of them pile up.
func TestCancelledBeginSettlesPersistedAuditStart(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("previous content"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	remote := realPath(local)

	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 5*time.Second)
	stopAck := startAuditAutoAck(t, gate, fc)
	defer stopAck()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	auditor := &cancelAfterBeginAuditor{inner: gate, cancel: cancel}
	// The session context stays alive: only the transfer's channel died.
	h := &transferHandler{ctx: ctx, sessionCtx: context.Background(), audit: auditor, fs: localFileSystem{}}

	opened := false
	tr, err := h.begin("push", true, sftp.NewRequest("Put", remote), func() (io.WriterAt, io.ReaderAt, error) {
		opened = true
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	})
	if tr != nil {
		_ = tr.Close()
		t.Fatal("cancelled begin returned a transfer")
	}
	if !errors.Is(err, errPathGateCanceled) {
		t.Fatalf("cancelled begin = %v, want errPathGateCanceled", err)
	}
	if opened {
		t.Fatal("cancelled begin opened (and truncated) the target file")
	}
	raw, err := os.ReadFile(local)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if string(raw) != "previous content" {
		t.Fatalf("target content = %q, want the previous content untouched", raw)
	}
	// The host's transfer slot is one of the session's 64: it has to be back.
	if got := gate.openTransfers.Load(); got != 0 {
		t.Fatalf("host transfer slots = %d after the cancelled begin, want 0", got)
	}
	// The relay has to receive the unknown result for that id.
	var startID uint64
	var result *auditFrame
	for _, f := range fc.snapshot() {
		var a auditFrame
		if err := json.Unmarshal(f.JSON, &a); err != nil {
			t.Fatalf("decode audit frame: %v", err)
		}
		if a.Kind != auditKindFile {
			continue
		}
		switch a.Phase {
		case "start":
			startID = a.ID
		case "result":
			frame := a
			result = &frame
		}
	}
	if startID == 0 {
		t.Fatalf("the relay received no file start record")
	}
	if result == nil {
		t.Fatalf("the relay received no file result for the cancelled transfer")
	}
	if result.ID != startID {
		t.Fatalf("result id = %d, want the start record's id %d", result.ID, startID)
	}
	if result.Status != "unknown" {
		t.Fatalf("result status = %q, want unknown", result.Status)
	}
	if result.Reason != "会话或通道已结束" {
		t.Fatalf("result reason = %q, want the cancellation reason", result.Reason)
	}
}

// TestCancelledFileCmdDoesNotRunAndSettlesUnknown pins the same G3 race for
// destructive FileCmds: the audit start acknowledgement can win over the
// channel's cancellation, and BeginFileCmd then returns a durable id for a
// channel that is already dead. The operation must not run on it (the plan's
// rule: 破坏性 FileCmd 开始阶段用子系统 ctx，通道已死就不再执行操作), and the
// durable start must still be settled as unknown so the relay record clears
// and the host's transfer slot comes back.
func TestCancelledFileCmdDoesNotRunAndSettlesUnknown(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(local, []byte("keep me"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	remote := realPath(local)

	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 5*time.Second)
	stopAck := startAuditAutoAck(t, gate, fc)
	defer stopAck()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	auditor := &cancelAfterBeginAuditor{inner: gate, cancel: cancel}
	// The session context stays alive: only the command's channel died.
	cmder := &auditedFileCmder{ctx: ctx, sessionCtx: context.Background(), audit: auditor, fs: localFileSystem{}}

	err := cmder.Filecmd(sftp.NewRequest("Remove", remote))
	if err == nil {
		t.Fatal("cancelled FileCmd returned nil, want a cancellation error")
	}
	if !errors.Is(err, errFileCmdCanceled) {
		t.Fatalf("cancelled FileCmd = %v, want errFileCmdCanceled", err)
	}
	// The operation must not have run: the file is still there, untouched.
	raw, statErr := os.ReadFile(local)
	if statErr != nil {
		t.Fatalf("cancelled FileCmd still removed the file: %v", statErr)
	}
	if string(raw) != "keep me" {
		t.Fatalf("target content = %q, want the fixture untouched", raw)
	}
	// The host's transfer slot is one of the session's 64: it has to be back.
	if got := gate.openTransfers.Load(); got != 0 {
		t.Fatalf("host transfer slots = %d after the cancelled FileCmd, want 0", got)
	}
	// The relay has to receive the unknown result for that id.
	var startID uint64
	var result *auditFrame
	for _, f := range fc.snapshot() {
		var a auditFrame
		if err := json.Unmarshal(f.JSON, &a); err != nil {
			t.Fatalf("decode audit frame: %v", err)
		}
		if a.Kind != auditKindFile {
			continue
		}
		switch a.Phase {
		case "start":
			startID = a.ID
		case "result":
			frame := a
			result = &frame
		}
	}
	if startID == 0 {
		t.Fatal("the relay received no file start record")
	}
	if result == nil {
		t.Fatal("the relay received no result for the cancelled FileCmd")
	}
	if result.ID != startID {
		t.Fatalf("result id = %d, want the start record's id %d", result.ID, startID)
	}
	if result.Dir != "remove" {
		t.Fatalf("result dir = %q, want remove", result.Dir)
	}
	if result.Status != "unknown" {
		t.Fatalf("result status = %q, want unknown", result.Status)
	}
	if result.Reason != "会话或通道已结束" {
		t.Fatalf("result reason = %q, want the cancellation reason", result.Reason)
	}
}

// TestPathSlotIsFreedWhenSFTPChannelEnds pins G7: the write slot belongs to
// the SFTP channel, not to the session. When the channel ends - the client
// closes the SFTP subsystem, or the connection drops - the slot comes back
// right away, even while the session lives on and even while the handle's
// own close is still pending. The README used to name the session as the
// slot's owner; the implementation has always released it with the channel,
// and the wording now says so.
func TestPathSlotIsFreedWhenSFTPChannelEnds(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "slot.bin")
	remote := realPath(local)

	channelCtx, endChannel := context.WithCancel(context.Background())
	h := &transferHandler{
		ctx:        channelCtx,
		sessionCtx: context.Background(),
		audit:      &stubAuditor{},
		fs:         localFileSystem{},
	}
	open := func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	}
	tr, err := h.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if got := writePaths.waiting(writeLockKey(local)); got != 1 {
		t.Fatalf("path slot has %d refs while the handle is open, want 1", got)
	}

	// The SFTP channel ends while the session lives on.
	endChannel()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && writePaths.waiting(writeLockKey(local)) != 0 {
		time.Sleep(time.Millisecond)
	}
	if got := writePaths.waiting(writeLockKey(local)); got != 0 {
		t.Fatalf("path slot has %d refs after the channel ended, want 0", got)
	}

	// Another session can write the same path right away.
	other := &transferHandler{ctx: context.Background(), sessionCtx: context.Background(), audit: &stubAuditor{}, fs: localFileSystem{}}
	tr2, err := other.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("another session could not take the path slot: %v", err)
	}
	// The stale handle's own close must not release the slot the new handle
	// owns.
	if err := tr.Close(); err != nil {
		t.Fatalf("close the first transfer: %v", err)
	}
	if got := writePaths.waiting(writeLockKey(local)); got != 1 {
		t.Fatalf("path slot has %d refs after the stale close, want the new holder (1)", got)
	}
	if err := tr2.Close(); err != nil {
		t.Fatalf("close the second transfer: %v", err)
	}
	if got := writePaths.waiting(writeLockKey(local)); got != 0 {
		t.Fatalf("path slot has %d refs after both transfers closed, want 0", got)
	}
}

// blockingFinishAuditor holds the audit result back until the test releases
// it: the shape of a relay that takes its time to acknowledge a result.
type blockingFinishAuditor struct {
	inner   FileAuditor
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingFinishAuditor) BeginFile(ctx context.Context, dir, path string) (uint64, error) {
	return b.inner.BeginFile(ctx, dir, path)
}

func (b *blockingFinishAuditor) FinishFile(ctx context.Context, id uint64, dir, path string, bytes int64, sha, skipped, status, reason string) bool {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return b.inner.FinishFile(ctx, id, dir, path, bytes, sha, skipped, status, reason)
}

func (b *blockingFinishAuditor) BeginFileCmd(ctx context.Context, op, path, target string) (uint64, error) {
	return b.inner.BeginFileCmd(ctx, op, path, target)
}

func (b *blockingFinishAuditor) FinishFileCmd(ctx context.Context, id uint64, op, path, target, status, reason string) bool {
	return b.inner.FinishFileCmd(ctx, id, op, path, target, status, reason)
}

func (b *blockingFinishAuditor) AbandonFile(ctx context.Context, id uint64, dir, path, reason string) {
	b.inner.AbandonFile(ctx, id, dir, path, reason)
}

func (b *blockingFinishAuditor) FileFamilyAllowed() bool { return b.inner.FileFamilyAllowed() }

// TestPathSlotIsFreedBeforeTheAuditResultIsConfirmed pins the N6/G11 side of
// the release point (H1 pins the other side): the write slot goes back once
// the transfer's self-check (stat, size check, sha256) is done, and not
// later - not after the relay has acknowledged the audit result. With the
// slot held through the acknowledgement, an immediate retry on the same path
// was refused with a bogus "the path is being written" even though nothing
// was writing it any more.
func TestPathSlotIsFreedBeforeTheAuditResultIsConfirmed(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "slot.bin")
	remote := realPath(local)

	auditor := &blockingFinishAuditor{inner: &stubAuditor{}, entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	releaseAudit := func() { releaseOnce.Do(func() { close(auditor.release) }) }
	t.Cleanup(releaseAudit)

	h := &transferHandler{ctx: context.Background(), sessionCtx: context.Background(), audit: auditor, fs: localFileSystem{}}
	open := func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	}
	tr, err := h.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- tr.Close() }()

	// The close reached the audit result and waits for the acknowledgement.
	select {
	case <-auditor.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the audit result never started; the close did not get past the data handle")
	}

	// The data handle is closed by now, so the path slot must be free while
	// the result is still pending.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && writePaths.waiting(writeLockKey(local)) != 0 {
		time.Sleep(time.Millisecond)
	}
	if got := writePaths.waiting(writeLockKey(local)); got != 0 {
		t.Fatalf("path slot has %d refs while the audit result is pending, want 0 (the data handle is closed)", got)
	}

	// An immediate retry on the same path must not be refused as busy.
	other := &transferHandler{ctx: context.Background(), sessionCtx: context.Background(), audit: &stubAuditor{}, fs: localFileSystem{}}
	tr2, err := other.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("an immediate retry on the same path was refused: %v", err)
	}
	releaseAudit()
	if err := <-closed; err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := tr2.Close(); err != nil {
		t.Fatalf("close the retry: %v", err)
	}
	if got := writePaths.waiting(writeLockKey(local)); got != 0 {
		t.Fatalf("path slot has %d refs after both transfers closed, want 0", got)
	}
}

// TestTransferChecksumIsComputedUnderThePathLock pins H1: the audit record's
// sha256 has to describe the bytes this transfer wrote, so the checksum is
// computed while the path's write slot is still held. A slot that went back
// at the data handle's close let a second writer truncate the file while the
// checksum was still being computed: the record then described neither the
// transferred bytes nor the file on disk, and the size check even reported
// the transfer as short.
//
// The second writer retries until it gets the slot, so the test reads the
// same on both sides of the fix: with the slot released after the checksum
// the second writer only gets in once the checksum is done, and the recorded
// sha256 is the content's.
func TestTransferChecksumIsComputedUnderThePathLock(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "hashed.bin")
	remote := realPath(local)

	// 48 MiB: the checksum takes long enough for a second writer to land in
	// the middle of it when the slot is released too early.
	const size = 48 << 20
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(i * 7)
	}
	want := sha256.Sum256(content)

	auditor := &stubAuditor{}
	h := &transferHandler{ctx: context.Background(), sessionCtx: context.Background(), audit: auditor, fs: localFileSystem{}}
	open := func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	}
	tr, err := h.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tr.WriteAt(content, 0); err != nil {
		t.Fatalf("write: %v", err)
	}

	closed := make(chan error, 1)
	go func() { closed <- tr.Close() }()

	// A second writer wants the same path. It retries while the first
	// transfer still owns the slot.
	second := &transferHandler{ctx: context.Background(), sessionCtx: context.Background(), audit: &stubAuditor{}, fs: localFileSystem{}}
	var tr2 *fileTransfer
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		tr2, err = second.begin("push", true, sftp.NewRequest("Put", remote), open)
		if err == nil {
			break
		}
		if !errors.Is(err, errPathGateBusy) {
			t.Fatalf("second begin: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	if tr2 == nil {
		t.Fatal("the second writer never got the path slot")
	}

	if err := <-closed; err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := tr2.Close(); err != nil {
		t.Fatalf("close the second transfer: %v", err)
	}

	if len(auditor.finished) != 1 {
		t.Fatalf("the first transfer produced %d results, want 1", len(auditor.finished))
	}
	result := auditor.finished[0]
	if result.Status != "completed" {
		t.Fatalf("status = %q, want completed (reason %q)", result.Status, result.Reason)
	}
	if result.Bytes != int64(size) {
		t.Fatalf("bytes = %d, want %d", result.Bytes, size)
	}
	if result.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("recorded sha256 = %q, want the sha256 of the transferred bytes (%q)", result.SHA256, hex.EncodeToString(want[:]))
	}
}

// TestConcurrentPushThroughNestedAliasIsRefusedBusy pins H4 at the handler
// level: a write handle opened through the nested alias (alias ->
// jump/../target.bin, jump -> real/sub) and one opened through the file's
// real name are the same file, so the second must be refused with
// errPathGateBusy instead of interleaving bytes.
//
// The first handle computes its key before the file exists - that is the
// moment the ".." has to be resolved the way the filesystem resolves it.
func TestConcurrentPushThroughNestedAliasIsRefusedBusy(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	jump := filepath.Join(dir, "jump")
	if err := os.Symlink(filepath.Join("real", "sub"), jump); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	alias := filepath.Join(dir, "alias")
	// The target keeps the ".." as it is: filepath.Join would clean it
	// away, and the whole point is that the filesystem resolves it after
	// the jump link.
	aliasTarget := "jump" + string(filepath.Separator) + ".." + string(filepath.Separator) + "target.bin"
	if err := os.Symlink(aliasTarget, alias); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	target := filepath.Join(real, "target.bin")

	auditor := &stubAuditor{}
	h := &transferHandler{ctx: context.Background(), audit: auditor, fs: localFileSystem{}}
	open := func(path string) func() (io.WriterAt, io.ReaderAt, error) {
		return func() (io.WriterAt, io.ReaderAt, error) {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			return f, nil, err
		}
	}
	tr1, err := h.begin("push", true, sftp.NewRequest("Put", realPath(alias)), open(alias))
	if err != nil {
		t.Fatalf("first begin through the alias: %v", err)
	}

	opened := false
	tr2, err := h.begin("push", true, sftp.NewRequest("Put", realPath(target)), func() (io.WriterAt, io.ReaderAt, error) {
		opened = true
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	})
	if tr2 != nil {
		_ = tr2.Close()
		t.Fatal("second begin through the real target succeeded while the alias handle was open")
	}
	if !errors.Is(err, errPathGateBusy) {
		t.Fatalf("second begin = %v, want errPathGateBusy", err)
	}
	if opened {
		t.Fatal("contended begin opened (and truncated) the target file")
	}
	if err := tr1.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
}

// cancelErrCtx reports a cancellation through Err while its Done channel
// stays open. The path gate hands a slot back through a context callback,
// and that callback only fires when Done is closed: this context keeps the
// gate's own release from running, so the explicit release in begin() is the
// only thing that frees the slot. It makes the order of the release and the
// audit settle observable.
type cancelErrCtx struct {
	context.Context
}

func (cancelErrCtx) Err() error { return context.Canceled }

// slowAbandonAuditor holds the settle of an abandoned transfer until the
// test releases it: the shape of a relay that takes its time to acknowledge
// the unknown result.
type slowAbandonAuditor struct {
	inner   FileAuditor
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *slowAbandonAuditor) BeginFile(ctx context.Context, dir, path string) (uint64, error) {
	return b.inner.BeginFile(ctx, dir, path)
}

func (b *slowAbandonAuditor) FinishFile(ctx context.Context, id uint64, dir, path string, bytes int64, sha, skipped, status, reason string) bool {
	return b.inner.FinishFile(ctx, id, dir, path, bytes, sha, skipped, status, reason)
}

func (b *slowAbandonAuditor) BeginFileCmd(ctx context.Context, op, path, target string) (uint64, error) {
	return b.inner.BeginFileCmd(ctx, op, path, target)
}

func (b *slowAbandonAuditor) FinishFileCmd(ctx context.Context, id uint64, op, path, target, status, reason string) bool {
	return b.inner.FinishFileCmd(ctx, id, op, path, target, status, reason)
}

func (b *slowAbandonAuditor) AbandonFile(ctx context.Context, id uint64, dir, path, reason string) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	b.inner.AbandonFile(ctx, id, dir, path, reason)
}

func (b *slowAbandonAuditor) FileFamilyAllowed() bool { return b.inner.FileFamilyAllowed() }

// TestCancelledBeginReleasesPathSlotBeforeSettlingTheRecord pins H8: when the
// audit start record was acknowledged and the channel or the session ended
// right after, the host settles the record as unknown - and it hands the
// path's write slot back before that settle, which waits for the relay's
// acknowledgement. The cancelled write never opened the file, so nothing of
// it can reach the path: a later writer of the same path must be able to
// take the slot while the settle is still in flight, instead of being
// refused with a bogus "the path is being written".
func TestCancelledBeginReleasesPathSlotBeforeSettlingTheRecord(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	remote := realPath(local)

	inner := &stubAuditor{}
	auditor := &slowAbandonAuditor{inner: inner, entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	releaseSettle := func() { releaseOnce.Do(func() { close(auditor.release) }) }
	t.Cleanup(releaseSettle)

	h := &transferHandler{ctx: cancelErrCtx{context.Background()}, sessionCtx: context.Background(), audit: auditor, fs: localFileSystem{}}
	opened := false
	first := make(chan error, 1)
	go func() {
		_, err := h.begin("push", true, sftp.NewRequest("Put", remote), func() (io.WriterAt, io.ReaderAt, error) {
			opened = true
			f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			return f, nil, err
		})
		first <- err
	}()

	select {
	case <-auditor.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled begin never reached the audit settle")
	}

	// The settle is waiting for the relay's acknowledgement. A later writer
	// of the same path must still get the slot: the cancelled write never
	// opened the file, so it holds nothing on the path.
	other := &transferHandler{ctx: context.Background(), sessionCtx: context.Background(), audit: &stubAuditor{}, fs: localFileSystem{}}
	tr, err := other.begin("push", true, sftp.NewRequest("Put", remote), func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	})
	if err != nil {
		t.Fatalf("a later writer of the path was refused while the cancelled transfer settled its record: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("close the later writer: %v", err)
	}

	releaseSettle()
	if err := <-first; !errors.Is(err, errPathGateCanceled) {
		t.Fatalf("cancelled begin = %v, want errPathGateCanceled", err)
	}
	if opened {
		t.Fatal("the cancelled begin opened (and truncated) the target file")
	}
	if inner.abandoned != 1 {
		t.Fatalf("abandoned records = %d, want 1", inner.abandoned)
	}
}

// TestChannelEndDuringChecksumKeepsResultUnverified pins H9: the path's
// write slot is handed back to the gate through a context callback, so the
// channel ending while the checksum runs leaves the file open to a later
// writer. The checksum would then describe that writer's bytes rather than
// this transfer's, so the result must not be a completed transfer with a
// checksum.
func TestChannelEndDuringChecksumKeepsResultUnverified(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "channel-end.bin")
	remote := realPath(local)

	channelCtx, endChannel := context.WithCancel(context.Background())
	// The checksum parks on this context: every t.Fatal below the inline
	// endChannel that releases it must still let a late-landing checksum
	// goroutine return, so end the channel from cleanup as well (cancel is
	// idempotent).
	defer endChannel()
	auditor := &stubAuditor{}
	h := &transferHandler{ctx: channelCtx, sessionCtx: context.Background(), audit: auditor, fs: localFileSystem{}}
	open := func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	}
	tr, err := h.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tr.WriteAt([]byte("payload"), 0); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The checksum blocks until the channel ends: the gate hands the path's
	// write slot back with the channel, so a later writer may replace the
	// file while the checksum is still running.
	hashing := make(chan struct{})
	tr.hashFile = func(string) (string, string) {
		close(hashing)
		<-channelCtx.Done()
		// A checksum of bytes this transfer never wrote.
		return "0000000000000000000000000000000000000000000000000000000000000000", ""
	}

	closed := make(chan error, 1)
	go func() { closed <- tr.Close() }()

	select {
	case <-hashing:
	case <-time.After(5 * time.Second):
		t.Fatal("the checksum never started")
	}
	endChannel()

	if err := <-closed; err != nil {
		t.Fatalf("close: %v", err)
	}

	if len(auditor.finished) != 0 {
		t.Fatalf("the transfer produced %d result records, want none: %+v", len(auditor.finished), auditor.finished)
	}
	if auditor.abandoned != 1 {
		t.Fatalf("abandoned records = %d, want 1", auditor.abandoned)
	}
	if !strings.Contains(auditor.abandonedPaths[0], reasonUnverified) {
		t.Fatalf("abandoned reason = %q, want it to name %q", auditor.abandonedPaths[0], reasonUnverified)
	}
}

// TestChannelEndBeforeChecksumKeepsResultUnverified pins the other side of
// the same race: the channel is already gone when the transfer starts its
// self-check, so the path's write slot went back with it and the file on
// disk may already belong to a later writer. The transfer must not report a
// verified result either.
func TestChannelEndBeforeChecksumKeepsResultUnverified(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "channel-gone.bin")
	remote := realPath(local)

	channelCtx, endChannel := context.WithCancel(context.Background())
	auditor := &stubAuditor{}
	h := &transferHandler{ctx: channelCtx, sessionCtx: context.Background(), audit: auditor, fs: localFileSystem{}}
	open := func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	}
	tr, err := h.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tr.WriteAt([]byte("payload"), 0); err != nil {
		t.Fatalf("write: %v", err)
	}

	endChannel()

	// The checksum must not run at all: the file on disk may already belong
	// to a later writer, so hashing it would produce a checksum that says
	// nothing about this transfer.
	hashed := false
	tr.hashFile = func(string) (string, string) {
		hashed = true
		return "", ""
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if hashed {
		t.Fatal("the checksum ran although the channel was already gone")
	}

	if len(auditor.finished) != 0 {
		t.Fatalf("the transfer produced %d result records, want none: %+v", len(auditor.finished), auditor.finished)
	}
	if auditor.abandoned != 1 {
		t.Fatalf("abandoned records = %d, want 1", auditor.abandoned)
	}
	if !strings.Contains(auditor.abandonedPaths[0], reasonUnverified) {
		t.Fatalf("abandoned reason = %q, want it to name %q", auditor.abandonedPaths[0], reasonUnverified)
	}
}

// TestNormalCompletionKeepsItsChecksum is the other side of the H9 rule: a
// transfer whose channel is still alive when it verifies its own result
// keeps its completed status and its checksum. The channel-end checks must
// not turn ordinary transfers into unknown results.
func TestNormalCompletionKeepsItsChecksum(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "normal.bin")
	remote := realPath(local)

	auditor := &stubAuditor{}
	h := &transferHandler{ctx: context.Background(), sessionCtx: context.Background(), audit: auditor, fs: localFileSystem{}}
	open := func() (io.WriterAt, io.ReaderAt, error) {
		f, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	}
	tr, err := h.begin("push", true, sftp.NewRequest("Put", remote), open)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	content := []byte("payload")
	if _, err := tr.WriteAt(content, 0); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	if len(auditor.finished) != 1 {
		t.Fatalf("the transfer produced %d result records, want 1: %+v", len(auditor.finished), auditor.finished)
	}
	result := auditor.finished[0]
	if result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", result)
	}
	want := sha256.Sum256(content)
	if result.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("result checksum = %q, want %q", result.SHA256, hex.EncodeToString(want[:]))
	}
	if auditor.abandoned != 0 {
		t.Fatalf("abandoned records = %d, want 0", auditor.abandoned)
	}
}

// TestConcurrentPushThroughSymlinkThenDotDotIsRefusedBusy pins I1 at the
// handler level: a write handle opened through "/a/link/../f.bin" (link ->
// /a/real/sub) and one opened through the file's real name are the same
// file, so the second must be refused with errPathGateBusy instead of
// interleaving bytes.
//
// The first handle computes its key before the file exists - that is the
// moment the ".." after the symlink has to be resolved the way the
// filesystem resolves it.
//
// The Requests are built as values rather than with sftp.NewRequest: that
// constructor runs the path through pkg/sftp's cleanPath, which resolves
// the ".." lexically before the gate ever sees it. The SFTP server layer
// cleans every incoming path the same way, so this spelling cannot reach
// begin() from a client; the case pins the gate's own contract for a path
// that carries the "..".
func TestConcurrentPushThroughSymlinkThenDotDotIsRefusedBusy(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	real := filepath.Join(a, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	link := filepath.Join(a, "link")
	if err := os.Symlink(filepath.Join("real", "sub"), link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	// The path keeps the ".." as it is: filepath.Join would clean it away,
	// and the cleaned path is not the path the filesystem resolves.
	messy := a + string(filepath.Separator) + "link" + string(filepath.Separator) +
		".." + string(filepath.Separator) + "f.bin"
	target := filepath.Join(real, "f.bin")

	auditor := &stubAuditor{}
	h := &transferHandler{ctx: context.Background(), audit: auditor, fs: localFileSystem{}}
	open := func(path string) func() (io.WriterAt, io.ReaderAt, error) {
		return func() (io.WriterAt, io.ReaderAt, error) {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			return f, nil, err
		}
	}
	tr1, err := h.begin("push", true, &sftp.Request{Method: "Put", Filepath: realPath(messy)}, open(messy))
	if err != nil {
		t.Fatalf("first begin through the link: %v", err)
	}

	opened := false
	tr2, err := h.begin("push", true, &sftp.Request{Method: "Put", Filepath: realPath(target)}, func() (io.WriterAt, io.ReaderAt, error) {
		opened = true
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		return f, nil, err
	})
	if tr2 != nil {
		_ = tr2.Close()
		t.Fatal("second begin through the real target succeeded while the link handle was open")
	}
	if !errors.Is(err, errPathGateBusy) {
		t.Fatalf("second begin = %v, want errPathGateBusy", err)
	}
	if opened {
		t.Fatal("contended begin opened (and truncated) the target file")
	}
	if err := tr1.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
}
