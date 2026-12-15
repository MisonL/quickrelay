package host

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/agent"
)

func dialSFTP(t *testing.T, rig *secureRig, signer ssh.Signer) *sftp.Client {
	t.Helper()
	stream := &agentStream{pc: rig.agent.pc, ctx: context.Background()}
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(stream, "quickrelay", cfg)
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
	signer, pubkey := newAgentKey(t)
	rig.sendAgentHello(t, pubkey)
	_ = startServe(t, rig, Options{SFTP: SFTPSubsystem})

	client := dialSFTP(t, rig, signer)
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
	signer, pubkey := newAgentKey(t)
	rig.sendAgentHello(t, pubkey)
	_ = startServe(t, rig, Options{SFTP: SFTPSubsystem})

	client := dialSFTP(t, rig, signer)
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
