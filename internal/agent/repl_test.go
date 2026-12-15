package agent

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/host"
	"github.com/MisonL/quickrelay/internal/relay"
)

type chain struct {
	store     *relay.Store
	server    *httptest.Server
	remoteURL string
}

func startChain(t *testing.T) *chain {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL: time.Minute,
		TokenTTL:   time.Minute,
	})
	hand := relay.NewHandler(st, relay.HandlerConfig{ReconnectWindow: 200 * time.Millisecond})
	srv := httptest.NewServer(hand)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		srv.Close()
		hand.Close()
		st.Stop()
	})

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	link, err := st.Approve(hostConn.SessionID())
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	token := link[strings.LastIndex(link, "/")+1:]
	go func() {
		_ = host.Serve(ctx, hostConn, host.Options{
			Audit: host.NewReporter(hostConn),
			SFTP:  host.SFTPSubsystem,
		})
	}()
	return &chain{store: st, server: srv, remoteURL: srv.URL + "/r/" + token}
}

func TestREPLExecAndStatePersistence(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions; Windows covered on a real machine")
	}
	rig := startChain(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, err := Connect(ctx, rig.remoteURL)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()

	in := strings.NewReader("exec echo a\nexec cd /tmp\nexec pwd\nquit\n")
	var out bytes.Buffer
	if err := sess.Run(in, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := out.String()
	for _, want := range []string{"a\n", "[exit=0]", "/tmp"} {
		if !strings.Contains(got, want) {
			t.Fatalf("REPL output missing %q:\n%s", want, got)
		}
	}
}

func TestREPLPushPull(t *testing.T) {
	rig := startChain(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, err := Connect(ctx, rig.remoteURL)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()

	dir := t.TempDir()
	local := filepath.Join(dir, "local.txt")
	content := "中文内容\nline two\n"
	if err := os.WriteFile(local, []byte(content), 0o644); err != nil {
		t.Fatalf("write local: %v", err)
	}
	remote := filepath.Join(dir, "remote", "uploaded.txt")
	pulled := filepath.Join(dir, "pulled.txt")

	in := strings.NewReader("push " + local + " " + remote + "\n" +
		"pull " + remote + " " + pulled + "\nquit\n")
	var out bytes.Buffer
	if err := sess.Run(in, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got, err := os.ReadFile(remote)
	if err != nil {
		t.Fatalf("read remote: %v (output %q)", err, out.String())
	}
	if string(got) != content {
		t.Fatalf("remote content = %q", got)
	}
	back, err := os.ReadFile(pulled)
	if err != nil {
		t.Fatalf("read pulled: %v", err)
	}
	if string(back) != content {
		t.Fatalf("pulled content = %q", back)
	}
}

func TestREPLFreshExec(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := startChain(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, err := Connect(ctx, rig.remoteURL)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()

	var out bytes.Buffer
	if err := sess.Run(strings.NewReader("exec --fresh sh -c 'echo fresh; exit 3'\nquit\n"), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "fresh") {
		t.Fatalf("fresh exec output missing fresh:\n%s", got)
	}
	if !strings.Contains(got, "[exit=3]") {
		t.Fatalf("fresh exec exit code missing:\n%s", got)
	}
}

func TestConnectInvalidLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Connect(ctx, "https://relay.example.test/not-a-link"); !errors.Is(err, ErrInvalidRemoteLink) {
		t.Fatalf("Connect(no link) = %v, want ErrInvalidRemoteLink", err)
	}

	rig := startChain(t)
	if _, err := Connect(ctx, rig.server.URL+"/r/unknown-token"); !errors.Is(err, ErrTokenRejected) {
		t.Fatalf("Connect(unknown token) = %v, want ErrTokenRejected", err)
	}
}
