//go:build !windows

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/agent"
	"github.com/MisonL/quickrelay/internal/host"
)

// TestHandleSessionSignalsInterruptsTwice verifies handleSessionSignals
// routes SIGINT to Interrupt (command aborted, REPL stays) and SIGTERM to
// Terminate (session ends). It starts a live session through the relay stub.
func TestHandleSessionSignalsRoutesInterruptAndTerminate(t *testing.T) {
	srv, st := startRelayStub(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL, WakeBudget: 3 * time.Second})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	sess, _ := st.Get(hostConn.SessionID())
	token, err := st.Approve(hostConn.SessionID(), sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	go func() {
		_ = host.Serve(ctx, hostConn, host.Options{SFTP: host.SFTPSubsystem, AuditTimeout: 2 * time.Second})
	}()
	agentSess, err := agent.Connect(ctx, srv.URL+"/#token="+token)
	if err != nil {
		t.Fatalf("agent.Connect: %v", err)
	}
	t.Cleanup(agentSess.Close)

	ready := handleSessionSignals(agentSess)
	<-ready

	// Run the REPL on a blocked stdin, the way main does, so RunDone has a
	// chance to close.
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	runErr := make(chan error, 1)
	go func() { runErr <- agentSess.Run(pr, io.Discard) }()

	// SIGTERM must end the REPL loop (Run returns ErrTerminated), not just
	// close Done underneath it.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	select {
	case err := <-runErr:
		if !errors.Is(err, agent.ErrTerminated) {
			t.Fatalf("Run after SIGTERM = %v, want ErrTerminated", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM did not end the REPL loop")
	}
}

// wedgeWriter blocks the first write until released, standing in for an
// operator stdout that cannot be drained while the session is being torn down.
type wedgeWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newWedgeWriter() *wedgeWriter {
	return &wedgeWriter{entered: make(chan struct{}), release: make(chan struct{})}
}

func (w *wedgeWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return len(p), nil
}

// TestSigtermForceExitsWedgedLoop covers the SIGTERM fallback: when the REPL
// loop does not return (it is stuck mid-write and Terminate cannot unblock it),
// the process must still be forced out within signalGrace instead of hanging
// until SIGKILL.
func TestSigtermForceExitsWedgedLoop(t *testing.T) {
	srv, st := startRelayStub(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL, WakeBudget: 3 * time.Second})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	sess, _ := st.Get(hostConn.SessionID())
	token, err := st.Approve(hostConn.SessionID(), sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	go func() {
		_ = host.Serve(ctx, hostConn, host.Options{SFTP: host.SFTPSubsystem, AuditTimeout: 2 * time.Second})
	}()
	agentSess, err := agent.Connect(ctx, srv.URL+"/#token="+token)
	if err != nil {
		t.Fatalf("agent.Connect: %v", err)
	}
	t.Cleanup(agentSess.Close)

	grace := signalGrace
	signalGrace = 200 * time.Millisecond
	t.Cleanup(func() { signalGrace = grace })
	exited := make(chan int, 4)
	oldExit := exitProcess
	exitProcess = func(code int) { exited <- code }
	t.Cleanup(func() { exitProcess = oldExit })

	ready := handleSessionSignals(agentSess)
	<-ready

	w := newWedgeWriter()
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		close(w.release)
		_ = pw.Close()
	})
	runErr := make(chan error, 1)
	go func() { runErr <- agentSess.Run(pr, w) }()
	go func() { _, _ = io.WriteString(pw, "exec echo hi\n") }()
	select {
	case <-w.entered:
	case err := <-runErr:
		t.Fatalf("Run returned %v before getting wedged", err)
	case <-time.After(5 * time.Second):
		t.Fatal("command output never reached the writer")
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	select {
	case code := <-exited:
		if code != 1 {
			t.Fatalf("force-exit code = %d, want 1", code)
		}
	case err := <-runErr:
		t.Fatalf("Run returned %v; the loop was not wedged", err)
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM did not force the wedged loop out")
	}
}

// TestSigintInterruptsCommandKeepsSession covers P2-2's Ctrl-C path through the
// real handler: SIGINT during a long command reports it interrupted and the
// REPL continues to run the next command.
func TestSigintInterruptsCommandKeepsSession(t *testing.T) {
	srv, st := startRelayStub(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL, WakeBudget: 3 * time.Second})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	sess, _ := st.Get(hostConn.SessionID())
	token, err := st.Approve(hostConn.SessionID(), sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	go func() {
		_ = host.Serve(ctx, hostConn, host.Options{SFTP: host.SFTPSubsystem, AuditTimeout: 2 * time.Second})
	}()
	agentSess, err := agent.Connect(ctx, srv.URL+"/#token="+token)
	if err != nil {
		t.Fatalf("agent.Connect: %v", err)
	}
	t.Cleanup(agentSess.Close)
	<-handleSessionSignals(agentSess)

	pr, pw := io.Pipe()
	var out bytes.Buffer
	runErr := make(chan error, 1)
	go func() { runErr <- agentSess.Run(pr, &out) }()
	go func() { _, _ = io.WriteString(pw, "exec sleep 30\n") }()
	time.Sleep(300 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatalf("send SIGINT: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	go func() { _, _ = io.WriteString(pw, "exec echo after-ctrlc\n") }()
	time.Sleep(300 * time.Millisecond)
	_, _ = io.WriteString(pw, "quit\n")
	_ = pw.Close()

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run after Ctrl-C = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not finish after quit")
	}
	got := out.String()
	if !strings.Contains(got, "当前命令已中断") {
		t.Fatalf("Ctrl-C did not report an interrupt:\n%s", got)
	}
	if !strings.Contains(got, "after-ctrlc") {
		t.Fatalf("session did not stay usable after Ctrl-C:\n%s", got)
	}
}
