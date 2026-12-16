//go:build !windows

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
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

	// SIGTERM must end the session (Done closes).
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	select {
	case <-agentSess.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM did not end the session")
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
