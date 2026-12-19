//go:build !windows

package relay_test

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/relay"
)

// TestEndToEndInterruptedTransferIsSettledWhileSessionAlive covers the
// transfer side of the interrupted-record rule at chain level: a real SFTP
// client opens a handle, the channel dies with that handle still open, and
// the host must settle the transfer as unknown while the session lives.
//
// The transfer source is a FIFO that the test keeps open and never ends, so
// the transfer cannot finish on its own: the interrupt is guaranteed to land
// while the handle is open. The remote file growing is the proof that the
// host opened the write handle.
//
// The relay drops the session's in-flight file record in the same call that
// persists the result, so the unknown line in the JSONL is the proof that the
// record was released (the session is still open, so the close sweep cannot
// have done it). The transfer that follows proves the session's file path is
// not blocked.
func TestEndToEndInterruptedTransferIsSettledWhileSessionAlive(t *testing.T) {
	rig := startFullChain(t, chainOptions{})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	dir := t.TempDir()
	fifo := filepath.Join(t.TempDir(), "feed.fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	// The feed end is opened for writing in its own goroutine: opening a FIFO
	// for writing blocks until a reader shows up, and the reader is the agent.
	feedCh := make(chan *os.File, 1)
	feedErr := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			feedErr <- err
			return
		}
		feedCh <- f
	}()
	var feed *os.File
	var feedOnce sync.Once
	closeFeed := func() {
		feedOnce.Do(func() {
			if feed != nil {
				_ = feed.Close()
			}
		})
	}
	t.Cleanup(closeFeed)

	remote := filepath.Join(dir, "interrupted.bin")
	pushErr := make(chan error, 1)
	go func() { pushErr <- sess.Push(fifo, remote, false) }()

	select {
	case feed = <-feedCh:
	case err := <-feedErr:
		t.Fatalf("open fifo for writing: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the fifo feed end never opened")
	}

	// One chunk moves the transfer past the handle open; the feed end stays
	// open, so the agent's next read blocks and the transfer stays in flight.
	go func() {
		_, _ = feed.Write(bytes.Repeat([]byte("x"), 64*1024))
	}()

	deadline := time.Now().Add(15 * time.Second)
	for {
		if info, err := os.Stat(remote); err == nil && info.Size() > 0 {
			break
		}
		if time.Now().After(deadline) {
			closeFeed()
			t.Fatalf("the transfer never wrote to its remote file")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// The interrupt drops the SFTP subsystem channel with the handle still
	// open. The session itself stays up.
	sess.Interrupt()
	closeFeed()

	select {
	case err := <-pushErr:
		if err == nil {
			t.Fatal("the interrupted transfer reported success")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the interrupted transfer did not return")
	}

	deadline = time.Now().Add(15 * time.Second)
	var unknown auditFileLine
	for {
		for _, rec := range rig.fileAuditLines(t) {
			if rec.Kind == "file-result" && rec.Path == remote && rec.Status == "unknown" {
				unknown = rec
			}
		}
		if unknown.Status == "unknown" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no unknown file result for the interrupted transfer: %+v", rig.fileAuditLines(t))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if unknown.Dir != "push" {
		t.Fatalf("unknown file result dir = %q, want push", unknown.Dir)
	}
	if unknown.Reason != "传输被中断" {
		t.Fatalf("unknown file result reason = %q, want 传输被中断", unknown.Reason)
	}
	if unknown.Bytes != 0 || unknown.SHA256 != "" {
		t.Fatalf("unknown file result must not claim bytes or a checksum: %+v", unknown)
	}

	session, ok := rig.store.Get(rig.host.SessionID())
	if !ok || session.State == relay.StateClosed {
		t.Fatalf("the session closed with the interrupted transfer (state=%q reason=%q)", session.State, session.CloseReason)
	}

	// The next transfer in the same session is admitted and reconciled: the
	// interrupted transfer left no in-flight record behind.
	local := filepath.Join(dir, "after.txt")
	if err := os.WriteFile(local, []byte("after the interrupt\n"), 0o644); err != nil {
		t.Fatalf("write local: %v", err)
	}
	next := filepath.Join(dir, "next.bin")
	if err := sess.Push(local, next, false); err != nil {
		t.Fatalf("push after the interrupted transfer: %v", err)
	}
	deadline = time.Now().Add(15 * time.Second)
	for {
		results := 0
		for _, rec := range rig.fileAuditLines(t) {
			if rec.Kind == "file-result" && rec.Path == next && rec.Status == "completed" {
				results++
			}
		}
		if results == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the transfer after the interrupt has no completed result: %+v", rig.fileAuditLines(t))
		}
		time.Sleep(10 * time.Millisecond)
	}
}
