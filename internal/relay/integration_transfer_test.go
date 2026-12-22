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
// client opens a handle, the channel dies with that handle still open, and the
// host must settle the transfer as unknown while the session lives.
//
// The source is a FIFO the test feeds and then keeps open, so the client's
// copy blocks on the read and the handle cannot be closed cleanly: the only
// way out is the channel dying under it. The order matters. The interrupt
// drops the SFTP channel first and the unknown result is read from the audit
// file; only then is the feed released, so the client never gets the chance to
// send a clean close before the channel is gone. Releasing the feed first
// would let the copy end on EOF and close the handle normally, which is a
// completed transfer, not an interrupted one.
//
// The relay drops the session's in-flight file record in the same call that
// persists the result, so the unknown line in the JSONL is the proof that the
// record was released (the session is still open, so the close sweep cannot
// have written it). The transfer that follows proves the session's file path is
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
	// Opening a FIFO for writing blocks until a reader appears, and the reader
	// is the agent: the two sides rendezvous, so neither has to guess when the
	// other one is ready. The push starts first so the agent is the reader
	// waiting when the feed end opens.
	remote := filepath.Join(dir, "interrupted.bin")
	pushErr := make(chan error, 1)
	go func() { pushErr <- sess.Push(fifo, remote, false) }()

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
	select {
	case feed = <-feedCh:
	case err := <-feedErr:
		t.Fatalf("open fifo for writing: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("the fifo feed end never opened")
	}
	feedStop := make(chan struct{})
	var feedOnce sync.Once
	stopFeed := func() {
		feedOnce.Do(func() {
			close(feedStop)
			if feed != nil {
				_ = feed.Close()
			}
		})
	}
	t.Cleanup(stopFeed)

	// One chunk is enough to prove the data path works; the write end then
	// stays open, so the client's next read blocks instead of ending the
	// transfer with EOF.
	go func() {
		_, _ = feed.Write(bytes.Repeat([]byte("x"), 64*1024))
		<-feedStop
	}()

	// The host opens the write handle with O_CREATE and writes what arrives,
	// so bytes on disk are the proof that the handle is open and the transfer
	// is in flight.
	deadline := time.Now().Add(15 * time.Second)
	for {
		if info, err := os.Stat(remote); err == nil && info.Size() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the transfer never wrote to its remote handle")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// The interrupt drops the SFTP subsystem channel with the handle still
	// open. The session itself stays up.
	sess.Interrupt()

	// The host sees the channel die and settles the transfer as unknown. The
	// client is still blocked reading the feed, so it cannot close the handle
	// cleanly in the meantime.
	deadline = time.Now().Add(15 * time.Second)
	var settled auditFileLine
	for {
		settled = auditFileLine{}
		for _, rec := range rig.fileAuditLines(t) {
			if rec.Kind == "file-result" && rec.Path == remote {
				settled = rec
			}
		}
		if settled.Status != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no settled file result for the interrupted transfer: %+v", rig.fileAuditLines(t))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if settled.Status != "unknown" {
		t.Fatalf("interrupted transfer result = %+v, want status unknown (the transfer must not have completed)", settled)
	}
	if settled.Dir != "push" {
		t.Fatalf("unknown file result dir = %q, want push", settled.Dir)
	}
	if settled.Reason != "传输被中断" {
		t.Fatalf("unknown file result reason = %q, want 传输被中断", settled.Reason)
	}
	if settled.Bytes != 0 || settled.SHA256 != "" {
		t.Fatalf("unknown file result must not claim bytes or a checksum: %+v", settled)
	}
	// The pair reconciles: exactly one start and one result for that path.
	starts := 0
	for _, rec := range rig.fileAuditLines(t) {
		if rec.Kind == "file-start" && rec.Path == remote {
			starts++
		}
	}
	if starts != 1 {
		t.Fatalf("file-start records for the interrupted transfer = %d, want 1", starts)
	}

	// The channel is already gone, so the client can only fail now. Releasing
	// the feed unblocks its pending read.
	stopFeed()
	select {
	case err := <-pushErr:
		if err == nil {
			t.Fatal("the interrupted transfer reported success")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the interrupted transfer did not return")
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
		completed := 0
		for _, rec := range rig.fileAuditLines(t) {
			if rec.Kind == "file-result" && rec.Path == next && rec.Status == "completed" {
				completed++
			}
		}
		if completed == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the transfer after the interrupt has no completed result: %+v", rig.fileAuditLines(t))
		}
		time.Sleep(10 * time.Millisecond)
	}
}
