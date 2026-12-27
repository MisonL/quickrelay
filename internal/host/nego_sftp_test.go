package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

// The file-audit negotiation tests in nego_test.go drive the gate directly
// (BeginFile / BeginFileCmd). These drive the delivery entries the agent
// actually hits - transferHandler.begin through filePut/fileGet handlers and
// auditedFileCmder.Filecmd - on a session whose relay never declared the
// capability (review X3). They are the cases that must turn red when the gate
// call is stubbed out at these entries, and when the negotiation refusal is
// folded into the generic audit-outage error.

// SSH_FXF_* wire bits (the Request.Flags bitmap the request server parses).
const (
	xfxRead  = 0x00000001
	xfxWrite = 0x00000002
	xfxCreat = 0x00000008
	xfxTrunc = 0x00000010
)

func negotiationDeniedFixture(t *testing.T) (*Conn, *auditGate, *fakeFC) {
	t.Helper()
	fc := &fakeFC{}
	// A zero-value Conn models the refused decision: fileAuditOK is only ever
	// set true when the registered frame declared the capability.
	conn := &Conn{fc: fc, acks: make(chan Ack, 8), auditSeen: make(chan string, 1)}
	if conn.SupportsFileAudit() {
		t.Fatal("fixture must start ungranted")
	}
	return conn, newAuditGate(conn, 200*time.Millisecond), fc
}

func assertDeniedError(t *testing.T, err error, outage error, op string) {
	t.Helper()
	if !errors.Is(err, errFileAuditUnsupportedRelay) {
		t.Fatalf("%s on an undeclared session = %v, want errFileAuditUnsupportedRelay", op, err)
	}
	if !strings.Contains(err.Error(), "未声明") {
		t.Errorf("%s refusal text %q must say the capability was not declared", op, err)
	}
	// The fold guard: a negotiation refusal must never surface as the generic
	// audit outage, which would pause the session and tell a different story.
	if errors.Is(err, outage) {
		t.Errorf("%s folded the negotiation refusal into the audit-outage error %v", op, outage)
	}
}

func TestSFTPPushRefusedBeforeOpeningFile(t *testing.T) {
	_, gate, fc := negotiationDeniedFixture(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "pushed.bin")
	h := &transferHandler{ctx: context.Background(), audit: gate, fs: localFileSystem{}}
	_, err := (&filePutHandler{h}).Filewrite(&sftp.Request{
		Method: "Put", Filepath: realPath(target), Flags: xfxWrite | xfxCreat | xfxTrunc,
	})
	assertDeniedError(t, err, errFileAuditUnavailable, "Filewrite")
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Errorf("a refused push created the target (stat err %v), the open must never run", statErr)
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Errorf("openTransfers = %d, a refused push must take no slot", got)
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Errorf("a refused push wrote %d frames to the wire, want none", len(frames))
	}
}

func TestSFTPPullRefusedBeforeOpeningFile(t *testing.T) {
	_, gate, fc := negotiationDeniedFixture(t)
	dir := t.TempDir()
	source := filepath.Join(dir, "pull.bin")
	if err := os.WriteFile(source, []byte("content"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	h := &transferHandler{ctx: context.Background(), audit: gate, fs: localFileSystem{}}
	// The handle value proves nothing: begin returns a *fileTransfer, and a nil
	// one still boxes into a non-nil io.ReaderAt. The contract the request
	// server acts on is the error; "never opened" is what the slot and wire
	// assertions below pin.
	_, err := (&fileGetHandler{h}).Fileread(&sftp.Request{
		Method: "Get", Filepath: realPath(source), Flags: xfxRead,
	})
	assertDeniedError(t, err, errFileAuditUnavailable, "Fileread")
	if data, readErr := os.ReadFile(source); readErr != nil || string(data) != "content" {
		t.Errorf("source file disturbed by the refused pull: %q, %v", data, readErr)
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Errorf("openTransfers = %d, a refused pull must take no slot", got)
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Errorf("a refused pull wrote %d frames to the wire, want none", len(frames))
	}
}

func TestSFTPFilecmdRemoveRefusedBeforeExecution(t *testing.T) {
	_, gate, fc := negotiationDeniedFixture(t)
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.bin")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cmder := &auditedFileCmder{ctx: context.Background(), audit: gate, fs: localFileSystem{}}
	err := cmder.Filecmd(&sftp.Request{Method: "Remove", Filepath: realPath(victim)})
	assertDeniedError(t, err, errFileCmdAuditUnavailable, "Filecmd(Remove)")
	if data, readErr := os.ReadFile(victim); readErr != nil || string(data) != "keep" {
		t.Errorf("Remove ran on a refused session: %q, %v", data, readErr)
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Errorf("openTransfers = %d, a refused Filecmd must take no slot", got)
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Errorf("a refused Filecmd wrote %d frames to the wire, want none", len(frames))
	}
}
