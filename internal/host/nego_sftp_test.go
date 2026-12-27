package host

import (
	"context"
	"errors"
	"net"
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

// TestSFTPMkdirRefusedBeforeCreatingDir covers the push flow's companion
// mutation: the agent's MkdirAll creates the remote parent directory before
// the file open, and Mkdir is not one of the audited FileCmd ops. On a
// session whose relay never declared the capability that directory creation
// must not run either - a refused file family may not leave host mutations
// behind (review X4).
func TestSFTPMkdirRefusedBeforeCreatingDir(t *testing.T) {
	_, gate, fc := negotiationDeniedFixture(t)
	dir := t.TempDir()
	newdir := filepath.Join(dir, "child")
	cmder := &auditedFileCmder{ctx: context.Background(), audit: gate, fs: localFileSystem{}}
	err := cmder.Filecmd(&sftp.Request{Method: "Mkdir", Filepath: realPath(newdir)})
	assertDeniedError(t, err, errFileCmdAuditUnavailable, "Filecmd(Mkdir)")
	if _, statErr := os.Stat(newdir); !os.IsNotExist(statErr) {
		t.Errorf("a refused session created the directory %s (stat err %v), Mkdir must not run", newdir, statErr)
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Errorf("a refused Mkdir wrote %d frames to the wire, want none", len(frames))
	}
}

// TestSFTPMkdirRunsOnAdvertisedSession pins the other side of the same gate:
// when the relay declared the capability, the push flow keeps creating its
// parent directory without any audit frame (Mkdir stays out of the audited
// set by design - the refusal fix must not turn it into a recorded op).
func TestSFTPMkdirRunsOnAdvertisedSession(t *testing.T) {
	fc := &fakeFC{}
	conn := &Conn{fc: fc, acks: make(chan Ack, 8), auditSeen: make(chan string, 1), fileAuditOK: true}
	gate := newAuditGate(conn, 200*time.Millisecond)
	dir := t.TempDir()
	newdir := filepath.Join(dir, "child")
	cmder := &auditedFileCmder{ctx: context.Background(), audit: gate, fs: localFileSystem{}}
	if err := cmder.Filecmd(&sftp.Request{Method: "Mkdir", Filepath: realPath(newdir)}); err != nil {
		t.Fatalf("Mkdir on an advertised session = %v, want the push flow to work", err)
	}
	if st, statErr := os.Stat(newdir); statErr != nil || !st.IsDir() {
		t.Errorf("Mkdir did not create the directory on an allowed session: stat %v", statErr)
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Errorf("Mkdir wrote %d frames to the wire, want none (it is not an audited op)", len(frames))
	}
}

// TestSFTPPushRefusedTakesNoWritePathSlot pins the ordering review X12 asked
// for: begin() must refuse on the negotiation verdict before acquiring the
// path's write slot. A session that can never start a transfer must not
// report the unrelated path-busy error for a path another writer holds, and
// must not queue against a lock it has no business touching.
func TestSFTPPushRefusedTakesNoWritePathSlot(t *testing.T) {
	_, gate, fc := negotiationDeniedFixture(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "busy.bin")
	// Another writer in this host process holds the path's slot.
	release, err := writePaths.tryAcquire(context.Background(), writeLockKey(target))
	if err != nil {
		t.Fatalf("seed: hold the write slot: %v", err)
	}
	defer release()
	h := &transferHandler{ctx: context.Background(), audit: gate, fs: localFileSystem{}}
	_, err = (&filePutHandler{h}).Filewrite(&sftp.Request{
		Method: "Put", Filepath: realPath(target), Flags: xfxWrite | xfxCreat | xfxTrunc,
	})
	assertDeniedError(t, err, errFileAuditUnavailable, "Filewrite on a contended path")
	if errors.Is(err, errPathGateBusy) {
		t.Errorf("a refused session still hit the path-busy gate: %v", err)
	}
	// The holder's slot must be untouched by the refused attempt: still held
	// (waiting reports "held"), and it goes back once the holder releases.
	if got := writePaths.waiting(writeLockKey(target)); got != 1 {
		t.Errorf("writePaths.waiting = %d while the seed holds the slot, want 1", got)
	}
	release()
	if got := writePaths.waiting(writeLockKey(target)); got != 0 {
		t.Errorf("writePaths.waiting = %d after the holder released, want 0", got)
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Errorf("a refused push wrote %d frames to the wire, want none", len(frames))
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

// TestSFTPMetadataSetstatRefusedBeforeMutation covers review Y2: a Setstat
// without the Size bit (chmod / utimes / chown) is not one of the audited
// FileCmd operations, so it slipped past the negotiation gate and let a
// refused session change host metadata - the X4 claim "a refused family
// leaves no host mutation" only held for Mkdir. Driven through a real SFTP
// client over a pipe so the wire Setstat attr flags are real (they cannot be
// set on a bare Request from outside pkg/sftp).
func TestSFTPMetadataSetstatRefusedBeforeMutation(t *testing.T) {
	_, gate, _ := negotiationDeniedFixture(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "meta.bin")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	past := time.Unix(1600000000, 0)
	if err := os.Chtimes(target, past, past); err != nil {
		t.Fatalf("seed times: %v", err)
	}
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

	if err := client.Chmod(realPath(target), 0o600); err == nil {
		t.Fatalf("Chmod on an undeclared session = nil, want the negotiation refusal")
	} else if !strings.Contains(err.Error(), "未声明") {
		t.Errorf("Chmod refusal %q must say the capability was not declared", err)
	}
	st, statErr := os.Stat(target)
	if statErr != nil {
		t.Fatalf("stat after Chmod: %v", statErr)
	}
	if st.Mode().Perm() != 0o644 {
		t.Errorf("a refused Chmod changed the mode to %o, want 0644", st.Mode().Perm())
	}

	stamp := time.Unix(1700000000, 0)
	if err := client.Chtimes(realPath(target), stamp, stamp); err == nil {
		t.Fatalf("Chtimes on an undeclared session = nil, want the negotiation refusal")
	} else if !strings.Contains(err.Error(), "未声明") {
		t.Errorf("Chtimes refusal %q must say the capability was not declared", err)
	}
	st, statErr = os.Stat(target)
	if statErr != nil {
		t.Fatalf("stat after Chtimes: %v", statErr)
	}
	if !st.ModTime().Equal(past) {
		t.Errorf("a refused Chtimes moved mtime to %v, want %v", st.ModTime(), past)
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Errorf("openTransfers = %d, refused metadata writes must take no slot", got)
	}
}
