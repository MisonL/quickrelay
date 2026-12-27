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
	// Snapshot the seed state from the filesystem instead of assuming it: on
	// Windows a writable file reports 0666 however os.WriteFile was called, so
	// an absolute 0644 below would assert a platform artifact rather than the
	// guard (that is what turned the windows CI job red at 81247d2). What the
	// case has to prove on every platform is that the refused writes never
	// landed - hence compare against the snapshot, and additionally against the
	// target mode/timestamp the refused Setstat carried.
	seed, statErr := os.Stat(target)
	if statErr != nil {
		t.Fatalf("stat seed: %v", statErr)
	}
	seedPerm, seedMod := seed.Mode().Perm(), seed.ModTime()
	if seedPerm == 0o600 {
		t.Fatalf("seed mode already equals the refused target 0600: the case would prove nothing here")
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
	if st.Mode().Perm() != seedPerm {
		t.Errorf("a refused Chmod changed the mode from %o to %o, want the seed mode kept", seedPerm, st.Mode().Perm())
	}
	if st.Mode().Perm() == 0o600 {
		t.Errorf("a refused Chmod applied its 0600 target mode on a session the gate refuses")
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
	if !st.ModTime().Equal(seedMod) {
		t.Errorf("a refused Chtimes moved mtime from %v to %v, want the seed mtime kept", seedMod, st.ModTime())
	}
	if st.ModTime().Equal(stamp) {
		t.Errorf("a refused Chtimes applied its target mtime %v on a session the gate refuses", stamp)
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Errorf("openTransfers = %d, refused metadata writes must take no slot", got)
	}
}

// TestSFTPFilecmdAuditedOpsAllRefused covers review Y12 item 3: Remove was
// the only audited FileCmd with a delivery-layer refusal case. Every other
// audited method (Rmdir / Rename / PosixRename / Symlink / Link, plus the
// truncate Setstat below) must ride the same gate refusal.
func TestSFTPFilecmdAuditedOpsAllRefused(t *testing.T) {
	type run struct {
		name  string
		seed  func(t *testing.T, dir string) (req *sftp.Request, watch string)
		check func(t *testing.T, dir, watch string)
	}
	cases := []run{
		{
			name: "Rmdir",
			seed: func(t *testing.T, dir string) (*sftp.Request, string) {
				sub := filepath.Join(dir, "sub")
				if err := os.Mkdir(sub, 0o755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.WriteFile(filepath.Join(sub, "in.bin"), []byte("x"), 0o644); err != nil {
					t.Fatalf("seed inner: %v", err)
				}
				return &sftp.Request{Method: "Rmdir", Filepath: realPath(sub)}, sub
			},
			check: func(t *testing.T, dir, watch string) {
				if entries, err := os.ReadDir(watch); err != nil || len(entries) != 1 {
					t.Errorf("Rmdir disturbed the directory: %v, %v", entries, err)
				}
			},
		},
		{
			name: "Rename",
			seed: func(t *testing.T, dir string) (*sftp.Request, string) {
				src := filepath.Join(dir, "src.bin")
				dst := filepath.Join(dir, "dst.bin")
				if err := os.WriteFile(src, []byte("keep"), 0o644); err != nil {
					t.Fatalf("seed src: %v", err)
				}
				return &sftp.Request{Method: "Rename", Filepath: realPath(src), Target: realPath(dst)}, src
			},
			check: func(t *testing.T, dir, watch string) {
				if data, err := os.ReadFile(watch); err != nil || string(data) != "keep" {
					t.Errorf("Rename moved the source: %q, %v", data, err)
				}
				if _, err := os.Stat(filepath.Join(dir, "dst.bin")); !os.IsNotExist(err) {
					t.Errorf("Rename created the destination on a refused session (stat err %v)", err)
				}
			},
		},
		{
			name: "PosixRename",
			seed: func(t *testing.T, dir string) (*sftp.Request, string) {
				src := filepath.Join(dir, "psrc.bin")
				dst := filepath.Join(dir, "pdst.bin")
				if err := os.WriteFile(src, []byte("keep"), 0o644); err != nil {
					t.Fatalf("seed src: %v", err)
				}
				return &sftp.Request{Method: "PosixRename", Filepath: realPath(src), Target: realPath(dst)}, src
			},
			check: func(t *testing.T, dir, watch string) {
				if data, err := os.ReadFile(watch); err != nil || string(data) != "keep" {
					t.Errorf("PosixRename moved the source: %q, %v", data, err)
				}
				if _, err := os.Stat(filepath.Join(dir, "pdst.bin")); !os.IsNotExist(err) {
					t.Errorf("PosixRename created the destination on a refused session (stat err %v)", err)
				}
			},
		},
		{
			name: "Symlink",
			seed: func(t *testing.T, dir string) (*sftp.Request, string) {
				target := filepath.Join(dir, "t.bin")
				link := filepath.Join(dir, "l.bin")
				if err := os.WriteFile(target, []byte("t"), 0o644); err != nil {
					t.Fatalf("seed target: %v", err)
				}
				// localFileSystem maps Filepath=目标, Target=新链接 for Symlink
				// (same as fileCmdAuditPaths).
				return &sftp.Request{Method: "Symlink", Filepath: realPath(target), Target: realPath(link)}, link
			},
			check: func(t *testing.T, dir, watch string) {
				if _, err := os.Lstat(watch); !os.IsNotExist(err) {
					t.Errorf("Symlink created the link on a refused session (lstat err %v)", err)
				}
			},
		},
		{
			name: "Link",
			seed: func(t *testing.T, dir string) (*sftp.Request, string) {
				existing := filepath.Join(dir, "h.bin")
				hard := filepath.Join(dir, "h2.bin")
				if err := os.WriteFile(existing, []byte("h"), 0o644); err != nil {
					t.Fatalf("seed existing: %v", err)
				}
				return &sftp.Request{Method: "Link", Filepath: realPath(existing), Target: realPath(hard)}, hard
			},
			check: func(t *testing.T, dir, watch string) {
				if _, err := os.Lstat(watch); !os.IsNotExist(err) {
					t.Errorf("Link created the hard link on a refused session (lstat err %v)", err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, gate, fc := negotiationDeniedFixture(t)
			dir := t.TempDir()
			req, watch := tc.seed(t, dir)
			cmder := &auditedFileCmder{ctx: context.Background(), audit: gate, fs: localFileSystem{}}
			err := cmder.Filecmd(req)
			assertDeniedError(t, err, errFileCmdAuditUnavailable, "Filecmd("+tc.name+")")
			tc.check(t, dir, watch)
			if got := gate.openTransfers.Load(); got != 0 {
				t.Errorf("openTransfers = %d, a refused %s must take no slot", got, tc.name)
			}
			if frames := fc.snapshot(); len(frames) != 0 {
				t.Errorf("a refused %s wrote %d frames to the wire, want none", tc.name, len(frames))
			}
		})
	}
}

// y10RigWire runs the refused SFTP subsystem behind a real sftp client over a
// pipe, so requests carry the wire pflags / attr flags the handlers act on
// (bare Request structs cannot set them from outside pkg/sftp).
func y10RigWire(t *testing.T) (*sftp.Client, *auditGate, *fakeFC) {
	t.Helper()
	_, gate, fc := negotiationDeniedFixture(t)
	serverSide, clientSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = SFTPSubsystem(ctx, &pipeChannel{Conn: serverSide, stderr: discardReadWriter{}}, gate)
	}()
	client, err := sftp.NewClientPipe(clientSide, clientSide)
	if err != nil {
		t.Fatalf("sftp client pipe: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client, gate, fc
}

// TestSFTPWireOpenAndTruncateRefused covers review Y12 items 1 and 3: the
// OpenFile delivery entry (both the read-write "rw" shape and the
// create/truncate "push" shape) and the audited truncate Setstat must refuse
// on a denied session before touching the file.
func TestSFTPWireOpenAndTruncateRefused(t *testing.T) {
	t.Run("OpenFileReadWrite", func(t *testing.T) {
		client, gate, _ := y10RigWire(t)
		dir := t.TempDir()
		target := filepath.Join(dir, "rw.bin")
		if err := os.WriteFile(target, []byte("content"), 0o644); err != nil {
			t.Fatalf("seed: %v", err)
		}
		f, err := client.OpenFile(realPath(target), os.O_RDWR)
		if err == nil {
			f.Close()
			t.Fatal("O_RDWR OpenFile on a refused session = nil, want the negotiation refusal")
		}
		if !strings.Contains(err.Error(), "未声明") {
			t.Errorf("O_RDWR refusal %q must say the capability was not declared", err)
		}
		if data, readErr := os.ReadFile(target); readErr != nil || string(data) != "content" {
			t.Errorf("the refused rw open disturbed the file: %q, %v", data, readErr)
		}
		if got := gate.openTransfers.Load(); got != 0 {
			t.Errorf("openTransfers = %d, want 0", got)
		}
	})
	t.Run("OpenFileCreateTrunc", func(t *testing.T) {
		client, gate, _ := y10RigWire(t)
		dir := t.TempDir()
		target := filepath.Join(dir, "new.bin")
		f, err := client.OpenFile(realPath(target), os.O_CREATE|os.O_TRUNC|os.O_WRONLY)
		if err == nil {
			f.Close()
			t.Fatal("create/truncate OpenFile on a refused session = nil, want the negotiation refusal")
		}
		if !strings.Contains(err.Error(), "未声明") {
			t.Errorf("push-open refusal %q must say the capability was not declared", err)
		}
		if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
			t.Errorf("the refused push-open created the target (stat err %v)", statErr)
		}
		if got := gate.openTransfers.Load(); got != 0 {
			t.Errorf("openTransfers = %d, want 0", got)
		}
	})
	t.Run("Truncate", func(t *testing.T) {
		client, gate, _ := y10RigWire(t)
		dir := t.TempDir()
		target := filepath.Join(dir, "trunc.bin")
		if err := os.WriteFile(target, []byte("1234567890"), 0o644); err != nil {
			t.Fatalf("seed: %v", err)
		}
		if err := client.Truncate(realPath(target), 3); err == nil {
			t.Fatal("Truncate on a refused session = nil, want the negotiation refusal")
		} else if !strings.Contains(err.Error(), "未声明") {
			t.Errorf("truncate refusal %q must say the capability was not declared", err)
		}
		if st, statErr := os.Stat(target); statErr != nil || st.Size() != 10 {
			t.Errorf("the refused truncate changed the size: %v, %v", st, statErr)
		}
		if got := gate.openTransfers.Load(); got != 0 {
			t.Errorf("openTransfers = %d, want 0", got)
		}
	})
}

// TestSFTPOptInFlagOpensTheDeliveryLayer covers review Y12 item 2: the
// --allow-legacy-file-audit escape was only proven at the gate entries. The
// failure this pins is the split where the handshake note says 放行 while the
// SFTP layer still refuses: against a relay that routes file frames by kind
// but never advertised them, the opted-in session must push through
// transferHandler.begin all the way to a wire-recorded start and a settled
// result.
func TestSFTPOptInFlagOpensTheDeliveryLayer(t *testing.T) {
	conn, rel, gate := capConnFlag(t, relayDoubleOpts{sendCapsField: false, kindAcks: true}, 2*time.Second, true)
	if conn.SupportsFileAudit() {
		t.Fatal("the opt-in must not rewrite what the handshake observed")
	}
	if !conn.fileFamilyAllowed() {
		t.Fatal("the opted-in session must let the file family through")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "opted.bin")
	h := &transferHandler{ctx: context.Background(), sessionCtx: context.Background(), audit: gate, fs: localFileSystem{}}
	wr, err := (&filePutHandler{h}).Filewrite(&sftp.Request{
		Method: "Put", Filepath: realPath(target), Flags: xfxWrite | xfxCreat | xfxTrunc,
	})
	if err != nil {
		t.Fatalf("Filewrite on the opted-in session = %v, want the file family admitted at the delivery layer", err)
	}
	tr, ok := wr.(*fileTransfer)
	if !ok {
		t.Fatalf("Filewrite returned %T, want *fileTransfer", wr)
	}
	if !waitForFileStart(t, rel, tr.id, 2*time.Second) {
		t.Fatal("the opted-in push never put its file start on the wire")
	}
	if _, err := tr.WriteAt([]byte("payload"), 0); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if data, readErr := os.ReadFile(target); readErr != nil || string(data) != "payload" {
		t.Errorf("the opted-in push did not land the bytes: %q, %v", data, readErr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := gate.openTransfers.Load(); got == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Errorf("openTransfers = %d after Close, want the slot settled", got)
	}
	var starts, results int
	for _, rec := range rel.auditFrames() {
		if rec.Kind == "file" && rec.ID == tr.id {
			switch rec.Phase {
			case "start":
				starts++
			case "result":
				results++
			}
		}
	}
	if starts != 1 || results != 1 {
		t.Errorf("wire file records for the opted-in push = %d starts / %d results, want 1/1", starts, results)
	}
}
