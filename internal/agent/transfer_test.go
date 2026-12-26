package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

func TestRemoteParentDir(t *testing.T) {
	cases := []struct{ name, remote, want string }{
		{"sftp drive", "/C:/a/b/file", "/C:/a/b"},
		{"native drive", `C:\a\b\file`, "/C:/a/b"},
		{"slash drive", "C:/a/b/file", "/C:/a/b"},
		{"lowercase drive", `d:\a\b\file`, "/d:/a/b"},
		{"new top level", `C:\newtop\a\b\file`, "/C:/newtop/a/b"},
		{"native UNC", `\\srv\share\file.txt`, "//srv/share"},
		{"slash UNC", "//srv/share/file.txt", "//srv/share"},
		{"nested UNC", `\\srv\share\dir\file.txt`, "//srv/share/dir"},
		// A two-segment "//a/b" is the share root on Windows but a plain
		// directory on POSIX; the parent is //a either way (MkdirAll Stats
		// first, so an existing share is a no-op).
		{"UNC share", `\\srv\share`, "//srv"},
		{"UNC share trailing", `\\srv\share\`, "//srv"},
		{"slash UNC share", "//srv/share", "//srv"},
		{"POSIX two-segment double slash", "//a/b", "//a"},
		{"POSIX bare double slash", "//a", "//"},
		// A "//"-prefixed POSIX path keeps backslashes as filename bytes and
		// keeps the "//" in the result, matching the POSIX reading used for
		// every other "//"-prefixed input.
		{"POSIX double slash backslash", `//tmp/a\b/file`, `//tmp/a\b`},
		// A trailing backslash after "//" is a filename byte on POSIX, so
		// the parent is the directory above the name, not a share segment.
		{"POSIX double slash trailing backslash", `//tmp/a\`, "//tmp"},
		// On Windows the share is the volume root: ".." there is absorbed,
		// so \\srv\share\..\x\file is \\srv\share\x\file and its parent is
		// //srv/share/x; dot-dot after a real segment resolves normally.
		{"native UNC dotdot escape", `\\srv\share\..\x\file`, "//srv/share/x"},
		{"native UNC dotdot to share root", `\\srv\share\..\file`, "//srv/share"},
		{"native UNC dotdot absorbed", `\\srv\share\a\..\..\b\file`, "//srv/share/b"},
		{"native UNC inside share", `\\srv\share\a\..\b\file`, "//srv/share/b"},
		// A slash-written "//server/share" is not a native UNC prefix: POSIX
		// semantics apply and path.Clean resolves dot-dot across the middle
		// separators.
		{"slash UNC share with dotdot", "//srv/share/../x/file", "//srv/x"},
		{"slash UNC share dotdot to share", "//srv/share/a/../../b/file", "//srv/b"},
		{"POSIX", "/srv/file", "/srv"},
		{"bare name", "file", "."},
		{"drive relative", "C:file", "."},
		{"bare drive", "C:", "/"},
		{"drive root", `C:\`, "/"},
		{"slash drive root", "C:/", "/"},
		{"drive root file", `C:\file`, "/"},
		{"slash drive root file", "C:/file", "/"},
		{"POSIX backslash", `/tmp/a\b/file`, `/tmp/a\b`},
		{"POSIX backslash ending", `/tmp/a\`, "/tmp"},
		{"native trailing separator", `C:\a\b\`, "/C:/a"},
		{"UNC trailing separator", `\\srv\share\dir\`, "//srv/share"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := remoteParentDir(tc.remote); got != tc.want {
				t.Fatalf("remoteParentDir(%q) = %q, want %q", tc.remote, got, tc.want)
			}
		})
	}
}

// TestRemoteParentDirMatchesPathDirOnPOSIX pins that, for paths without a
// Windows drive or native UNC prefix, the result is path.Dir's modulo the
// preserved "//" prefix: on a POSIX host the two spell the same path.
func TestRemoteParentDirMatchesPathDirOnPOSIX(t *testing.T) {
	cases := []string{
		"", ".", "file", "/", "/file", "/srv/file", "/srv/a/b", "/srv/a/b/",
		"/C:/a/b", "/C:/a/b/file", "/C:/a/b/", "/C:/a\\b/file",
		"/tmp/a\\b/file", "/tmp/a\\", "relative/a\\b/file", "C:file", "1:/file",
		"//a", "//a/b", "//a/b/c", "//var/newdir/file",
		`//tmp/a\b/file`, `//tmp/a\`, "//a/../b", "//a/b/../../c", "//srv/share/../x/file",
		"//a//b", "//.",
		// Trailing separators are handled by remoteTargetIsDir before this
		// helper runs, so a trailing "/" is out of scope for the parity pin.
	}
	for _, remote := range cases {
		got, want := remoteParentDir(remote), path.Dir(remote)
		// "//" collapses to "/" in path.Dir but is preserved by design; the
		// paths are equivalent on a POSIX host.
		if got != want && got != "//"+strings.TrimPrefix(want, "/") {
			t.Errorf("remoteParentDir(%q) = %q, want path.Dir %q (or its // form)", remote, got, want)
		}
	}
}

func TestPushSFTPRequestPaths(t *testing.T) {
	cases := []struct {
		name, remote, target, root string
		seed                       []string
		mkdirs                     []string
	}{
		{"native drive", `C:\a\b\file`, "/C:/a/b/file", "/C:", nil, []string{"/C:/a", "/C:/a/b"}},
		{"slash drive", "C:/a/b/file", "/C:/a/b/file", "/C:", nil, []string{"/C:/a", "/C:/a/b"}},
		{"new top level", `C:\newtop\a\b\file`, "/C:/newtop/a/b/file", "/C:", nil, []string{"/C:/newtop", "/C:/newtop/a", "/C:/newtop/a/b"}},
		{"drive root file", `C:\file`, "/C:/file", "/C:", nil, nil},
		{"canonical drive", "/C:/a/b/file", "/C:/a/b/file", "/C:", nil, []string{"/C:/a", "/C:/a/b"}},
		{"UNC share file", `\\srv\share\file.txt`, "//srv/share/file.txt", "//srv/share", nil, nil},
		{"UNC nested", `\\srv\share\dir\file.txt`, "//srv/share/dir/file.txt", "//srv/share", nil, []string{"//srv/share/dir"}},
		{"UNC slash nested", "//srv/share/dir/file.txt", "//srv/share/dir/file.txt", "//srv/share", nil, []string{"//srv/share/dir"}},
		// A POSIX remote that happens to start with "//" is not a UNC share
		// root: its parent must be created, as path.Dir did before the fix.
		{"POSIX double slash", "//var/newdir/file", "/var/newdir/file", "/", []string{"/var"}, []string{"//var/newdir"}},
		{"POSIX double slash nested", "//var/newdir/sub/file", "/var/newdir/sub/file", "/", []string{"/var"}, []string{"//var/newdir", "//var/newdir/sub"}},
		// Two-segment "//a/b": parent //a is created like path.Dir("/a") did;
		// bare "//a" has the root as parent and sends no Mkdir.
		{"POSIX two-segment double slash", "//a/b", "/a/b", "/", nil, []string{"//a"}},
		{"POSIX bare double slash", "//a", "/a", "/", nil, nil},
		// A backslash inside a "//" POSIX path is a filename byte, not a
		// separator: the parent is //tmp/a\b, never //tmp/a or //tmp/a/b.
		{"POSIX double slash backslash", `//tmp/a\b/file`, `/tmp/a\b/file`, "/", nil, []string{"//tmp", `//tmp/a\b`}},
		// A trailing backslash after "//" is also a filename byte: the push
		// proceeds to //tmp/a\ and Mkdir only creates //tmp.
		{"POSIX double slash trailing backslash", `//tmp/a\`, `/tmp/a\`, "/", nil, []string{"//tmp"}},
		{"POSIX", "/srv/a/b/file", "/srv/a/b/file", "/", nil, []string{"/srv", "/srv/a", "/srv/a/b"}},
		{"POSIX backslash", `/tmp/a\b/file`, `/tmp/a\b/file`, "/", nil, []string{"/tmp", `/tmp/a\b`}},
		{"POSIX backslash ending", `/tmp/a\`, `/tmp/a\`, "/", nil, []string{"/tmp"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.root == "/" && strings.Contains(tc.remote, `\`) && runtime.GOOS == "windows" {
				t.Skip("Windows RequestServer cannot represent a POSIX filename containing a backslash")
			}
			client, fs, wire := newTransferTestClient(t, tc.root, tc.seed...)
			local := transferTestSource(t)
			if err := Push(client, local, tc.remote); err != nil {
				t.Fatalf("Push: %v; wire requests: %v", err, wire.snapshot())
			}
			var mkdirs, opens []string
			for _, r := range wire.snapshot() {
				switch r.kind {
				case 14:
					mkdirs = append(mkdirs, r.path)
				case 3:
					opens = append(opens, r.path)
				}
				if strings.HasPrefix(tc.root, "/C:") && (r.path == "C:" || r.path == "C" || strings.HasPrefix(r.path, "C:/")) && r.kind != 3 && r.path != tc.remote {
					t.Errorf("bare/relative volume reached MkdirAll: %+v", r)
				}
			}
			if !reflect.DeepEqual(mkdirs, tc.mkdirs) {
				t.Errorf("raw Mkdir requests = %q, want %q", mkdirs, tc.mkdirs)
			}
			if !reflect.DeepEqual(opens, []string{tc.remote}) {
				t.Errorf("raw Create requests = %q, want [%q]", opens, tc.remote)
			}
			if got := fs.contents(tc.target); !bytes.Equal(got, []byte("payload\n")) {
				t.Errorf("uploaded content at %q = %q, want payload", tc.target, got)
			}
		})
	}
}

// An existing UNC share root is not skipped by name any more; MkdirAll Stats
// it and returns, so a push to a file directly on the share sends no Mkdir.
// TestPushOpensWriteOnly pins which host path an agent push takes: SSH_FXP_OPEN
// must ask for WRITE|CREAT|TRUNC without READ. The write-only open is served by
// the host's Filewrite handler, whose audit reconciles the resulting file size;
// Client.Create opens read-write, and a read-write handle has no size reference
// at all, so a push that stops early would be audited as completed.
func TestPushOpensWriteOnly(t *testing.T) {
	client, _, wire := newTransferTestClient(t, "/")
	local := transferTestSource(t)
	if err := Push(client, local, "/upload.bin"); err != nil {
		t.Fatalf("Push: %v", err)
	}
	const (
		fRead  = 0x1
		fWrite = 0x2
		fCreat = 0x8
		fTrunc = 0x10
	)
	var flags []uint32
	for _, r := range wire.snapshot() {
		if r.kind == 3 {
			flags = append(flags, r.pflags)
		}
	}
	if len(flags) != 1 {
		t.Fatalf("open requests = %#x, want exactly one", flags)
	}
	if flags[0]&fRead != 0 || flags[0]&fWrite == 0 || flags[0]&fCreat == 0 || flags[0]&fTrunc == 0 {
		t.Fatalf("push open pflags = %#x, want WRITE|CREAT|TRUNC without READ", flags[0])
	}
}

func TestPushExistingUNCRootNeedsNoMkdir(t *testing.T) {
	client, fs, wire := newTransferTestClient(t, "//srv/share")
	if err := Push(client, transferTestSource(t), `\\srv\share\file.txt`); err != nil {
		t.Fatalf("Push: %v; wire requests: %v", err, wire.snapshot())
	}
	var mkdirs []string
	for _, r := range wire.snapshot() {
		if r.kind == 14 {
			mkdirs = append(mkdirs, r.path)
		}
	}
	if len(mkdirs) != 0 {
		t.Fatalf("Mkdir requests = %q, want none for an existing share root", mkdirs)
	}
	if got := fs.contents("//srv/share/file.txt"); !bytes.Equal(got, []byte("payload\n")) {
		t.Fatalf("uploaded content = %q, want payload", got)
	}
}

// A bare share root as the push target is a directory on the host; the
// Stat-based overwrite guard refuses it before MkdirAll sees "//srv".
func TestPushUNCShareRootTargetRefusedBeforeMkdir(t *testing.T) {
	client, _, wire := newTransferTestClient(t, "//srv/share")
	err := Push(client, transferTestSource(t), `\\srv\share`)
	if !errors.Is(err, ErrTargetExists) {
		t.Fatalf("Push error = %v, want ErrTargetExists", err)
	}
	for _, r := range wire.snapshot() {
		if r.kind == 14 || r.kind == 3 {
			t.Fatalf("Mkdir/Create sent for a share-root target: %+v", r)
		}
	}

	// With Force the Stat guard is skipped and MkdirAll("//srv") runs; the
	// fixture refuses to create a UNC server name, so the push fails clearly
	// instead of creating a directory.
	client2, _, wire2 := newTransferTestClient(t, "//srv/share")
	err = PushWithOptions(client2, transferTestSource(t), `\\srv\share`, TransferOptions{Force: true})
	if err == nil || !strings.Contains(err.Error(), "创建远端目录 //srv") {
		t.Fatalf("forced Push error = %v, want MkdirAll failure naming //srv", err)
	}
	for _, r := range wire2.snapshot() {
		if r.kind == 3 {
			t.Fatalf("Create sent for a share-root target: %+v", r)
		}
	}
}

// A native UNC path with dot-dot must create inside the share: the Mkdir goes
// to //srv/share/x, never to //srv/x which would climb over the share root.
// The in-process fixture's RequestServer runs on the test host, whose path
// cleaning resolves the backslash form differently from a Windows host, so the
// push itself may fail after Mkdir; the wire requests are what this pins.
func TestPushNativeUNCDotDotStaysInShare(t *testing.T) {
	client, _, wire := newTransferTestClient(t, "//srv/share")
	_ = Push(client, transferTestSource(t), `\\srv\share\..\x\file`)
	var mkdirs []string
	for _, r := range wire.snapshot() {
		if r.kind == 14 {
			mkdirs = append(mkdirs, r.path)
		}
	}
	if want := []string{"//srv/share/x"}; !reflect.DeepEqual(mkdirs, want) {
		t.Fatalf("raw Mkdir requests = %q, want %q", mkdirs, want)
	}
}

// A missing share root is a clear failure: MkdirAll cannot create the server
// or share, and the push must stop there rather than create anything or loop.
func TestPushMissingUNCRootFailsClearly(t *testing.T) {
	client, fs, wire := newTransferTestClient(t, "//")
	if err := Push(client, transferTestSource(t), `\\srv\share\file.txt`); err == nil ||
		!strings.Contains(err.Error(), "创建远端目录 //srv/share") {
		t.Fatalf("Push error = %v, want a failure naming //srv/share", err)
	}
	requests := wire.snapshot()
	if len(requests) > 64 {
		t.Fatalf("%d requests for a missing share root, want a bounded failure", len(requests))
	}
	for _, r := range requests {
		if r.kind == 3 {
			t.Fatalf("Create reached server for a missing share root: %+v", r)
		}
	}
	if fs.createdAny() {
		t.Fatal("a directory was created for a missing share root")
	}
}

func TestPushMkdirFailureSurfaces(t *testing.T) {
	client, fs, wire := newTransferTestClient(t, "/C:")
	fs.failMkdir = "/C:/a/b"
	err := Push(client, transferTestSource(t), `C:\a\b\file`)
	if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "创建远端目录 /C:/a/b") {
		t.Fatalf("Push error = %v, want MkdirAll permission failure", err)
	}
	for _, r := range wire.snapshot() {
		if r.kind == 3 {
			t.Fatalf("Create reached server after MkdirAll failed: %+v", r)
		}
	}
}

func TestPushRejectsTrailingSeparator(t *testing.T) {
	for _, remote := range []string{`C:\a\b\`, "C:/a/b/", `\\srv\share\dir\`, "//srv/share/dir/", "/srv/dir/"} {
		t.Run(remote, func(t *testing.T) {
			client, _, wire := newTransferTestClient(t, "/C:")
			err := Push(client, transferTestSource(t), remote)
			if err == nil || !strings.Contains(err.Error(), "是目录") {
				t.Fatalf("Push error = %v, want directory-path refusal", err)
			}
			if got := wire.snapshot(); len(got) != 0 {
				t.Fatalf("requests sent before refusal: %v", got)
			}
		})
	}
}

func transferTestSource(t *testing.T) string {
	t.Helper()
	local := filepath.Join(t.TempDir(), "src.txt")
	if err := os.WriteFile(local, []byte("payload\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return local
}

func newTransferTestClient(t *testing.T, root string, seed ...string) (*sftp.Client, *transferMemoryFS, *transferWire) {
	t.Helper()
	serverSide, clientSide := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = serverSide.SetDeadline(deadline)
	_ = clientSide.SetDeadline(deadline)
	wire := &transferWire{Conn: serverSide}
	dirs := map[string]bool{"/": true, root: true}
	for _, dir := range seed {
		dirs[dir] = true
	}
	fs := &transferMemoryFS{root: root, dirs: dirs, files: make(map[string]*transferMemoryFile)}
	// FileGet is registered so a read-open is answered by the handlers. Without
	// it RequestServer panics in (*Request).open instead of reporting an error,
	// and a pull test cannot cover the pull at all.
	server := sftp.NewRequestServer(wire, sftp.Handlers{FileCmd: fs, FilePut: fs, FileList: fs, FileGet: fs})
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	t.Cleanup(func() {
		// t.Cleanup runs LIFO, so the client.Close() registered below has
		// already closed the client end of the pipe. Closing only that end
		// lets Serve observe io.EOF (remote close) and exit; wait for it
		// BEFORE closing the server end. Closing both ends back-to-back
		// leaves Serve's next Read racing between the local-close result
		// (io.ErrClosedPipe, which net.Pipe checks first) and the
		// remote-close result (io.EOF), and the local close winning was the
		// intermittent CI failure "SFTP server: ... io: read/write on
		// closed pipe". With this order the server end is only closed after
		// Serve has returned, so there is no shut-down error to tolerate
		// away here and real Serve errors still fail the test.
		_ = clientSide.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				t.Errorf("SFTP server: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("SFTP server did not stop")
		}
		_ = server.Close()
	})
	client, err := sftp.NewClientPipe(clientSide, clientSide)
	if err != nil {
		t.Fatalf("SFTP handshake: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, fs, wire
}

type transferRequest struct {
	kind byte
	path string
	// pflags is the SSH_FXP_OPEN flag word (kind 3); zero for other requests.
	pflags uint32
}

// RequestServer cleans paths according to its OS before invoking handlers.
// Capture the original client packets so a POSIX test server cannot mask a
// relative drive path or collapse a valid UNC prefix.
type transferWire struct {
	net.Conn
	mu       sync.Mutex
	pending  []byte
	requests []transferRequest
}

func (w *transferWire) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pending = append(w.pending, p[:n]...)
	for len(w.pending) >= 4 {
		size := int(binary.BigEndian.Uint32(w.pending[:4]))
		if len(w.pending) < 4+size {
			break
		}
		packet := w.pending[4 : 4+size]
		if len(packet) >= 9 && (packet[0] == 3 || packet[0] == 7 || packet[0] == 14 || packet[0] == 17) {
			length := int(binary.BigEndian.Uint32(packet[5:9]))
			if length <= len(packet)-9 {
				var pflags uint32
				if packet[0] == 3 && len(packet) >= 9+length+4 {
					pflags = binary.BigEndian.Uint32(packet[9+length : 13+length])
				}
				w.requests = append(w.requests, transferRequest{packet[0], string(packet[9 : 9+length]), pflags})
			}
		}
		w.pending = w.pending[4+size:]
	}
	return n, err
}

func (w *transferWire) snapshot() []transferRequest {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]transferRequest(nil), w.requests...)
}

type transferMemoryFS struct {
	mu        sync.Mutex
	root      string
	dirs      map[string]bool
	files     map[string]*transferMemoryFile
	failMkdir string
}

// A POSIX RequestServer treats "//x" as "/x"; keep that equivalence so a
// seeded "/var" also answers a Stat for "//var", as a real POSIX host would.
func (f *transferMemoryFS) key(p string) string {
	if f.root == "/" {
		if strings.HasPrefix(p, "//") {
			return "/" + strings.TrimLeft(p, "/")
		}
		return p
	}
	p = path.Clean("/" + strings.TrimLeft(strings.ReplaceAll(p, `\`, "/"), "/"))
	if strings.HasPrefix(f.root, "//") && p != "/" {
		return "/" + p
	}
	return p
}

func memoryParent(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "/"
}

func (f *transferMemoryFS) Filecmd(r *sftp.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != "Mkdir" {
		return sftp.ErrSSHFxOpUnsupported
	}
	p := f.key(r.Filepath)
	if p == f.failMkdir {
		return sftp.ErrSSHFxPermissionDenied
	}
	if f.dirs[p] {
		return os.ErrExist
	}
	if f.uncName(p) {
		// The host maps //server and //server/share to \\server and
		// \\server\share, which os.Mkdir cannot create.
		return os.ErrNotExist
	}
	if !f.dirs[memoryParent(p)] {
		return os.ErrNotExist
	}
	f.dirs[p] = true
	return nil
}

// uncName reports whether p names a UNC server or share, which only exist if
// they were seeded (that is, the remote share is actually mounted).
func (f *transferMemoryFS) uncName(p string) bool {
	if !strings.HasPrefix(f.root, "//") || !strings.HasPrefix(p, "//") {
		return false
	}
	return strings.Count(strings.TrimPrefix(p, "//"), "/") <= 1
}

func (f *transferMemoryFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.key(r.Filepath)
	if f.dirs[p] {
		return transferInfo{true}, nil
	}
	if _, ok := f.files[p]; ok {
		return transferInfo{false}, nil
	}
	return nil, os.ErrNotExist
}

func (f *transferMemoryFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.key(r.Filepath)
	if f.dirs[p] {
		return nil, os.ErrInvalid
	}
	if !f.dirs[memoryParent(p)] {
		return nil, os.ErrNotExist
	}
	file := &transferMemoryFile{}
	f.files[p] = file
	return file, nil
}

// Fileread serves a read-open. An unknown path reports os.ErrNotExist, the way
// the host answers a pull of a file that is not there, so a test can tell "the
// transfer was attempted and failed" apart from "the transfer was refused".
func (f *transferMemoryFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.key(r.Filepath)
	if f.dirs[p] {
		return nil, os.ErrInvalid
	}
	file, ok := f.files[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	return file, nil
}

// seedFile places a file in the memory host directly. Seeding with a push would
// leave that push's requests on the wire, and a pull test reads the wire for
// requests that must not be there.
func (f *transferMemoryFS) seedFile(p string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := f.key(p)
	f.dirs[memoryParent(key)] = true
	f.files[key] = &transferMemoryFile{data: append([]byte(nil), data...)}
}

// createdAny reports whether any directory beyond the root and its seed was
// created by a Mkdir.
func (f *transferMemoryFS) createdAny() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for dir := range f.dirs {
		if dir != "/" && dir != f.root {
			return true
		}
	}
	return false
}

func (f *transferMemoryFS) contents(p string) []byte {
	f.mu.Lock()
	file := f.files[p]
	f.mu.Unlock()
	if file == nil {
		return nil
	}
	file.mu.Lock()
	defer file.mu.Unlock()
	return append([]byte(nil), file.data...)
}

type transferInfo struct{ dir bool }

func (i transferInfo) Name() string { return "entry" }
func (i transferInfo) Size() int64  { return 0 }
func (i transferInfo) Mode() os.FileMode {
	if i.dir {
		return os.ModeDir | 0o755
	}
	return 0o644
}
func (i transferInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (i transferInfo) IsDir() bool        { return i.dir }
func (i transferInfo) Sys() any           { return nil }
func (i transferInfo) ListAt(dst []os.FileInfo, off int64) (int, error) {
	if off != 0 || len(dst) == 0 {
		return 0, io.EOF
	}
	dst[0] = i
	return 1, io.EOF
}

type transferMemoryFile struct {
	mu   sync.Mutex
	data []byte
}

// ReadAt serves the pull side of the memory host: the file's bytes, and io.EOF
// once the offset runs past them.
func (f *transferMemoryFile) ReadAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if off < 0 || off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(p, f.data[int(off):])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *transferMemoryFile) WriteAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if off < 0 || off > 1<<20 || len(p) > (1<<20)-int(off) {
		return 0, os.ErrInvalid
	}
	end := int(off) + len(p)
	if end > len(f.data) {
		f.data = append(f.data, make([]byte, end-len(f.data))...)
	}
	return copy(f.data[int(off):end], p), nil
}
