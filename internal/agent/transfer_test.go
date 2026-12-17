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
		{"UNC share", `\\srv\share`, "//"},
		{"UNC share trailing", `\\srv\share\`, "//"},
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

func TestRemoteParentDirMatchesPathDirOnPOSIX(t *testing.T) {
	for _, remote := range []string{
		"", ".", "file", "/", "/file", "/srv/file", "/srv/a/b", "/srv/a/b/",
		"/C:/a/b", "/C:/a/b/file", "/C:/a/b/", "/C:/a\\b/file",
		"/tmp/a\\b/file", "/tmp/a\\", "relative/a\\b/file", "C:file", "1:/file",
	} {
		if got, want := remoteParentDir(remote), path.Dir(remote); got != want {
			t.Errorf("remoteParentDir(%q) = %q, want path.Dir %q", remote, got, want)
		}
	}
}

func TestPushSFTPRequestPaths(t *testing.T) {
	cases := []struct {
		name, remote, target, root string
		mkdirs                     []string
	}{
		{"native drive", `C:\a\b\file`, "/C:/a/b/file", "/C:", []string{"/C:/a", "/C:/a/b"}},
		{"slash drive", "C:/a/b/file", "/C:/a/b/file", "/C:", []string{"/C:/a", "/C:/a/b"}},
		{"new top level", `C:\newtop\a\b\file`, "/C:/newtop/a/b/file", "/C:", []string{"/C:/newtop", "/C:/newtop/a", "/C:/newtop/a/b"}},
		{"drive root file", `C:\file`, "/C:/file", "/C:", nil},
		{"canonical drive", "/C:/a/b/file", "/C:/a/b/file", "/C:", []string{"/C:/a", "/C:/a/b"}},
		{"UNC share file", `\\srv\share\file.txt`, "//srv/share/file.txt", "//srv/share", nil},
		{"UNC nested", `\\srv\share\dir\file.txt`, "//srv/share/dir/file.txt", "//srv/share", []string{"//srv/share/dir"}},
		{"UNC slash nested", "//srv/share/dir/file.txt", "//srv/share/dir/file.txt", "//srv/share", []string{"//srv/share/dir"}},
		{"POSIX", "/srv/a/b/file", "/srv/a/b/file", "/", []string{"/srv", "/srv/a", "/srv/a/b"}},
		{"POSIX backslash", `/tmp/a\b/file`, `/tmp/a\b/file`, "/", []string{"/tmp", `/tmp/a\b`}},
		{"POSIX backslash ending", `/tmp/a\`, `/tmp/a\`, "/", []string{"/tmp"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.root == "/" && strings.Contains(tc.remote, `\`) && runtime.GOOS == "windows" {
				t.Skip("Windows RequestServer cannot represent a POSIX filename containing a backslash")
			}
			client, fs, wire := newTransferTestClient(t, tc.root)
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

func TestPushMkdirFailureSurfaces(t *testing.T) {
	client, fs, wire := newTransferTestClient(t, "/C:")
	fs.failMkdir = "/C:/a/b"
	err := Push(client, transferTestSource(t), `C:\a\b\file`)
	if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "create remote directory /C:/a/b") {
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
			if err == nil || !strings.Contains(err.Error(), "names a directory") {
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

func newTransferTestClient(t *testing.T, root string) (*sftp.Client, *transferMemoryFS, *transferWire) {
	t.Helper()
	serverSide, clientSide := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = serverSide.SetDeadline(deadline)
	_ = clientSide.SetDeadline(deadline)
	wire := &transferWire{Conn: serverSide}
	fs := &transferMemoryFS{root: root, dirs: map[string]bool{"/": true, root: true}, files: make(map[string]*transferMemoryFile)}
	server := sftp.NewRequestServer(wire, sftp.Handlers{FileCmd: fs, FilePut: fs, FileList: fs})
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	t.Cleanup(func() {
		_ = clientSide.Close()
		_ = server.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				t.Errorf("SFTP server: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("SFTP server did not stop")
		}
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
				w.requests = append(w.requests, transferRequest{packet[0], string(packet[9 : 9+length])})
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

// A macOS RequestServer does not perform Windows filepath.Clean/ToSlash.
// Model a Windows target only for drive/UNC test cases; POSIX names stay raw.
func (f *transferMemoryFS) key(p string) string {
	if f.root == "/" {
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
	if !f.dirs[memoryParent(p)] {
		return os.ErrNotExist
	}
	f.dirs[p] = true
	return nil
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
