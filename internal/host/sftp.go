package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// MaxHashedFileSize bounds the checksum work done when a transfer closes.
// Larger transfers are audited without a checksum so audit finalisation never
// stalls on a multi-gigabyte read.
const MaxHashedFileSize = 256 << 20

// errFileAuditUnavailable refuses a transfer when the audit start record
// cannot be made durable.
var errFileAuditUnavailable = errors.New("审计通道不可用，文件传输未开始")

// errFileAuditResult reports that the result record was not acknowledged.
var errFileAuditResult = errors.New("审计记录写入失败，文件传输结果未确认")

// SFTPSubsystem serves the sftp subsystem on one SSH channel. The agent's
// push (put) and pull (get) commands talk to this server; each file transfer
// is two-phase audited through the session audit gate. FileCmd and FileList
// requests (mkdir/rename/stat/list) are delegated without audit, a documented
// boundary.
func SFTPSubsystem(ctx context.Context, ch ssh.Channel, audit FileAuditor) error {
	fs := localFileSystem{}
	server := sftp.NewRequestServer(ch, sftp.Handlers{
		FileGet:  &fileGetHandler{ctx: ctx, audit: audit, fs: fs},
		FilePut:  &filePutHandler{ctx: ctx, audit: audit, fs: fs},
		FileCmd:  fs,
		FileList: fs,
	})
	defer server.Close()
	if err := server.Serve(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

type fileGetHandler struct {
	ctx   context.Context
	audit FileAuditor
	fs    localFileSystem
}

func (h *fileGetHandler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	return beginTransfer(h.ctx, h.audit, "pull", r, func() (io.WriterAt, io.ReaderAt, error) {
		f, err := h.fs.Fileread(r)
		return nil, f, err
	})
}

type filePutHandler struct {
	ctx   context.Context
	audit FileAuditor
	fs    localFileSystem
}

func (h *filePutHandler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return beginTransfer(h.ctx, h.audit, "push", r, func() (io.WriterAt, io.ReaderAt, error) {
		f, err := h.fs.Filewrite(r)
		return f, nil, err
	})
}

// beginTransfer audits the start record before the local file is opened, so
// no data moves until the record is durable. A failed open is still recorded
// as a failed transfer.
func beginTransfer(ctx context.Context, audit FileAuditor, dir string, r *sftp.Request, open func() (io.WriterAt, io.ReaderAt, error)) (*fileTransfer, error) {
	if audit == nil {
		return nil, errFileAuditUnavailable
	}
	id, ok := audit.BeginFile(ctx, dir, r.Filepath)
	if !ok {
		return nil, errFileAuditUnavailable
	}
	wr, rd, err := open()
	if err != nil {
		audit.FinishFile(ctx, id, dir, r.Filepath, 0, "", "", "failed")
		return nil, err
	}
	return newFileTransfer(ctx, audit, dir, r.Filepath, id, wr, rd), nil
}

// fileTransfer counts transferred bytes and finalises the audit record when
// the SFTP handle closes. A connection dropped mid-transfer is reported
// through TransferError and leaves the result to the relay's unknown marker.
type fileTransfer struct {
	ctx   context.Context
	audit FileAuditor
	dir   string
	path  string
	id    uint64

	wr io.WriterAt
	rd io.ReaderAt

	bytes       atomic.Int64
	interrupted atomic.Bool
	failed      atomic.Bool

	closeOnce sync.Once
	closeErr  error
}

func newFileTransfer(ctx context.Context, audit FileAuditor, dir, path string, id uint64, wr io.WriterAt, rd io.ReaderAt) *fileTransfer {
	return &fileTransfer{ctx: ctx, audit: audit, dir: dir, path: path, id: id, wr: wr, rd: rd}
}

func (t *fileTransfer) ReadAt(p []byte, off int64) (int, error) {
	n, err := t.rd.ReadAt(p, off)
	t.bytes.Add(int64(n))
	if err != nil && !errors.Is(err, io.EOF) {
		t.failed.Store(true)
	}
	return n, err
}

func (t *fileTransfer) WriteAt(p []byte, off int64) (int, error) {
	n, err := t.wr.WriteAt(p, off)
	t.bytes.Add(int64(n))
	if err != nil {
		t.failed.Store(true)
	}
	return n, err
}

// TransferError is called by the request server when the connection ends
// with the handle still open.
func (t *fileTransfer) TransferError(err error) {
	if err != nil {
		t.interrupted.Store(true)
	}
}

// Close finalises the transfer. The data file is closed first so the
// checksum sees the complete content.
func (t *fileTransfer) Close() error {
	t.closeOnce.Do(func() {
		t.closeErr = t.finish()
	})
	return t.closeErr
}

func (t *fileTransfer) finish() error {
	var closeErr error
	if c, ok := t.wr.(io.Closer); ok {
		closeErr = c.Close()
	}
	if c, ok := t.rd.(io.Closer); ok {
		if err := c.Close(); closeErr == nil {
			closeErr = err
		}
	}
	if t.interrupted.Load() {
		// The relay records the unfinished record as unknown when the
		// session closes; never fabricate a result for a dropped transfer.
		return nil
	}

	bytes := t.bytes.Load()
	status := "completed"
	sha, skipped := "", ""
	switch info, err := os.Stat(t.path); {
	case closeErr != nil || t.failed.Load():
		status = "failed"
		skipped = "传输未完成"
	case err != nil:
		status = "failed"
		skipped = "无法读取文件"
	case info.Size() != bytes:
		// A short read/write (for example a local I/O error on the agent
		// side that still closed the handle) must not look like success.
		status = "failed"
		skipped = "传输未完成"
	case info.Size() > MaxHashedFileSize:
		skipped = "超过 256 MiB"
	default:
		sha, skipped = hashFileContent(t.path)
	}
	if !t.audit.FinishFile(t.ctx, t.id, t.dir, t.path, bytes, sha, skipped, status) {
		return errFileAuditResult
	}
	return nil
}

// hashFileContent streams the file through sha256.
func hashFileContent(path string) (string, string) {
	f, err := os.Open(path)
	if err != nil {
		return "", "无法读取文件"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", "无法读取文件"
	}
	return hex.EncodeToString(h.Sum(nil)), ""
}

// localFileSystem implements the request-server handlers on the real
// filesystem. pkg/sftp v1.13.6 does not export one, so it lives here; the
// semantics follow the library's built-in server.
type localFileSystem struct{}

func (localFileSystem) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	if !r.Pflags().Read {
		return nil, os.ErrInvalid
	}
	return os.Open(localPath(r.Filepath))
}

func (localFileSystem) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	flags := r.Pflags()
	if !flags.Write {
		return nil, os.ErrInvalid
	}
	var osFlags int
	switch {
	case flags.Read:
		osFlags |= os.O_RDWR
	default:
		osFlags |= os.O_WRONLY
	}
	// O_APPEND conflicts with WriteAt; the client sends explicit offsets.
	if flags.Creat {
		osFlags |= os.O_CREATE
	}
	if flags.Trunc {
		osFlags |= os.O_TRUNC
	}
	if flags.Excl {
		osFlags |= os.O_EXCL
	}
	return os.OpenFile(localPath(r.Filepath), osFlags, 0o644)
}

func (localFileSystem) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		return setstat(r)
	case "Rename", "PosixRename":
		return os.Rename(localPath(r.Filepath), localPath(r.Target))
	case "Rmdir", "Remove":
		return os.Remove(localPath(r.Filepath))
	case "Mkdir":
		return os.Mkdir(localPath(r.Filepath), 0o755)
	case "Link":
		return os.Link(localPath(r.Filepath), localPath(r.Target))
	case "Symlink":
		// r.Filepath is the link target, r.Target is the link path.
		return os.Symlink(localPath(r.Filepath), localPath(r.Target))
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

func setstat(r *sftp.Request) error {
	attrs := r.Attributes()
	if attrs == nil {
		return nil
	}
	flags := r.AttrFlags()
	if flags.Permissions {
		if err := os.Chmod(localPath(r.Filepath), attrs.FileMode()); err != nil {
			return err
		}
	}
	if flags.Size {
		if err := os.Truncate(localPath(r.Filepath), int64(attrs.Size)); err != nil {
			return err
		}
	}
	return nil
}

func (localFileSystem) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	switch r.Method {
	case "List":
		entries, err := os.ReadDir(localPath(r.Filepath))
		if err != nil {
			return nil, err
		}
		infos := make([]os.FileInfo, 0, len(entries))
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				return nil, err
			}
			infos = append(infos, info)
		}
		return fileInfoLister(infos), nil
	case "Stat":
		info, err := os.Stat(localPath(r.Filepath))
		if err != nil {
			return nil, err
		}
		return fileInfoLister{info}, nil
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

func (localFileSystem) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	info, err := os.Lstat(localPath(r.Filepath))
	if err != nil {
		return nil, err
	}
	return fileInfoLister{info}, nil
}

func (localFileSystem) Readlink(p string) (string, error) {
	return os.Readlink(localPath(p))
}

func (localFileSystem) RealPath(p string) (string, error) {
	abs, err := filepath.Abs(localPath(p))
	if err != nil {
		return "", err
	}
	return filepath.ToSlash(abs), nil
}

// fileInfoLister adapts a directory listing to the request server's paged
// ListerAt interface.
type fileInfoLister []os.FileInfo

func (l fileInfoLister) ListAt(ls []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(ls, l[offset:])
	if n < len(ls) {
		return n, io.EOF
	}
	return n, nil
}

// localPath converts a POSIX-style SFTP path to a local filesystem path.
// Windows needs the leading slash of "/C:/dir" dropped.
func localPath(p string) string {
	lp := filepath.FromSlash(p)
	if filepath.Separator != '\\' {
		return lp
	}
	trimmed := strings.TrimLeft(lp, `\`)
	if filepath.IsAbs(trimmed) {
		return trimmed
	}
	if filepath.IsAbs(trimmed + `\`) {
		return trimmed + `\`
	}
	return lp
}

var (
	_ sftp.FileReader         = (*fileGetHandler)(nil)
	_ sftp.FileWriter         = (*filePutHandler)(nil)
	_ sftp.FileCmder          = localFileSystem{}
	_ sftp.FileLister         = localFileSystem{}
	_ sftp.LstatFileLister    = localFileSystem{}
	_ sftp.ReadlinkFileLister = localFileSystem{}
	_ sftp.RealPathFileLister = localFileSystem{}
	_ io.ReaderAt             = (*fileTransfer)(nil)
	_ io.WriterAt             = (*fileTransfer)(nil)
	_ io.Closer               = (*fileTransfer)(nil)
	_ sftp.TransferError      = (*fileTransfer)(nil)
)
