// Package agent implements the operator-side CLI: the connect handshake and
// the persistent-shell REPL with exec, push and pull.
package agent

import (
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/sftp"

	"github.com/MisonL/quickrelay/internal/msg"
)

// ErrTargetExists reports that a transfer would overwrite without Force.
var ErrTargetExists = errors.New(msg.AgentTargetExists())

// TransferVerdict marks an error this file reached on its own terms: a decision
// it made about the request, or the outcome of a local syscall it issued itself
// (open, stat, mkdir, create, close). Transport teardown never produces one, and
// neither does a value that came back from the peer inside a status code (that
// case is recognised by its own structure in transferOwnFailure).
//
// The scope is the checkpoints and local syscalls in this file, nothing wider.
// It does not extend to a failure returned by io.Copy while bytes are moving:
// that error can come from the local half (reading the source, or writing to the
// local destination of a pull) or from the remote half, and nothing about the
// value says which, so neither half is tagged here and the two transfer
// functions return both as they came. One layer up the picture is not the same:
// Session.transfer can still map such an untagged error to ErrTerminated when the
// termination caught this transfer, which is the residual registered in
// CHANGELOG.md. See the closing paragraph of transferOwnFailure's comment in
// session.go, and TestCaughtTerminateRewritesCopyStageLocalFailure, which fences
// the boundary: tag those two sites and that case goes red together with this
// paragraph.
//
// Why a marker at the production side rather than a list of sentinels: the
// transfer layer reports its verdicts through eleven msg.Agent* constructors,
// and only four distinct error values are matchable as sentinels. Ten of the
// wrappers pass an inner error through with %w, so a list of inner sentinels
// would have to name every errno the operating system or the peer can produce -
// ENOTDIR, ENOSPC, EROFS, a short write - and it would silently miss the next
// one. The msg.AgentRemotePathIsDir refusal carries no cause at all, so no
// sentinel list can ever reach it. Marking at the place that knows it is a
// verdict means a new verdict site is covered by marking it, not by editing the
// classifier.
type TransferVerdict struct {
	cause error
}

func (v *TransferVerdict) Error() string { return v.cause.Error() }

// Unwrap keeps the underlying error matchable, so wrapping changes nothing a
// caller can already ask: errors.Is against the cause, and against
// ErrTargetExists, keep working through the marker.
func (v *TransferVerdict) Unwrap() error { return v.cause }

// ownVerdict tags err as a verdict. No call site in this file can hand it nil -
// each one wraps a msg.Agent* value, and fmt.Errorf never returns nil - so the
// pass-through below is a defensive guard, not a live path: it keeps tagging
// harmless if a future site wraps an error variable that may be absent.
func ownVerdict(err error) error {
	if err == nil {
		return nil
	}
	return &TransferVerdict{cause: err}
}

// TransferOptions tunes push/pull overwrite behaviour.
type TransferOptions struct {
	Force bool
}

// MkdirAll splits on '/', so native drive paths need a leading '/' to avoid
// recursing into a bare volume. A "//" prefix is ambiguous: on a Windows host
// it is the canonical SFTP form of a UNC share (\\server\share), while on a
// POSIX host "//x" and "/x" name the same path. The reading is chosen by the
// prefix: a native "\\server\share" prefix is UNC — backslashes are
// separators and the share is the volume root, so ".." is absorbed there —
// while a slash-written "//a/b/..." is POSIX: backslashes are filename bytes
// and the parent is resolved over the "/" segments, keeping the "//" prefix so
// a Windows host still sees the canonical SFTP UNC form. The mixed form
// "//srv\share\..." is malformed and takes the POSIX reading, backslashes
// and all. The two readings only disagree for a bare share root ("\\srv\share"
// or "//a/b" as the target itself), which is a directory on either host:
// without --force the Stat guard in Push returns ErrTargetExists before
// MkdirAll runs, and with --force MkdirAll("//srv") fails clearly on the host
// without a Create.
func remoteParentDir(remote string) string {
	if len(remote) == 2 && remote[1] == ':' && isASCIIAlpha(remote[0]) {
		return "/"
	}
	if isWindowsDriveAbs(remote) {
		norm := "/" + strings.TrimRight(strings.ReplaceAll(remote, `\`, "/"), "/")
		dir := path.Dir(norm)
		if dir == "/" || dir == norm[:3] {
			return "/"
		}
		return dir
	}
	if strings.HasPrefix(remote, `\\`) {
		return uncParentDir(remote)
	}
	if strings.HasPrefix(remote, "//") {
		// POSIX reading: a backslash is an ordinary filename byte, so only
		// "/" splits segments, and runs of leading slashes collapse the way
		// POSIX treats them. The "//" prefix is kept in the result.
		parts := strings.Split(path.Clean(strings.TrimLeft(strings.TrimRight(remote, "/"), "/")), "/")
		switch len(parts) {
		case 1:
			// "//a": the parent is the root, nothing to create.
			return "//"
		case 2:
			// "//a/b": on POSIX the parent is the directory /a, kept in the
			// "//" form; on Windows this is a share root and MkdirAll Stats
			// it first, so an existing share is a no-op.
			return "//" + parts[0]
		default:
			return "//" + strings.Join(parts[:len(parts)-1], "/")
		}
	}
	return path.Dir(remote)
}

// uncParentDir returns the parent of a native Windows UNC path (a leading
// "\\server\share" prefix). The server and share are the volume root: they
// are kept verbatim, and ".." components in the remainder are absorbed at the
// share instead of escaping it, matching Windows path semantics.
func uncParentDir(remote string) string {
	norm := strings.ReplaceAll(strings.TrimRight(remote, `/\`), `\`, "/")
	rest := strings.TrimPrefix(norm, "//")
	server, shareAndRest, hasShare := strings.Cut(rest, "/")
	if !hasShare || shareAndRest == "" {
		// "\\server" or "\\server\": no share, hence no parent below the root.
		return "//"
	}
	share, tail, hasTail := strings.Cut(shareAndRest, "/")
	if !hasTail {
		// "\\server\share" itself is a bare share root: as a push target the
		// Stat guard rejects it without --force, and with --force the
		// returned "//server" makes MkdirAll fail clearly, never a Create.
		return "//" + server
	}
	// Resolve dot-dot within the share: ".." at the share root is absorbed
	// there rather than climbing to the server.
	segments := strings.Split(path.Clean(tail), "/")
	for len(segments) > 0 && segments[0] == ".." {
		segments = segments[1:]
	}
	parent := path.Dir(strings.Join(segments, "/"))
	if parent == "." {
		// The first remaining segment is the file; its parent is the share.
		return "//" + server + "/" + share
	}
	return "//" + server + "/" + share + "/" + parent
}

func isASCIIAlpha(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func isWindowsDriveAbs(p string) bool {
	return len(p) >= 3 && isASCIIAlpha(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// isRootOrCurrentDir reports remoteParentDir results with no directory to
// create: "." and the two roots "/" and "//". Everything else goes to
// MkdirAll, which Stats the target first and returns nil when it already
// exists, so an existing UNC share root (//server/share) is a no-op there and
// a POSIX "//a/b" parent is created in its "//a" form.
func isRootOrCurrentDir(dir string) bool {
	return dir == "." || dir == "/" || dir == "//"
}

// remoteTargetIsDir reports whether remote names a directory rather than the
// file a push writes. A trailing "/" is a separator everywhere; a trailing "\"
// is a separator only for a Windows drive path or a native \\server\share
// prefix. For a "//" path the POSIX reading applies, so a trailing backslash
// is a filename byte (as it is anywhere else).
func remoteTargetIsDir(remote string) bool {
	if strings.HasSuffix(remote, "/") {
		return true
	}
	return strings.HasSuffix(remote, `\`) &&
		(isWindowsDriveAbs(remote) || strings.HasPrefix(remote, `\\`))
}

// Push uploads local to remote, refusing to overwrite unless Force is set.
func Push(p *sftp.Client, local, remote string) error {
	return PushWithOptions(p, local, remote, TransferOptions{})
}

// PushWithOptions uploads local to remote with explicit overwrite control.
func PushWithOptions(p *sftp.Client, local, remote string, opts TransferOptions) error {
	src, err := os.Open(local)
	if err != nil {
		return ownVerdict(msg.AgentOpenLocal(local, err))
	}
	defer src.Close()

	if remoteTargetIsDir(remote) {
		return ownVerdict(msg.AgentRemotePathIsDir(remote))
	}
	if !opts.Force {
		if _, err := p.Stat(remote); err == nil {
			return ownVerdict(msg.AgentTargetExistsAt(ErrTargetExists, remote))
		} else if !errors.Is(err, os.ErrNotExist) {
			return msg.AgentStatFailed(remote, err)
		}
	}
	if dir := remoteParentDir(remote); !isRootOrCurrentDir(dir) {
		if err := p.MkdirAll(dir); err != nil {
			return msg.AgentMkdirRemote(dir, err)
		}
	}
	// Open write-only (O_WRONLY|O_CREATE|O_TRUNC) rather than Client.Create:
	// Create opens read-write, which the host can only audit as a mixed
	// read-write handle with no size reconciliation. The write-only open goes
	// through the host's Filewrite path, which checks the resulting file size
	// against the bytes moved and records a short transfer as failed.
	dst, err := p.OpenFile(remote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return msg.AgentCreateFile(remote, err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return msg.AgentUpload(remote, err)
	}
	if err := dst.Close(); err != nil {
		return msg.AgentCloseFile(remote, err)
	}
	return nil
}

// Pull downloads remote to local, refusing to overwrite unless Force is set.
func Pull(p *sftp.Client, remote, local string) error {
	return PullWithOptions(p, remote, local, TransferOptions{})
}

// PullWithOptions downloads remote to local with explicit overwrite control.
func PullWithOptions(p *sftp.Client, remote, local string, opts TransferOptions) error {
	src, err := p.Open(remote)
	if err != nil {
		return msg.AgentOpenRemote(remote, err)
	}
	defer src.Close()

	if !opts.Force {
		if _, err := os.Stat(local); err == nil {
			return ownVerdict(msg.AgentTargetExistsAt(ErrTargetExists, local))
		} else if !errors.Is(err, os.ErrNotExist) {
			return ownVerdict(msg.AgentStatFailed(local, err))
		}
	}
	if dir := filepath.Dir(local); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return ownVerdict(msg.AgentMkdirLocal(dir, err))
		}
	}
	dst, err := os.Create(local)
	if err != nil {
		return ownVerdict(msg.AgentCreateFile(local, err))
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return msg.AgentDownload(remote, err)
	}
	if err := dst.Close(); err != nil {
		return ownVerdict(msg.AgentCloseFile(local, err))
	}
	return nil
}
