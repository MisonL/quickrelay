// Package agent implements the operator-side CLI: the connect handshake and
// the persistent-shell REPL with exec, push and pull.
package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/sftp"
)

// ErrTargetExists reports that a transfer would overwrite without Force.
var ErrTargetExists = errors.New("agent: target exists")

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
		return fmt.Errorf("agent: open %s: %w", local, err)
	}
	defer src.Close()

	if remoteTargetIsDir(remote) {
		return fmt.Errorf("agent: remote path %s names a directory; push needs a file path", remote)
	}
	if !opts.Force {
		if _, err := p.Stat(remote); err == nil {
			return fmt.Errorf("%w: %s exists (use --force to overwrite)", ErrTargetExists, remote)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("agent: stat %s: %w", remote, err)
		}
	}
	if dir := remoteParentDir(remote); !isRootOrCurrentDir(dir) {
		if err := p.MkdirAll(dir); err != nil {
			return fmt.Errorf("agent: create remote directory %s: %w", dir, err)
		}
	}
	// Open write-only (O_WRONLY|O_CREATE|O_TRUNC) rather than Client.Create:
	// Create opens read-write, which the host can only audit as a mixed
	// read-write handle with no size reconciliation. The write-only open goes
	// through the host's Filewrite path, which checks the resulting file size
	// against the bytes moved and records a short transfer as failed.
	dst, err := p.OpenFile(remote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("agent: create %s: %w", remote, err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return fmt.Errorf("agent: upload %s: %w", remote, err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("agent: close %s: %w", remote, err)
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
		return fmt.Errorf("agent: open %s: %w", remote, err)
	}
	defer src.Close()

	if !opts.Force {
		if _, err := os.Stat(local); err == nil {
			return fmt.Errorf("%w: %s exists (use --force to overwrite)", ErrTargetExists, local)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("agent: stat %s: %w", local, err)
		}
	}
	if dir := filepath.Dir(local); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("agent: create local directory %s: %w", dir, err)
		}
	}
	dst, err := os.Create(local)
	if err != nil {
		return fmt.Errorf("agent: create %s: %w", local, err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return fmt.Errorf("agent: download %s: %w", remote, err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("agent: close %s: %w", local, err)
	}
	return nil
}
