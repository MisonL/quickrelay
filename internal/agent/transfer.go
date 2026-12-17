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
// POSIX host "//x" and "/x" name the same path. The "//" form is kept and the
// parent is taken below the leading slashes, so "//a/b/file" yields "//a/b"
// and "//a/b" yields "//a": on POSIX MkdirAll creates /a and /a/b much like
// path.Dir did before UNC support, and on Windows the host Stats the share
// before creating anything below it. The two readings only disagree for a
// bare share root ("//server/share" as the target itself), which is a
// directory on either host and is refused by the Stat guard in Push before
// MkdirAll runs. Backslashes in other paths are ordinary filename bytes.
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
	if isUNCPath(remote) {
		norm := strings.ReplaceAll(remote, `\`, "/")
		parts := strings.Split(path.Clean(strings.TrimRight(norm[2:], "/")), "/")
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

func isASCIIAlpha(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func isWindowsDriveAbs(p string) bool {
	return len(p) >= 3 && isASCIIAlpha(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func isUNCPath(p string) bool {
	return strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//")
}

// isRootOrCurrentDir reports remoteParentDir results with no directory to
// create: "." and the two roots "/" and "//". Everything else goes to
// MkdirAll, which Stats the target first and returns nil when it already
// exists, so an existing UNC share root (//server/share) is a no-op there and
// a POSIX "//a/b" parent is created in its "//a" form.
func isRootOrCurrentDir(dir string) bool {
	return dir == "." || dir == "/" || dir == "//"
}

func remoteTargetIsDir(remote string) bool {
	return strings.HasSuffix(remote, "/") ||
		(strings.HasSuffix(remote, `\`) && (isWindowsDriveAbs(remote) || isUNCPath(remote)))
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
	dst, err := p.Create(remote)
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
