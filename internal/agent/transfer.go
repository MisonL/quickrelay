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

	"github.com/pkg/sftp"
)

// ErrTargetExists reports that a transfer would overwrite without Force.
var ErrTargetExists = errors.New("agent: target exists")

// TransferOptions tunes push/pull overwrite behaviour.
type TransferOptions struct {
	Force bool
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

	if !opts.Force {
		if _, err := p.Stat(remote); err == nil {
			return fmt.Errorf("%w: %s exists (use --force to overwrite)", ErrTargetExists, remote)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("agent: stat %s: %w", remote, err)
		}
	}
	if dir := path.Dir(remote); dir != "." && dir != "/" {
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
