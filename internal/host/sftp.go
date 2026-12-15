package host

import (
	"errors"
	"io"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// SFTPSubsystem serves the sftp subsystem on one SSH channel. The agent's
// push/pull commands talk to this server.
func SFTPSubsystem(ch ssh.Channel) error {
	server, err := sftp.NewServer(ch)
	if err != nil {
		return err
	}
	defer server.Close()
	if err := server.Serve(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
