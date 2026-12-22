package host

import (
	"fmt"
	"io"

	"github.com/MisonL/quickrelay/internal/msg"
)

// UI presents the pairing code and connection state to the person running
// host.
type UI interface {
	Show(code string)
	ShowStatus(text string)
}

// ConsoleUI writes the pairing instructions to a terminal stream.
type ConsoleUI struct {
	Out io.Writer
}

// Show prints the pairing code and the waiting state.
func (u ConsoleUI) Show(code string) {
	fmt.Fprintln(u.Out, msg.HostPairingHeader(code))
	fmt.Fprintln(u.Out, msg.HostPairingWait())
}

// ShowStatus prints a wake-up retry or session state line.
func (u ConsoleUI) ShowStatus(text string) {
	fmt.Fprintln(u.Out, text)
}
