package host

import (
	"fmt"
	"io"
)

// UI presents the pairing code and session state to the person running host.
type UI interface {
	Show(code string)
}

// ConsoleUI writes the pairing instructions to a terminal stream.
type ConsoleUI struct {
	Out io.Writer
}

// Show prints the pairing code exactly as the operation should read it aloud.
func (u ConsoleUI) Show(code string) {
	fmt.Fprintf(u.Out, "配对码 %s · 等待运维接入\n", code)
	fmt.Fprintln(u.Out, "请把配对码告诉运维人员；接入期间请不要关闭本窗口。")
}
