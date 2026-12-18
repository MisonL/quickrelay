// Command checkurl validates a relay server URL with the same parser the host
// uses when it dials (internal/serverurl over net/url). The release workflow
// runs it on QUICKRELAY_SERVER_URL before baking that value into the host
// binaries, so the gate can never accept an address the shipped host refuses.
//
// Usage: checkurl <server-url>
// Exits 0 when the URL is usable, 1 with a one-line reason when it is not.
package main

import (
	"fmt"
	"os"

	"github.com/MisonL/quickrelay/internal/serverurl"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: checkurl <server-url>")
		os.Exit(2)
	}
	if _, err := serverurl.Parse(os.Args[1], serverurl.ReleaseSchemes()...); err != nil {
		fmt.Fprintf(os.Stderr, "checkurl: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("checkurl: server URL ok")
}
