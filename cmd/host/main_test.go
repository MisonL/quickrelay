package main

import (
	"bytes"
	"testing"
)

func TestRunEarlyExitCodes(t *testing.T) {
	t.Setenv("QUICKRELAY_SERVER", "")
	saved := hostDefaultServerURL()
	defer setHostDefaultServerURL(saved)
	setHostDefaultServerURL("")

	cases := []struct {
		name string
		args []string
		want int
	}{
		{name: "help", args: []string{"--help"}, want: 0},
		{name: "print-server without a baked URL", args: []string{"--print-server"}, want: 2},
		{name: "missing baked URL", args: nil, want: 2},
		{name: "unknown flag", args: []string{"--nope"}, want: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if got := run(tc.args, &out, &errOut); got != tc.want {
				t.Fatalf("run(%v) = %d, want %d (stderr=%q)", tc.args, got, tc.want, errOut.String())
			}
		})
	}
}

func TestRunPrintsBakedServer(t *testing.T) {
	t.Setenv("QUICKRELAY_SERVER", "")
	saved := hostDefaultServerURL()
	defer setHostDefaultServerURL(saved)
	setHostDefaultServerURL("https://relay.example.test")

	var out, errOut bytes.Buffer
	if got := run([]string{"--print-server"}, &out, &errOut); got != 0 {
		t.Fatalf("print-server exit = %d, want 0 (stderr=%q)", got, errOut.String())
	}
	if out.String() != "https://relay.example.test\n" {
		t.Fatalf("print-server output = %q", out.String())
	}
}
