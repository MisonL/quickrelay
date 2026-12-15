package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		name string
		args []string
		in   string
		want int
	}{
		{name: "no args", args: nil, want: 2},
		{name: "unknown subcommand", args: []string{"bogus"}, want: 2},
		{name: "connect without link", args: []string{"connect"}, want: 2},
		{name: "invalid link", args: []string{"connect", "https://relay.example.test/not-a-link"}, want: 2},
		{name: "help", args: []string{"--help"}, want: 0},
		{name: "help subcommand", args: []string{"help"}, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			got := run(tc.args, strings.NewReader(tc.in), &out, &errOut)
			if got != tc.want {
				t.Fatalf("run(%v) = %d, want %d (stderr=%q)", tc.args, got, tc.want, errOut.String())
			}
		})
	}
}
