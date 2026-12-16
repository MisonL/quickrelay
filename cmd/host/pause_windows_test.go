//go:build windows

package main

import (
	"os"
	"testing"
)

func TestIsConsoleRejectsPipeAndFile(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	if isConsole(r) || isConsole(w) {
		t.Fatal("pipe handles must not be treated as consoles")
	}
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() { f.Close() })
	if isConsole(f) {
		t.Fatal("a regular file must not be treated as a console")
	}
}
