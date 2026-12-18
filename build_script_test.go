package quickrelay_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// buildScriptNeedsBash skips on platforms without the bash this repo's build
// script targets (the release job runs on ubuntu-latest).
func buildScriptNeedsBash(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("build.sh is exercised on POSIX hosts; Windows CI covers the Go toolchain instead")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	return bash
}

// buildScriptSandbox copies build.sh into an isolated tree with a fake HOME and
// stub go/goversioninfo binaries. Nothing outside the sandbox can be touched
// even if the OUT guard is broken: every target the script is handed lives
// under the sandbox, and the stubbed go never runs a real build.
type buildScriptSandbox struct {
	t         *testing.T
	root      string
	repo      string
	home      string
	stubPath  string
	buildPath string
}

func newBuildScriptSandbox(t *testing.T) *buildScriptSandbox {
	t.Helper()
	src, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatalf("read build.sh: %v", err)
	}
	root := t.TempDir()
	sb := &buildScriptSandbox{
		t:         t,
		root:      root,
		repo:      filepath.Join(root, "repo"),
		home:      filepath.Join(root, "home"),
		stubPath:  filepath.Join(root, "stubs"),
		buildPath: filepath.Join(root, "repo", "build"),
	}
	for _, dir := range []string{sb.repo, sb.home, sb.stubPath, sb.buildPath} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	sb.buildPath = filepath.Join(sb.repo, "build.sh")
	if err := os.WriteFile(sb.buildPath, src, 0o755); err != nil {
		t.Fatalf("copy build.sh: %v", err)
	}
	info, err := os.ReadFile(filepath.Join("build", "versioninfo.json"))
	if err != nil {
		t.Fatalf("read build/versioninfo.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sb.repo, "build", "versioninfo.json"), info, 0o644); err != nil {
		t.Fatalf("copy versioninfo.json: %v", err)
	}
	manifestCheck, err := os.ReadFile(filepath.Join("build", "check_manifest.py"))
	if err != nil {
		t.Fatalf("read build/check_manifest.py: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sb.repo, "build", "check_manifest.py"), manifestCheck, 0o644); err != nil {
		t.Fatalf("copy check_manifest.py: %v", err)
	}
	sb.writeStub("go", "#!/bin/sh\n"+
		"case \"$1\" in\n"+
		"  env) echo /nonexistent ;;\n"+
		"  install) exit 0 ;;\n"+
		"  build) echo 'stub go build reached' >&2; exit 43 ;;\n"+
		"  *) exit 42 ;;\n"+
		"esac\n")
	sb.writeStub("goversioninfo", "#!/bin/sh\nexit 0\n")
	return sb
}

func (sb *buildScriptSandbox) writeStub(name, body string) {
	sb.t.Helper()
	if err := os.WriteFile(filepath.Join(sb.stubPath, name), []byte(body), 0o755); err != nil {
		sb.t.Fatalf("write stub %s: %v", name, err)
	}
}

// run invokes the copied build.sh with the sandbox HOME and stub PATH and
// returns the combined output and exit code.
func (sb *buildScriptSandbox) run(env ...string) (string, int) {
	sb.t.Helper()
	bash := buildScriptNeedsBash(sb.t)
	cmd := exec.Command(bash, sb.buildPath)
	cmd.Dir = sb.repo
	// Drop inherited PATH/HOME/OUT so later duplicates cannot lose: getenv
	// returns the first matching entry.
	base := make([]string, 0, len(os.Environ())+len(env)+2)
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		switch key {
		case "PATH", "HOME", "OUT":
			continue
		}
		base = append(base, kv)
	}
	base = append(base,
		"PATH="+sb.stubPath+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+sb.home,
	)
	cmd.Env = append(base, env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if ok := asExitError(err, &exitErr); ok {
			code = exitErr.ExitCode()
		} else {
			sb.t.Fatalf("run build.sh: %v\n%s", err, out)
		}
	}
	return string(out), code
}

func asExitError(err error, target **exec.ExitError) bool {
	e, ok := err.(*exec.ExitError)
	if ok {
		*target = e
	}
	return ok
}

func (sb *buildScriptSandbox) placeMarker(dir string) string {
	sb.t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		sb.t.Fatalf("mkdir %s: %v", dir, err)
	}
	marker := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(marker, []byte("do not delete\n"), 0o644); err != nil {
		sb.t.Fatalf("write marker: %v", err)
	}
	return marker
}

func (sb *buildScriptSandbox) assertRefused(name string, out string, code int, marker string) {
	sb.t.Helper()
	if code == 0 {
		sb.t.Errorf("%s: build.sh exited 0, want refusal\n%s", name, out)
	}
	if !strings.Contains(out, "refusing OUT") {
		sb.t.Errorf("%s: output does not explain the OUT refusal\n%s", name, out)
	}
	if marker != "" {
		if _, err := os.Stat(marker); err != nil {
			sb.t.Errorf("%s: OUT target was deleted despite the supposed refusal: %v\n%s", name, err, out)
		}
	}
}

// TestBuildScriptRejectsUnsafeOut pins the OUT guard in build.sh: OUT comes
// from the environment, so an empty value, HOME, the repo root, .git, a parent
// of the repo, an absolute path outside the repo or a symlink that escapes the
// repo must all be refused before anything is removed. A valid in-repo OUT
// must still reach the build phase.
func TestBuildScriptRejectsUnsafeOut(t *testing.T) {
	cases := []struct {
		name       string
		out        func(sb *buildScriptSandbox) string
		markerPath func(sb *buildScriptSandbox) string
	}{
		{
			name: "empty",
			out:  func(sb *buildScriptSandbox) string { return "" },
		},
		{
			name:       "home",
			out:        func(sb *buildScriptSandbox) string { return sb.home },
			markerPath: func(sb *buildScriptSandbox) string { return filepath.Join(sb.home, "keep.txt") },
		},
		{
			name:       "repo root",
			out:        func(sb *buildScriptSandbox) string { return "." },
			markerPath: func(sb *buildScriptSandbox) string { return filepath.Join(sb.repo, "keep.txt") },
		},
		{
			name:       "git dir",
			out:        func(sb *buildScriptSandbox) string { return ".git" },
			markerPath: func(sb *buildScriptSandbox) string { return filepath.Join(sb.repo, ".git", "keep.txt") },
		},
		{
			name:       "parent of repo",
			out:        func(sb *buildScriptSandbox) string { return ".." },
			markerPath: func(sb *buildScriptSandbox) string { return filepath.Join(sb.root, "keep.txt") },
		},
		{
			name: "absolute outside repo",
			out: func(sb *buildScriptSandbox) string {
				return filepath.Join(sb.root, "outside")
			},
			markerPath: func(sb *buildScriptSandbox) string {
				return filepath.Join(sb.root, "outside", "keep.txt")
			},
		},
		{
			name: "relative escape",
			out:  func(sb *buildScriptSandbox) string { return "../escape" },
			markerPath: func(sb *buildScriptSandbox) string {
				return filepath.Join(sb.root, "escape", "keep.txt")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sb := newBuildScriptSandbox(t)
			out := tc.out(sb)
			marker := ""
			if tc.markerPath != nil {
				marker = sb.placeMarker(filepath.Dir(tc.markerPath(sb)))
			}
			combined, code := sb.run("OUT=" + out)
			sb.assertRefused(tc.name, combined, code, marker)
		})
	}

	t.Run("symlink escape", func(t *testing.T) {
		sb := newBuildScriptSandbox(t)
		outside := filepath.Join(sb.root, "outside-link-target")
		marker := sb.placeMarker(outside)
		if err := os.Symlink(outside, filepath.Join(sb.repo, "link-out")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		combined, code := sb.run("OUT=link-out")
		sb.assertRefused("symlink escape", combined, code, marker)
	})

	t.Run("valid in-repo out reaches build", func(t *testing.T) {
		sb := newBuildScriptSandbox(t)
		combined, code := sb.run("OUT=dist")
		if strings.Contains(combined, "refusing OUT") {
			t.Fatalf("valid OUT=dist was refused\n%s", combined)
		}
		if code != 43 {
			t.Fatalf("valid OUT=dist: exit code = %d, want 43 from the stub go build\n%s", code, combined)
		}
		if !strings.Contains(combined, "building host_windows_amd64") {
			t.Fatalf("valid OUT=dist never reached the build phase\n%s", combined)
		}
	})
}
