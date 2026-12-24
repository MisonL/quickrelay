package quickrelay_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/testproc"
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
	tmpDir    string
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
		tmpDir:    filepath.Join(root, "tmp"),
		stubPath:  filepath.Join(root, "stubs"),
		buildPath: filepath.Join(root, "repo", "build"),
	}
	for _, dir := range []string{sb.repo, sb.home, sb.tmpDir, sb.stubPath, sb.buildPath} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	sb.buildPath = filepath.Join(sb.repo, "build.sh")
	if err := os.WriteFile(sb.buildPath, src, 0o755); err != nil {
		t.Fatalf("copy build.sh: %v", err)
	}
	for _, name := range []string{"versioninfo.json", "versioninfo.agent.json"} {
		info, err := os.ReadFile(filepath.Join("build", name))
		if err != nil {
			t.Fatalf("read build/%s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(sb.repo, "build", name), info, 0o644); err != nil {
			t.Fatalf("copy %s: %v", name, err)
		}
	}
	for _, name := range []string{
		"check_manifest.py", "check_version.py", "pe_resources.py",
		"artifact_props.py", "gen_versioninfo.py", "check_properties.py", "artifact_manifest.py",
	} {
		script, err := os.ReadFile(filepath.Join("build", name))
		if err != nil {
			t.Fatalf("read build/%s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(sb.repo, "build", name), script, 0o644); err != nil {
			t.Fatalf("copy %s: %v", name, err)
		}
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

// buildScriptBudget bounds one sandboxed build.sh run. Measured per run on
// the development machine under extreme ambient load: 0.15-0.87s before
// item 199 restructured build.sh (one syso to two, EXIT trap, property gate
// and manifest wiring), 0.15-1.90s after it - the valid OUT path now reaches
// the stubbed goversioninfo/go chain twice. 30s is ~16x the slowest measured
// run. It still bounds a wedged script quickly (for example a stdin read that
// a future guard rewrite introduces), and a real build leaking into the
// sandbox should fail fast rather than be tolerated by a huge budget; the
// earlier unbounded exec.Command turned either case into a package-wide
// go-test timeout (item 202).
const buildScriptBudget = 30 * time.Second

// commandEnv builds the environment one sandboxed run gets: the sandbox HOME,
// TMPDIR and stub PATH plus the caller's extra entries. Drop inherited
// PATH/HOME/OUT/TMPDIR so later duplicates cannot lose: getenv returns the
// first matching entry. TMPDIR points into the sandbox so both the lock file
// and the mktemp files stay inside t.TempDir() instead of accumulating in the
// real user temp dir.
func (sb *buildScriptSandbox) commandEnv(env ...string) []string {
	base := make([]string, 0, len(os.Environ())+len(env)+3)
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		switch key {
		case "PATH", "HOME", "OUT", "TMPDIR":
			continue
		}
		base = append(base, kv)
	}
	base = append(base,
		"PATH="+sb.stubPath+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+sb.home,
		"TMPDIR="+sb.tmpDir,
	)
	return append(base, env...)
}

// run invokes the copied build.sh with the sandbox HOME and stub PATH and
// returns the combined output and exit code.
func (sb *buildScriptSandbox) run(env ...string) (string, int) {
	sb.t.Helper()
	bash := buildScriptNeedsBash(sb.t)
	res := testproc.Run(sb.t, testproc.Options{
		Budget: buildScriptBudget,
		Dir:    sb.repo,
		Env:    sb.commandEnv(env...),
	}, bash, sb.buildPath)
	return string(res.Combined()), res.ExitCode()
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
	if !strings.Contains(out, "拒绝 OUT") {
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
		if strings.Contains(combined, "拒绝 OUT") {
			t.Fatalf("valid OUT=dist was refused\n%s", combined)
		}
		if code != 43 {
			t.Fatalf("valid OUT=dist: exit code = %d, want 43 from the stub go build\n%s", code, combined)
		}
		if !strings.Contains(combined, "构建 host_windows_amd64") {
			t.Fatalf("valid OUT=dist never reached the build phase\n%s", combined)
		}
	})
}

// TestBuildScriptRefusesExistingNonArtifactOut pins the second half of the OUT
// guard: an OUT that resolves inside the repository is still deleted with
// rm -rf, so an existing directory that is not a dedicated artifact directory
// (OUT=cmd, OUT=build, OUT=internal, or any other tracked/checked-in tree)
// must be refused before the deletion. A dist-style name may be wiped, and so
// may a path that does not exist yet; a dist-style name that git reports as
// tracked is refused as well.
func TestBuildScriptRefusesExistingNonArtifactOut(t *testing.T) {
	t.Run("source subdirectory", func(t *testing.T) {
		// The sandbox only ships build/; cmd/ and internal/ are created here so
		// each case deletes a directory that really exists in the tree.
		for _, dir := range []string{"cmd", "build", "internal"} {
			sb := newBuildScriptSandbox(t)
			marker := sb.placeMarker(filepath.Join(sb.repo, dir))
			combined, code := sb.run("OUT=" + dir)
			if code == 0 || !strings.Contains(combined, "拒绝 OUT") {
				t.Fatalf("OUT=%s was not refused (exit %d):\n%s", dir, code, combined)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("OUT=%s deleted %s despite the refusal: %v", dir, marker, err)
			}
		}
	})

	t.Run("tracked directory under an artifact name", func(t *testing.T) {
		sb := newBuildScriptSandbox(t)
		// Stub git so the tracked-file probe reports dist/SHA256SUMS as
		// checked-in, which an artifact-name allowlist alone would let through.
		sb.writeStub("git", "#!/bin/sh\n"+
			"case \"$1\" in\n"+
			"  rev-parse) exit 0 ;;\n"+
			"  ls-files) printf '%s\\n' \"$QSTUB_TRACKED\" ;;\n"+
			"esac\n")
		if err := os.MkdirAll(filepath.Join(sb.repo, "dist"), 0o755); err != nil {
			t.Fatalf("mkdir dist: %v", err)
		}
		combined, code := sb.run("OUT=dist", "QSTUB_TRACKED=dist/checked-in.txt")
		if code == 0 || !strings.Contains(combined, "拒绝 OUT") {
			t.Fatalf("tracked OUT=dist was not refused (exit %d):\n%s", code, combined)
		}
		if _, err := os.Stat(filepath.Join(sb.repo, "dist")); err != nil {
			t.Fatalf("tracked OUT=dist was deleted: %v", err)
		}
	})

	t.Run("existing untracked non-artifact name", func(t *testing.T) {
		sb := newBuildScriptSandbox(t)
		marker := sb.placeMarker(filepath.Join(sb.repo, "scratch"))
		combined, code := sb.run("OUT=scratch")
		if code == 0 || !strings.Contains(combined, "拒绝 OUT") {
			t.Fatalf("existing non-artifact OUT=scratch was not refused (exit %d):\n%s", code, combined)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("OUT=scratch deleted an existing directory: %v", err)
		}
	})

	t.Run("artifact names still work", func(t *testing.T) {
		for _, out := range []string{"dist", "dist-v1.2.3", "out"} {
			sb := newBuildScriptSandbox(t)
			if out == "dist" {
				// An existing dist holds stale artifacts and must still be
				// replaced by this run.
				marker := sb.placeMarker(filepath.Join(sb.repo, "dist"))
				combined, code := sb.run("OUT=" + out)
				if code != 43 {
					t.Fatalf("OUT=%s: exit %d, want the stub build (43)\n%s", out, code, combined)
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatalf("OUT=%s kept stale artifacts: %s", out, marker)
				}
				continue
			}
			combined, code := sb.run("OUT=" + out)
			if strings.Contains(combined, "拒绝 OUT") {
				t.Fatalf("artifact-name OUT=%s was refused\n%s", out, combined)
			}
			if code != 43 {
				t.Fatalf("OUT=%s: exit %d, want the stub build (43)\n%s", out, code, combined)
			}
		}
	})
}

// installOverlapStub replaces the goversioninfo stub with one that detects
// overlapping concurrent runs through an exclusive marker file: the second run
// to enter while the marker exists prints OVERLAP and exits 9. It returns the
// marker path, also passed to the runs as QSTUB_OVERLAP.
func installOverlapStub(sb *buildScriptSandbox) string {
	marker := filepath.Join(sb.root, "goversioninfo-overlap.marker")
	sb.writeStub("goversioninfo", "#!/bin/sh\nexec python3 - \"$QSTUB_OVERLAP\" <<'PY'\n"+
		"import os, sys, time\n"+
		"marker = sys.argv[1]\n"+
		"try:\n"+
		"    fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n"+
		"except FileExistsError:\n"+
		"    print('OVERLAP: concurrent build.sh runs reached goversioninfo together', flush=True)\n"+
		"    sys.exit(9)\n"+
		"os.close(fd)\n"+
		"time.sleep(0.6)\n"+
		"os.unlink(marker)\n"+
		"PY\n")
	return marker
}

// runConcurrentBuildScripts starts one build.sh per OUT concurrently from the
// sandbox repo root and returns their results in the same order.
func runConcurrentBuildScripts(sb *buildScriptSandbox, bash string, outs []string, envPerRun func(out string) []string, args ...string) []testproc.Result {
	results := make([]testproc.Result, len(outs))
	var wg sync.WaitGroup
	for i, out := range outs {
		env := envPerRun(out)
		wg.Add(1)
		go func(i int, env []string) {
			defer wg.Done()
			results[i] = testproc.RunQuiet(testproc.Options{
				Budget: buildScriptBudget,
				Dir:    sb.repo,
				Env:    env,
			}, bash, append([]string{sb.buildPath}, args...)...)
		}(i, env)
	}
	wg.Wait()
	return results
}

// assertConcurrentSerialized checks that both concurrent runs finished through
// the stubbed go build with no goversioninfo overlap.
func assertConcurrentSerialized(t *testing.T, outs []string, results []testproc.Result) {
	t.Helper()
	for i, res := range results {
		combined := string(res.Combined())
		if res.TimedOut {
			t.Fatalf("concurrent run OUT=%s timed out after %s\n%s", outs[i], buildScriptBudget, combined)
		}
		if code := res.ExitCode(); code != 43 {
			t.Fatalf("concurrent run OUT=%s: exit %d, want 43 from the stub go build; overlapping runs share the syso paths\n%s",
				outs[i], code, combined)
		}
		if strings.Contains(combined, "OVERLAP") {
			t.Fatalf("concurrent run OUT=%s ran goversioninfo while another run held the syso paths:\n%s", outs[i], combined)
		}
	}
}

// TestBuildScriptSerializesConcurrentRuns pins the worktree build lock: both
// Windows artifacts get their *resources from syso files that go build only
// picks up under fixed names inside cmd/host and cmd/agent. Without
// serialization two runs in the same worktree share those paths, so one run's
// goversioninfo overwrites the other's version resource and an EXIT trap
// deletes the syso the other run still needs. The stub detects overlapping
// runs through an exclusive marker file; two concurrent build.sh runs with
// different OUT must both reach the stubbed go build (exit 43) with no
// overlap, the lock file must stay inside the sandbox TMPDIR, and no lock file
// may be left in the worktree.
func TestBuildScriptSerializesConcurrentRuns(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	bash := buildScriptNeedsBash(t)
	marker := installOverlapStub(sb)

	outs := []string{"dist-a", "dist-b"}
	results := runConcurrentBuildScripts(sb, bash, outs, func(out string) []string {
		return sb.commandEnv("OUT="+out, "QSTUB_OVERLAP="+marker)
	}, "--version", "1.2.3")
	assertConcurrentSerialized(t, outs, results)
	for i, res := range results {
		// The lock re-exec must pass the original arguments through: the
		// version flag has to survive into the re-executed script.
		if !strings.Contains(string(res.Combined()), "版本信息：1.2.3") {
			t.Fatalf("concurrent run OUT=%s lost --version 1.2.3 across the lock re-exec:\n%s", outs[i], res.Combined())
		}
	}
	lockFiles, err := filepath.Glob(filepath.Join(sb.tmpDir, "quickrelay-build-*.lock"))
	if err != nil {
		t.Fatalf("glob sandbox tmp: %v", err)
	}
	if len(lockFiles) == 0 {
		t.Fatalf("build.sh did not put its lock file under the sandbox TMPDIR (%s)", sb.tmpDir)
	}
	if _, err := os.Stat(filepath.Join(sb.repo, ".build.lock")); !os.IsNotExist(err) {
		t.Fatalf("build.sh left a lock file inside the worktree: %v", err)
	}
}

// TestBuildScriptIgnoresSpoofedLockEnv pins that the serialization cannot be
// turned off by preset environment values: the old _QUICKRELAY_BUILD_LOCKED
// marker is ignored, and a spoofed _QUICKRELAY_BUILD_LOCK_FD is only accepted
// when it provably holds this worktree's lock. Either way two concurrent runs
// must stay serialized and reach the stubbed go build, and a rejected preset
// value is discarded silently (no Python traceback in the output, including a
// value too large for a C int, where os.fstat raises OverflowError).
func TestBuildScriptIgnoresSpoofedLockEnv(t *testing.T) {
	for _, spoof := range []string{
		"_QUICKRELAY_BUILD_LOCKED=1",
		"_QUICKRELAY_BUILD_LOCK_FD=0",
		"_QUICKRELAY_BUILD_LOCK_FD=9999",
		"_QUICKRELAY_BUILD_LOCK_FD=99999999999999999999",
	} {
		t.Run(spoof, func(t *testing.T) {
			sb := newBuildScriptSandbox(t)
			bash := buildScriptNeedsBash(t)
			marker := installOverlapStub(sb)
			outs := []string{"dist-a", "dist-b"}
			results := runConcurrentBuildScripts(sb, bash, outs, func(out string) []string {
				return sb.commandEnv("OUT="+out, "QSTUB_OVERLAP="+marker, spoof)
			})
			assertConcurrentSerialized(t, outs, results)
			for i, res := range results {
				combined := string(res.Combined())
				if strings.Contains(combined, "Traceback") || strings.Contains(combined, "OverflowError") {
					t.Fatalf("preset %s leaked a Python traceback in OUT=%s:\n%s", spoof, outs[i], combined)
				}
			}
		})
	}
}

// TestBuildScriptRelativeInvocationAndHelp pins invocation through a relative
// path from another directory: build.sh cd's to its own directory before
// running, so a relative "$0" resolved after the cd points at the wrong file.
// Both the lock re-exec and the --help sed used to break that way (exit 127 or
// missing usage). Running via `bash <repo>/build.sh` from the parent directory
// and via `bash ../build.sh` from a subdirectory must reach the stubbed go
// build, and `--help` through the same form must print the usage header.
func TestBuildScriptRelativeInvocationAndHelp(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	bash := buildScriptNeedsBash(t)
	cases := []struct {
		name string
		dir  string
		arg  string
	}{
		{name: "from parent directory", dir: sb.root, arg: filepath.Base(sb.repo) + "/build.sh"},
		{name: "from subdirectory", dir: filepath.Join(sb.repo, "build"), arg: "../build.sh"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := testproc.Run(t, testproc.Options{
				Budget: buildScriptBudget,
				Dir:    tc.dir,
				Env:    sb.commandEnv("OUT=dist-rel"),
			}, bash, tc.arg, "--version", "1.2.3")
			if code := res.ExitCode(); code != 43 {
				t.Fatalf("relative invocation %q (cwd %s): exit %d, want 43 from the stub go build\n%s",
					tc.arg, tc.dir, code, res.Combined())
			}
			if !strings.Contains(string(res.Combined()), "版本信息：1.2.3") {
				t.Fatalf("relative invocation %q lost the version flag:\n%s", tc.arg, res.Combined())
			}
		})
	}

	for _, tc := range cases {
		t.Run(tc.name+" --help", func(t *testing.T) {
			res := testproc.Run(t, testproc.Options{
				Budget: buildScriptBudget,
				Dir:    tc.dir,
				Env:    sb.commandEnv(),
			}, bash, tc.arg, "--help")
			if code := res.ExitCode(); code != 0 {
				t.Fatalf("relative --help %q (cwd %s): exit %d, want 0\n%s",
					tc.arg, tc.dir, code, res.Combined())
			}
			combined := string(res.Combined())
			if !strings.Contains(combined, "用法:") || !strings.Contains(combined, "交叉编译全部 QuickRelay 产物") {
				t.Fatalf("relative --help %q did not print the usage header:\n%s", tc.arg, combined)
			}
		})
	}
}
