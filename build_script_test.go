package quickrelay_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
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
// TMPDIR and stub PATH plus the caller's extra entries, which win over the
// sandbox defaults. exec.Cmd keeps the LAST entry for a duplicated key (Go's
// dedupEnv, so "later duplicates cannot lose" here), and the inherited PATH,
// HOME, OUT and TMPDIR are dropped so they cannot leak a real home or temp dir
// into a run that asked for the sandbox one. TMPDIR defaults into the sandbox
// so the mktemp files stay inside t.TempDir() instead of accumulating in the
// real user temp dir; a caller that needs TMPDIR drift overrides it.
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

// scratchDir creates an extra directory under the sandbox root. Runs that need
// their own TMPDIR must be handed one that exists, or mktemp fails for a reason
// that has nothing to do with the lock.
func (sb *buildScriptSandbox) scratchDir(name string) string {
	sb.t.Helper()
	dir := filepath.Join(sb.root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		sb.t.Fatalf("mkdir %s: %v", dir, err)
	}
	return dir
}

// buildLockDir is where build.sh must keep its worktree lock: anchored at the
// sandbox HOME, which every run here shares, instead of TMPDIR, which a run may
// be pointed somewhere else (item 225 entry 5).
func (sb *buildScriptSandbox) buildLockDir() string {
	return filepath.Join(sb.home, ".cache", "quickrelay-build")
}

// lockFilesUnder lists the worktree lock files in dir.
func lockFilesUnder(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "quickrelay-build-*.lock"))
	if err != nil {
		t.Fatalf("glob %s: %v", dir, err)
	}
	return files
}

// buildScriptLockFileName is the lock file build.sh derives for the worktree at
// repo: the uid, then the first 16 hex characters of sha256 over the worktree's
// real path. Tests need the exact name when they plant something at the lock
// file itself rather than at the directory holding it.
func buildScriptLockFileName(t *testing.T, repo string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatalf("resolve %s: %v", repo, err)
	}
	sum := sha256.Sum256([]byte(root))
	return fmt.Sprintf("quickrelay-build-%d-%s.lock", os.Getuid(), hex.EncodeToString(sum[:])[:16])
}

// assertNoLockAnywhereUnder walks dir and fails on any worktree lock file, which
// is how a silent fallback to some other location gets caught rather than only
// the location the test happened to think of.
func assertNoLockAnywhereUnder(t *testing.T, dir string) {
	t.Helper()
	assertNoLockWrittenUnder(t, dir)
}

// assertNoLockWrittenUnder is assertNoLockAnywhereUnder with the listed paths
// excluded, for a lock-shaped fixture the test planted itself: a symlink left in
// place because build.sh correctly refused to follow it is not a lock build.sh
// wrote.
func assertNoLockWrittenUnder(t *testing.T, dir string, except ...string) {
	t.Helper()
	skip := make(map[string]bool, len(except))
	for _, path := range except {
		skip[path] = true
	}
	var found []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !skip[path] && strings.HasPrefix(entry.Name(), "quickrelay-build-") && strings.HasSuffix(entry.Name(), ".lock") {
			found = append(found, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	if len(found) != 0 {
		t.Fatalf("build.sh wrote a lock file somewhere unexpected: %v", found)
	}
}

// assertNothingWrittenUnder fails if dir holds anything at all. Where a lock
// could be redirected by a symlink, the escaped file does not always carry the
// worktree lock name, so the link target itself has to stay untouched.
func assertNothingWrittenUnder(t *testing.T, dir string) {
	t.Helper()
	var found []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path != dir {
			rel, relErr := filepath.Rel(dir, path)
			if relErr != nil {
				return relErr
			}
			found = append(found, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	if len(found) != 0 {
		t.Fatalf("build.sh wrote through the symlink into %s: %v", dir, found)
	}
}

// assertExactlyOneRefusalLine fails unless the run printed exactly one non-empty
// line, and that line carries both the refusal's unified prefix and the reason
// naming this case. Plain containment is weaker than it looks: a traceback that
// quotes the message, a warning printed next to it, or a refusal for a different
// reason would all pass, which is how an assertion stops having teeth (item 225
// entry 5, review of b7d9083fd2902d240149b8f3c32a2d197224a40a R3-5).
func assertExactlyOneRefusalLine(t *testing.T, combined, wantPrefix, wantReason string) {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(combined, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("want exactly one refusal line, got %d: %q\nfull output:\n%s", len(lines), lines, combined)
	}
	if !strings.HasPrefix(lines[0], wantPrefix) {
		t.Fatalf("the refusal is not carried by the unified prefix %q:\n%s", wantPrefix, lines[0])
	}
	if wantReason != "" && !strings.Contains(lines[0], wantReason) {
		t.Fatalf("the refusal does not name this case (%s) inside the prefix message:\n%s", wantReason, lines[0])
	}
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

	t.Run("existing plain file under an artifact name", func(t *testing.T) {
		// The name allowlist only inspects the last path segment, so a hand-planted
		// plain file named dist passed every OUT check and the rm -rf deleted it
		// before mkdir -p put a directory in its place (review of e1c8f565f85919787b3a311c885c3301360c4ce9, C1). A file build.sh
		// did not create is not its to reclaim, artifact-named or not.
		sb := newBuildScriptSandbox(t)
		victim := filepath.Join(sb.repo, "dist")
		content := "not a directory: a file someone put here\n"
		if err := os.WriteFile(victim, []byte(content), 0o644); err != nil {
			t.Fatalf("write plain file dist: %v", err)
		}
		combined, code := sb.run("OUT=dist")
		if code != 1 {
			t.Fatalf("OUT=dist over a plain file: exit %d, want 1 from the OUT refusal\n%s", code, combined)
		}
		if !strings.Contains(combined, "拒绝 OUT") || !strings.Contains(combined, "已存在但不是目录") {
			t.Fatalf("OUT=dist over a plain file was not refused with the reason:\n%s", combined)
		}
		// The advice has to stop at redirecting OUT. Telling the user to delete the
		// file would be build.sh recommending they destroy something it never read:
		// the refusal's own point is that reclaiming it is not the script's call
		// (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P3-6). Whole clauses, so dropping either half fails here.
		for _, wantAdvice := range []string{"请把 OUT 改指向一个目录", "删不删请自己确认"} {
			if !strings.Contains(combined, wantAdvice) {
				t.Fatalf("the OUT refusal does not carry this advice (%s):\n%s", wantAdvice, combined)
			}
		}
		if strings.Contains(combined, "或删除该文件") {
			t.Fatalf("the OUT refusal still tells the user to delete a file the script never read:\n%s", combined)
		}
		if strings.Contains(combined, "stub go build reached") {
			t.Fatalf("OUT=dist over a plain file reached the build phase:\n%s", combined)
		}
		info, err := os.Lstat(victim)
		if err != nil {
			t.Fatalf("OUT=dist deleted the plain file despite the refusal: %v", err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("OUT=dist replaced the plain file with a %s", info.Mode())
		}
		after, err := os.ReadFile(victim)
		if err != nil {
			t.Fatalf("read back the plain file: %v", err)
		}
		if string(after) != content {
			t.Fatalf("OUT=dist rewrote the plain file, got %q want %q", after, content)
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
// marker path, also passed to the runs as QSTUB_OVERLAP. The stub also records
// the TMPDIR each run really saw, which assertDistinctTmpdirs checks so a
// TMPDIR-drift case cannot silently degrade into two runs sharing one TMPDIR.
func installOverlapStub(sb *buildScriptSandbox) string {
	marker := filepath.Join(sb.root, "goversioninfo-overlap.marker")
	sb.writeStub("goversioninfo", "#!/bin/sh\n"+
		"printf '%s\\n' \"${TMPDIR-<unset>}\" >> \"$QSTUB_OVERLAP.tmpdirs\"\n"+
		"exec python3 - \"$QSTUB_OVERLAP\" <<'PY'\n"+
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

// assertDistinctTmpdirs reads back what the stubbed goversioninfo processes saw
// and requires at least want distinct TMPDIR values. The premise of every "the
// lock does not follow TMPDIR" case is that the runs really had different
// TMPDIR: commandEnv appends the caller's entries after its own defaults and
// exec.Cmd resolves a duplicated key to the last entry. If that precedence ever
// changed, both runs would get the sandbox TMPDIR and the case would pass while
// testing nothing, so the premise is read from the child's own view instead of
// assumed from the environment the test thinks it built.
func assertDistinctTmpdirs(t *testing.T, marker string, want int) {
	t.Helper()
	raw, err := os.ReadFile(marker + ".tmpdirs")
	if err != nil {
		t.Fatalf("read recorded TMPDIR log: %v", err)
	}
	seen := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line != "" {
			seen[line] = true
		}
	}
	if len(seen) < want {
		t.Fatalf("the build.sh runs saw %d distinct TMPDIR value(s) %v, want at least %d: this run no longer exercises TMPDIR drift",
			len(seen), sortedKeys(seen), want)
	}
}

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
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
// Windows artifacts get their version resources from syso files that go build
// only picks up under fixed names inside cmd/host and cmd/agent. Without
// serialization two runs in the same worktree share those paths, so one run's
// goversioninfo overwrites the other's version resource and an EXIT trap
// deletes the syso the other run still needs. The stub detects overlapping runs
// through an exclusive marker file; two concurrent build.sh runs with different
// OUT must both reach the stubbed go build (exit 43) with no overlap, and no
// lock file may be left in the worktree.
//
// The two runs are handed separate TMPDIR on purpose (item 225 entry 5): a lock
// path derived from TMPDIR is not one lock. A build.sh that put its lock under
// tempfile.gettempdir() let both runs into the critical section at once just
// because TMPDIR drifted, which is the hole this case is red for.
func TestBuildScriptSerializesConcurrentRuns(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	bash := buildScriptNeedsBash(t)
	marker := installOverlapStub(sb)

	// Each run gets its own existing TMPDIR: build.sh also mktemp's the
	// generated versioninfo files under TMPDIR, and a missing directory would
	// fail the run for a reason that has nothing to do with the lock.
	tmpPerOut := map[string]string{
		"dist-a": sb.scratchDir("tmp-a"),
		"dist-b": sb.scratchDir("tmp-b"),
	}
	outs := []string{"dist-a", "dist-b"}
	results := runConcurrentBuildScripts(sb, bash, outs, func(out string) []string {
		return sb.commandEnv("OUT="+out, "QSTUB_OVERLAP="+marker, "TMPDIR="+tmpPerOut[out])
	}, "--version", "1.2.3")
	assertConcurrentSerialized(t, outs, results)
	// The drift this case is about has to have reached the child processes, or
	// this is the old shared-TMPDIR case wearing a different hat.
	assertDistinctTmpdirs(t, marker, 2)
	for i, res := range results {
		// The lock re-exec must pass the original arguments through: the
		// version flag has to survive into the re-executed script.
		if !strings.Contains(string(res.Combined()), "版本信息：1.2.3") {
			t.Fatalf("concurrent run OUT=%s lost --version 1.2.3 across the lock re-exec:\n%s", outs[i], res.Combined())
		}
	}
	// One worktree under one HOME means one lock file, not one per TMPDIR:
	// that shared file is what kept the two runs out of each other above.
	locks := lockFilesUnder(t, sb.buildLockDir())
	if len(locks) == 0 {
		t.Fatalf("build.sh left no lock under the HOME anchor %s, so two runs with different TMPDIR did not share one lock", sb.buildLockDir())
	}
	if len(locks) != 1 {
		t.Fatalf("build.sh created %d lock files for one worktree in %s, want exactly 1: %v", len(locks), sb.buildLockDir(), locks)
	}
	// Walk the worktree instead of stat'ing one invented filename: the lock is
	// named after the repo digest, and a name build.sh never uses would make
	// this check pass no matter where the lock went.
	assertNoLockAnywhereUnder(t, sb.repo)
}

// TestBuildScriptLockAnchoredAtHome pins where the lock lives without needing
// two runs to overlap first: a build whose TMPDIR points elsewhere must still
// take its lock from the HOME anchor and leave nothing in either temp directory.
// This is the deterministic half of item 225 entry 5; the concurrency above is
// the behavioural half.
func TestBuildScriptLockAnchoredAtHome(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	drifted := sb.scratchDir("tmp-drift")
	combined, code := sb.run("OUT=dist-anchor", "TMPDIR="+drifted)
	if code != 43 {
		t.Fatalf("run with TMPDIR=%s: exit %d, want 43 from the stub go build\n%s", drifted, code, combined)
	}
	locks := lockFilesUnder(t, sb.buildLockDir())
	if len(locks) == 0 {
		t.Fatalf("build.sh took no lock under the HOME anchor %s while TMPDIR was %s:\n%s", sb.buildLockDir(), drifted, combined)
	}
	// The anchor is only private if the mode build.sh asked for is the mode that
	// ended up on disk: umask may narrow it, which is fine, but a directory that
	// group or other users can write lets someone swap the lock file underneath a
	// running build (review of e1c8f565f85919787b3a311c885c3301360c4ce9, C2).
	if dirInfo, err := os.Stat(sb.buildLockDir()); err != nil {
		t.Fatalf("stat the lock dir build.sh created: %v", err)
	} else if mode := dirInfo.Mode().Perm(); mode&^0o700 != 0 {
		t.Fatalf("lock dir %s has mode %04o, want 0700 or stricter", sb.buildLockDir(), mode)
	}
	if fileInfo, err := os.Stat(locks[0]); err != nil {
		t.Fatalf("stat the lock file build.sh created: %v", err)
	} else if mode := fileInfo.Mode().Perm(); mode&^0o600 != 0 {
		t.Fatalf("lock file %s has mode %04o, want 0600 or stricter", locks[0], mode)
	}
	if locks := lockFilesUnder(t, drifted); len(locks) != 0 {
		t.Fatalf("build.sh followed TMPDIR into %v; the worktree lock must not move with it", locks)
	}
	if locks := lockFilesUnder(t, sb.tmpDir); len(locks) != 0 {
		t.Fatalf("build.sh locked inside the sandbox default TMPDIR: %v", locks)
	}
	// Same reason as above: walk the worktree for any lock file instead of
	// stat'ing a name build.sh never writes.
	assertNoLockAnywhereUnder(t, sb.repo)
}

// buildScriptCLTInterpreter reports a regular /usr/bin/python3 when this host has
// one. That interpreter (Apple's CommandLineTools build on macOS) creates
// $HOME/Library/Caches/com.apple.python while starting up, so a script that asks
// an interpreter whether HOME exists would get "yes" from the interpreter that
// just made it: verified directly with `env HOME=<missing> /usr/bin/python3
// -c 'print(1)'`, which leaves that directory behind. Anchor cases run against it
// explicitly instead of depending on whichever python3 happens to lead the ambient
// PATH (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P1).
func buildScriptCLTInterpreter() (string, bool) {
	clt := filepath.Join(string(filepath.Separator), "usr", "bin", "python3")
	st, err := os.Stat(clt)
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	return clt, true
}

// python3UnderPath reports which python3 bash resolves under exactly this PATH
// value. It runs through testproc like every other subprocess in this file, so a
// lookup that hangs fails the case instead of the suite.
//
// Prerequisite, stated where it can fail: every case that asks this question needs
// a python3 on PATH. That is the same prerequisite build.sh enforces on itself before
// it touches anything, so this helper reports the gap as a failure with the fix in it
// rather than skipping (review of a966745f84870d2c9ebc7e74bbf8dd07150890c5, T24).
func python3UnderPath(t *testing.T, dir, path string) string {
	t.Helper()
	bash := buildScriptNeedsBash(t)
	res := testproc.Run(t, testproc.Options{
		Budget: buildScriptBudget,
		Dir:    dir,
		Env:    []string{"PATH=" + path},
	}, bash, "-c", "command -v python3")
	if res.ExitCode() != 0 {
		// A missing python3 is a stated prerequisite of these cases, not a reason to
		// skip: build.sh itself refuses at its `command -v python3` check, so a host
		// that cannot answer this question cannot build either, and silently skipping
		// would hide that (review of a966745f84870d2c9ebc7e74bbf8dd07150890c5, T24).
		t.Fatalf("no python3 resolvable under PATH=%q (bash exit %d: %s). These build.sh cases "+
			"require python3 on PATH as a prerequisite - build.sh refuses the same way at its own "+
			"`command -v python3` check - so expose python3 on PATH (brew install python, dnf/apt "+
			"install python3, or the Xcode command line tools on macOS) instead of expecting a skip.",
			path, res.ExitCode(), strings.TrimSpace(string(res.Combined())))
	}
	got := strings.TrimSpace(string(res.Combined()))
	if !filepath.IsAbs(got) || filepath.Base(got) != "python3" {
		t.Fatalf("PATH=%q resolved python3 to %q, want an absolute python3", path, got)
	}
	return filepath.Clean(got)
}

// interpreterLabel turns an interpreter path into something safe to put in a
// subtest name. Go splits subtest names on "/", so embedding "/usr/local/bin/python3"
// makes "-run TestX/HOME_empty_(sandbox_PATH_->_/usr" ambiguous and buries the case
// under phantom nesting. The label keeps the part that distinguishes interpreters
// (usr-bin, usr-local-bin, opt-homebrew-bin) and the full path is still printed by the
// case itself (review of a966745f84870d2c9ebc7e74bbf8dd07150890c5, T23).
func interpreterLabel(path string) string {
	trimmed := strings.Trim(path, string(filepath.Separator))
	trimmed = strings.ReplaceAll(trimmed, string(filepath.Separator), "-")
	return strings.TrimSuffix(trimmed, "-python3")
}

// assertInterpreterResolved checks that the PATH a run actually gets selects the
// interpreter the variant claims. Without it a case could quietly fall back to the
// ambient python3 and pass while covering nothing new. The default variant is
// checked the same way as the forced one, so "both interpreter resolutions" cannot
// degrade into the same hit twice without saying so
// (review of 0ea148b9414164d64463141fafd14f1463109a0b, T6).
func assertInterpreterResolved(t *testing.T, sb *buildScriptSandbox, path, want string) {
	t.Helper()
	if got := python3UnderPath(t, sb.repo, path); got != filepath.Clean(want) {
		t.Fatalf("PATH=%q resolved python3 to %q, want %q", path, got, filepath.Clean(want))
	}
}

// treePaths lists every path under root so a refused run can be held to leaving
// the worktree exactly as it found it.
func treePaths(t *testing.T, root string) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		seen[p] = true
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return seen
}

// assertNoNewPathsUnder fails when anything appeared under root since before was
// taken. An anchor refusal happens before build.sh is allowed to create so much as
// the lock directory, so a run that refuses after writing into the worktree has
// already broken the promise - which is how an interpreter that builds $HOME on
// startup shows up: with HOME relative, python3 drops Library/Caches/com.apple.python
// inside the repository before any check runs (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P1).
func assertNoNewPathsUnder(t *testing.T, before map[string]bool, root string) {
	t.Helper()
	var added []string
	for p := range treePaths(t, root) {
		if !before[p] {
			added = append(added, p)
		}
	}
	if len(added) != 0 {
		sort.Strings(added)
		shown := added
		if len(shown) > 6 {
			shown = shown[:6]
		}
		t.Fatalf("the refused run left %d new path(s) under %s: %v", len(added), root, shown)
	}
}

// TestBuildScriptHomeGuardPrecedesFirstPythonCall pins the ordering that makes the
// anchor decidable at all: every HOME condition bash can check has to be checked
// before the script's first python3 call, because that call may itself create HOME
// (Apple's CLT interpreter writes $HOME/Library/Caches/com.apple.python while
// starting up). Moving the guard below the interpreter would make "HOME does not
// exist" unobservable on those hosts, and the refusal would be reached only by
// whichever python3 happens to lead PATH.
func TestBuildScriptHomeGuardPrecedesFirstPythonCall(t *testing.T) {
	src, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatalf("read build.sh: %v", err)
	}
	script := string(src)
	lines := strings.Split(script, "\n")
	guardAt := -1
	firstPython := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if guardAt < 0 && strings.HasPrefix(trimmed, "[ -d \"$HOME\" ] || refuse_anchor") {
			guardAt = i
		}
		if firstPython < 0 && (strings.Contains(trimmed, "python3 -c ") ||
			strings.Contains(trimmed, "python3 - <<") ||
			strings.Contains(trimmed, "python3 \"")) &&
			!strings.HasPrefix(trimmed, "command -v python3") {
			firstPython = i
		}
		if guardAt >= 0 && firstPython >= 0 {
			break
		}
	}
	if guardAt < 0 {
		t.Fatal("build.sh no longer checks that HOME is an existing directory in bash")
	}
	if firstPython < 0 {
		t.Fatal("no python3 invocation found in build.sh; this pin has lost its subject")
	}
	if guardAt > firstPython {
		t.Fatalf("the HOME existence guard is at line %d but the first python3 call is at line %d: the interpreter can create HOME before the script judges it", guardAt+1, firstPython+1)
	}
	// The anchor wording has one definition, shared by the bash guard and every
	// python refuse() call, so the two cannot drift apart (same rule as
	// LOCK_FCTL_MSG).
	if got := strings.Count(script, "build.sh: 并发锁锚点不可用："); got != 1 {
		t.Fatalf("the anchor refusal prefix is written out %d times in build.sh, want exactly 1 (it has to come from LOCK_ANCHOR_PREFIX)", got)
	}
	if got := strings.Count(script, "；不退回临时目录、也不在无锁状态下继续构建"); got != 1 {
		t.Fatalf("the anchor refusal suffix is written out %d times in build.sh, want exactly 1", got)
	}
	if got := strings.Count(script, "export LOCK_ANCHOR_PREFIX="); got != 1 {
		t.Fatalf("LOCK_ANCHOR_PREFIX is exported %d times, want exactly 1", got)
	}
}

// TestBuildScriptFailsWhenLockAnchorUnusable pins what happens when the anchor
// cannot be used: name the reason and stop. Falling back to a temp directory
// would reopen the drift this lock exists to close, and building without a lock
// would break the promise build.sh makes about never running unlocked, so an
// unusable anchor has to end the run before it reaches go build, and it has to
// leave a lock file nowhere in the sandbox.
//
// The anchor has to be a location the whole per-user rule can stand on, so the
// cases cover a HOME that is not absolute and a HOME that sits inside the
// worktree
// (item 225 entry 5, review of 5bee8efbd34bd6a1a109034f6929b4a824791819, P3): a relative HOME would be resolved
// against whatever directory build.sh happens to run from, which moves the
// anchor per invocation and puts it back inside the worktree it must not touch.
func TestBuildScriptFailsWhenLockAnchorUnusable(t *testing.T) {
	// Both variants are resolved up front so the subtest names can carry the
	// interpreter each one really hits. On a host where the ambient PATH already
	// leads to /usr/bin/python3 - which includes CI's ubuntu runner - the two
	// variants are the same interpreter, and the names say "same interpreter"
	// instead of implying two distinct hits
	// (review of 0ea148b9414164d64463141fafd14f1463109a0b, T6).
	clt, haveCLT := buildScriptCLTInterpreter()
	sandboxHit := python3UnderPath(t, t.TempDir(), os.Getenv("PATH"))
	type anchorVariant struct {
		label     string
		forcedCLT bool
		wantHit   string
	}
	variants := []anchorVariant{{label: "sandbox PATH -> " + interpreterLabel(sandboxHit), wantHit: sandboxHit}}
	switch {
	case !haveCLT:
		variants = append(variants, anchorVariant{
			label: "CLT python3 first -> absent", forcedCLT: true, wantHit: sandboxHit})
	case filepath.Clean(clt) == sandboxHit:
		variants = append(variants, anchorVariant{
			label:     "CLT python3 first -> same " + interpreterLabel(filepath.Clean(clt)),
			forcedCLT: true, wantHit: filepath.Clean(clt)})
	default:
		variants = append(variants, anchorVariant{
			label:     "CLT python3 first -> " + interpreterLabel(filepath.Clean(clt)),
			forcedCLT: true, wantHit: filepath.Clean(clt)})
	}
	for _, tc := range []struct {
		name string
		home func(sb *buildScriptSandbox) string
		// wantReason is the part of the refusal that names this specific cause,
		// so a run that refuses for an unrelated reason cannot pass either.
		wantReason string
	}{
		{name: "HOME empty", home: func(*buildScriptSandbox) string { return "" }, wantReason: "未设置或为空"},
		{name: "HOME missing", home: func(sb *buildScriptSandbox) string {
			return filepath.Join(sb.root, "no-such-home")
		}, wantReason: "不是已存在的目录"},
		// A directory bash cannot enter still satisfies `[ -d ]`, so resolving it
		// has to fail loudly instead of letting the run continue on a path the
		// script never actually saw (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P1 guard).
		{name: "HOME cannot be entered", home: func(sb *buildScriptSandbox) string {
			if os.Geteuid() == 0 {
				sb.t.Skip("running as root: mode 0000 does not block traversal")
			}
			// Kept outside sb.root on purpose: the whole-sandbox lock scan cannot
			// traverse a 0000 directory, and that unreadability is the fixture, not a
			// gap in the scan.
			dir := filepath.Join(sb.t.TempDir(), "home-no-traverse")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				sb.t.Fatalf("mkdir %s: %v", dir, err)
			}
			if err := os.Chmod(dir, 0o000); err != nil {
				sb.t.Fatalf("chmod %s 0000: %v", dir, err)
			}
			// t.TempDir removal needs the fixture traversable again.
			sb.t.Cleanup(func() { os.Chmod(dir, 0o755) })
			return dir
		}, wantReason: "无法解析"},
		{name: "HOME is a file", home: func(sb *buildScriptSandbox) string {
			file := filepath.Join(sb.root, "home-is-a-file")
			if err := os.WriteFile(file, []byte("not a directory\n"), 0o644); err != nil {
				sb.t.Fatalf("write %s: %v", file, err)
			}
			return file
		}, wantReason: "不是已存在的目录"},
		{name: "HOME relative", home: func(*buildScriptSandbox) string { return "." }, wantReason: "不是绝对路径"},
		{name: "HOME inside the worktree", home: func(sb *buildScriptSandbox) string {
			dir := filepath.Join(sb.repo, "home-inside-worktree")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				sb.t.Fatalf("mkdir %s: %v", dir, err)
			}
			return dir
		}, wantReason: "工作区"},
		{name: "HOME is the filesystem root", home: func(*buildScriptSandbox) string { return "/" }, wantReason: "文件系统根目录"},
		{name: "HOME is read-only", home: func(sb *buildScriptSandbox) string {
			if os.Geteuid() == 0 {
				sb.t.Skip("running as root: a 0500 home is still writable")
			}
			if err := os.Chmod(sb.home, 0o500); err != nil {
				sb.t.Fatalf("chmod home 0500: %v", err)
			}
			// t.TempDir removal needs the directory writable again.
			sb.t.Cleanup(func() { os.Chmod(sb.home, 0o755) })
			return sb.home
		}, wantReason: "无法创建锁目录"},
	} {
		// Every anchor case runs under both interpreter resolutions: a refusal that
		// only holds while a Homebrew/python.org build is first on PATH is not the
		// guarantee the anchor claims to make.
		for _, variant := range variants {
			t.Run(tc.name+" ("+variant.label+")", func(t *testing.T) {
				sb := newBuildScriptSandbox(t)
				home := tc.home(sb)
				env := []string{"OUT=dist", "HOME=" + home}
				// The PATH commandEnv hands a run: stub dir first, then the ambient
				// PATH. The stub dir holds go and goversioninfo only, so it cannot
				// shadow python3 - and if it ever does, the read-back below reports it.
				runPath := sb.stubPath + string(os.PathListSeparator) + os.Getenv("PATH")
				if variant.forcedCLT {
					if !haveCLT {
						t.Skip("no regular /usr/bin/python3 on this host")
					}
					runPath = sb.stubPath + string(os.PathListSeparator) + filepath.Dir(clt) +
						string(os.PathListSeparator) + os.Getenv("PATH")
					env = append(env, "PATH="+runPath)
				}
				assertInterpreterResolved(t, sb, runPath, variant.wantHit)
				// The name carries a slash-free label; the log carries the path it came from.
				t.Logf("run PATH=%s resolves python3 to %s", runPath, variant.wantHit)
				before := treePaths(t, sb.repo)
				combined, code := sb.run(env...)
				// No fallback: not in the sandbox temp dir, not in the worktree,
				// not anywhere else under the sandbox root. Checked before the exit
				// code so a run that silently moved the lock reports where it moved it.
				assertNoLockAnywhereUnder(t, sb.root)
				// The anchor refusal is this one branch's own exit code, not merely
				// "something failed": a run that died of an unrelated error would also
				// be non-zero and not 43 (item 225 entry 5, review of b7d9083fd2902d240149b8f3c32a2d197224a40a R3-5).
				if code != 1 {
					t.Fatalf("HOME=%q: exit %d, want 1 from the lock anchor refusal\n%s", home, code, combined)
				}
				assertExactlyOneRefusalLine(t, combined, "build.sh: 并发锁锚点不可用：", tc.wantReason)
				// A run that refuses has to refuse before it touches anything: if the
				// interpreter it calls first can create HOME (and, with a relative HOME,
				// a cache tree inside the worktree), the refusal arrived too late to be
				// the guard it claims to be (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P1).
				assertNoNewPathsUnder(t, before, sb.repo)
			})
		}
	}
}

// TestBuildScriptRefusesSymlinkedLockPath pins that the lock anchor cannot be
// redirected out of HOME by a symlink planted before the run (item 225 entry 5,
// review of 5bee8efbd34bd6a1a109034f6929b4a824791819, P2; the case was added by
// the matching fix commit 32454852d1ae2a3f6e0ef966fdd41761aca5dddd).
// realpath() on HOME alone is not enough: $HOME/.cache,
// $HOME/.cache/quickrelay-build, or the lock file itself may already be a link
// pointing somewhere else, and following it would put the "stable per-user
// anchor" wherever an attacker or a stale dotfiles setup chose, while the
// resolved path still looked like it was inside HOME. build.sh has to refuse
// non-zero, name the link, and leave no lock outside HOME.
func TestBuildScriptRefusesSymlinkedLockPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		// link plants the symlink and returns the directory the run must not
		// write through, the link path itself so the walk below can exclude a
		// fixture the test planted rather than a file build.sh wrote, and the
		// target the link was pointed at, which has to still be what it points at.
		link func(sb *buildScriptSandbox) (outside, planted, target string)
		// wantPrefix/wantReason pin which refusal branch fired, and wantAdvice
		// pins that the anchor refusal tells the user what to do about it
		// (item 225 entry 5, review of b7d9083fd2902d240149b8f3c32a2d197224a40a R3-10):
		// someone who deliberately symlinked ~/.cache onto a large volume is
		// refused outright, so the message has to carry the way out. Each entry is
		// a whole clause rather than a word shared by several clauses, so dropping
		// either half of the remedy fails the case instead of matching the other
		// half (review of e1c8f565f85919787b3a311c885c3301360c4ce9 D3).
		wantPrefix string
		wantReason string
		wantAdvice []string
		// wantCacheSymlink is what $HOME/.cache itself has to still be afterwards:
		// the second case plants the link there, the others build under a real one.
		wantCacheSymlink bool
	}{
		{
			// The lock directory itself: makedirs(exist_ok=True) accepts a
			// pre-existing symlink, and os.open then writes through it.
			name:       "lock dir is a symlink",
			wantPrefix: "build.sh: 并发锁锚点不可用：",
			wantReason: "是符号链接",
			wantAdvice: []string{
				"请把 HOME 指向那个卷上的真实目录",
				"或把这一级换回 HOME 下的真实目录",
			},
			wantCacheSymlink: false,
			link: func(sb *buildScriptSandbox) (string, string, string) {
				outside := sb.scratchDir("outside")
				if err := os.MkdirAll(filepath.Join(sb.home, ".cache"), 0o755); err != nil {
					sb.t.Fatalf("mkdir .cache: %v", err)
				}
				if err := os.Symlink(outside, sb.buildLockDir()); err != nil {
					sb.t.Fatalf("symlink lock dir: %v", err)
				}
				return outside, sb.buildLockDir(), outside
			},
		},
		{
			// A parent component: the whole cache tree moves, so the lock dir
			// does not even exist as a real directory under HOME.
			name:       "cache parent is a symlink",
			wantPrefix: "build.sh: 并发锁锚点不可用：",
			wantReason: "是符号链接",
			wantAdvice: []string{
				"请把 HOME 指向那个卷上的真实目录",
				"或把这一级换回 HOME 下的真实目录",
			},
			wantCacheSymlink: true,
			link: func(sb *buildScriptSandbox) (string, string, string) {
				outside := sb.scratchDir("outside")
				if err := os.Symlink(outside, filepath.Join(sb.home, ".cache")); err != nil {
					sb.t.Fatalf("symlink .cache: %v", err)
				}
				return outside, filepath.Join(sb.home, ".cache"), outside
			},
		},
		{
			// Only the lock file: the directory is real, so the directory check
			// passes and the escape happens at open() time.
			name:             "lock file is a symlink",
			wantPrefix:       "build.sh: 无法打开并发锁文件",
			wantReason:       "该路径是符号链接",
			wantCacheSymlink: false,
			link: func(sb *buildScriptSandbox) (string, string, string) {
				outside := sb.scratchDir("outside")
				if err := os.MkdirAll(sb.buildLockDir(), 0o700); err != nil {
					sb.t.Fatalf("mkdir lock dir: %v", err)
				}
				link := filepath.Join(sb.buildLockDir(), buildScriptLockFileName(t, sb.repo))
				target := filepath.Join(outside, "redirected.lock")
				if err := os.Symlink(target, link); err != nil {
					sb.t.Fatalf("symlink lock file: %v", err)
				}
				return outside, link, target
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Skip before planting anything: creating a symlink needs privileges
			// on Windows, where this script is not exercised at all.
			buildScriptNeedsBash(t)
			sb := newBuildScriptSandbox(t)
			outside, planted, target := tc.link(sb)
			combined, code := sb.run("OUT=dist")
			// Checked first so the failure names the escaped file instead of only
			// the exit code the run happened to return. The link target has to stay
			// empty: a lock redirected through a symlink does not always carry the
			// worktree lock name.
			assertNothingWrittenUnder(t, outside)
			// The symlink refusal is the lock anchor branch's own exit code and its
			// own message (item 225 entry 5, review of b7d9083fd2902d240149b8f3c32a2d197224a40a R3-5):
			// "non-zero, not 43, mentions 符号链接" would also be
			// satisfied by an unrelated failure that happens to use the word.
			if code != 1 {
				t.Fatalf("%s: exit %d, want 1 from the symlink refusal\n%s", tc.name, code, combined)
			}
			assertExactlyOneRefusalLine(t, combined, tc.wantPrefix, tc.wantReason)
			for _, advice := range tc.wantAdvice {
				if !strings.Contains(combined, advice) {
					t.Fatalf("%s: the refusal forbids the symlink but does not carry this remedy (%s):\n%s", tc.name, advice, combined)
				}
			}
			// Refuse, do not relocate and do not "repair": nothing is written under
			// HOME's lock tree and no lock file of build.sh's own appears anywhere
			// in the sandbox. The planted link is excluded from the walk because the
			// test put it there; that exclusion is exactly why the link itself has to
			// be checked below instead of only being skipped here.
			assertNoLockWrittenUnder(t, sb.root, planted)
			// The refusal has to leave the user's link alone: still a symlink, still
			// pointing at the same target. Deleting it, replacing it with a real
			// directory, or retargeting it would all be a "repair" build.sh never
			// asked to do, and it would silently move the user's cache tree
			// (item 225 entry 5, review of b7d9083fd2902d240149b8f3c32a2d197224a40a R3-6).
			info, err := os.Lstat(planted)
			if err != nil {
				t.Fatalf("%s: the planted symlink is gone after the refusal: %v", tc.name, err)
			}
			if info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("%s: build.sh replaced the planted symlink %s with a %s", tc.name, planted, info.Mode())
			}
			got, err := os.Readlink(planted)
			if err != nil {
				t.Fatalf("%s: readlink %s: %v", tc.name, planted, err)
			}
			if got != target {
				t.Fatalf("%s: build.sh retargeted the planted symlink: %q -> %q, want %q", tc.name, planted, got, target)
			}
			// And the component above the planted link has to still be the user's,
			// with the same shape it had: a real directory created where a link stood
			// would read as a healthy anchor, and a link swapped for a directory would
			// move every other cache file along with it.
			cache := filepath.Join(sb.home, ".cache")
			cacheInfo, err := os.Lstat(cache)
			if err != nil {
				t.Fatalf("%s: %s disappeared: %v", tc.name, cache, err)
			}
			if tc.wantCacheSymlink != (cacheInfo.Mode()&os.ModeSymlink != 0) {
				t.Fatalf("%s: %s is now %s, want symlink=%v after the refusal",
					tc.name, cache, cacheInfo.Mode(), tc.wantCacheSymlink)
			}
		})
	}
}

// TestBuildScriptRefusesInsecurePreexistingLockDir pins what build.sh accepts as
// an already existing lock directory (review of e1c8f565f85919787b3a311c885c3301360c4ce9, C2). os.makedirs with exist_ok=True
// leaves an existing directory's owner and mode alone, so the 0700 the script
// asks for only describes a directory it created itself. A lock directory that
// group or other users can write is not usable: whoever holds that write bit can
// move the lock file (or the whole directory) to another inode while a build is
// running, and two builds then flock two different files while each believes it
// owns the worktree lock. build.sh must refuse the wide directory and leave it
// exactly as it found it, and a private or merely world-readable one must still
// work.
//
// This case covers the writable-bit half of the pre-existing-directory check. The
// owner half is a case of its own: TestBuildScriptRefusesLockDirOwnedByAnotherUser
// drives the real comparison through the script's own sitecustomize channel by
// replacing os.geteuid, so that refuse path is exercised end to end
// (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P3-7). What no case here can produce is the world state of a
// directory that really belongs to another uid - chown to a foreign uid is
// root-only - and that limit is registered in docs/known-limitations.md, section
// 「构建锁的 `HOME` 锚点可被同权限进程搬迁」, not in docs/build.md.
func TestBuildScriptRefusesInsecurePreexistingLockDir(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       os.FileMode
		wantReason string // empty means build.sh has to accept this directory
	}{
		{name: "world writable", mode: 0o777, wantReason: "同组或其他用户可以写入"},
		{name: "group writable", mode: 0o775, wantReason: "同组或其他用户可以写入"},
		{name: "other writable only", mode: 0o702, wantReason: "同组或其他用户可以写入"},
		{name: "private mode is accepted", mode: 0o700},
		{name: "world readable but not writable is accepted", mode: 0o755},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := newBuildScriptSandbox(t)
			lockDir := sb.buildLockDir()
			if err := os.MkdirAll(lockDir, 0o755); err != nil {
				t.Fatalf("mkdir the pre-existing lock dir: %v", err)
			}
			// Chmod after MkdirAll: the process umask would otherwise silently
			// narrow the mode this case is about.
			if err := os.Chmod(lockDir, tc.mode); err != nil {
				t.Fatalf("chmod %04o: %v", tc.mode, err)
			}
			combined, code := sb.run("OUT=dist-mode")
			if tc.wantReason == "" {
				if code != 43 {
					t.Fatalf("lock dir mode %04o: exit %d, want 43 from the stub go build\n%s", tc.mode, code, combined)
				}
				if locks := lockFilesUnder(t, lockDir); len(locks) == 0 {
					t.Fatalf("lock dir mode %04o was accepted but no lock landed in it:\n%s", tc.mode, combined)
				}
				if info, err := os.Stat(lockDir); err != nil {
					t.Fatalf("stat the accepted lock dir: %v", err)
				} else if got := info.Mode().Perm(); got != tc.mode {
					t.Fatalf("accepted lock dir mode changed to %04o, want the pre-existing %04o", got, tc.mode)
				}
				return
			}
			if code != 1 {
				t.Fatalf("lock dir mode %04o: exit %d, want 1 from the anchor refusal\n%s", tc.mode, code, combined)
			}
			assertExactlyOneRefusalLine(t, combined, "build.sh: 并发锁锚点不可用：", tc.wantReason)
			if strings.Contains(combined, "stub go build reached") {
				t.Fatalf("lock dir mode %04o reached the build phase:\n%s", tc.mode, combined)
			}
			// Refusing is not the same as repairing: the directory the user planted
			// must be untouched, mode included, and no lock written anywhere.
			if info, err := os.Stat(lockDir); err != nil {
				t.Fatalf("stat the refused lock dir: %v", err)
			} else if got := info.Mode().Perm(); got != tc.mode {
				t.Fatalf("refused lock dir mode changed to %04o, want the planted %04o (build.sh must not chmod behind the user)", got, tc.mode)
			}
			assertNoLockAnywhereUnder(t, sb.root)
		})
	}
}

// TestBuildScriptRefusesLockDirOwnedByAnotherUser drives the ownership branch of the
// lock-directory check (review of e1c8f565f85919787b3a311c885c3301360c4ce9, C2), which until now only had code-path evidence.
// Planting a directory that really belongs to another uid needs privileges this host
// does not have - chown to a foreign uid is root-only - so the mismatch is produced
// through the same sitecustomize channel the missing-fcntl case has used since the
// review of 5bee8efbd34bd6a1a109034f6929b4a824791819: the
// hook replaces os.geteuid, so the uid the script compares against is not the
// directory's owner.
//
// Say exactly what that covers. The directory stays this user's; what changes is the
// identity the script measures itself against. That is still the branch under test,
// because st_uid comes from a real lstat the hook does not touch, and the case pins
// the ordering (ownership is judged before the lock file is opened or anything is
// chmod'd) and the wording. It does not cover a directory that truly belongs to
// somebody else, and this repo does not claim that it does: the shape is unreachable
// on an unprivileged host, which is why it stays a registered gap in
// docs/known-limitations.md rather than being written off as tested (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P3-7).
func TestBuildScriptRefusesLockDirOwnedByAnotherUser(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	bash := buildScriptNeedsBash(t)
	fake := sb.scratchDir("sitecustomize")
	// uid 0 owns nothing in the sandbox, so the planted 0700 directory below is a
	// directory the script must refuse on ownership alone.
	if err := os.WriteFile(filepath.Join(fake, "sitecustomize.py"),
		[]byte("import os\nos.geteuid = lambda: 0\n"), 0o644); err != nil {
		t.Fatalf("write geteuid sitecustomize: %v", err)
	}
	probe := testproc.Run(t, testproc.Options{
		Budget: buildScriptBudget,
		Dir:    sb.repo,
		Env:    sb.commandEnv("PYTHONPATH=" + fake),
	}, bash, "-c", "python3 -c 'import os; print(os.geteuid())'")
	if out := strings.TrimSpace(string(probe.Combined())); probe.ExitCode() != 0 || out != "0" {
		t.Fatalf("the geteuid hook did not take effect for the python3 this run uses (exit %d, output %q), so the assertion below would prove nothing",
			probe.ExitCode(), out)
	}
	dir := sb.buildLockDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	combined, code := sb.run("OUT=dist", "PYTHONPATH="+fake)
	if code != 1 {
		t.Fatalf("lock directory owned by another uid: exit %d, want 1 from the anchor refusal\n%s", code, combined)
	}
	assertExactlyOneRefusalLine(t, combined, "build.sh: 并发锁锚点不可用：", "不是当前用户")
	// The message has to name both sides of the mismatch, otherwise a user with a
	// genuinely foreign-owned directory cannot tell what it found.
	if !strings.Contains(combined, fmt.Sprintf("属主是 uid %d", os.Getuid())) ||
		!strings.Contains(combined, "不是当前用户（uid 0）") {
		t.Fatalf("the refusal does not name the real owner and the effective uid:\n%s", combined)
	}
	if !strings.Contains(combined, "请改用自己拥有的 HOME") {
		t.Fatalf("the ownership refusal gives no way out:\n%s", combined)
	}
	// Refusing must not touch what it refused.
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat the refused lock directory: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Fatalf("refused lock directory mode changed to %04o, want 0700", mode)
	}
	assertNoLockAnywhereUnder(t, sb.root)
}

// TestBuildScriptRefusesUnstatableLockDir drives the anchor branch that sits between
// creating the lock directory and judging it: build.sh lstats that directory to read
// its owner and mode, and when the lstat fails it must refuse with the 「无法检查锁目
// 录 …」 reason rather than carry on with a directory it has not looked at
// (review of 0ea148b9414164d64463141fafd14f1463109a0b, T5).
//
// The channel is the one this file already uses for fcntl and geteuid: inside
// prepare_lock_path, os.lstat is called on the lock directory exactly once, and
// os.path.islink and os.path.lexists swallow OSError, so a hook that raises only for
// an existing path ending in quickrelay-build lands on this branch and nowhere else.
// The marker file is what keeps the case honest: a run in which the hook never took
// effect would otherwise pass on some unrelated failure and read as coverage.
func TestBuildScriptRefusesUnstatableLockDir(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	bash := buildScriptNeedsBash(t)
	fake := sb.scratchDir("sitecustomize-lstat")
	mark := filepath.Join(sb.tmpDir, "lstat-raised.mark")
	hook := `import errno, os

_real = os.lstat


def _hook(path, *args, **kwargs):
    if not args and not kwargs and str(path).endswith("quickrelay-build"):
        try:
            _real(path)
        except OSError:
            pass
        else:
            with open(os.environ["QR7_LSTAT_MARK"], "a") as fh:
                fh.write("raised\n")
            raise PermissionError(errno.EACCES, "simulated lstat failure")
    return _real(path, *args, **kwargs)


os.lstat = _hook
`
	if err := os.WriteFile(filepath.Join(fake, "sitecustomize.py"), []byte(hook), 0o644); err != nil {
		t.Fatalf("write lstat sitecustomize: %v", err)
	}
	if err := os.WriteFile(mark, nil, 0o644); err != nil {
		t.Fatalf("create the lstat marker: %v", err)
	}
	// Precondition, in the same interpreter, environment and working directory the
	// run will get: lstat on an existing quickrelay-build directory has to raise.
	probeDir := filepath.Join(sb.scratchDir("lstat-probe"), "quickrelay-build")
	if err := os.MkdirAll(probeDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", probeDir, err)
	}
	probe := testproc.Run(t, testproc.Options{
		Budget: buildScriptBudget,
		Dir:    sb.repo,
		Env:    sb.commandEnv("PYTHONPATH="+fake, "QR7_LSTAT_MARK="+mark),
	}, bash, "-c", `python3 -c 'import os,sys
try:
    os.lstat(sys.argv[1])
except PermissionError:
    print("raised")
else:
    print("unraised")' "$0"`, probeDir)
	if out := strings.TrimSpace(string(probe.Combined())); probe.ExitCode() != 0 || out != "raised" {
		t.Fatalf("the os.lstat hook did not take effect for the python3 this run uses (exit %d, output %q), so the case below would assert nothing",
			probe.ExitCode(), out)
	}
	// Start the run's evidence fresh so a non-empty marker can only mean this run
	// reached the branch.
	if err := os.WriteFile(mark, nil, 0o644); err != nil {
		t.Fatalf("reset the lstat marker: %v", err)
	}

	combined, code := sb.run("OUT=dist", "PYTHONPATH="+fake, "QR7_LSTAT_MARK="+mark)
	if code != 1 {
		t.Fatalf("lock directory that cannot be inspected: exit %d, want 1 from the anchor refusal\n%s", code, combined)
	}
	assertExactlyOneRefusalLine(t, combined, "build.sh: 并发锁锚点不可用：", "无法检查锁目录")
	dir := sb.buildLockDir()
	if !strings.Contains(combined, dir) {
		t.Fatalf("the refusal does not name the directory it could not inspect:\n%s", combined)
	}
	written, err := os.ReadFile(mark)
	if err != nil {
		t.Fatalf("read the lstat marker: %v", err)
	}
	if len(strings.TrimSpace(string(written))) == 0 {
		t.Fatalf("the run refused without the lstat hook ever firing, so this case did not exercise the branch it names:\n%s", combined)
	}
	// Refusing must not have taken a lock, and must not have tidied up a directory it
	// did not create this run: makedirs happened before the failed inspection, so the
	// directory is there and build.sh leaves it exactly as it found it.
	assertNoLockAnywhereUnder(t, sb.root)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat the lock directory: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Fatalf("lock directory mode changed to %04o by the refused run, want 0700", mode)
	}
}

// TestBuildScriptFcntlUnavailableCreatesNoLockDir pins the probe order when the
// POSIX locking module is missing
// (item 225 entry 5, review of 5bee8efbd34bd6a1a109034f6929b4a824791819, P3). Windows Git
// Bash python3 has no fcntl, so this is the normal path there: the script must
// say so and stop, and it must not have created $HOME/.cache/quickrelay-build
// on the way out. A lock directory that appears next to a failed lock is a
// leftover the user did not ask for, and it makes the next run look like it had
// a working anchor.
//
// The simulation is a sitecustomize that puts None in sys.modules for fcntl,
// which makes `import fcntl` raise ImportError. Not a fake fcntl.py on
// PYTHONPATH: Ubuntu's system python3 (the family CI runs on - this failed there
// with the build running on to exit 43) builds fcntl into the interpreter, and a
// builtin is resolved before any sys.path entry, so a planted module file cannot
// shadow it. The override is checked against the same interpreter, environment
// and working directory build.sh gets, so this test cannot pass by silently
// simulating nothing.
//
// Still a simulation, not a run on real Git Bash: it pins that build.sh probes
// fcntl before it touches the filesystem, and nothing about Windows.
func TestBuildScriptFcntlUnavailableCreatesNoLockDir(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	bash := buildScriptNeedsBash(t)
	fake := sb.scratchDir("fake-pythonpath")
	if err := os.WriteFile(filepath.Join(fake, "sitecustomize.py"),
		[]byte("import sys\nsys.modules['fcntl'] = None\n"), 0o644); err != nil {
		t.Fatalf("write fake sitecustomize: %v", err)
	}
	env := sb.commandEnv("OUT=dist", "PYTHONPATH="+fake)
	probe := testproc.Run(t, testproc.Options{
		Budget: buildScriptBudget,
		Dir:    sb.repo,
		Env:    env,
	}, bash, "-c", "python3 -c 'import fcntl'")
	if code := probe.ExitCode(); code == 0 {
		t.Fatalf("the simulated missing fcntl did not take effect for the python3 this run uses (probe exit %d), so the assertion below would prove nothing:\n%s",
			code, probe.Combined())
	}
	combined, code := sb.run("OUT=dist", "PYTHONPATH="+fake)
	// Exit code 2 and this exact wording already carry the fcntl message; the
	// test pins them so the probe cannot be moved to a new message or code, and
	// pins that this is the only thing the run printed
	// (item 225 entry 5, review of b7d9083fd2902d240149b8f3c32a2d197224a40a R3-5).
	if code != 2 {
		t.Fatalf("fcntl unavailable: exit %d, want 2 from the existing fcntl refusal\n%s", code, combined)
	}
	assertExactlyOneRefusalLine(t, combined, "build.sh: 并发锁需要 POSIX 环境下的 python3", "fcntl 不可用")
	if _, err := os.Stat(sb.buildLockDir()); !os.IsNotExist(err) {
		t.Fatalf("fcntl unavailable: build.sh created the lock directory %s before reporting the missing module (stat err %v)\n%s",
			sb.buildLockDir(), err, combined)
	}
	if _, err := os.Stat(filepath.Join(sb.home, ".cache")); !os.IsNotExist(err) {
		t.Fatalf("fcntl unavailable: build.sh created %s before reporting the missing module (stat err %v)",
			filepath.Join(sb.home, ".cache"), err)
	}
	assertNoLockAnywhereUnder(t, sb.root)

	// What "one definition" means, pinned on the source: this run only ever reaches
	// the first print site (prepare_lock_path probes fcntl before anything else), so
	// the second one - the defensive copy in the re-exec block, unreachable while the
	// same interpreter already imported the module - is covered here and not by
	// behaviour. Saying so out loud, because a doc claiming a behavioural case pinned
	// the single source would be reading more into this test than it does
	// (review of e1c8f565f85919787b3a311c885c3301360c4ce9 D2).
	src, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatalf("read build.sh: %v", err)
	}
	script := string(src)
	if got := strings.Count(script, "并发锁需要 POSIX 环境下的 python3"); got != 1 {
		t.Fatalf("the missing-fcntl wording appears %d times in build.sh, want 1 (only the LOCK_FCTL_MSG definition)", got)
	}
	if got := strings.Count(script, "export LOCK_FCTL_MSG"); got != 1 {
		t.Fatalf("LOCK_FCTL_MSG is exported %d times, want 1", got)
	}
	if got := strings.Count(script, `print(os.environ["LOCK_FCTL_MSG"], file=sys.stderr)`); got != 2 {
		t.Fatalf("the exported wording is printed at %d sites, want the 2 known ones (anchor probe and re-exec block)", got)
	}
}

// TestBuildScriptRefusesWhenLockDirResolvesElsewhere drives the last belt in
// prepare_lock_path: the check that fires when the lock directory resolves to a path
// other than the one the script just built. No outside process can produce that shape
// without also tripping the per-component sweep above it - swapping a parent for a
// symlink is caught there, and the cross-process version of that window is covered by
// the chain-walk cases - so the divergence itself is introduced through the
// sitecustomize channel the script's own python3 loads. That makes this a check that
// the branch works and is reached, not a reproduced race, and the docs say so
// (review of e1c8f565f85919787b3a311c885c3301360c4ce9 D4). Short-circuiting the comparison makes it fail, which is what the earlier
// "no case can reach this branch" note was standing in for.
func TestBuildScriptRefusesWhenLockDirResolvesElsewhere(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	fake := sb.scratchDir("sitecustomize")
	fired := filepath.Join(sb.root, "realpath-patch-fired")
	hook := "import os\nimport os.path\nimport sys\n\n" +
		`if os.environ.get("QR_REALPATH_DIVERGE") == "1":
    _orig = os.path.realpath
    _target = os.path.join(_orig(os.environ["HOME"]), ".cache", "quickrelay-build")

    def _patched(path, *args, **kwargs):
        out = _orig(path, *args, **kwargs)
        if path == _target:
            return out + "-elsewhere"
        return out

    os.path.realpath = _patched
    with open(os.environ["QR_REALPATH_FIRED"], "w") as _fh:
        _fh.write("1\n")
`
	if err := os.WriteFile(filepath.Join(fake, "sitecustomize.py"), []byte(hook), 0o644); err != nil {
		t.Fatalf("write realpath patch: %v", err)
	}
	combined, code := sb.run(
		"OUT=dist-resolve",
		"PYTHONPATH="+fake,
		"QR_REALPATH_DIVERGE=1",
		"QR_REALPATH_FIRED="+fired,
	)
	if _, err := os.Stat(fired); err != nil {
		t.Fatalf("the realpath patch never loaded, so this run tested nothing: %v\n%s", err, combined)
	}
	if code != 1 {
		t.Fatalf("lock directory resolving elsewhere: exit %d, want 1 from the anchor refusal\n%s", code, combined)
	}
	assertExactlyOneRefusalLine(t, combined, "build.sh: 并发锁锚点不可用：", "与预期路径不一致")
	if strings.Contains(combined, "stub go build reached") {
		t.Fatalf("the run built after the lock directory resolved elsewhere:\n%s", combined)
	}
	assertNoLockWrittenUnder(t, sb.root)
}

// assertAnsiCodePageInEffect fails unless the python3 the environment hands
// build.sh really mangles Chinese under the code page the run asked for. Without
// it, a platform that ignored PYTHONIOENCODING would make the escaping cases pass
// while testing nothing - the same reason the fcntl case probes its own
// simulation.
func assertAnsiCodePageInEffect(t *testing.T, sb *buildScriptSandbox, env []string) {
	t.Helper()
	bash := buildScriptNeedsBash(t)
	probe := testproc.Run(t, testproc.Options{
		Budget: buildScriptBudget,
		Dir:    sb.repo,
		Env:    env,
	}, bash, "-c", `python3 -c 'import sys; sys.stderr.write("并发锁")'`)
	if code := probe.ExitCode(); code != 0 {
		t.Fatalf("the code-page probe failed (exit %d), so the escaping premise is untested:\n%s",
			code, probe.Combined())
	}
	if strings.Contains(string(probe.Combined()), "并发锁") {
		t.Fatalf("PYTHONIOENCODING=cp1252 did not take effect for the python3 this run uses (the output still carries the raw text), so the assertion below would prove nothing:\n%s",
			probe.Combined())
	}
}

// TestBuildScriptLockRefusalsStayReadableUnderAnsiCodepage pins that build.sh
// forces UTF-8 on the embedded python before its first python3 call, not only in
// the build phase (item 225 entry 5, review of b7d9083fd2902d240149b8f3c32a2d197224a40a R3-1). A Windows console
// outside a UTF-8 code page is the case that matters: with PYTHONIOENCODING left
// at the ANSI default, every refusal printed before the export line came out as
// "并发..." backslash escapes, so the text docs/i18n.md registers was
// unreadable exactly when a user needed it. Both lock refusals are checked: the
// unusable anchor (exit 1) and the missing fcntl (exit 2).
func TestBuildScriptLockRefusalsStayReadableUnderAnsiCodepage(t *testing.T) {
	const ansiEncoding = "PYTHONIOENCODING=cp1252"

	t.Run("anchor refusal", func(t *testing.T) {
		sb := newBuildScriptSandbox(t)
		env := sb.commandEnv("OUT=dist", "HOME=.", ansiEncoding)
		assertAnsiCodePageInEffect(t, sb, env)
		bash := buildScriptNeedsBash(t)
		res := testproc.Run(t, testproc.Options{
			Budget: buildScriptBudget,
			Dir:    sb.repo,
			Env:    env,
		}, bash, sb.buildPath)
		combined, code := string(res.Combined()), res.ExitCode()
		if code != 1 {
			t.Fatalf("anchor refusal under an ANSI code page: exit %d, want 1\n%s", code, combined)
		}
		assertExactlyOneRefusalLine(t, combined, "build.sh: 并发锁锚点不可用：", "不是绝对路径")
	})

	t.Run("fcntl refusal", func(t *testing.T) {
		sb := newBuildScriptSandbox(t)
		fake := sb.scratchDir("fake-pythonpath")
		if err := os.WriteFile(filepath.Join(fake, "sitecustomize.py"),
			[]byte("import sys\nsys.modules['fcntl'] = None\n"), 0o644); err != nil {
			t.Fatalf("write fake sitecustomize: %v", err)
		}
		env := sb.commandEnv("OUT=dist", "PYTHONPATH="+fake, ansiEncoding)
		assertAnsiCodePageInEffect(t, sb, env)
		bash := buildScriptNeedsBash(t)
		res := testproc.Run(t, testproc.Options{
			Budget: buildScriptBudget,
			Dir:    sb.repo,
			Env:    env,
		}, bash, sb.buildPath)
		combined, code := string(res.Combined()), res.ExitCode()
		if code != 2 {
			t.Fatalf("fcntl refusal under an ANSI code page: exit %d, want 2\n%s", code, combined)
		}
		assertExactlyOneRefusalLine(t, combined, "build.sh: 并发锁需要 POSIX 环境下的 python3", "fcntl 不可用")
	})
}

// TestBuildScriptIgnoresSpoofedLockEnv pins that the serialization cannot be
// turned off by preset environment values: the old _QUICKRELAY_BUILD_LOCKED
// marker is ignored, and a spoofed _QUICKRELAY_BUILD_LOCK_FD is only accepted
// when it provably holds this worktree's lock. Either way two concurrent runs
// must stay serialized and reach the stubbed go build, and a rejected preset
// value is discarded silently (no Python traceback in the output, including a
// value too large for a C int, where os.fstat raises OverflowError).
//
// Both runs drift TMPDIR apart (item 225 entry 5) and the accepted lock is the
// one under the HOME anchor, so a spoof that only proves out against some
// temp-directory path cannot pass. The same path has to serve the acquisition
// and the proof: if the two ever computed different paths, the re-exec would
// reject its own still-held lock and then block acquiring a lock its own
// inherited descriptor owns, which the per-run budget turns into a failure.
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
			tmpPerOut := map[string]string{
				"dist-a": sb.scratchDir("tmp-a"),
				"dist-b": sb.scratchDir("tmp-b"),
			}
			outs := []string{"dist-a", "dist-b"}
			results := runConcurrentBuildScripts(sb, bash, outs, func(out string) []string {
				return sb.commandEnv("OUT="+out, "QSTUB_OVERLAP="+marker, "TMPDIR="+tmpPerOut[out], spoof)
			})
			assertConcurrentSerialized(t, outs, results)
			assertDistinctTmpdirs(t, marker, 2)
			for i, res := range results {
				combined := string(res.Combined())
				if strings.Contains(combined, "Traceback") || strings.Contains(combined, "OverflowError") {
					t.Fatalf("preset %s leaked a Python traceback in OUT=%s:\n%s", spoof, outs[i], combined)
				}
			}
			if locks := lockFilesUnder(t, sb.buildLockDir()); len(locks) != 1 {
				t.Fatalf("preset %s: want exactly one lock under the HOME anchor %s, found %v", spoof, sb.buildLockDir(), locks)
			}
			assertNoLockAnywhereUnder(t, sb.tmpDir)
			for _, dir := range tmpPerOut {
				assertNoLockAnywhereUnder(t, dir)
			}
		})
	}
}

// TestBuildScriptRejectsInheritedFdWithSymlinkedLockPath combines the two
// spoofing surfaces instead of testing each alone
// (item 225 entry 5, review of b7d9083fd2902d240149b8f3c32a2d197224a40a R3-7): an inherited
// _QUICKRELAY_BUILD_LOCK_FD that really holds a lock, plus
// the worktree's lock path replaced by a symlink pointing at that same file. The
// descriptor then matches the link's target, so only a proof that looks at the
// path itself can tell the two apart; either way the run has to refuse rather
// than continue with an unheld lock or write through the link.
func TestBuildScriptRejectsInheritedFdWithSymlinkedLockPath(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	bash := buildScriptNeedsBash(t)
	lockDir := sb.buildLockDir()
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", lockDir, err)
	}
	targetDir := sb.scratchDir("spoof-target")
	target := filepath.Join(targetDir, "spoof.lock")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatalf("write %s: %v", target, err)
	}
	link := filepath.Join(lockDir, buildScriptLockFileName(t, sb.repo))
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s: %v", link, err)
	}
	// A locked, inheritable descriptor on the target, handed over the way a
	// spoofing run would hand it over: the environment value is not trusted by
	// itself, which is what this pins.
	holder := filepath.Join(sb.root, "hold-and-exec.py")
	if err := os.WriteFile(holder, []byte(
		"import fcntl\nimport os\nimport sys\n\n"+
			"fd = os.open(sys.argv[1], os.O_RDWR)\n"+
			"fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"+
			"os.set_inheritable(fd, True)\n"+
			"env = dict(os.environ)\n"+
			"env['_QUICKRELAY_BUILD_LOCK_FD'] = str(fd)\n"+
			"os.execvpe('bash', ['bash', sys.argv[2]], env)\n"), 0o644); err != nil {
		t.Fatalf("write %s: %v", holder, err)
	}
	res := testproc.Run(t, testproc.Options{
		Budget: buildScriptBudget,
		Dir:    sb.repo,
		Env:    sb.commandEnv("OUT=dist"),
	}, bash, "-c", fmt.Sprintf("python3 '%s' '%s' '%s'", holder, target, sb.buildPath))
	combined := string(res.Combined())
	if res.TimedOut {
		t.Fatalf("the run blocked on the spoofed lock instead of refusing:\n%s", combined)
	}
	if code := res.ExitCode(); code != 1 {
		t.Fatalf("inherited fd with a symlinked lock path: exit %d, want 1 from the lock-file refusal\n%s", code, combined)
	}
	assertExactlyOneRefusalLine(t, combined, "build.sh: 无法打开并发锁文件", "该路径是符号链接")
	if strings.Contains(combined, "stub go build reached") {
		t.Fatalf("the spoofed descriptor let the run build while holding no lock on this path:\n%s", combined)
	}
	// The file behind the link stays as the attacker left it: build.sh must not
	// write its pid through the link it just refused, and must leave no lock of
	// its own anywhere except the planted link itself.
	if raw, err := os.ReadFile(target); err != nil {
		t.Fatalf("read %s: %v", target, err)
	} else if len(raw) != 0 {
		t.Fatalf("build.sh wrote %q through the symlinked lock path %s", raw, link)
	}
	assertNoLockWrittenUnder(t, sb.root, link)
}

// moveCacheOutOfHomePython is the filesystem half of the C3 cases
// (review of e1c8f565f85919787b3a311c885c3301360c4ce9): it
// relocates $HOME/.cache/quickrelay-build outside HOME and leaves a symlink in
// its old place, so the lock path string still reads as HOME while the file it
// names lives elsewhere. Swapping the parent component is what the checks taken
// before locking cannot see: they ran earlier, and the final component of the
// lock path was never a link.
const moveCacheOutOfHomePython = `
def move_cache_out_of_home(home, outside):
    import os
    cache = os.path.join(home, ".cache")
    lock_dir = os.path.join(cache, "quickrelay-build")
    if os.path.islink(cache) or not os.path.isdir(lock_dir):
        return False
    os.rename(lock_dir, os.path.join(outside, "quickrelay-build"))
    os.rmdir(cache)
    os.symlink(outside, cache)
    return True
`

// swapHookPython wraps the move above in a sitecustomize module so it runs at the
// start of one chosen python3 process inside a build.sh run. The process is picked
// by the shape of its argv, which build.sh gives each of its embedded scripts
// differently: the locking process is "python3 - <script> <lock path> ..." and the
// inherited-descriptor proof is "python3 - <lock path> <fd>". Keying on argv rather
// than on a sleep is what makes the window deterministic instead of raced; the
// caller asserts the hook fired, so a hook that stopped matching fails the test
// instead of quietly testing nothing.
func swapHookPython(at string) string {
	gate := `sys.argv[1].endswith(".lock")`
	if at == "acquire" {
		gate = `os.path.basename(sys.argv[1]).endswith("build.sh") and len(sys.argv) >= 3 and sys.argv[2].endswith(".lock")`
	}
	return "import os\nimport sys\n" + moveCacheOutOfHomePython + `
if os.environ.get("QR_SWAP_AT") == "` + at + `" and len(sys.argv) >= 2 and ` + gate + `:
    if not move_cache_out_of_home(os.environ["QR_SWAP_HOME"], os.environ["QR_SWAP_OUTSIDE"]):
        sys.stderr.write("SWAP PREMISE FAILED\n")
    else:
        with open(os.environ["QR_SWAP_FIRED"], "w") as fh:
            fh.write("1\n")
`
}

// plantChainSwap writes the hook into a PYTHONPATH directory and returns the extra
// environment for the run, the directory the lock directory gets moved into, and
// the marker file that proves the hook fired.
func plantChainSwap(t *testing.T, sb *buildScriptSandbox, at string) (env []string, outside string, fired string) {
	t.Helper()
	outside = sb.scratchDir("outside-cache")
	fake := sb.scratchDir("sitecustomize")
	fired = filepath.Join(sb.root, "swap-fired")
	if err := os.WriteFile(filepath.Join(fake, "sitecustomize.py"), []byte(swapHookPython(at)), 0o644); err != nil {
		t.Fatalf("write swap sitecustomize: %v", err)
	}
	return []string{
		"PYTHONPATH=" + fake,
		"QR_SWAP_AT=" + at,
		"QR_SWAP_HOME=" + sb.home,
		"QR_SWAP_OUTSIDE=" + outside,
		"QR_SWAP_FIRED=" + fired,
	}, outside, fired
}

// assertChainSwapFired turns the injection premise into a failure, because the
// refusal the cases below expect is only meaningful if the chain really moved.
func assertChainSwapFired(t *testing.T, sb *buildScriptSandbox, fired, combined string) {
	t.Helper()
	if _, err := os.Stat(fired); err != nil {
		t.Fatalf("the swap hook never fired, so this run never opened the window it means to test: %v\n%s", err, combined)
	}
	if info, err := os.Lstat(filepath.Join(sb.home, ".cache")); err != nil {
		t.Fatalf("stat the swapped %s/.cache: %v", sb.home, err)
	} else if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("%s/.cache is %s after the hook, want the planted symlink", sb.home, info.Mode())
	}
}

// chainRefusalComponent extracts the component named in the chain refusal, between
// 「锁目录链上的 」 and 「 在加锁时不是可打开的目录」.
func chainRefusalComponent(t *testing.T, combined string) string {
	t.Helper()
	const marker = "锁目录链上的 "
	const tail = " 在加锁时不是可打开的目录"
	i := strings.Index(combined, marker)
	if i < 0 {
		t.Fatalf("the refusal does not carry the chain wording at all:\n%s", combined)
	}
	rest := combined[i+len(marker):]
	j := strings.Index(rest, tail)
	if j < 0 {
		t.Fatalf("the chain refusal is malformed after the marker:\n%s", combined)
	}
	return rest[:j]
}

// assertChainRefusalNamesPath requires the refused component to be spelled as a path
// the user can act on. The walk builds its labels by joining components one at a
// time, and starting the label empty yields ".cache" - which does not say whose
// cache directory was refused, and reads like a relative path in a message telling
// the user to go fix it (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P3-4).
func assertChainRefusalNamesPath(t *testing.T, combined, homeBase, wantSuffix string) {
	t.Helper()
	comp := chainRefusalComponent(t, combined)
	if !strings.HasPrefix(comp, "/") {
		t.Fatalf("the chain refusal names %q, want an absolute path", comp)
	}
	if !strings.HasSuffix(comp, wantSuffix) {
		t.Fatalf("the chain refusal names %q, want the component ending in %q", comp, wantSuffix)
	}
	if !strings.Contains(comp, homeBase) {
		t.Fatalf("the chain refusal names %q, which does not point back at this run's HOME (%s)", comp, homeBase)
	}
}

// TestBuildScriptRefusesLockDirChainSwappedBeforeAcquire drives the window between
// the anchor checks and the lock: prepare_lock_path sweeps the chain and re-checks
// the resolved path, and a separate python3 process does the opening afterwards. An
// open that only refuses a link at the final component follows a parent swapped in
// between the two, so the lock file is created outside HOME and the run reports a
// lock it does not hold where it says it holds one (review of e1c8f565f85919787b3a311c885c3301360c4ce9, C3).
func TestBuildScriptRefusesLockDirChainSwappedBeforeAcquire(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	bash := buildScriptNeedsBash(t)
	swapEnv, outside, fired := plantChainSwap(t, sb, "acquire")
	res := testproc.Run(t, testproc.Options{
		Budget: buildScriptBudget,
		Dir:    sb.repo,
		Env:    sb.commandEnv(append([]string{"OUT=dist-chain"}, swapEnv...)...),
	}, bash, sb.buildPath)
	combined := string(res.Combined())
	if res.TimedOut {
		t.Fatalf("the run blocked instead of refusing after the lock chain was moved:\n%s", combined)
	}
	assertChainSwapFired(t, sb, fired, combined)
	if code := res.ExitCode(); code != 1 {
		t.Fatalf("lock chain swapped between the anchor checks and the open: exit %d, want 1 from the lock refusal\n%s", code, combined)
	}
	// The harm is the moved lock file: whoever can rewrite HOME would get a run
	// that believes it serialized the worktree while its lock sits in a directory
	// the other process created and can empty.
	if moved := lockFilesUnder(t, filepath.Join(outside, "quickrelay-build")); len(moved) != 0 {
		t.Fatalf("build.sh took its lock outside HOME after the chain was swapped: %v\n%s", moved, combined)
	}
	assertExactlyOneRefusalLine(t, combined, "build.sh: 无法打开并发锁文件", "锁目录链上的")
	assertChainRefusalNamesPath(t, combined, filepath.Base(sb.root), ".cache")
	if strings.Contains(combined, "stub go build reached") {
		t.Fatalf("the run built while its lock had moved outside HOME:\n%s", combined)
	}
	assertNoLockWrittenUnder(t, sb.root)
	// Refusing is not repairing: the link the other process planted stays put.
	if target, err := os.Readlink(filepath.Join(sb.home, ".cache")); err != nil {
		t.Fatalf("readlink %s/.cache: %v", sb.home, err)
	} else if target != outside {
		t.Fatalf("build.sh retargeted the planted %s/.cache: %q, want %q", sb.home, target, outside)
	}
}

// TestBuildScriptRefusesInheritedFdAfterLockDirMovedOutOfHome is the same escape
// through the other door: the descriptor comes from a run that really holds the
// lock, and the chain moves before the run that has to prove it. The proof has to
// be about the path as it is when the proof runs, not about the string handed to
// it, or a moved lock keeps proving out and the run skips locking while believing it
// owns the worktree (review of e1c8f565f85919787b3a311c885c3301360c4ce9, C3).
func TestBuildScriptRefusesInheritedFdAfterLockDirMovedOutOfHome(t *testing.T) {
	sb := newBuildScriptSandbox(t)
	bash := buildScriptNeedsBash(t)
	lockDir := sb.buildLockDir()
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", lockDir, err)
	}
	name := buildScriptLockFileName(t, sb.repo)
	// A locked, inheritable descriptor on the real lock file, handed over the way a
	// spoofing run would hand it over; the chain moves later, inside the run that
	// has to prove the descriptor, so the proof cannot be about a stale view.
	holder := filepath.Join(sb.root, "hold-and-exec.py")
	if err := os.WriteFile(holder, []byte(
		// argv order matters: the hook picks its process by argv shape, so the build
		// script comes first and the lock file second.
		"import fcntl\nimport os\nimport sys\n\n"+
			"fd = os.open(sys.argv[2], os.O_RDWR | os.O_CREAT, 0o600)\n"+
			"fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"+
			"os.set_inheritable(fd, True)\n"+
			"env = dict(os.environ)\n"+
			"env['_QUICKRELAY_BUILD_LOCK_FD'] = str(fd)\n"+
			"os.execvpe('bash', ['bash', sys.argv[1]], env)\n"), 0o644); err != nil {
		t.Fatalf("write %s: %v", holder, err)
	}
	swapEnv, outside, fired := plantChainSwap(t, sb, "proof")
	res := testproc.Run(t, testproc.Options{
		Budget: buildScriptBudget,
		Dir:    sb.repo,
		Env:    sb.commandEnv(append([]string{"OUT=dist"}, swapEnv...)...),
	}, bash, "-c", fmt.Sprintf("python3 '%s' '%s' '%s'", holder, sb.buildPath, filepath.Join(lockDir, name)))
	combined := string(res.Combined())
	if res.TimedOut {
		t.Fatalf("the run blocked after the lock directory was moved:\n%s", combined)
	}
	assertChainSwapFired(t, sb, fired, combined)
	if strings.Contains(combined, "SWAP PREMISE FAILED") {
		t.Fatalf("the swap could not move the lock directory, so this case tested nothing:\n%s", combined)
	}
	if code := res.ExitCode(); code != 1 {
		t.Fatalf("inherited fd whose lock directory was moved out of HOME: exit %d, want 1 from the lock refusal\n%s", code, combined)
	}
	assertExactlyOneRefusalLine(t, combined, "build.sh: 无法打开并发锁文件", "锁目录链上的")
	assertChainRefusalNamesPath(t, combined, filepath.Base(sb.root), ".cache")
	if strings.Contains(combined, "stub go build reached") {
		t.Fatalf("the moved lock still proved out, so the run built believing it held the worktree:\n%s", combined)
	}
	assertNoLockWrittenUnder(t, sb.root, filepath.Join(outside, "quickrelay-build", name))
}

// TestBuildScriptLockProofUsesLstat pins the shape of the inherited-descriptor
// proof: it has to lstat the lock file through a descriptor of the chain that was
// opened component by component with O_NOFOLLOW, so neither a lock file swapped for
// a symlink to the very file the descriptor holds, nor a parent component swapped
// for a symlink, can prove out against its own target (review of b7d9083fd2902d240149b8f3c32a2d197224a40a
// and review of e1c8f565f85919787b3a311c885c3301360c4ce9).
//
// The lstat half of this is a wiring pin and that is deliberate: a few lines further
// down the same block opens the lock file with O_NOFOLLOW, and that probe fails for
// any symlinked final component. Reading the path with stat instead of lstat
// therefore changes nothing a black-box run can observe - both variants end in the
// same refusal with the same exit code - so the behavioural cases above cover the
// outcome while only the source keeps this redundancy in place. The chain walk is
// the opposite: it is what makes the moved-parent case observable, and it has a
// behavioural case each for the locking process and the proof, so what is pinned
// here is only that both blocks still carry a copy of the same walk.
func TestBuildScriptLockProofUsesLstat(t *testing.T) {
	src, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatalf("read build.sh: %v", err)
	}
	script := string(src)
	if !strings.Contains(script, "current = os.lstat(lock_name, dir_fd=dir_fd)") {
		t.Fatalf("build.sh no longer lstats the lock file through the verified directory descriptor")
	}
	if strings.Contains(script, "current = os.stat(") {
		t.Fatalf("build.sh proves the inherited descriptor with stat, which follows a swapped lock path")
	}
	// Both python blocks run in their own process, so the walk exists twice on
	// purpose. If one copy is dropped, that block is back to trusting the path
	// string, and no behavioural case would notice from the outside.
	if got := strings.Count(script, "def open_verified_dir(path):"); got != 2 {
		t.Fatalf("build.sh defines the verified chain walk %d times, want 2 (the locking block and the inherited-descriptor proof)", got)
	}
	if got := strings.Count(script, "dir_fd = open_verified_dir("); got != 2 {
		t.Fatalf("build.sh opens the verified chain %d times, want 2 (the locking block and the inherited-descriptor proof)", got)
	}
	for _, stale := range []string{"os.open(lock_path,", "os.lstat(lock_path)"} {
		if strings.Contains(script, stale) {
			t.Fatalf("build.sh still touches the lock path by string (%s) where it must go through the verified descriptor", stale)
		}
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
			// The lock anchor is a prerequisite of every run, so it belongs where
			// the other prerequisites are documented instead of only in the
			// comments and docs
			// (item 225 entry 5, review of 5bee8efbd34bd6a1a109034f6929b4a824791819, P3).
			if !strings.Contains(combined, "并发锁") || !strings.Contains(combined, "绝对路径") {
				t.Fatalf("relative --help %q does not document the concurrency lock and its HOME prerequisite:\n%s",
					tc.arg, combined)
			}
			// Each of these is a judgement build.sh actually makes now, so the header
			// has to say it: OUT must be a directory (review of e1c8f565f85919787b3a311c885c3301360c4ce9, C1), a pre-existing lock
			// directory is checked for owner and writable bits (review of e1c8f565f85919787b3a311c885c3301360c4ce9, C2), the lock is
			// taken by opening the chain one component at a time refusing links
			// (review of e1c8f565f85919787b3a311c885c3301360c4ce9 C3), and HOME is judged by bash before the first python3 call
			// (review of 76b49ad6f63243d4bf86d890466f163b22aa2a47, P1).
			// Whole clauses, not keywords, so dropping one line fails here.
			for _, want := range []string{
				"已存在的 OUT 必须是目录",
				"由 bash 在任何 python3 调用之前判定",
				"属主是当前用户",
				"沿链逐级以拒绝符号链接的方式打开目录",
			} {
				if !strings.Contains(combined, want) {
					t.Fatalf("relative --help %q does not document this delivered behaviour (%s):\n%s",
						tc.arg, want, combined)
				}
			}
		})
	}
}
