package quickrelay_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/testproc"
)

// workflowStepScript returns the indented `run: |` block of the step named
// name in a GitHub Actions workflow file. It is a deliberately small reader
// for the subset of YAML this repository's workflows use (a `- name:` line
// followed later by `run: |` and an indented block), not a YAML parser.
func workflowStepScript(t *testing.T, workflow, name string) string {
	t.Helper()
	lines := strings.Split(workflow, "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "- name: "+name) {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("workflow step %q not found", name)
	}
	runIdx := -1
	for i := start + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "- name:") {
			break
		}
		if strings.HasPrefix(trimmed, "run: |") {
			runIdx = i
			break
		}
	}
	if runIdx < 0 {
		t.Fatalf("step %q has no `run: |` block", name)
	}
	runIndent := len(lines[runIdx]) - len(strings.TrimLeft(lines[runIdx], " "))
	var block []string
	for i := runIdx + 1; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			block = append(block, "")
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent <= runIndent {
			break
		}
		block = append(block, line)
	}
	minIndent := -1
	for _, line := range block {
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if minIndent < 0 || indent < minIndent {
			minIndent = indent
		}
	}
	if minIndent < 0 {
		t.Fatalf("step %q has an empty run block", name)
	}
	for i, line := range block {
		if strings.TrimSpace(line) == "" {
			block[i] = ""
			continue
		}
		block[i] = strings.TrimRight(line[minIndent:], " ")
	}
	return strings.Join(block, "\n") + "\n"
}

// workflowStepBlock returns the raw text of the step named name up to the next
// step, for assertions about its keys (env, if, with).
func workflowStepBlock(t *testing.T, workflow, name string) string {
	t.Helper()
	lines := strings.Split(workflow, "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "- name: "+name) {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("workflow step %q not found", name)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "- name:") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

type workflowRunResult struct {
	output   string
	exitCode int
	outputs  map[string]string
	summary  string
}

// workflowStepBudget bounds one extracted release-workflow step run. The step
// shells out to `go run ./cmd/checkurl`: measured on the development machine
// under extreme ambient load, 0.33-1.23s warm and 9.79s for the first call
// while the validator compiles (the package's slowest observed step; the
// whole 40-step test measured 14.00s). 60s is about 6x the cold-compile worst
// - the margin ratio #39 used - so a slower CI runner still fits, while a
// wedged go build (module cache lock, proxy stall) fails this case with the
// step's output instead of hanging the package (item 202).
const workflowStepBudget = 60 * time.Second

func runWorkflowStep(t *testing.T, script string, env map[string]string) workflowRunResult {
	t.Helper()
	bash := buildScriptNeedsBash(t)
	dir := t.TempDir()
	outFile := filepath.Join(dir, "github_output")
	summaryFile := filepath.Join(dir, "summary")
	if err := os.WriteFile(outFile, nil, 0o644); err != nil {
		t.Fatalf("create GITHUB_OUTPUT: %v", err)
	}
	if err := os.WriteFile(summaryFile, nil, 0o644); err != nil {
		t.Fatalf("create GITHUB_STEP_SUMMARY: %v", err)
	}
	scriptFile := filepath.Join(dir, "step.sh")
	if err := os.WriteFile(scriptFile, []byte("set -euo pipefail\n"+script), 0o644); err != nil {
		t.Fatalf("write step script: %v", err)
	}
	cmdEnv := []string{}
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		switch key {
		case "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_REF_TYPE", "GITHUB_REF_NAME", "GITHUB_SHA", "QUICKRELAY_SERVER_URL":
			continue
		}
		cmdEnv = append(cmdEnv, kv)
	}
	cmdEnv = append(cmdEnv, "GITHUB_OUTPUT="+outFile, "GITHUB_STEP_SUMMARY="+summaryFile)
	for k, v := range env {
		cmdEnv = append(cmdEnv, k+"="+v)
	}
	// Run from the module root like GitHub does: the step shells out to the
	// in-repo Go validator (go run ./cmd/checkurl), which needs the go.mod
	// above it. Only the outputs, which are absolute temp paths, are written.
	repoRoot, err := os.Getwd()
	if err != nil {
		t.Fatalf("resolve working directory: %v", err)
	}
	res := testproc.Run(t, testproc.Options{Budget: workflowStepBudget, Dir: repoRoot, Env: cmdEnv}, bash, scriptFile)
	out := string(res.Combined())
	run := workflowRunResult{output: out, exitCode: res.ExitCode()}
	outputs, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read GITHUB_OUTPUT: %v", err)
	}
	run.outputs = map[string]string{}
	for _, line := range strings.Split(string(outputs), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			run.outputs[key] = value
		}
	}
	summary, err := os.ReadFile(summaryFile)
	if err != nil {
		t.Fatalf("read GITHUB_STEP_SUMMARY: %v", err)
	}
	run.summary = string(summary)
	return run
}

// TestReleaseWorkflowRequiresServerURL pins the release workflow's server URL
// gating: a tag release with an empty QUICKRELAY_SERVER_URL must fail before
// building (an unbaked host exits on startup), while workflow_dispatch may
// build without it only if the artifacts are marked as not deliverable and the
// Release step is gated on has_server_url. The step's actual shell block is
// extracted from the workflow and executed here, so editing the YAML changes
// what runs.
func TestReleaseWorkflowRequiresServerURL(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatalf("read release.yml: %v", err)
	}
	workflow := string(raw)
	script := workflowStepScript(t, workflow, "Resolve build metadata")

	base := map[string]string{
		"GITHUB_SHA": "abc1234def5678",
	}

	t.Run("tag with empty server url fails", func(t *testing.T) {
		env := map[string]string{
			"GITHUB_REF_TYPE":       "tag",
			"GITHUB_REF_NAME":       "v1.2.3",
			"QUICKRELAY_SERVER_URL": "",
			"GITHUB_SHA":            base["GITHUB_SHA"],
		}
		res := runWorkflowStep(t, script, env)
		if res.exitCode == 0 {
			t.Fatalf("tag release with empty QUICKRELAY_SERVER_URL exited 0; output:\n%s", res.output)
		}
		if !strings.Contains(res.output, "QUICKRELAY_SERVER_URL") {
			t.Fatalf("failure output does not name QUICKRELAY_SERVER_URL:\n%s", res.output)
		}
	})

	t.Run("tag with server url succeeds", func(t *testing.T) {
		env := map[string]string{
			"GITHUB_REF_TYPE":       "tag",
			"GITHUB_REF_NAME":       "v1.2.3",
			"QUICKRELAY_SERVER_URL": "https://relay.example.com",
			"GITHUB_SHA":            base["GITHUB_SHA"],
		}
		res := runWorkflowStep(t, script, env)
		if res.exitCode != 0 {
			t.Fatalf("tag release with URL failed (exit %d):\n%s", res.exitCode, res.output)
		}
		if res.outputs["version"] != "1.2.3" || res.outputs["deploytag"] != "v1.2.3" || res.outputs["has_server_url"] != "true" {
			t.Fatalf("unexpected outputs: %#v", res.outputs)
		}
	})

	t.Run("dispatch with empty server url marks artifacts", func(t *testing.T) {
		env := map[string]string{
			"GITHUB_REF_TYPE":       "branch",
			"GITHUB_REF_NAME":       "main",
			"QUICKRELAY_SERVER_URL": "",
			"GITHUB_SHA":            base["GITHUB_SHA"],
		}
		res := runWorkflowStep(t, script, env)
		if res.exitCode != 0 {
			t.Fatalf("dispatch build without URL failed (exit %d):\n%s", res.exitCode, res.output)
		}
		if res.outputs["has_server_url"] != "false" {
			t.Fatalf("has_server_url = %q, want false", res.outputs["has_server_url"])
		}
		if !strings.Contains(res.outputs["deploytag"], "noserverurl") {
			t.Fatalf("deploytag = %q, want the noserverurl marker in artifact names", res.outputs["deploytag"])
		}
		if !strings.Contains(res.output+res.summary, "未烧录服务端地址，不可交付") {
			t.Fatalf("dispatch build without URL does not warn that artifacts are not deliverable:\nstdout:\n%s\nsummary:\n%s", res.output, res.summary)
		}
	})

	t.Run("dispatch with server url has no marker", func(t *testing.T) {
		env := map[string]string{
			"GITHUB_REF_TYPE":       "branch",
			"GITHUB_REF_NAME":       "main",
			"QUICKRELAY_SERVER_URL": "https://relay.example.com",
			"GITHUB_SHA":            base["GITHUB_SHA"],
		}
		res := runWorkflowStep(t, script, env)
		if res.exitCode != 0 {
			t.Fatalf("dispatch build with URL failed (exit %d):\n%s", res.exitCode, res.output)
		}
		if res.outputs["has_server_url"] != "true" {
			t.Fatalf("has_server_url = %q, want true", res.outputs["has_server_url"])
		}
		if strings.Contains(res.outputs["deploytag"], "noserverurl") {
			t.Fatalf("deploytag = %q, a baked build must not carry the noserverurl marker", res.outputs["deploytag"])
		}
	})

	t.Run("tag with whitespace-only server url fails", func(t *testing.T) {
		for _, raw := range []string{"   ", "\t \t", "\n", "  \n  "} {
			env := map[string]string{
				"GITHUB_REF_TYPE":       "tag",
				"GITHUB_REF_NAME":       "v1.2.3",
				"QUICKRELAY_SERVER_URL": raw,
				"GITHUB_SHA":            base["GITHUB_SHA"],
			}
			res := runWorkflowStep(t, script, env)
			if res.exitCode == 0 {
				t.Fatalf("tag release with whitespace-only QUICKRELAY_SERVER_URL (%q) exited 0; output:\n%s", raw, res.output)
			}
		}
	})

	t.Run("tag with malformed server url fails", func(t *testing.T) {
		for _, raw := range []string{
			"relay.example.com",                   // no scheme
			"https://",                            // no host
			"https:///path",                       // empty host before the path
			"ftp://relay.example.com",             // not http(s)
			"https://exa mple.com",                // whitespace inside the host
			"https://relay.example.com/x y",       // whitespace inside the value
			"https://?x=1",                        // query with no authority at all
			"https://:443",                        // empty host with a port
			"https://relay.example.com:wrong",     // non-numeric port
			"https://user:pass@relay.example.com", // userinfo must not be baked in
			"https://u@relay.example.com",         // userinfo without a password
			`https://relay.example.com/a\b`,       // backslash at the path position
			"https://relay.example.com:0",         // port 0 is not reachable
			"https://relay.example.com:65536",     // port above the 16-bit range
			"https://relay.example.com:",          // dangling colon, empty port
			// The host dials with Go net/url.Parse: anything that parser
			// rejects (or the host's own checks refuse) must fail here too, or
			// the gate and the baked binary would disagree about what a valid
			// URL is.
			`https://relay.example.com\bad`,     // backslash breaks the authority
			"https://relay.example.com/%zz",     // bad percent escape in the path
			"https://relay.example.com/\x01x",   // control character in the path
			"\x01https://relay.example.com",     // control character before the scheme
			"https://relay.example.com/p?x=%zz", // bad percent escape in the query
		} {
			env := map[string]string{
				"GITHUB_REF_TYPE":       "tag",
				"GITHUB_REF_NAME":       "v1.2.3",
				"QUICKRELAY_SERVER_URL": raw,
				"GITHUB_SHA":            base["GITHUB_SHA"],
			}
			res := runWorkflowStep(t, script, env)
			if res.exitCode == 0 {
				t.Fatalf("tag release with malformed QUICKRELAY_SERVER_URL (%q) exited 0; output:\n%s", raw, res.output)
			}
			// The failure log must not echo credential-shaped fragments: the
			// metadata step prints checkurl's message, and that message must
			// carry only fixed categories (internal/serverurl, A8).
			if strings.Contains(res.output, "user:pass") {
				t.Errorf("malformed URL %q failure output echoes the userinfo value:\n%s", raw, res.output)
			}
		}
	})

	t.Run("legit server urls with port and query are accepted", func(t *testing.T) {
		for _, raw := range []string{
			"https://relay.example.com:8443/base?x=1",
			"http://relay.example.com:8080",
			"https://[::1]:8443/path",
			"HTTPS://relay.example.com",
			// An unencoded semicolon in the query is legal in a URL; the host
			// dials it as-is, so the gate must accept it too.
			"https://relay.example.com/base?x=a;b",
		} {
			env := map[string]string{
				"GITHUB_REF_TYPE":       "tag",
				"GITHUB_REF_NAME":       "v1.2.3",
				"QUICKRELAY_SERVER_URL": raw,
				"GITHUB_SHA":            base["GITHUB_SHA"],
			}
			res := runWorkflowStep(t, script, env)
			if res.exitCode != 0 {
				t.Fatalf("tag release with legit QUICKRELAY_SERVER_URL (%q) failed (exit %d):\n%s", raw, res.exitCode, res.output)
			}
			if res.outputs["has_server_url"] != "true" || res.outputs["server_url"] != raw {
				t.Fatalf("outputs for %q = %#v, want has_server_url=true and server_url=%q", raw, res.outputs, raw)
			}
		}
	})

	t.Run("metadata step validates with the hosts Go parser", func(t *testing.T) {
		if !strings.Contains(script, "go run ./cmd/checkurl") {
			t.Fatalf("metadata step does not validate the URL through the host's Go parser (cmd/checkurl):\n%s", script)
		}
	})

	t.Run("surrounding whitespace is trimmed before use", func(t *testing.T) {
		env := map[string]string{
			"GITHUB_REF_TYPE":       "tag",
			"GITHUB_REF_NAME":       "v1.2.3",
			"QUICKRELAY_SERVER_URL": "  https://relay.example.com \t",
			"GITHUB_SHA":            base["GITHUB_SHA"],
		}
		res := runWorkflowStep(t, script, env)
		if res.exitCode != 0 {
			t.Fatalf("tag release with padded URL failed (exit %d):\n%s", res.exitCode, res.output)
		}
		if res.outputs["has_server_url"] != "true" {
			t.Fatalf("has_server_url = %q, want true", res.outputs["has_server_url"])
		}
		if res.outputs["server_url"] != "https://relay.example.com" {
			t.Fatalf("server_url output = %q, want the trimmed URL", res.outputs["server_url"])
		}
	})

	t.Run("dispatch with whitespace-only server url is treated as missing", func(t *testing.T) {
		env := map[string]string{
			"GITHUB_REF_TYPE":       "branch",
			"GITHUB_REF_NAME":       "main",
			"QUICKRELAY_SERVER_URL": "   ",
			"GITHUB_SHA":            base["GITHUB_SHA"],
		}
		res := runWorkflowStep(t, script, env)
		if res.exitCode != 0 {
			t.Fatalf("dispatch build with whitespace-only URL failed (exit %d):\n%s", res.exitCode, res.output)
		}
		if res.outputs["has_server_url"] != "false" {
			t.Fatalf("has_server_url = %q, want false", res.outputs["has_server_url"])
		}
		if !strings.Contains(res.outputs["deploytag"], "noserverurl") {
			t.Fatalf("deploytag = %q, want the noserverurl marker", res.outputs["deploytag"])
		}
	})

	t.Run("build step bakes the trimmed server url output", func(t *testing.T) {
		block := workflowStepBlock(t, workflow, "Build release artifacts")
		if !strings.Contains(block, "steps.meta.outputs.server_url") {
			t.Fatalf("build step does not take the trimmed URL from the metadata step:\n%s", block)
		}
	})

	t.Run("release publication is gated on has_server_url", func(t *testing.T) {
		block := workflowStepBlock(t, workflow, "Publish GitHub Release")
		gate := regexp.MustCompile(`(?m)^\s*if:.*has_server_url.*'true'`).FindString(block)
		if gate == "" {
			t.Fatalf("Publish GitHub Release is not gated on steps.meta.outputs.has_server_url:\n%s", block)
		}
	})

	t.Run("build step bakes the resolved server url", func(t *testing.T) {
		block := workflowStepBlock(t, workflow, "Build release artifacts")
		if !strings.Contains(block, `--server-url "$QUICKRELAY_SERVER_URL"`) {
			t.Fatalf("build step does not pass --server-url from QUICKRELAY_SERVER_URL:\n%s", block)
		}
	})
}
