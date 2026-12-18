package quickrelay_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ciCheckJobText returns the `check:` job block of ci.yml (up to the windows
// job), so a step assertion proves the step runs on the ubuntu runner with
// bash rather than in the Windows job.
func ciCheckJobText(t *testing.T, workflow string) string {
	t.Helper()
	start := strings.Index(workflow, "\n  check:\n")
	if start < 0 {
		t.Fatalf("ci.yml has no check job")
	}
	rest := workflow[start:]
	end := strings.Index(rest, "\n  windows:\n")
	if end < 0 {
		rest = workflow[start:]
	} else {
		rest = rest[:end]
	}
	return rest
}

// TestCIWorkflowRunsRealBuild pins the CI coverage of the build pipeline: the
// check job installs goversioninfo at the same pinned version build.sh
// expects and runs build.sh for real into an isolated OUT, so a broken
// manifest or version resource fails CI instead of surfacing only when a tag
// release runs.
func TestCIWorkflowRunsRealBuild(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	// Windows runners check the tree out with CRLF line endings (no
	// .gitattributes, Git for Windows defaults to core.autocrlf=true), so the
	// job/step structure is matched on normalized newlines.
	workflow := strings.ReplaceAll(string(raw), "\r\n", "\n")
	checkJob := ciCheckJobText(t, workflow)

	buildSh, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatalf("read build.sh: %v", err)
	}
	pin := regexp.MustCompile(`(?m)^GOVERSIONINFO_VERSION=(\S+)\s*$`).FindStringSubmatch(string(buildSh))
	if pin == nil {
		t.Fatalf("build.sh has no GOVERSIONINFO_VERSION pin")
	}

	if !strings.Contains(checkJob, "- name: Build artifacts with build.sh") {
		t.Fatalf("ci.yml check job has no real build step:\n%s", checkJob)
	}
	script := workflowStepScript(t, checkJob, "Build artifacts with build.sh")

	if !strings.Contains(script, "github.com/josephspurrier/goversioninfo/cmd/goversioninfo@"+pin[1]) {
		t.Fatalf("CI step does not install the goversioninfo version pinned by build.sh (%s):\n%s", pin[1], script)
	}
	if !strings.Contains(script, "OUT=dist") || !strings.Contains(script, "./build.sh") {
		t.Fatalf("CI step does not run build.sh into the isolated OUT=dist:\n%s", script)
	}
	if !strings.Contains(script, "--version") || !strings.Contains(script, "--server-url") {
		t.Fatalf("CI step does not pass --version and --server-url (the native host check and version resource need both):\n%s", script)
	}
}
