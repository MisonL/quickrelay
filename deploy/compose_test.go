package deploy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/testproc"
)

// composeProbeBudget bounds the "docker compose version" availability probe
// and composeRenderBudget the full render. Measured with the same procedure as
// internal/relay/wshandler_test.go: on the development machine under extreme
// ambient load the probe ran 0.24-1.07s, the render 0.23-0.42s, and this test
// 0.66s end to end; on Windows CI the same test took 17.52s end to end on a
// cold docker start (push run 51310200709, head 18cc0cf, 2026-12-23, windows
// job; Linux check job 1.18s) and 10.58s on pull_request run 51310211798
// (Linux check job 0.31s). The 45s/60s budgets exceed that worst observation
// (17.52s) by ~2.5x/~3.4x even if the whole time sat in one call, sized to
// keep a slow runner green while still failing a wedged docker inside this one
// case.
//
// Both docker calls were previously unbounded: a docker CLI whose daemon is
// wedged blocked the test goroutine forever, so one environment problem
// dragged the whole deploy package into the go-test global timeout and lost
// every result (item 202, mirroring #39 in internal/host). The probe keeps
// its old meaning — any error, including the bound firing, means "compose
// unavailable, skip" — while a stuck or failing render now fails this case
// alone, with the stream tails.
const (
	composeProbeBudget  = 45 * time.Second
	composeRenderBudget = 60 * time.Second
)

// TestComposeDownloadMountUsesHostVariable pins the two download paths: the
// container-side QUICKRELAY_DOWNLOADS_DIR must not select the host mount
// source. Otherwise exporting it as /srv/downloads makes Compose mount the
// host's /srv/downloads and the download page ends up empty.
func TestComposeDownloadMountUsesHostVariable(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not installed")
	}
	if probe := testproc.RunQuiet(testproc.Options{Budget: composeProbeBudget}, "docker", "compose", "version"); probe.Err != nil {
		t.Skipf("docker compose plugin not available (probe error: %v)", probe.Err)
	}

	render := testproc.Run(t, testproc.Options{Budget: composeRenderBudget, Env: append(os.Environ(),
		"QUICKRELAY_EXTERNAL_URL=https://relay.example.test",
		"ADMIN_PASSWORD=synthetic-only",
		"QUICKRELAY_DOWNLOADS_DIR=/srv/downloads",
		"QUICKRELAY_HOST_DOWNLOADS_DIR=",
	)}, "docker", "compose", "-f", "docker-compose.yml", "config", "--format", "json")
	if render.Err != nil {
		t.Fatalf("docker compose config: %v\n%s", render.Err, render.Combined())
	}
	out := render.Stdout

	var cfg struct {
		Services map[string]struct {
			Environment map[string]string `json:"environment"`
			Volumes     []struct {
				Source string `json:"source"`
				Target string `json:"target"`
			} `json:"volumes"`
		} `json:"services"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("decode compose config: %v", err)
	}
	service, ok := cfg.Services["quickrelay"]
	if !ok {
		t.Fatal("compose config has no quickrelay service")
	}
	if got := service.Environment["QUICKRELAY_DOWNLOADS_DIR"]; got != "/srv/downloads" {
		t.Fatalf("container QUICKRELAY_DOWNLOADS_DIR = %q, want /srv/downloads", got)
	}
	for _, volume := range service.Volumes {
		if volume.Target != "/srv/downloads" {
			continue
		}
		if volume.Source == "/srv/downloads" {
			t.Fatal("container download variable selected the host mount source")
		}
		if got := filepath.Base(volume.Source); got != "dist" {
			t.Fatalf("host mount source = %q, want the repository dist directory", volume.Source)
		}
		return
	}
	t.Fatal("compose config has no /srv/downloads mount")
}
