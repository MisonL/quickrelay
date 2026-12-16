package deploy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestComposeDownloadMountUsesHostVariable pins the two download paths: the
// container-side QUICKRELAY_DOWNLOADS_DIR must not select the host mount
// source. Otherwise exporting it as /srv/downloads makes Compose mount the
// host's /srv/downloads and the download page ends up empty.
func TestComposeDownloadMountUsesHostVariable(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not installed")
	}
	if err := exec.Command("docker", "compose", "version").Run(); err != nil {
		t.Skip("docker compose plugin not available")
	}

	cmd := exec.Command("docker", "compose", "-f", "docker-compose.yml", "config", "--format", "json")
	cmd.Env = append(os.Environ(),
		"QUICKRELAY_EXTERNAL_URL=https://relay.example.test",
		"ADMIN_PASSWORD=synthetic-only",
		"QUICKRELAY_DOWNLOADS_DIR=/srv/downloads",
		"QUICKRELAY_HOST_DOWNLOADS_DIR=",
	)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker compose config: %v", err)
	}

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
