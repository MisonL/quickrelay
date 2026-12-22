package console

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/MisonL/quickrelay/internal/msg"
)

// downloadEntry is one downloadable binary in the served directory.
type downloadEntry struct {
	Name     string
	Platform string
	Size     int64
	SHA256   string
}

// SizeLabel renders the file size in human-readable binary units.
func (e downloadEntry) SizeLabel() string {
	return humanBytes(e.Size)
}

func humanBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	value := float64(n)
	for i, unit := range units {
		value /= 1024
		// Promote before %.1f can render a rounded 1024.0 in this unit.
		rounded := math.Round(value*10) / 10
		if i == len(units)-1 || rounded < 1024 {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
	}
	return fmt.Sprintf("%d B", n)
}

type downloadPage struct {
	Files            []downloadEntry
	Error            string
	DownloadsEnabled bool
}

var downloadNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// DownloadsEnabled reports whether a download directory has been configured.
func (m *Mux) DownloadsEnabled() bool {
	m.downloadsMu.RLock()
	defer m.downloadsMu.RUnlock()
	return m.downloadDir != ""
}

// EnableDownloads scans dir once, builds the download manifest and registers
// the download routes. Files added after this call are not served.
func (m *Mux) EnableDownloads(dir string) error {
	entries, err := scanDownloads(dir, m.log)
	if err != nil {
		return err
	}
	m.downloadsMu.Lock()
	m.downloadDir = dir
	m.downloads = make(map[string]downloadEntry, len(entries))
	for _, e := range entries {
		m.downloads[e.Name] = e
	}
	m.downloadsMu.Unlock()

	m.downloadOnce.Do(func() {
		m.mux.HandleFunc("GET /dl/{file}", m.handleDownloadFile)
	})
	return nil
}

func scanDownloads(dir string, logger *log.Logger) ([]downloadEntry, error) {
	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []downloadEntry
	for _, de := range dirEntries {
		if !de.Type().IsRegular() {
			continue
		}
		name := de.Name()
		if !validDownloadName(name) {
			continue
		}
		path := filepath.Join(dir, name)
		info, err := de.Info()
		if err != nil {
			if logger != nil {
				logger.Printf("console: skip download %q: stat: %v", name, err)
			}
			continue
		}
		sum, err := fileSHA256(path)
		if err != nil {
			if logger != nil {
				logger.Printf("console: skip download %q: sha256: %v", name, err)
			}
			continue
		}
		out = append(out, downloadEntry{
			Name:     name,
			Platform: platformOf(name),
			Size:     info.Size(),
			SHA256:   sum,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Platform != out[j].Platform {
			return out[i].Platform < out[j].Platform
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func platformOf(name string) string {
	if strings.EqualFold(name, "SHA256SUMS") {
		return msg.ConsoleChecksumFile()
	}
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "windows"):
		return "Windows"
	case strings.Contains(lower, "darwin"), strings.Contains(lower, "macos"):
		return "macOS"
	case strings.Contains(lower, "linux"):
		return "Linux"
	default:
		return msg.ConsolePlatformOther()
	}
}

func validDownloadName(name string) bool {
	// Hidden files (.env, dotfiles) are never listed or served.
	return name != "" && !strings.HasPrefix(name, ".") && downloadNamePattern.MatchString(name)
}

func (m *Mux) handleDownload(w http.ResponseWriter, r *http.Request) {
	m.downloadsMu.RLock()
	files := make([]downloadEntry, 0, len(m.downloads))
	for _, e := range m.downloads {
		files = append(files, e)
	}
	enabled := m.downloadDir != ""
	m.downloadsMu.RUnlock()
	sort.Slice(files, func(i, j int) bool {
		if files[i].Platform != files[j].Platform {
			return files[i].Platform < files[j].Platform
		}
		return files[i].Name < files[j].Name
	})
	page := downloadPage{Files: files, DownloadsEnabled: enabled}
	if !enabled {
		page.Error = msg.ConsoleDownloadsDisabled()
	}
	m.writePage(w, http.StatusOK, "download.tmpl", page)
}

func (m *Mux) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if !validDownloadName(name) {
		http.NotFound(w, r)
		return
	}
	m.downloadsMu.RLock()
	_, ok := m.downloads[name]
	dir := m.downloadDir
	m.downloadsMu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(dir, name)
	if filepath.Base(path) != name {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, name, info.ModTime(), f)
}
