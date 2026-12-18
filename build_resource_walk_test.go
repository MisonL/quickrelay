package quickrelay_test

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rsEntry is one IMAGE_RESOURCE_DIRECTORY_ENTRY: an id (or name pointer) and
// either a subdirectory offset or a data-entry offset, both relative to the
// start of the .rsrc blob (the high bit of offset marks a subdirectory).
type rsEntry struct {
	nameOrID uint32
	offset   uint32
}

// putRSDir writes an IMAGE_RESOURCE_DIRECTORY header plus its id entries at
// off inside blob.
func putRSDir(t *testing.T, blob []byte, off int, entries []rsEntry) {
	t.Helper()
	if off < 0 || off+16+len(entries)*8 > len(blob) {
		t.Fatalf("resource directory at %d with %d entries does not fit in %d bytes", off, len(entries), len(blob))
	}
	binary.LittleEndian.PutUint16(blob[off+14:], uint16(len(entries)))
	for i, e := range entries {
		at := off + 16 + i*8
		binary.LittleEndian.PutUint32(blob[at:], e.nameOrID)
		binary.LittleEndian.PutUint32(blob[at+4:], e.offset)
	}
}

// putRSData writes an IMAGE_RESOURCE_DATA_ENTRY at off pointing at bodyOff
// inside the same .rsrc blob (finishSyntheticPE loads .rsrc at RVA 0x1000).
func putRSData(t *testing.T, blob []byte, off, bodyOff, bodyLen int) {
	t.Helper()
	if off+16 > len(blob) || bodyOff+bodyLen > len(blob) {
		t.Fatalf("resource data entry at %d pointing at body %d+%d does not fit in %d bytes", off, bodyOff, bodyLen, len(blob))
	}
	binary.LittleEndian.PutUint32(blob[off:], uint32(0x1000+bodyOff))
	binary.LittleEndian.PutUint32(blob[off+4:], uint32(bodyLen))
	binary.LittleEndian.PutUint32(blob[off+8:], 65001)
}

// runResourceChecker runs build/check_manifest.py or build/check_version.py on
// a crafted PE under a 5-second budget; a walker that never returns fails here
// instead of hanging the suite.
func runResourceChecker(t *testing.T, script string, pe []byte, args ...string) (string, int) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	path := filepath.Join(t.TempDir(), "crafted.exe")
	if err := os.WriteFile(path, pe, 0o644); err != nil {
		t.Fatalf("write crafted PE: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmdArgs := append([]string{filepath.Join("build", script), path}, args...)
	out, err := exec.CommandContext(ctx, python, cmdArgs...).CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("%s did not finish within 5s on a crafted resource directory (unbounded walk):\n%s", script, out)
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if asExitError(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run %s: %v\n%s", script, err, out)
		}
	}
	return string(out), code
}

// craftedBody returns a resource body that both checkers accept, so a
// structural mutation is the only reason a case can reject the file.
func craftedBody(t *testing.T, typeID uint32) []byte {
	t.Helper()
	if typeID == 24 {
		return validManifest(t)
	}
	return buildVersionInfo("1.2.3", "1.2.3")
}

// TestResourceWalkRejectsMalformedDirectories pins the walker's bounds: the
// resource directory is a fixed three-level tree (type, name, language), each
// directory may be visited once, and every offset/count must stay inside the
// .rsrc section. Without these, a directory edge that points at itself dies
// with an uncaught RecursionError, shared subtrees fan out exponentially, and
// offsets run past the section into other bytes of the image.
func TestResourceWalkRejectsMalformedDirectories(t *testing.T) {
	const (
		rtManifest = 24
		rtVersion  = 16
	)
	cases := []struct {
		name string
		want string
		// build lays out a .rsrc blob for the given resource type id and body.
		build func(t *testing.T, typeID uint32, body []byte) []byte
	}{
		{
			name: "directory references itself (cycle)",
			want: "referenced more than once",
			build: func(t *testing.T, typeID uint32, body []byte) []byte {
				blob := make([]byte, 128)
				putRSDir(t, blob, 0, []rsEntry{{typeID, 0x80000000 | 32}})
				putRSDir(t, blob, 32, []rsEntry{{1, 0x80000000 | 32}})
				return blob
			},
		},
		{
			name: "two entries share one subdirectory",
			want: "referenced more than once",
			build: func(t *testing.T, typeID uint32, body []byte) []byte {
				blob := make([]byte, 128+len(body))
				putRSDir(t, blob, 0, []rsEntry{{typeID, 0x80000000 | 32}})
				putRSDir(t, blob, 32, []rsEntry{{1, 0x80000000 | 64}, {2, 0x80000000 | 64}})
				putRSDir(t, blob, 64, []rsEntry{{0x409, 96}})
				putRSData(t, blob, 96, 128, len(body))
				copy(blob[128:], body)
				return blob
			},
		},
		{
			name: "directory nested deeper than the language level",
			want: "nests deeper",
			build: func(t *testing.T, typeID uint32, body []byte) []byte {
				blob := make([]byte, 160+len(body))
				putRSDir(t, blob, 0, []rsEntry{{typeID, 0x80000000 | 32}})
				putRSDir(t, blob, 32, []rsEntry{{1, 0x80000000 | 64}})
				putRSDir(t, blob, 64, []rsEntry{{0x409, 0x80000000 | 96}})
				putRSDir(t, blob, 96, []rsEntry{{0x409, 128}})
				putRSData(t, blob, 128, 160, len(body))
				copy(blob[160:], body)
				return blob
			},
		},
		{
			name: "deep fan-out chain of shared directories",
			want: "nests deeper",
			build: func(t *testing.T, typeID uint32, body []byte) []byte {
				// 26 levels, each with two entries pointing at the same next
				// directory: 2^25 walks for an unbounded walker, immediate for
				// one that stops at the language level.
				const levels = 26
				const dirSize = 32 // 16-byte header + two 8-byte entries
				blob := make([]byte, dirSize*(levels+1)+16+len(body))
				putRSDir(t, blob, 0, []rsEntry{{typeID, 0x80000000 | dirSize}})
				for level := 1; level < levels; level++ {
					off := level * dirSize
					next := 0x80000000 | uint32((level+1)*dirSize)
					putRSDir(t, blob, off, []rsEntry{{1, next}, {2, next}})
				}
				leaf := levels * dirSize
				putRSDir(t, blob, leaf, []rsEntry{{0x409, uint32(leaf + dirSize)}})
				putRSData(t, blob, leaf+dirSize, leaf+dirSize+16, len(body))
				copy(blob[leaf+dirSize+16:], body)
				return blob
			},
		},
		{
			name: "subdirectory offset outside the .rsrc section",
			want: "outside the .rsrc",
			build: func(t *testing.T, typeID uint32, body []byte) []byte {
				blob := make([]byte, 64)
				putRSDir(t, blob, 0, []rsEntry{{typeID, 0x80000000 | 0x10000}})
				return blob
			},
		},
		{
			name: "directory declares more entries than fit in .rsrc",
			want: "past the .rsrc",
			build: func(t *testing.T, typeID uint32, body []byte) []byte {
				blob := make([]byte, 64)
				binary.LittleEndian.PutUint16(blob[14:], 500) // NumberOfIdEntries
				return blob
			},
		},
		{
			name: "data entry offset outside the .rsrc section",
			want: "outside the .rsrc",
			build: func(t *testing.T, typeID uint32, body []byte) []byte {
				blob := make([]byte, 128)
				putRSDir(t, blob, 0, []rsEntry{{typeID, 0x80000000 | 32}})
				putRSDir(t, blob, 32, []rsEntry{{1, 0x80000000 | 64}})
				putRSDir(t, blob, 64, []rsEntry{{0x409, 0x20000}})
				return blob
			},
		},
	}
	for _, tc := range cases {
		for _, kind := range []struct {
			script string
			typeID uint32
		}{
			{"check_manifest.py", rtManifest},
			{"check_version.py", rtVersion},
		} {
			t.Run(kind.script+"/"+tc.name, func(t *testing.T) {
				rsrc := tc.build(t, kind.typeID, craftedBody(t, kind.typeID))
				pe := finishSyntheticPE(rsrc, nil)
				args := []string{}
				if kind.script == "check_version.py" {
					args = []string{"1.2.3"}
				}
				out, code := runResourceChecker(t, kind.script, pe, args...)
				if code == 0 {
					t.Fatalf("%s accepted a crafted malformed resource directory:\n%s", kind.script, out)
				}
				if strings.Contains(out, "Traceback") {
					t.Fatalf("%s died with an uncaught Python exception instead of a ResourceError:\n%s", kind.script, out)
				}
				if !strings.Contains(out, tc.want) {
					t.Fatalf("%s output %q does not contain %q", kind.script, out, tc.want)
				}
			})
		}
	}
}
