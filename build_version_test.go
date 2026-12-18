package quickrelay_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// syntheticResource is one entry for buildSyntheticMultiPE: a resource type
// id (RT_VERSION=16, RT_MANIFEST=24, ...), an id inside that type and the
// resource body.
type syntheticResource struct {
	typeID uint32
	id     uint32
	body   []byte
}

// buildSyntheticMultiPE assembles a minimal PE32+ image whose .rsrc section
// holds the given resources, one language (0x409) each, in the order given.
// Distinct type ids are allowed in one image (unlike buildSyntheticPE, which
// is specialised for manifests). fileTail is appended after the sections the
// way Go string literals live in an image, so a test can plant decoy text that
// the old whole-file substring scan would have matched.
func buildSyntheticMultiPE(resources []syntheticResource, fileTail []byte) []byte {
	const (
		rsrcRVA   = 0x1000
		dirLen    = 16
		entryLen  = 8
		dataEntry = 16
		langID    = 0x409
	)
	var typeOrder []uint32
	groups := map[uint32][]int{}
	for i, r := range resources {
		if _, ok := groups[r.typeID]; !ok {
			typeOrder = append(typeOrder, r.typeID)
		}
		groups[r.typeID] = append(groups[r.typeID], i)
	}
	typeDirOff := map[uint32]int{}
	size := dirLen + len(typeOrder)*entryLen
	for _, tid := range typeOrder {
		typeDirOff[tid] = size
		size += dirLen + len(groups[tid])*entryLen
	}
	langDirOff := make([]int, len(resources))
	for i := range resources {
		langDirOff[i] = size
		size += dirLen + entryLen
	}
	dataEntryOff := make([]int, len(resources))
	for i := range resources {
		dataEntryOff[i] = size
		size += dataEntry
	}
	bodyOff := make([]int, len(resources))
	for i, r := range resources {
		bodyOff[i] = size
		size += len(r.body)
	}

	rsrc := make([]byte, size)
	put16 := func(off, v int) { binary.LittleEndian.PutUint16(rsrc[off:], uint16(v)) }
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(rsrc[off:], v) }

	// Level 0: one entry per resource type -> its type directory.
	put16(14, len(typeOrder))
	for i, tid := range typeOrder {
		e := dirLen + i*entryLen
		put32(e, tid)
		put32(e+4, 0x80000000|uint32(typeDirOff[tid]))
	}
	// Level 1: one entry per resource id -> its language directory.
	for _, tid := range typeOrder {
		base := typeDirOff[tid]
		put16(base+14, len(groups[tid]))
		for j, idx := range groups[tid] {
			e := base + dirLen + j*entryLen
			put32(e, resources[idx].id)
			put32(e+4, 0x80000000|uint32(langDirOff[idx]))
		}
	}
	// Level 2: one language entry -> the data entry; then the body itself.
	for i, r := range resources {
		d := langDirOff[i]
		put16(d+14, 1)
		put32(d+dirLen, langID)
		put32(d+dirLen+4, uint32(dataEntryOff[i]))
		de := dataEntryOff[i]
		put32(de, uint32(rsrcRVA+bodyOff[i]))
		put32(de+4, uint32(len(r.body)))
		put32(de+8, 65001)
		copy(rsrc[bodyOff[i]:], r.body)
	}
	return finishSyntheticPE(rsrc, fileTail)
}

func utf16leBytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return b
}

// versionNode assembles one VS_VERSIONINFO node (header, NUL-terminated
// UTF-16LE szKey, 4-byte alignment, value, children). wValueLength is in
// words for text nodes (wType 1) and in bytes for binary nodes, per the
// VS_VERSIONINFO grammar.
func versionNode(key string, wType uint16, value []byte, children ...[]byte) []byte {
	b := make([]byte, 6)
	b = append(b, utf16leBytes(key)...)
	b = append(b, 0, 0)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	for _, child := range children {
		b = append(b, child...)
	}
	binary.LittleEndian.PutUint16(b[0:], uint16(len(b)))
	wValue := len(value)
	if wType == 1 {
		wValue = len(value) / 2
	}
	binary.LittleEndian.PutUint16(b[2:], uint16(wValue))
	binary.LittleEndian.PutUint16(b[4:], wType)
	return b
}

// versionStringEntry builds a String node like goversioninfo emits: a text
// value with its trailing NUL counted in wValueLength.
func versionStringEntry(key, value string) []byte {
	v := append(utf16leBytes(value), 0, 0)
	return versionNode(key, 1, v)
}

// buildVersionInfo assembles a VS_VERSIONINFO resource body with the given
// FileVersion and ProductVersion strings in a single 040904B0 StringTable
// (the shape goversioninfo generates from build/versioninfo.json).
func buildVersionInfo(fileVersion, productVersion string) []byte {
	table := versionNode("040904B0", 1, nil,
		versionStringEntry("FileVersion", fileVersion),
		versionStringEntry("ProductVersion", productVersion))
	sfi := versionNode("StringFileInfo", 1, nil, table)
	fixed := make([]byte, 52) // VS_FIXEDFILEINFO, contents irrelevant to the check
	binary.LittleEndian.PutUint32(fixed, 0xFEEF04BD)
	return versionNode("VS_VERSION_INFO", 0, fixed, sfi)
}

func runVersionCheck(t *testing.T, pe []byte, expected string) (string, int) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, pe, 0o644); err != nil {
		t.Fatalf("write sample PE: %v", err)
	}
	cmd := exec.Command(python, filepath.Join("build", "check_version.py"), path, expected)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if asExitError(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run check_version.py: %v\n%s", err, out)
		}
	}
	return string(out), code
}

func versionPE(body []byte, fileTail []byte) []byte {
	return buildSyntheticMultiPE([]syntheticResource{{typeID: 16, id: 1, body: body}}, fileTail)
}

func TestVersionResourceCheckAcceptsMatchingStrings(t *testing.T) {
	out, code := runVersionCheck(t, versionPE(buildVersionInfo("1.2.3", "1.2.3"), nil), "1.2.3")
	if code != 0 {
		t.Fatalf("check_version.py = %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "version ok") {
		t.Fatalf("unexpected output: %s", out)
	}
}

// TestVersionResourceCheckRejectsDecoys pins the reason for parsing
// RT_VERSION: the old check looked for the UTF-16LE version bytes anywhere in
// the file, so a decoy copy in another resource or in plain string data made a
// wrong version resource pass. Each case asserts the decoy is still present in
// the raw bytes (so the fixture keeps testing what it claims) and that the
// resource check rejects it anyway.
func TestVersionResourceCheckRejectsDecoys(t *testing.T) {
	decoy := utf16leBytes("1.2.3")

	cases := []struct {
		name string
		pe   []byte
		want string
	}{
		{
			name: "decoy in file tail, resource carries another version",
			pe:   versionPE(buildVersionInfo("9.9.9", "9.9.9"), decoy),
			want: "FileVersion",
		},
		{
			name: "decoy in another resource, resource carries another version",
			pe: buildSyntheticMultiPE([]syntheticResource{
				{typeID: 16, id: 1, body: buildVersionInfo("9.9.9", "9.9.9")},
				{typeID: 10, id: 1, body: decoy}, // RT_RCDATA decoy
			}, nil),
			want: "FileVersion",
		},
		{
			name: "FileVersion matches, ProductVersion does not",
			pe:   versionPE(buildVersionInfo("1.2.3", "9.9.9"), decoy),
			want: "ProductVersion",
		},
		{
			name: "no RT_VERSION resource, decoy in file tail",
			pe: buildSyntheticMultiPE([]syntheticResource{
				{typeID: 10, id: 1, body: decoy},
			}, decoy),
			want: "no RT_VERSION resource",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name != "no RT_VERSION resource, decoy in file tail" && !bytes.Contains(tc.pe, decoy) {
				t.Fatalf("fixture lost its UTF-16LE decoy; the case would not prove anything")
			}
			out, code := runVersionCheck(t, tc.pe, "1.2.3")
			if code == 0 {
				t.Fatalf("check_version.py accepted %s:\n%s", tc.name, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("output %q does not contain %q", out, tc.want)
			}
		})
	}

	t.Run("ProductVersion missing from StringFileInfo", func(t *testing.T) {
		table := versionNode("040904B0", 1, nil, versionStringEntry("FileVersion", "1.2.3"))
		sfi := versionNode("StringFileInfo", 1, nil, table)
		fixed := make([]byte, 52)
		body := versionNode("VS_VERSION_INFO", 0, fixed, sfi)
		out, code := runVersionCheck(t, versionPE(body, decoy), "1.2.3")
		if code == 0 {
			t.Fatalf("check_version.py accepted a resource without ProductVersion:\n%s", out)
		}
		if !strings.Contains(out, "ProductVersion") {
			t.Fatalf("output %q does not name the missing ProductVersion", out)
		}
	})
}

// TestVersionResourceCheckOnRealGoversioninfoArtifact runs the checker on a
// real goversioninfo-produced executable (versioninfo.json says 0.0.1).
func TestVersionResourceCheckOnRealGoversioninfoArtifact(t *testing.T) {
	python, _, _ := realWindowsArtifactTools(t)
	exe := buildRealWindowsArtifact(t, nil)

	out, err := exec.Command(python, filepath.Join("build", "check_version.py"), exe, "0.0.1").CombinedOutput()
	if err != nil {
		t.Fatalf("check_version.py rejected the real artifact: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "version ok") {
		t.Fatalf("unexpected output: %s", out)
	}

	out, err = exec.Command(python, filepath.Join("build", "check_version.py"), exe, "9.9.9").CombinedOutput()
	if err == nil {
		t.Fatalf("check_version.py accepted a real artifact for the wrong version:\n%s", out)
	}
	if !strings.Contains(string(out), "FileVersion") {
		t.Fatalf("output %q does not name the mismatching field", out)
	}
}

// TestBuildScriptUsesVersionResourceCheck pins the build.sh wiring: the
// Windows artifact's version must be verified by parsing the RT_VERSION
// resource, not by scanning the whole file for the version bytes.
func TestBuildScriptUsesVersionResourceCheck(t *testing.T) {
	src, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatalf("read build.sh: %v", err)
	}
	if !strings.Contains(string(src), `python3 build/check_version.py "$WINDOWS_HOST" "$VERSIONINFO_CHECK"`) {
		t.Fatalf("build.sh does not call build/check_version.py on the Windows host artifact")
	}
	if strings.Contains(string(src), `encode("utf-16le") not in raw`) {
		t.Fatalf("build.sh still contains the whole-file UTF-16LE substring scan")
	}
}
