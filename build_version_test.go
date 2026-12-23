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

	"github.com/MisonL/quickrelay/internal/testproc"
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

// fixedFileInfo returns a valid VS_FIXEDFILEINFO value: 52 bytes with the
// 0xFEEF04BD signature and structure version 1.0, the way goversioninfo
// emits it.
func fixedFileInfo() []byte {
	fixed := make([]byte, 52)
	binary.LittleEndian.PutUint32(fixed, 0xFEEF04BD)     // dwSignature
	binary.LittleEndian.PutUint32(fixed[4:], 0x00010000) // dwStrucVersion
	return fixed
}

// versionBody assembles a VS_VERSION_INFO resource body around an explicit
// VS_FIXEDFILEINFO value and explicit root children.
func versionBody(fixed []byte, children ...[]byte) []byte {
	return versionNode("VS_VERSION_INFO", 0, fixed, children...)
}

// versionStringTable assembles a StringTable node with the given key (an
// 8-digit hex language/code page) and string entries.
func versionStringTable(key string, entries ...[]byte) []byte {
	return versionNode(key, 1, nil, entries...)
}

// versionStringFileInfo assembles a StringFileInfo node around the given
// StringTables.
func versionStringFileInfo(tables ...[]byte) []byte {
	return versionNode("StringFileInfo", 1, nil, tables...)
}

// versionTranslation assembles the VarFileInfo Translation value for one
// (language, code page) pair, the way goversioninfo emits it.
func versionTranslation(lang, codePage uint16) []byte {
	v := make([]byte, 4)
	binary.LittleEndian.PutUint16(v, lang)
	binary.LittleEndian.PutUint16(v[2:], codePage)
	return versionNode("Translation", 0, v)
}

// buildVersionInfo assembles a VS_VERSIONINFO resource body with the given
// FileVersion and ProductVersion strings in a single 040904B0 StringTable
// (the shape goversioninfo generates from build/versioninfo.json).
func buildVersionInfo(fileVersion, productVersion string) []byte {
	table := versionStringTable("040904B0",
		versionStringEntry("FileVersion", fileVersion),
		versionStringEntry("ProductVersion", productVersion))
	return versionBody(fixedFileInfo(), versionStringFileInfo(table))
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
	res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_version.py"), path, expected)
	return string(res.Combined()), res.ExitCode()
}

func versionPE(body []byte, fileTail []byte) []byte {
	return buildSyntheticMultiPE([]syntheticResource{{typeID: 16, id: 1, body: body}}, fileTail)
}

func TestVersionResourceCheckAcceptsMatchingStrings(t *testing.T) {
	out, code := runVersionCheck(t, versionPE(buildVersionInfo("1.2.3", "1.2.3"), nil), "1.2.3")
	if code != 0 {
		t.Fatalf("check_version.py = %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "版本校验通过") {
		t.Fatalf("unexpected output: %s", out)
	}
}

// TestVersionCheckWritesUTF8UnderWindowsCodePage pins that check_version.py
// prints its Chinese summary as UTF-8 even when the environment asks for a
// non-UTF-8 stdout encoding (Windows pipes default to the ANSI code page).
func TestVersionCheckWritesUTF8UnderWindowsCodePage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, versionPE(buildVersionInfo("1.2.3", "1.2.3"), nil), 0o644); err != nil {
		t.Fatalf("write sample PE: %v", err)
	}
	out, code := runPythonScriptWithEnv(t, []string{"PYTHONIOENCODING=cp1252"}, "check_version.py", path, "1.2.3")
	if code != 0 {
		t.Fatalf("check_version.py = %d under PYTHONIOENCODING=cp1252, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "版本校验通过") {
		t.Fatalf("output = %q, want the UTF-8 Chinese summary", out)
	}
}

// TestVersionResourceCheckAcceptsMultipleCompleteStringTables pins the shape
// of a bilingual resource: 040904B0 (en-US) and 080404B0 (zh-CN) each carry a
// complete FileVersion/ProductVersion pair. Field names are per-language, so
// every legal StringTable is checked on its own and must be complete; a
// field name repeating across tables is normal, not a duplicate.
func TestVersionResourceCheckAcceptsMultipleCompleteStringTables(t *testing.T) {
	fv := versionStringEntry("FileVersion", "1.2.3")
	pv := versionStringEntry("ProductVersion", "1.2.3")
	body := versionBody(fixedFileInfo(),
		versionStringFileInfo(
			versionStringTable("040904B0", fv, pv),
			versionStringTable("080404B0", fv, pv),
		),
		versionNode("VarFileInfo", 1, nil,
			versionTranslation(0x0409, 0x04B0),
			versionTranslation(0x0804, 0x04B0),
		),
	)
	out, code := runVersionCheck(t, versionPE(body, nil), "1.2.3")
	if code != 0 {
		t.Fatalf("check_version.py rejected a bilingual resource with two complete StringTables (exit %d):\n%s", code, out)
	}
	if !strings.Contains(out, "版本校验通过") {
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
			want: "没有 RT_VERSION 资源",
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
		table := versionStringTable("040904B0", versionStringEntry("FileVersion", "1.2.3"))
		body := versionBody(fixedFileInfo(), versionStringFileInfo(table))
		out, code := runVersionCheck(t, versionPE(body, decoy), "1.2.3")
		if code == 0 {
			t.Fatalf("check_version.py accepted a resource without ProductVersion:\n%s", out)
		}
		if !strings.Contains(out, "ProductVersion") {
			t.Fatalf("output %q does not name the missing ProductVersion", out)
		}
	})
}

// TestVersionResourceCheckRejectsMalformedStructures pins the structural
// checks around the version strings: each StringTable (8-digit hex
// language/code page key) directly under the root's StringFileInfo must carry
// FileVersion and ProductVersion itself, matched case-insensitively and
// without repeating a field name inside one table, and the root must carry a
// valid 52-byte VS_FIXEDFILEINFO value. Each fixture below would have passed a
// loose walk (recursive collection of every "StringFileInfo" subtree, global
// seen map, case-sensitive names, unchecked fixed info).
func TestVersionResourceCheckRejectsMalformedStructures(t *testing.T) {
	fv := versionStringEntry("FileVersion", "1.2.3")
	pv := versionStringEntry("ProductVersion", "1.2.3")
	table := func(entries ...[]byte) []byte { return versionStringTable("040904B0", entries...) }

	cases := []struct {
		name string
		body []byte
		want string
	}{
		{
			name: "FileVersion and ProductVersion in different StringTables",
			body: versionBody(fixedFileInfo(), versionStringFileInfo(
				versionStringTable("040904B0", fv),
				versionStringTable("040704B0", pv),
			)),
			want: "缺少 ProductVersion",
		},
		{
			name: "fields only inside a DECOY-named StringTable",
			body: versionBody(fixedFileInfo(), versionStringFileInfo(
				versionStringTable("DECOY", fv, pv),
			)),
			want: "8 位十六进制",
		},
		{
			name: "StringTable key is not hex",
			body: versionBody(fixedFileInfo(), versionStringFileInfo(
				versionStringTable("040904BG", fv, pv),
			)),
			want: "8 位十六进制",
		},
		{
			name: "StringTable key is too short",
			body: versionBody(fixedFileInfo(), versionStringFileInfo(
				versionStringTable("0409", fv, pv),
			)),
			want: "8 位十六进制",
		},
		{
			name: "StringFileInfo nested under VarFileInfo is not collected",
			body: versionBody(fixedFileInfo(), versionNode("VarFileInfo", 1, nil,
				versionStringFileInfo(table(fv, pv)),
			)),
			want: "没有 StringFileInfo",
		},
		{
			name: "lowercase field name carrying another version",
			body: versionBody(fixedFileInfo(), versionStringFileInfo(
				table(versionStringEntry("fileversion", "9.9.9"), pv),
			)),
			want: "9.9.9",
		},
		{
			name: "lowercase decoy ahead of the correct field",
			body: versionBody(fixedFileInfo(), versionStringFileInfo(
				table(versionStringEntry("fileversion", "9.9.9"), fv, pv),
			)),
			want: "9.9.9",
		},
		{
			name: "duplicate FileVersion with the same value",
			body: versionBody(fixedFileInfo(), versionStringFileInfo(
				table(fv, fv, pv),
			)),
			want: "重复",
		},
		{
			name: "FileVersion repeated in a second StringTable",
			body: versionBody(fixedFileInfo(), versionStringFileInfo(
				table(fv, pv),
				versionStringTable("040704B0", fv),
			)),
			want: "缺少 ProductVersion",
		},
		{
			name: "second language StringTable carries another version",
			body: versionBody(fixedFileInfo(), versionStringFileInfo(
				table(fv, pv),
				versionStringTable("080404B0",
					versionStringEntry("FileVersion", "9.9.9"), pv),
			)),
			want: "9.9.9",
		},
		{
			name: "VS_FIXEDFILEINFO is empty",
			body: versionBody(nil, versionStringFileInfo(table(fv, pv))),
			want: "VS_FIXEDFILEINFO",
		},
		{
			name: "VS_FIXEDFILEINFO has the wrong signature",
			body: versionBody(func() []byte {
				f := fixedFileInfo()
				binary.LittleEndian.PutUint32(f, 0x12345678)
				return f
			}(), versionStringFileInfo(table(fv, pv))),
			want: "签名",
		},
		{
			name: "VS_FIXEDFILEINFO is the wrong length",
			body: versionBody(func() []byte {
				return fixedFileInfo()[:48]
			}(), versionStringFileInfo(table(fv, pv))),
			want: "52",
		},
		{
			name: "VS_FIXEDFILEINFO has the wrong structure version",
			body: versionBody(func() []byte {
				f := fixedFileInfo()
				binary.LittleEndian.PutUint32(f[4:], 0x00020000)
				return f
			}(), versionStringFileInfo(table(fv, pv))),
			want: "结构版本",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := runVersionCheck(t, versionPE(tc.body, nil), "1.2.3")
			if code == 0 {
				t.Fatalf("check_version.py accepted %s:\n%s", tc.name, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("output %q does not contain %q", out, tc.want)
			}
		})
	}
}

// TestVersionResourceCheckOnRealGoversioninfoArtifact runs the checker on a
// real goversioninfo-produced executable (versioninfo.json says 0.0.1).
func TestVersionResourceCheckOnRealGoversioninfoArtifact(t *testing.T) {
	python, _, _ := realWindowsArtifactTools(t)
	exe := buildRealWindowsArtifact(t, nil)

	res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_version.py"), exe, "0.0.1")
	if res.Err != nil {
		t.Fatalf("check_version.py rejected the real artifact: %v\n%s", res.Err, res.Combined())
	}
	if !strings.Contains(string(res.Stdout), "版本校验通过") {
		t.Fatalf("unexpected output: %s", res.Stdout)
	}

	res = testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_version.py"), exe, "9.9.9")
	if res.Err == nil {
		t.Fatalf("check_version.py accepted a real artifact for the wrong version:\n%s", res.Combined())
	}
	if !strings.Contains(string(res.Combined()), "FileVersion") {
		t.Fatalf("output %q does not name the mismatching field", res.Combined())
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

// TestVersionResourceCheckRejectsDeepNestingWithoutTraceback pins the
// recursion guard: the VS_VERSIONINFO node grammar is recursive on its own, so
// a crafted resource nested deeper than Python's recursion limit must fail
// with the same one-line reason as every other rejection instead of a
// traceback in the build log.
func TestVersionResourceCheckRejectsDeepNestingWithoutTraceback(t *testing.T) {
	deep := versionStringEntry("X", "")
	for i := 0; i < 2000; i++ {
		deep = versionNode("V", 0, nil, deep)
	}
	if len(deep) >= 1<<16 {
		t.Fatalf("deep fixture is %d bytes; wLength is 16-bit", len(deep))
	}
	out, code := runVersionCheck(t, versionPE(versionBody(fixedFileInfo(), deep), nil), "1.2.3")
	if code == 0 {
		t.Fatalf("check_version.py accepted a deeply nested resource:\n%s", out)
	}
	if strings.Contains(out, "Traceback (most recent call last)") {
		t.Fatalf("deep nesting leaked a traceback:\n%s", out)
	}
	if !strings.Contains(out, "版本校验失败") || !strings.Contains(out, "嵌套过深") {
		t.Fatalf("output = %q, want a one-line failure naming the nesting", out)
	}
}
