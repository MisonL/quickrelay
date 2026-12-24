package quickrelay_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MisonL/quickrelay/internal/testproc"
)

// The checked-in templates are the property spec the release artifacts are
// whitelisted by in IP-Guard (owner decision 2026-12-22, item 195: whitelist
// by installer properties, not by hashes). TestArtifactPropertiesTemplatesMatchSpec pins the
// exact field values here so editing a template is an explicit, reviewed
// change: check_properties.py can only prove "artifact equals template", so
// without this canonical table a drifted template would pass the whole gate
// chain unnoticed. The spec narrative lives in docs/build.md
// 「Windows 产物版本属性」.
var canonicalStringFileInfo = map[string]map[string]string{
	"build/versioninfo.json": {
		"Comments":         "QuickRelay remote operations temporary tunnel host",
		"CompanyName":      "QuickRelay Contributors",
		"FileDescription":  "QuickRelay host",
		"FileVersion":      "0.0.1",
		"InternalName":     "quickrelay-host",
		"LegalCopyright":   "MIT License",
		"LegalTrademarks":  "",
		"OriginalFilename": "host_windows_amd64.exe",
		"PrivateBuild":     "",
		"ProductName":      "QuickRelay",
		"ProductVersion":   "0.0.1",
		"SpecialBuild":     "",
	},
	"build/versioninfo.agent.json": {
		"Comments":         "QuickRelay remote operations temporary tunnel agent",
		"CompanyName":      "QuickRelay Contributors",
		"FileDescription":  "QuickRelay agent",
		"FileVersion":      "0.0.1",
		"InternalName":     "quickrelay-agent",
		"LegalCopyright":   "MIT License",
		"LegalTrademarks":  "",
		"OriginalFilename": "agent_windows_amd64.exe",
		"PrivateBuild":     "",
		"ProductName":      "QuickRelay",
		"ProductVersion":   "0.0.1",
		"SpecialBuild":     "",
	},
}

func TestArtifactPropertiesTemplatesMatchSpec(t *testing.T) {
	for path, canonical := range canonicalStringFileInfo {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var doc struct {
			StringFileInfo map[string]string `json:"StringFileInfo"`
			VarFileInfo    struct {
				Translation map[string]string `json:"Translation"`
			} `json:"VarFileInfo"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		if len(doc.StringFileInfo) != len(canonical) {
			t.Errorf("%s: StringFileInfo has %d fields, canonical spec has %d", path, len(doc.StringFileInfo), len(canonical))
		}
		for field, want := range canonical {
			got, ok := doc.StringFileInfo[field]
			if !ok {
				t.Errorf("%s: StringFileInfo lacks %s (canonical spec)", path, field)
				continue
			}
			if got != want {
				t.Errorf("%s: %s = %q, canonical spec says %q", path, field, got, want)
			}
		}
		for field := range doc.StringFileInfo {
			if _, ok := canonical[field]; !ok {
				t.Errorf("%s: StringFileInfo carries unagreed field %s (canonical spec)", path, field)
			}
		}
		// The StringTable key the artifact must carry is read from VarFileInfo,
		// so the canonical table pins it here too.
		if doc.VarFileInfo.Translation["LangID"] != "0409" || doc.VarFileInfo.Translation["CharsetID"] != "04B0" {
			t.Errorf("%s: VarFileInfo.Translation must be LangID 0409 / CharsetID 04B0", path)
		}
	}
}

// propTemplate writes a temporary versioninfo template carrying the given
// StringFileInfo (plus the standard en-US/Unicode translation) and returns its
// path. Synthetic check tests use it so the expected values come from the same
// file the checker loads, exactly like the real templates in build.sh.
func propTemplate(t *testing.T, strings map[string]string) string {
	t.Helper()
	doc := map[string]any{
		"FixedFileInfo": map[string]any{
			"FileVersion":    map[string]any{"Major": 0, "Minor": 0, "Patch": 1, "Build": 0},
			"ProductVersion": map[string]any{"Major": 0, "Minor": 0, "Patch": 1, "Build": 0},
			"FileFlagsMask":  "3f",
			"FileFlags":      "00",
			"FileOS":         "040004",
			"FileType":       "01",
			"FileSubType":    "00",
		},
		"StringFileInfo": strings,
		"VarFileInfo":    map[string]any{"Translation": map[string]string{"LangID": "0409", "CharsetID": "04B0"}},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal template: %v", err)
	}
	path := filepath.Join(t.TempDir(), "versioninfo.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write template: %v", err)
	}
	return path
}

// fixedFileInfoVersions returns a valid VS_FIXEDFILEINFO value with the given
// packed (ms, ls) version pairs, the way gen_versioninfo renders a release
// version into the document.
func fixedFileInfoVersions(file, product [2][2]uint16) []byte {
	fixed := fixedFileInfo()
	pair := func(off int, v [2][2]uint16) {
		binary.LittleEndian.PutUint32(fixed[off:], uint32(v[0][0])<<16|uint32(v[0][1]))
		binary.LittleEndian.PutUint32(fixed[off+4:], uint32(v[1][0])<<16|uint32(v[1][1]))
	}
	pair(8, file)
	pair(16, product)
	return fixed
}

// propResource assembles the full VS_VERSION_INFO body the checker expects for
// a template: a 040904B0 StringTable holding the non-empty fields (the three
// not-used-for-matching fields are empty and goversioninfo omits them) and the
// packed version numbers.
func propResource(entries [][2]string, file, product [2][2]uint16) []byte {
	entriesNodes := make([][]byte, 0, len(entries))
	for _, e := range entries {
		entriesNodes = append(entriesNodes, versionStringEntry(e[0], e[1]))
	}
	table := versionStringTable("040904B0", entriesNodes...)
	return versionBody(fixedFileInfoVersions(file, product), versionStringFileInfo(table))
}

// propEntries is the canonical host field set used by the synthetic tests
// (version 1.2.3 baked into the strings; fixed numbers match).
func propEntries() [][2]string {
	return [][2]string{
		{"Comments", "QuickRelay remote operations temporary tunnel host"},
		{"CompanyName", "QuickRelay Contributors"},
		{"FileDescription", "QuickRelay host"},
		{"FileVersion", "1.2.3"},
		{"InternalName", "quickrelay-host"},
		{"LegalCopyright", "MIT License"},
		{"OriginalFilename", "host_windows_amd64.exe"},
		{"ProductName", "QuickRelay"},
		{"ProductVersion", "1.2.3"},
	}
}

func propTemplateHostStrings(version string) map[string]string {
	s := map[string]string{
		"Comments":         "QuickRelay remote operations temporary tunnel host",
		"CompanyName":      "QuickRelay Contributors",
		"FileDescription":  "QuickRelay host",
		"InternalName":     "quickrelay-host",
		"LegalCopyright":   "MIT License",
		"LegalTrademarks":  "",
		"OriginalFilename": "host_windows_amd64.exe",
		"PrivateBuild":     "",
		"ProductName":      "QuickRelay",
		"SpecialBuild":     "",
	}
	s["FileVersion"] = version
	s["ProductVersion"] = version
	return s
}

func runPropertiesCheck(t *testing.T, pe []byte, templatePath, expected string) (string, int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, pe, 0o644); err != nil {
		t.Fatalf("write sample PE: %v", err)
	}
	return runPythonScriptWithEnv(t, nil, "check_properties.py", path, templatePath, expected)
}

func TestPropertiesCheckAcceptsFullResource(t *testing.T) {
	entries := propEntries()
	strs := map[string]string{}
	for _, e := range entries {
		strs[e[0]] = e[1]
		for _, neutral := range []string{"LegalTrademarks", "PrivateBuild", "SpecialBuild"} {
			strs[neutral] = ""
		}
	}
	template := propTemplate(t, strs)
	out, code := runPropertiesCheck(t, versionPE(propResource(entries, [2][2]uint16{{1, 2}, {3, 0}}, [2][2]uint16{{1, 2}, {3, 0}}), nil), template, "1.2.3")
	if code != 0 {
		t.Fatalf("check_properties.py = %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "属性校验通过") {
		t.Fatalf("unexpected output: %s", out)
	}
}

// TestPropertiesCheckRejectsDrift pins every rejection that matters for the
// IP-Guard matching contract: a whitelisted field may not change value, go
// missing, gain an unagreed sibling, move to another table, or disagree with
// the fixed version numbers - and a decoy copy of the right bytes elsewhere in
// the file must not paper over any of it.
func TestPropertiesCheckRejectsDrift(t *testing.T) {
	strs := propTemplateHostStrings("1.2.3")
	template := propTemplate(t, strs)
	good := propEntries()
	packed := [2][2]uint16{{1, 2}, {3, 0}}

	withEntries := func(mut func(entries [][2]string) [][2]string) []byte {
		return versionPE(propResource(mut(append([][2]string{}, good...)), packed, packed), nil)
	}

	cases := []struct {
		name string
		pe   []byte
		want string
	}{
		{
			name: "OriginalFilename drifted",
			pe: withEntries(func(e [][2]string) [][2]string {
				for i := range e {
					if e[i][0] == "OriginalFilename" {
						e[i][1] = "renamed_qd_agent.exe"
					}
				}
				return e
			}),
			want: "OriginalFilename",
		},
		{
			name: "Comments dropped",
			pe: withEntries(func(e [][2]string) [][2]string {
				out := e[:0]
				for _, x := range e {
					if x[0] != "Comments" {
						out = append(out, x)
					}
				}
				return out
			}),
			want: "缺少字段 Comments",
		},
		{
			name: "unagreed extra field",
			pe: withEntries(func(e [][2]string) [][2]string {
				return append(e, [2]string{"Foo", "bar"})
			}),
			want: "未约定字段",
		},
		{
			name: "two StringTables",
			pe: versionPE(versionBody(fixedFileInfoVersions(packed, packed), versionStringFileInfo(
				versionStringTable("040904B0", stringsToNodes(good)...),
				versionStringTable("080404B0", stringsToNodes(good)...),
			)), nil),
			want: "期望恰好 1 张",
		},
		{
			name: "wrong StringTable key",
			pe: versionPE(versionBody(fixedFileInfoVersions(packed, packed), versionStringFileInfo(
				versionStringTable("080404B0", stringsToNodes(good)...),
			)), nil),
			want: "StringTable 键",
		},
		{
			name: "duplicated field in table",
			pe: withEntries(func(e [][2]string) [][2]string {
				return append(e, [2]string{"fileversion", "1.2.3"})
			}),
			want: "重复了字段",
		},
		{
			name: "fixed file version disagrees with strings",
			pe:   versionPE(propResource(good, [2][2]uint16{{9, 9}, {9, 0}}, packed), nil),
			want: "FixedFileInfo 版本",
		},
		{
			name: "FileVersion string wrong",
			pe: withEntries(func(e [][2]string) [][2]string {
				for i := range e {
					if e[i][0] == "FileVersion" {
						e[i][1] = "9.9.9"
					}
				}
				return e
			}),
			want: "FileVersion",
		},
		{
			name: "empty-string field carries a value",
			pe: withEntries(func(e [][2]string) [][2]string {
				return append(e, [2]string{"SpecialBuild", "beta"})
			}),
			want: "SpecialBuild",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := runPropertiesCheck(t, tc.pe, template, "1.2.3")
			if code == 0 {
				t.Fatalf("check_properties.py accepted %s:\n%s", tc.name, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("output %q does not name %q", out, tc.want)
			}
		})
	}

	t.Run("decoy cannot mask a drifted artifact", func(t *testing.T) {
		// The correct UTF-16LE OriginalFilename bytes sit in the file tail while
		// the resource carries the drifted value - a whole-file scan would pass.
		entries := append([][2]string{}, good...)
		for i := range entries {
			if entries[i][0] == "OriginalFilename" {
				entries[i][1] = "renamed_qd_agent.exe"
			}
		}
		pe := versionPE(propResource(entries, packed, packed), utf16leBytes("host_windows_amd64.exe"))
		out, code := runPropertiesCheck(t, pe, template, "1.2.3")
		if code == 0 {
			t.Fatalf("check_properties.py accepted a drifted resource next to a decoy:\n%s", out)
		}
		if !strings.Contains(out, "OriginalFilename") {
			t.Fatalf("output %q does not name OriginalFilename", out)
		}
	})

	t.Run("no RT_VERSION resource", func(t *testing.T) {
		pe := buildSyntheticMultiPE([]syntheticResource{{typeID: 10, id: 1, body: utf16leBytes("1.2.3")}}, nil)
		out, code := runPropertiesCheck(t, pe, template, "1.2.3")
		if code == 0 {
			t.Fatalf("check_properties.py accepted a binary without RT_VERSION:\n%s", out)
		}
		if !strings.Contains(out, "没有 RT_VERSION 资源") {
			t.Fatalf("output %q does not report the missing resource", out)
		}
	})

	t.Run("two RT_VERSION resources rejected", func(t *testing.T) {
		body := propResource(good, packed, packed)
		pe := buildSyntheticMultiPE([]syntheticResource{
			{typeID: 16, id: 1, body: body},
			{typeID: 16, id: 2, body: body},
		}, nil)
		out, code := runPropertiesCheck(t, pe, template, "1.2.3")
		if code == 0 {
			t.Fatalf("check_properties.py accepted two RT_VERSION resources:\n%s", out)
		}
		if !strings.Contains(out, "期望恰好 1 个") {
			t.Fatalf("output %q does not report the resource count", out)
		}
	})
}

func stringsToNodes(entries [][2]string) [][]byte {
	nodes := make([][]byte, 0, len(entries))
	for _, e := range entries {
		nodes = append(nodes, versionStringEntry(e[0], e[1]))
	}
	return nodes
}

// TestPropertiesCheckAcceptsEmptyNeutralFields pins the other side of the
// not-used-for-matching rule: the trio may be present as empty strings (the
// template declares them; some toolchain builds keep them) as long as the
// agreed nine are intact.
func TestPropertiesCheckAcceptsEmptyNeutralFields(t *testing.T) {
	strs := propTemplateHostStrings("1.2.3")
	template := propTemplate(t, strs)
	entries := append(propEntries(),
		[2]string{"LegalTrademarks", ""},
		[2]string{"PrivateBuild", ""},
		[2]string{"SpecialBuild", ""},
	)
	packed := [2][2]uint16{{1, 2}, {3, 0}}
	out, code := runPropertiesCheck(t, versionPE(propResource(entries, packed, packed), nil), template, "1.2.3")
	if code != 0 {
		t.Fatalf("check_properties.py rejected empty neutral fields (exit %d):\n%s", code, out)
	}
}

// TestPropertiesCheckWritesUTF8UnderWindowsCodePage mirrors the version
// checker's console-encoding pin for the new gate.
func TestPropertiesCheckWritesUTF8UnderWindowsCodePage(t *testing.T) {
	strs := propTemplateHostStrings("1.2.3")
	template := propTemplate(t, strs)
	packed := [2][2]uint16{{1, 2}, {3, 0}}
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, versionPE(propResource(propEntries(), packed, packed), nil), 0o644); err != nil {
		t.Fatalf("write sample PE: %v", err)
	}
	out, code := runPythonScriptWithEnv(t, []string{"PYTHONIOENCODING=cp1252"}, "check_properties.py", path, template, "1.2.3")
	if code != 0 {
		t.Fatalf("check_properties.py = %d under PYTHONIOENCODING=cp1252, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "属性校验通过") {
		t.Fatalf("output = %q, want the UTF-8 Chinese summary", out)
	}
}

// TestGenVersioninfoRendersAndValidates pins the generator: a good template and
// version produce the version-substituted document, and a bad version, a
// drifted field set or an emptied matching field fail with a one-line reason
// instead of embedding a broken spec.
func TestGenVersioninfoRendersAndValidates(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	runGen := func(templatePath, version string) (string, int) {
		out := filepath.Join(t.TempDir(), "rendered.json")
		res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python,
			filepath.Join("build", "gen_versioninfo.py"), templatePath, version, out)
		if res.Err == nil {
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatalf("read rendered: %v", err)
			}
			return string(raw), 0
		}
		return string(res.Combined()), res.ExitCode()
	}

	strs := propTemplateHostStrings("0.0.1")
	good := propTemplate(t, strs)
	rendered, code := runGen(good, "1.2.3-rc1")
	if code != 0 {
		t.Fatalf("gen_versioninfo.py rejected a good template: %s", rendered)
	}
	var doc struct {
		StringFileInfo map[string]string `json:"StringFileInfo"`
		FixedFileInfo  struct {
			FileVersion map[string]int `json:"FileVersion"`
		} `json:"FixedFileInfo"`
	}
	if err := json.Unmarshal([]byte(rendered), &doc); err != nil {
		t.Fatalf("parse rendered: %v", err)
	}
	if doc.StringFileInfo["FileVersion"] != "1.2.3-rc1" || doc.StringFileInfo["ProductVersion"] != "1.2.3-rc1" {
		t.Fatalf("rendered version strings = %q/%q, want 1.2.3-rc1", doc.StringFileInfo["FileVersion"], doc.StringFileInfo["ProductVersion"])
	}
	if doc.FixedFileInfo.FileVersion["Major"] != 1 || doc.FixedFileInfo.FileVersion["Minor"] != 2 ||
		doc.FixedFileInfo.FileVersion["Patch"] != 3 || doc.FixedFileInfo.FileVersion["Build"] != 0 {
		t.Fatalf("rendered fixed version = %v, want 1.2.3.0", doc.FixedFileInfo.FileVersion)
	}

	out, code := runGen(good, "v1.2.3")
	if code == 0 || !strings.Contains(out, "版本号必须以 MAJOR.MINOR.PATCH 开头") {
		t.Fatalf("gen_versioninfo.py accepted version %q (exit %d):\n%s", "v1.2.3", code, out)
	}

	badFields := propTemplateHostStrings("0.0.1")
	delete(badFields, "Comments")
	out, code = runGen(propTemplate(t, badFields), "1.2.3")
	if code == 0 || !strings.Contains(out, "Comments") {
		t.Fatalf("gen_versioninfo.py accepted a template without Comments (exit %d):\n%s", code, out)
	}

	emptied := propTemplateHostStrings("0.0.1")
	emptied["OriginalFilename"] = ""
	out, code = runGen(propTemplate(t, emptied), "1.2.3")
	if code == 0 || !strings.Contains(out, "OriginalFilename") {
		t.Fatalf("gen_versioninfo.py accepted an empty matching field (exit %d):\n%s", code, out)
	}
}

// buildWindowsArtifactWithTemplate compiles a stub program for windows/amd64
// with a real goversioninfo .syso rendered from the given checked-in template
// (optionally plus the repo manifest), mirroring what build.sh does per role.
func buildWindowsArtifactWithTemplate(t *testing.T, templateRel string, withManifest bool) string {
	t.Helper()
	python, gvi, gobin := realWindowsArtifactTools(t)
	templateAbs, err := filepath.Abs(templateRel)
	if err != nil {
		t.Fatalf("resolve template path: %v", err)
	}
	manifestAbs, err := filepath.Abs(filepath.Join("build", "windows-manifest.xml"))
	if err != nil {
		t.Fatalf("resolve manifest path: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module proptests\n\ngo 1.26.0\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	rendered := filepath.Join(dir, "versioninfo.json")
	if gen := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python,
		filepath.Join("build", "gen_versioninfo.py"), templateAbs, "0.0.1", rendered); gen.Err != nil {
		t.Fatalf("gen_versioninfo.py: %v\n%s", gen.Err, gen.Combined())
	}
	syso := filepath.Join(dir, "props_windows_amd64.syso")
	args := []string{"-64", "-o", syso}
	if withManifest {
		args = append(args, "-manifest", manifestAbs)
	}
	args = append(args, rendered)
	if run := testproc.Run(t, testproc.Options{Budget: gviBudget}, gvi, args...); run.Err != nil {
		t.Fatalf("goversioninfo: %v\n%s", run.Err, run.Combined())
	}
	exe := filepath.Join(dir, "sample.exe")
	if build := testproc.Run(t, testproc.Options{
		Budget: goBuildBudget,
		Dir:    dir,
		Env:    append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0"),
	}, gobin, "build", "-trimpath", "-buildvcs=false", "-o", exe, "."); build.Err != nil {
		t.Fatalf("go build: %v\n%s", build.Err, build.Combined())
	}
	return exe
}

// TestPropertyChecksOnRealGoversioninfoArtifacts runs the full generation and
// gate chain against real goversioninfo output for BOTH roles: each artifact
// must satisfy its own template, fail the other role's template, and the agent
// artifact must carry no RT_MANIFEST (only host is pinned to
// requireAdministrator; agent keeps the non-elevated default).
func TestPropertyChecksOnRealGoversioninfoArtifacts(t *testing.T) {
	python, _, _ := realWindowsArtifactTools(t)
	hostExe := buildWindowsArtifactWithTemplate(t, filepath.Join("build", "versioninfo.json"), true)
	agentExe := buildWindowsArtifactWithTemplate(t, filepath.Join("build", "versioninfo.agent.json"), false)

	res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_properties.py"), hostExe,
		filepath.Join("build", "versioninfo.json"), "0.0.1")
	if res.Err != nil {
		t.Fatalf("check_properties.py rejected the real host artifact: %v\n%s", res.Err, res.Combined())
	}
	res = testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_properties.py"), agentExe,
		filepath.Join("build", "versioninfo.agent.json"), "0.0.1")
	if res.Err != nil {
		t.Fatalf("check_properties.py rejected the real agent artifact: %v\n%s", res.Err, res.Combined())
	}

	// Role mix-up must fail: the artifacts differ in four stable fields
	// (whichever one the checker reports first depends on template order).
	res = testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_properties.py"), agentExe,
		filepath.Join("build", "versioninfo.json"), "0.0.1")
	if res.Err == nil || !strings.Contains(string(res.Combined()), "属性校验失败") {
		t.Fatalf("check_properties.py accepted the agent artifact against the host template:\n%s", res.Combined())
	}

	// The agent carries a version resource but no manifest of its own.
	res = testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_manifest.py"), agentExe)
	if res.Err == nil || !strings.Contains(string(res.Combined()), "没有 RT_MANIFEST") {
		t.Fatalf("the real agent artifact unexpectedly satisfies the host manifest gate:\n%s", res.Combined())
	}
	res = testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_manifest.py"), hostExe)
	if res.Err != nil {
		t.Fatalf("check_manifest.py rejected the real host artifact: %v\n%s", res.Err, res.Combined())
	}

	// The agent guard (--no-manifest) accepts the real agent artifact and
	// rejects an agent artifact that embeds the host's elevated manifest: the
	// mis-wired goversioninfo build.sh must catch.
	res = testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_manifest.py"), "--no-manifest", agentExe)
	if res.Err != nil {
		t.Fatalf("check_manifest.py --no-manifest rejected the real agent artifact: %v\n%s", res.Err, res.Combined())
	}
	if !strings.Contains(string(res.Stdout), "无 RT_MANIFEST") {
		t.Fatalf("unexpected output: %s", res.Stdout)
	}
	elevatedAgent := buildWindowsArtifactWithTemplate(t, filepath.Join("build", "versioninfo.agent.json"), true)
	res = testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_manifest.py"), "--no-manifest", elevatedAgent)
	if res.Err == nil {
		t.Fatalf("check_manifest.py --no-manifest accepted an agent artifact carrying the host manifest:\n%s", res.Combined())
	}
	if !strings.Contains(string(res.Combined()), "不得嵌入") || !strings.Contains(string(res.Combined()), "requireAdministrator") {
		t.Fatalf("output %q does not name the forbidden manifest", res.Combined())
	}
}

// TestArtifactManifestReadsBackFromBinary pins that ARTIFACT_PROPERTIES.json
// records what the produced binaries actually carry: it is regenerated from a
// byte-patched copy whose OriginalFilename no longer matches the template, and
// the manifest must report the patched value while the gate turns red. A
// manifest that echoed the template would make a "template right, binary
// wrong" release look clean.
func TestArtifactManifestReadsBackFromBinary(t *testing.T) {
	python, _, _ := realWindowsArtifactTools(t)
	dir := t.TempDir()
	hostExe := buildWindowsArtifactWithTemplate(t, filepath.Join("build", "versioninfo.json"), true)
	agentExe := buildWindowsArtifactWithTemplate(t, filepath.Join("build", "versioninfo.agent.json"), false)
	hostCopy := filepath.Join(dir, "host_windows_amd64.exe")
	agentCopy := filepath.Join(dir, "agent_windows_amd64.exe")
	for src, dst := range map[string]string{hostExe: hostCopy, agentExe: agentCopy} {
		raw, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		if err := os.WriteFile(dst, raw, 0o644); err != nil {
			t.Fatalf("copy artifact: %v", err)
		}
	}
	// A non-PE file must appear with a null version resource, not an error.
	textPath := filepath.Join(dir, "server_linux_amd64")
	if err := os.WriteFile(textPath, []byte("#!/bin/sh\necho not a PE\n"), 0o755); err != nil {
		t.Fatalf("write stub: %v", err)
	}
	// SHA256SUMS is a sidecar, not an artifact, and must stay out of the list.
	sumsPath := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(sumsPath, []byte("x  host_windows_amd64.exe\n"), 0o644); err != nil {
		t.Fatalf("write SHA256SUMS: %v", err)
	}

	manifestPath := filepath.Join(dir, "ARTIFACT_PROPERTIES.json")
	if res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "artifact_manifest.py"), manifestPath,
		hostCopy, agentCopy, textPath, sumsPath); res.Err != nil {
		t.Fatalf("artifact_manifest.py failed: %v\n%s", res.Err, res.Combined())
	}
	entries := readManifest(t, manifestPath)
	if len(entries) != 3 {
		t.Fatalf("manifest lists %d artifacts, want 3 (SHA256SUMS skipped): %v", len(entries), namesOf(entries))
	}
	hostEntry := entryByName(t, entries, "host_windows_amd64.exe")
	strs := manifestStrings(t, hostEntry)
	for field, want := range canonicalStringFileInfo["build/versioninfo.json"] {
		if want == "" {
			continue
		}
		if strs[field] != want {
			t.Errorf("manifest %s = %q, want %q", field, strs[field], want)
		}
	}
	if got := manifestSHA256(t, hostCopy); got != hostEntry["sha256"] {
		t.Errorf("manifest sha256 = %q, computed %q", hostEntry["sha256"], got)
	}
	if size := hostEntry["size_bytes"]; size != float64(lenOf(t, hostCopy)) {
		t.Errorf("manifest size_bytes = %v, file is %d", size, lenOf(t, hostCopy))
	}
	textEntry := entryByName(t, entries, "server_linux_amd64")
	if textEntry["version_resource"] != nil {
		t.Fatalf("non-PE version_resource = %v, want null", textEntry["version_resource"])
	}

	// Byte-patch the agent copy: "agent_windows_amd64.exe" -> "Agent_windows_amd64.exe"
	// (same length, inside the version resource only).
	raw, err := os.ReadFile(agentCopy)
	if err != nil {
		t.Fatalf("read agent copy: %v", err)
	}
	needle := utf16leBytes("agent_windows_amd64.exe")
	positions := []int{}
	for base := 0; ; {
		off := bytes.Index(raw[base:], needle)
		if off < 0 {
			break
		}
		positions = append(positions, base+off)
		base += off + 1
	}
	if len(positions) != 1 {
		t.Fatalf("fixture: expected exactly one UTF-16LE copy of the agent OriginalFilename, found %d", len(positions))
	}
	raw[positions[0]] = 'A'
	if err := os.WriteFile(agentCopy, raw, 0o644); err != nil {
		t.Fatalf("write patched agent copy: %v", err)
	}

	gate := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_properties.py"), agentCopy,
		filepath.Join("build", "versioninfo.agent.json"), "0.0.1")
	if gate.Err == nil {
		t.Fatalf("check_properties.py accepted a tampered artifact:\n%s", gate.Combined())
	}
	if !strings.Contains(string(gate.Combined()), "OriginalFilename") {
		t.Fatalf("gate output %q does not name the tampered field", gate.Combined())
	}

	manifestPath2 := filepath.Join(dir, "ARTIFACT_PROPERTIES.patched.json")
	if res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "artifact_manifest.py"), manifestPath2, agentCopy); res.Err != nil {
		t.Fatalf("artifact_manifest.py on patched artifact failed: %v\n%s", res.Err, res.Combined())
	}
	patched := manifestStrings(t, entryByName(t, readManifest(t, manifestPath2), "agent_windows_amd64.exe"))
	if patched["OriginalFilename"] != "Agent_windows_amd64.exe" {
		t.Fatalf("manifest OriginalFilename = %q, want the patched value read back from the binary", patched["OriginalFilename"])
	}
}

type manifestEntry = map[string]any

func readManifest(t *testing.T, path string) []manifestEntry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var doc struct {
		Artifacts []manifestEntry `json:"artifacts"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	return doc.Artifacts
}

func namesOf(entries []manifestEntry) []string {
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e["file"].(string))
	}
	return names
}

func entryByName(t *testing.T, entries []manifestEntry, name string) manifestEntry {
	t.Helper()
	for _, e := range entries {
		if e["file"] == name {
			return e
		}
	}
	t.Fatalf("manifest has no entry for %s: %v", name, namesOf(entries))
	return nil
}

func manifestStrings(t *testing.T, entry manifestEntry) map[string]string {
	t.Helper()
	rv, ok := entry["version_resource"].([]any)
	if !ok || len(rv) != 1 {
		t.Fatalf("entry %v lacks a single version resource", entry["file"])
	}
	tables, ok := rv[0].(map[string]any)["tables"].([]any)
	if !ok || len(tables) != 1 {
		t.Fatalf("entry %v lacks a single StringTable", entry["file"])
	}
	entries, ok := tables[0].(map[string]any)["entries"].([]any)
	if !ok {
		t.Fatalf("StringTable has no entries list")
	}
	out := map[string]string{}
	for _, e := range entries {
		m, ok := e.(map[string]any)
		if !ok {
			t.Fatalf("string entry is not an object: %v", e)
		}
		out[m["name"].(string)] = m["value"].(string)
	}
	return out
}

func manifestSHA256(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read for sha256: %v", err)
	}
	sum := sha256.Sum256(raw)
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(sum)*2)
	for _, b := range sum {
		out = append(out, hexdigits[b>>4], hexdigits[b&0xF])
	}
	return string(out)
}

func lenOf(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	return info.Size()
}

// TestBuildScriptWiresPropertyPipeline pins the build.sh integration: both
// templates go through gen_versioninfo.py, both Windows artifacts through
// check_properties.py, and the release manifest is generated from the build
// output. Losing any of these lines would silently drop a role or the manifest
// from every future release.
func TestBuildScriptWiresPropertyPipeline(t *testing.T) {
	src, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatalf("read build.sh: %v", err)
	}
	script := string(src)
	for _, line := range []string{
		`python3 build/gen_versioninfo.py build/versioninfo.json "$RAW_VERSION"`,
		`python3 build/gen_versioninfo.py build/versioninfo.agent.json "$RAW_VERSION"`,
		`goversioninfo -64 -o "$SYSO_AGENT"`,
		`python3 build/check_properties.py "$WINDOWS_HOST" build/versioninfo.json "$VERSIONINFO_CHECK"`,
		`python3 build/check_properties.py "$WINDOWS_AGENT" build/versioninfo.agent.json "$VERSIONINFO_CHECK"`,
		`python3 build/artifact_manifest.py "${OUT}/ARTIFACT_PROPERTIES.json" "${OUT}"/*`,
	} {
		if !strings.Contains(script, line) {
			t.Fatalf("build.sh is missing the wiring line:\n%s", line)
		}
	}
	if strings.Contains(script, `"$SYSO"`) {
		t.Fatalf("build.sh still references the old single $SYSO variable")
	}
}
