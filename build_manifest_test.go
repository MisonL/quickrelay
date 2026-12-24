package quickrelay_test

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/testproc"
)

// buildSyntheticPE assembles a minimal PE32+ image whose .rsrc section holds
// one RT_MANIFEST resource per entry (manifest id i+1, language 0x409). fileTail
// is appended as section-less bytes, the way Go string literals live in an
// image, so a test can plant decoy text that a substring check would match.
func buildSyntheticPE(manifests [][]byte, fileTail []byte) []byte {
	const (
		rawOff     = 0x400
		rsrcRVA    = 0x1000
		dirLen     = 16
		entryLen   = 8
		dataEntry  = 16
		langID     = 0x409
		rtManifest = 24
	)
	// Lay out the resource tree relative to the root directory: level 0 (type)
	// at 0, level 1 (id) right after it, then one language directory per
	// manifest, then the data entries, then the manifest bodies.
	level0 := 0
	level1 := level0 + dirLen + len(manifests)*0 // one type entry
	level1 = level0 + dirLen + entryLen
	level2Base := level1 + dirLen + len(manifests)*entryLen
	langDir := func(i int) int { return level2Base + i*(dirLen+entryLen) }
	dataBase := level2Base + len(manifests)*(dirLen+entryLen)
	dataEntryOff := func(i int) int { return dataBase + i*dataEntry }
	bodyBase := dataBase + len(manifests)*dataEntry
	bodyOff := make([]int, len(manifests))
	total := bodyBase
	for i, m := range manifests {
		bodyOff[i] = total
		total += len(m)
	}

	rsrc := make([]byte, total)
	put16 := func(off, v int) { binary.LittleEndian.PutUint16(rsrc[off:], uint16(v)) }
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(rsrc[off:], v) }

	// level 0: one id entry (RT_MANIFEST) pointing at level 1.
	put16(level0+14, 1) // NumberOfIdEntries
	put32(level0+16, rtManifest)
	put32(level0+20, 0x80000000|uint32(level1))
	// level 1: one entry per manifest id -> its language directory.
	put16(level1+14, len(manifests))
	for i := range manifests {
		e := level1 + dirLen + i*entryLen
		put32(e, uint32(i+1))
		put32(e+4, 0x80000000|uint32(langDir(i)))
	}
	for i := range manifests {
		// level 2: a single language entry pointing at the data entry.
		d := langDir(i)
		put16(d+14, 1)
		put32(d+dirLen, uint32(langID))
		put32(d+dirLen+4, uint32(dataEntryOff(i)))
		put32(dataEntryOff(i), uint32(rsrcRVA+bodyOff[i]))
		put32(dataEntryOff(i)+4, uint32(len(manifests[i])))
		put32(dataEntryOff(i)+8, 65001)
		copy(rsrc[bodyOff[i]:], manifests[i])
	}

	return finishSyntheticPE(rsrc, fileTail)
}

// finishSyntheticPE wraps a prebuilt .rsrc section blob in a minimal PE32+
// image loaded at RVA 0x1000 and appends fileTail, the way Go string literals
// live in an image after the sections.
func finishSyntheticPE(rsrc []byte, fileTail []byte) []byte {
	const (
		peOff    = 0x40
		optSize  = 240
		secTable = peOff + 4 + 20 + optSize
		rawOff   = 0x400
		rsrcRVA  = 0x1000
	)
	img := make([]byte, rawOff+len(rsrc))
	copy(img, "MZ")
	binary.LittleEndian.PutUint32(img[0x3C:], peOff)
	copy(img[peOff:], "PE\x00\x00")
	// COFF file header.
	putImg16 := func(off, v int) { binary.LittleEndian.PutUint16(img[off:], uint16(v)) }
	putImg32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(img[off:], v) }
	putImg16(peOff+4, 0x8664)   // AMD64
	putImg16(peOff+6, 1)        // one section
	putImg16(peOff+20, optSize) // SizeOfOptionalHeader
	// Optional header (PE32+).
	opt := peOff + 24
	putImg16(opt, 0x20B)
	putImg32(opt+108, 16) // NumberOfRvaAndSizes
	// DataDirectory[2] = resource table.
	putImg32(opt+112+2*8, rsrcRVA)
	putImg32(opt+112+2*8+4, uint32(len(rsrc)))
	// Section header: .rsrc.
	sec := secTable
	copy(img[sec:], ".rsrc")
	putImg32(sec+8, uint32(len(rsrc)))  // VirtualSize
	putImg32(sec+12, rsrcRVA)           // VirtualAddress
	putImg32(sec+16, uint32(len(rsrc))) // SizeOfRawData
	putImg32(sec+20, rawOff)            // PointerToRawData
	copy(img[rawOff:], rsrc)
	return append(img, fileTail...)
}

// validManifest is the checked-in manifest; build.sh embeds this file.
func validManifest(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("build", "windows-manifest.xml"))
	if err != nil {
		t.Fatalf("read build/windows-manifest.xml: %v", err)
	}
	return data
}

// manifestWithLevel swaps the requestedExecutionLevel attributes in the real
// manifest for a different level/uiAccess pair.
func manifestWithLevel(t *testing.T, level, uiAccess string) []byte {
	t.Helper()
	src := string(validManifest(t))
	want := `<requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>`
	if !strings.Contains(src, want) {
		t.Fatalf("build/windows-manifest.xml no longer contains %s", want)
	}
	return []byte(strings.Replace(src, want, `<requestedExecutionLevel level="`+level+`" uiAccess="`+uiAccess+`"/>`, 1))
}

// pythonCheckBudget bounds every build/*.py checker invocation in the root
// package tests. Measured on the development machine under extreme ambient
// load (16-core, load average 300-800, re-checked with 16 dedicated CPU
// burners): 0.13-0.46s per call, including the 2000-level nesting fixture at
// 0.46s. The scripts parse a small PE; the budget covers python startup on
// slower CI runners, not the parse. 20s is roughly 40x the slowest measured
// call; without a bound one wedged python (for example a future version that
// starts reading stdin) hung the whole package in the go-test timeout
// (item 202).
const pythonCheckBudget = 20 * time.Second

// gviBudget bounds one goversioninfo resource generation: measured 0.07-0.14s
// under extreme ambient load, 15s is ~100x and only a wedged tool reaches it.
// goBuildBudget bounds one cross-compile of the tiny fixture program; the
// dominant cost is the first build of the Windows standard-library target
// (minutes on a cold cache), so 120s keeps a cold-cache compile possible while
// still bounding a stalled one. The whole
// TestManifestCheckOnRealGoversioninfoArtifact (two artifacts plus checkers)
// measured 2.50s with a warm cache under the same load.
const (
	gviBudget     = 15 * time.Second
	goBuildBudget = 120 * time.Second
)

// runManifestCheck runs build/check_manifest.py on the given PE file.
func runManifestCheck(t *testing.T, pe []byte) (string, int) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, pe, 0o644); err != nil {
		t.Fatalf("write sample PE: %v", err)
	}
	res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_manifest.py"), path)
	return string(res.Combined()), res.ExitCode()
}

// runManifestCheckNoManifest runs build/check_manifest.py --no-manifest, the
// agent-side guard that requires the binary to carry no RT_MANIFEST resource.
func runManifestCheckNoManifest(t *testing.T, pe []byte) (string, int) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, pe, 0o644); err != nil {
		t.Fatalf("write sample PE: %v", err)
	}
	res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python,
		filepath.Join("build", "check_manifest.py"), "--no-manifest", path)
	return string(res.Combined()), res.ExitCode()
}

func TestManifestCheckAcceptsRequireAdministrator(t *testing.T) {
	out, code := runManifestCheck(t, buildSyntheticPE([][]byte{validManifest(t)}, nil))
	if code != 0 {
		t.Fatalf("check_manifest.py = %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "manifest 校验通过") || !strings.Contains(out, "requireAdministrator") {
		t.Fatalf("unexpected output: %s", out)
	}
}

// runPythonScriptWithEnv runs build/<script> with extra environment entries so
// a test can emulate a non-UTF-8 console (Windows pipes default to the ANSI
// code page).
func runPythonScriptWithEnv(t *testing.T, extraEnv []string, script string, args ...string) (string, int) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	cmdArgs := append([]string{filepath.Join("build", script)}, args...)
	res := testproc.Run(t, testproc.Options{
		Budget: pythonCheckBudget,
		Env:    append(os.Environ(), extraEnv...),
	}, python, cmdArgs...)
	return string(res.Combined()), res.ExitCode()
}

// TestManifestCheckWritesUTF8UnderWindowsCodePage pins that the checker's
// Chinese output survives a non-UTF-8 stdout encoding: build.sh and go test
// read it as UTF-8, so a Windows pipe (ANSI code page) must not crash the
// print or escape the copy.
func TestManifestCheckWritesUTF8UnderWindowsCodePage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, buildSyntheticPE([][]byte{validManifest(t)}, nil), 0o644); err != nil {
		t.Fatalf("write sample PE: %v", err)
	}
	out, code := runPythonScriptWithEnv(t, []string{"PYTHONIOENCODING=cp1252"}, "check_manifest.py", path)
	if code != 0 {
		t.Fatalf("check_manifest.py = %d under PYTHONIOENCODING=cp1252, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "manifest 校验通过") {
		t.Fatalf("output = %q, want the UTF-8 Chinese summary", out)
	}
}

func TestManifestCheckRejectsNonElevatedManifests(t *testing.T) {
	cases := []struct {
		name string
		pe   []byte
		want string
	}{
		{
			name: "asInvoker manifest with a decoy string",
			// The decoy is what the old substring check accepted: the binary
			// text says requireAdministrator but the manifest says asInvoker.
			pe:   buildSyntheticPE([][]byte{manifestWithLevel(t, "asInvoker", "false")}, []byte("requireAdministrator\x00requireAdministrator")),
			want: `level="asInvoker"`,
		},
		{
			name: "asInvoker as UTF-16LE text",
			pe: buildSyntheticPE([][]byte{manifestWithLevel(t, "asInvoker", "false")},
				[]byte("\x00r\x00e\x00q\x00u\x00i\x00r\x00e\x00A\x00d\x00m\x00i\x00n\x00i\x00s\x00t\x00r\x00a\x00t\x00o\x00r")),
			want: `level="asInvoker"`,
		},
		{
			name: "uiAccess true",
			pe:   buildSyntheticPE([][]byte{manifestWithLevel(t, "requireAdministrator", "true")}, nil),
			want: `uiAccess="true"`,
		},
		{
			name: "highestAvailable",
			pe:   buildSyntheticPE([][]byte{manifestWithLevel(t, "highestAvailable", "false")}, nil),
			want: `level="highestAvailable"`,
		},
		{
			name: "second manifest is asInvoker",
			pe: buildSyntheticPE([][]byte{
				validManifest(t),
				manifestWithLevel(t, "asInvoker", "false"),
			}, nil),
			want: "manifest 资源 2",
		},
		{
			name: "no requestedExecutionLevel element",
			pe:   buildSyntheticPE([][]byte{[]byte(`<?xml version="1.0"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1"></assembly>`)}, nil),
			want: "缺少 requestedExecutionLevel",
		},
		{
			name: "manifest is not XML",
			pe:   buildSyntheticPE([][]byte{[]byte("requireAdministrator")}, nil),
			want: "不是可解析的 XML",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := runManifestCheck(t, tc.pe)
			if code == 0 {
				t.Fatalf("check_manifest.py accepted a bad manifest:\n%s", out)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("output %q does not contain %q", out, tc.want)
			}
		})
	}
}

// manifestWithReplacement edits the checked-in manifest by replacing one exact
// substring, so a namespace or hierarchy mutation test breaks when the file is
// reworded instead of silently testing nothing.
func manifestWithReplacement(t *testing.T, old, replacement string) []byte {
	t.Helper()
	src := string(validManifest(t))
	if !strings.Contains(src, old) {
		t.Fatalf("build/windows-manifest.xml no longer contains %s", old)
	}
	return []byte(strings.Replace(src, old, replacement, 1))
}

// TestManifestCheckRejectsWrongNamespaceOrPath pins the structural check: the
// elevation level only counts when it sits at
// assembly(asm.v1)/trustInfo/security/requestedPrivileges/requestedExecutionLevel
// (asm.v3). A requireAdministrator element anywhere else, or under another
// namespace, is a decoy a substring-or-local-name match would accept.
func TestManifestCheckRejectsWrongNamespaceOrPath(t *testing.T) {
	const trustInfoOpen = `<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">`
	cases := []struct {
		name string
		xml  string
	}{
		{
			name: "trustInfo in the asm.v2 namespace",
			xml:  string(manifestWithReplacement(t, trustInfoOpen, `<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">`)),
		},
		{
			name: "trustInfo without a namespace (inherits asm.v1)",
			xml:  string(manifestWithReplacement(t, trustInfoOpen, "<trustInfo>")),
		},
		{
			name: "requestedExecutionLevel carries a foreign namespace",
			xml: string(manifestWithReplacement(t,
				`<requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>`,
				`<requestedExecutionLevel xmlns="urn:schemas-microsoft-com:asm.v2" level="requireAdministrator" uiAccess="false"/>`)),
		},
		{
			name: "element sits directly under assembly",
			xml: `<?xml version="1.0"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">` +
				`<requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></assembly>`,
		},
		{
			name: "broken ancestor name",
			xml: `<?xml version="1.0"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">` +
				`<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security>` +
				`<privileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>` +
				`</privileges></security></trustInfo></assembly>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := runManifestCheck(t, buildSyntheticPE([][]byte{[]byte(tc.xml)}, nil))
			if code == 0 {
				t.Fatalf("check_manifest.py accepted a manifest with %s:\n%s", tc.name, out)
			}
			if !strings.Contains(out, "requestedPrivileges") {
				t.Fatalf("output %q does not report the required element path", out)
			}
		})
	}
}

// TestManifestCheckNoManifestAcceptsAgentArtifact pins the agent guard: the
// agent carries only its version resource and embeds no manifest at all. The
// --no-manifest mode must accept such a binary even when its body happens to
// contain the word requireAdministrator, and must fail closed on a PE whose
// resource directory cannot be walked.
func TestManifestCheckNoManifestAcceptsAgentArtifact(t *testing.T) {
	out, code := runManifestCheckNoManifest(t, buildSyntheticPE(nil, []byte("requireAdministrator\x00requireAdministrator")))
	if code != 0 {
		t.Fatalf("check_manifest.py --no-manifest = %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "manifest 校验通过") || !strings.Contains(out, "无 RT_MANIFEST") {
		t.Fatalf("unexpected output: %s", out)
	}

	// A PE without a resource directory cannot be shown to carry no manifest:
	// fail closed instead of treating the missing walk as "no RT_MANIFEST".
	noRsrc := buildSyntheticPE(nil, nil)
	binary.LittleEndian.PutUint32(noRsrc[0x40+24+112+2*8:], 0)
	binary.LittleEndian.PutUint32(noRsrc[0x40+24+112+2*8+4:], 0)
	out, code = runManifestCheckNoManifest(t, noRsrc)
	if code == 0 {
		t.Fatalf("check_manifest.py --no-manifest accepted a PE without a resource directory:\n%s", out)
	}
	if !strings.Contains(out, "未声明资源目录") {
		t.Fatalf("output %q does not mention the missing resource directory", out)
	}
}

// TestManifestCheckNoManifestRejectsEmbeddedManifest pins that any
// RT_MANIFEST resource fails the agent guard, naming the resource count and
// the declared elevation level so a mis-wired goversioninfo is obvious in the
// build log.
func TestManifestCheckNoManifestRejectsEmbeddedManifest(t *testing.T) {
	cases := []struct {
		name string
		pe   []byte
		want []string
	}{
		{
			name: "requireAdministrator manifest",
			pe:   buildSyntheticPE([][]byte{validManifest(t)}, nil),
			want: []string{"不得嵌入", "RT_MANIFEST", `level="requireAdministrator"`},
		},
		{
			name: "asInvoker manifest",
			pe:   buildSyntheticPE([][]byte{manifestWithLevel(t, "asInvoker", "false")}, nil),
			want: []string{"不得嵌入", "RT_MANIFEST", `level="asInvoker"`},
		},
		{
			name: "manifest is not XML",
			pe:   buildSyntheticPE([][]byte{[]byte("requireAdministrator")}, nil),
			want: []string{"不得嵌入", "不是可解析的 XML"},
		},
		{
			name: "two manifest resources",
			pe:   buildSyntheticPE([][]byte{validManifest(t), manifestWithLevel(t, "asInvoker", "false")}, nil),
			want: []string{"不得嵌入", "发现 2 个"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := runManifestCheckNoManifest(t, tc.pe)
			if code == 0 {
				t.Fatalf("check_manifest.py --no-manifest accepted a binary carrying a manifest:\n%s", out)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Fatalf("output %q does not contain %q", out, want)
				}
			}
		})
	}
}

// TestManifestCheckRejectsUnknownOption pins that a mistyped --flag fails as
// an unknown option with the usage line (exit 2) instead of being treated as a
// file path and dying with a confusing "No such file" error.
func TestManifestCheckRejectsUnknownOption(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, buildSyntheticPE([][]byte{validManifest(t)}, nil), 0o644); err != nil {
		t.Fatalf("write sample PE: %v", err)
	}
	for _, flag := range []string{"--bogus-flag", "--no-manifests"} {
		res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python,
			filepath.Join("build", "check_manifest.py"), flag, path)
		combined := string(res.Combined())
		if code := res.ExitCode(); code != 2 {
			t.Fatalf("check_manifest.py with %s = %d, want 2 for an unknown option\n%s", flag, code, combined)
		}
		if !strings.Contains(combined, "用法：check_manifest.py") {
			t.Fatalf("output %q does not print the usage line", combined)
		}
		if strings.Contains(combined, "No such file") || strings.Contains(combined, "[Errno 2]") {
			t.Fatalf("unknown option %s was treated as a file path:\n%s", flag, combined)
		}
	}
}

// TestBuildScriptWiresAgentManifestGuard pins that build.sh runs the
// no-manifest assertion on the agent artifact: the agent is built without a
// manifest and must stay that way, so a mis-wired goversioninfo that embeds
// one fails the build before any artifact is published.
func TestBuildScriptWiresAgentManifestGuard(t *testing.T) {
	src, err := os.ReadFile("build.sh")
	if err != nil {
		t.Fatalf("read build.sh: %v", err)
	}
	script := string(src)
	if !strings.Contains(script, `python3 build/check_manifest.py --no-manifest "$WINDOWS_AGENT"`) {
		t.Fatalf("build.sh does not run build/check_manifest.py --no-manifest on the Windows agent artifact")
	}
	if !strings.Contains(script, `goversioninfo -64 -o "$SYSO_AGENT" "$VERSIONINFO_TMP_AGENT"`) {
		t.Fatalf("build.sh must keep the agent goversioninfo call free of a manifest")
	}
}

func TestManifestCheckRejectsMissingResource(t *testing.T) {
	// A PE with no resource directory at all.
	pe := buildSyntheticPE(nil, []byte("requireAdministrator"))
	// buildSyntheticPE always lays out .rsrc; blank the data directory entry
	// and section so the image has none.
	peNoRsrc := append([]byte(nil), pe...)
	binary.LittleEndian.PutUint32(peNoRsrc[0x40+24+112+2*8:], 0)
	binary.LittleEndian.PutUint32(peNoRsrc[0x40+24+112+2*8+4:], 0)
	out, code := runManifestCheck(t, peNoRsrc)
	if code == 0 {
		t.Fatalf("check_manifest.py accepted a PE without a resource directory:\n%s", out)
	}
	if !strings.Contains(out, "未声明资源目录") {
		t.Fatalf("output %q does not mention the missing resource directory", out)
	}

	// Not a PE at all.
	out, code = runManifestCheck(t, []byte("MZ this is not a PE"))
	if code == 0 {
		t.Fatalf("check_manifest.py accepted a non-PE file:\n%s", out)
	}
	if !strings.Contains(out, "manifest 校验失败") {
		t.Fatalf("output %q does not report the failure", out)
	}
}

// realWindowsArtifactTools resolves the tools the real-artifact tests need,
// skipping the test when any is unavailable (the CI check job does not install
// goversioninfo).
func realWindowsArtifactTools(t *testing.T) (python, gvi, gobin string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses the path-based PE fixture; covered by the synthetic tests")
	}
	var err error
	if python, err = exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	if gvi, err = exec.LookPath("goversioninfo"); err != nil {
		t.Skip("goversioninfo not installed")
	}
	if gobin, err = exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	return python, gvi, gobin
}

// buildRealWindowsArtifact builds a minimal Go program for Windows with a real
// goversioninfo .syso (checked-in versioninfo.json, optional manifest
// override) and returns the executable path.
func buildRealWindowsArtifact(t *testing.T, manifest []byte) string {
	t.Helper()
	_, gvi, gobin := realWindowsArtifactTools(t)
	manifestAbs, err := filepath.Abs(filepath.Join("build", "windows-manifest.xml"))
	if err != nil {
		t.Fatalf("resolve manifest path: %v", err)
	}
	versioninfoAbs, err := filepath.Abs(filepath.Join("build", "versioninfo.json"))
	if err != nil {
		t.Fatalf("resolve versioninfo path: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module manifesttest\n\ngo 1.26.0\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	manifestPath := manifestAbs
	if manifest != nil {
		manifestPath = filepath.Join(dir, "manifest.xml")
		if err := os.WriteFile(manifestPath, manifest, 0o644); err != nil {
			t.Fatalf("write manifest: %v", err)
		}
	}
	syso := filepath.Join(dir, "manifest_windows_amd64.syso")
	if res := testproc.Run(t, testproc.Options{Budget: gviBudget}, gvi, "-64", "-o", syso, "-manifest", manifestPath, versioninfoAbs); res.Err != nil {
		t.Fatalf("goversioninfo: %v\n%s", res.Err, res.Combined())
	}
	exe := filepath.Join(dir, "sample.exe")
	if res := testproc.Run(t, testproc.Options{
		Budget: goBuildBudget,
		Dir:    dir,
		Env:    append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0"),
	}, gobin, "build", "-trimpath", "-buildvcs=false", "-o", exe, "."); res.Err != nil {
		t.Fatalf("go build: %v\n%s", res.Err, res.Combined())
	}
	return exe
}

// TestManifestCheckOnRealGoversioninfoArtifact runs the checked-in manifest and
// an asInvoker copy through the real goversioninfo + Go toolchain and then the
// checker, so the PE walker is exercised against resources an actual build
// produces rather than only the synthetic layout above. Skipped when the tools
// are unavailable (the CI check job does not install goversioninfo).
func TestManifestCheckOnRealGoversioninfoArtifact(t *testing.T) {
	python, _, _ := realWindowsArtifactTools(t)

	exe := buildRealWindowsArtifact(t, nil)
	res := testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_manifest.py"), exe)
	if res.Err != nil {
		t.Fatalf("check_manifest.py rejected the real requireAdministrator artifact: %v\n%s", res.Err, res.Combined())
	}
	if !strings.Contains(string(res.Stdout), "manifest 校验通过") {
		t.Fatalf("unexpected output: %s", res.Stdout)
	}

	badExe := buildRealWindowsArtifact(t, manifestWithLevel(t, "asInvoker", "false"))
	res = testproc.Run(t, testproc.Options{Budget: pythonCheckBudget}, python, filepath.Join("build", "check_manifest.py"), badExe)
	if res.Err == nil {
		t.Fatalf("check_manifest.py accepted a real asInvoker artifact:\n%s", res.Combined())
	}
	if !strings.Contains(string(res.Combined()), `level="asInvoker"`) {
		t.Fatalf("output %q does not name the offending level", res.Combined())
	}
}
