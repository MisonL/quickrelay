package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPathGateSerializesSameKey(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}

	rel1, err := g.tryAcquire(context.Background(), "k")
	if err != nil {
		t.Fatalf("first tryAcquire: %v", err)
	}
	if got := g.waiting("k"); got != 1 {
		t.Fatalf("waiting = %d while held, want 1", got)
	}

	rel1()
	if got := g.waiting("k"); got != 0 {
		t.Fatalf("waiting = %d after release, want 0", got)
	}
	// A fresh acquire after release must succeed.
	rel2, err := g.tryAcquire(context.Background(), "k")
	if err != nil {
		t.Fatalf("second tryAcquire after release: %v", err)
	}
	rel2()
	if got := g.waiting("k"); got != 0 {
		t.Fatalf("waiting = %d after second release, want 0", got)
	}
}

// TestPathGateDifferentKeysDoNotBlock pins that unrelated paths are
// independent: a held slot for one key never stops another key.
func TestPathGateDifferentKeysDoNotBlock(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	relA, err := g.tryAcquire(context.Background(), "a")
	if err != nil {
		t.Fatalf("acquire a: %v", err)
	}
	defer relA()
	relB, err := g.tryAcquire(context.Background(), "b")
	if err != nil {
		t.Fatalf("acquire b while a held: %v", err)
	}
	relB()
}

// TestPathGateContendedAcquireIsRefused pins the F1 semantics: a contended
// acquire fails immediately with errPathGateBusy and registers nothing, and
// the slot becomes available again only once the holder releases it.
func TestPathGateContendedAcquireIsRefused(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	rel1, err := g.tryAcquire(context.Background(), "p")
	if err != nil {
		t.Fatalf("first tryAcquire: %v", err)
	}
	if _, err := g.tryAcquire(context.Background(), "p"); !errors.Is(err, errPathGateBusy) {
		t.Fatalf("contended tryAcquire = %v, want errPathGateBusy", err)
	}
	if !strings.Contains(errPathGateBusy.Error(), "同一路径正在被写入") {
		t.Fatalf("errPathGateBusy text = %q, want an operator-readable message", errPathGateBusy)
	}
	if got := g.waiting("p"); got != 1 {
		t.Fatalf("waiting = %d after a refused acquire, want just the holder (1)", got)
	}
	rel1()
	rel2, err := g.tryAcquire(context.Background(), "p")
	if err != nil {
		t.Fatalf("tryAcquire after release: %v", err)
	}
	rel2()
	if got := g.waiting("p"); got != 0 {
		t.Fatalf("waiting = %d after release, want 0", got)
	}
}

// TestPathGateReleaseIsIdempotent pins the safety net replacing the old
// double-release panic: calling the release of a finished handle a second time
// must not free the slot a later writer has taken in the meantime.
func TestPathGateReleaseIsIdempotent(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	rel1, err := g.tryAcquire(context.Background(), "q")
	if err != nil {
		t.Fatalf("first tryAcquire: %v", err)
	}
	rel1()
	rel2, err := g.tryAcquire(context.Background(), "q")
	if err != nil {
		t.Fatalf("second tryAcquire: %v", err)
	}
	rel1() // stale second release of the first handle
	if got := g.waiting("q"); got != 1 {
		t.Fatalf("waiting = %d after a stale duplicate release, want the new holder to still own the slot", got)
	}
	if _, err := g.tryAcquire(context.Background(), "q"); !errors.Is(err, errPathGateBusy) {
		t.Fatalf("tryAcquire while new holder lives = %v, want errPathGateBusy", err)
	}
	rel2()
}

// TestPathGateSlotIsFreedWhenSessionDies pins F7: a session that dies with its
// handle still open must not hold the path's write slot for the life of the
// process. The slot is handed back with the session, so another session can
// write the same path at once instead of waiting for a timeout that never
// comes. The price is the documented one: the dead session's handle may still
// be writing, so its bytes can interleave with the new writer's.
func TestPathGateSlotIsFreedWhenSessionDies(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	ctx, cancel := context.WithCancel(context.Background())
	release, err := g.tryAcquire(ctx, "p")
	if err != nil {
		t.Fatalf("tryAcquire: %v", err)
	}
	if got := g.waiting("p"); got != 1 {
		t.Fatalf("waiting = %d while held, want 1", got)
	}
	if _, err := g.tryAcquire(context.Background(), "p"); !errors.Is(err, errPathGateBusy) {
		t.Fatalf("second tryAcquire = %v, want errPathGateBusy", err)
	}

	cancel()
	// The release runs on the context's cancellation; wait for it instead of
	// assuming it already ran.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && g.waiting("p") != 0 {
		time.Sleep(time.Millisecond)
	}
	if got := g.waiting("p"); got != 0 {
		t.Fatalf("waiting = %d after the session died, want the slot back", got)
	}
	release() // the handle's own close after the session died: must not panic
	other, err := g.tryAcquire(context.Background(), "p")
	if err != nil {
		t.Fatalf("tryAcquire after the session died: %v", err)
	}
	other()
}

// TestPathGateNeverAdmitsTwoHolders runs many contending acquires on one key
// and asserts at most one holder is ever inside the critical section.
func TestPathGateNeverAdmitsTwoHolders(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	const workers = 16
	var holders, maxHolders, refusals atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				rel, err := g.tryAcquire(context.Background(), "hot")
				if errors.Is(err, errPathGateBusy) {
					refusals.Add(1)
					j--
					continue
				}
				if err != nil {
					t.Errorf("tryAcquire: %v", err)
					return
				}
				n := holders.Add(1)
				for {
					cur := maxHolders.Load()
					if n <= cur || maxHolders.CompareAndSwap(cur, n) {
						break
					}
				}
				holders.Add(-1)
				rel()
			}
		}()
	}
	wg.Wait()
	if got := maxHolders.Load(); got > 1 {
		t.Fatalf("max concurrent holders = %d, want <= 1", got)
	}
	if got := g.waiting("hot"); got != 0 {
		t.Fatalf("waiting = %d after all released, want 0", got)
	}
}

func TestWriteLockKeyCanonicalizesPaths(t *testing.T) {
	// The key is a native path, so the expectations follow the platform's
	// separator and case rules: Clean folds "..", the trailing separator and
	// the separator style, the parent directory is resolved, and the
	// platforms whose filesystems are case-insensitive by default fold case
	// as well.
	dir := t.TempDir()
	sep := string(filepath.Separator)
	clean := filepath.Join(dir, "b.tar")
	messy := filepath.Join(dir, "a") + sep + ".." + sep + "b.tar"
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		resolvedDir = dir
	}
	want := filepath.Join(resolvedDir, "b.tar")
	if foldPathCase {
		want = strings.ToLower(want)
	}
	if got := writeLockKey(messy); got != want {
		t.Fatalf("writeLockKey(%q) = %q, want the cleaned path %q", messy, got, want)
	}
	if got := writeLockKey(clean + sep); got != writeLockKey(clean) {
		t.Fatalf("writeLockKey with a trailing separator = %q, want %q", got, writeLockKey(clean))
	}
	if foldPathCase {
		if got := writeLockKey(strings.ToUpper(clean)); got != writeLockKey(clean) {
			t.Fatalf("writeLockKey(upper case) = %q, want %q", got, writeLockKey(clean))
		}
	}
}

// TestWriteLockKeyFoldsCaseAliases pins F9: two spellings of one path must
// share one write slot on the platforms whose filesystems are case-insensitive
// by default (Windows, macOS), and must not on Linux, where they are two
// different files and folding case would refuse a writer for no reason.
func TestWriteLockKeyFoldsCaseAliases(t *testing.T) {
	dir := t.TempDir()
	upper := filepath.Join(dir, "Payload.bin")
	lower := filepath.Join(dir, "payload.bin")

	if got, want := writeLockKeyFor(upper, true), writeLockKeyFor(lower, true); got != want {
		t.Fatalf("case-folded keys differ: %q vs %q", got, want)
	}
	if got, want := writeLockKeyFor(upper, false), writeLockKeyFor(lower, false); got == want {
		t.Fatalf("case-sensitive keys are equal (%q), want two different keys", got)
	}

	// The platform decides which rule applies: Windows and macOS fold case
	// by default, Linux does not.
	folded := writeLockKey(upper) == writeLockKey(lower)
	if folded != foldPathCase {
		t.Fatalf("writeLockKey folds case = %v, want %v on this platform", folded, foldPathCase)
	}
	switch runtime.GOOS {
	case "windows", "darwin":
		if !folded {
			t.Fatal("writeLockKey does not fold case on a case-insensitive platform")
		}
	case "linux":
		if folded {
			t.Fatal("writeLockKey folds case on a case-sensitive platform")
		}
	}
}

// TestWriteLockKeyResolvesSymlinkAliases pins F9: two paths that reach one
// file through a symbolic link must share one write slot, including when the
// target does not exist yet (a push creates it) and only the parent directory
// is a link.
func TestWriteLockKeyResolvesSymlinkAliases(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	link := filepath.Join(dir, "link.bin")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	if got, want := writeLockKey(link), writeLockKey(target); got != want {
		t.Fatalf("writeLockKey(link) = %q, want the resolved target %q", got, want)
	}

	dirLink := filepath.Join(dir, "dirlink")
	if err := os.Symlink(dir, dirLink); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	missing := filepath.Join(dirLink, "new.bin")
	if got, want := writeLockKey(missing), writeLockKey(filepath.Join(dir, "new.bin")); got != want {
		t.Fatalf("writeLockKey(%q) = %q, want %q", missing, got, want)
	}
}

// TestPathGateDanglingSymlinkSharesSlot pins G2: a symlink whose target does
// not exist yet names the file the push is about to create, so the link's
// spelling and the target's spelling are one file and must share one write
// slot. Otherwise two write handles reach the same file through the two
// spellings, interleave their bytes and leave a mixture nobody asked for.
func TestPathGateDanglingSymlinkSharesSlot(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "data.bin")
	link := filepath.Join(dir, "upload.bin")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}

	linkKey := writeLockKey(link)
	targetKey := writeLockKey(target)
	if linkKey != targetKey {
		t.Fatalf("writeLockKey(dangling link) = %q, writeLockKey(target) = %q, want the same key", linkKey, targetKey)
	}

	// The gate must refuse the second writer of that one file.
	g := &pathGate{held: map[string]struct{}{}}
	release, err := g.tryAcquire(context.Background(), linkKey)
	if err != nil {
		t.Fatalf("tryAcquire through the link: %v", err)
	}
	defer release()
	if _, err := g.tryAcquire(context.Background(), targetKey); !errors.Is(err, errPathGateBusy) {
		t.Fatalf("tryAcquire through the target = %v, want errPathGateBusy", err)
	}
}

// TestPathGateDanglingSymlinkRelativeTarget pins the same property for a
// relative link target, which is resolved against the link's own directory.
func TestPathGateDanglingSymlinkRelativeTarget(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	link := filepath.Join(sub, "upload.bin")
	if err := os.Symlink("data.bin", link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	target := filepath.Join(sub, "data.bin")

	linkKey := writeLockKey(link)
	targetKey := writeLockKey(target)
	if linkKey != targetKey {
		t.Fatalf("writeLockKey(relative dangling link) = %q, writeLockKey(target) = %q, want the same key", linkKey, targetKey)
	}
}

// TestPathGateSymlinkLoopIsBounded pins that a symlink loop cannot make the
// key resolution spin: EvalSymlinks fails with ELOOP and the depth cap stops
// the manual link walk.
func TestPathGateSymlinkLoopIsBounded(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.bin")
	b := filepath.Join(dir, "b.bin")
	if err := os.Symlink(b, a); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	done := make(chan string, 1)
	go func() { done <- writeLockKey(a) }()
	select {
	case key := <-done:
		if key == "" {
			t.Fatal("writeLockKey returned an empty key for a symlink loop")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("writeLockKey did not return for a symlink loop")
	}
}

// afterFuncCountingCtx is a context that keeps the AfterFunc registrations
// made on it, so a test can see that a released slot let go of its
// registration. context.AfterFunc registers on the parent context and keeps
// the registration until the context ends or the registration is stopped, so
// a context that outlives every transfer on a channel would collect one dead
// registration per transfer.
type afterFuncCountingCtx struct {
	done chan struct{}
	mu   sync.Mutex
	live int
}

func newAfterFuncCountingCtx() *afterFuncCountingCtx {
	return &afterFuncCountingCtx{done: make(chan struct{})}
}

func (c *afterFuncCountingCtx) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *afterFuncCountingCtx) Done() <-chan struct{}       { return c.done }
func (c *afterFuncCountingCtx) Err() error                  { return nil }
func (c *afterFuncCountingCtx) Value(any) any               { return nil }

// AfterFunc is the hook context.AfterFunc uses on a parent that implements
// it: the registration is counted until its stop function is called.
func (c *afterFuncCountingCtx) AfterFunc(func()) func() bool {
	c.mu.Lock()
	c.live++
	c.mu.Unlock()
	var once sync.Once
	return func() bool {
		stopped := false
		once.Do(func() {
			c.mu.Lock()
			c.live--
			c.mu.Unlock()
			stopped = true
		})
		return stopped
	}
}

func (c *afterFuncCountingCtx) registrations() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.live
}

// TestPathGateStopsTheContextRegistrationOnRelease pins G8: the registration
// that lets a dying context free the slot must not stay on the context after
// the slot was released. The subsystem context lives as long as its SFTP
// channel, so an unstopped registration would pile up one per transfer for
// the channel's lifetime.
func TestPathGateStopsTheContextRegistrationOnRelease(t *testing.T) {
	ctx := newAfterFuncCountingCtx()
	g := &pathGate{held: map[string]struct{}{}}
	release, err := g.tryAcquire(ctx, "reg")
	if err != nil {
		t.Fatalf("tryAcquire: %v", err)
	}
	if got := ctx.registrations(); got != 1 {
		t.Fatalf("context holds %d AfterFunc registrations while the slot is held, want 1", got)
	}
	release()
	if got := ctx.registrations(); got != 0 {
		t.Fatalf("context holds %d AfterFunc registrations after the slot was released, want 0", got)
	}
	if got := g.waiting("reg"); got != 0 {
		t.Fatalf("waiting = %d after release, want 0", got)
	}
	// A duplicate release must not touch the context again.
	release()
	if got := ctx.registrations(); got != 0 {
		t.Fatalf("context holds %d AfterFunc registrations after a duplicate release, want 0", got)
	}
}

// TestPathGateNestedAliasWithDotDotSharesSlot pins H4: a symlink whose
// target contains ".." has to be resolved the way the filesystem resolves
// it - component by component, so the ".." applies to the resolved target
// and not to the link's own name.
//
// alias -> jump/../target.bin, jump -> real/sub. The filesystem resolves
// alias (its target is jump/../target.bin), then jump (-> real/sub), and
// only then the "..", which steps back out of real/sub to real: the file is
// real/target.bin. Cleaning the name up front computes target.bin instead -
// a different key for the same file, so two write handles could reach it and
// interleave their bytes.
func TestPathGateNestedAliasWithDotDotSharesSlot(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	jump := filepath.Join(dir, "jump")
	if err := os.Symlink(filepath.Join("real", "sub"), jump); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	alias := filepath.Join(dir, "alias")
	// The target keeps the ".." as it is: filepath.Join would clean it
	// away, and the whole point is that the filesystem resolves it after
	// the jump link.
	aliasTarget := "jump" + string(filepath.Separator) + ".." + string(filepath.Separator) + "target.bin"
	if err := os.Symlink(aliasTarget, alias); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	// The file the alias really names.
	target := filepath.Join(real, "target.bin")

	aliasKey := writeLockKey(alias)
	targetKey := writeLockKey(target)
	if aliasKey != targetKey {
		t.Fatalf("writeLockKey(alias) = %q, writeLockKey(target) = %q, want the same key", aliasKey, targetKey)
	}

	// The gate must refuse the second writer of that one file.
	g := &pathGate{held: map[string]struct{}{}}
	release, err := g.tryAcquire(context.Background(), aliasKey)
	if err != nil {
		t.Fatalf("tryAcquire through the alias: %v", err)
	}
	defer release()
	if _, err := g.tryAcquire(context.Background(), targetKey); !errors.Is(err, errPathGateBusy) {
		t.Fatalf("tryAcquire through the target = %v, want errPathGateBusy", err)
	}
}

// TestWriteLockKeyDoesNotDependOnTheFileExisting pins the key of a path: it
// must not change when the file appears.
//
// The gate compares keys, so a key that depends on whether the file is there
// gives one file two keys. The second writer of a file the first one is
// about to create would then take a key the first one does not hold, and the
// gate would let the two writers of one file through side by side.
func TestWriteLockKeyDoesNotDependOnTheFileExisting(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "data.bin")

	before := writeLockKey(target)
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	after := writeLockKey(target)
	if before != after {
		t.Fatalf("writeLockKey changed when the file appeared: %q -> %q", before, after)
	}
}

// TestWriteLockKeyFoldsTheParentOfAMissingFile pins the same property for a
// file that does not exist yet under a directory that has two spellings: the
// directory's own name must be spelled the same way whether the file is there
// or not, or the gate sees two keys for one file.
func TestWriteLockKeyFoldsTheParentOfAMissingFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatalf("make fixture: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}

	missing := filepath.Join(real, "missing.bin")
	viaLink := filepath.Join(link, "missing.bin")
	if got, want := writeLockKey(viaLink), writeLockKey(missing); got != want {
		t.Fatalf("writeLockKey(%q) = %q, want %q", viaLink, got, want)
	}

	// The same file, now existing: the key must not move.
	if err := os.WriteFile(missing, []byte("x"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if got, want := writeLockKey(viaLink), writeLockKey(missing); got != want {
		t.Fatalf("writeLockKey(%q) = %q after the file appeared, want %q", viaLink, got, want)
	}
}

// TestPathGateSymlinkThenDotDotSharesSlot pins I1: the path key has to be
// computed the way the filesystem resolves a path - the components are
// resolved in order, so a ".." that follows a symlink steps out of the
// symlink's target, not out of the directory the symlink sits in.
//
// /a/link -> /a/real/sub, so /a/link/../f.bin is /a/real/f.bin: the same
// file as /a/real/f.bin. Two write handles of that file - one through the
// link, one through the real path - must land on one key, or the gate lets
// both of them write the same file side by side.
func TestPathGateSymlinkThenDotDotSharesSlot(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "a")
	real := filepath.Join(a, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatalf("make fixture: %v", err)
	}
	link := filepath.Join(a, "link")
	if err := os.Symlink(filepath.Join("real", "sub"), link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}

	// The path is spelled by hand: filepath.Join would clean the ".." away,
	// and the cleaned path is not the path the filesystem resolves.
	messy := a + string(filepath.Separator) + "link" + string(filepath.Separator) +
		".." + string(filepath.Separator) + "f.bin"
	direct := filepath.Join(real, "f.bin")

	viaLink := writeLockKey(messy)
	directKey := writeLockKey(direct)
	if viaLink != directKey {
		t.Fatalf("writeLockKey(%q) = %q, want %q", messy, viaLink, directKey)
	}

	// The gate must refuse the second writer of that one file.
	g := &pathGate{held: map[string]struct{}{}}
	release, err := g.tryAcquire(context.Background(), viaLink)
	if err != nil {
		t.Fatalf("tryAcquire through the link: %v", err)
	}
	defer release()
	if _, err := g.tryAcquire(context.Background(), directKey); !errors.Is(err, errPathGateBusy) {
		t.Fatalf("tryAcquire through the real path = %v, want errPathGateBusy", err)
	}
}

// TestWriteLockKeyIgnoresRedundantSeparators pins the other half of I1: the
// key no longer comes from a cleaned-up name, so the spellings that name one
// file - a doubled separator, a "." component, a trailing separator - have to
// land on one key all the same.
func TestWriteLockKeyIgnoresRedundantSeparators(t *testing.T) {
	dir := t.TempDir()
	sep := string(filepath.Separator)
	base := filepath.Join(dir, "f.bin")

	want := writeLockKey(base)
	for _, spelling := range []string{
		dir + sep + sep + "f.bin",
		dir + sep + "." + sep + "f.bin",
		base + sep,
		dir + sep + "sub" + sep + ".." + sep + "f.bin",
	} {
		if got := writeLockKey(spelling); got != want {
			t.Fatalf("writeLockKey(%q) = %q, want %q", spelling, got, want)
		}
	}
}

// TestWriteLockKeyKeepsNonASCIINamesWhole pins the separator test of
// splitPathComponents at the rune level: the callback used to cast each rune
// to a byte, so a non-ASCII rune whose low byte is 0x2F - 启 (U+542F), 支
// (U+652F), 伯 (U+4F2F), Я (U+042F) - was taken for a path separator. Such a
// file got one key before it existed (the walk split the name in two) and
// another once EvalSymlinks saw it, so two concurrent writers of one file took
// two slots and interleaved; and 启.log shared a key with an unrelated .log.
func TestWriteLockKeyKeepsNonASCIINamesWhole(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"启.log", "支.log", "伯.log", "Я.log"} {
		path := filepath.Join(dir, name)
		beforeSensitive := writeLockKeyFor(path, false)
		beforeFolded := writeLockKeyFor(path, true)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatalf("write fixture %q: %v", name, err)
		}
		if after := writeLockKeyFor(path, false); after != beforeSensitive {
			t.Fatalf("writeLockKeyFor(%q, false) changed when the file appeared: %q -> %q", path, beforeSensitive, after)
		}
		if after := writeLockKeyFor(path, true); after != beforeFolded {
			t.Fatalf("writeLockKeyFor(%q, true) changed when the file appeared: %q -> %q", path, beforeFolded, after)
		}
	}

	// 启.log and .log are two different files and must not share a slot.
	qiKey := writeLockKeyFor(filepath.Join(dir, "启.log"), foldPathCase)
	dotKey := writeLockKeyFor(filepath.Join(dir, ".log"), foldPathCase)
	if qiKey == dotKey {
		t.Fatalf("writeLockKeyFor(启.log) = writeLockKeyFor(.log) = %q, want two keys", qiKey)
	}
	g := &pathGate{held: map[string]struct{}{}}
	release, err := g.tryAcquire(context.Background(), qiKey)
	if err != nil {
		t.Fatalf("tryAcquire(启.log key): %v", err)
	}
	defer release()
	if rel, err := g.tryAcquire(context.Background(), dotKey); err != nil {
		t.Fatalf("tryAcquire(.log key) while 启.log is held = %v, want success", err)
	} else {
		rel()
	}
}
