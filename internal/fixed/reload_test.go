package fixed

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// writeFile replaces path with body, as an external editor would.
func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// newStoreAt builds a store over path with the flush loop disabled, so the test
// drives SyncFromDisk explicitly rather than racing a 30s ticker.
func newStoreAt(t *testing.T, path string) *Store {
	t.Helper()
	s, err := NewStore(path, 0, nil)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(s.Stop)
	return s
}

// TestSyncFromDiskPicksUpExternalAppend is the fix for a documented-but-false
// promise: the file header and README both said a hand-added line becomes a usable
// proxy, but load() only ran at startup.
func TestSyncFromDiskPicksUpExternalAppend(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://1.2.3.4:8080\n")

	s := newStoreAt(t, path)
	if got := len(s.List()); got != 1 {
		t.Fatalf("initial list = %d, want 1", got)
	}

	writeFile(t, path, "http://1.2.3.4:8080\nsocks5://5.6.7.8:1080\n")

	changed, err := s.SyncFromDisk()
	if err != nil {
		t.Fatalf("SyncFromDisk: %v", err)
	}
	if !changed {
		t.Fatal("an appended line was not detected")
	}
	if got := len(s.List()); got != 2 {
		t.Fatalf("list after reload = %d, want 2", got)
	}
	if _, ok := s.Get("socks5://5.6.7.8:1080"); !ok {
		t.Error("the hand-added proxy is not in the store")
	}
}

// TestSyncFromDiskPicksUpExternalDelete: removing a line is documented as "彻底删除该代理".
func TestSyncFromDiskPicksUpExternalDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://1.2.3.4:8080\nhttp://5.6.7.8:9090\n")

	s := newStoreAt(t, path)
	writeFile(t, path, "http://1.2.3.4:8080\n")

	changed, err := s.SyncFromDisk()
	if err != nil {
		t.Fatalf("SyncFromDisk: %v", err)
	}
	if !changed {
		t.Fatal("a deleted line was not detected")
	}
	if _, ok := s.Get("http://5.6.7.8:9090"); ok {
		t.Error("the deleted proxy is still in the store")
	}
}

// TestSyncFromDiskIsIdempotent: the checkpoint loop calls this every 30s forever, so
// a second call with no external change must do nothing. Otherwise OnReload would
// rebuild the pool every tick.
func TestSyncFromDiskIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://1.2.3.4:8080\n")

	s := newStoreAt(t, path)
	var calls atomic.Int64
	s.OnReload = func() { calls.Add(1) }

	changed, err := s.SyncFromDisk()
	if err != nil {
		t.Fatalf("SyncFromDisk: %v", err)
	}
	if changed {
		t.Fatal("the first call reported a change with no external edit")
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("OnReload fired %d times with no change", n)
	}

	// Now edit once: exactly one change, exactly one callback.
	writeFile(t, path, "http://9.9.9.9:9999\n")
	if _, err := s.SyncFromDisk(); err != nil {
		t.Fatalf("SyncFromDisk: %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("OnReload fired %d times, want 1", n)
	}
	// And a repeat call must not fire again.
	if changed, _ := s.SyncFromDisk(); changed {
		t.Error("the second call reported a change for the same content")
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("OnReload fired again for unchanged content: %d", n)
	}
}

// TestSyncFromDiskDetectsPasswordOnlyChange guards the comparison against being
// reduced to a key-set check: an operator rotating a password expects it to apply.
func TestSyncFromDiskDetectsPasswordOnlyChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://user:oldpass@1.2.3.4:8080\n")

	s := newStoreAt(t, path)
	writeFile(t, path, "http://user:newpass@1.2.3.4:8080\n")

	changed, err := s.SyncFromDisk()
	if err != nil {
		t.Fatalf("SyncFromDisk: %v", err)
	}
	if !changed {
		t.Fatal("a password change was not detected")
	}
	p, ok := s.Get("http://1.2.3.4:8080")
	if !ok {
		t.Fatal("proxy missing after reload")
	}
	if p.Pass != "newpass" {
		t.Errorf("password = %q, want the new one", p.Pass)
	}
}

// TestSyncFromDiskRefusesWhileDirty is the guard against losing a user's write.
//
// The window is microseconds in practice (Add/Remove are followed by FlushNow), but
// if the file were adopted while memory holds an unflushed addition, the addition
// would vanish -- the operator would see "导入完成：新增 12" and then a list of 12
// fewer.
func TestSyncFromDiskRefusesWhileDirty(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://1.2.3.4:8080\n")

	s := newStoreAt(t, path)

	// Add without flushing, leaving the store dirty, then simulate an external edit
	// that does not contain the addition.
	s.Add([]Proxy{{Scheme: "http", Addr: "9.9.9.9:9999"}})
	writeFile(t, path, "http://1.2.3.4:8080\n")

	changed, err := s.SyncFromDisk()
	if err != nil {
		t.Fatalf("SyncFromDisk: %v", err)
	}
	if changed {
		t.Fatal("the store was reloaded while dirty, which would drop the unflushed addition")
	}
	if _, ok := s.Get("http://9.9.9.9:9999"); !ok {
		t.Error("the unflushed addition was lost")
	}

	// After a flush the store is clean and the file is authoritative again.
	if err := s.FlushNow(); err != nil {
		t.Fatalf("FlushNow: %v", err)
	}
	if _, err := s.SyncFromDisk(); err != nil {
		t.Fatalf("SyncFromDisk after flush: %v", err)
	}
	if _, ok := s.Get("http://9.9.9.9:9999"); !ok {
		t.Error("the addition was lost after the flush+reload cycle")
	}
}

// TestSyncFromDiskKeepsMemoryWhenFileDisappears: a vanished file is far more likely
// to be a bad rename, an editor mishap or an antivirus quarantine than an intentional
// wipe of the only copy of these credentials.
func TestSyncFromDiskKeepsMemoryWhenFileDisappears(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://1.2.3.4:8080\nhttp://5.6.7.8:9090\n")

	s := newStoreAt(t, path)
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}

	changed, err := s.SyncFromDisk()
	if err != nil {
		t.Fatalf("SyncFromDisk: %v", err)
	}
	if changed {
		t.Fatal("losing the file was treated as \"the pool is now empty\"")
	}
	if got := len(s.List()); got != 2 {
		t.Errorf("in-memory pool shrank to %d after the file vanished", got)
	}
}

// TestSyncFromDiskAllowsDeliberateEmptying: the file legitimately becoming empty is a
// change, and must be honoured. This is the counterpart to the missing-file case:
// "empty" and "absent" are different events.
func TestSyncFromDiskAllowsDeliberateEmptying(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://1.2.3.4:8080\n")

	s := newStoreAt(t, path)
	writeFile(t, path, "# 全部删除\n")

	changed, err := s.SyncFromDisk()
	if err != nil {
		t.Fatalf("SyncFromDisk: %v", err)
	}
	if !changed {
		t.Fatal("emptying the file was not detected")
	}
	if got := len(s.List()); got != 0 {
		t.Errorf("list = %d, want 0", got)
	}
}

// TestSyncFromDiskPreservesStateMarkers: the program writes "# state=disabled" on
// entries it parked. A reload must not turn that into part of a password.
func TestSyncFromDiskPreservesStateMarkers(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://user:pw@1.2.3.4:8080 # state=disabled\n")

	s := newStoreAt(t, path)
	p, ok := s.Get("http://1.2.3.4:8080")
	if !ok {
		t.Fatal("the line with a state marker did not parse")
	}
	if p.Pass != "pw" {
		t.Errorf("password = %q; the state marker leaked into it", p.Pass)
	}
}

// TestUnparsableLinesAreSkippedNotFatal: a hand-edit will eventually contain a typo,
// and one bad line must not discard the other two hundred.
func TestUnparsableLinesAreSkippedNotFatal(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://1.2.3.4:8080\nthis is not a proxy\nhttp://5.6.7.8:9090\n")

	s := newStoreAt(t, path)
	if got := len(s.List()); got != 2 {
		t.Errorf("list = %d, want the 2 valid lines", got)
	}
}

// TestStartLoopReadsExternalEdits proves the wiring, not just the method: with the
// loop running, an external edit reaches the store without anyone calling
// SyncFromDisk by hand.
func TestStartLoopReadsExternalEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	writeFile(t, path, "http://1.2.3.4:8080\n")

	// A short interval so the test does not wait 30s; the production value is 30s.
	s, err := NewStore(path, 40*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	loaded := make(chan struct{}, 4)
	s.OnReload = func() {
		select {
		case loaded <- struct{}{}:
		default:
		}
	}
	s.Start()
	t.Cleanup(s.Stop)

	writeFile(t, path, "http://1.2.3.4:8080\nhttp://7.7.7.7:7777\n")

	select {
	case <-loaded:
	case <-time.After(3 * time.Second):
		t.Fatal("the checkpoint loop never noticed the external edit")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := s.Get("http://7.7.7.7:7777"); ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the hand-added proxy never appeared in the store")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestFileHeaderNoLongerClaimsRestartIsRequired guards the documentation that made
// this a bug report rather than a feature request.
func TestFileHeaderNoLongerClaimsRestartIsRequired(t *testing.T) {
	if !strings.Contains(fileHeader, "实时") && !strings.Contains(fileHeader, "自动") {
		t.Errorf("the file header still does not tell the operator that hand edits are picked up:\n%s", fileHeader)
	}
	if strings.Contains(fileHeader, "手工编辑后重启会被读取") {
		t.Error("the header still says a restart is required")
	}
}
