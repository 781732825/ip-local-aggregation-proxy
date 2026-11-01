package fixed

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRemoveReportsFileFailure.
//
// Remove is called by the hard-removal path, which then flushes. The two steps can fail
// independently: the in-memory entry and its metadata go away, but if the file rewrite
// fails the address is still on disk and the next load re-imports it -- a hard removal
// that silently did not happen.
//
// The failure is induced by making the destination a directory: os.Rename onto a
// directory fails on every platform, so no test hook is needed in production code.
func TestRemoveReportsFileFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixed_proxies.txt")
	s, err := NewStore(path, time.Hour, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	s.Add([]Proxy{{Scheme: "http", Addr: "10.9.9.9:8080"}})
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}
	if s.Remove([]string{"http://10.9.9.9:8080"}) != 1 {
		t.Fatal("Remove did not remove the entry")
	}

	// Block the rewrite: replace the file with a directory of the same name.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}

	err = s.FlushNow()
	if err == nil {
		t.Fatal("FlushNow returned nil although the file could not be replaced.\n" +
			"The removal is not durable: the address is still in the file the next load reads, " +
			"and the caller has been told nothing.")
	}
	if !strings.Contains(err.Error(), "文件") && !strings.Contains(err.Error(), "替换") {
		t.Errorf("error %q does not mention the file, so the caller cannot tell what failed", err)
	}
}

// TestRemoveAndFlushKeepsMetadataHonest is the invariant the fix protects: whatever
// happens to the file, the caller must be able to distinguish success from failure.
func TestRemoveSuccessReportsNil(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixed_proxies.txt")
	s, err := NewStore(path, time.Hour, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	s.Add([]Proxy{{Scheme: "http", Addr: "10.9.9.9:8080"}, {Scheme: "http", Addr: "10.9.9.8:8080"}})
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}
	s.Remove([]string{"http://10.9.9.9:8080"})
	if err := s.FlushNow(); err != nil {
		t.Fatalf("a healthy removal failed: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "10.9.9.9") {
		t.Error("the removed address is still in the file")
	}
	if !strings.Contains(string(body), "10.9.9.8") {
		t.Error("the surviving address was lost")
	}
}
