package admin

import (
	"path/filepath"
	"testing"
	"time"

	"ipproxy/internal/fixed"
	"ipproxy/internal/store"
)

func newRecycleConsole(t *testing.T) *Console {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	fx, err := fixed.NewStore(filepath.Join(dir, "fixed_proxies.txt"), time.Minute, nil)
	if err != nil {
		t.Fatalf("fixed store: %v", err)
	}
	fx.Start()
	t.Cleanup(fx.Stop)
	if added, _ := fx.Add([]fixed.Proxy{
		{Addr: "1.1.1.1:80", Scheme: "http"},
		{Addr: "2.2.2.2:80", Scheme: "http"},
	}); added != 2 {
		t.Fatalf("seeded %d proxies, want 2", added)
	}
	return NewConsole(st, fx, fixed.NewChecker(), NewPidRules())
}

// TestPurgeExpiredRecycleBinOnlyRemovesOldEntries covers the scheduled cleanup. The
// retention window is the safety net behind the removal policy, so purging a fresh
// entry is a data-loss bug, and never purging at all leaks the bin forever.
func TestPurgeExpiredRecycleBinOnlyRemovesOldEntries(t *testing.T) {
	c := newRecycleConsole(t)

	old := time.Now().Add(-48 * time.Hour).Unix()
	fresh := time.Now().Add(-1 * time.Hour).Unix()
	if err := c.st.SaveFixedMetaBatch([]store.FixedMeta{
		{Key: "http://1.1.1.1:80", Scheme: "http", State: store.FixedRemoved, RemovedAt: old},
		{Key: "http://2.2.2.2:80", Scheme: "http", State: store.FixedRemoved, RemovedAt: fresh},
	}); err != nil {
		t.Fatal(err)
	}

	n, err := c.PurgeExpiredRecycleBin(24 * time.Hour)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if n != 1 {
		t.Fatalf("purged %d entries, want 1", n)
	}
	remaining := c.fx.List()
	if len(remaining) != 1 || remaining[0].Addr != "2.2.2.2:80" {
		t.Fatalf("remaining = %+v, want only 2.2.2.2:80", remaining)
	}
	metas, err := c.st.ListFixedMeta()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := metas["http://1.1.1.1:80"]; ok {
		t.Error("metadata for the purged entry survived")
	}
}

// TestPurgeWithZeroRetentionKeepsEverything: 0 is documented as "never", not
// "expire immediately".
func TestPurgeWithZeroRetentionKeepsEverything(t *testing.T) {
	c := newRecycleConsole(t)
	if err := c.st.SaveFixedMetaBatch([]store.FixedMeta{
		{Key: "http://1.1.1.1:80", Scheme: "http", State: store.FixedRemoved,
			RemovedAt: time.Now().Add(-365 * 24 * time.Hour).Unix()},
	}); err != nil {
		t.Fatal(err)
	}
	n, err := c.PurgeExpiredRecycleBin(0)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if n != 0 {
		t.Fatalf("retention=0 purged %d entries", n)
	}
	if got := len(c.fx.List()); got != 2 {
		t.Fatalf("fixed pool has %d entries, want 2", got)
	}
}
