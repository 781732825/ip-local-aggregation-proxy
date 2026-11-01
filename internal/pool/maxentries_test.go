package pool

import (
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/source"
)

// TestMaxEntriesRefusesNewNotOldest pins the cap and, more importantly, WHICH entries it
// gives up.
//
// Refill.Batch is what the program asks a source for; the cap is what it accepts back. A
// source that ignores ?num= returns its whole list, and every row used to be kept: a few
// thousand entries makes each Snapshot a full copy, and Snapshot runs once per second per
// open panel tab.
//
// Evicting the oldest would drop exactly the entries that have already proved they work in
// favour of untested ones. On a paid, short-lived pool that is backwards -- the tested ones
// are the valuable ones.
func TestMaxEntriesRefusesNewNotOldest(t *testing.T) {
	p := newGenPool(t, &genSource{})
	p.mu.Lock()
	p.cfg.MaxEntries = 3
	p.mu.Unlock()

	// Bring the pool to the cap with entries that look proven.
	p.mu.Lock()
	for i := 0; i < 3; i++ {
		px := source.Proxy{
			Addr:     "10.0.0." + string(rune('1'+i)) + ":8080",
			Scheme:   "http",
			Source:   "t",
			ExpireAt: time.Now().Add(time.Hour),
		}
		e := &Entry{Proxy: px, Kind: KindDynamic, State: StateActive,
			ExpireAt: time.Now().Add(time.Hour), seq: uint64(i + 1)}
		e.OK = 5
		p.entries[px.Key()] = e
	}
	p.mu.Unlock()

	// A batch that would push it over.
	batch := []source.Proxy{
		{Addr: "10.0.1.1:8080", Scheme: "http", Source: "t", ExpireAt: time.Now().Add(time.Hour)},
		{Addr: "10.0.1.2:8080", Scheme: "http", Source: "t", ExpireAt: time.Now().Add(time.Hour)},
	}
	added := p.addProxies(batch)

	if added != 0 {
		t.Errorf("added %d entries past a cap of 3, want 0", added)
	}
	p.mu.Lock()
	n := len(p.entries)
	_, keptOld := p.entries["http://10.0.0.1:8080"]
	_, tookNew := p.entries["http://10.0.1.1:8080"]
	p.mu.Unlock()

	if n != 3 {
		t.Errorf("pool holds %d entries, want 3", n)
	}
	if !keptOld {
		t.Error("an existing entry was evicted to make room; the cap must refuse new " +
			"entries, not discard ones that already proved they work")
	}
	if tookNew {
		t.Error("a new entry was admitted past the cap")
	}
}

// TestMaxEntriesZeroMeansDefault: a zero value must not refuse everything, which is how a
// zero-value config would silently disable the pool.
func TestMaxEntriesZeroMeansDefault(t *testing.T) {
	cfg := config.Default()
	cfg.Pool.MaxEntries = 0
	cfg.Normalize()
	if cfg.Pool.MaxEntries <= 0 {
		t.Errorf("MaxEntries = %d after Normalize; zero must resolve to the built-in default",
			cfg.Pool.MaxEntries)
	}
}
