package admin

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// newOverviewServer builds the minimum a payload needs: a pool and a config source.
func newOverviewServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.Default()
	logger := applog.New(applog.Options{Level: "error", RingLines: 64})
	t.Cleanup(func() { logger.Close() })
	p := pool.New(cfg.Pool, cfg.Cost, nil, logger.Logger)
	t.Cleanup(p.Stop)

	srv := New(cfg.Server, p, nil, logger, nil)
	srv.Attach(Deps{Cfg: func() *config.Config { return cfg }})
	return srv
}

// sameMap reports whether two payloads are the same map.
//
// %p on a map prints its header address, which is the only identity a map has: maps are not
// comparable, and reflect.Value.Pointer does not accept them.
func sameMap(a, b map[string]any) bool {
	return fmt.Sprintf("%p", a) == fmt.Sprintf("%p", b)
}

// TestOverviewPayloadIsSharedAcrossConnections pins the reason the cache exists.
//
// The push loop runs once per second per connected tab, and every iteration builds a full
// pool snapshot. Without sharing, ten open tabs cost ten snapshots a second for data that is
// identical. The cache makes the cost per tick instead of per tab -- that is the whole point,
// so the test asserts identity rather than latency.
func TestOverviewPayloadIsSharedAcrossConnections(t *testing.T) {
	srv := newOverviewServer(t)

	const tabs = 8
	results := make([]map[string]any, tabs)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < tabs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = srv.overviewPayload()
		}(i)
	}
	close(start)
	wg.Wait()

	for i, r := range results {
		if r == nil {
			t.Fatalf("tab %d got no payload", i)
		}
		if _, ok := r["pool"]; !ok {
			t.Fatalf("tab %d payload has no pool: %v", i, r)
		}
	}

	for i := 1; i < tabs; i++ {
		if !sameMap(results[0], results[i]) {
			t.Fatalf("tab %d built its own overview (got %p, want %p); %d open tabs still cost "+
				"%d full pool copies per push", i, results[i], results[0], tabs, tabs)
		}
	}
}

// TestOverviewPayloadExpires proves the cache does not freeze the dashboard.
//
// A cache with no expiry is the easier bug to ship: the numbers look right on mount and
// never move again.
func TestOverviewPayloadExpires(t *testing.T) {
	srv := newOverviewServer(t)

	first := srv.overviewPayload()

	// Age the entry past its window rather than sleeping for it.
	srv.overviewMu.Lock()
	srv.overviewAt = time.Now().Add(-2 * overviewCacheWindow)
	srv.overviewMu.Unlock()

	second := srv.overviewPayload()
	if sameMap(first, second) {
		t.Error("an expired entry was reused; the dashboard would stop updating after the " +
			"first second")
	}
}

// TestOverviewPayloadIsNotCachedForever guards the boundary the other way: inside the window
// the answer is shared, outside it is rebuilt.
func TestOverviewPayloadCacheWindowIsShort(t *testing.T) {
	if overviewCacheWindow <= 0 {
		t.Fatal("a zero window means no sharing at all")
	}
	// The window must be shorter than the push interval, or two consecutive pushes would
	// deliver identical payloads and the page would appear frozen for a tick.
	if overviewCacheWindow >= time.Second {
		t.Fatalf("window %v is not shorter than the 1s push interval", overviewCacheWindow)
	}
}
