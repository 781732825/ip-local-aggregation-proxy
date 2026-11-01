package pool

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/source"
)

// genSource is a controllable source: the test swaps list between refills.
type genSource struct {
	mu   sync.Mutex
	list []string
	err  error
}

func (g *genSource) Name() string   { return "gen" }
func (g *genSource) Scheme() string { return "http" }
func (g *genSource) set(list ...string) {
	g.mu.Lock()
	g.list = list
	g.mu.Unlock()
}
func (g *genSource) Fetch(ctx context.Context, n int) ([]source.Proxy, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return nil, g.err
	}
	out := make([]source.Proxy, 0, len(g.list))
	for _, a := range g.list {
		out = append(out, source.Proxy{Addr: a, Scheme: "http", Source: "gen",
			ExpireAt: time.Now().Add(10 * time.Minute)})
	}
	return out, nil
}

func newGenPool(t *testing.T, src source.Source) *Pool {
	t.Helper()
	cfg := config.Default().Pool
	cfg.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	cfg.Refill.LowWatermark = 1
	cfg.AcquireTimeout = config.Duration{Duration: 2 * time.Second}
	p := New(cfg, config.Cost{}, []source.Source{src},
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(p.Stop)
	return p
}

// TestGenerationPrefetchDoesNotBlock: in prefetch mode a request must never be
// parked waiting for the next batch.
func TestGenerationPrefetchDoesNotBlock(t *testing.T) {
	src := &genSource{list: []string{"1.1.1.1:8080"}}
	p := newGenPool(t, src)
	p.SetRefresh("prefetch", 100*time.Millisecond, 20*time.Millisecond, 5*time.Second)

	ctx := context.Background()
	if err := p.Refill(ctx); err != nil {
		t.Fatalf("refill: %v", err)
	}

	// Wait until the generation has expired, then acquire again. Prefetch must
	// answer immediately from whatever is on hand.
	time.Sleep(120 * time.Millisecond)

	done := make(chan error, 1)
	go func() {
		_, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
		done <- err
	}()
	select {
	case <-done:
		// Either a lease or a fast failure is acceptable; blocking is not.
	case <-time.After(2 * time.Second):
		t.Fatal("prefetch mode must not block Acquire on generation refresh")
	}
}

// TestGenerationStrictWaitsForNextBatch verifies the strict barrier: once the
// generation expires, Acquire blocks until a new batch lands, then succeeds.
func TestGenerationStrictWaitsForNextBatch(t *testing.T) {
	src := &genSource{list: []string{"1.1.1.1:8080"}}
	p := newGenPool(t, src)
	p.SetRefresh("strict", 80*time.Millisecond, 0, 3*time.Second)

	ctx := context.Background()
	if err := p.Refill(ctx); err != nil {
		t.Fatalf("refill: %v", err)
	}
	time.Sleep(100 * time.Millisecond) // let the generation expire

	// Make the replacement available shortly after the request starts waiting.
	go func() {
		time.Sleep(100 * time.Millisecond)
		src.set("2.2.2.2:8080")
		p.mu.Lock()
		p.lastFetch = time.Time{}
		p.mu.Unlock()
		_ = p.Refill(ctx)
	}()

	start := time.Now()
	lease, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("strict acquire should succeed after the new batch: %v", err)
	}
	if lease == nil {
		t.Fatal("expected a lease")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("strict wait exceeded its budget: %s", elapsed)
	}
	if gs := p.Generation(); gs.Gen < 2 {
		t.Fatalf("expected a second generation, got gen=%d", gs.Gen)
	}
}

// TestGenerationStrictTimesOut: with no replacement arriving, a strict-mode
// request fails fast instead of hanging.
func TestGenerationStrictTimesOut(t *testing.T) {
	src := &genSource{list: []string{"1.1.1.1:8080"}}
	p := newGenPool(t, src)
	p.SetRefresh("strict", 50*time.Millisecond, 0, 200*time.Millisecond)

	ctx := context.Background()
	if err := p.Refill(ctx); err != nil {
		t.Fatalf("refill: %v", err)
	}
	time.Sleep(80 * time.Millisecond)

	start := time.Now()
	_, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected an error when no new generation arrives")
	}
	if !strings.Contains(err.Error(), "等待新一批") && !strings.Contains(err.Error(), "degraded") &&
		!strings.Contains(err.Error(), "没有可用") {
		t.Fatalf("unexpected error: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("strict timeout took %s, expected ~200ms", elapsed)
	}
}

// TestGenerationTTLCapsEntries: extracted IPs must not outlive their batch, even
// when the source claims a longer lifetime.
func TestGenerationTTLCapsEntries(t *testing.T) {
	src := &genSource{list: []string{"1.1.1.1:8080"}}
	p := newGenPool(t, src)
	p.SetRefresh("prefetch", 3*time.Second, 0, time.Second)

	if err := p.Refill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	p.mu.Lock()
	var got time.Duration
	for _, e := range p.entries {
		got = time.Until(e.ExpireAt)
	}
	p.mu.Unlock()

	if got > 4*time.Second {
		t.Fatalf("entry TTL %s was not capped by generation_ttl (3s)", got)
	}
}

// TestGenerationStateReportsCountdown: the panel needs a live countdown.
func TestGenerationStateReportsCountdown(t *testing.T) {
	src := &genSource{list: []string{"1.1.1.1:8080"}}
	p := newGenPool(t, src)
	p.SetRefresh("prefetch", 60*time.Second, 10*time.Second, 15*time.Second)
	if err := p.Refill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}

	gs := p.Generation()
	if gs.Gen != 1 {
		t.Fatalf("gen = %d, want 1", gs.Gen)
	}
	if gs.Mode != "prefetch" {
		t.Fatalf("mode = %q", gs.Mode)
	}
	if gs.TTL != 60 {
		t.Fatalf("ttl = %d, want 60", gs.TTL)
	}
	if gs.ExpiresIn <= 50 || gs.ExpiresIn > 60 {
		t.Fatalf("expires_in = %d, want ~60", gs.ExpiresIn)
	}
}

// TestPrefetchOpensNewGeneration is the regression test for a bug where a
// prefetched batch inherited the dying generation's deadline: it expired seconds
// later and left next_ready set forever, stopping all further rotation.
func TestPrefetchOpensNewGeneration(t *testing.T) {
	src := &genSource{list: []string{"1.1.1.1:8080"}}
	p := newGenPool(t, src)
	p.SetRefresh("prefetch", 300*time.Millisecond, 150*time.Millisecond, 2*time.Second)

	ctx := context.Background()
	if err := p.Refill(ctx); err != nil {
		t.Fatalf("first refill: %v", err)
	}
	if gs := p.Generation(); gs.Gen != 1 {
		t.Fatalf("gen = %d, want 1", gs.Gen)
	}

	// Cross the prefetch point but not the deadline: this is exactly when the
	// replacement is fetched.
	time.Sleep(180 * time.Millisecond)
	src.set("2.2.2.2:8080")
	if err := p.Refill(ctx); err != nil {
		t.Fatalf("prefetch refill: %v", err)
	}

	gs := p.Generation()
	if gs.Gen != 2 {
		t.Fatalf("prefetched batch must open a new generation, got gen=%d", gs.Gen)
	}
	// The new generation must start with a fresh budget rather than inheriting
	// the dying one.
	if gs.ExpiresIn < 0 {
		t.Fatalf("new generation already expired: %d", gs.ExpiresIn)
	}
	if gs.ExpiresIn > 1 {
		t.Fatalf("new generation should have ~300ms left, got %ds", gs.ExpiresIn)
	}

	// And it must still be usable after the old deadline passes.
	time.Sleep(160 * time.Millisecond)
	if _, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"}); err != nil {
		t.Fatalf("acquire after the old generation expired: %v", err)
	}
}

// TestGenerationAdvancesOnceDeadlinePasses covers the plain expiry case with a
// source that keeps returning a fresh batch.
func TestGenerationAdvancesOnceDeadlinePasses(t *testing.T) {
	src := &genSource{list: []string{"1.1.1.1:8080"}}
	p := newGenPool(t, src)
	p.SetRefresh("prefetch", 100*time.Millisecond, 0, 2*time.Second)

	ctx := context.Background()
	if err := p.Refill(ctx); err != nil {
		t.Fatalf("refill: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	src.set("2.2.2.2:8080")
	if err := p.Refill(ctx); err != nil {
		t.Fatalf("second refill: %v", err)
	}
	if gs := p.Generation(); gs.Gen != 2 {
		t.Fatalf("gen = %d, want 2 after the deadline passed", gs.Gen)
	}
}
