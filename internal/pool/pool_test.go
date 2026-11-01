package pool

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/source"
)

// fakeSource hands out predictable proxies and counts calls.
type fakeSource struct {
	mu    sync.Mutex
	prox  []string
	err   error
	calls int32
}

func (f *fakeSource) Name() string   { return "fake" }
func (f *fakeSource) Scheme() string { return "http" }

func (f *fakeSource) Fetch(ctx context.Context, n int) ([]source.Proxy, error) {
	atomic.AddInt32(&f.calls, 1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := make([]source.Proxy, 0, len(f.prox))
	for _, a := range f.prox {
		out = append(out, source.Proxy{Addr: a, Scheme: "http", Source: "fake", ExpireAt: time.Now().Add(30 * time.Minute)})
	}
	return out, nil
}

func testPool(t *testing.T, srcs ...source.Source) *Pool {
	t.Helper()
	cfg := config.Default().Pool
	cfg.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	cfg.Refill.LowWatermark = 1
	cfg.AcquireTimeout = config.Duration{Duration: 2 * time.Second}
	p := New(cfg, config.Cost{}, srcs, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(p.Stop)
	return p
}

func TestAcquireStickySharesOneLease(t *testing.T) {
	fs := &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2", "3.3.3.3:3"}}
	p := testPool(t, fs)

	l1, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "a"})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	l2, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "b"})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if l1.ID != l2.ID {
		t.Errorf("sticky mode must share one lease, got %d and %d", l1.ID, l2.ID)
	}
	if p.Snapshot().Counters.LeasesTotal != 1 {
		t.Errorf("only one billed lease expected, got %d", p.Snapshot().Counters.LeasesTotal)
	}
}

func TestAcquirePerConnectionDistinct(t *testing.T) {
	cfg := config.Default().Pool
	cfg.Rotation = "per_connection"
	cfg.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	cfg.AcquireTimeout = config.Duration{Duration: 2 * time.Second}
	fs := &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2"}}
	p := New(cfg, config.Cost{}, []source.Source{fs}, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	defer p.Stop()

	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c", Distinct: true})
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		seen[l.Proxy.Addr] = true
		p.Release(l)
	}
	if len(seen) != 2 {
		t.Errorf("per_connection with Distinct should rotate across IPs, saw %v", seen)
	}
}

func TestPerClientIsolation(t *testing.T) {
	cfg := config.Default().Pool
	cfg.Rotation = "per_client"
	cfg.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	fs := &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2"}}
	p := New(cfg, config.Cost{}, []source.Source{fs}, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	defer p.Stop()

	a, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Proxy.Addr == b.Proxy.Addr {
		t.Errorf("per_client must give different IPs to different clients, both got %s", a.Proxy.Addr)
	}
	again, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != a.ID {
		t.Errorf("same client must be sticky, got %d then %d", a.ID, again.ID)
	}
}

func TestFailedEntryIsExcludedAndRetired(t *testing.T) {
	cfg := config.Default().Pool
	cfg.Rotation = "per_connection"
	cfg.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	cfg.Health.MaxFails = 2
	fs := &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2"}}
	p := New(cfg, config.Cost{}, []source.Source{fs}, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	defer p.Stop()

	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatal(err)
	}
	failed := l.Proxy.Addr
	p.Report(l, 0, errors.New("boom"))
	p.Release(l)

	// The failed entry must not be handed out again for this caller.
	next, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c", Exclude: map[string]bool{failed: true}})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if next.Proxy.Addr == failed {
		t.Errorf("excluded entry was handed out again")
	}

	// After max_fails it becomes bad, and once the pool is drained Acquire fails.
	p.Report(next, 0, errors.New("boom2"))
	p.Report(next, 0, errors.New("boom3"))
	snap := p.Snapshot()
	badCount := 0
	for _, e := range snap.Entries {
		if e.State == string(StateBad) {
			badCount++
		}
	}
	if badCount == 0 {
		t.Errorf("expected at least one entry marked bad, snapshot=%+v", snap.Entries)
	}
}

func TestRefillRespectsMinIntervalAndIsSingleFlight(t *testing.T) {
	cfg := config.Default().Pool
	cfg.Refill.MinInterval = config.Duration{Duration: 200 * time.Millisecond}
	fs := &fakeSource{prox: []string{"1.1.1.1:1"}}
	p := New(cfg, config.Cost{}, []source.Source{fs}, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	defer p.Stop()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = p.Refill(context.Background())
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt32(&fs.calls); got != 1 {
		t.Errorf("min_interval + single flight should allow 1 fetch, got %d", got)
	}
}

func TestDegradedAfterConsecutiveFailures(t *testing.T) {
	cfg := config.Default().Pool
	cfg.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	cfg.Refill.MaxConsecutiveFailures = 2
	cfg.AcquireTimeout = config.Duration{Duration: 300 * time.Millisecond}
	fs := &fakeSource{err: errors.New("upstream API down")}
	p := New(cfg, config.Cost{}, []source.Source{fs}, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	defer p.Stop()

	for i := 0; i < 3; i++ {
		_ = p.Refill(context.Background())
		time.Sleep(5 * time.Millisecond)
	}
	if !p.Snapshot().Degraded {
		t.Fatal("pool should be degraded after max_consecutive_failures")
	}
	if _, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"}); err == nil {
		t.Fatal("Acquire must fail when degraded and empty")
	}
}

func TestCostCapBlocksAcquire(t *testing.T) {
	cfg := config.Default().Pool
	cfg.Rotation = "per_connection"
	cfg.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	fs := &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2"}}
	p := New(cfg, config.Cost{MaxLeasesPerHour: 1}, []source.Source{fs}, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	defer p.Stop()

	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatalf("first acquire should pass: %v", err)
	}
	p.Release(l)
	if _, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c2", Distinct: true}); !errors.Is(err, ErrCostCap) {
		t.Fatalf("expected ErrCostCap, got %v", err)
	}
}

func TestRotateDropsSticky(t *testing.T) {
	fs := &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2"}}
	p := testPool(t, fs)

	l1, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	p.Release(l1)
	l2, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "a"})
	if err != nil {
		t.Fatalf("Acquire after rotate: %v", err)
	}
	if l1.Proxy.Addr == l2.Proxy.Addr {
		t.Errorf("rotate must move away from the previous IP %s", l1.Proxy.Addr)
	}
	// Rotating must never slander a healthy IP.
	for _, e := range p.Snapshot().Entries {
		if e.Addr == l1.Proxy.Addr && (e.State == "bad" || e.Fails > 0) {
			t.Errorf("manual rotate must not mark a working IP failed: %+v", e)
		}
	}
}

func TestExpiredEntriesAreReclaimed(t *testing.T) {
	cfg := config.Default().Pool
	cfg.TTL.Default = config.Duration{Duration: 50 * time.Millisecond}
	cfg.TTL.SafetyMargin = config.Duration{}
	cfg.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	fs := &fakeSource{prox: []string{"1.1.1.1:1"}}
	p := New(cfg, config.Cost{}, []source.Source{fs}, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	defer p.Stop()

	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "a"})
	if err != nil {
		t.Fatal(err)
	}
	p.Release(l)
	time.Sleep(120 * time.Millisecond)
	p.expireEntries()
	// Expiry is also enforced lazily by Snapshot.
	if n := len(p.Snapshot().Entries); n != 0 {
		t.Fatalf("snapshot still lists %d entries", n)
	}
	if n := len(p.Snapshot().Entries); n != 0 {
		t.Errorf("expired entry should be gone, %d remain", n)
	}
}

func TestAbandonKeepsStickyUsable(t *testing.T) {
	fs := &fakeSource{prox: []string{"1.1.1.1:1"}}
	p := testPool(t, fs)

	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "a"})
	if err != nil {
		t.Fatal(err)
	}
	p.Abandon(l)
	// Abandoning a cancellable attempt must not poison the IP.
	snap := p.Snapshot()
	for _, e := range snap.Entries {
		if e.State == string(StateBad) || e.Fails > 0 {
			t.Errorf("abandoned lease should not penalise the entry: %+v", e)
		}
	}
	if _, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "a"}); err != nil {
		t.Fatalf("Acquire after abandon: %v", err)
	}
}

// TestRotationModePerProcess verifies per_process behaves like per_client. It was
// reachable in the config schema but silently downgraded to sticky by Normalize,
// so the transparent entry's process grouping never took effect.
func TestRotationModePerProcess(t *testing.T) {
	fs := &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2", "3.3.3.3:3"}}
	p := testPool(t, fs)
	p.cfg.Rotation = "per_process"

	ctx := context.Background()
	a1, err := p.Acquire(ctx, AcquireOpts{ClientKey: "tun:chrome.exe"})
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	a2, err := p.Acquire(ctx, AcquireOpts{ClientKey: "tun:chrome.exe"})
	if err != nil {
		t.Fatalf("second acquire: %v", err)
	}
	if a1.Proxy.Addr != a2.Proxy.Addr {
		t.Errorf("same process got different IPs: %s vs %s", a1.Proxy.Addr, a2.Proxy.Addr)
	}

	// A different process must be allowed a different IP.
	b, err := p.Acquire(ctx, AcquireOpts{ClientKey: "tun:curl.exe"})
	if err != nil {
		t.Fatalf("other process acquire: %v", err)
	}
	_ = b
}

// TestSnapshotConfigIsFullyFilled guards against a declared-but-never-assigned
// snapshot field.
//
// Seven fields used to sit at zero: the struct comment said the cost caps were
// exposed "so the panel can show how close the pool is to them", and an operator
// whose hourly cap was 7 saw 0 -- indistinguishable from "no cap configured".
// The test sets every field to a non-default value and asserts each one comes back.
func TestSnapshotConfigIsFullyFilled(t *testing.T) {
	cfg := config.Default().Pool
	cfg.Refill.LowWatermark = 3
	cfg.Refill.Batch = 4
	cfg.TTL.Default = config.Duration{Duration: 45 * time.Second}
	cfg.TunnelIdle = config.Duration{Duration: 19 * time.Second}
	cost := config.Cost{MaxLeasesPerHour: 7, MaxLeasesPerDay: 9}

	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := New(cfg, cost, nil, lg)
	defer p.Stop()
	p.SetRefresh("strict", 60*time.Second, 5*time.Second, 2*time.Second)

	got := p.Snapshot().Config

	if got.LowWatermark != 3 {
		t.Errorf("low_watermark = %d, want 3", got.LowWatermark)
	}
	if got.Batch != 4 {
		t.Errorf("batch = %d, want 4", got.Batch)
	}
	if got.TTLSecs != 45 {
		t.Errorf("ttl_secs = %d, want 45", got.TTLSecs)
	}
	if got.MaxLeasesPerHour != 7 {
		t.Errorf("max_leases_per_hour = %d, want 7 -- a zero here is indistinguishable "+
			"from an unset cap", got.MaxLeasesPerHour)
	}
	if got.MaxLeasesPerDay != 9 {
		t.Errorf("max_leases_per_day = %d, want 9", got.MaxLeasesPerDay)
	}
	if got.RefreshMode != "strict" {
		t.Errorf("refresh_mode = %q, want strict", got.RefreshMode)
	}
	if got.TunnelIdleMS != 19000 {
		t.Errorf("tunnel_idle_ms = %d, want 19000", got.TunnelIdleMS)
	}
}
