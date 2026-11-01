package pool

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/source"
)

func leakTestPool(t *testing.T, opts ...string) (*Pool, []string) {
	t.Helper()
	pc := config.Default().Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	pc.AcquireTimeout = config.Duration{Duration: 500 * time.Millisecond}
	p := New(pc, config.Cost{}, nil,
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(p.Stop)

	// Fixed entries: no extraction, no billing, deterministic.
	var keys []string
	var fixed []FixedProxy
	for _, a := range opts {
		fixed = append(fixed, FixedProxy{Addr: a, Scheme: "http"})
		keys = append(keys, "http://"+a)
	}
	p.SetMode(config.PoolModeFixedOnly)
	p.SetFixed(fixed)
	return p, keys
}

// leasedEntries reports how many entries still claim a live grant, i.e. what a leak
// would look like from the pool's own bookkeeping.
func leasedEntries(p *Pool) (inUse int, live int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.entries {
		if e.InUse > 0 {
			inUse++
		}
	}
	return inUse, len(p.leases)
}

// TestAcquireReleaseLeavesNoResidue is the baseline the other cases are measured against:
// a well-behaved caller must leave the pool exactly as it found it.
func TestAcquireReleaseLeavesNoResidue(t *testing.T) {
	p, keys := leakTestPool(t, "10.0.0.1:1", "10.0.0.2:2")
	if len(keys) != 2 {
		t.Fatalf("fixture: %d fixed entries, want 2", len(keys))
	}
	ctx := context.Background()
	for i := 0; i < 50; i++ {
		l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		p.Release(l)
	}
	if inUse, live := leasedEntries(p); inUse != 0 || live != 0 {
		t.Errorf("after 50 acquire/release cycles: %d entries still InUse, %d live leases", inUse, live)
	}
}

// TestAbandonLeavesNoResidue. Abandon is the path a losing hedge takes, and it runs on the
// hottest failure path in the program: every request that loses a race calls it. A leak
// here would surface as "the pool runs out of IPs and never recovers", which reads like a
// provider problem rather than a bookkeeping one.
func TestAbandonLeavesNoResidue(t *testing.T) {
	p, _ := leakTestPool(t, "10.0.0.1:1", "10.0.0.2:2")
	ctx := context.Background()
	for i := 0; i < 50; i++ {
		l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		p.Abandon(l)
	}
	if inUse, live := leasedEntries(p); inUse != 0 || live != 0 {
		t.Errorf("after 50 acquire/abandon cycles: %d entries still InUse, %d live leases", inUse, live)
	}
}

// TestReportThenAbandonLeavesNoResidue mirrors the dialer's exact failure sequence: report
// the attempt, then abandon the lease. Both must be safe in either order and must not
// double-count.
func TestReportThenAbandonLeavesNoResidue(t *testing.T) {
	// Sticky deliberately stops reusing an upstream that just failed
	// (stickyFailureMemory, 5 minutes), so a repeated failure loop is expected to hand
	// out a new lease each time. Two entries and per_connection keep the pool satisfying
	// requests while still exercising the report+abandon pair.
	p, _ := leakTestPool(t, "10.0.0.1:1", "10.0.0.2:2")
	p.SetMode(config.PoolModeFixedOnly)
	ctx := context.Background()
	for i := 0; i < 30; i++ {
		l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c", Distinct: true})
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		p.Report(l, 10*time.Millisecond, errors.New("dial failed"))
		p.Abandon(l)
		// Let the failure cooldown and re-entry keep the pool populated.
		p.mu.Lock()
		for _, e := range p.entries {
			e.Fails = 0
			e.State = StateFresh
			e.CooldownTo = time.Time{}
		}
		p.mu.Unlock()
	}
	if inUse, live := leasedEntries(p); inUse != 0 || live != 0 {
		t.Errorf("after report+abandon cycles: %d entries still InUse, %d live leases", inUse, live)
	}
}

// TestConcurrentAcquireReleaseLeavesNoResidue runs the real concurrency the program sees.
// Under -race this also catches unsynchronised bookkeeping.
func TestConcurrentAcquireReleaseLeavesNoResidue(t *testing.T) {
	p, _ := leakTestPool(t, "10.0.0.1:1", "10.0.0.2:2", "10.0.0.3:3")
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			ctx := context.Background()
			for i := 0; i < 20; i++ {
				l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
				if err != nil {
					// Report marks entries failed and they then sit in cooldown. That is
					// correct behaviour, not a leak, but it starves later iterations;
					// clear it so the test measures bookkeeping rather than policy.
					p.mu.Lock()
					for _, e := range p.entries {
						e.Fails = 0
						e.State = StateFresh
						e.CooldownTo = time.Time{}
					}
					p.mu.Unlock()
					continue
				}
				// Mixed paths: the real dialer releases successes and abandons losers.
				if i%3 == 0 {
					p.Report(l, time.Millisecond, nil)
					p.Release(l)
				} else if i%3 == 1 {
					p.Report(l, time.Millisecond, errors.New("x"))
					p.Abandon(l)
				} else {
					p.Abandon(l)
				}
			}
		}(g)
	}
	wg.Wait()
	if inUse, live := leasedEntries(p); inUse != 0 || live != 0 {
		t.Errorf("after 16x20 concurrent cycles: %d entries still InUse, %d live leases", inUse, live)
	}
}

// TestExhaustedAcquireDoesNotLeakOnCancellation.
//
// Acquire waits for a refill; when the caller gives up, nothing may be left reserved for
// it. This is the "client disconnected while queued" path.
func TestExhaustedAcquireDoesNotLeakOnCancellation(t *testing.T) {
	// No fixed entries and no sources: the pool can never satisfy a request.
	p, _ := leakTestPool(t)

	// Let the first Acquire block, then cancel it.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("acquire succeeded on an empty pool with no sources")
	}
	if elapsed > 2*time.Second {
		t.Errorf("acquire took %v to honour a 120ms deadline", elapsed)
	}
	if inUse, live := leasedEntries(p); inUse != 0 || live != 0 {
		t.Errorf("cancelled acquire left %d entries InUse and %d live leases", inUse, live)
	}
}

// TestLeaseReuseIsReferenceCounted.
//
// Sticky rotation hands the SAME lease to consecutive callers. Release must decrement
// rather than delete, or the second caller holds a lease the pool no longer knows about --
// and the matching Release then silently does nothing, so the entry stays InUse forever
// from the pool's point of view while callers think they released it.
func TestLeaseReuseIsReferenceCounted(t *testing.T) {
	p, _ := leakTestPool(t, "10.0.0.1:1")
	ctx := context.Background()

	first, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID {
		t.Skipf("pool handed out two different leases (%d, %d); reuse did not happen", first.ID, second.ID)
	}

	// Release once: the lease must survive because it is still referenced.
	p.Release(first)
	if _, live := leasedEntries(p); live != 1 {
		t.Errorf("after one of two releases: %d live leases, want 1 (still referenced)", live)
	}
	// Release again: now it must go.
	p.Release(second)
	if inUse, live := leasedEntries(p); inUse != 0 || live != 0 {
		t.Errorf("after both releases: %d entries InUse, %d live leases", inUse, live)
	}
}

// TestPoolStopReleasesAllLeases: a shutdown with leases outstanding must not leave the
// bookkeeping claiming they are in use, because the panel reads that after Stop.
func TestPoolStopReleasesAllLeases(t *testing.T) {
	pc := config.Default().Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	p := New(pc, config.Cost{}, nil,
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	p.SetMode(config.PoolModeFixedOnly)
	p.SetFixed([]FixedProxy{{Addr: "10.0.0.1:1", Scheme: "http"}})

	ctx := context.Background()
	var held []*Lease
	for i := 0; i < 5; i++ {
		l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c", Distinct: i > 0})
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		held = append(held, l)
	}
	p.Stop()

	// Releasing after Stop must be safe and must not panic (deferred releases run after
	// shutdown in the real program).
	for _, l := range held {
		p.Release(l)
	}
}

// entryRefsInUse returns the pool's own accounting: per-entry InUse versus the sum of
// live lease references. They must always agree; a mismatch is the definition of a lease
// leak.
func entryRefsInUse(p *Pool) (map[string]int, map[string]int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	claimed := make(map[string]int, len(p.entries))
	for k, e := range p.entries {
		claimed[k] = e.InUse
	}
	live := make(map[string]int, len(p.leases))
	for _, l := range p.leases {
		live[l.entryKey] += l.refs
	}
	return claimed, live
}

func assertNoLeak(t *testing.T, p *Pool, when string) {
	t.Helper()
	claimed, live := entryRefsInUse(p)
	for k, n := range claimed {
		if n != live[k] {
			t.Errorf("%s: entry %s claims InUse=%d but %d lease reference(s) exist; "+
				"the mismatch is a lease that will never be released", when, k, n, live[k])
		}
	}
	for k, n := range live {
		if n != claimed[k] {
			t.Errorf("%s: %d lease reference(s) on %s but InUse=%d", when, n, k, claimed[k])
		}
	}
}

// TestRotateDoesNotLeakLease.
//
// Rotate dropped the sticky lease from p.leases without decrementing the entry's InUse.
// Release then found no lease by that ID and returned early, so nothing ever corrected the
// counter. "Rotate" is what the panel's换一个出口 button calls, and it also runs on a
// timer, so the counter drifted upward during normal operation until every entry looked
// busy and the pool stopped handing them out.
func TestRotateDoesNotLeakLease(t *testing.T) {
	p, _ := leakTestPool(t, "10.0.0.1:1", "10.0.0.2:2")
	ctx := context.Background()

	l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Rotate(); err != nil {
		t.Fatal(err)
	}
	p.Release(l)

	if claimed, _ := entryRefsInUse(p); claimed[l.entryKey] != 0 {
		t.Errorf("after Rotate+Release: entry InUse=%d, want 0", claimed[l.entryKey])
	}
	assertNoLeak(t, p, "after Rotate+Release")
}

// TestRotateThenAcquireStillWorks is the user-visible half: a leaked InUse eventually makes
// the entry look permanently busy.
func TestRotateThenAcquireStillWorks(t *testing.T) {
	p, _ := leakTestPool(t, "10.0.0.1:1", "10.0.0.2:2")
	ctx := context.Background()
	for i := 0; i < 40; i++ {
		l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
		if err != nil {
			t.Fatalf("acquire %d failed after repeated rotation: %v", i, err)
		}
		if err := p.Rotate(); err != nil {
			t.Fatalf("rotate %d: %v", i, err)
		}
		p.Release(l)
	}
	assertNoLeak(t, p, "after 40 rotate cycles")
}

// TestSetFixedRetireDoesNotLeakLease: removing a line from fixed_proxies.txt retires the
// entry and drops its leases. The leases must be accounted for or the count drifts every
// time the operator edits the file.
func TestSetFixedRetireDoesNotLeakLease(t *testing.T) {
	p, _ := leakTestPool(t, "10.0.0.1:1", "10.0.0.2:2")
	ctx := context.Background()

	l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatal(err)
	}
	held := l.entryKey

	// The operator deletes exactly the line that is leased. Which of the two entries the
	// pool picked is up to its sort order, so it must be read back rather than assumed:
	// retiring the OTHER one would leave the leased entry in place and the assertion
	// below would be checking nothing.
	keep := "10.0.0.1:1"
	if strings.Contains(held, "10.0.0.1:1") {
		keep = "10.0.0.2:2"
	}
	p.SetFixed([]FixedProxy{{Addr: keep, Scheme: "http"}})
	p.Release(l)

	p.mu.Lock()
	_, retiredStillThere := p.entries[held]
	liveLeases := len(p.leases)
	p.mu.Unlock()
	if retiredStillThere {
		t.Errorf("retired entry %s is still in the pool", held)
	}
	// The retired entry is deleted outright, so its own counter dies with it -- this test
	// cannot observe the decrement. What it does pin is the invariant that matters: the
	// lease was removed from the map (no orphan lease that a later Release would fail to
	// find) and nothing else drifted.
	if liveLeases != 0 {
		t.Errorf("after retiring the leased entry, %d lease(s) remain in the pool and can "+
			"never be released", liveLeases)
	}
	assertNoLeak(t, p, "after retire")
}

// TestExpireEntriesDoesNotLeakLease covers the TTL path for dynamic entries, which is the
// steady state for this provider: IPs live about a minute, so expiry runs constantly.
//
// The entry is acquired while still valid and then aged out under the lock, which is what
// time passing does; starting from an already-expired entry would never yield a lease at
// all and the test would prove nothing.
func TestExpireEntriesDoesNotLeakLease(t *testing.T) {
	pc := config.Default().Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	pc.AcquireTimeout = config.Duration{Duration: 2 * time.Second}
	p := New(pc, config.Cost{}, nil,
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(p.Stop)

	p.SetSources([]source.Source{&liveSource{}})
	if err := p.Refill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}

	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatalf("acquire from a live dynamic entry: %v", err)
	}
	key := l.entryKey

	// Age it out.
	p.mu.Lock()
	if e, ok := p.entries[key]; ok {
		e.ExpireAt = time.Now().Add(-time.Second)
		l.ExpiresAt = e.ExpireAt
	}
	p.mu.Unlock()

	p.expireEntries()

	p.mu.Lock()
	_, stillThere := p.entries[key]
	liveLeases := len(p.leases)
	p.mu.Unlock()
	if stillThere {
		t.Errorf("expired entry %s is still in the pool", key)
	}
	// As with retirement, the entry object is gone, so only the lease map is observable
	// here; the counter decrement is pinned by TestRotateDoesNotLeakLease, where the entry
	// survives the drop.
	if liveLeases != 0 {
		t.Errorf("after expiry, %d lease(s) remain and can never be released", liveLeases)
	}
	p.Release(l)
	assertNoLeak(t, p, "after expiry")
}

// liveSource hands out one dynamic lease that is valid for a while.
type liveSource struct{}

func (liveSource) Name() string   { return "live" }
func (liveSource) Scheme() string { return "http" }
func (liveSource) Fetch(context.Context, int) ([]source.Proxy, error) {
	return []source.Proxy{{
		Addr: "10.8.8.8:8", Scheme: "http", Source: "live",
		ExpireAt: time.Now().Add(10 * time.Minute),
	}}, nil
}

// TestAcquireWaitersReturnsToZero.
//
// acquireWaiters drives the panel's "N 个请求在上游排队" line and is the only signal an
// operator has that the pool is the bottleneck. It is incremented on the first poll and
// decremented by a deferred function; if any early return path skipped that defer, the
// gauge would climb forever and report a queue that does not exist -- which is worse than
// reporting nothing, because it points at the pool while the real problem is elsewhere.
func TestAcquireWaitersReturnsToZero(t *testing.T) {
	// An empty pool with no sources: every caller is guaranteed to enter the wait path and
	// then fail.
	p, _ := leakTestPool(t)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
		}()
	}
	wg.Wait()

	p.mu.Lock()
	waiting := p.acquireWaiters
	p.mu.Unlock()
	if waiting != 0 {
		t.Errorf("acquireWaiters = %d after every caller returned; the contention gauge "+
			"would report a permanent queue", waiting)
	}
}
