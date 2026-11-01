package pool

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ipproxy/internal/config"
	srcpkg "ipproxy/internal/source"
)

// fastFailBudget is the ceiling these tests hold Acquire to. It is well above the
// 400ms refill budget so a loaded CI machine does not flake, but far below the old
// acquire_timeout of 5s -- which is the behaviour being removed.
const fastFailBudget = 1200 * time.Millisecond

// markAllBad inserts an entry that has already failed and is cooling down.
//
// This is the dominant real-world state: MaxFails is 1, so a single failure parks an
// entry for fail_cooldown (60s by default). The pool then has entries but nothing
// selectable -- the exact condition that used to cost 5.2s of client wait.
func markAllBad(t *testing.T, p *Pool) {
	t.Helper()
	p.mu.Lock()
	p.entries["http://1.2.3.4:1"] = &Entry{
		Proxy:      srcpkg.Proxy{Scheme: "http", Addr: "1.2.3.4:1"},
		Kind:       KindDynamic,
		State:      StateBad,
		ExpireAt:   time.Now().Add(time.Hour),
		CooldownTo: time.Now().Add(time.Hour),
		Fails:      1,
	}
	p.mu.Unlock()
}

// TestAcquireAllCoolingDownStillTriesARefill: everything is parked in cooldown, but a
// source exists that hands out *different* addresses, so one refill CAN help and must
// be attempted rather than skipped as hopeless.
//
// The address set here is disjoint from the bad entry on purpose. Re-offering the same
// cooling entry would legitimately fail, and asserting "returns fast" against that
// would be asserting the wrong behaviour.
func TestAcquireAllCoolingDownStillTriesARefill(t *testing.T) {
	fs := &fakeSource{prox: []string{"2.2.2.2:2"}}
	p := testPool(t, fs)
	markAllBad(t, p)

	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatalf("Acquire should have refilled and found a fresh IP: %v", err)
	}
	defer p.Release(l)
	if l.Proxy.Addr != "2.2.2.2:2" {
		t.Errorf("got %s, want the freshly extracted 2.2.2.2:2", l.Proxy.Addr)
	}
}

// TestAcquireAllCoolingDownNoNewAddressesReturnsFast: the refill returns the same
// cooling entry, so after one bounded attempt there is nothing left to try.
func TestAcquireAllCoolingDownNoNewAddressesReturnsFast(t *testing.T) {
	fs := &fakeSource{prox: []string{"1.2.3.4:1"}} // the same address markAllBad parks
	p := testPool(t, fs)
	markAllBad(t, p)

	start := time.Now()
	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Acquire succeeded though the only address is cooling down")
	}
	if !errors.Is(err, ErrExhausted) && !errors.Is(err, ErrDegraded) {
		t.Errorf("err = %v, want ErrExhausted or ErrDegraded", err)
	}
	if elapsed > fastFailBudget {
		t.Errorf("Acquire took %v; one bounded refill cannot rescue a cooling entry", elapsed)
	}
}

// TestAcquireEmptyPoolNoSourcesReturnsImmediately: with no extraction source the pool
// can never refill, so the wait is provably pointless.
func TestAcquireEmptyPoolNoSourcesReturnsImmediately(t *testing.T) {
	p := testPool(t) // no sources
	start := time.Now()
	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)

	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("err = %v, want ErrExhausted", err)
	}
	if elapsed > fastFailBudget {
		t.Errorf("Acquire took %v with no sources; it can never succeed", elapsed)
	}
}

// TestAcquireEmptyPoolNonDegradedStillReportsExhausted: the sentinel must be
// ErrExhausted, not ErrDegraded, when extraction has not actually been failing.
// The entry layer turns these into different client messages.
func TestAcquireEmptyPoolNonDegradedStillReportsExhausted(t *testing.T) {
	p := testPool(t)
	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("err = %v, want ErrExhausted", err)
	}
	if errors.Is(err, ErrDegraded) {
		t.Error("an empty pool with a healthy source was reported as degraded")
	}
}

// TestAcquireDegradedReturnsImmediatelyAndReportsDegraded.
func TestAcquireDegradedReturnsImmediatelyAndReportsDegraded(t *testing.T) {
	fs := &fakeSource{prox: []string{"1.1.1.1:1"}}
	p := testPool(t, fs)
	p.mu.Lock()
	p.degraded = true
	p.mu.Unlock()

	start := time.Now()
	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)

	if !errors.Is(err, ErrDegraded) {
		t.Fatalf("err = %v, want ErrDegraded", err)
	}
	if elapsed > fastFailBudget {
		t.Errorf("Acquire took %v while degraded; waiting cannot help", elapsed)
	}
}

// TestAcquireFailsFastInFixedOnlyWithEmptyFixedPool is the mode-awareness
// regression.
//
// usableLocked ignores the pool mode. In fixed_only with an empty fixed pool and a
// full dynamic pool it reports a healthy count, so the old Acquire concluded "there
// is stock, keep waiting" and slept for the entire acquire_timeout before failing.
// selectableLocked applies the mode filter, which is what makes the failure fast.
func TestAcquireFailsFastInFixedOnlyWithEmptyFixedPool(t *testing.T) {
	fs := &fakeSource{prox: []string{"1.1.1.1:1"}}
	p := testPool(t, fs)
	// Populate the dynamic half only.
	p.mu.Lock()
	p.entries["http://9.9.9.9:9"] = &Entry{
		Proxy:    srcpkg.Proxy{Scheme: "http", Addr: "9.9.9.9:9"},
		Kind:     KindDynamic,
		State:    StateFresh,
		ExpireAt: time.Now().Add(time.Hour),
	}
	p.mu.Unlock()
	p.SetMode("fixed_only")

	// Precondition: the mode-blind count is non-zero, which is precisely why the
	// old code waited.
	p.mu.Lock()
	blind := p.usableLocked()
	aware := p.selectableLocked()
	p.mu.Unlock()
	if blind == 0 {
		t.Fatal("test setup is wrong: usableLocked should be non-zero here")
	}
	if aware != 0 {
		t.Fatalf("selectableLocked = %d in fixed_only with no fixed entries, want 0", aware)
	}

	start := time.Now()
	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Acquire handed out a dynamic lease in fixed_only")
	}
	if elapsed > fastFailBudget {
		t.Errorf("Acquire took %v; the pool has nothing selectable in this mode", elapsed)
	}
}

// TestSelectableLockedMatchesPickLockedForEveryMode keeps the prediction honest.
//
// selectableLocked exists to predict what pickLocked will do. If the two ever
// disagree, Acquire either gives up on a pool that has stock (bad) or waits on one
// that has none (the original bug).
func TestSelectableLockedMatchesPickLockedForEveryMode(t *testing.T) {
	cases := []struct {
		mode       string
		fixed, dyn int
		wantSelect bool
	}{
		{"fixed_only", 0, 3, false},
		{"fixed_only", 2, 0, true},
		{"dynamic_only", 3, 0, false},
		{"dynamic_only", 0, 2, true},
		{"fixed_first", 0, 3, true},
		{"fixed_first", 2, 0, true},
		{"dynamic_first", 0, 3, true},
		{"dynamic_first", 2, 0, true},
		{"fixed_first", 0, 0, false},
	}
	for _, tc := range cases {
		p := testPool(t)
		p.mu.Lock()
		for i := 0; i < tc.fixed; i++ {
			addr := "10.0.1." + string(rune('1'+i)) + ":1"
			p.entries["http://"+addr] = &Entry{
				Proxy: srcpkg.Proxy{Scheme: "http", Addr: addr}, Kind: KindFixed, State: StateFresh,
			}
		}
		for i := 0; i < tc.dyn; i++ {
			addr := "10.0.2." + string(rune('1'+i)) + ":1"
			p.entries["http://"+addr] = &Entry{
				Proxy: srcpkg.Proxy{Scheme: "http", Addr: addr}, Kind: KindDynamic,
				State: StateFresh, ExpireAt: time.Now().Add(time.Hour),
			}
		}
		p.mode = tc.mode
		sel := p.selectableLocked()
		_, picked := p.pickLocked(AcquireOpts{})
		p.mu.Unlock()

		if (sel > 0) != tc.wantSelect {
			t.Errorf("mode=%s fixed=%d dyn=%d: selectableLocked=%d, want selectable=%v",
				tc.mode, tc.fixed, tc.dyn, sel, tc.wantSelect)
		}
		if (sel > 0) != picked {
			t.Errorf("mode=%s fixed=%d dyn=%d: selectableLocked=%d but pickLocked found=%v",
				tc.mode, tc.fixed, tc.dyn, sel, picked)
		}
	}
}

// TestAcquireEmptyPoolWithSourceRefillsAtMostOnce: a source exists, so one refill is
// attempted -- and only one. Without the flag, Acquire could refill, fail, refill
// again, and recreate the unbounded wait.
func TestAcquireEmptyPoolWithSourceRefillsAtMostOnce(t *testing.T) {
	var calls atomic.Int64
	fs := &countingSource{calls: &calls}
	p := testPool(t)

	// Swap in a source whose Fetch always fails, so the refill cannot help.
	p.SetSources([]srcpkg.Source{fs})

	start := time.Now()
	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Acquire succeeded with a permanently failing source")
	}
	if elapsed > fastFailBudget {
		t.Errorf("Acquire took %v; one bounded refill attempt must be enough", elapsed)
	}
	if n := calls.Load(); n > 1 {
		t.Errorf("Fetch was called %d times by a single Acquire; the refill must be bounded", n)
	}
}

// TestAcquireEmptyPoolWaitsForInFlightRefill: when a refill is already running, piling
// on a second provider call is waste; wait for the first.
func TestAcquireEmptyPoolWaitsForInFlightRefill(t *testing.T) {
	p := testPool(t)
	fs := &countingSource{calls: new(atomic.Int64)}
	p.SetSources([]srcpkg.Source{fs})

	p.mu.Lock()
	p.fetching = true // simulate a refill in progress
	p.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	}()

	// Release the "in flight" flag and provide stock; Acquire must notice via the
	// notify channel rather than by polling its own refill.
	time.Sleep(50 * time.Millisecond)
	p.mu.Lock()
	p.fetching = false
	p.entries["http://7.7.7.7:7"] = &Entry{
		Proxy:    srcpkg.Proxy{Scheme: "http", Addr: "7.7.7.7:7"},
		Kind:     KindDynamic,
		State:    StateFresh,
		ExpireAt: time.Now().Add(time.Hour),
	}
	p.signalLocked()
	p.mu.Unlock()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Acquire did not observe the refill completing")
	}
	if n := fs.calls.Load(); n != 0 {
		t.Errorf("Acquire started %d provider calls while one was already in flight", n)
	}
}

// countingSource fails every fetch and counts how often it was called.
type countingSource struct{ calls *atomic.Int64 }

func (c *countingSource) Name() string   { return "counting" }
func (c *countingSource) Scheme() string { return "http" }
func (c *countingSource) Fetch(context.Context, int) ([]srcpkg.Proxy, error) {
	c.calls.Add(1)
	return nil, errors.New("供应商接口 500")
}

// TestAcquireRespectsCallerContext: a cancelled caller must not be held for the
// internal budget.
func TestAcquireRespectsCallerContext(t *testing.T) {
	p := testPool(t)
	markAllBad(t, p)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
	if err == nil {
		t.Fatal("Acquire succeeded with a cancelled context")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Errorf("Acquire ignored the caller's context for %v", elapsed)
	}
}

// slowSource sits in Fetch until the context expires, modelling a provider that
// answers slowly rather than refusing.
//
// Distinct from countingSource, which fails instantly. This is the case that makes
// the refill budget observable: with an instant failure the bounded wait and the
// unbounded one both return quickly, so a test against it cannot tell them apart.
type slowSource struct{ calls atomic.Int64 }

func (s *slowSource) Name() string   { return "slow" }
func (s *slowSource) Scheme() string { return "http" }
func (s *slowSource) Fetch(ctx context.Context, _ int) ([]srcpkg.Proxy, error) {
	s.calls.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestAcquireEmptyPoolBoundsTheRefillWait is the regression for the synchronous
// refill budget.
//
// A hanging extraction API must not hold the client for acquire_timeout. The budget is
// 400ms; the assertion allows generous headroom but stays far below 1.5s (the new
// acquire_timeout) and far below the old 5s.
func TestAcquireEmptyPoolBoundsTheRefillWait(t *testing.T) {
	slow := &slowSource{}
	p := testPool(t)
	p.SetSources([]srcpkg.Source{slow})

	start := time.Now()
	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Acquire succeeded against a hanging source")
	}
	if elapsed > fastFailBudget {
		t.Errorf("Acquire held the client for %v; a hanging provider must not exceed the refill budget", elapsed)
	}
	if n := slow.calls.Load(); n != 1 {
		t.Errorf("Fetch called %d times, want exactly 1", n)
	}
}

// TestAcquireDoesNotWaitOutMinIntervalOnAnEmptyPool is the regression for a
// contradiction between two fixes.
//
// Refill deliberately bypasses min_interval when the pool is empty (that refill is the
// self-healing path). But Acquire's verdict still consulted min_interval and decided
// "wait for the window to open", re-imposing the throttle Refill had just stopped
// applying. Measured: an empty pool with a failing source answered in 1.04s instead of
// 0s, because Acquire sat out the remaining pacing window before even trying.
func TestAcquireDoesNotWaitOutMinIntervalOnAnEmptyPool(t *testing.T) {
	fs := &fakeSource{prox: []string{"1.1.1.1:1"}}
	p := testPool(t, fs)
	// A recent fetch: the pacing window is fully open in the future.
	p.mu.Lock()
	p.lastFetch = time.Now()
	cfg := p.cfg
	cfg.Refill.MinInterval = config.Duration{Duration: 30 * time.Second}
	p.cfg = cfg
	p.mu.Unlock()

	start := time.Now()
	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Acquire should have refilled immediately despite min_interval: %v", err)
	}
	defer p.Release(l)
	if elapsed > 600*time.Millisecond {
		t.Errorf("Acquire took %v; an empty pool must not wait out min_interval", elapsed)
	}
}

// TestFixedOnlyNeverCallsTheProvider is both a cost guard and a correctness rule.
//
// fixed_only exists to spend nothing on dynamic IPs. The background refill used
// selectableLocked (mode-aware) against the low watermark, so an empty FIXED pool --
// the normal state right after switching to this mode -- looked like "the pool needs a
// top-up" and the loop called the billed extraction API forever. Measured: five
// Fetches for a pool that could not select a single one of the results.
func TestFixedOnlyNeverCallsTheProvider(t *testing.T) {
	src := &fakeSource{prox: []string{"1.1.1.1:1"}}
	p := testPool(t, src)
	p.SetMode(config.PoolModeFixedOnly)

	if p.shouldRefill() {
		t.Error("fixed_only wants to refill; every extracted IP would be unusable and billed")
	}
}

// TestFullPoolDoesNotRefill is the general case the check above specialises: with
// stock at or above the watermark there is nothing to top up.
func TestFullPoolDoesNotRefill(t *testing.T) {
	src := &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2", "3.3.3.3:3", "4.4.4.4:4"}}
	p := testPool(t, src)
	p.SetMode(config.PoolModeDynamicOnly)
	p.mu.Lock()
	p.cfg.Refill.LowWatermark = 2
	p.lastFetch = time.Now().Add(-time.Hour)
	p.mu.Unlock()
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("force refill: %v", err)
	}
	if p.shouldRefill() {
		t.Error("refill requested with stock above the watermark")
	}
}

// TestDegradedBacksOffInsteadOfHammering is the other half of the degraded fix.
//
// Degraded had no time limit and shouldRefill never checked it, so a failing source
// was re-queried on every 500ms tick (measured 2 req/s, forever). The naive fix --
// skip refills while degraded -- would have been worse: a successful refill is the
// ONLY thing that clears the flag, so the pool would never recover.
func TestDegradedBacksOffInsteadOfHammering(t *testing.T) {
	src := &fakeSource{err: errors.New("供应商 500")}
	p := testPool(t, src)
	p.SetMode(config.PoolModeDynamicOnly)
	p.mu.Lock()
	p.cfg.Refill.MaxConsecutiveFailures = 1
	p.cfg.Refill.DegradedBackoff = config.Duration{Duration: time.Hour}
	p.cfg.Refill.DegradedMaxBackoff = config.Duration{Duration: time.Hour}
	p.mu.Unlock()

	// One failed refill takes the pool degraded and arms the backoff.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_ = p.Refill(ctx)
	cancel()

	p.mu.Lock()
	degraded := p.degraded
	backoff := p.refillBackoff
	p.mu.Unlock()
	if !degraded {
		t.Fatal("a failed refill past max_consecutive_failures did not degrade the pool")
	}
	if backoff.IsZero() || time.Now().After(backoff) {
		t.Fatalf("no future backoff after degrading (got %v)", backoff)
	}

	if p.shouldRefill() {
		t.Error("shouldRefill wants to retry immediately; the backoff is ignored")
	}

	// And the backoff must not be permanent: recovery has to remain reachable.
	p.mu.Lock()
	p.refillBackoff = time.Now().Add(-time.Second)
	p.mu.Unlock()
	if !p.shouldRefill() {
		t.Error("shouldRefill is still suppressed after the backoff expired: " +
			"degraded would be permanent, since only a refill can clear it")
	}
}

// TestBackoffGrowsAndIsCapped.
func TestBackoffGrowsAndIsCapped(t *testing.T) {
	p := testPool(t, &fakeSource{err: errors.New("供应商 500")})
	p.SetMode(config.PoolModeDynamicOnly)
	base := 100 * time.Millisecond
	capD := 400 * time.Millisecond
	p.mu.Lock()
	p.cfg.Refill.MaxConsecutiveFailures = 1
	p.cfg.Refill.DegradedBackoff = config.Duration{Duration: base}
	p.cfg.Refill.DegradedMaxBackoff = config.Duration{Duration: capD}
	p.mu.Unlock()

	var last time.Duration
	for n := 2; n <= 8; n++ {
		p.mu.Lock()
		p.consecErr = n
		p.degraded = true
		p.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = p.Refill(ctx)
		cancel()
		p.mu.Lock()
		wait := time.Until(p.refillBackoff)
		p.mu.Unlock()
		if wait > capD+50*time.Millisecond {
			t.Fatalf("attempt %d backed off %v, above the cap %v", n, wait, capD)
		}
		last = wait
	}
	if last <= 0 {
		t.Errorf("final backoff = %v, want a positive wait", last)
	}
}

// TestSnapshotCarriesRefillStatus is the panel regression: the banner is driven by
// /api/overview, whose pool block came from Snapshot. Snapshot had no refill field at
// all, so the banner could render its title but never the reason -- exactly when the
// operator needed the reason.
func TestSnapshotCarriesRefillStatus(t *testing.T) {
	p := testPool(t)
	p.SetMode(config.PoolModeDynamicOnly)

	// Snapshot must serialise the block; checking the struct field is enough because
	// the JSON tag is on it.
	snap := p.Snapshot()
	if snap.Availability != "empty" {
		t.Fatalf("availability = %q, want empty", snap.Availability)
	}
	if snap.Refill.Empty != true {
		t.Errorf("Refill.Empty = %v, want true on an empty pool", snap.Refill.Empty)
	}
	if snap.Refill.SkipReason != "no_sources" {
		t.Errorf("Refill.SkipReason = %q, want no_sources", snap.Refill.SkipReason)
	}
	if snap.Refill.LowWatermark == 0 {
		t.Error("Refill.LowWatermark is zero; the banner would show a bogus threshold")
	}
}

// TestFixedOnlyReportsWhyItIsNotRefilling.
//
// Refills never run in fixed_only, so there is no in-flight status -- but leaving
// SkipReason empty means the panel's banner shows a title with no reason, on an empty
// pool, in the one mode where the operator's next action is "import a fixed proxy".
func TestFixedOnlyReportsWhyItIsNotRefilling(t *testing.T) {
	p := testPool(t, &fakeSource{prox: []string{"1.1.1.1:1"}})
	p.SetMode(config.PoolModeFixedOnly)

	st := p.RefillStatus()
	if st.SkipReason != "fixed_only" {
		t.Errorf("SkipReason = %q, want fixed_only", st.SkipReason)
	}
	// And the same value must reach the panel through Snapshot.
	if got := p.Snapshot().Refill.SkipReason; got != "fixed_only" {
		t.Errorf("Snapshot().Refill.SkipReason = %q, want fixed_only", got)
	}
}

// TestFixedOnlyGenerationRotationDoesNotPay.
//
// shouldRefill is not the only path that calls Refill: generationTick rotates batches
// on its own schedule. fixed_only made the loop stop paying but left the generator, so
// each rotation still bought a batch of IPs the mode can never select. Measured: one
// billed Fetch per rotation.
func TestFixedOnlyGenerationRotationDoesNotPay(t *testing.T) {
	src := &fakeSource{prox: []string{"1.1.1.1:1"}}
	p := testPool(t, src)
	p.SetMode(config.PoolModeFixedOnly)
	p.Start()
	t.Cleanup(p.Stop)

	p.mu.Lock()
	p.gen = 1
	p.genExpire = time.Now().Add(-time.Second)
	p.mu.Unlock()

	p.generationTick()
	// generationTick refills in a goroutine-free path but still asynchronously in the
	// loop's terms; give it a moment to have called the source.
	time.Sleep(150 * time.Millisecond)

	if src.calls > 0 {
		t.Errorf("fixed_only generation rotation made %d billed extraction calls", src.calls)
	}
}

// TestCheckerVerdictClearsDataPathCooldown.
//
// Two independent subsystems judge a fixed proxy: the data path (Report, one failure is
// enough at health.max_fails=1) and the checker (a real protocol probe). They used to
// contradict each other -- the panel showed "ok, 120ms" while the pool kept the entry
// disabled until the cooldown expired, and nothing on the checker's side could change
// it.
func TestCheckerVerdictClearsDataPathCooldown(t *testing.T) {
	p := testPool(t)
	// Drive the fixed entry to StateBad through its own threshold, not the dynamic
	// one: fixed entries tolerate more failures on purpose.
	p.mu.Lock()
	p.cfg.Health.FixedMaxFails = 1
	p.mu.Unlock()
	p.SetFixed([]FixedProxy{{Scheme: "http", Addr: "5.5.5.5:5"}})

	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	key := l.entryKey
	p.Report(l, time.Second, errors.New("dead"))
	p.Release(l)

	p.mu.Lock()
	if e := p.entries[key]; e.State != StateBad {
		p.mu.Unlock()
		t.Fatalf("state after a reported failure = %s, want bad", e.State)
	}
	p.mu.Unlock()

	// The checker verified it with a protocol probe.
	//
	// HealthyAt is required, not decorative: without a timestamp the pool cannot tell
	// this verdict from a stale "ok" database row, and SetFixed runs on every flush.
	// Passing a current time is what a real checker does.
	p.SetFixed([]FixedProxy{{
		Scheme: "http", Addr: "5.5.5.5:5",
		Healthy: true, HealthyAt: time.Now().Unix(),
	}})

	p.mu.Lock()
	e := p.entries[key]
	bad := e.State == StateBad && time.Now().Before(e.CooldownTo)
	fails := e.Fails
	p.mu.Unlock()

	if bad {
		t.Error("a checker-verified proxy is still disabled by the data path")
	}
	if fails != 0 {
		t.Errorf("fails = %d after a healthy verdict, want 0", fails)
	}
}

// TestDisabledBeatsCheckerVerdict: an operator's explicit "off" is not overridden by a
// successful probe.
func TestDisabledBeatsCheckerVerdict(t *testing.T) {
	p := testPool(t)
	p.SetFixed([]FixedProxy{{Scheme: "http", Addr: "6.6.6.6:6"}})
	p.mu.Lock()
	key := fixedKey("http", "6.6.6.6:6")
	p.mu.Unlock()

	p.SetFixed([]FixedProxy{{Scheme: "http", Addr: "6.6.6.6:6", Disabled: true, Healthy: true}})

	p.mu.Lock()
	e := p.entries[key]
	state := e.State
	p.mu.Unlock()
	if state != StateBad {
		t.Errorf("state = %s, want bad: a disabled entry must stay out of selection "+
			"even if a probe succeeded", state)
	}
}

// TestFixedEntriesUseTheirOwnFailureThreshold.
//
// health.max_fails=1 is right for dynamic IPs: a short-lived proxy that fails once is
// dead, and replacing it costs a billed lease. Applying the same rule to a fixed proxy
// disabled the operator's own server after a single refused connection -- one bad
// target, and a perfectly good upstream disappeared for a minute.
func TestFixedEntriesUseTheirOwnFailureThreshold(t *testing.T) {
	p := testPool(t)
	p.mu.Lock()
	p.cfg.Health.MaxFails = 1
	p.cfg.Health.FixedMaxFails = 3
	p.cfg.Health.FixedFailCooldown = config.Duration{Duration: 30 * time.Second}
	p.mu.Unlock()

	p.SetFixed([]FixedProxy{{Scheme: "http", Addr: "8.8.8.8:8"}})
	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	key := l.entryKey

	// First failure: a fixed entry must survive it.
	p.Report(l, time.Second, errors.New("refused"))
	p.mu.Lock()
	e := p.entries[key]
	state, fails := e.State, e.Fails
	p.mu.Unlock()
	if state == StateBad {
		t.Errorf("a fixed proxy was disabled after %d failure(s); fixed_max_fails is 3", fails)
	}

	// Third failure: now it may retire.
	for i := 0; i < 2; i++ {
		p.Report(l, time.Second, errors.New("refused"))
	}
	p.mu.Lock()
	state, fails = p.entries[key].State, p.entries[key].Fails
	p.mu.Unlock()
	if state != StateBad {
		t.Errorf("state = %s after %d failures, want bad (fixed_max_fails=3)", state, fails)
	}
	p.Release(l)
}

// TestDynamicEntryStillRetiresOnFirstFailure: the dynamic threshold must not move.
func TestDynamicEntryStillRetiresOnFirstFailure(t *testing.T) {
	p := testPool(t, &fakeSource{prox: []string{"3.3.3.3:3"}})
	p.mu.Lock()
	p.cfg.Health.MaxFails = 1
	p.cfg.Health.FixedMaxFails = 5
	p.mu.Unlock()
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer p.Release(l)
	key := l.entryKey
	p.Report(l, time.Second, errors.New("dead"))

	p.mu.Lock()
	state := p.entries[key].State
	p.mu.Unlock()
	if state != StateBad {
		t.Errorf("dynamic entry state = %s after one failure, want bad", state)
	}
}

// TestContentionReportsQueuedCallers.
//
// The panel could show "3 entries" but not "40 clients waiting on them", so a pool that
// was merely slow and a pool that was saturated looked identical from outside. This is
// observability only -- nothing throttles on it -- so the test just pins that the
// counters reflect reality while callers are actually blocked.
func TestContentionReportsQueuedCallers(t *testing.T) {
	// The pool must be in a state where waiting is actually the chosen behaviour.
	// With no sources it fails fast (that is the fast-fail fix), so no caller ever
	// queues and the counter would stay at 0 for the wrong reason. A source whose
	// Fetch blocks produces the real shape: one caller running the synchronous
	// refill, the rest waiting on it.
	src := &blockingSource{release: make(chan struct{})}
	p := testPool(t, src)
	p.SetMode(config.PoolModeDynamicOnly)
	p.mu.Lock()
	p.cfg.AcquireTimeout = config.Duration{Duration: 600 * time.Millisecond}
	p.mu.Unlock()

	if got := p.Snapshot().Contention.Waiting; got != 0 {
		t.Fatalf("idle pool reports %d waiters, want 0", got)
	}

	const n = 5
	var wg sync.WaitGroup
	started := make(chan struct{}, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			started <- struct{}{}
			_, _ = p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
		}()
	}
	// Wait for all of them to be inside Acquire, then sample.
	for i := 0; i < n; i++ {
		<-started
	}
	// Let the first caller enter the blocking Fetch.
	time.Sleep(50 * time.Millisecond)
	deadline := time.Now().Add(300 * time.Millisecond)
	var seen int
	for time.Now().Before(deadline) {
		if seen = p.Snapshot().Contention.Waiting; seen > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(src.release)
	wg.Wait()

	if seen == 0 {
		t.Error("no waiters were ever reported while 5 callers were queued")
	}
	if seen > n {
		t.Errorf("waiting = %d, more than the %d callers that exist", seen, n)
	}
	// And it must return to zero once they give up.
	deadline = time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if p.Snapshot().Contention.Waiting == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("waiting = %d after every caller returned, want 0",
		p.Snapshot().Contention.Waiting)
}

// TestContentionLeasesInUseTracksGrants.
func TestContentionLeasesInUseTracksGrants(t *testing.T) {
	p := testPool(t, &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2"}})
	p.SetMode(config.PoolModeDynamicOnly)
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if got := p.Snapshot().Contention.LeasesInUse; got == 0 {
		t.Error("leases_in_use = 0 while a lease is granted")
	}
	p.Release(l)
	// Release is ref-counted and may keep the row until fully unused; only assert it
	// does not grow.
	if got := p.Snapshot().Contention.LeasesInUse; got > 1 {
		t.Errorf("leases_in_use = %d after release", got)
	}
}

// blockingSource parks inside Fetch until released, so other callers observe
// p.fetching == true and queue instead of failing fast.
type blockingSource struct {
	release chan struct{}
}

func (b *blockingSource) Name() string   { return "blocking" }
func (b *blockingSource) Scheme() string { return "http" }

func (b *blockingSource) Fetch(ctx context.Context, n int) ([]srcpkg.Proxy, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return nil, errors.New("release")
}

// TestLeaseCapBlocksAcquireWhenReached.
//
// The panel could always DISPLAY max_leases_per_hour, but until the settings API exposed
// it the only way to change it was to edit the database. A cap that is displayed but
// unsettable is worse than no cap: it looks enforced. This pins the enforcement, so the
// newly-reachable setting is known to actually bite.
func TestLeaseCapBlocksAcquireWhenReached(t *testing.T) {
	p := testPool(t, &fakeSource{prox: []string{"1.1.1.1:1", "2.2.2.2:2", "3.3.3.3:3"}})
	p.SetMode(config.PoolModeDynamicOnly)
	p.SetCost(config.Cost{MaxLeasesPerHour: 2})
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}

	// Two leases fit under the cap of 2.
	var leases []*Lease
	for i := 0; i < 2; i++ {
		l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c", Distinct: true})
		if err != nil {
			t.Fatalf("acquire %d within the cap: %v", i, err)
		}
		leases = append(leases, l)
	}
	for _, l := range leases {
		p.Release(l)
	}

	// The third must be refused by the cap even though entries are available.
	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c", Distinct: true})
	if err == nil {
		t.Fatal("acquire succeeded past max_leases_per_hour")
	}
	if !errors.Is(err, ErrCostCap) {
		t.Errorf("err = %v, want ErrCostCap", err)
	}
}
