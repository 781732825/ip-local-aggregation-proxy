package pool

import (
	"context"
	"errors"
	"testing"
	"time"

	srcpkg "ipproxy/internal/source"
)

// TestRefillNotSkippedWhenPoolEmpty is the B1 regression.
//
// The background loop used to skip its refill whenever the generation was about to
// expire, on the grounds that any IP fetched then would die within seconds. That
// reasoning only holds when there IS stock to waste; on an empty pool the skip
// delayed recovery by up to two seconds while there was nothing to protect.
func TestRefillNotSkippedWhenPoolEmpty(t *testing.T) {
	fs := &countingSource{}
	p := testPool(t)
	p.SetSources([]srcpkg.Source{fs})

	// Generation about to expire, pool empty.
	p.mu.Lock()
	p.gen = 1
	p.genExpire = time.Now().Add(100 * time.Millisecond)
	p.mu.Unlock()

	if !p.generationExpiringSoonLocked(2 * time.Second) {
		t.Fatal("setup: the generation should be expiring soon")
	}

	// Exercise the loop's own decision function. Reproducing the expression here
	// would let a mutant that restores the skip pass, which is exactly what
	// happened on the first attempt at this test.
	if !p.shouldRefill() {
		t.Fatal("the loop would skip refilling an empty pool whose generation is expiring")
	}
}

// TestRefillStillSkippedWhenPoolHasStock: the original optimisation must survive for
// the case it was written for.
func TestRefillStillSkippedWhenPoolHasStock(t *testing.T) {
	p := testPool(t)
	p.mu.Lock()
	p.gen = 1
	p.genExpire = time.Now().Add(100 * time.Millisecond)
	p.entries["http://5.5.5.5:5"] = &Entry{
		Proxy:    srcpkg.Proxy{Scheme: "http", Addr: "5.5.5.5:5"},
		Kind:     KindDynamic,
		State:    StateFresh,
		ExpireAt: time.Now().Add(100 * time.Millisecond),
	}
	p.mu.Unlock()

	if p.shouldRefill() {
		t.Fatal("the near-expiry skip no longer applies to a pool that still has stock")
	}
}

// TestRefillBypassesMinIntervalWhenEmpty is the B2 regression: the pacing window is a
// top-up throttle, not a self-healing brake.
func TestRefillBypassesMinIntervalWhenEmpty(t *testing.T) {
	fs := &fakeSource{prox: []string{"3.3.3.3:3"}}
	p := testPool(t, fs)
	// Push the pacing window far into the future.
	p.mu.Lock()
	p.lastFetch = time.Now().Add(time.Hour)
	p.mu.Unlock()

	if err := p.Refill(context.Background()); err != nil {
		t.Fatalf("an empty pool was throttled by min_interval: %v", err)
	}
	if _, ok := p.entries["http://3.3.3.3:3"]; !ok {
		t.Error("the refill did not add the proxy")
	}
}

// TestRefillHonoursMinIntervalWhenStockExists keeps the throttle for the case it is
// meant to bound.
func TestRefillHonoursMinIntervalWhenStockExists(t *testing.T) {
	fs := &fakeSource{prox: []string{"4.4.4.4:4"}}
	p := testPool(t, fs)
	p.mu.Lock()
	p.entries["http://6.6.6.6:6"] = &Entry{
		Proxy:    srcpkg.Proxy{Scheme: "http", Addr: "6.6.6.6:6"},
		Kind:     KindDynamic,
		State:    StateFresh,
		ExpireAt: time.Now().Add(time.Hour),
	}
	p.lastFetch = time.Now().Add(time.Hour)
	p.mu.Unlock()

	if err := p.Refill(context.Background()); !errors.Is(err, ErrRefillThrottled) {
		t.Fatalf("err = %v, want ErrRefillThrottled while stock exists", err)
	}
}

// TestRefillConcurrencyGateSurvives: bypassing min_interval on an empty pool must not
// also bypass the in-flight gate, or a burst of requests would fan out into a burst of
// provider calls.
func TestRefillConcurrencyGateSurvives(t *testing.T) {
	fs := &fakeSource{prox: []string{"8.8.8.8:8"}}
	p := testPool(t, fs)
	p.mu.Lock()
	p.fetching = true
	p.mu.Unlock()

	if err := p.Refill(context.Background()); !errors.Is(err, ErrRefillThrottled) {
		t.Fatalf("err = %v, want throttled while another refill is in flight", err)
	}
}

// TestRefillStatusSkipReasons pins every branch, because the whole value of this
// struct is that the reason shown to the operator is the real one.
func TestRefillStatusSkipReasons(t *testing.T) {
	t.Run("no_sources", func(t *testing.T) {
		p := testPool(t)
		if got := p.RefillStatus().SkipReason; got != "no_sources" {
			t.Errorf("SkipReason = %q, want no_sources", got)
		}
	})
	t.Run("degraded", func(t *testing.T) {
		p := testPool(t, &fakeSource{prox: []string{"1.1.1.1:1"}})
		p.mu.Lock()
		p.degraded = true
		p.mu.Unlock()
		if got := p.RefillStatus().SkipReason; got != "degraded" {
			t.Errorf("SkipReason = %q, want degraded", got)
		}
	})
	t.Run("fetching", func(t *testing.T) {
		p := testPool(t, &fakeSource{prox: []string{"1.1.1.1:1"}})
		p.mu.Lock()
		p.fetching = true
		p.mu.Unlock()
		if got := p.RefillStatus().SkipReason; got != "fetching" {
			t.Errorf("SkipReason = %q, want fetching", got)
		}
	})
	t.Run("min_interval", func(t *testing.T) {
		p := testPool(t, &fakeSource{prox: []string{"1.1.1.1:1"}})
		p.mu.Lock()
		// Stock present, so the pacing window applies.
		p.entries["http://6.6.6.6:6"] = &Entry{
			Proxy:    srcpkg.Proxy{Scheme: "http", Addr: "6.6.6.6:6"},
			Kind:     KindDynamic,
			State:    StateFresh,
			ExpireAt: time.Now().Add(time.Hour),
		}
		p.lastFetch = time.Now()
		p.mu.Unlock()
		st := p.RefillStatus()
		if st.SkipReason != "min_interval" {
			t.Errorf("SkipReason = %q, want min_interval", st.SkipReason)
		}
		if st.NextAllowedInMS <= 0 {
			t.Errorf("NextAllowedInMS = %d, want > 0", st.NextAllowedInMS)
		}
	})
	t.Run("empty pool never reports min_interval", func(t *testing.T) {
		// The bypass means min_interval is not the reason; saying so would be a lie
		// exactly when the operator is investigating an empty pool.
		p := testPool(t, &fakeSource{prox: []string{"1.1.1.1:1"}})
		p.mu.Lock()
		p.lastFetch = time.Now()
		p.mu.Unlock()
		st := p.RefillStatus()
		if st.SkipReason == "min_interval" {
			t.Errorf("an empty pool reported min_interval as the reason: %+v", st)
		}
		if !st.Empty {
			t.Errorf("Empty = false on an empty pool: %+v", st)
		}
	})
	t.Run("nothing wrong reports empty reason", func(t *testing.T) {
		p := testPool(t, &fakeSource{prox: []string{"1.1.1.1:1"}})
		p.mu.Lock()
		p.entries["http://6.6.6.6:6"] = &Entry{
			Proxy:    srcpkg.Proxy{Scheme: "http", Addr: "6.6.6.6:6"},
			Kind:     KindDynamic,
			State:    StateFresh,
			ExpireAt: time.Now().Add(time.Hour),
		}
		p.lastFetch = time.Now().Add(-time.Hour)
		p.mu.Unlock()
		p.mu.Lock()
		p.genExpire = time.Now().Add(time.Hour)
		p.mu.Unlock()
		if st := p.RefillStatus(); st.SkipReason != "" {
			t.Errorf("SkipReason = %q, want empty when the pool is healthy", st.SkipReason)
		}
	})
}

// TestRefillStatusUsableIsModeAware: the number the panel shows must be the number a
// request could actually get, not the mode-blind count.
func TestRefillStatusUsableIsModeAware(t *testing.T) {
	p := testPool(t)
	p.mu.Lock()
	p.entries["http://9.9.9.9:9"] = &Entry{
		Proxy:    srcpkg.Proxy{Scheme: "http", Addr: "9.9.9.9:9"},
		Kind:     KindDynamic,
		State:    StateFresh,
		ExpireAt: time.Now().Add(time.Hour),
	}
	p.mu.Unlock()
	p.SetMode("fixed_only")

	st := p.RefillStatus()
	if st.Usable != 0 {
		t.Errorf("Usable = %d in fixed_only with no fixed entries, want 0", st.Usable)
	}
	if !st.Empty {
		t.Error("Empty = false, but nothing is selectable in this mode")
	}
}

// TestSnapshotAvailability pins the four values the panel banner switches on.
func TestSnapshotAvailability(t *testing.T) {
	newWith := func(kind Kind, state State, n int) *Pool {
		p := testPool(t)
		p.mu.Lock()
		for i := 0; i < n; i++ {
			addr := "10.1.1." + string(rune('1'+i)) + ":1"
			e := &Entry{Proxy: srcpkg.Proxy{Scheme: "http", Addr: addr}, Kind: kind, State: state}
			if kind != KindFixed {
				e.ExpireAt = time.Now().Add(time.Hour)
			}
			p.entries["http://"+addr] = e
		}
		p.mu.Unlock()
		return p
	}

	t.Run("empty", func(t *testing.T) {
		if got := newWith(KindDynamic, StateFresh, 0).Snapshot().Availability; got != "empty" {
			t.Errorf("Availability = %q, want empty", got)
		}
	})
	t.Run("low", func(t *testing.T) {
		// testPool lowers the watermark to 1, so it must be raised explicitly here;
		// relying on the production default of 8 would make this subtest depend on
		// a helper it does not control.
		p := newWith(KindDynamic, StateFresh, 2)
		cfg := p.cfg
		cfg.Refill.LowWatermark = 8
		p.Configure(cfg)
		if got := p.Snapshot().Availability; got != "low" {
			t.Errorf("Availability = %q, want low (2 selectable, watermark 8)", got)
		}
	})
	t.Run("ok", func(t *testing.T) {
		p := newWith(KindDynamic, StateFresh, 20)
		cfg := p.cfg
		cfg.Refill.LowWatermark = 8
		p.Configure(cfg)
		if got := p.Snapshot().Availability; got != "ok" {
			t.Errorf("Availability = %q, want ok (20 selectable, watermark 8)", got)
		}
	})
	t.Run("degraded wins over counts", func(t *testing.T) {
		p := newWith(KindDynamic, StateFresh, 20)
		p.mu.Lock()
		p.degraded = true
		p.mu.Unlock()
		if got := p.Snapshot().Availability; got != "degraded" {
			t.Errorf("Availability = %q, want degraded", got)
		}
	})
	t.Run("all cooling counts as empty", func(t *testing.T) {
		p := testPool(t)
		p.mu.Lock()
		p.entries["http://1.1.1.1:1"] = &Entry{
			Proxy:      srcpkg.Proxy{Scheme: "http", Addr: "1.1.1.1:1"},
			Kind:       KindDynamic,
			State:      StateBad,
			ExpireAt:   time.Now().Add(time.Hour),
			CooldownTo: time.Now().Add(time.Hour),
		}
		p.mu.Unlock()
		if got := p.Snapshot().Availability; got != "empty" {
			t.Errorf("Availability = %q, want empty (everything is cooling down)", got)
		}
	})
}

// TestRefillStatusIsNotStaleAfterSetSources: an operator who fixes a broken URL must
// see the reason change.
func TestRefillStatusIsNotStaleAfterSetSources(t *testing.T) {
	src := &fakeSource{prox: []string{"1.1.1.1:1"}}
	p := testPool(t)
	if got := p.RefillStatus().SkipReason; got != "no_sources" {
		t.Fatalf("setup: SkipReason = %q", got)
	}
	p.SetSources([]srcpkg.Source{src})
	if got := p.RefillStatus().SkipReason; got == "no_sources" {
		t.Error("SkipReason still says no_sources after a source was added")
	}
}
