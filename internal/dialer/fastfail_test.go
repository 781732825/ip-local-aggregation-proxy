package dialer

import (
	"context"
	"errors"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// TestConnectOnEmptyPoolFailsFastAndKeepsTheSentinel is the client-path regression.
//
// Two things must hold, and the second is the subtle one:
//
//   - it must be fast, because the pool has nothing and waiting cannot change that;
//   - the error must still satisfy errors.Is(err, pool.ErrExhausted). The dialer wraps
//     failures in ErrBudget for the client-facing timeout message, and if the pool
//     error got wrapped that way the entry layer would tell the client "no upstream
//     within the budget" -- inviting a retry for a condition where the reason was
//     "the pool is empty", which the 502 body now states explicitly.
func TestConnectOnEmptyPoolFailsFastAndKeepsTheSentinel(t *testing.T) {
	d, p := testDialer(t, func() []string { return nil }, func(dc *config.Dial) {
		dc.TotalTimeout = config.Duration{Duration: 8 * time.Second}
		dc.HedgeDelay = config.Duration{Duration: 100 * time.Millisecond}
	})
	// No sources at all: the pool can never refill.
	p.SetSources(nil)

	start := time.Now()
	_, err := d.Connect(context.Background(), "c", "example.com:443", ConnectOpts{IsTLS: true})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Connect succeeded on an empty pool")
	}
	if elapsed > 1200*time.Millisecond {
		t.Errorf("Connect took %v on an empty pool; it can never succeed", elapsed)
	}
	if !errors.Is(err, pool.ErrExhausted) {
		t.Errorf("err = %v, want it to wrap pool.ErrExhausted", err)
	}
	if errors.Is(err, pool.ErrDegraded) {
		t.Error("an empty healthy pool was reported as degraded")
	}
}

// TestConnectDoesNotReportEmptyPoolAsBudget is the message-level assertion: a client
// reading "8 秒预算内没有可用的上游代理" concludes "it timed out, try again"; a client
// reading "代理池已空" concludes something different. They must not be conflated.
func TestConnectDoesNotReportEmptyPoolAsBudget(t *testing.T) {
	d, p := testDialer(t, func() []string { return nil }, nil)
	p.SetSources(nil)

	_, err := d.Connect(context.Background(), "c", "example.com:443", ConnectOpts{IsTLS: true})
	if err == nil {
		t.Fatal("expected failure")
	}
	if errors.Is(err, ErrBudget) {
		t.Errorf("empty pool wrapped into ErrBudget: %v (the entry layer would tell the client it timed out)", err)
	}
}

// TestTimedOutUpstreamsAreRetiredSoTheSecondRequestIsFast is the regression for a
// dead batch costing the full budget on every single request.
//
// A silent upstream never answers, so the attempt only ends when the budget expires.
// That path used to call Abandon, leaving the entry "fresh with zero fails" -- so the
// next request leased the same IPs and waited another full budget. Measured before the
// fix: request 2 took 8.0s and made four more upstream connections.
func TestTimedOutUpstreamsAreRetiredSoTheSecondRequestIsFast(t *testing.T) {
	hang := newFakeUpstream(t, "hang")
	// MaxAttempts must be 1 here. With two attempts the hedge fires, the second
	// Acquire is refused because the only address is excluded, and the request ends
	// early for a reason that has nothing to do with the behaviour under test --
	// which is exactly how the first version of this test stayed green with the fix
	// reverted.
	d, p := testDialer(t, func() []string { return []string{hang.addr} },
		func(dc *config.Dial) {
			dc.TotalTimeout = config.Duration{Duration: 700 * time.Millisecond}
			dc.MaxAttempts = 1
		})
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	// Keep min_interval far away so the pool cannot refill a fresh copy of the same
	// dead address and muddy the measurement.
	cfg := config.Default().Pool
	cfg.Refill.MinInterval = config.Duration{Duration: time.Hour}
	cfg.AcquireTimeout = config.Duration{Duration: time.Second}
	p.Configure(cfg)

	// Request 1: spends the budget, as it must.
	if _, err := d.Connect(context.Background(), "c1", "example.com:443", ConnectOpts{IsTLS: true}); err == nil {
		t.Fatal("expected the hanging upstream to fail")
	}

	// Request 2 must not repeat that wait.
	start := time.Now()
	_, err := d.Connect(context.Background(), "c2", "example.com:443", ConnectOpts{IsTLS: true})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected failure on request 2 as well")
	}
	if elapsed > 500*time.Millisecond {
		t.Errorf("request 2 took %v; a timed-out upstream must be retired, not retried", elapsed)
	}
	if !errors.Is(err, pool.ErrExhausted) {
		t.Errorf("err = %v, want ErrExhausted once every upstream is parked", err)
	}
}

// TestWinningRaceDoesNotRetireTheLoser guards the other side of the same decision.
//
// When one hedged attempt wins, the others are cancelled -- not failed. Counting those
// as failures would park perfectly good proxies just for being slow, which on this
// provider means most of the pool.
func TestWinningRaceDoesNotRetireTheLoser(t *testing.T) {
	slow := newFakeUpstream(t, "hang")
	fast := newFakeUpstream(t, "ok")
	d, p := testDialer(t, func() []string { return []string{slow.addr, fast.addr} },
		func(dc *config.Dial) {
			dc.TotalTimeout = config.Duration{Duration: 3 * time.Second}
			// Short hedge so both are in flight and the slow one is mid-handshake
			// when the fast one wins.
			dc.HedgeDelay = config.Duration{Duration: 50 * time.Millisecond}
			dc.MaxAttempts = 2
		})
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}

	res, err := d.Connect(context.Background(), "c", "example.com:443", ConnectOpts{IsTLS: true})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer p.Release(res.Lease)
	defer res.Conn.Close()

	// Give the losing goroutine time to observe the cancellation and report.
	time.Sleep(150 * time.Millisecond)

	// The slow-but-alive upstream must not have been parked. Its address differs from
	// the winner's, so look it up directly.
	for _, e := range p.Snapshot().Entries {
		if e.Addr == slow.addr && e.State == "bad" {
			t.Errorf("the losing hedged attempt was retired as dead (fails=%d)", e.Fails)
		}
	}
}
