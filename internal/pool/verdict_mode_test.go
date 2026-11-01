package pool

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestStaleCheckerVerdictDoesNotEraseFailures is the other half of BUG-3's fix.
//
// Clearing the failure counters on "Healthy" alone would be worse than the original
// bug: SetFixed runs on every settings save and every 30s file flush, so a proxy whose
// database row still says ok would have its consecutive-failure count wiped several
// times a minute. health.max_fails would then never be reached and the fixed pool
// would never retire anything.
//
// The verdict has to be *newer than the last failure* to count. This test drives the
// entry to the threshold, then pushes the same verdict again with an old timestamp and
// asserts nothing changed.
func TestStaleCheckerVerdictDoesNotEraseFailures(t *testing.T) {
	p := testPool(t)
	p.mu.Lock()
	p.cfg.Health.FixedMaxFails = 1
	p.mu.Unlock()

	// An old verdict, from before the failure.
	old := time.Now().Add(-time.Hour).Unix()
	p.SetFixed([]FixedProxy{{
		Scheme: "http", Addr: "7.7.7.7:7",
		Healthy: true, HealthyAt: old,
	}})

	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	key := l.entryKey
	p.Report(l, time.Second, errors.New("dead"))
	p.Release(l)

	p.mu.Lock()
	before := p.entries[key].Fails
	stateBefore := p.entries[key].State
	p.mu.Unlock()
	if before == 0 {
		t.Fatal("precondition: the failure was not recorded")
	}
	if stateBefore != StateBad {
		t.Fatalf("precondition: state = %s after a failure at max_fails=1, want bad", stateBefore)
	}

	// The same stale verdict arrives again on an unrelated save.
	p.SetFixed([]FixedProxy{{
		Scheme: "http", Addr: "7.7.7.7:7",
		Healthy: true, HealthyAt: old,
	}})

	p.mu.Lock()
	e := p.entries[key]
	fails := e.Fails
	stillBad := e.State == StateBad
	p.mu.Unlock()

	if fails == 0 {
		t.Error("a checker verdict older than the last failure erased the failure " +
			"count; every unrelated settings save would do the same, and " +
			"health.max_fails would never retire anything")
	}
	if !stillBad {
		t.Error("a stale verdict re-enabled a proxy that had just failed")
	}
}

// TestCheckerVerdictAfterFailureRestores is the positive half: a verdict NEWER than
// the failure does clear everything, so the two subsystems stop contradicting each
// other.
func TestCheckerVerdictAfterFailureRestores(t *testing.T) {
	p := testPool(t)
	p.mu.Lock()
	p.cfg.Health.FixedMaxFails = 1
	p.mu.Unlock()

	p.SetFixed([]FixedProxy{{Scheme: "http", Addr: "8.8.8.8:8"}})
	l, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	key := l.entryKey
	p.Report(l, time.Second, errors.New("dead"))
	p.Release(l)

	// A probe that ran after that failure.
	p.SetFixed([]FixedProxy{{
		Scheme: "http", Addr: "8.8.8.8:8",
		Healthy: true, HealthyAt: time.Now().Unix(),
	}})

	p.mu.Lock()
	e := p.entries[key]
	fails, state, lastErr := e.Fails, e.State, e.LastError
	p.mu.Unlock()

	if fails != 0 {
		t.Errorf("fails = %d after a fresh passing verdict, want 0", fails)
	}
	if state != StateFresh {
		t.Errorf("state = %s after a fresh passing verdict, want fresh", state)
	}
	if lastErr != "" {
		t.Errorf("last_error = %q still lingering after a passing verdict", lastErr)
	}
}

// TestSnapshotCarriesPoolMode is the regression test for a field the panel read and the
// server never sent.
//
// App.vue and Overview.vue both render pool.mode. The struct had no such field, so both
// showed an empty string and nothing noticed: JSON decoding into a Go struct ignores
// absent keys, and a client rendering "" looks like a client with nothing to say.
func TestSnapshotCarriesPoolMode(t *testing.T) {
	p := testPool(t)
	p.SetMode("dynamic_only")
	if got := p.Snapshot().Mode; got != "dynamic_only" {
		t.Errorf("Snapshot().Mode = %q, want dynamic_only\n"+
			"The panel's sidebar and overview both read pool.mode; when the field is "+
			"absent they render an empty status line.", got)
	}
}
