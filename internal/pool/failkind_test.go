package pool

import (
	"context"
	"errors"
	"testing"
	"time"

	"ipproxy/internal/config"
)

// TestTransientFailureDoesNotRetireTheProxy pins the difference between "this proxy
// is broken" and "this exchange broke".
//
// Dynamic entries default to max_fails=1, so counting a transient failure is the same
// as retiring the proxy for the rest of its generation: the next request leases a
// different IP, and the operator sees a healthy proxy disappear for an origin that was
// merely slow.
func TestTransientFailureDoesNotRetireTheProxy(t *testing.T) {
	p, addr := poolWithOneFixed(t)
	l, err := p.Acquire(context.Background(), AcquireOpts{})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}

	// max_fails is 1 by default, so ONE counted failure is enough to retire it.
	p.ReportKind(l, time.Second, errors.New("origin timed out"), FailTransient)

	p.mu.Lock()
	e := p.entries["http://"+addr]
	fails := e.Fails
	state := e.State
	lastErr := e.LastError
	attempts := e.Attempts
	p.mu.Unlock()

	if fails != 0 {
		t.Errorf("a transient failure incremented Fails to %d; with max_fails=1 that "+
			"retires the proxy over something it does not control", fails)
	}
	if state == StateBad {
		t.Error("a transient failure marked the proxy bad")
	}
	if lastErr == "" {
		t.Error("the failure was not recorded at all; the operator cannot see it happened")
	}
	if attempts != 1 {
		t.Errorf("Attempts = %d, want 1: a transient failure is still an attempt", attempts)
	}
}

// TestProxyFailureStillRetires is the control: the classification must not make the
// pool ignore real failures.
func TestProxyFailureStillRetires(t *testing.T) {
	p, addr := poolWithOneFixed(t)
	l, err := p.Acquire(context.Background(), AcquireOpts{})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}

	p.ReportKind(l, time.Second, errors.New("connection refused"), FailProxy)

	p.mu.Lock()
	e := p.entries["http://"+addr]
	fails := e.Fails
	state := e.State
	p.mu.Unlock()

	if fails != 1 {
		t.Errorf("Fails = %d, want 1", fails)
	}
	if state != StateBad {
		t.Errorf("state = %q, want bad: a proxy that refuses connections must be retired", state)
	}
}

// TestReportDefaultsToProxyFault keeps the old call sites honest.
//
// Every caller that has no classification information reports a failure it saw while
// talking to that proxy, so the default has to be "count it". A default of transient
// would silently disable retirement everywhere it was not updated.
func TestReportDefaultsToProxyFault(t *testing.T) {
	p, addr := poolWithOneFixed(t)
	l, err := p.Acquire(context.Background(), AcquireOpts{})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}

	p.Report(l, time.Second, errors.New("boom"))

	p.mu.Lock()
	e := p.entries["http://"+addr]
	fails := e.Fails
	p.mu.Unlock()

	if fails != 1 {
		t.Errorf("Report() did not count the failure (Fails=%d); its default must be "+
			"FailProxy or every unclassified call site silently stops retiring proxies", fails)
	}
}

// poolWithOneFixed builds a fixed-only pool holding a single proxy, and returns it
// with that proxy's address.
func poolWithOneFixed(t *testing.T) (*Pool, string) {
	t.Helper()
	p := newGenPool(t, &genSource{})
	// max_fails=1 in both dimensions so "one counted failure retires it" is the
	// question under test rather than the configured threshold. The fixed default is 3,
	// which would make TestProxyFailureStillRetires need three reports to say anything
	// about retirement.
	p.cfg.Health.FixedMaxFails = 1
	p.cfg.Health.MaxFails = 1
	p.SetMode(config.PoolModeFixedOnly)
	const addr = "9.9.9.9:8080"
	setFixedQuick(p, FixedProxy{Addr: addr, Scheme: "http"})
	return p, addr
}
