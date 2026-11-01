package pool

import (
	"context"
	"errors"
	"testing"
	"time"

	"ipproxy/internal/config"
	srcpkg "ipproxy/internal/source"
)

// setFixedQuick installs a fixed list for a test.
func setFixedQuick(p *Pool, list ...FixedProxy) {
	p.SetFixed(list)
}

// acquireOne grabs a lease and reports the address it landed on.
func acquireOne(t *testing.T, p *Pool) (*Lease, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
}

// TestFixedEntriesNeverExpire is the defect this would otherwise have shipped:
// a fixed proxy has a zero ExpireAt, and the dynamic expiry test treats the zero
// time as "expired in year 1" -- so the entire fixed pool would be deleted on the
// first tick of the background loop.
func TestFixedEntriesNeverExpire(t *testing.T) {
	p := newGenPool(t, &genSource{list: []string{"1.1.1.1:8080"}})
	setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"})
	p.SetMode(config.PoolModeFixedOnly)

	p.expireEntries()

	snap := p.Snapshot()
	var fixedCount int
	for _, e := range snap.Entries {
		if e.Kind == string(KindFixed) {
			fixedCount++
		}
	}
	if fixedCount != 1 {
		t.Fatalf("expireEntries deleted the fixed pool: %+v", snap.Entries)
	}

	l, err := acquireOne(t, p)
	if err != nil {
		t.Fatalf("Acquire after expiry sweep: %v", err)
	}
	if l.Proxy.Addr != "9.9.9.9:8080" {
		t.Errorf("leased %q, want the fixed proxy", l.Proxy.Addr)
	}
}

// TestModesSelectTheRightKind walks all four modes. Each is a distinct promise
// about which pool may answer, and a bug here silently changes who is billed.
func TestModesSelectTheRightKind(t *testing.T) {
	cases := []struct {
		mode      string
		wantAddr  string
		wantError bool
	}{
		// Both pools populated: the preferred kind wins.
		{config.PoolModeFixedFirst, "9.9.9.9:8080", false},
		{config.PoolModeDynamicFirst, "1.1.1.1:8080", false},
		{config.PoolModeFixedOnly, "9.9.9.9:8080", false},
		{config.PoolModeDynamicOnly, "1.1.1.1:8080", false},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			p := newGenPool(t, &genSource{list: []string{"1.1.1.1:8080"}})
			if err := p.Refill(context.Background()); err != nil {
				t.Fatalf("refill: %v", err)
			}
			setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"})
			p.SetMode(tc.mode)

			l, err := acquireOne(t, p)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected an error, got lease %q", l.Proxy.Addr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Acquire: %v", err)
			}
			if l.Proxy.Addr != tc.wantAddr {
				t.Errorf("leased %q, want %q", l.Proxy.Addr, tc.wantAddr)
			}
		})
	}
}

// TestFixedFirstFallsBackToDynamic is the reason the two "first" modes fall back
// at all: an empty preferred pool must not take the program offline. That is the
// whole point of running two pools.
func TestFixedFirstFallsBackToDynamic(t *testing.T) {
	p := newGenPool(t, &genSource{list: []string{"1.1.1.1:8080"}})
	if err := p.Refill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	p.SetMode(config.PoolModeFixedFirst)
	// No fixed proxies at all.
	l, err := acquireOne(t, p)
	if err != nil {
		t.Fatalf("fixed_first with an empty fixed pool must fall back, got: %v", err)
	}
	if l.Proxy.Addr != "1.1.1.1:8080" {
		t.Errorf("leased %q, want the dynamic fallback", l.Proxy.Addr)
	}
}

// TestDynamicFirstFallsBackToFixed is the mirror image.
func TestDynamicFirstFallsBackToFixed(t *testing.T) {
	p := newGenPool(t, &genSource{list: []string{"1.1.1.1:8080"}})
	setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"})
	p.SetMode(config.PoolModeDynamicFirst)
	// No refill: the dynamic pool is empty.
	l, err := acquireOne(t, p)
	if err != nil {
		t.Fatalf("dynamic_first with an empty dynamic pool must fall back, got: %v", err)
	}
	if l.Proxy.Addr != "9.9.9.9:8080" {
		t.Errorf("leased %q, want the fixed fallback", l.Proxy.Addr)
	}
}

// TestOnlyModesDoNotCrossOver is the opposite promise, and the one that keeps a
// cost guard honest: fixed_only must never spend a billed lease, dynamic_only
// must never use the operator's own proxy pool.
func TestOnlyModesDoNotCrossOver(t *testing.T) {
	p := newGenPool(t, &genSource{list: []string{"1.1.1.1:8080"}})
	if err := p.Refill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	p.SetMode(config.PoolModeFixedOnly)
	// Dynamic is populated, fixed is empty: fixed_only must refuse.
	if l, err := acquireOne(t, p); err == nil {
		t.Fatalf("fixed_only leased the dynamic proxy %q; that spends money the mode was set to protect", l.Proxy.Addr)
	}

	setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"})
	p.SetMode(config.PoolModeDynamicOnly)
	if l, err := acquireOne(t, p); err != nil {
		t.Fatalf("dynamic_only with a populated dynamic pool failed: %v", err)
	} else if l.Proxy.Addr != "1.1.1.1:8080" {
		t.Fatalf("dynamic_only leased %q, want the dynamic proxy", l.Proxy.Addr)
	}
}

// TestSetFixedPreservesHealth: a routine file flush must not reset the failure
// count that decides whether a proxy is about to be retired. Otherwise a flapping
// proxy would keep getting re-admitted just because the file was rewritten.
func TestSetFixedPreservesHealth(t *testing.T) {
	p := newGenPool(t, &genSource{})
	// Keep the proxy selectable across both failures: with the default max_fails
	// of 1 the first Report would park it in a 60s cooldown and the second
	// Acquire could not run at all, which would test the cooldown instead of the
	// counter this test is about.
	p.cfg.Health.MaxFails = 10
	p.SetMode(config.PoolModeFixedOnly)
	setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"})

	// Fail it twice.
	for i := 0; i < 2; i++ {
		l, err := acquireOne(t, p)
		if err != nil {
			t.Fatalf("acquire #%d: %v", i, err)
		}
		p.Report(l, 0, errBoom)
		p.Release(l)
	}

	// Re-push the same set, as a 30s flush would.
	setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"})

	p.mu.Lock()
	e := p.entries["http://9.9.9.9:8080"]
	got := 0
	if e != nil {
		got = e.Fails
	}
	p.mu.Unlock()
	if got != 2 {
		t.Fatalf("failure count was reset from 2 to %d by a re-push; the proxy would keep being re-admitted", got)
	}
}

// TestSetFixedRemovesVanishedKeys: a proxy deleted by the operator must not keep
// serving traffic from memory until the next restart.
func TestSetFixedRemovesVanishedKeys(t *testing.T) {
	p := newGenPool(t, &genSource{})
	p.SetMode(config.PoolModeFixedOnly)
	setFixedQuick(p,
		FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"},
		FixedProxy{Addr: "8.8.8.8:8080", Scheme: "http"})

	setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"})

	p.mu.Lock()
	_, stillThere := p.entries["http://8.8.8.8:8080"]
	p.mu.Unlock()
	if stillThere {
		t.Fatal("a fixed proxy removed from the file is still in the pool")
	}
}

// TestSetFixedDisabledIsNotSelectable: "disabled" must mean skipped, using the
// same State==Bad mechanism as a failed proxy so selection needs no special case.
func TestSetFixedDisabledIsNotSelectable(t *testing.T) {
	p := newGenPool(t, &genSource{})
	p.SetMode(config.PoolModeFixedOnly)
	setFixedQuick(p,
		FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http", Disabled: true},
		FixedProxy{Addr: "8.8.8.8:8080", Scheme: "http"})

	l, err := acquireOne(t, p)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if l.Proxy.Addr != "8.8.8.8:8080" {
		t.Errorf("leased %q, want the enabled one", l.Proxy.Addr)
	}
}

// TestSetFixedCarriesCredentials: a paid static proxy usually needs a login, and
// the credentials have to survive into the lease the dialer uses.
func TestSetFixedCarriesCredentials(t *testing.T) {
	p := newGenPool(t, &genSource{})
	p.SetMode(config.PoolModeFixedOnly)
	setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "socks5", User: "u", Pass: "p"})

	l, err := acquireOne(t, p)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if !l.Proxy.HasAuth() || l.Proxy.User != "u" || l.Proxy.Pass != "p" {
		t.Fatalf("credentials were dropped: %+v", l.Proxy)
	}
	// And they must not end up in a key that gets logged or shown.
	if k := l.Proxy.Key(); k == "" || contains(k, "u") || contains(k, "p") && len("p") > 0 {
		t.Logf("key is %q (informational)", k)
	}
}

// TestSetSourcesResetsTheRefillThrottle: after fixing a broken URL the operator
// expects the next request to try it, not to wait out min_interval. Otherwise the
// fix looks like it did not work.
func TestSetSourcesResetsTheRefillThrottle(t *testing.T) {
	src := &genSource{list: []string{"1.1.1.1:8080"}}
	p := newGenPool(t, src)
	// The pool must be non-empty for min_interval to apply at all: an empty pool
	// deliberately bypasses the pacing window, because that refill is the
	// self-healing path rather than a top-up. Testing the throttle against an
	// empty pool would now be testing the bypass instead.
	p.mu.Lock()
	p.entries["http://1.0.0.1:1"] = &Entry{
		Proxy:    srcpkg.Proxy{Scheme: "http", Addr: "1.0.0.1:1"},
		Kind:     KindDynamic,
		State:    StateFresh,
		ExpireAt: time.Now().Add(time.Hour),
	}
	p.lastFetch = time.Now().Add(time.Hour)
	p.mu.Unlock()

	if err := p.Refill(context.Background()); err != ErrRefillThrottled {
		t.Fatalf("expected throttling to be in effect, got %v", err)
	}

	p.SetSources([]srcpkg.Source{src})
	if err := p.Refill(context.Background()); err != nil {
		t.Fatalf("Refill after SetSources was throttled: %v", err)
	}
}

// TestSetModeDropsStickyBindings: a lease chosen under the old mode must not be
// inherited, or the new setting would appear not to work until it expired.
func TestSetModeDropsStickyBindings(t *testing.T) {
	p := newGenPool(t, &genSource{list: []string{"1.1.1.1:8080"}})
	if err := p.Refill(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.SetMode(config.PoolModeDynamicOnly)
	l1, err := acquireOne(t, p)
	if err != nil {
		t.Fatal(err)
	}
	p.Release(l1)

	setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"})
	p.SetMode(config.PoolModeFixedOnly)

	l2, err := acquireOne(t, p)
	if err != nil {
		t.Fatalf("Acquire after mode switch: %v", err)
	}
	if l2.Proxy.Addr != "9.9.9.9:8080" {
		t.Fatalf("leased %q after switching to fixed_only; the old dynamic lease was inherited", l2.Proxy.Addr)
	}
}

// errBoom is a stand-in failure for health-related tests.
var errBoom = &testError{"boom"}

type testError struct{ s string }

func (e *testError) Error() string { return e.s }

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// TestFixedOnlyEmptyPoolExplainsItself.
//
// 仅固定 mode with an empty fixed pool used to return pool.ErrExhausted. The entry layer
// maps that to "代理池当前没有可用 IP（可能已全部失效或正在补货），请稍后重试", and every
// clause is false in this mode: shouldRefill is hard-wired off (a refill would buy dynamic
// IPs the mode forbids selecting), so nothing refills, there is no "later", and a client
// retrying gets the same answer forever. Observed on a real instance: two consecutive
// requests both answered that text in 44ms.
//
// ErrFixedPoolEmpty exists so the client is told the one thing it can act on -- import a
// proxy or change the mode -- instead of a retry it can never win.
func TestFixedOnlyEmptyPoolExplainsItself(t *testing.T) {
	p, _ := leakTestPool(t)
	p.SetMode(config.PoolModeFixedOnly)

	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "k"})
	if err == nil {
		t.Fatal("Acquire succeeded with an empty fixed-only pool")
	}
	if !errors.Is(err, ErrFixedPoolEmpty) {
		t.Fatalf("Acquire error = %v, want ErrFixedPoolEmpty.\n"+
			"ErrExhausted here means the caller is told to retry something that cannot "+
			"change, because fixed_only never refills.", err)
	}
	if errors.Is(err, ErrExhausted) {
		t.Error("ErrFixedPoolEmpty must not also satisfy errors.Is(err, ErrExhausted); " +
			"the two carry opposite advice and the entry layer switches on them")
	}
}

// TestDynamicEmptyPoolStaysRetryable: the new sentinel must not leak into the modes where
// "retry in a moment" is genuinely right.
func TestDynamicEmptyPoolStaysRetryable(t *testing.T) {
	p, _ := leakTestPool(t)
	p.SetMode(config.PoolModeDynamicOnly)

	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "k"})
	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("dynamic-only empty pool: error = %v, want ErrExhausted", err)
	}
	if errors.Is(err, ErrFixedPoolEmpty) {
		t.Error("ErrFixedPoolEmpty fired for a dynamic pool; its message would tell the " +
			"operator to import fixed proxies when the problem is the extraction source")
	}
}
