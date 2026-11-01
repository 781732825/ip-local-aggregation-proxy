package pool

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/source"
)

// TestSuspectHandlerFiresForFixedOnly pins when a fixed proxy is handed to the
// checker for a second opinion.
//
// A fixed proxy that keeps failing on the data path is ambiguous: it may be dead, or
// the target may refuse it while the proxy itself works. Nothing inside the failing
// request can tell those apart, and the two answers lead to opposite actions. The
// pool's job is to notice and delegate; the probe's job is to answer.
func TestSuspectHandlerFiresForFixedOnly(t *testing.T) {
	run := func(t *testing.T, kind string) (calls int, keys []string) {
		t.Helper()
		var mu sync.Mutex
		done := make(chan struct{}, 4)

		p := newGenPool(t, &genSource{})
		p.cfg.Health.FixedMaxFails = 1
		p.cfg.Health.MaxFails = 1
		p.SetSuspectHandler(func(key, addr, scheme string) {
			mu.Lock()
			calls++
			keys = append(keys, key)
			mu.Unlock()
			done <- struct{}{}
		})

		switch kind {
		case "fixed":
			p.SetMode(config.PoolModeFixedOnly)
			setFixedQuick(p, FixedProxy{Addr: "9.9.9.9:8080", Scheme: "http"})
		default:
			p.SetMode(config.PoolModeDynamicOnly)
			p.cfg.Health.MaxFails = 1
			p.mu.Lock()
			e := &Entry{Proxy: source.Proxy{Addr: "7.7.7.7:8080", Scheme: "http", Source: "t",
				ExpireAt: time.Now().Add(time.Hour)}, Kind: KindDynamic, State: StateFresh,
				ExpireAt: time.Now().Add(time.Hour), seq: 1}
			p.entries[e.Proxy.Key()] = e
			p.mu.Unlock()
		}

		l, err := p.Acquire(context.Background(), AcquireOpts{})
		if err != nil {
			t.Fatalf("acquire: %v", err)
		}
		p.ReportKind(l, time.Second, errors.New("connection refused"), FailProxy)

		// Short, and only when a call is expected to be ABSENT: the dynamic case has
		// nothing to wait for, and a 2s timeout there made the whole test take 2s to say
		// "no callback, as intended". A callback that arrives late is still caught --
		// calls is read after this, under the same mutex the callback takes.
		if kind == "fixed" {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("suspect handler never fired for a fixed proxy at its threshold")
			}
		} else {
			select {
			case <-done:
			case <-time.After(100 * time.Millisecond):
			}
		}
		mu.Lock()
		defer mu.Unlock()
		return calls, keys
	}

	t.Run("fixed proxy is delegated", func(t *testing.T) {
		calls, keys := run(t, "fixed")
		if calls != 1 {
			t.Fatalf("suspect handler called %d times, want 1; a fixed proxy at its "+
				"failure threshold must get a second opinion", calls)
		}
		if len(keys) != 1 || keys[0] != "http://9.9.9.9:8080" {
			t.Errorf("handler got keys %v, want the failing proxy's key", keys)
		}
	})

	t.Run("dynamic proxy is not delegated", func(t *testing.T) {
		calls, _ := run(t, "dynamic")
		if calls != 0 {
			t.Errorf("suspect handler called %d times for a dynamic proxy; every probe of "+
				"a short-lived IP is a billed request against one that is probably already "+
				"dead, so delegation must be fixed-only", calls)
		}
	})
}
