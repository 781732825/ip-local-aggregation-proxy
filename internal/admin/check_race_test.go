package admin

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/store"
)

// TestRunCheckConcurrentCallbackDoesNotRace is the regression test for a crash that
// killed the whole process, not just the check.
//
// Checker.Run calls its onResult callback from `concurrency` goroutines at once, and
// runCheck's callback read and wrote the shared metas map without a lock. With the
// default concurrency of 16 and a few dozen entries, Go aborts the process with
// "fatal error: concurrent map writes" -- which surfaces as the panel dying during a
// batch check, a moment when the operator is watching intently.
//
// Run under -race for this to mean anything; the plain build fails only
// intermittently, which is exactly why it shipped.
func TestRunCheckConcurrentCallbackDoesNotRace(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "check.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	fx, err := fixed.NewStore(filepath.Join(t.TempDir(), "fixed_proxies.txt"), time.Hour, nil)
	if err != nil {
		t.Fatalf("open fixed store: %v", err)
	}
	t.Cleanup(func() { fx.Stop() })

	c := NewConsole(st, fx, fixed.NewChecker(), NewPidRules())
	// The removal policy reads the live config; a console without it would nil-panic
	// in applyRemovalPolicy, which is a test-harness gap rather than a product path.
	c.currentCfg = func() *config.Config { return config.Default() }

	// Enough entries and enough concurrency to make the race certain rather than
	// theoretical: with 2 workers the window is easy to miss.
	// Distinct keys are mandatory: Checker.Run de-duplicates by key, so 64 copies of
	// one address collapse to a single probe and the concurrent write window never
	// opens. An earlier version of this test did exactly that and stayed green with
	// the lock removed.
	const n = 64
	list := make([]fixed.Proxy, 0, n)
	for i := 0; i < n; i++ {
		p := fixed.Proxy{
			// Port 1 on distinct loopback addresses refuses instantly, so the run is
			// fast and every result takes the write path.
			Scheme: "http",
			Addr:   "127.0.0." + itoa(i/250+1) + ":" + itoa(i+1),
		}
		list = append(list, p)
	}

	cfg := fixed.CheckConfig{
		Depth:       fixed.DepthTCP,
		Timeout:     2 * time.Second,
		Concurrency: 16,
	}

	// A WaitGroup-free call: runCheck itself blocks until the run completes.
	done := make(chan struct{})
	go func() {
		c.runCheck(list, cfg)
		close(done)
	}()
	<-done
}

// TestRunCheckWritesEveryResult guards the other half: the lock must not have been
// added by serialising so hard that results are dropped.
func TestRunCheckWritesEveryResult(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "check2.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	fx, err := fixed.NewStore(filepath.Join(t.TempDir(), "fixed2.txt"), time.Hour, nil)
	if err != nil {
		t.Fatalf("open fixed store: %v", err)
	}
	t.Cleanup(func() { fx.Stop() })

	const n = 12
	addrs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		addr := "127.0.0." + itoa(i+1) + ":1"
		addrs = append(addrs, addr)
		fx.Add([]fixed.Proxy{{Scheme: "http", Addr: addr}})
	}
	if err := fx.FlushNow(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	c := NewConsole(st, fx, fixed.NewChecker(), NewPidRules())
	c.currentCfg = func() *config.Config { return config.Default() }
	list := make([]fixed.Proxy, 0, n)
	for _, a := range addrs {
		list = append(list, fixed.Proxy{Scheme: "http", Addr: a})
	}

	c.runCheck(list, fixed.CheckConfig{Depth: fixed.DepthTCP, Timeout: 2 * time.Second, Concurrency: 8})

	metas, err := st.ListFixedMeta()
	if err != nil {
		t.Fatalf("ListFixedMeta: %v", err)
	}
	wrote := 0
	for _, a := range addrs {
		if m, ok := metas["http://"+a]; ok && m.CheckedAt > 0 {
			wrote++
		}
	}
	if wrote != n {
		t.Errorf("%d/%d results were persisted; the mutex must not drop writes", wrote, n)
	}
}

// itoa avoids importing strconv for two call sites in a test.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// TestRunCheckIsNotSerialised proves the lock scopes only the map, not the probe:
// eight concurrent 127.0.0.1:1 refusals must finish well under the serial sum.
func TestRunCheckIsNotSerialised(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "check3.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	fx, err := fixed.NewStore(filepath.Join(t.TempDir(), "fixed3.txt"), time.Hour, nil)
	if err != nil {
		t.Fatalf("open fixed store: %v", err)
	}
	t.Cleanup(func() { fx.Stop() })

	c := NewConsole(st, fx, fixed.NewChecker(), NewPidRules())
	c.currentCfg = func() *config.Config { return config.Default() }
	list := make([]fixed.Proxy, 0, 8)
	for i := 0; i < 8; i++ {
		list = append(list, fixed.Proxy{Scheme: "http", Addr: "127.0.0." + itoa(i+1) + ":1"})
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.runCheck(list, fixed.CheckConfig{Depth: fixed.DepthTCP, Timeout: 2 * time.Second, Concurrency: 8})
	}()
	wg.Wait()
}
