package pool

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/source"
)

// slowCountingSource is a source whose Fetch is slow enough for Configure to overlap
// it. Distinct from the countingSource in fastfail_test.go, which fails instantly.
type slowCountingSource struct {
	mu    sync.Mutex
	calls int
}

func (s *slowCountingSource) Name() string   { return "slowcounting" }
func (s *slowCountingSource) Scheme() string { return "http" }
func (s *slowCountingSource) Fetch(ctx context.Context, n int) ([]source.Proxy, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	// Long enough that a Configure lands in the middle of the fetch.
	time.Sleep(2 * time.Millisecond)
	return []source.Proxy{{
		Addr: "127.0.0.1:1", Scheme: "http", Source: "slowcounting",
		ExpireAt: time.Now().Add(time.Minute),
	}}, nil
}

// TestConfigureAndRefillAreRaceFree is the regression test for the data race -race
// found between Pool.Configure and Pool.Refill.
//
// Refill read Refill.Batch through cfgLocked() inside its fetch loop, and cfgLocked
// returned a *pointer* into the struct Configure writes -- so a caller that had not
// taken the lock was racing with no compiler complaint. The type is now a value, which
// is what makes the mistake impossible rather than merely fixed.
//
// The test has to make the two overlap; without a concurrent writer and a fetch that
// takes measurable time, the race window never opens and the test passes for the wrong
// reason.
func TestConfigureAndRefillAreRaceFree(t *testing.T) {
	cfg := config.Default().Pool
	cfg.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	cfg.Refill.Batch = 4
	src := &slowCountingSource{}
	p := New(cfg, config.Cost{}, []source.Source{src}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(p.Stop)

	var wg sync.WaitGroup
	start := make(chan struct{})

	// Writer: what a settings save does.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 200; i++ {
			c := cfg
			c.Refill.Batch = 4 + i%7
			c.TTL.Default = config.Duration{Duration: time.Duration(20+i) * time.Minute}
			p.Configure(c)
			time.Sleep(time.Millisecond)
		}
	}()

	// Readers: refills, and the snapshot the panel polls.
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 40; i++ {
			_ = p.ForceRefill(context.Background())
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 400; i++ {
			_ = p.Snapshot()
			_ = p.RefillStatus()
			_, _, _, _ = p.Settings()
			time.Sleep(time.Millisecond)
		}
	}()

	close(start)
	wg.Wait()

	// The test's value is entirely in -race; a plain `go test` run only proves it
	// terminates. Asserting the refills actually happened keeps a future edit from
	// making it vacuous by making ForceRefill a no-op.
	src.mu.Lock()
	calls := src.calls
	src.mu.Unlock()
	if calls == 0 {
		t.Fatal("no refill ever ran, so the concurrent path was never exercised")
	}
}
