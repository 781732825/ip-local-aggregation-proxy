package probe

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSetModeIsRaceFree: SetMode used to write p.mode while CheckAll goroutines
// read it. Under -race that is a reported data race, and in production it means
// a settings change can be observed half-applied.
func TestSetModeIsRaceFree(t *testing.T) {
	p := New(ModeTCP, 200*time.Millisecond, 4)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		modes := []Mode{ModeNone, ModeTCP, ModeSYN}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			p.SetMode(modes[i%len(modes)])
		}
	}()

	for i := 0; i < 20; i++ {
		_ = p.CheckAll(context.Background(), []string{ln.Addr().String()})
	}
	close(stop)
	wg.Wait()
}

// TestConfigureUpdatesTimeout: the settings page can change probe.timeout, and
// that value must actually bound a check.
func TestConfigureUpdatesTimeout(t *testing.T) {
	p := New(ModeTCP, 5*time.Second, 2)
	p.Configure(ModeTCP, 60*time.Millisecond)

	// A listener that accepts but a target that will never answer is hard to
	// build portably; instead assert the configured value is what a check uses
	// by timing a connection to a blackholed address.
	start := time.Now()
	res := p.Check(context.Background(), "192.0.2.1:9") // TEST-NET-1, unroutable
	elapsed := time.Since(start)

	if res.OK {
		t.Skip("192.0.2.1 unexpectedly reachable")
	}
	if elapsed > 900*time.Millisecond {
		t.Errorf("check took %s, want roughly the 60ms timeout", elapsed)
	}
}

// TestConcurrencyIsFixedAtConstruction: the semaphore capacity cannot change
// without dropping in-flight probes, so the panel reports it as restart-required.
func TestConcurrencyIsFixedAtConstruction(t *testing.T) {
	p := New(ModeTCP, time.Second, 3)
	if got := p.Concurrency(); got != 3 {
		t.Errorf("concurrency = %d, want 3", got)
	}
	p.Configure(ModeTCP, time.Second)
	if got := p.Concurrency(); got != 3 {
		t.Errorf("concurrency changed to %d", got)
	}

	// A non-positive value falls back to the documented default of 8.
	if got := New(ModeTCP, time.Second, 0).Concurrency(); got != 8 {
		t.Errorf("default concurrency = %d, want 8", got)
	}
}

// TestCheckAllRespectsConcurrency: at most `concurrency` probes may be running at
// once, otherwise a large batch would open hundreds of sockets.
func TestCheckAllRespectsConcurrency(t *testing.T) {
	const limit = 3
	p := New(ModeTCP, 300*time.Millisecond, limit)

	var live, peak int64
	addrs := make([]string, 24)
	for i := range addrs {
		addrs[i] = "192.0.2.1:9"
	}

	// Observe peak by wrapping the semaphore usage: instead of instrumenting the
	// prober, run checks and sample len(sem) from another goroutine.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			n := int64(len(p.sem))
			if n > atomic.LoadInt64(&live) {
				atomic.StoreInt64(&live, n)
			}
			if n > atomic.LoadInt64(&peak) {
				atomic.StoreInt64(&peak, n)
			}
			time.Sleep(time.Millisecond)
		}
	}()

	p.CheckAll(context.Background(), addrs)
	close(stop)
	wg.Wait()

	if got := atomic.LoadInt64(&peak); got > limit {
		t.Errorf("peak in-flight probes = %d, want <= %d", got, limit)
	}
}

// TestCheckAllHonoursCancellation: a cancelled context must not leave goroutines
// blocked on the semaphore.
func TestCheckAllHonoursCancellation(t *testing.T) {
	p := New(ModeTCP, 2*time.Second, 1)
	addrs := []string{"192.0.2.1:9", "192.0.2.1:10", "192.0.2.1:11"}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		p.CheckAll(ctx, addrs)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("CheckAll did not return after cancellation")
	}
}

// TestModeNoneMakesNoConnections guards the "zero cost" promise: with mode none
// nothing may touch the network, signalled by an instant result.
func TestModeNoneMakesNoConnections(t *testing.T) {
	p := New(ModeNone, time.Second, 4)
	start := time.Now()
	results := p.CheckAll(context.Background(), []string{
		"192.0.2.1:9", "192.0.2.2:9", "192.0.2.3:9",
	})
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Errorf("mode none took %s; it must not dial", elapsed)
	}
	for _, r := range results {
		if !r.OK {
			t.Errorf("%s: mode none must report OK (meaning: no information)", r.Addr)
		}
	}
}
