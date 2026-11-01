package dialer

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
	"ipproxy/internal/source"
)

// maxConcurrentUpstreams records the highest number of upstreams that were talking to
// us at the same time. This is the property dial.strategy exists to control, so the
// tests assert it directly rather than inferring it from timings.
type concurrencyProbe struct {
	mu     sync.Mutex
	live   int
	peak   int
	opened int32
}

func (c *concurrencyProbe) enter() {
	c.mu.Lock()
	c.live++
	if c.live > c.peak {
		c.peak = c.live
	}
	c.mu.Unlock()
	atomic.AddInt32(&c.opened, 1)
}

func (c *concurrencyProbe) leave() {
	c.mu.Lock()
	c.live--
	c.mu.Unlock()
}

func (c *concurrencyProbe) peakValue() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peak
}

// slowProxy accepts the TCP connection, records that it is live, and then stays silent
// until it is closed or answered.
//
// Silence is the input hedge reacts to: a proxy that refuses instantly produces a
// sequential failover even in hedge mode, so a "refuse" fake would not distinguish the
// two strategies at all.
type slowProxy struct {
	ln    net.Listener
	addr  string
	probe *concurrencyProbe
	// answerAfter is how long this proxy stays silent before completing the CONNECT.
	// Zero means never answer.
	answerAfter time.Duration
	// failFast makes the proxy read the CONNECT and then close, which is a failure the
	// dialer can act on immediately -- the way a dead-but-reachable IP behaves.
	failFast  bool
	closeOnce sync.Once
}

func newFailingProxy(t *testing.T, probe *concurrencyProbe) *slowProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &slowProxy{ln: ln, addr: ln.Addr().String(), probe: probe, failFast: true}
	t.Cleanup(func() { s.closeOnce.Do(func() { ln.Close() }) })
	go s.serve()
	return s
}

func newSlowProxy(t *testing.T, probe *concurrencyProbe, answerAfter time.Duration) *slowProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &slowProxy{ln: ln, addr: ln.Addr().String(), probe: probe, answerAfter: answerAfter}
	t.Cleanup(func() { s.closeOnce.Do(func() { ln.Close() }) })
	go s.serve()
	return s
}

func (s *slowProxy) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			s.probe.enter()
			defer s.probe.leave()
			if s.failFast {
				buf := make([]byte, 4096)
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Read(buf)
				return
			}
			if s.answerAfter == 0 {
				io.Copy(io.Discard, c)
				return
			}
			// Read the CONNECT, then answer late.
			buf := make([]byte, 4096)
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Read(buf)
			time.Sleep(s.answerAfter)
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			io.Copy(io.Discard, c)
		}(c)
	}
}

// staticSource hands out a fixed address list.
type staticSource struct{ addrs []string }

func (s *staticSource) Name() string   { return "static" }
func (s *staticSource) Scheme() string { return "http" }
func (s *staticSource) Fetch(context.Context, int) ([]source.Proxy, error) {
	out := make([]source.Proxy, 0, len(s.addrs))
	for _, a := range s.addrs {
		out = append(out, source.Proxy{Addr: a, Scheme: "http", Source: "static",
			ExpireAt: time.Now().Add(10 * time.Minute)})
	}
	return out, nil
}

type dialOpts struct {
	strategy     string
	hedgeDelay   time.Duration
	maxAttempts  int
	totalTimeout time.Duration
}

func strategyDialer(t *testing.T, addrs []string, o dialOpts) *Dialer {
	t.Helper()
	pc := config.Default().Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	pc.Refill.LowWatermark = 1
	pc.AcquireTimeout = config.Duration{Duration: 500 * time.Millisecond}
	pc.Health.MaxFails = 10 // keep failures from retiring entries mid-test
	p := pool.New(pc, config.Cost{}, []source.Source{&staticSource{addrs: addrs}},
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(p.Stop)

	dc := config.Default().Dial
	dc.Strategy = o.strategy
	dc.HedgeDelay = config.Duration{Duration: o.hedgeDelay}
	dc.MaxAttempts = o.maxAttempts
	dc.TotalTimeout = config.Duration{Duration: o.totalTimeout}
	dc.TCPTimeout = config.Duration{Duration: 300 * time.Millisecond}
	dc.AttemptTimeout = config.Duration{Duration: o.totalTimeout}
	return New(dc, p, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
}

// TestSequentialNeverOverlapsUpstreams is the reason this setting exists.
//
// An origin that issues a one-time nonce, or counts concurrent connections against a
// rate limit, cannot tolerate two simultaneous requests carrying the same intent. Hedge
// produces exactly that: with a silent first proxy it opens a second one after
// hedge_delay. Sequential must not, no matter how slow the first one is.
func TestSequentialNeverOverlapsUpstreams(t *testing.T) {
	var probe concurrencyProbe
	// The first proxy is SILENT, which is the case the hedge timer reacts to.
	//
	// An earlier version of this test used a proxy that failed immediately. It passed
	// even with the hedge timer running in sequential mode, because the failure arrived
	// long before hedge_delay: the timer never had a chance to fire, so the test could
	// not tell the two strategies apart. Silence is the input that matters.
	a := newSlowProxy(t, &probe, 0)
	b := newSlowProxy(t, &probe, 0)

	d := strategyDialer(t, []string{a.addr, b.addr}, dialOpts{
		strategy:     config.StrategySequential,
		hedgeDelay:   30 * time.Millisecond,
		maxAttempts:  2,
		totalTimeout: 600 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = d.Connect(ctx, "seq", "example.com:443", ConnectOpts{Mode: ModeTunnel})

	if peak := probe.peakValue(); peak > 1 {
		t.Fatalf("sequential opened %d upstreams at once (want at most 1): an origin that "+
			"only accepts one request at a time sees a burst", peak)
	}
}

// TestSequentialFailsOverAfterAFailure: "one at a time" must not mean "one and give up".
//
// Separate from the overlap test because the two use opposite inputs: a silent proxy
// must NOT cause a second attempt, a failed one MUST.
func TestSequentialFailsOverAfterAFailure(t *testing.T) {
	var probe concurrencyProbe
	a := newFailingProxy(t, &probe)
	b := newSlowProxy(t, &probe, 0)

	d := strategyDialer(t, []string{a.addr, b.addr}, dialOpts{
		strategy:     config.StrategySequential,
		hedgeDelay:   30 * time.Millisecond,
		maxAttempts:  2,
		totalTimeout: 600 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = d.Connect(ctx, "seq2", "example.com:443", ConnectOpts{Mode: ModeTunnel})

	if n := atomic.LoadInt32(&probe.opened); n < 2 {
		t.Fatalf("only %d upstreams were tried after a hard failure; sequential must "+
			"fail over, not give up", n)
	}
}

// TestHedgeOverlapsUpstreams is the control: if hedge did not overlap, the test above
// would pass for both strategies and prove nothing.
func TestHedgeOverlapsUpstreams(t *testing.T) {
	var probe concurrencyProbe
	a := newSlowProxy(t, &probe, 0)
	b := newSlowProxy(t, &probe, 0)

	d := strategyDialer(t, []string{a.addr, b.addr}, dialOpts{
		strategy:     config.StrategyHedge,
		hedgeDelay:   50 * time.Millisecond,
		maxAttempts:  2,
		totalTimeout: 700 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = d.Connect(ctx, "hedge", "example.com:443", ConnectOpts{Mode: ModeTunnel})

	if peak := probe.peakValue(); peak < 2 {
		t.Fatalf("hedge peak concurrency = %d, want 2: the control for the sequential "+
			"test must actually overlap, otherwise that test proves nothing", peak)
	}
}

// TestSequentialWaitsForTheFirstToFail pins the other half of the semantics: a slow but
// eventually-successful first upstream must be allowed to win.
//
// A naive "sequential" implementation that gave each attempt a slice of the budget and
// then moved on would behave like a timeout race, which is the thing being avoided.
func TestSequentialWaitsForTheFirstToFail(t *testing.T) {
	var probe concurrencyProbe
	slow := newSlowProxy(t, &probe, 200*time.Millisecond)

	d := strategyDialer(t, []string{slow.addr}, dialOpts{
		strategy:     config.StrategySequential,
		hedgeDelay:   20 * time.Millisecond,
		maxAttempts:  2,
		totalTimeout: 1500 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := d.Connect(ctx, "slow", "example.com:443", ConnectOpts{Mode: ModeTunnel})
	if err != nil {
		t.Fatalf("a slow-but-working upstream was abandoned in sequential mode: %v", err)
	}
	c.Close()
	if peak := probe.peakValue(); peak != 1 {
		t.Fatalf("peak concurrency = %d, want 1", peak)
	}
}

// TestSequentialGetsTheWholeBudgetWhenOnlyOneAttemptIsInFlight pins the ceiling.
//
// attemptCeiling reserves room for the hedged launches that would follow an attempt:
// with max_attempts slots and a hedge_delay between them, one attempt may only use
// total_timeout minus (n-1)*hedge_delay, so the last launch still fits. In sequential
// mode no launch follows, so that reservation must not be kept -- otherwise a slow but
// working upstream is killed at a deadline that exists for a race it is not running.
//
// This test is deliberately the only one that fails when parallelism() ignores the
// strategy: with a single attempt in the pool the slack is never smaller than the
// attempt, so nothing else notices.
func TestSequentialGetsTheWholeBudgetWhenOnlyOneAttemptIsInFlight(t *testing.T) {
	var probe concurrencyProbe
	// Answers at 1800ms.
	slow := newSlowProxy(t, &probe, 1800*time.Millisecond)

	// Hedge would reserve 3 * 100ms = 300ms of slack and cap this attempt at 1700ms,
	// which 1800ms exceeds. Sequential reserves nothing and lets it finish.
	d := strategyDialer(t, []string{slow.addr}, dialOpts{
		strategy:     config.StrategySequential,
		hedgeDelay:   100 * time.Millisecond,
		maxAttempts:  4,
		totalTimeout: 2 * time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Connect(ctx, "ceiling", "example.com:443", ConnectOpts{Mode: ModeTunnel})
	if err != nil {
		t.Fatalf("an upstream answering inside total_timeout was cut off: %v\n"+
			"sequential mode must not reserve time for hedge launches that will never happen", err)
	}
	c.Close()
}

// TestSequentialStillHonoursTheBudget: sequential means "one at a time", not "wait
// forever". total_timeout is a promise to the client in both strategies.
func TestSequentialStillHonoursTheBudget(t *testing.T) {
	var probe concurrencyProbe
	a := newSlowProxy(t, &probe, 0)
	b := newSlowProxy(t, &probe, 0)

	const budget = 400 * time.Millisecond
	d := strategyDialer(t, []string{a.addr, b.addr}, dialOpts{
		strategy:     config.StrategySequential,
		hedgeDelay:   20 * time.Millisecond,
		maxAttempts:  3,
		totalTimeout: budget,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err := d.Connect(ctx, "budget", "example.com:443", ConnectOpts{Mode: ModeTunnel})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Connect succeeded against two silent proxies")
	}
	// Generous ceiling: the point is that it returns, not that it returns within
	// microseconds. Without a shared budget the attempts would each take
	// attempt_timeout * max_attempts = 1.2s here.
	if elapsed > budget+700*time.Millisecond {
		t.Fatalf("sequential took %v with a %v budget: total_timeout must still bound "+
			"the whole call", elapsed, budget)
	}
}
