package dialer

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
	"ipproxy/internal/source"
)

// --- fakes ---------------------------------------------------------------

// fakeUpstream is a controllable HTTP proxy.
type fakeUpstream struct {
	ln    net.Listener
	addr  string
	mode  atomic.Value // "ok" | "hang" | "refuse" | "status503"
	conns int32
}

func newFakeUpstream(t *testing.T, mode string) *fakeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{ln: ln, addr: ln.Addr().String()}
	f.mode.Store(mode)
	t.Cleanup(func() { ln.Close() })
	go f.serve()
	return f
}

func (f *fakeUpstream) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		atomic.AddInt32(&f.conns, 1)
		go f.handle(c)
	}
}

func (f *fakeUpstream) handle(c net.Conn) {
	defer c.Close()
	mode := f.mode.Load().(string)
	switch mode {
	case "hang":
		// Never answer: simulates a black-holed short-lived proxy.
		io.Copy(io.Discard, c)
		return
	case "refuse":
		// Accept then immediately close.
		return
	}

	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if mode == "status503" {
		io.WriteString(c, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if req.Method == http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		// Echo anything the client writes, so a tunnel roundtrip can be checked.
		io.Copy(c, br)
		return
	}
	if mode == "plainhang" {
		return
	}
	body := "ok"
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

type testSource struct {
	name  string
	addrs func() []string
}

func (s *testSource) Name() string   { return s.name }
func (s *testSource) Scheme() string { return "http" }
func (s *testSource) Fetch(ctx context.Context, n int) ([]source.Proxy, error) {
	var out []source.Proxy
	for _, a := range s.addrs() {
		out = append(out, source.Proxy{Addr: a, Scheme: "http", Source: s.name,
			ExpireAt: time.Now().Add(10 * time.Minute)})
	}
	return out, nil
}

func testDialer(t *testing.T, addrs func() []string, mutate func(*config.Dial)) (*Dialer, *pool.Pool) {
	t.Helper()
	pc := config.Default().Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	pc.Refill.LowWatermark = 1
	pc.AcquireTimeout = config.Duration{Duration: time.Second}
	p := pool.New(pc, config.Cost{}, []source.Source{&testSource{name: "t", addrs: addrs}},
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(p.Stop)

	dc := config.Default().Dial
	dc.TotalTimeout = config.Duration{Duration: 2 * time.Second}
	dc.TCPTimeout = config.Duration{Duration: 300 * time.Millisecond}
	dc.AttemptTimeout = config.Duration{Duration: 2 * time.Second}
	dc.HedgeDelay = config.Duration{Duration: 150 * time.Millisecond}
	dc.MaxAttempts = 3
	if mutate != nil {
		mutate(&dc)
	}
	// A refused TCP connect on loopback is instant, so a short TCP timeout is
	// enough to emulate "dead".
	d := New(dc, p, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	return d, p
}

// --- tests ---------------------------------------------------------------

func TestConnectSuccessThroughWorkingUpstream(t *testing.T) {
	good := newFakeUpstream(t, "ok")
	d, p := testDialer(t, func() []string { return []string{good.addr} }, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Connect(ctx, "client", "example.com:443", ConnectOpts{IsTLS: true})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Conn.Close()
	defer p.Release(c.Lease)

	if c.Lease == nil {
		t.Fatal("expected a lease")
	}
	if p.Snapshot().Counters.Success == 0 {
		t.Error("success should be counted")
	}
}

func TestConnectSkipsHangingUpstreamsAndStaysInBudget(t *testing.T) {
	hang1 := newFakeUpstream(t, "hang")
	hang2 := newFakeUpstream(t, "hang")
	good := newFakeUpstream(t, "ok")

	var flip atomic.Bool
	addrs := func() []string {
		if flip.Load() {
			return []string{hang1.addr, hang2.addr, good.addr}
		}
		return []string{good.addr}
	}
	d, p := testDialer(t, addrs, nil)
	// Warm the pool, then switch to the hostile set.
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("warm refill: %v", err)
	}
	flip.Store(true)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	c, err := d.Connect(ctx, "client", "example.com:443", ConnectOpts{IsTLS: true})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Connect should still succeed via the good upstream: %v", err)
	}
	defer c.Conn.Close()
	defer p.Release(c.Lease)
	if elapsed > 2500*time.Millisecond {
		t.Errorf("Connect took %v, must stay within the 2s test budget", elapsed)
	}
	if c.Lease.Proxy.Addr != good.addr {
		t.Logf("won with %s (hedged race may pick any working upstream)", c.Lease.Proxy.Addr)
	}
}

func TestConnectFailsFastWhenAllUpstreamsDead(t *testing.T) {
	hang := newFakeUpstream(t, "hang")
	d, p := testDialer(t, func() []string { return []string{hang.addr} }, func(dc *config.Dial) {
		dc.TotalTimeout = config.Duration{Duration: 700 * time.Millisecond}
		dc.HedgeDelay = config.Duration{Duration: 100 * time.Millisecond}
	})
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}

	start := time.Now()
	_, err := d.Connect(context.Background(), "client", "example.com:443", ConnectOpts{IsTLS: true})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected failure")
	}
	if !errors.Is(err, ErrBudget) {
		t.Errorf("error should wrap ErrBudget, got %v", err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Errorf("failure took %v; the client must not wait beyond the budget", elapsed)
	}
}

func TestConnectDoesNotRetryAfterTunnelEstablished(t *testing.T) {
	// Upstream answers CONNECT then closes immediately: the tunnel was
	// established, so the dialer must hand it over and never retry.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&accepted, 1)
			go func() {
				br := bufio.NewReader(c)
				http.ReadRequest(br)
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				c.Close()
			}()
		}
	}()

	d, p := testDialer(t, func() []string { return []string{ln.Addr().String()} }, nil)
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	c, err := d.Connect(context.Background(), "client", "example.com:443", ConnectOpts{IsTLS: true})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	c.Conn.Close()
	p.Release(c.Lease)
	if n := atomic.LoadInt32(&accepted); n != 1 {
		t.Errorf("tunnel was established after %d upstream connections; a retry must not happen", n)
	}
}

func TestConnectHonoursClientCancellation(t *testing.T) {
	hang := newFakeUpstream(t, "hang")
	d, p := testDialer(t, func() []string { return []string{hang.addr} }, func(dc *config.Dial) {
		dc.TotalTimeout = config.Duration{Duration: 5 * time.Second}
		dc.HedgeDelay = config.Duration{Duration: 200 * time.Millisecond}
	})
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := d.Connect(ctx, "client", "example.com:443", ConnectOpts{IsTLS: true})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("cancellation took %v, should stop promptly", elapsed)
	}
}

func TestForwardRetriesUnresponsiveUpstream(t *testing.T) {
	hang := newFakeUpstream(t, "plainhang")
	good := newFakeUpstream(t, "ok")

	var flip atomic.Bool
	addrs := func() []string {
		if flip.Load() {
			return []string{hang.addr, good.addr}
		}
		return []string{good.addr}
	}
	d, p := testDialer(t, addrs, nil)
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	flip.Store(true)

	req := []byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	res, err := d.Forward(context.Background(), "client", ForwardRequest{
		Target: "example.com:80", Head: req, Retryable: true,
	})
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}
	defer res.Conn.Close()
	defer p.Release(res.Lease)
	body, _ := io.ReadAll(res.Resp.Body)
	if string(body) != "ok" {
		t.Errorf("body = %q, want ok", body)
	}
}

func TestForwardNonRetryableUsesOneAttempt(t *testing.T) {
	// Only a black-holing upstream: a retry would show up as a second connection.
	hang := newFakeUpstream(t, "plainhang")
	d, p := testDialer(t, func() []string { return []string{hang.addr} }, func(dc *config.Dial) {
		dc.AttemptTimeout = config.Duration{Duration: 300 * time.Millisecond}
		dc.TotalTimeout = config.Duration{Duration: 800 * time.Millisecond}
		dc.MaxAttempts = 3
	})
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	req := []byte("POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\n")
	body := strings.NewReader("abc")
	if _, err := d.Forward(context.Background(), "client", ForwardRequest{
		Target: "example.com:80", Head: req, Body: body, BodyLength: 3, Retryable: false,
	}); err == nil {
		t.Fatal("non-retryable requests must fail rather than risk a duplicate POST")
	}
	if n := atomic.LoadInt32(&hang.conns); n != 1 {
		t.Errorf("upstream saw %d connections, want exactly 1 for a non-idempotent request", n)
	}
}

func TestSocks5UpstreamHandshake(t *testing.T) {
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
			go func() {
				defer c.Close()
				buf := make([]byte, 2)
				io.ReadFull(c, buf)
				io.ReadFull(c, make([]byte, int(buf[1])))
				c.Write([]byte{0x05, 0x00})
				hdr := make([]byte, 4)
				io.ReadFull(c, hdr)
				switch hdr[3] {
				case 0x01:
					io.ReadFull(c, make([]byte, 6))
				case 0x03:
					l := make([]byte, 1)
					io.ReadFull(c, l)
					io.ReadFull(c, make([]byte, int(l[0])+2))
				case 0x04:
					io.ReadFull(c, make([]byte, 18))
				}
				c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				io.Copy(c, c)
			}()
		}
	}()

	conn, err := NewSocks5Upstream(context.Background(), ln.Addr().String(), "example.com:80")
	if err != nil {
		t.Fatalf("NewSocks5Upstream: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if string(echo) != "ping" {
		t.Errorf("echo = %q", echo)
	}
}

func TestSocks5RejectsNonZeroReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.ReadFull(c, make([]byte, 3))
		c.Write([]byte{0x05, 0x00})
		io.ReadFull(c, make([]byte, 4+4+2))
		c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}()

	if _, err := NewSocks5Upstream(context.Background(), ln.Addr().String(), "1.2.3.4:80"); err == nil {
		t.Fatal("expected a refusal error")
	}
}

func TestHTTPConnectNon200(t *testing.T) {
	up := newFakeUpstream(t, "status503")
	if _, err := NewHTTPConnectUpstream(context.Background(), up.addr, "example.com:443"); err == nil {
		t.Fatal("expected an error on 503")
	}
}

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in      string
		def     string
		want    string
		wantTLS bool
	}{
		{"http://example.com", "80", "example.com:80", false},
		{"https://example.com", "80", "example.com:443", true},
		{"https://example.com:8443/path", "80", "example.com:8443", false},
		{"example.com:99", "80", "example.com:99", false},
		{"example.com", "80", "example.com:80", false},
	}
	for _, c := range cases {
		got, isTLS, err := ParseTarget(c.in, c.def)
		if err != nil {
			t.Fatalf("%q: %v", c.in, err)
		}
		if got != c.want || isTLS != c.wantTLS {
			t.Errorf("%q => %q tls=%v, want %q tls=%v", c.in, got, isTLS, c.want, c.wantTLS)
		}
	}
	if _, _, err := ParseTarget("", "80"); err == nil {
		t.Error("empty target should error")
	}
}

func TestAttemptsClampedByBudget(t *testing.T) {
	d, _ := testDialer(t, func() []string { return nil }, func(dc *config.Dial) {
		dc.MaxAttempts = 5
	})
	if n := d.Attempts(); n != 5 {
		t.Errorf("Attempts() = %d, want 5", n)
	}
	dc := config.Default().Dial
	dc.MaxAttempts = 0
	d2 := New(dc, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if n := d2.Attempts(); n != 1 {
		t.Errorf("Attempts() with 0 config = %d, want 1", n)
	}
	_ = strconv.Itoa(0)
}

func TestHedgeDelayAdaptsToObservedLatency(t *testing.T) {
	d, p := testDialer(t, func() []string { return nil }, func(dc *config.Dial) {
		dc.HedgeDelay = config.Duration{Duration: 300 * time.Millisecond}
		dc.TotalTimeout = config.Duration{Duration: 9 * time.Second}
	})
	// No samples yet: fall back to the configured floor.
	if got := d.hedgeDelay(); got != 300*time.Millisecond {
		t.Errorf("cold hedgeDelay = %v, want 300ms", got)
	}
	// Simulate a slow provider (median ~3s) via successful reports.
	up := newFakeUpstream(t, "ok")
	d2, p2 := testDialer(t, func() []string { return []string{up.addr} }, func(dc *config.Dial) {
		dc.HedgeDelay = config.Duration{Duration: 300 * time.Millisecond}
		dc.TotalTimeout = config.Duration{Duration: 9 * time.Second}
	})
	if err := p2.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	for i := 0; i < 8; i++ {
		l, err := p2.Acquire(context.Background(), pool.AcquireOpts{ClientKey: "x"})
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		p2.Report(l, 3*time.Second, nil)
		p2.Release(l)
	}
	_ = p
	got := d2.hedgeDelay()
	if got <= 300*time.Millisecond {
		t.Errorf("slow provider should widen the hedge window, got %v", got)
	}
	if got > 3*time.Second {
		t.Errorf("hedgeDelay %v must stay under a third of total_timeout", got)
	}
}

func TestAttemptCeilingFitsInsideTotalBudget(t *testing.T) {
	cases := []struct {
		name    string
		total   time.Duration
		attempt time.Duration
		hedge   time.Duration
		max     int
	}{
		{"default-like", 8 * time.Second, 7 * time.Second, 800 * time.Millisecond, 5},
		{"tight", 2 * time.Second, 7 * time.Second, 500 * time.Millisecond, 3},
		{"single attempt", 3 * time.Second, 5 * time.Second, time.Second, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, _ := testDialer(t, func() []string { return nil }, func(dc *config.Dial) {
				dc.TotalTimeout = config.Duration{Duration: c.total}
				dc.AttemptTimeout = config.Duration{Duration: c.attempt}
				dc.HedgeDelay = config.Duration{Duration: c.hedge}
				dc.MaxAttempts = c.max
			})
			ceiling := d.attemptCeiling(d.hedgeDelay())
			n := d.Attempts()
			// Worst case: the last hedge starts after (n-1) delays and must still
			// finish inside total_timeout.
			worst := time.Duration(n-1)*d.hedgeDelay() + ceiling
			if worst > c.total+50*time.Millisecond {
				t.Errorf("worst case %v exceeds total budget %v (n=%d hedge=%v ceiling=%v)",
					worst, c.total, n, d.hedgeDelay(), ceiling)
			}
			if ceiling < 300*time.Millisecond {
				t.Errorf("ceiling %v is too small to ever succeed", ceiling)
			}
		})
	}
}

// TestPreferSocks5FlagIsHonoured is the regression test for a knob that existed
// in config, was documented as a working setting, and had no reader anywhere in
// the module: the dialer hardcoded "socks5" for TLS regardless of the flag.
//
// Each case gets its own pool. Sharing one pool makes this test vacuous: the
// first attempt marks the chosen upstream bad, so the second attempt is forced
// onto the other one and the assertion passes even with the bug reintroduced.
func TestPreferSocks5FlagIsHonoured(t *testing.T) {
	const httpAddr, socksAddr = "127.0.0.1:1", "127.0.0.1:2" // both refused instantly

	newDialer := func(t *testing.T) (*Dialer, *pool.Pool) {
		t.Helper()
		pc := config.Default().Pool
		pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
		pc.Refill.LowWatermark = 1
		pc.AcquireTimeout = config.Duration{Duration: 500 * time.Millisecond}

		both := &schemeSource{name: "both", scheme: "http"}
		both.multi = []source.Proxy{
			{Addr: httpAddr, Scheme: "http", Source: "both", ExpireAt: time.Now().Add(time.Hour)},
			{Addr: socksAddr, Scheme: "socks5", Source: "both", ExpireAt: time.Now().Add(time.Hour)},
		}
		p := pool.New(pc, config.Cost{}, []source.Source{both},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
		t.Cleanup(p.Stop)

		dc := config.Default().Dial
		dc.TotalTimeout = config.Duration{Duration: 500 * time.Millisecond}
		dc.TCPTimeout = config.Duration{Duration: 150 * time.Millisecond}
		dc.AttemptTimeout = config.Duration{Duration: 500 * time.Millisecond}
		dc.HedgeDelay = config.Duration{Duration: 5 * time.Second} // no hedge: only attempt #1 runs
		dc.MaxAttempts = 1
		return New(dc, p, slog.New(slog.NewTextHandler(io.Discard, nil))), p
	}

	cases := []struct {
		name    string
		prefer  bool
		wantSub string
		denySub string
	}{
		{"on selects socks5", true, socksAddr, httpAddr},
		{"off does not select socks5", false, httpAddr, socksAddr},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := newDialer(t)
			_, err := d.Connect(context.Background(), "c", "example.com:443",
				ConnectOpts{IsTLS: true, PreferSocks5ForHTTPS: tc.prefer})
			if err == nil {
				t.Fatal("expected failure against dead upstreams")
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wantSub) {
				t.Errorf("want an attempt at %s, got: %v", tc.wantSub, err)
			}
			if strings.Contains(msg, tc.denySub) {
				t.Errorf("did not expect an attempt at %s, got: %v", tc.denySub, err)
			}
		})
	}
}

// schemeSource hands out proxies with a fixed scheme.
type schemeSource struct {
	name   string
	scheme string
	multi  []source.Proxy
}

func (s *schemeSource) Name() string   { return s.name }
func (s *schemeSource) Scheme() string { return s.scheme }
func (s *schemeSource) Fetch(ctx context.Context, n int) ([]source.Proxy, error) {
	return s.multi, nil
}

// --- cost cap must survive the error path --------------------------------

// TestCostCapSurvivesFailPath pins the defect that made the documented 503 and
// SOCKS5 rep=0x02 unreachable.
//
// fail() used to wrap with "%w: %v". The %v formatted pool.ErrCostCap into a
// string, so errors.Is(err, pool.ErrCostCap) was false for every caller. The
// entry layer's cap branches existed and could never run: a client that hit the
// billing cap saw 502 "预算内未建立连接" -- a budget message for a non-budget
// condition -- and SOCKS5 answered 0x04 instead of 0x02.
func TestCostCapSurvivesFailPath(t *testing.T) {
	// No upstream is reachable; set the cap to zero leases so Acquire refuses
	// before any dial is attempted.
	d, p := testDialer(t, func() []string { return []string{"127.0.0.1:1"} }, nil)
	p.SetCost(config.Cost{MaxLeasesPerHour: 1})
	// Burn the single lease so the next Acquire trips the cap.
	p.SetCost(config.Cost{MaxLeasesPerHour: 1})
	_, err := d.Connect(context.Background(), "k", "example.com:80", ConnectOpts{})
	if err == nil {
		t.Fatal("expected failure")
	}
	// The first call consumed the only lease; force the counter to the cap by
	// acquiring until it trips.
	for i := 0; i < 3 && !errors.Is(err, pool.ErrCostCap); i++ {
		_, err = d.Connect(context.Background(), "k", "example.com:80", ConnectOpts{})
		if err == nil {
			t.Fatal("expected failure")
		}
	}
	if !errors.Is(err, pool.ErrCostCap) {
		t.Fatalf("errors.Is(err, pool.ErrCostCap) = false; err = %v\n"+
			"the entry layer's 503 / rep=0x02 branches are unreachable while this "+
			"fails, so clients get a budget message for a cap condition", err)
	}
	// It must not be reported as a budget failure: that message says "could not
	// connect in time", which invites a retry the cap will refuse.
	if errors.Is(err, ErrBudget) {
		t.Errorf("cap exhaustion is reported as ErrBudget: %v", err)
	}
}

// TestCostCapSkipsDirectFallback pins the interaction between the billing cap and
// fallback: direct.
//
// fallback: direct exists so a dead proxy pool does not take the machine offline.
// Reaching the cap is a deliberate stop, and falling back would expose the real IP
// for exactly the traffic the cap was configured to bound -- turning a cost guard
// into an IP leak. With the default fallback: fail the difference is invisible,
// which is why this needs a test with fallback explicitly set to direct.
func TestCostCapSkipsDirectFallback(t *testing.T) {
	// A reachable direct target: if the fallback ran, the dial would succeed and
	// this test would see a nil error (and a leaked real IP).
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

	t.Run("dead pool without cap does fall back", func(t *testing.T) {
		// Control case: proves the fallback is live in this setup, so the assertion
		// below is about the cap and not about a fallback that never runs.
		d, _ := testDialer(t, func() []string { return []string{"127.0.0.1:1"} },
			func(c *config.Dial) { c.Fallback = "direct" })
		conn, err := d.Connect(context.Background(), "k", ln.Addr().String(), ConnectOpts{})
		if err != nil {
			t.Fatalf("expected a direct fallback connection, got %v", err)
		}
		conn.Close()
	})

	t.Run("cap does not fall back", func(t *testing.T) {
		d, p := testDialer(t, func() []string { return []string{"127.0.0.1:1"} },
			func(c *config.Dial) { c.Fallback = "direct" })
		p.SetCost(config.Cost{MaxLeasesPerHour: 1})

		// Burn the single lease, then the next call must be refused by the cap.
		var cerr error
		for i := 0; i < 4; i++ {
			conn, err := d.Connect(context.Background(), "k", ln.Addr().String(), ConnectOpts{})
			if err != nil {
				cerr = err
				break
			}
			conn.Close()
		}
		if cerr == nil {
			t.Fatal("cap never tripped")
		}
		if !errors.Is(cerr, pool.ErrCostCap) {
			t.Fatalf("expected ErrCostCap, got %v", cerr)
		}
		// The decisive assertion: no connection was returned. A nil conn with an
		// error is the only safe outcome; anything else means the real IP leaked.
		if strings.Contains(cerr.Error(), "直连") {
			t.Errorf("the cap error mentions a direct fallback: %v", cerr)
		}
	})
}

// TestForwardCostCapSurvives pins the second instance of the %v defect.
//
// Forward() had its own copy of the wrap. Fixing fail() did not fix it, and the
// mutation "restore %v in Forward" left all 14 packages green -- so the same
// regression could return on the cleartext path while Connect stayed correct. The
// observable damage is the same: a client that hits the cap gets
// "上游代理全部不可用（预算内未建立连接）" instead of the cap message.
func TestForwardCostCapSurvives(t *testing.T) {
	// retryable=true goes through race(); retryable=false acquires directly. Both
	// must hand the cap error through untouched, so both are covered.
	for _, retryable := range []bool{true, false} {
		name := "race"
		if !retryable {
			name = "single-attempt"
		}
		t.Run(name, func(t *testing.T) {
			d, p := testDialer(t, func() []string { return []string{"127.0.0.1:1"} }, nil)
			p.SetCost(config.Cost{MaxLeasesPerHour: 1})

			req := []byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
			var ferr error
			for i := 0; i < 4; i++ {
				_, ferr = d.Forward(context.Background(), "client", ForwardRequest{
					Target: "example.com:80", Head: req, Retryable: retryable,
				})
				if ferr != nil && errors.Is(ferr, pool.ErrCostCap) {
					break
				}
			}
			if ferr == nil {
				t.Fatal("expected failure")
			}
			if !errors.Is(ferr, pool.ErrCostCap) {
				t.Fatalf("errors.Is(err, pool.ErrCostCap) = false; err = %v\n"+
					"the HTTP entry's 503 branch is unreachable on the cleartext path "+
					"while this fails, so clients get a budget message for a cap", ferr)
			}
			if errors.Is(ferr, ErrBudget) {
				t.Errorf("cap exhaustion reported as ErrBudget: %v", ferr)
			}
		})
	}
}

// TestForwardHonoursFallbackDirect.
//
// The forwarding path (cleartext http://) never went through fail(), so a machine with
// fallback: direct answered 502 there while https:// (CONNECT) succeeded by going
// direct. Same outage, different answer per scheme.
func TestForwardHonoursFallbackDirect(t *testing.T) {
	// A bare TCP server, not httptest: net/http's server accepts the absolute URI
	// form, so an http.Handler cannot tell a rewritten request line from an
	// unrewritten one. Real origin servers are not that forgiving, so the test has to
	// read the bytes.
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatalf("listen: %v", lerr)
	}
	defer ln.Close()
	gotLine := make(chan string, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		line, _ := br.ReadString(0x0a)
		gotLine <- strings.TrimRight(line, "\r\n")
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
	}()
	host := ln.Addr().String()

	cfg := config.Default()
	cfg.Dial.Fallback = "direct"
	// No proxy sources and an empty pool: every attempt fails to acquire.
	p := testPoolNoSources(t)
	d := New(cfg.Dial, p, slog.New(slog.NewTextHandler(io.Discard, nil)))

	req := []byte("GET http://" + host + "/hello HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	res, ferr := d.Forward(context.Background(), "c", ForwardRequest{
		Target: host, Head: req, Retryable: false,
	})
	if ferr != nil {
		t.Fatalf("Forward returned %v; fallback: direct should have connected", ferr)
	}
	defer res.Conn.Close()
	if !res.Direct {
		t.Error("res.Direct = false, want true")
	}
	if res.Resp == nil || res.Resp.StatusCode != 200 {
		t.Fatalf("status = %v, want 200", res.Resp)
	}
	// The request line must have been rewritten to origin form: an origin server is
	// only required to accept "/path".
	select {
	case line := <-gotLine:
		if line != "GET /hello HTTP/1.1" {
			t.Errorf("origin saw %q, want \"GET /hello HTTP/1.1\" (absolute form not rewritten)", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("origin never received a request")
	}
}

// TestForwardFallbackOffStillFails: with the default fallback: fail, nothing changes.
func TestForwardFallbackOffStillFails(t *testing.T) {
	cfg := config.Default()
	cfg.Dial.Fallback = "fail"
	p := testPoolNoSources(t)
	d := New(cfg.Dial, p, slog.New(slog.NewTextHandler(io.Discard, nil)))

	req := []byte("GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if _, err := d.Forward(context.Background(), "c", ForwardRequest{
		Target: "example.com:80", Head: req, Retryable: false,
	}); err == nil {
		t.Fatal("Forward succeeded with fallback: fail and an empty pool")
	}
}

// TestOriginFormRequest pins the rewrite itself, including the cases it must leave
// alone.
func TestOriginFormRequest(t *testing.T) {
	cases := []struct{ in, want string }{
		{"GET http://a.com/p?q=1 HTTP/1.1\r\nH: v\r\n\r\n", "GET /p?q=1 HTTP/1.1\r\nH: v\r\n\r\n"},
		{"GET http://a.com HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\n\r\n"},
		// Already origin form: unchanged.
		{"GET /p HTTP/1.1\r\n\r\n", "GET /p HTTP/1.1\r\n\r\n"},
		{"POST https://a.com/b HTTP/1.1\r\n\r\n", "POST /b HTTP/1.1\r\n\r\n"},
	}
	for _, c := range cases {
		got, err := originFormRequest([]byte(c.in))
		if err != nil {
			t.Errorf("originFormRequest(%q) error: %v", c.in, err)
			continue
		}
		if string(got) != c.want {
			t.Errorf("originFormRequest(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if _, err := originFormRequest([]byte("garbage")); err == nil {
		t.Error("a request with no CRLF was accepted")
	}
}

// testPoolNoSources builds an empty pool that can never refill.
func testPoolNoSources(t *testing.T) *pool.Pool {
	t.Helper()
	pc := config.Default().Pool
	pc.AcquireTimeout = config.Duration{Duration: 100 * time.Millisecond}
	p := pool.New(pc, config.Cost{}, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(p.Stop)
	return p
}

// TestForwardRetryableHonoursFallbackDirect covers the OTHER fallback call site.
//
// Forward has two entry points into the fallback: the non-retryable single attempt and
// the retryable race. A regression test that only exercises one of them cannot fail
// when the other loses its fallback, which is exactly what happened the first time
// this was tried.
func TestForwardRetryableHonoursFallbackDirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	cfg := config.Default()
	cfg.Dial.Fallback = "direct"
	cfg.Dial.TCPTimeout = config.Duration{Duration: 2 * time.Second}
	p := testPoolNoSources(t)
	d := New(cfg.Dial, p, slog.New(slog.NewTextHandler(io.Discard, nil)))

	req := []byte("GET http://" + host + "/retryable HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	res, err := d.Forward(context.Background(), "c", ForwardRequest{
		Target: host, Head: req, Retryable: true,
	})
	if err != nil {
		t.Fatalf("Forward(retryable) = %v; fallback: direct should have connected", err)
	}
	defer res.Conn.Close()
	if !res.Direct {
		t.Error("res.Direct = false, want true")
	}
	if res.Resp == nil || res.Resp.StatusCode != 200 {
		t.Fatalf("status = %v, want 200", res.Resp)
	}
}

// TestFallbackRespectsClientBudget.
//
// The direct fallback dialled with context.Background() and its own tcp_timeout, so it
// ignored total_timeout: a 5s acquire_timeout plus a 3s tcp_timeout kept the client
// waiting past the promise the dialer exists to keep. The fallback is just another
// attempt, so it lives inside the same budget.
func TestFallbackRespectsClientBudget(t *testing.T) {
	// A TEST-NET-1 address: routable syntax, no host behind it, so connect hangs until
	// the deadline instead of being refused instantly (a closed loopback port refuses
	// in microseconds and would prove nothing).
	addr := "192.0.2.1:80"

	cfg := config.Default()
	cfg.Dial.Fallback = "direct"
	// Much larger than the budget below: if it were honoured, the test would hang.
	cfg.Dial.TCPTimeout = config.Duration{Duration: 10 * time.Second}
	p := testPoolNoSources(t)
	d := New(cfg.Dial, p, slog.New(slog.NewTextHandler(io.Discard, nil)))

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, derr := d.Connect(ctx, "c", addr, ConnectOpts{})
	elapsed := time.Since(start)
	t.Logf("elapsed=%v err=%v", elapsed.Round(10*time.Millisecond), derr)
	if elapsed > 1500*time.Millisecond {
		t.Errorf("Dial took %v with a 400ms client budget: the fallback ignored it", elapsed)
	}
}

// TestFallbackSkipsDialWithNoBudgetLeft: an expired context means nobody is waiting, so
// no connection should be opened at all.
func TestFallbackSkipsDialWithNoBudgetLeft(t *testing.T) {
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatalf("listen: %v", lerr)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			accepted <- struct{}{}
			c.Close()
		}
	}()

	cfg := config.Default()
	cfg.Dial.Fallback = "direct"
	p := testPoolNoSources(t)
	d := New(cfg.Dial, p, slog.New(slog.NewTextHandler(io.Discard, nil)))

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, _ = d.Connect(ctx, "c", ln.Addr().String(), ConnectOpts{})

	select {
	case <-accepted:
		t.Error("the fallback dialled after the client's deadline had passed")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestFallbackContextClampsToTheEarlierDeadline.
func TestFallbackContextClampsToTheEarlierDeadline(t *testing.T) {
	// Caller budget tighter than tcp_timeout: the caller wins.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	dctx, dcancel, ok := fallbackContext(ctx, time.Hour)
	if !ok {
		t.Fatal("fallbackContext refused a live context")
	}
	defer dcancel()
	dl, has := dctx.Deadline()
	if !has || time.Until(dl) > time.Second {
		t.Errorf("deadline = %v (has=%v), want it clamped to ~100ms", time.Until(dl), has)
	}

	// tcp_timeout tighter than the caller's budget: tcp_timeout wins.
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Hour)
	defer cancel2()
	dctx2, dcancel2, ok := fallbackContext(ctx2, 200*time.Millisecond)
	if !ok {
		t.Fatal("fallbackContext refused a live context")
	}
	defer dcancel2()
	dl2, _ := dctx2.Deadline()
	if time.Until(dl2) > time.Second {
		t.Errorf("deadline = %v, want it clamped to ~200ms", time.Until(dl2))
	}

	// No budget left at all.
	ctx3, cancel3 := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel3()
	if _, _, ok := fallbackContext(ctx3, time.Second); ok {
		t.Error("fallbackContext accepted an already-expired context")
	}
}

// TestAttemptCeilingNeverExceedsBudget.
//
// The 300ms floor was applied after the total_timeout clamp, so with a 400ms budget a
// single attempt could be given 300ms even when it started near the end of that budget.
// The floor must not be allowed to reopen a hole the clamp just closed.
func TestAttemptCeilingNeverExceedsBudget(t *testing.T) {
	cfg := config.Default()
	cfg.Dial.TotalTimeout = config.Duration{Duration: 400 * time.Millisecond}
	cfg.Dial.AttemptTimeout = config.Duration{Duration: 400 * time.Millisecond}
	cfg.Dial.MaxAttempts = 4
	cfg.Dial.HedgeDelay = config.Duration{Duration: 50 * time.Millisecond}
	d := New(cfg.Dial, testPoolNoSources(t), slog.New(slog.NewTextHandler(io.Discard, nil)))

	got := d.attemptCeiling(d.hedgeDelay())
	// The real bound is the time a LAST hedge has left, not the whole budget: with
	// 4 attempts 50ms apart, the final one starts at t=150ms.
	slack := cfg.Dial.TotalTimeout.Duration - 3*cfg.Dial.HedgeDelay.Duration
	if got > slack {
		t.Errorf("attemptCeiling = %v, above the remaining budget %v "+
			"(a hedge starting at t=%v would run past total_timeout=%v)",
			got, slack, 3*cfg.Dial.HedgeDelay.Duration, cfg.Dial.TotalTimeout.Duration)
	}
}

// TestAttemptCeilingKeepsFloorWhenBudgetAllows: the floor still applies normally.
func TestAttemptCeilingKeepsFloorWhenBudgetAllows(t *testing.T) {
	cfg := config.Default()
	cfg.Dial.TotalTimeout = config.Duration{Duration: 8 * time.Second}
	cfg.Dial.AttemptTimeout = config.Duration{Duration: 100 * time.Millisecond}
	cfg.Dial.MaxAttempts = 1
	d := New(cfg.Dial, testPoolNoSources(t), slog.New(slog.NewTextHandler(io.Discard, nil)))

	if got := d.attemptCeiling(d.hedgeDelay()); got < 300*time.Millisecond {
		t.Errorf("attemptCeiling = %v, want at least the 300ms floor", got)
	}
}

// TestAttemptCeilingUsesTheGivenHedgeNotItsOwn.
//
// attemptCeiling used to call hedgeDelay() itself -- twice -- while race() also called
// it, so one request could compute three hedge intervals from a live median that moves
// as samples arrive. Passing the interval in makes the ceiling provably consistent with
// the launch schedule; this test pins the parameter actually being used.
func TestAttemptCeilingUsesTheGivenHedgeNotItsOwn(t *testing.T) {
	cfg := config.Default()
	cfg.Dial.TotalTimeout = config.Duration{Duration: 8 * time.Second}
	cfg.Dial.AttemptTimeout = config.Duration{Duration: 8 * time.Second}
	cfg.Dial.MaxAttempts = 4
	cfg.Dial.HedgeDelay = config.Duration{Duration: 100 * time.Millisecond}
	d := New(cfg.Dial, testPoolNoSources(t), slog.New(slog.NewTextHandler(io.Discard, nil)))

	// A deliberately huge interval: with 7s of offsets the slack is 1s, so the
	// ceiling must come out at 1s even though attempt_timeout allows 8s.
	got := d.attemptCeiling(7 * time.Second / 3)
	want := 8*time.Second - 3*(7*time.Second/3)
	if got != want {
		t.Errorf("attemptCeiling(huge hedge) = %v, want %v; it ignored the argument", got, want)
	}
}
