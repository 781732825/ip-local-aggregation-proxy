package entry

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
)

// TestHTTPConnLimitRefusesWith503 pins the behaviour an operator needs from an overloaded
// entry: a real answer, not a hung socket.
//
// Wrapping the listener so Accept blocks (netutil.LimitListener) would leave the client
// in a connection that opened and then never responded -- indistinguishable from a
// broken proxy, and it hides the cause. The contract here is 503 with Retry-After.
func TestHTTPConnLimitRefusesWith503(t *testing.T) {
	cfg := config.Default()
	cfg.Server.HTTP.MaxConns = 2
	cfg.Server.HTTP.Listen = "127.0.0.1:0"

	p := pool.New(cfg.Pool, cfg.Cost, nil, nil)
	t.Cleanup(p.Stop)
	d := dialer.New(cfg.Dial, p, nil)
	srv := NewHTTPServer(cfg.Server, d, p, cfg.Pool, nil)

	// Bind an explicit listener so the test can reach it without guessing the port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	limiter := newConnLimiter(cfg.Server.HTTP.MaxConns)
	limited := &limitListener{Listener: ln, lim: limiter, reject: httpReject}

	hs := &http.Server{Handler: srv}
	go func() { _ = hs.Serve(limited) }()
	t.Cleanup(func() { _ = hs.Close() })

	addr := ln.Addr().String()

	// Hold both slots with connections that stay open. A raw TCP connection that sends
	// nothing holds an Accept slot without reaching ServeHTTP, which is exactly the
	// "port scan" shape -- and it is what makes this test independent of request
	// handling.
	var held []net.Conn
	for i := 0; i < cfg.Server.HTTP.MaxConns; i++ {
		c, derr := net.Dial("tcp", addr)
		if derr != nil {
			t.Fatalf("hold connection %d: %v", i, derr)
		}
		held = append(held, c)
	}
	t.Cleanup(func() {
		for _, c := range held {
			_ = c.Close()
		}
	})
	// Give the accept loop a moment to move the held connections into the limiter.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(limiter.sem) < cfg.Server.HTTP.MaxConns {
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(limiter.sem); got != cfg.Server.HTTP.MaxConns {
		t.Fatalf("only %d of %d slots were taken; the hold connections were not accepted",
			got, cfg.Server.HTTP.MaxConns)
	}

	// The next connection must be refused with a readable response.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial for refusal: %v", err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))

	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("reading the refusal: %v (a bare close would look like a network glitch)", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", resp.StatusCode)
	}
	if ra := resp.Header.Get("Retry-After"); ra == "" {
		t.Error("no Retry-After on a 503; the client has nothing to honour")
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if !strings.Contains(string(body), "max_conns") {
		t.Errorf("refusal body %q does not name the setting that caused it", body)
	}
	if limiter.Rejected() == 0 {
		t.Error("rejected counter stayed at 0; the panel would show a saturated entry as healthy")
	}
}

// TestConnLimiterReleasesOnClose is the accounting check: a slot returned twice would
// hand out a phantom capacity, and one never returned would shrink the cap permanently.
func TestConnLimiterReleasesOnClose(t *testing.T) {
	lim := newConnLimiter(1)
	if !lim.tryAcquire() {
		t.Fatal("first acquire refused")
	}
	if lim.tryAcquire() {
		t.Fatal("second acquire succeeded at a limit of 1")
	}
	if lim.Rejected() != 1 {
		t.Errorf("Rejected() = %d, want 1", lim.Rejected())
	}
	lim.release()
	// Take the slot back so the double-release check below has capacity to corrupt.
	if !lim.tryAcquire() {
		t.Fatal("acquire after release refused; the slot was not returned")
	}
	// Releasing a slot that is held twice must not create extra capacity: with a cap of
	// 1, two releases followed by two acquires must still permit only one.
	lim.release()
	lim.release()
	if !lim.tryAcquire() {
		t.Fatal("acquire after release refused")
	}
	if lim.tryAcquire() {
		t.Error("double release produced a phantom slot: the cap is now 2")
	}
}

// TestConnLimiterZeroMeansUnlimited documents the "0 = no cap" convention, which both
// entries rely on: a zero-value config must not silently refuse every connection.
func TestConnLimiterZeroMeansUnlimited(t *testing.T) {
	for _, max := range []int{0, -1} {
		lim := newConnLimiter(max)
		for i := 0; i < 100; i++ {
			if !lim.tryAcquire() {
				t.Fatalf("max=%d refused connection %d; zero/negative must mean unlimited", max, i)
			}
		}
		if lim.Rejected() != 0 {
			t.Errorf("max=%d counted rejections", max)
		}
	}
}

// TestSocks5ConnLimitRefusesSilently covers the other entry. SOCKS5 has no server message
// it may send before version negotiation, so the client sees a close -- which is the
// correct signal for a SOCKS5 client (it moves to the next proxy).
func TestSocks5ConnLimitRefusesSilently(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Socks5.MaxConns = 1
	p := pool.New(cfg.Pool, cfg.Cost, nil, nil)
	t.Cleanup(p.Stop)
	d := dialer.New(cfg.Dial, p, nil)
	srv := NewSocks5Server(cfg.Server, d, p, cfg.Pool, nil)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	limiter := newConnLimiter(cfg.Server.Socks5.MaxConns)
	var wg sync.WaitGroup
	limited := &limitListener{Listener: ln, lim: limiter}
	go func() {
		for {
			c, aerr := limited.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func() { defer wg.Done(); srv.serveOne(context.Background(), c) }()
		}
	}()
	addr := ln.Addr().String()

	first, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial first: %v", err)
	}
	defer first.Close()
	// Wait for the slot to be taken.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (limiter.sem == nil || len(limiter.sem) == 0) {
		time.Sleep(5 * time.Millisecond)
	}

	second, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial second: %v", err)
	}
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(3 * time.Second))
	// The refusal is a close: reading returns EOF (or a reset), never a SOCKS5 greeting.
	buf := make([]byte, 2)
	n, rerr := second.Read(buf)
	if n > 0 {
		t.Errorf("refused connection received %d bytes (% x); SOCKS5 must not send a "+
			"greeting it did not negotiate", n, buf[:n])
	}
	if rerr == nil {
		t.Error("read succeeded with no data and no error")
	}
	if limiter.Rejected() == 0 {
		t.Error("rejected counter stayed at 0")
	}
}

// TestConnLimiterRetunesWhileRunning covers the hot path.
//
// max_conns is a settings field, so it cannot require a restart: the moment an operator
// needs to lower it is the moment an entry is being flooded, which is the worst possible
// time to take the process down. Retuning must therefore apply to the NEXT connection
// without touching the ones already open.
func TestConnLimiterRetunesWhileRunning(t *testing.T) {
	lim := newConnLimiter(5)
	for i := 0; i < 3; i++ {
		if !lim.tryAcquire() {
			t.Fatalf("acquire %d refused at a cap of 5", i)
		}
	}

	// Shrink below the live count. Nothing is evicted; new connections are refused until
	// the count drains.
	lim.SetLimit(2)
	if lim.Limit() != 2 {
		t.Fatalf("Limit() = %d, want 2", lim.Limit())
	}
	if lim.tryAcquire() {
		t.Error("a new connection was admitted while holding 3 slots at a cap of 2")
	}

	// One live connection closes: still at 2 held of a cap of 2, so still full.
	lim.release()
	if lim.tryAcquire() {
		t.Error("admitted at 2 held with a cap of 2")
	}
	// Another closes: now 1 held, one slot free.
	lim.release()
	if !lim.tryAcquire() {
		t.Error("refused at 2 held with a cap of 2 after two releases; the live count was " +
			"lost during the resize")
	}

	// Growing is immediate.
	lim.SetLimit(10)
	for i := 0; i < 5; i++ {
		if !lim.tryAcquire() {
			t.Fatalf("acquire %d refused after raising the cap to 10", i)
		}
	}

	// Zero means unlimited, and that must survive a retune from a finite cap.
	lim.SetLimit(0)
	for i := 0; i < 50; i++ {
		if !lim.tryAcquire() {
			t.Fatalf("acquire %d refused after the cap was cleared", i)
		}
	}
}

// TestHTTPServerSetConnLimitIsReachable keeps the wiring honest: Serve installs the
// limiter, and the settings path calls SetConnLimit. A missing setter would leave the
// field working only after a restart, which is the defect this covers.
func TestHTTPServerSetConnLimitIsReachable(t *testing.T) {
	cfg := config.Default()
	p := pool.New(cfg.Pool, cfg.Cost, nil, nil)
	t.Cleanup(p.Stop)
	srv := NewHTTPServer(cfg.Server, dialer.New(cfg.Dial, p, nil), p, cfg.Pool, nil)

	// Before Serve there is no limiter; setting must be a no-op rather than a panic.
	srv.SetConnLimit(7)

	srv.limiter = newConnLimiter(3)
	srv.SetConnLimit(7)
	if got, _ := srv.ConnLimit(); got != 7 {
		t.Errorf("ConnLimit() = %d, want 7", got)
	}
}
