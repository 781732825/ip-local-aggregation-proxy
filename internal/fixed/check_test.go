package fixed

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeHTTPProxy starts a TCP listener that answers CONNECT with the given status,
// optionally requiring a Proxy-Authorization header.
func fakeHTTPProxy(t *testing.T, status int, wantAuth string) (addr string, hits *int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	var mu sync.Mutex
	count := int32(0)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				mu.Lock()
				count++
				mu.Unlock()
				br := bufio.NewReader(c)
				auth := ""
				// Read the CONNECT request headers.
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimSpace(line)
					if trimmed == "" {
						break
					}
					if strings.HasPrefix(strings.ToLower(trimmed), "proxy-authorization:") {
						auth = strings.TrimSpace(trimmed[len("proxy-authorization:"):])
					}
				}
				if wantAuth != "" && !strings.Contains(auth, wantAuth) {
					fmt.Fprintf(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
					return
				}
				fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n",
					status, statusText(status))
			}(c)
		}
	}()
	return ln.Addr().String(), &count
}

func statusText(code int) string {
	switch code {
	case 200:
		return "Connection established"
	case 407:
		return "Proxy Authentication Required"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	}
	return "Status"
}

// fakeSocks5Proxy answers the SOCKS5 handshake, optionally requiring auth.
func fakeSocks5Proxy(t *testing.T, requireAuth bool, user, pass string, reply byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				head := make([]byte, 2)
				if _, err := readFull(c, head); err != nil {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := readFull(c, methods); err != nil {
					return
				}
				chosen := byte(0x00)
				if requireAuth {
					chosen = 0x02
					ok := false
					for _, m := range methods {
						if m == 0x02 {
							ok = true
						}
					}
					if !ok {
						c.Write([]byte{0x05, 0xFF})
						return
					}
				}
				c.Write([]byte{0x05, chosen})
				if chosen == 0x02 {
					// RFC 1929: VER, ULEN, UNAME, PLEN, PASSWD
					b := make([]byte, 2)
					if _, err := readFull(c, b); err != nil {
						return
					}
					u := make([]byte, int(b[1]))
					if _, err := readFull(c, u); err != nil {
						return
					}
					p := make([]byte, 1)
					if _, err := readFull(c, p); err != nil {
						return
					}
					pw := make([]byte, int(p[0]))
					if _, err := readFull(c, pw); err != nil {
						return
					}
					if string(u) != user || string(pw) != pass {
						c.Write([]byte{0x01, 0x01})
						return
					}
					c.Write([]byte{0x01, 0x00})
				}
				// CONNECT request: VER CMD RSV ATYP ...
				req := make([]byte, 4)
				if _, err := readFull(c, req); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					io_discard(c, 4)
				case 0x03:
					l := make([]byte, 1)
					if _, err := readFull(c, l); err != nil {
						return
					}
					io_discard(c, int(l[0]))
				case 0x04:
					io_discard(c, 16)
				}
				io_discard(c, 2) // port
				// Reply with a bound address of 0.0.0.0:0.
				c.Write([]byte{0x05, reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}(c)
		}
	}()
	return ln.Addr().String()
}

func readFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func io_discard(c net.Conn, n int) {
	buf := make([]byte, n)
	_, _ = readFull(c, buf)
}

// TestCheckHTTPConnect200IsOK: the only thing that proves a proxy works.
func TestCheckHTTPConnect200IsOK(t *testing.T) {
	addr, _ := fakeHTTPProxy(t, 200, "")
	p := Proxy{Scheme: "http", Addr: addr}
	res := Check(context.Background(), p, CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
	if !res.OK {
		t.Fatalf("a working proxy was reported dead: %s", res.Error)
	}
	// Latency is deliberately not asserted as > 0. On Windows the monotonic clock
	// resolution is coarse enough that a loopback CONNECT round trip often measures
	// as exactly 0 -- measured at ~2e6 of 2e6 iterations on this machine. Asserting
	// "recorded a non-zero latency" therefore tested the platform clock, not the
	// checker, and failed intermittently. What matters is that the measurement is
	// bounded by the timeout rather than hanging.
	if res.Latency < 0 || res.Latency > 2*time.Second {
		t.Errorf("latency out of range: %v", res.Latency)
	}
}

// TestCheckHTTPConnect503IsDead is the failure this whole checker exists for: the
// TCP port accepts, so a TCP-only check calls it healthy, and every request through
// it fails with 503.
func TestCheckHTTPConnect503IsDead(t *testing.T) {
	addr, hits := fakeHTTPProxy(t, 503, "")
	p := Proxy{Scheme: "http", Addr: addr}

	tcp := Check(context.Background(), p, CheckConfig{Depth: DepthTCP, Timeout: 2 * time.Second})
	if !tcp.OK {
		t.Fatalf("tcp depth should pass on an open port: %s", tcp.Error)
	}

	proto := Check(context.Background(), p, CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
	if proto.OK {
		t.Fatal("protocol depth accepted a 503 proxy; that is the whole reason tcp-only is not the default")
	}
	if !strings.Contains(proto.Error, "503") {
		t.Errorf("error does not mention the status: %q", proto.Error)
	}
	if *hits == 0 {
		t.Error("no CONNECT was sent")
	}
}

// TestCheckHTTPAuthIsSent: a proxy that requires a login must be checked *with*
// the login, or every authenticated proxy gets retired on the first pass.
func TestCheckHTTPAuthIsSent(t *testing.T) {
	want := base64.StdEncoding.EncodeToString([]byte("bob:s3cret"))
	addr, _ := fakeHTTPProxy(t, 200, want)

	// Without credentials: 407, dead.
	bare := Check(context.Background(), Proxy{Scheme: "http", Addr: addr},
		CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
	if bare.OK {
		t.Fatal("a proxy requiring auth passed without credentials")
	}
	if !strings.Contains(bare.Error, "认证") {
		t.Errorf("error does not mention authentication: %q", bare.Error)
	}

	// With credentials: alive.
	authed := Check(context.Background(),
		Proxy{Scheme: "http", Addr: addr, User: "bob", Pass: "s3cret"},
		CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
	if !authed.OK {
		t.Fatalf("a working authenticated proxy was reported dead: %s", authed.Error)
	}
}

// TestCheckSocks5 covers no-auth, with-auth, wrong-password and refusal.
func TestCheckSocks5(t *testing.T) {
	t.Run("no auth", func(t *testing.T) {
		addr := fakeSocks5Proxy(t, false, "", "", 0x00)
		res := Check(context.Background(), Proxy{Scheme: "socks5", Addr: addr},
			CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
		if !res.OK {
			t.Fatalf("dead: %s", res.Error)
		}
	})

	t.Run("with auth", func(t *testing.T) {
		addr := fakeSocks5Proxy(t, true, "u", "p", 0x00)
		res := Check(context.Background(),
			Proxy{Scheme: "socks5", Addr: addr, User: "u", Pass: "p"},
			CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
		if !res.OK {
			t.Fatalf("a working authenticated SOCKS5 proxy was reported dead: %s", res.Error)
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		addr := fakeSocks5Proxy(t, true, "u", "p", 0x00)
		res := Check(context.Background(),
			Proxy{Scheme: "socks5", Addr: addr, User: "u", Pass: "wrong"},
			CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
		if res.OK {
			t.Fatal("a wrong password was accepted")
		}
		if !strings.Contains(res.Error, "密码") {
			t.Errorf("error does not mention the password: %q", res.Error)
		}
	})

	t.Run("no credentials configured", func(t *testing.T) {
		addr := fakeSocks5Proxy(t, true, "u", "p", 0x00)
		res := Check(context.Background(), Proxy{Scheme: "socks5", Addr: addr},
			CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
		if res.OK {
			t.Fatal("a proxy requiring auth passed without credentials")
		}
		if !strings.Contains(res.Error, "认证") && !strings.Contains(res.Error, "账号") {
			t.Errorf("unhelpful error: %q", res.Error)
		}
	})

	t.Run("connect refused by policy", func(t *testing.T) {
		addr := fakeSocks5Proxy(t, false, "", "", 0x02)
		res := Check(context.Background(), Proxy{Scheme: "socks5", Addr: addr},
			CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
		if res.OK {
			t.Fatal("reply 0x02 was accepted")
		}
		if !strings.Contains(res.Error, "规则") {
			t.Errorf("error does not explain the refusal: %q", res.Error)
		}
	})
}

// TestCheckTimeoutIsBounded: a proxy that accepts TCP and then goes silent must be
// reported in roughly the configured timeout, not left hanging.
func TestCheckTimeoutIsBounded(t *testing.T) {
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
			// Accept and never answer: the classic "dead but listening" proxy.
			defer c.Close()
		}
	}()

	start := time.Now()
	res := Check(context.Background(),
		Proxy{Scheme: "http", Addr: ln.Addr().String()},
		CheckConfig{Depth: DepthProtocol, Timeout: 300 * time.Millisecond})
	elapsed := time.Since(start)

	if res.OK {
		t.Fatal("a silent proxy was reported healthy")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("check took %s with a 300ms timeout", elapsed)
	}
}

// TestCheckRefusedPortIsFastAndClear: a closed port is the most common case and must
// produce an actionable message rather than a raw syscall string.
func TestCheckRefusedPortIsFastAndClear(t *testing.T) {
	// Bind then close to get a port nothing listens on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	res := Check(context.Background(), Proxy{Scheme: "http", Addr: addr},
		CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second})
	if res.OK {
		t.Fatal("a closed port was reported healthy")
	}
	if res.Error == "" {
		t.Fatal("no error message")
	}
}

// TestCheckerRunReportsProgressAndResults drives a batch and checks the counters,
// since the panel's progress bar reads them directly.
func TestCheckerRunReportsProgressAndResults(t *testing.T) {
	ok, _ := fakeHTTPProxy(t, 200, "")
	bad, _ := fakeHTTPProxy(t, 503, "")

	list := []Proxy{
		{Scheme: "http", Addr: ok},
		{Scheme: "http", Addr: bad},
	}
	c := NewChecker()

	var mu sync.Mutex
	seen := 0
	results := c.Run(context.Background(), list,
		CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second, Concurrency: 2},
		func(Result) {
			mu.Lock()
			seen++
			mu.Unlock()
		})

	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	var oks, fails int
	for _, r := range results {
		if r.OK {
			oks++
		} else {
			fails++
		}
	}
	if oks != 1 || fails != 1 {
		t.Errorf("ok=%d fail=%d, want 1 and 1", oks, fails)
	}
	if seen != 2 {
		t.Errorf("onResult called %d times, want 2", seen)
	}

	prog := c.Progress()
	if prog.Total != 2 || prog.Done != 2 || prog.OK != 1 || prog.Failed != 1 {
		t.Errorf("progress = %+v", prog)
	}
	if prog.Running {
		t.Error("progress still says running after a finished run")
	}
}

// TestCheckerRefusesAConcurrentRun: two full runs would double the traffic and race
// on results.
func TestCheckerRefusesAConcurrentRun(t *testing.T) {
	slow, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	go func() {
		for {
			c, err := slow.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	c := NewChecker()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(context.Background(),
			[]Proxy{{Scheme: "http", Addr: slow.Addr().String()}},
			CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second}, nil)
	}()
	// Wait for the run to start.
	deadline := time.Now().Add(2 * time.Second)
	for !c.Running() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	second := c.Run(context.Background(),
		[]Proxy{{Scheme: "http", Addr: slow.Addr().String()}},
		CheckConfig{Depth: DepthProtocol, Timeout: 2 * time.Second}, nil)
	if second != nil {
		t.Error("a second concurrent run was accepted")
	}
	<-done
}

// TestCheckerCancelStopsTheRun: with a few hundred proxies, an operator needs a way
// out without killing the process.
func TestCheckerCancelStopsTheRun(t *testing.T) {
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
			defer c.Close()
		}
	}()

	list := make([]Proxy, 50)
	for i := range list {
		list[i] = Proxy{Scheme: "http", Addr: ln.Addr().String()}
	}

	c := NewChecker()
	go func() {
		time.Sleep(100 * time.Millisecond)
		c.Cancel()
	}()

	start := time.Now()
	results := c.Run(context.Background(), list,
		CheckConfig{Depth: DepthProtocol, Timeout: 5 * time.Second, Concurrency: 2}, nil)
	elapsed := time.Since(start)

	if elapsed > 4*time.Second {
		t.Errorf("cancel did not take effect quickly: %s", elapsed)
	}
	// Whatever finished is still reported.
	if len(results) > len(list) {
		t.Errorf("more results than proxies")
	}
	set := map[string]struct{}{}
	for _, r := range results {
		if _, dup := set[r.Key]; dup {
			t.Errorf("duplicate result for %s", r.Key)
		}
		set[r.Key] = struct{}{}
	}
}

// TestCancelKeepsFinishedResultsInResults is the regression test for a cancelled run
// reporting zero results.
//
// The probes that were already in flight when Cancel landed do finish and do persist
// via onResult, but the cancel path returned before assigning c.results. Results()
// then returned an empty slice, so the panel showed "已中止" with nothing in it while
// the fixed-proxy table showed the failures -- two views of the same run disagreeing.
//
// The addresses must be unroutable and the timeout long, so Cancel genuinely lands
// while probes are in flight. With instantly-refused addresses every probe finishes
// first and the slow path is never taken, which is what made the first version of
// this test stay green with the assignment removed.
func TestCancelKeepsFinishedResultsInResults(t *testing.T) {
	const n = 40
	list := make([]Proxy, 0, n)
	for i := 0; i < n; i++ {
		list = append(list, Proxy{
			Scheme: "http",
			Addr:   "10.255.255." + itoaSmall(i+1) + ":9",
		})
	}

	chk := NewChecker()
	go func() {
		time.Sleep(80 * time.Millisecond)
		chk.Cancel()
	}()

	var persisted atomic.Int64
	results := chk.Run(context.Background(), list,
		CheckConfig{Depth: DepthTCP, Timeout: 5 * time.Second, Concurrency: 4},
		func(Result) { persisted.Add(1) })

	kept := chk.Results()
	if len(kept) == 0 {
		t.Fatalf("a cancelled run kept no results at all (onResult saw %d)", persisted.Load())
	}
	if int64(len(kept)) != persisted.Load() {
		t.Errorf("Results() has %d entries but %d results were delivered to onResult; "+
			"a cancelled run must not hide finished work", len(kept), persisted.Load())
	}
	if len(results) != len(kept) {
		t.Errorf("Run returned %d results but Results() holds %d", len(results), len(kept))
	}
	if progress := chk.Progress(); !progress.Cancelled {
		t.Error("progress does not report the run as cancelled")
	}
}

func itoaSmall(i int) string {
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
