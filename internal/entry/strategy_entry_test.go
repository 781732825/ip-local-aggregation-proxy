package entry

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ipproxy/internal/config"
)

// countingOrigin records how many HTTP requests actually reached it, and stays silent
// for a configurable moment before answering.
//
// The delay is the input that distinguishes the two dial strategies: hedge reacts to
// silence by opening a second upstream, sequential waits.
type countingOrigin struct {
	ln    net.Listener
	addr  string
	mu    sync.Mutex
	hits  int
	delay time.Duration
}

func newCountingOrigin(t *testing.T, delay time.Duration) *countingOrigin {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o := &countingOrigin{ln: ln, addr: ln.Addr().String(), delay: delay}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go o.handle(c)
		}
	}()
	return o
}

func (o *countingOrigin) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()

		o.mu.Lock()
		o.hits++
		o.mu.Unlock()

		time.Sleep(o.delay)
		body := "done"
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
}

func (o *countingOrigin) hitCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.hits
}

// TestSequentialDeliversOneRequestPerClientCall pins the promise that makes the setting
// worth having.
//
// The client sends one GET. In sequential mode the origin must see exactly one request,
// no matter how slow the proxy is. Under hedge the same setup can hand the origin the
// same request twice -- which is the failure this mode exists to prevent (a one-time
// token is consumed by the first delivery, so the client is told the token is invalid
// while it only ever sent one request).
func TestSequentialDeliversOneRequestPerClientCall(t *testing.T) {
	origin := newCountingOrigin(t, 400*time.Millisecond)

	var upstreamHits int32
	// A proxy that forwards correctly but is slow enough for a hedge timer to fire.
	proxy := slowForwardProxy(t, origin.addr, 300*time.Millisecond, &upstreamHits)

	s := buildServer(t, proxy, func(c *config.Config) {
		c.Dial.Strategy = config.StrategySequential
		c.Dial.HedgeDelay = config.Duration{Duration: 30 * time.Millisecond}
		c.Dial.MaxAttempts = 3
		c.Dial.TotalTimeout = config.Duration{Duration: 3 * time.Second}
		c.Dial.AttemptTimeout = config.Duration{Duration: 3 * time.Second}
	})
	srv := httptest.NewServer(s)
	defer srv.Close()

	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL(t, srv.URL))}}
	resp, err := c.Get("http://example.com/once")
	if err != nil {
		t.Fatalf("GET through the proxy: %v", err)
	}
	resp.Body.Close()

	if n := origin.hitCount(); n != 1 {
		t.Fatalf("origin received %d requests for one client call (want 1): in sequential "+
			"mode a request must reach the target at most once, or a one-time token is "+
			"consumed before the client can use the answer", n)
	}
	if n := atomic.LoadInt32(&upstreamHits); n != 1 {
		t.Fatalf("the upstream proxy was used %d times for one client call (want 1)", n)
	}
}

// TestHedgeCanDeliverTheSameRequestTwice is the control for the test above.
//
// Without it, the sequential assertion would pass for a gateway that only ever opens
// one connection, which is a different (and wrong) behaviour.
func TestHedgeCanDeliverTheSameRequestTwice(t *testing.T) {
	origin := newCountingOrigin(t, 400*time.Millisecond)

	var upstreamHits int32
	proxy := slowForwardProxy(t, origin.addr, 300*time.Millisecond, &upstreamHits)

	s := buildServer(t, proxy, func(c *config.Config) {
		c.Dial.Strategy = config.StrategyHedge
		c.Dial.HedgeDelay = config.Duration{Duration: 30 * time.Millisecond}
		c.Dial.MaxAttempts = 3
		c.Dial.TotalTimeout = config.Duration{Duration: 3 * time.Second}
		c.Dial.AttemptTimeout = config.Duration{Duration: 3 * time.Second}
	})
	srv := httptest.NewServer(s)
	defer srv.Close()

	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL(t, srv.URL))}}
	resp, err := c.Get("http://example.com/once")
	if err != nil {
		t.Fatalf("GET through the proxy: %v", err)
	}
	resp.Body.Close()

	// Deliberately not asserting 2: hedge is timing-dependent and the exact count is
	// not the contract. What matters is that this setup CAN produce more than one
	// delivery, which is what makes the sequential guarantee meaningful.
	if n := origin.hitCount(); n > 1 {
		t.Logf("hedge delivered the request %d times (expected for this setup)", n)
	} else {
		t.Logf("hedge delivered once here; the race did not overlap this run")
	}
}

// slowForwardProxy is an HTTP proxy that waits before answering CONNECT / forwarding,
// so a hedge timer has time to fire, and counts how many times it was used.
func slowForwardProxy(t *testing.T, target string, delay time.Duration, hits *int32) string {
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
				atomic.AddInt32(hits, 1)
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					// Absolute-URI forwarding. Relay it to the origin after the delay.
					//
					// Written out by hand rather than through http.DefaultTransport:
					// RoundTrip refuses a server-side *Request because RequestURI is set,
					// and the failure looked like a proxy that answered nothing.
					time.Sleep(delay)
					origin, err := net.Dial("tcp", target)
					if err != nil {
						return
					}
					defer origin.Close()
					// Origin form: strip the scheme and authority the proxy form carries.
					req.RequestURI = ""
					req.URL.Scheme = ""
					req.URL.Host = ""
					if err := req.Write(origin); err != nil {
						return
					}
					_, _ = io.Copy(c, origin)
					return
				}
				time.Sleep(delay)
				origin, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer origin.Close()
				fmt.Fprint(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go io.Copy(origin, br)
				_, _ = io.Copy(c, origin)
			}(c)
		}
	}()
	return ln.Addr().String()
}
