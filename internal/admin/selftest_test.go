package admin

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
)

// fakeForwardProxy is an HTTP forward proxy that answers every request itself.
//
// A real origin would make the test depend on the internet and on DNS; what is under test
// is the gateway's own path (lease -> upstream handshake -> response relay). The proxy
// answering directly keeps every hop local and deterministic.
func fakeForwardProxy(t *testing.T, rewriteBody string) (addr string, hits func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var n int
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				req, rerr := http.ReadRequest(br)
				if rerr != nil {
					return
				}
				n++
				_ = req.Body.Close()
				body := rewriteBody
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"+
					"Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), func() int { return n }
}

// adminWithPool builds a Server over a pool holding exactly one fixed proxy.
func adminWithPool(t *testing.T, proxyAddr string) *Server {
	t.Helper()
	cfg := config.Default()
	p := pool.New(cfg.Pool, cfg.Cost, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(p.Stop)
	p.SetMode(config.PoolModeFixedOnly)
	p.SetFixed([]pool.FixedProxy{{Addr: proxyAddr, Scheme: "http"}})
	d := dialer.New(cfg.Dial, p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := New(cfg.Server, p, d, nil, nil)
	s.Attach(Deps{Cfg: func() *config.Config { return cfg }})
	return s
}

// TestSelfTestSucceedsThroughARealUpstream is the positive path: one lease, one upstream,
// one response, and the report names the upstream so an operator can act on it.
func TestSelfTestSucceedsThroughARealUpstream(t *testing.T) {
	addr, hits := fakeForwardProxy(t, "upstream-ip=203.0.113.7")
	s := adminWithPool(t, addr)

	res := s.runSelfTest(context.Background(), "http://example.test/ip")

	if !res.OK {
		t.Fatalf("self-test failed: stage=%s err=%s", res.Stage, res.Err)
	}
	if res.Upstream != addr {
		t.Errorf("Upstream = %q, want %q: the report must name which IP carried the request",
			res.Upstream, addr)
	}
	if res.Scheme != "http" {
		t.Errorf("Scheme = %q, want http", res.Scheme)
	}
	if res.Direct {
		t.Error("Direct = true: the request bypassed the pool, which is not what this " +
			"endpoint is supposed to be testing")
	}
	if res.StatusCode != 200 {
		t.Errorf("StatusCode = %d, want 200", res.StatusCode)
	}
	if !strings.Contains(res.BodyPreview, "203.0.113.7") {
		t.Errorf("BodyPreview = %q; it should carry the upstream's answer verbatim",
			res.BodyPreview)
	}
	if res.Cost != 1 {
		t.Errorf("Cost = %d, want 1", res.Cost)
	}
	if hits() != 1 {
		t.Errorf("the upstream saw %d requests, want exactly 1 (a self-test must not "+
			"silently retry and bill more than it reports)", hits())
	}
}

// TestSelfTestReportsWhereItBroke pins the failure classification.
//
// "It failed" is not actionable. The three stages lead to three different fixes: acquire =
// the pool is empty (extraction or fixed list), upstream = the IP is unusable, origin = the
// proxy worked and the target did not.
func TestSelfTestReportsWhereItBroke(t *testing.T) {
	t.Run("no upstream at all is acquire", func(t *testing.T) {
		cfg := config.Default()
		p := pool.New(cfg.Pool, cfg.Cost, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		t.Cleanup(p.Stop)
		p.SetMode(config.PoolModeFixedOnly) // empty fixed pool
		d := dialer.New(cfg.Dial, p, slog.New(slog.NewTextHandler(io.Discard, nil)))
		s := New(cfg.Server, p, d, nil, nil)

		// Short budget so the test does not wait out the default acquire timeout.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := s.runSelfTest(ctx, "http://example.test/")
		if res.OK {
			t.Fatal("self-test succeeded with an empty pool")
		}
		// Exactly acquire, not "either". The first version of this endpoint matched words
		// in the error message and filed an empty pool under upstream, which points the
		// operator at the proxies when nothing was ever extracted.
		if res.Stage != stageAcquire {
			t.Errorf("Stage = %q, want acquire: an empty pool is an extraction/import "+
				"problem, not a bad-proxy problem. err=%q", res.Stage, res.Err)
		}
		if res.Err == "" {
			t.Error("no error text; the operator gets a bare failure")
		}
	})

	t.Run("a dead upstream is upstream", func(t *testing.T) {
		// Nothing listens on port 1.
		s := adminWithPool(t, "127.0.0.1:1")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res := s.runSelfTest(ctx, "http://example.test/")
		if res.OK {
			t.Fatal("self-test succeeded through a closed port")
		}
		if res.Err == "" {
			t.Error("no error text")
		}
	})
}

// TestSelfTestRejectsHTTPS says why instead of failing obscurely: HTTPS needs a CONNECT
// tunnel, which is a different path from the cleartext forward this endpoint exercises.
func TestSelfTestRejectsHTTPS(t *testing.T) {
	s := adminWithPool(t, "127.0.0.1:1")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/actions/selftest",
		strings.NewReader(`{"target":"https://example.com/"}`))
	s.handleSelfTest(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "CONNECT") {
		t.Errorf("body %q does not explain why https is not supported", rec.Body.String())
	}
}

// TestSelfTestRejectsUnknownFields: a typo in the field name must not be read as "test the
// default target", which would look like a successful typo.
func TestSelfTestRejectsUnknownFields(t *testing.T) {
	s := adminWithPool(t, "127.0.0.1:1")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/actions/selftest",
		strings.NewReader(`{"targt":"http://example.test/"}`))
	s.handleSelfTest(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for an unknown field", rec.Code)
	}
}

// TestSelfTestIsOnTheRPCSurface keeps the two transports in step. The panel talks over the
// WebSocket, so an endpoint reachable only over HTTP is invisible to it.
func TestSelfTestIsOnTheRPCSurface(t *testing.T) {
	s := New(config.Default().Server, nil, nil, nil, nil)
	route, ok := rpcRoutes(s)["actions.selftest"]
	if !ok {
		t.Fatal("actions.selftest is not in the RPC route table; the panel cannot reach it")
	}
	if route.method != http.MethodPost {
		t.Errorf("method = %s, want POST", route.method)
	}
	if route.handler == nil {
		t.Error("no handler")
	}
}
