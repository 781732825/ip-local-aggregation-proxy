package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/entry"
	"ipproxy/internal/pool"
	"ipproxy/internal/source"
)

// upstreamKind describes a fake short-lived proxy's behaviour.
type upstreamKind int

const (
	upstreamOK upstreamKind = iota
	upstreamBlackhole
	upstream503
)

// startUpstream runs a fake proxy and returns its address.
func startUpstream(t *testing.T, kind upstreamKind, hits *int32) string {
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
			if hits != nil {
				atomic.AddInt32(hits, 1)
			}
			go func() {
				defer c.Close()
				switch kind {
				case upstreamBlackhole:
					io.Copy(io.Discard, c) // never answer
					return
				case upstream503:
					buf := make([]byte, 512)
					c.SetReadDeadline(time.Now().Add(2 * time.Second))
					c.Read(buf)
					// Real provider proxies are Squid; mirror its signature so the
					// dialer can tell "proxy broke" from "origin answered 503".
					io.WriteString(c, "HTTP/1.1 503 Service Unavailable\r\n"+
						"Content-Length: 0\r\nProxy-Agent: squid/3.5.20\r\n"+
						"X-Squid-Error: ERR_CONNECT_FAIL 111\r\n\r\n")
					return
				}
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method == http.MethodConnect {
					// Behave like a real proxy: dial the target and relay both ways.
					origin, derr := net.Dial("tcp", req.Host)
					if derr != nil {
						io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
						return
					}
					defer origin.Close()
					io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
					go io.Copy(origin, br)
					io.Copy(c, origin)
					return
				}

				body := "ORIGIN-OK"
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			}()
		}
	}()
	return ln.Addr().String()
}

// startExtraction serves a plain ip:port list, mimicking a real provider.
func startExtraction(t *testing.T, addrs func() []string, calls *int32) string {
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
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				if calls != nil {
					atomic.AddInt32(calls, 1)
				}
				var body string
				for _, a := range addrs() {
					body += a + "\r\n"
				}
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			}()
		}
	}()
	return ln.Addr().String()
}

// buildStack wires pool + dialer + HTTP entry against a fake extraction API.
func buildStack(t *testing.T, extractionURL string, mutate func(*config.Config)) (*entry.HTTPServer, *pool.Pool) {
	t.Helper()
	cfg := config.Default()
	one := true
	cfg.Sources = []config.Source{{
		Name: "fake", Type: "generic", Enabled: &one, Scheme: "http",
		URL:     extractionURL,
		Parse:   config.Parse{Kind: "lines", Regex: `(\d{1,3}(?:\.\d{1,3}){3}):(\d+)`},
		TTL:     config.Duration{Duration: 30 * time.Minute},
		Timeout: config.Duration{Duration: 3 * time.Second},
	}}
	cfg.Pool.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	cfg.Pool.Refill.LowWatermark = 1
	cfg.Pool.AcquireTimeout = config.Duration{Duration: time.Second}
	cfg.Dial.TotalTimeout = config.Duration{Duration: 2 * time.Second}
	cfg.Dial.TCPTimeout = config.Duration{Duration: 300 * time.Millisecond}
	cfg.Dial.AttemptTimeout = config.Duration{Duration: 2 * time.Second}
	cfg.Dial.HedgeDelay = config.Duration{Duration: 120 * time.Millisecond}
	cfg.Dial.MaxAttempts = 3
	if mutate != nil {
		mutate(cfg)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srcs, err := source.Compile(cfg.Sources)
	if err != nil {
		t.Fatal(err)
	}
	p := pool.New(cfg.Pool, cfg.Cost, srcs, log)
	t.Cleanup(p.Stop)
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("warm refill: %v", err)
	}
	d := dialer.New(cfg.Dial, p, log)
	return entry.NewHTTPServer(cfg.Server, d, p, cfg.Pool, log), p
}

func serveEntry(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func proxiedGet(t *testing.T, proxyAddr, target string, timeout time.Duration) (int, string, time.Duration, error) {
	t.Helper()
	u := mustParse("http://" + proxyAddr)
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(u),
			DisableKeepAlives:  true,
			DisableCompression: true,
		},
	}
	start := time.Now()
	resp, err := client.Get(target)
	if err != nil {
		return 0, "", time.Since(start), err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(body), time.Since(start), nil
}

// TestEndToEndHedgeWinsWithGoodUpstreamInBatch is the core acceptance scenario:
// the provider hands out one black-holed IP and one that answers a proxy error,
// plus a working one. The client must still get a 200 inside the budget because
// the dialer races several IPs instead of trying them one by one.
func TestEndToEndHedgeWinsWithGoodUpstreamInBatch(t *testing.T) {
	var okHits, blackHits, s503Hits int32
	okAddr := startUpstream(t, upstreamOK, &okHits)
	blackAddr := startUpstream(t, upstreamBlackhole, &blackHits)
	s503Addr := startUpstream(t, upstream503, &s503Hits)

	api := startExtraction(t, func() []string {
		return []string{blackAddr, s503Addr, okAddr}
	}, nil)

	h, p := buildStack(t, "http://"+api+"/get?num={num}", nil)
	entryAddr := serveEntry(t, h)

	code, body, elapsed, err := proxiedGet(t, entryAddr, "http://origin.example/x", 5*time.Second)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if code != 200 {
		t.Fatalf("status = %d, want 200 (body=%q)", code, body)
	}
	if body != "ORIGIN-OK" {
		t.Errorf("body = %q", body)
	}
	if elapsed > 2500*time.Millisecond {
		t.Errorf("took %v; must stay inside the configured budget", elapsed)
	}
	// The working upstream must never be penalised by its neighbours' failures.
	snap := p.Snapshot()
	for _, e := range snap.Entries {
		if e.Addr == okAddr && e.State == "bad" {
			t.Errorf("working upstream was retired: %+v", e)
		}
	}
}

// TestEndToEndRecoversAsProviderRotates covers the realistic sequence: the first
// batch is entirely dead, the next extraction returns a working IP. The first
// request must fail fast (no hang), the second must succeed.
func TestEndToEndRecoversAsProviderRotates(t *testing.T) {
	var blackHits int32
	blackAddr := startUpstream(t, upstreamBlackhole, &blackHits)
	var okHits int32
	okAddr := startUpstream(t, upstreamOK, &okHits)

	var phase atomic.Int32
	api := startExtraction(t, func() []string {
		if phase.Load() == 0 {
			return []string{blackAddr}
		}
		return []string{okAddr}
	}, nil)

	h, p := buildStack(t, "http://"+api+"/get?num={num}", func(c *config.Config) {
		c.Dial.TotalTimeout = config.Duration{Duration: 700 * time.Millisecond}
		c.Pool.Refill.LowWatermark = 1
		c.Pool.Health.MaxFails = 1
	})
	entryAddr := serveEntry(t, h)

	code, _, elapsed, err := proxiedGet(t, entryAddr, "http://origin.example/x", 5*time.Second)
	if err != nil {
		t.Fatalf("first request: %v", err)
	}
	if code != http.StatusBadGateway {
		t.Fatalf("first status = %d, want 502 while the only IP is dead", code)
	}
	if elapsed > 1500*time.Millisecond {
		t.Errorf("first request took %v; a dead IP must fail fast", elapsed)
	}

	phase.Store(1)
	// Force a refill the way the background loop would.
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}

	code2, body2, elapsed2, err := proxiedGet(t, entryAddr, "http://origin.example/x", 5*time.Second)
	if err != nil {
		t.Fatalf("second request: %v", err)
	}
	if code2 != 200 || body2 != "ORIGIN-OK" {
		t.Fatalf("second status = %d body=%q, want 200 ORIGIN-OK", code2, body2)
	}
	if elapsed2 > 2500*time.Millisecond {
		t.Errorf("second request took %v", elapsed2)
	}
}

// TestEndToEndAllDeadFailsWithinBudget asserts the client never hangs.
func TestEndToEndAllDeadFailsWithinBudget(t *testing.T) {
	var a, b int32
	d1 := startUpstream(t, upstreamBlackhole, &a)
	d2 := startUpstream(t, upstream503, &b)
	api := startExtraction(t, func() []string { return []string{d1, d2} }, nil)

	h, _ := buildStack(t, "http://"+api+"/get?num={num}", func(c *config.Config) {
		c.Dial.TotalTimeout = config.Duration{Duration: 800 * time.Millisecond}
		c.Pool.Health.MaxFails = 5
	})
	entryAddr := serveEntry(t, h)

	code, _, elapsed, err := proxiedGet(t, entryAddr, "http://origin.example/x", 6*time.Second)
	if err != nil {
		t.Fatalf("client error: %v", err)
	}
	if code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", code)
	}
	if elapsed > 1500*time.Millisecond {
		t.Errorf("took %v; a dead pool must fail fast, not hang", elapsed)
	}
}

// TestEndToEndHTTPSConnectTunnel exercises a real TLS handshake through the
// CONNECT path, including the first-byte TLS check.
func TestEndToEndHTTPSConnectTunnel(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secure-ok")
	}))
	defer origin.Close()

	var hits int32
	okAddr := startUpstream(t, upstreamOK, &hits)
	api := startExtraction(t, func() []string { return []string{okAddr} }, nil)
	h, p := buildStack(t, "http://"+api+"/get?num={num}", nil)
	entryAddr := serveEntry(t, h)

	proxyURL := mustParse("http://" + entryAddr)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
		},
	}
	resp, err := client.Get("https://" + origin.Listener.Addr().String() + "/")
	if err != nil {
		t.Fatalf("GET through CONNECT: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "secure-ok" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if got := p.Snapshot().Counters.LeasesTotal; got != 1 {
		t.Errorf("one connection must cost exactly one lease, got %d", got)
	}
}

// TestEndToEndExtractionErrorSurfaces checks operator visibility for the most
// common failure: the whitelist rejection.
func TestEndToEndExtractionErrorSurfaces(t *testing.T) {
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
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				msg := "DB1.请先添加白名单：198.51.100.7"
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(msg), msg)
			}()
		}
	}()

	cfg := config.Default()
	one := true
	cfg.Sources = []config.Source{{
		Name: "fake", Enabled: &one, Scheme: "http",
		URL: "http://" + ln.Addr().String() + "/get?num={num}",
		Parse: config.Parse{Kind: "lines", Regex: `(\d{1,3}(?:\.\d{1,3}){3}):(\d+)`,
			ErrorPatterns: []string{`^DB1\.`}},
		Timeout: config.Duration{Duration: 2 * time.Second},
	}}
	srcs, err := source.Compile(cfg.Sources)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, srcs, log)
	defer p.Stop()

	err = p.ForceRefill(context.Background())
	if err == nil {
		t.Fatal("expected an extraction error")
	}
	msg := err.Error()
	if !contains(msg, "198.51.100.7") || !contains(msg, "白名单") {
		t.Errorf("error must tell the operator which IP to whitelist, got: %s", msg)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

var _ = os.Getenv
var _ sync.WaitGroup

func mustParse(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}
	return u
}
