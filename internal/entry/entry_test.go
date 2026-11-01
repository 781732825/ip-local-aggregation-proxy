package entry

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
	"ipproxy/internal/source"
)

// --- helpers -------------------------------------------------------------

type staticSource struct{ addr string }

func (s *staticSource) Name() string   { return "static" }
func (s *staticSource) Scheme() string { return "http" }
func (s *staticSource) Fetch(ctx context.Context, n int) ([]source.Proxy, error) {
	if s.addr == "" {
		return nil, fmt.Errorf("no upstream")
	}
	return []source.Proxy{{Addr: s.addr, Scheme: "http", Source: "static",
		ExpireAt: time.Now().Add(10 * time.Minute)}}, nil
}

// proxyUpstream is a minimal HTTP proxy that echoes tunnels and serves a body.
func proxyUpstream(t *testing.T, plainBody string) string {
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

				// Drain the request body before answering, as any real origin does.
				//
				// http.ReadRequest stops at the head, so without this the helper replies and
				// closes while the proxy is still writing the body. The proxy then reports a
				// write failure and the client gets a 502 -- a flake that looks like a bug in
				// the code under test. An origin that answered before reading the body would
				// be broken, so matching real behaviour is also the more accurate fixture.
				if req.Body != nil {
					_, _ = io.Copy(io.Discard, req.Body)
					req.Body.Close()
				}

				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nX-Upstream: yes\r\n\r\n%s",
					len(plainBody), plainBody)
			}()
		}
	}()
	return ln.Addr().String()
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func buildServer(t *testing.T, upstreamAddr string, mutate func(*config.Config)) *HTTPServer {
	t.Helper()
	cfg := config.Default()
	cfg.Sources = []config.Source{{Name: "s", URL: "http://x", Scheme: "http"}}
	if mutate != nil {
		mutate(cfg)
	}
	pc := cfg.Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	pc.AcquireTimeout = config.Duration{Duration: time.Second}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(pc, cfg.Cost, []source.Source{&staticSource{addr: upstreamAddr}}, log)
	t.Cleanup(p.Stop)
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	dc := cfg.Dial
	dc.TotalTimeout = config.Duration{Duration: 2 * time.Second}
	dc.TCPTimeout = config.Duration{Duration: 500 * time.Millisecond}
	dc.AttemptTimeout = config.Duration{Duration: 2 * time.Second}
	dc.HedgeDelay = config.Duration{Duration: 200 * time.Millisecond}
	d := dialer.New(dc, p, log)
	return NewHTTPServer(cfg.Server, d, p, pc, log)
}

func TestHTTPForwardThroughProxy(t *testing.T) {
	up := proxyUpstream(t, "hello")
	s := buildServer(t, up, nil)

	srv := httptest.NewServer(s)
	defer srv.Close()

	c := &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(mustURL(t, srv.URL)),
	}}
	resp, err := c.Get("http://example.com/x")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if string(body) != "hello" {
		t.Errorf("body = %q, want hello", body)
	}
	if resp.Header.Get("X-Upstream") != "yes" {
		t.Error("upstream response headers should be passed through")
	}
}

func TestHTTPAuthRequired(t *testing.T) {
	up := proxyUpstream(t, "secret")
	s := buildServer(t, up, func(c *config.Config) {
		c.Server.Auth = config.Auth{Enabled: true, Username: "u", Password: "p"}
	})
	srv := httptest.NewServer(s)
	defer srv.Close()

	noAuth := &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(mustURL(t, srv.URL)),
	}}
	resp, err := noAuth.Get("http://example.com/")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want 407", resp.StatusCode)
	}
	if resp.Header.Get("Proxy-Authenticate") == "" {
		t.Error("407 must carry Proxy-Authenticate")
	}

	authURL := mustURL(t, srv.URL)
	authURL.User = url.UserPassword("u", "p")
	withAuth := &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(authURL),
	}}
	resp2, err := withAuth.Get("http://example.com/")
	if err != nil {
		t.Fatalf("GET with auth: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != 200 {
		t.Fatalf("status with auth = %d, want 200", resp2.StatusCode)
	}
}

func TestHTTPDeniedByCIDR(t *testing.T) {
	up := proxyUpstream(t, "x")
	s := buildServer(t, up, func(c *config.Config) {
		c.Server.AllowCIDRs = []string{"10.99.0.0/16"}
	})
	srv := httptest.NewServer(s)
	defer srv.Close()

	c := &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(mustURL(t, srv.URL)),
	}}
	resp, err := c.Get("http://example.com/")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

func TestHTTPConnectTunnel(t *testing.T) {
	// A real TLS origin, reached through the fake CONNECT proxy. This also
	// exercises the first-byte verification, which only accepts real TLS.
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "tls-ok")
	}))
	defer origin.Close()
	originAddr := origin.Listener.Addr().String()

	// No TLS verification in this test: it asserts plumbing, not verification.
	up := proxyUpstream(t, "")
	s := buildServer(t, up, func(c *config.Config) {
		c.Pool.TunnelFirstByte = config.Duration{Duration: 0}
	})
	srv := httptest.NewServer(s)
	defer srv.Close()

	proxyURL := "http://" + srv.Listener.Addr().String()
	u, _ := url.Parse(proxyURL)
	tr := &http.Transport{
		Proxy:           http.ProxyURL(u),
		TLSClientConfig: origin.Client().Transport.(*http.Transport).TLSClientConfig,
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Get("https://" + originAddr + "/")
	if err != nil {
		t.Fatalf("GET through tunnel: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "tls-ok" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
}

// TestConnectRejectsProxyErrorPage covers the real-world failure where the
// upstream answers CONNECT 200 and then injects its own error page. The client
// must never receive that page as if it came from the origin, and the IP must be
// retired so the client's retry lands elsewhere.
func TestConnectRejectsProxyErrorPage(t *testing.T) {
	var upstreamConnects int32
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
			atomic.AddInt32(&upstreamConnects, 1)
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				// Squid error page instead of TLS bytes.
				io.WriteString(c, "<html><head><title>ERROR: The requested URL could not be retrieved</title></head></html>")
				time.Sleep(time.Second)
			}()
		}
	}()

	h, p := buildServerWithPool(t, ln.Addr().String(), func(c *config.Config) {
		c.Dial.TotalTimeout = config.Duration{Duration: 2500 * time.Millisecond}
		c.Pool.TunnelFirstByte = config.Duration{Duration: 2 * time.Second}
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	// Speak TLS badly on purpose: we only care that the error page is withheld.
	conn.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x00})

	br := bufio.NewReader(conn)
	conn.SetReadDeadline(time.Now().Add(6 * time.Second))
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT status = %d; the tunnel itself did come up", resp.StatusCode)
	}
	// Whatever follows must not be the proxy's HTML error page.
	payload, _ := io.ReadAll(io.LimitReader(br, 256))
	if strings.Contains(string(payload), "ERROR: The requested URL") {
		t.Fatal("the upstream error page leaked through to the client")
	}

	// The IP must be retired so a retry cannot land on it again.
	var bad int
	for _, e := range p.Snapshot().Entries {
		if e.State == "bad" || e.Fails > 0 {
			bad++
		}
	}
	if bad == 0 {
		t.Errorf("fake-through upstream should be penalised: %+v", p.Snapshot().Entries)
	}
}

func buildServerWithPool(t *testing.T, upstreamAddr string, mutate func(*config.Config)) (*HTTPServer, *pool.Pool) {
	t.Helper()
	cfg := config.Default()
	cfg.Sources = []config.Source{{Name: "s", URL: "http://x", Scheme: "http"}}
	if mutate != nil {
		mutate(cfg)
	}
	pc := cfg.Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	pc.AcquireTimeout = config.Duration{Duration: time.Second}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(pc, cfg.Cost, []source.Source{&staticSource{addr: upstreamAddr}}, log)
	t.Cleanup(p.Stop)
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	dc := cfg.Dial
	dc.TCPTimeout = config.Duration{Duration: 500 * time.Millisecond}
	if dc.TotalTimeout.Duration == 0 {
		dc.TotalTimeout = config.Duration{Duration: 2 * time.Second}
	}
	dc.AttemptTimeout = config.Duration{Duration: 2 * time.Second}
	dc.HedgeDelay = config.Duration{Duration: 200 * time.Millisecond}
	return NewHTTPServer(cfg.Server, dialer.New(dc, p, log), p, pc, log), p
}

func TestHTTPRejectsNonProxyRequest(t *testing.T) {
	up := proxyUpstream(t, "x")
	s := buildServer(t, up, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Host = ""
	req.URL.Host = ""
	req.RemoteAddr = "127.0.0.1:12345"
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// --- SOCKS5 ---------------------------------------------------------------

func dialSocks(t *testing.T, addr string, auth *[2]string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if auth == nil {
		c.Write([]byte{5, 1, 0})
	} else {
		c.Write([]byte{5, 1, 2})
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("greeting reply: %v", err)
	}
	if auth != nil {
		if rep[1] != 2 {
			t.Fatalf("expected username/password method, got %d", rep[1])
		}
		u, p := auth[0], auth[1]
		msg := []byte{1, byte(len(u))}
		msg = append(msg, u...)
		msg = append(msg, byte(len(p)))
		msg = append(msg, p...)
		c.Write(msg)
		if _, err := io.ReadFull(c, rep); err != nil {
			t.Fatalf("auth reply: %v", err)
		}
		if rep[1] != 0 {
			return c // auth rejected
		}
	}
	return c
}

// dialSocksAuth performs the SOCKS5 greeting + RFC1929 sub-negotiation and
// reports whether the proxy accepted the credentials.
func dialSocksAuth(t *testing.T, addr string, creds *[2]string) (net.Conn, bool) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if creds == nil {
		c.Write([]byte{5, 1, 0})
	} else {
		c.Write([]byte{5, 1, 2})
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil {
		c.Close()
		t.Fatalf("greeting reply: %v", err)
	}
	if creds == nil {
		return c, rep[1] == 0
	}
	if rep[1] != 2 {
		c.Close()
		return nil, false
	}
	u, p := creds[0], creds[1]
	msg := []byte{1, byte(len(u))}
	msg = append(msg, u...)
	msg = append(msg, byte(len(p)))
	msg = append(msg, p...)
	c.Write(msg)
	if _, err := io.ReadFull(c, rep); err != nil {
		c.Close()
		t.Fatalf("auth reply: %v", err)
	}
	return c, rep[1] == 0
}

func connectSocks(t *testing.T, c net.Conn, host string, port int) byte {
	t.Helper()
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatalf("connect reply: %v", err)
	}
	var skip int
	switch hdr[3] {
	case 1:
		skip = 6
	case 4:
		skip = 18
	case 3:
		l := make([]byte, 1)
		io.ReadFull(c, l)
		skip = int(l[0]) + 2
	}
	if skip > 0 {
		io.ReadFull(c, make([]byte, skip))
	}
	return hdr[1]
}

func TestSocks5NoAuthConnect(t *testing.T) {
	up := proxyUpstream(t, "")
	cfg := config.Default()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, []source.Source{&staticSource{addr: up}}, log)
	defer p.Stop()
	p.ForceRefill(context.Background())
	dc := config.Default().Dial
	dc.TotalTimeout = config.Duration{Duration: 2 * time.Second}
	dc.HedgeDelay = config.Duration{Duration: 200 * time.Millisecond}
	s := NewSocks5Server(cfg.Server, dialer.New(dc, p, log), p, cfg.Pool, log)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(ctx, c)
		}
	}()

	// Local echo origin, so the assertion does not depend on the internet.
	echoAddr, echoPort := startEcho(t)
	host, _, _ := net.SplitHostPort(echoAddr)

	c := dialSocks(t, ln.Addr().String(), nil)
	defer c.Close()
	if rep := connectSocks(t, c, host, echoPort); rep != 0 {
		t.Fatalf("connect reply = %d, want 0", rep)
	}
	c.Write([]byte("pong"))
	buf := make([]byte, 4)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "pong" {
		t.Errorf("echo = %q", buf)
	}
}

// startEcho runs a local TCP echo server and returns its address and port.
func startEcho(t *testing.T) (string, int) {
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
				io.Copy(c, c)
			}()
		}
	}()
	addr := ln.Addr().String()
	_, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	return addr, port
}

func TestSocks5AuthRejected(t *testing.T) {
	up := proxyUpstream(t, "")
	cfg := config.Default()
	cfg.Server.Auth = config.Auth{Enabled: true, Username: "u", Password: "p"}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, []source.Source{&staticSource{addr: up}}, log)
	defer p.Stop()
	s := NewSocks5Server(cfg.Server, dialer.New(cfg.Dial, p, log), p, cfg.Pool, log)

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(ctx, c)
		}
	}()

	bad := [2]string{"u", "wrong"}
	c, authOK := dialSocksAuth(t, ln.Addr().String(), &bad)
	defer c.Close()
	if authOK {
		t.Error("wrong password must not be accepted")
	}

	good := [2]string{"u", "p"}
	c2, authOK2 := dialSocksAuth(t, ln.Addr().String(), &good)
	defer c2.Close()
	if !authOK2 {
		t.Error("correct password must be accepted")
	}
}

func TestSocks5RejectsBind(t *testing.T) {
	up := proxyUpstream(t, "")
	cfg := config.Default()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, []source.Source{&staticSource{addr: up}}, log)
	defer p.Stop()
	s := NewSocks5Server(cfg.Server, dialer.New(cfg.Dial, p, log), p, cfg.Pool, log)

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(ctx, c)
		}
	}()

	c := dialSocks(t, ln.Addr().String(), nil)
	defer c.Close()
	c.Write([]byte{5, 2, 0, 1, 127, 0, 0, 1, 0, 80}) // CMD=BIND
	hdr := make([]byte, 4)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if hdr[1] != 0x07 {
		t.Errorf("rep = %d, want 7 (command not supported)", hdr[1])
	}
}

// --- unit tests for helpers ----------------------------------------------

func TestCIDRs(t *testing.T) {
	c := NewCIDRs([]string{"127.0.0.1/32", "192.168.10.0/24"})
	if !c.Allowed(netip.MustParseAddr("127.0.0.1")) {
		t.Error("loopback should be allowed")
	}
	if !c.Allowed(netip.MustParseAddr("192.168.10.55")) {
		t.Error("LAN prefix should be allowed")
	}
	if c.Allowed(netip.MustParseAddr("8.8.8.8")) {
		t.Error("public address should be denied")
	}
	empty := NewCIDRs(nil)
	if !empty.Allowed(netip.MustParseAddr("8.8.8.8")) {
		t.Error("empty whitelist means allow-all")
	}
	if !c.AllowedAddr("[::ffff:192.168.10.7]:1234") {
		t.Error("IPv4-mapped IPv6 should match")
	}
}

func TestAuthCheckHTTP(t *testing.T) {
	a := &Auth{Enabled: true, Username: "u", Password: "p"}
	req := httptest.NewRequest(http.MethodGet, "http://x/", nil)
	if _, ok := a.CheckHTTP(req); ok {
		t.Error("missing credentials must fail")
	}
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:p")))
	if _, ok := a.CheckHTTP(req); !ok {
		t.Error("valid credentials must pass")
	}
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:bad")))
	if _, ok := a.CheckHTTP(req); ok {
		t.Error("wrong password must fail")
	}
	disabled := &Auth{}
	if _, ok := disabled.CheckHTTP(httptest.NewRequest(http.MethodGet, "http://x/", nil)); !ok {
		t.Error("disabled auth must allow")
	}
}

func TestStripHopByHop(t *testing.T) {
	h := http.Header{}
	h.Set("Connection", "keep-alive, X-Custom")
	h.Set("X-Custom", "drop-me")
	h.Set("Proxy-Authorization", "Basic zzz")
	h.Set("Keep-Alive", "timeout=5")
	h.Set("Transfer-Encoding", "chunked")
	h.Set("X-Keep", "yes")
	stripHopByHop(h)
	for _, k := range []string{"Connection", "X-Custom", "Proxy-Authorization", "Keep-Alive", "Transfer-Encoding"} {
		if h.Get(k) != "" {
			t.Errorf("%s should have been stripped", k)
		}
	}
	if h.Get("X-Keep") != "yes" {
		t.Error("end-to-end headers must survive")
	}
}

func TestStripHopByHopKeepsWebsocketUpgrade(t *testing.T) {
	h := http.Header{}
	h.Set("Connection", "Upgrade")
	h.Set("Upgrade", "websocket")
	stripHopByHop(h)
	if !strings.EqualFold(h.Get("Upgrade"), "websocket") {
		t.Error("websocket upgrade must be preserved")
	}
}

func TestSerializeRequestOriginForm(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/a?b=1", nil)
	out, err := serializeRequest(req, false)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.HasPrefix(s, "GET /a?b=1 HTTP/1.1\r\n") {
		t.Errorf("origin-form request line wrong: %q", s)
	}
	if !strings.Contains(s, "Host: example.com") {
		t.Errorf("Host header missing: %q", s)
	}
}

func TestSerializeRequestAbsoluteForm(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/a",
		nil)
	out, err := serializeRequest(req, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), "GET http://example.com/a HTTP/1.1\r\n") {
		t.Errorf("absolute-form request line wrong: %q", string(out))
	}
}

func TestPipeTunnelClosesOnFirstByteTimeout(t *testing.T) {
	// Upstream completes the handshake then never answers while the client keeps
	// waiting: this is the "half-dead short-lived proxy" case that must not hang.
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()

	go func() {
		// Drain whatever the client writes but never reply.
		io.Copy(io.Discard, upPeer)
	}()
	defer upPeer.Close()
	go func() {
		clientPeer.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		io.Copy(io.Discard, clientPeer)
	}()
	defer clientPeer.Close()

	start := time.Now()
	st := pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{
		Idle:      5 * time.Second,
		FirstByte: 150 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("tunnel took %v to give up; first-byte timeout must apply", elapsed)
	}
	if st.Reason != "upstream_first_byte_timeout" {
		t.Errorf("reason = %q, want upstream_first_byte_timeout", st.Reason)
	}
}

func TestPipeTunnelRelaysBothWays(t *testing.T) {
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()

	// Echo server on the upstream side.
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := upPeer.Read(buf)
			if n > 0 {
				upPeer.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	defer upPeer.Close()
	defer clientPeer.Close()

	done := make(chan TunnelStats, 1)
	go func() {
		done <- pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{Idle: 2 * time.Second})
	}()

	if _, err := clientPeer.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	clientPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(clientPeer, buf); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if string(buf) != "ping" {
		t.Errorf("echo = %q", buf)
	}
	clientPeer.Close()
	select {
	case st := <-done:
		if st.Up == 0 && st.Down == 0 {
			t.Errorf("stats should record traffic: %+v", st)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pipeTunnel did not return after the client closed")
	}
}

func TestPipeTunnelIdleTimeout(t *testing.T) {
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()
	defer clientPeer.Close()
	defer upPeer.Close()

	start := time.Now()
	st := pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{Idle: 120 * time.Millisecond})
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("idle tunnel took %v to close", elapsed)
	}
	if st.Reason == "" {
		t.Errorf("expected a close reason")
	}
}

func TestPipeTunnelClosesWhenUpstreamStalls(t *testing.T) {
	// Upstream sends a few bytes (like the start of a TLS record) and then goes
	// silent forever. A client stuck mid-handshake must not wait for tunnel_idle.
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()

	go func() {
		buf := make([]byte, 64)
		upPeer.Read(buf)                       // consume the client's hello
		upPeer.Write([]byte{0x16, 0x03, 0x01}) // partial TLS record, then nothing
		io.Copy(io.Discard, upPeer)
	}()
	defer upPeer.Close()
	go func() {
		clientPeer.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x00})
		io.Copy(io.Discard, clientPeer)
	}()
	defer clientPeer.Close()

	start := time.Now()
	st := pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{
		Idle:      60 * time.Second, // must not be what saves us
		FirstByte: 5 * time.Second,
		Stall:     200 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if elapsed > 3*time.Second {
		t.Fatalf("stalled tunnel held the client for %v", elapsed)
	}
	if st.Reason != "upstream_stalled" {
		t.Errorf("reason = %q, want upstream_stalled", st.Reason)
	}
}

func TestPipeTunnelDoesNotStallOnSteadyTraffic(t *testing.T) {
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()

	// Echo every 50ms for ~500ms: frequent activity must defeat the stall timer.
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 64)
		for {
			select {
			case <-stop:
				return
			default:
			}
			upPeer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, err := upPeer.Read(buf)
			if n > 0 {
				upPeer.Write(buf[:n])
			}
			if err != nil && isTimeout(err) {
				continue
			}
		}
	}()
	defer upPeer.Close()
	defer clientPeer.Close()

	done := make(chan TunnelStats, 1)
	go func() {
		done <- pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{
			Idle:  5 * time.Second,
			Stall: 300 * time.Millisecond,
		})
	}()

	// net.Pipe is synchronous: the echoed bytes must be drained or the write
	// blocks and looks like a stall.
	drained := make(chan struct{})
	go func() {
		io.Copy(io.Discard, clientPeer)
		close(drained)
	}()
	for i := 0; i < 8; i++ {
		if _, err := clientPeer.Write([]byte("x")); err != nil {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	close(stop)
	clientPeer.Close()
	<-drained
	select {
	case st := <-done:
		if st.Reason == "upstream_stalled" {
			t.Errorf("steady traffic must not be treated as a stall: %+v", st)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("pipeTunnel did not return")
	}
}

func TestPipeTunnelHonoursHardDeadline(t *testing.T) {
	// Everything else is disabled: only the absolute deadline can save the client.
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := upPeer.Read(buf); err != nil {
				return
			}
		}
	}()
	defer upPeer.Close()
	go func() {
		clientPeer.Write([]byte("hello"))
		io.Copy(io.Discard, clientPeer)
	}()
	defer clientPeer.Close()

	start := time.Now()
	st := pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{
		Idle:         60 * time.Second,
		HardDeadline: time.Now().Add(250 * time.Millisecond),
	})
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("hard deadline ignored, tunnel held the client for %v", elapsed)
	}
	if st.Reason == "" {
		t.Error("expected a close reason")
	}
}

// TestTransparentEntryHasNoHandshakeAuth pins the fact documented in README:
// server.auth and server.allow_cidrs apply only to the two proxy entries.
//
// The transparent entry receives connections from the driver, where the client
// has no idea it is being proxied -- there is no Proxy-Authorization header and no
// SOCKS5 method negotiation to carry credentials, and the source address is always
// local. This test exists so that if someone later wires auth into the transparent
// path, the README claim and this test fail together instead of drifting apart.
func TestTransparentEntryHasNoHandshakeAuth(t *testing.T) {
	src := readSourceFile(t, "transparent.go")

	// The transparent path must not consult the access-control pair.
	for _, banned := range []string{"s.access()", "*s.auth", "s.cidrs", "AllowedAddr", ".Allowed("} {
		if strings.Contains(src, banned) {
			t.Errorf("transparent.go references %q: the transparent entry has no proxy handshake, "+
				"so auth/CIDR enforcement cannot apply to it. Either remove it or update README "+
				"and this test together.", banned)
		}
	}

	// And the two proxy entries must still enforce it, otherwise this test would
	// keep passing after auth was removed everywhere.
	for _, f := range []string{"httpserver.go", "socks5server.go"} {
		s := readSourceFile(t, f)
		if !strings.Contains(s, "s.access()") {
			t.Errorf("%s no longer calls s.access(); access control was removed from a proxy entry", f)
		}
	}
}

func readSourceFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

// TestSocks5ErrorReplySurvivesUnreadRequestBytes is the deterministic version of
// a flake that showed up under load: TestSocks5RejectsBind failed 2-3 times per
// 300 runs with "connection forcibly closed by the remote host" instead of reading
// the REP byte.
//
// The cause was not the test, it was a protocol violation. A client sends the
// whole 10-byte CONNECT request in one write. The server reads 4 bytes, sees an
// unsupported CMD, writes REP=0x07 and returns -- leaving 6 bytes unread in the
// receive buffer. On Windows, closing a socket with unread inbound data sends RST
// instead of FIN, and the RST can overtake the buffered reply, so the client never
// sees the error code the protocol requires.
//
// Reproducing it by repetition is a coin flip, so this test forces the condition:
// it sends the request and the "extra" bytes the server will not read, then
// asserts the reply still arrives. Without lingerClose it fails every time.
func TestSocks5ErrorReplySurvivesUnreadRequestBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	p := pool.New(cfg.Pool, cfg.Cost, nil, log)
	defer p.Stop()
	s := NewSocks5Server(cfg.Server, dialer.New(cfg.Dial, p, log), p, cfg.Pool, log)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go s.handle(ctx, c)
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Greeting + full CONNECT with CMD=BIND, then a large tail the server will
	// never read. The tail is what used to trigger the RST.
	greeting := []byte{0x05, 0x01, 0x00}
	req := []byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80}
	tail := bytes.Repeat([]byte{0xAA}, 8192)
	if _, err := c.Write(append(append(greeting, req...), tail...)); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Read the reply only after the server has had time to finish and close.
	//
	// This is what makes the test deterministic instead of a coin flip. Without
	// the delay the client usually wins the race against localhost delivery and
	// reads the reply out of the socket buffer before the RST can discard it --
	// measured at ~3% failure in 200 runs even with the bug present. Waiting first
	// reproduces what a real client on a slower link sees: the connection is torn
	// down, and whatever was buffered is gone.
	time.Sleep(250 * time.Millisecond)

	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	method := make([]byte, 2)
	if _, err := io.ReadFull(c, method); err != nil {
		t.Fatalf("greeting reply: %v", err)
	}
	if method[0] != 0x05 || method[1] != 0x00 {
		t.Fatalf("greeting reply = %v, want [5 0]", method)
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatalf("REP byte lost to RST despite %d unread request bytes: %v", len(tail), err)
	}
	if hdr[1] != 0x07 {
		t.Errorf("rep = %d, want 7 (command not supported)", hdr[1])
	}
}

// TestHTTP407SurvivesUnreadRequestBody is the HTTP counterpart.
//
// net/http drains a bounded amount of unread body before closing, so the RST
// problem that hit the SOCKS5 path does not appear here -- but that is an
// implementation detail of net/http, not a property of this code. Pinning it means
// a future change to how the handler reads the request cannot silently reintroduce
// "client sees a reset instead of 407".
func TestHTTP407SurvivesUnreadRequestBody(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	cfg.Server.Auth = config.Auth{Enabled: true, Username: "u", Password: "p"}
	on := true
	cfg.Sources = []config.Source{{Name: "s", Type: "generic", URL: "http://127.0.0.1:1/f?num={num}", Scheme: "http", Enabled: &on, Parse: config.Parse{Kind: "lines"}}}
	p := pool.New(cfg.Pool, cfg.Cost, nil, log)
	defer p.Stop()
	s := NewHTTPServer(cfg.Server, dialer.New(cfg.Dial, p, log), p, cfg.Pool, log)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: s}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	body := bytes.Repeat([]byte("x"), 8192)
	req, err := http.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := req.Write(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("407 reply lost: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("status = %d, want 407", resp.StatusCode)
	}
}

// TestConnectCapErrorReachesClient covers the wiring, not the mapper.
//
// writeProxyErrorHijacked has unit tests for its three mappings, but no test
// proved it is called: deleting the call at the CONNECT failure branch was MISSED
// by all 14 packages, and a real client then received an empty response -- the
// connection just closed with no status line at all. That is worse than a wrong
// status code because the client cannot tell it from a network drop.
//
// This drives a raw CONNECT through the real server with the billing cap spent, so
// the only way to pass is for the response to actually reach the socket.
func TestConnectCapErrorReachesClient(t *testing.T) {
	s, p := buildServerWithPool(t, "127.0.0.1:1", func(c *config.Config) {
		c.Cost.MaxLeasesPerHour = 1
	})
	p.SetCost(config.Cost{MaxLeasesPerHour: 1})

	// Burn leases until the cap is reached. Looping until the *cap* error (not
	// any error) matters: with a dead upstream the first attempt legitimately
	// fails on the dial, and breaking there would test the wrong branch.
	burnToCap(t, s)

	srv := httptest.NewServer(s)
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(13 * time.Second))

	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(conn)
	if err != nil && len(raw) == 0 {
		t.Fatalf("read CONNECT response: %v", err)
	}
	got := string(raw)
	if got == "" {
		t.Fatal("client received an empty response: the CONNECT failure branch did " +
			"not write anything, so a cap rejection is indistinguishable from a " +
			"network drop (writeProxyErrorHijacked is not wired)")
	}
	if !strings.Contains(got, "503") {
		t.Errorf("CONNECT response = %q, want a 503 status line", firstLine(got))
	}
	if !strings.Contains(got, "计费上限") {
		t.Errorf("body does not name the cap: %q", got)
	}
	// The header name must match the cleartext path's, so one client sees one name.
	if !strings.Contains(got, "X-IPProxy-Error:") {
		t.Errorf("X-IPProxy-Error header missing from CONNECT rejection: %q", got)
	}
}

// TestTransparentCapClosesSilently pins what the transparent entry actually does
// when the billing cap is spent: it closes the connection without writing
// anything.
//
// This is deliberate and cannot be otherwise -- the client speaks TLS or arbitrary
// TCP, so an HTTP status line would be parsed as garbage by the very client we are
// protecting. But "deliberate" is not the same as "tested": the README claimed 503
// through writeProxyErrorHijacked, which only exists on the HTTP CONNECT path. The
// test records the real contract so the documentation cannot drift back.
func TestTransparentCapClosesSilently(t *testing.T) {
	s, p := buildServerWithPool(t, "127.0.0.1:1", nil)
	p.SetCost(config.Cost{MaxLeasesPerHour: 1})

	// Must actually reach the cap: a plain network failure also closes silently,
	// so without this the test would pass for the wrong reason.
	burnToCap(t, s)

	ts := newTransparentServer(t, s)
	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		ts.ServeConn(context.Background(), server, "example.com:443", "127.0.0.1")
		close(done)
	}()

	_ = client.SetDeadline(time.Now().Add(13 * time.Second))
	raw, _ := io.ReadAll(client)
	<-done

	if len(raw) != 0 {
		t.Fatalf("transparent entry wrote %q to a TLS client; an HTTP status line "+
			"here would be misparsed as protocol garbage -- README must not claim 503 "+
			"on this path", raw)
	}
}

// newTransparentServer builds a TransparentServer sharing the dialer/pool of s.
func newTransparentServer(t *testing.T, s *HTTPServer) *TransparentServer {
	t.Helper()
	return NewTransparentServer(s.d, s.p, s.log, false, TunnelTimeouts{}, 0)
}

// burnToCap spends the configured lease budget so the next request is refused by
// the billing cap rather than by the network.
//
// It loops until errors.Is(err, pool.ErrCostCap), not until "an error happened":
// with a dead upstream the very first attempt fails on the dial, and stopping
// there would silently exercise the 502 path while claiming to test the cap.
func burnToCap(t *testing.T, s *HTTPServer) {
	t.Helper()
	burnToCapDialer(t, s.d)
}

// burnToCapDialer is the shared form: both entries own a dialer and share the
// same pool, so the cap is reached the same way for each.
func burnToCapDialer(t *testing.T, d *dialer.Dialer) {
	t.Helper()
	req := []byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	var last error
	for i := 0; i < 8; i++ {
		if _, last = d.Forward(context.Background(), "burn", dialer.ForwardRequest{
			Target: "example.com:80", Head: req, Retryable: false,
		}); errors.Is(last, pool.ErrCostCap) {
			return
		}
	}
	t.Fatalf("precondition: billing cap not reached after 8 attempts, last err = %v", last)
}

// TestSocks5CapReplyReachesClient covers the SOCKS5 entry's cap exit, which is the
// third instance of a defect shape already fixed twice: replyFor() is tested
// exhaustively as a pure mapping, but nothing proved the mapping is ever written to
// the socket.
//
// Deleting `socksReply(c, replyFor(derr))` at the failure branch left all 15
// packages green while a real client stopped receiving rep=0x02 and instead saw the
// connection close with no bytes at all. That is worse than a wrong REP code:
// RFC 1928 requires a reply, so a bare close is indistinguishable from the network
// dropping -- the client cannot tell "billing cap reached" from "cable unplugged".
//
// README promises rep=0x02 for this case, so the promise needs something biting it.
func TestSocks5CapReplyReachesClient(t *testing.T) {
	up := proxyUpstream(t, "")
	cfg := config.Default()
	cfg.Cost.MaxLeasesPerHour = 1
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, []source.Source{&staticSource{addr: up}}, log)
	defer p.Stop()
	p.SetCost(config.Cost{MaxLeasesPerHour: 1})
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	dc := config.Default().Dial
	dc.TotalTimeout = config.Duration{Duration: 2 * time.Second}
	dc.HedgeDelay = config.Duration{Duration: 200 * time.Millisecond}
	d := dialer.New(dc, p, log)
	s := NewSocks5Server(cfg.Server, d, p, cfg.Pool, log)

	// Precondition: the cap must really be spent, otherwise this tests some other
	// failure path that also happens to reply 0x02.
	burnToCapDialer(t, d)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(ctx, c)
		}
	}()

	c := dialSocks(t, ln.Addr().String(), nil)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(13 * time.Second))

	// Port 80 over a name keeps the request well-formed; what matters is that the
	// dialer refuses on the cap, not on the address.
	rep := connectSocks(t, c, "example.com", 80)
	if rep != 0x02 {
		t.Fatalf("REP = 0x%02x, want 0x02 (connection not allowed by ruleset).\n"+
			"0x01 here means the cap error was not recognised; a bare close with no "+
			"reply means socksReply(c, replyFor(derr)) is not wired.", rep)
	}
}

// TestSocks5BadAtypRepliesAndCloses covers the second unwired socksReply call in
// the same handler: the 0x08 (address type not supported) reply for a request whose
// ATYP is not 1/3/4.
//
// Deleting that socksReply left the whole repo green. A client sending an unknown
// ATYP then gets a silent close instead of the REP byte RFC 1928 requires, so it
// cannot distinguish "your address type is wrong" from "the connection died".
func TestSocks5BadAtypRepliesAndCloses(t *testing.T) {
	up := proxyUpstream(t, "")
	cfg := config.Default()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, []source.Source{&staticSource{addr: up}}, log)
	defer p.Stop()
	_ = p.ForceRefill(context.Background())
	dc := config.Default().Dial
	dc.TotalTimeout = config.Duration{Duration: 2 * time.Second}
	s := NewSocks5Server(cfg.Server, dialer.New(dc, p, log), p, cfg.Pool, log)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(ctx, c)
		}
	}()

	c := dialSocks(t, ln.Addr().String(), nil)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(13 * time.Second))

	// ATYP 0x05 is not defined by RFC 1928.
	if _, err := c.Write([]byte{0x05, 0x01, 0x00, 0x05, 0, 0}); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatalf("read reply: %v -- an unknown ATYP must be answered with "+
			"REP=0x08, not a bare close", err)
	}
	if hdr[0] != 0x05 {
		t.Errorf("reply version = 0x%02x, want 0x05", hdr[0])
	}
	if hdr[1] != 0x08 {
		t.Errorf("REP = 0x%02x, want 0x08 (address type not supported)", hdr[1])
	}
}

// TestSocks5IPv4AtypConnects covers ATYP=0x01, which readSocksAddr handled but no
// test ever exercised: every SOCKS5 test used ATYP=0x03 (domain name).
//
// ATYP=1 is the form real clients use most -- anything resolving a hostname locally
// and dialling by address sends it. A regression there (wrong byte offsets, treating
// the 4-byte address as a length-prefixed name) would break the majority of real
// traffic while the domain-based tests stayed green.
func TestSocks5IPv4AtypConnects(t *testing.T) {
	up := proxyUpstream(t, "")
	cfg := config.Default()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, []source.Source{&staticSource{addr: up}}, log)
	defer p.Stop()
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatalf("refill: %v", err)
	}
	dc := config.Default().Dial
	dc.TotalTimeout = config.Duration{Duration: 2 * time.Second}
	dc.HedgeDelay = config.Duration{Duration: 200 * time.Millisecond}
	s := NewSocks5Server(cfg.Server, dialer.New(dc, p, log), p, cfg.Pool, log)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(ctx, c)
		}
	}()

	echoAddr, echoPort := startEcho(t)
	host, _, _ := net.SplitHostPort(echoAddr)
	ip := net.ParseIP(host).To4()
	if ip == nil {
		t.Fatalf("echo host %q is not IPv4", host)
	}

	c := dialSocks(t, ln.Addr().String(), nil)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(13 * time.Second))

	// The only difference from connectSocks: ATYP=1 with a raw 4-byte address
	// instead of ATYP=3 with a length-prefixed name.
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip...)
	req = append(req, byte(echoPort>>8), byte(echoPort))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if hdr[1] != 0x00 {
		t.Fatalf("REP = 0x%02x, want 0x00: ATYP=1 must resolve to the same IPv4 "+
			"target as ATYP=3 does", hdr[1])
	}
	// Drain BND.ADDR (4) + BND.PORT (2) before using the tunnel.
	if _, err := io.ReadFull(c, make([]byte, 6)); err != nil {
		t.Fatalf("read BND: %v", err)
	}

	if _, err := c.Write([]byte("four")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if string(buf) != "four" {
		t.Errorf("echo = %q, want \"four\"", buf)
	}
}

// TestPlainCapErrorReachesClient covers the cleartext path's cap exit through the
// real entry, which was the one promise in README's table with nothing biting it.
//
// The gap was specific. writeProxyError had a unit test for its mapping, and
// TestEndToEndAllDeadFailsWithinBudget exercised the same line -- but that test
// asserts 502 for a dead pool and never sets cost, so a cap error wrapped or
// re-mapped on the way in stayed green everywhere. Measured consequences of one
// ordinary refactor (writeProxyError(w, fmt.Errorf("转发失败: %v", err))):
//
//	real client, cap spent  -> 502 "上游代理不可用"
//	README promises         -> 503 "已达到计费上限，代理暂停服务"
//	go test -count=1 ./...  -> 15 packages ok, 0 FAIL
//
// The errwrap guard cannot catch it either: it only rejects %w mixed with %v, and
// wrapping with %v alone is a shape that reads like ordinary log enrichment.
func TestPlainCapErrorReachesClient(t *testing.T) {
	// A 200-answering upstream is irrelevant here: the cap is checked in Acquire,
	// so the request never gets a lease. Using a real upstream keeps the stack
	// honest for the success case that must not happen.
	up := proxyUpstream(t, "should-not-appear")
	s, p := buildServerWithPool(t, up, func(c *config.Config) {
		c.Cost.MaxLeasesPerHour = 1
	})
	p.SetCost(config.Cost{MaxLeasesPerHour: 1})

	// Precondition: the cap must really be spent, or this would be testing the
	// dead-pool 502 path instead.
	burnToCap(t, s)

	srv := httptest.NewServer(s)
	defer srv.Close()

	// A raw client, not http.Client: the whole point is to read the status line
	// and body the entry actually writes, without a transport in between that
	// might retry or rewrite.
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(13 * time.Second))

	if _, err := io.WriteString(conn, "GET http://origin.example/x HTTP/1.1\r\nHost: origin.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// http.ReadResponse, not io.ReadAll: the entry keeps the connection open for
	// keep-alive, so reading to EOF would sit out the idle timeout (~13s) for a
	// reply that arrives in milliseconds.
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503. A 502 here means the cap error was wrapped "+
			"or re-mapped before writeProxyError, which is exactly how this path "+
			"regressed silently before.", resp.StatusCode)
	}
	if !strings.Contains(string(body), "计费上限") {
		t.Errorf("body = %q, does not name the cap", body)
	}
	if strings.Contains(string(body), "should-not-appear") {
		t.Error("the request was forwarded despite the spent cap")
	}
	// Same header name as the non-hijacked path. It was "X-Ipproxy-Error" here and
	// "X-IPProxy-Error" in writeProxyError, and nothing caught the divergence: a
	// client switching between cleartext and CONNECT saw two different names for
	// the same diagnostic.
	if got := resp.Header.Get("X-IPProxy-Error"); got == "" {
		t.Errorf("X-IPProxy-Error missing; headers = %v", resp.Header)
	}
}

// TestSocks5RejectsNoAcceptableMethod covers the 0x05 0xFF reply, required by
// RFC 1928 when the client offers no method the server accepts.
//
// Deleting that write left the whole repo green. The client then saw a bare close
// instead of "no acceptable methods", so a client that offered only GSSAPI could
// not tell a policy rejection from the network dropping -- and could not know to
// retry with a different method.
func TestSocks5RejectsNoAcceptableMethod(t *testing.T) {
	up := proxyUpstream(t, "")
	cfg := config.Default()
	// Auth enabled means the server only accepts method 0x02. A client offering
	// only 0x03 (GSSAPI) must be rejected.
	cfg.Server.Auth = config.Auth{Enabled: true, Username: "u", Password: "p"}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, []source.Source{&staticSource{addr: up}}, log)
	defer p.Stop()
	_ = p.ForceRefill(context.Background())
	dc := config.Default().Dial
	dc.TotalTimeout = config.Duration{Duration: 2 * time.Second}
	s := NewSocks5Server(cfg.Server, dialer.New(dc, p, log), p, cfg.Pool, log)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(ctx, c)
		}
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(13 * time.Second))

	// VER=5, NMETHODS=1, METHODS=[0x03 GSSAPI] -- nothing the server accepts.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x03}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read method reply: %v -- RFC 1928 requires 0x05 0xFF here, "+
			"a bare close leaves the client unable to distinguish policy from "+
			"network failure", err)
	}
	if reply[0] != 0x05 || reply[1] != 0xFF {
		t.Errorf("reply = %#x, want 0x05 0xff (no acceptable methods)", reply)
	}
}

// TestHTTPExpectContinueInterim covers the 100-continue interim response, the one
// protocol write on the cleartext path that nothing exercised.
//
// Deleting `w.WriteHeader(http.StatusContinue)` left the whole repo green. The
// consequence is a client that sends `Expect: 100-continue` and waits for the
// interim reply before transmitting its body: it would stall until its own
// expectation timeout, then send anyway -- so the request works, just slower, and
// no assertion noticed. That is precisely how a "works but subtly broken" path
// survives a green suite.
func TestHTTPExpectContinueInterim(t *testing.T) {
	const payload = "expect-body"
	up := proxyUpstream(t, payload)
	s := buildServer(t, up, nil)

	srv := httptest.NewServer(s)
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(13 * time.Second))

	// Absolute-form request line, as a proxy client sends.
	req := "POST http://origin.example/upload HTTP/1.1\r\n" +
		"Host: origin.example\r\n" +
		"Content-Length: " + strconv.Itoa(len(payload)) + "\r\n" +
		"Expect: 100-continue\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(conn)

	// First response on the wire must be the interim 100. ReadResponse parses it
	// like any other response, which is exactly what a waiting client does.
	interim, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read interim response: %v", err)
	}
	if interim.StatusCode != http.StatusContinue {
		t.Fatalf("first response = %d, want 100: a client honouring "+
			"Expect: 100-continue waits for this before sending its body, so "+
			"omitting it makes every such request stall until the client's own "+
			"timeout", interim.StatusCode)
	}

	// Now the client would send the body; in this test the entry forwards it
	// regardless, but sending it keeps the exchange honest.
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatal(err)
	}

	final, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read final response: %v", err)
	}
	defer final.Body.Close()
	body, _ := io.ReadAll(final.Body)
	if final.StatusCode != http.StatusOK {
		t.Errorf("final status = %d, want 200", final.StatusCode)
	}
	if string(body) != payload {
		t.Errorf("body = %q, want %q", body, payload)
	}
}

// panickingConn panics on the first Read, standing in for a bug inside the handshake
// path. A wire-level frame cannot be used: the panic being guarded against only comes
// from a defect, so no valid or invalid frame reproduces it.
type panickingConn struct {
	net.Conn
	reads int
}

func (p *panickingConn) Read(b []byte) (int, error) {
	p.reads++
	panic("simulated handshake bug")
}
func (p *panickingConn) Close() error                { return nil }
func (p *panickingConn) RemoteAddr() net.Addr        { return nopAddr2("127.0.0.1:9") }
func (p *panickingConn) SetDeadline(time.Time) error { return nil }

type nopAddr2 string

func (a nopAddr2) Network() string { return "tcp" }
func (a nopAddr2) String() string  { return string(a) }

// TestSocks5ServeOneRecoversPanic.
//
// The Accept loop spawns a bare goroutine per connection and net/http's per-request
// recovery has no equivalent here, so a panic inside one client's handshake terminated
// the whole program -- every other client's tunnel with it.
func TestSocks5ServeOneRecoversPanic(t *testing.T) {
	cfg := config.Default()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, nil, log)
	defer p.Stop()
	s := NewSocks5Server(cfg.Server, dialer.New(cfg.Dial, p, log), p, cfg.Pool, log)

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serveOne(context.Background(), &panickingConn{})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveOne hung instead of recovering")
	}
}

// TestSocks5SurvivesMalformedClient is the wire-level companion: a client that announces
// 255 auth methods and then sends none must be dropped without disturbing the server.
func TestSocks5SurvivesMalformedClient(t *testing.T) {
	cfg := config.Default()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, nil, log)
	defer p.Stop()

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	cfg.Server.Socks5.Listen = addr
	s := NewSocks5Server(cfg.Server, dialer.New(cfg.Dial, p, log), p, cfg.Pool, log)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for {
		c0, derr := net.Dial("tcp", addr)
		if derr == nil {
			c0.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server never started listening: %v", derr)
		}
		time.Sleep(10 * time.Millisecond)
	}

	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c1.Write([]byte{0x05, 0xFF})
	c1.Close()

	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("server stopped accepting after a malformed client: %v", err)
	}
	defer c2.Close()
	c2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c2, resp); err != nil {
		t.Fatalf("no reply after a malformed client: %v", err)
	}
	if resp[0] != 0x05 {
		t.Errorf("reply %v is not SOCKS5", resp)
	}
	select {
	case err := <-served:
		t.Fatalf("Serve returned: %v", err)
	default:
	}
	cancel()
}

// TestFixedOnlyEmptyPoolMessageIsActionable.
//
// pool.ErrExhausted tells a client "可能已全部失效或正在补货，请稍后重试". In 仅固定 mode with
// nothing imported, none of that is true and retrying never helps. Observed live: two
// consecutive requests through the HTTP entry both answered that text in 44ms, and the
// only real fixes were importing a proxy or changing the mode -- neither of which the
// message mentioned.
func TestFixedOnlyEmptyPoolMessageIsActionable(t *testing.T) {
	code, body := proxyErrorStatusAndBody(pool.ErrFixedPoolEmpty)
	if code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503; a pool the operator must fill is a temporary "+
			"service condition, not a bad gateway", code)
	}
	for _, want := range []string{"固定", "导入"} {
		if !strings.Contains(body, want) {
			t.Errorf("body %q does not mention %q; the client cannot act on it", body, want)
		}
	}
	// The misleading half of the old text must be gone.
	if strings.Contains(body, "稍后重试") {
		t.Errorf("body %q still says retry later, which is false in this mode", body)
	}
	// And it must be distinguishable from the generic exhausted case.
	_, exhausted := proxyErrorStatusAndBody(pool.ErrExhausted)
	if exhausted == body {
		t.Error("ErrFixedPoolEmpty and ErrExhausted produce the same message")
	}
	if !strings.Contains(exhausted, "稍后重试") {
		t.Errorf("ErrExhausted lost its retry advice: %q -- in the dynamic modes that "+
			"advice is correct and must not be removed", exhausted)
	}
}

// TestSocks5FixedPoolEmptyIsAPolicyRefusal: over SOCKS5 the same condition must answer
// 0x02 (not allowed by ruleset), because the request is refused until the operator acts.
func TestSocks5FixedPoolEmptyIsAPolicyRefusal(t *testing.T) {
	if got := replyFor(pool.ErrFixedPoolEmpty); got != 0x02 {
		t.Errorf("REP = 0x%02x, want 0x02 (connection not allowed by ruleset)", got)
	}
	// Unchanged for the genuinely retryable conditions.
	for _, err := range []error{pool.ErrDegraded, pool.ErrExhausted, pool.ErrStrictWait, dialer.ErrBudget} {
		if got := replyFor(err); got != 0x04 {
			t.Errorf("%v -> REP 0x%02x, want 0x04 (host unreachable)", err, got)
		}
	}
	// And the cap stays on 0x02: it is a rule refusing the connection, as the existing
	// TestReplyForMapping/cost_cap already asserts.
	if got := replyFor(pool.ErrCostCap); got != 0x02 {
		t.Errorf("ErrCostCap -> REP 0x%02x, want 0x02", got)
	}
}

// TestTransparentDialBudgetIncludesSniffTime: the client's budget must cover the
// whole request, not just the dial.
//
// The bug this pins: ServeConn recorded `start`, then spent up to sniffBudget in
// peekHost, and only afterwards called dialer.Connect, whose total_timeout clock
// starts when it is invoked. An all-dead pool therefore answered at
// sniff + total_timeout. Measured in production: 8827ms against an 8s promise
// (800ms sniff + 8000ms dial).
//
// The assertion is on elapsed time, not on an internal field, because the promise
// the operator reads in the README is about wall-clock waiting.
func TestTransparentDialBudgetIncludesSniffTime(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	const budget = 1500 * time.Millisecond

	// A silent upstream: accepts the TCP connection then never speaks, which is
	// the worst case -- the dial succeeds, so nothing fails fast on its own.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	s, _ := buildServerWithPool(t, silent.Addr().String(), func(c *config.Config) {
		c.Dial.TotalTimeout = config.Duration{Duration: budget}
		c.Dial.AttemptTimeout = config.Duration{Duration: budget}
		c.Pool.TunnelIdle = config.Duration{Duration: time.Second}
	})

	// Sniffing enabled and the client silent: peekHost will burn sniffBudget
	// before Connect is ever reached.
	ts := NewTransparentServer(s.d, s.p, s.log, true, TunnelTimeouts{}, 0)

	client, server := net.Pipe()
	defer client.Close()

	start := time.Now()
	done := make(chan struct{})
	go func() {
		ts.ServeConn(context.Background(), server, "example.com:443", "127.0.0.1")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(budget + 3*time.Second):
		t.Fatal("transparent entry did not finish; the budget is not being enforced")
	}
	elapsed := time.Since(start)

	// Allow scheduling slop, but not a whole sniff window on top of the budget.
	limit := budget + sniffBudget/2
	if elapsed > limit+200*time.Millisecond {
		t.Errorf("transparent entry took %v against a %v budget (limit %v). "+
			"The dial clock must start from the accepted-connection time, not from "+
			"the moment Connect is called -- otherwise sniff time is added on top "+
			"and the promised ceiling is exceeded", elapsed, budget, limit)
	}
}
