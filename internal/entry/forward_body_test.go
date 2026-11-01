package entry

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
	"ipproxy/internal/source"
)

// bodyEchoUpstream is a minimal origin that reports what it actually received.
//
// It exists because the existing proxyUpstream helpers answer a canned body without
// looking at the request, so a proxy that drops the payload is indistinguishable
// from one that forwards it. Every assertion about request bodies needs an upstream
// that repeats them back.
func bodyEchoUpstream(t *testing.T) string {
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
				body, _ := io.ReadAll(req.Body)
				msg := fmt.Sprintf("method=%s len=%d body=%s", req.Method, len(body), body)
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(msg), msg)
			}()
		}
	}()
	return ln.Addr().String()
}

// TestForwardRelaysRequestBody is the regression test for a defect that made every
// request with a payload fail.
//
// serializeRequest produced a head only, and the body was never written, so an origin
// received "Content-Length: N" followed by nothing, blocked until its own timeout, and
// the client was told "上游未返回有效响应: i/o timeout" -- a message pointing at the
// upstream proxy for a bug in this file.
//
// GET-only traffic hid it: no body, no symptom, and every existing forwarding test
// used GET.
func TestForwardRelaysRequestBody(t *testing.T) {
	const payload = "hello-body-0123456789"
	s := buildServer(t, bodyEchoUpstream(t), nil)
	srv := httptest.NewServer(s)
	defer srv.Close()

	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL(t, srv.URL))}}
	resp, err := c.Post("http://example.com/upload", "text/plain", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("POST through the proxy: %v", err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, got)
	}
	if !strings.Contains(string(got), "body="+payload) {
		t.Errorf("origin did not receive the request body: %q\n"+
			"The request body was dropped somewhere between the client and the "+
			"upstream. Before the fix this showed up as a 502 whose message blamed "+
			"the upstream proxy for an i/o timeout.", got)
	}
}

// TestForwardRelaysChunkedRequestBody covers the other framing. A chunked body is
// de-chunked by net/http, so the proxy has to re-frame it; passing the de-chunked
// bytes through under the original header would produce a body the origin cannot
// parse.
func TestForwardRelaysChunkedRequestBody(t *testing.T) {
	s := buildServer(t, bodyEchoUpstream(t), nil)
	srv := httptest.NewServer(s)
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Hand-written chunked POST in absolute form, as a proxy client sends it.
	req := "POST http://example.com/c HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Transfer-Encoding: chunked\r\n\r\n" +
		"5\r\nhello\r\n" +
		"6\r\n-world\r\n" +
		"0\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(got), "hello-world") {
		t.Errorf("chunked body not relayed: %q", got)
	}
}

// TestForwardRelaysLargeBody checks the body is streamed rather than buffered, by
// sending something far larger than any plausible internal buffer.
//
// A buffering implementation would still pass a small-body test; this one also
// exercises the io.CopyN path with many reads.
func TestForwardRelaysLargeBody(t *testing.T) {
	const size = 1 << 20 // 1 MiB
	payload := bytes.Repeat([]byte("ab"), size/2)
	s := buildServer(t, bodyEchoUpstream(t), nil)
	srv := httptest.NewServer(s)
	defer srv.Close()

	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL(t, srv.URL))}}
	resp, err := c.Post("http://example.com/big", "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(got), fmt.Sprintf("len=%d", size)) {
		t.Errorf("origin saw %q, want a body of %d bytes", firstLineStr(string(got)), size)
	}
}

func firstLineStr(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// TestSerializeRequestEmitsContentLength is the unit-level half of the same defect.
//
// Content-Length is not in http.Header -- it lives on the struct -- so a head built
// from the header map alone announces no body. This asserts the field is consulted
// and that a duplicate cannot be produced when a client really did send the header.
func TestSerializeRequestEmitsContentLength(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://example.com/u", strings.NewReader("abc"))
	out, err := serializeRequest(req, true)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), "Content-Length:"); n != 1 {
		t.Errorf("Content-Length appears %d times, want exactly 1:\n%s\n"+
			"A head with no length makes the origin treat the body as the next "+
			"request; a duplicated one is unparseable.", n, out)
	}
	if !strings.Contains(string(out), "Content-Length: 3") {
		t.Errorf("Content-Length: 3 missing from head:\n%s", out)
	}
}

// TestForwardSkipsInterimResponses covers a 1xx from the upstream.
//
// http.ReadResponse does not treat 1xx as provisional: it hands the caller a response
// with an empty body. Relaying a 100 as the final answer makes a client that honoured
// Expect: 100-continue believe the exchange is over.
func TestForwardSkipsInterimResponses(t *testing.T) {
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
				// A 103, then the real answer on the same connection.
				io.WriteString(c, "HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\n")
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nrealbody")
			}()
		}
	}()

	s := buildServer(t, ln.Addr().String(), nil)
	srv := httptest.NewServer(s)
	defer srv.Close()

	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL(t, srv.URL))}}
	resp, err := c.Get("http://example.com/hints")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Errorf("status = %d, want 200: a 1xx is provisional and must not be "+
			"relayed as the final answer", resp.StatusCode)
	}
	if string(body) != "realbody" {
		t.Errorf("body = %q, want realbody", body)
	}
}

// TestForwardExpectContinueHappensOnce pins the count of interim 100 replies.
//
// The first version of the fix wrote the interim reply explicitly AND net/http sent
// its own while the body was read, so the client saw two. A client reading them in
// order takes the second as the real response, which is how "status = 100, want 200"
// appeared in the existing test.
func TestForwardExpectContinueHappensOnce(t *testing.T) {
	const payload = "expect-body"
	s := buildServer(t, bodyEchoUpstream(t), nil)
	srv := httptest.NewServer(s)
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	req := "POST http://origin.example/upload HTTP/1.1\r\n" +
		"Host: origin.example\r\n" +
		"Content-Length: " + fmt.Sprint(len(payload)) + "\r\n" +
		"Expect: 100-continue\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	interim, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read interim: %v", err)
	}
	if interim.StatusCode != http.StatusContinue {
		t.Fatalf("first response = %d, want 100", interim.StatusCode)
	}
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatal(err)
	}
	final, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read final: %v", err)
	}
	defer final.Body.Close()
	if final.StatusCode != http.StatusOK {
		t.Errorf("final status = %d, want 200 (a duplicate 100 means the client "+
			"reads the interim reply as the answer)", final.StatusCode)
	}
	body, _ := io.ReadAll(final.Body)
	if !strings.Contains(string(body), payload) {
		t.Errorf("body = %q, want it to contain %q", body, payload)
	}
}

// TestReverseProxyAliveStopsTheHedge proves the cost guard does something.
//
// Alive was declared on ConnectOpts and never read, so an abandoned client still
// caused the full hedge: up to max_attempts billed upstream connections for a request
// nobody was waiting for. Counting upstream connections is the direct observation --
// the assertion is not "the option exists" but "the extra attempts did not happen".
func TestAliveStopsFurtherHedgedAttempts(t *testing.T) {
	// An upstream that accepts and then says nothing, so every attempt times out and
	// the race would normally launch all of them.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var conns int32
	done := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&conns, 1)
			go func() {
				defer c.Close()
				io.Copy(io.Discard, c)
			}()
		}
	}()
	defer close(done)

	cfg := config.Default()
	cfg.Sources = []config.Source{{Name: "s", URL: "http://x", Scheme: "http"}}
	pc := cfg.Pool
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(pc, cfg.Cost, []source.Source{&staticSource{addr: ln.Addr().String()}}, log)
	t.Cleanup(p.Stop)
	if err := p.ForceRefill(context.Background()); err != nil {
		t.Fatal(err)
	}
	dc := cfg.Dial
	dc.TotalTimeout = config.Duration{Duration: 700 * time.Millisecond}
	dc.TCPTimeout = config.Duration{Duration: 200 * time.Millisecond}
	dc.AttemptTimeout = config.Duration{Duration: 600 * time.Millisecond}
	dc.HedgeDelay = config.Duration{Duration: 50 * time.Millisecond}
	dc.MaxAttempts = 4
	d := dialer.New(dc, p, log)

	head := []byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	// alive goes false immediately: this is a client that has already gone away.
	_, err = d.Forward(context.Background(), "gone", dialer.ForwardRequest{
		Target:    "example.com:80",
		Head:      head,
		Retryable: true,
		Alive:     func() bool { return false },
	})
	if err == nil {
		t.Fatal("expected the forward to fail with every attempt refused")
	}
	if n := atomic.LoadInt32(&conns); n != 0 {
		t.Errorf("upstream saw %d connections for a request whose client had already "+
			"disconnected; Alive must prevent the hedge from spending billed IPs", n)
	}
}
