package dialer

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// authUpstream is an HTTP proxy that demands Proxy-Authorization on every request,
// CONNECT or absolute-URI alike. It records what it saw so a test can assert on the
// exact bytes rather than on "it worked".
type authUpstream struct {
	ln       net.Listener
	addr     string
	wantUser string
	wantPass string

	mu       sync.Mutex
	seen     []string // Proxy-Authorization values, in arrival order
	requests []string // request lines, in arrival order
	rejected int
}

func newAuthUpstream(t *testing.T, user, pass string) *authUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &authUpstream{ln: ln, addr: ln.Addr().String(), wantUser: user, wantPass: pass}
	t.Cleanup(func() { ln.Close() })
	go a.serve()
	return a
}

func (a *authUpstream) serve() {
	for {
		c, err := a.ln.Accept()
		if err != nil {
			return
		}
		go a.handle(c)
	}
}

func (a *authUpstream) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	got := req.Header.Get("Proxy-Authorization")
	a.mu.Lock()
	a.seen = append(a.seen, got)
	a.requests = append(a.requests, req.Method+" "+req.RequestURI)
	// No account configured means "this proxy accepts anyone": an absent header is
	// correct, and a header would be the failure this test is looking for.
	noAccount := a.wantUser == "" && a.wantPass == ""
	ok := got == "Basic "+basicToken(a.wantUser, a.wantPass)
	if noAccount {
		ok = got == ""
	}
	if !ok {
		a.rejected++
	}
	a.mu.Unlock()

	if !ok {
		io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if req.Method == http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		io.Copy(c, br)
		return
	}
	body := "ok"
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	io.Copy(io.Discard, br)
}

func (a *authUpstream) snapshot() (seen, requests []string, rejected int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.seen...), append([]string(nil), a.requests...), a.rejected
}

func basicToken(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

type fixedProxy struct {
	scheme, addr, user, pass string
}

// fixedPool builds a pool holding one already-added fixed entry, bypassing extraction.
func fixedPool(t *testing.T, p fixedProxy) *pool.Pool {
	t.Helper()
	pc := config.Default().Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	pc.AcquireTimeout = config.Duration{Duration: 3 * time.Second}
	pl := pool.New(pc, config.Cost{}, nil,
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(pl.Stop)
	pl.SetMode(config.PoolModeFixedOnly)
	pl.SetFixed([]pool.FixedProxy{{
		Addr: p.addr, Scheme: p.scheme, User: p.user, Pass: p.pass,
	}})
	return pl
}

func credDialer(t *testing.T, pl *pool.Pool) *Dialer {
	t.Helper()
	dc := config.Default().Dial
	dc.TotalTimeout = config.Duration{Duration: 3 * time.Second}
	dc.TCPTimeout = config.Duration{Duration: 500 * time.Millisecond}
	dc.AttemptTimeout = config.Duration{Duration: 3 * time.Second}
	dc.MaxAttempts = 1
	dc.HedgeDelay = config.Duration{Duration: 100 * time.Millisecond}
	return New(dc, pl, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
}

// TestForwardSendsUpstreamProxyAuth is the regression for a 407 that only ever hit
// cleartext traffic.
//
// httpConnect adds Proxy-Authorization, but the absolute-URI path writes a request the
// entry layer pre-serialised -- and that layer deletes the header on purpose, because the
// CLIENT's proxy credentials are not the UPSTREAM's. Nothing re-added the upstream's, so
// a fixed HTTP proxy with a login worked for https:// (CONNECT) and returned 407 for
// every plain http:// request. Same proxy, same credentials, half the traffic dead.
func TestForwardSendsUpstreamProxyAuth(t *testing.T) {
	up := newAuthUpstream(t, "bob", "s3cret")
	pl := fixedPool(t, fixedProxy{scheme: "http", addr: up.addr, user: "bob", pass: "s3cret"})
	d := credDialer(t, pl)

	reqBytes := []byte("GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := d.Forward(ctx, "c", ForwardRequest{
		Target: "example.com", Head: reqBytes, Retryable: true,
	})
	if err != nil {
		t.Fatalf("forward through an authenticated fixed proxy: %v", err)
	}
	defer res.Conn.Close()

	seen, reqs, rejected := up.snapshot()
	if rejected > 0 {
		t.Errorf("upstream rejected %d request(s) with 407; saw %v", rejected, seen)
	}
	want := "Basic " + basicToken("bob", "s3cret")
	found := false
	for _, s := range seen {
		if s == want {
			found = true
		}
	}
	if !found {
		t.Errorf("upstream saw Proxy-Authorization %v, want %q", seen, want)
	}
	if len(reqs) == 0 || !strings.HasPrefix(reqs[0], "GET http://") {
		t.Errorf("request line %v is not absolute-URI form", reqs)
	}
}

// TestForwardWithoutCredentialsSendsNoAuthHeader: an upstream with no account must not
// receive a bogus header (some proxies reject rather than ignore it).
func TestForwardWithoutCredentialsSendsNoAuthHeader(t *testing.T) {
	up := newAuthUpstream(t, "", "")
	pl := fixedPool(t, fixedProxy{scheme: "http", addr: up.addr})
	d := credDialer(t, pl)

	reqBytes := []byte("GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := d.Forward(ctx, "c", ForwardRequest{
		Target: "example.com", Head: reqBytes, Retryable: true,
	})
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	defer res.Conn.Close()

	seen, _, _ := up.snapshot()
	for _, s := range seen {
		if s != "" {
			t.Errorf("no credentials configured but the upstream saw %q", s)
		}
	}
}

// TestConnectSendsUpstreamProxyAuth is the https:// half of the same contract, so the two
// paths are pinned to one behaviour rather than drifting apart again.
func TestConnectSendsUpstreamProxyAuth(t *testing.T) {
	up := newAuthUpstream(t, "bob", "s3cret")
	pl := fixedPool(t, fixedProxy{scheme: "http", addr: up.addr, user: "bob", pass: "s3cret"})
	d := credDialer(t, pl)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Connect(ctx, "c", "example.com:443", ConnectOpts{})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	seen, reqs, rejected := up.snapshot()
	if rejected > 0 {
		t.Errorf("CONNECT was rejected with 407; saw %v", seen)
	}
	if len(reqs) == 0 || !strings.HasPrefix(reqs[0], "CONNECT ") {
		t.Errorf("request line %v is not CONNECT", reqs)
	}
}

// TestWithProxyAuthReplacesStaleHeader.
//
// A client may itself be configured to talk to the same proxy, in which case its request
// already carries Proxy-Authorization. Appending a second header would let the stale one
// win (proxies take the first), authenticating as the wrong account; the replacement must
// be in place.
func TestWithProxyAuthReplacesStaleHeader(t *testing.T) {
	in := []byte("GET http://h/p HTTP/1.1\r\nHost: h\r\nProxy-Authorization: Basic c3RhbGU6b2xk\r\nX-Keep: 1\r\n\r\nBODY")
	out := string(withProxyAuth(in, Credentials{User: "u", Pass: "p"}))

	if strings.Count(out, "Proxy-Authorization:") != 1 {
		t.Errorf("expected exactly one Proxy-Authorization, got:\n%s", out)
	}
	if strings.Contains(out, "c3RhbGU6b2xk") {
		t.Errorf("stale credentials survived:\n%s", out)
	}
	if !strings.Contains(out, "Proxy-Authorization: Basic "+basicToken("u", "p")) {
		t.Errorf("new credentials missing:\n%s", out)
	}
	if !strings.Contains(out, "X-Keep: 1") {
		t.Errorf("unrelated header dropped:\n%s", out)
	}
	if !strings.HasSuffix(out, "\r\n\r\nBODY") {
		t.Errorf("body boundary damaged:\n%q", out)
	}
}

// TestWithProxyAuthInsertsBeforeHeaderTerminator: appending after the blank line would
// put the header in the body, where the upstream never reads it.
func TestWithProxyAuthInsertsBeforeHeaderTerminator(t *testing.T) {
	in := []byte("GET http://h/p HTTP/1.1\r\nHost: h\r\n\r\n")
	out := string(withProxyAuth(in, Credentials{User: "u", Pass: "p"}))
	head, body, found := strings.Cut(out, "\r\n\r\n")
	if !found {
		t.Fatalf("no header terminator in output: %q", out)
	}
	if body != "" {
		t.Errorf("body = %q, want empty", body)
	}
	if !strings.Contains(head, "Proxy-Authorization:") {
		t.Errorf("header landed outside the head:\n%s", out)
	}
}

// TestWithProxyAuthIgnoresMalformedInput: with no header terminator there is nowhere safe
// to insert, and inventing one would corrupt the request.
func TestWithProxyAuthIgnoresMalformedInput(t *testing.T) {
	in := []byte("GET http://h/p HTTP/1.1\r\nHost: h")
	if got := string(withProxyAuth(in, Credentials{User: "u", Pass: "p"})); got != string(in) {
		t.Errorf("malformed request was rewritten:\n%q", got)
	}
}

// TestBudgetErrorStatesNoDuration.
//
// dial.total_timeout is configurable. The sentinel used to hardcode "8 秒", so an operator
// who set 2000ms was told "8 秒预算内没有可用的上游代理" over X-IPProxy-Error (verified on a
// running instance). A wrong number in an error message is worse than no number: the
// operator cannot tell whether the budget or the software is lying, and the budget is
// already visible in the panel and the logs.
func TestBudgetErrorStatesNoDuration(t *testing.T) {
	msg := ErrBudget.Error()
	for _, bad := range []string{"8 秒", "8s", "8000"} {
		if strings.Contains(msg, bad) {
			t.Errorf("ErrBudget = %q hardcodes %q, but dial.total_timeout is configurable; "+
				"the message becomes wrong as soon as it is changed", msg, bad)
		}
	}
	if !strings.Contains(msg, "预算") {
		t.Errorf("ErrBudget = %q no longer mentions the budget, which is the actionable part", msg)
	}
}
