package entry

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
)

// statsRecorder is a stand-in for stat.Store.
type statsRecorder struct {
	mu    sync.Mutex
	calls []struct {
		entry, dst string
		st         TunnelStats
	}
}

func (r *statsRecorder) hook(name, dst string, st TunnelStats) {
	r.mu.Lock()
	r.calls = append(r.calls, struct {
		entry, dst string
		st         TunnelStats
	}{name, dst, st})
	r.mu.Unlock()
}

func (r *statsRecorder) snapshot() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

// TestEntryStatsHookIsCalledOnConnect proves the hook is wired to a real tunnel.
//
// stat.Store.NoteProcess and AddBytes were written, unit-tested, and never called by
// anything: the per-process table on the hijack page, the bytes_up/bytes_down series
// and the request counter in every chart were permanently zero. A counter that nobody
// increments is indistinguishable from a counter that is always zero, which is how it
// survived an audit round with a green suite.
//
// This drives a CONNECT through the real server and asserts the hook fired with the
// bytes that actually flowed -- not just that a setter exists.
func TestEntryStatsHookIsCalledOnConnect(t *testing.T) {
	up := proxyUpstream(t, "stats-body")
	s := buildServer(t, up, nil)
	rec := &statsRecorder{}
	s.SetStatsHook(rec.hook)

	srv := httptest.NewServer(s)
	defer srv.Close()

	// The target must be something that actually accepts a connection.
	//
	// This fixture used to name example.com:443, so whether the hook fired depended on the
	// machine's outbound network and DNS: the fake upstream dials the CONNECT target for real.
	// Passed alone, failed in a full run -- the worst shape of flake, because the green case
	// looks like proof.
	origin := proxyUpstream(t, "origin")
	target := strings.TrimPrefix(origin, "http://")
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// Read the 200 so the tunnel exists before writing payload.
	head := make([]byte, 64)
	nr, err := conn.Read(head)
	if err != nil {
		t.Fatalf("read CONNECT reply: %v", err)
	}
	if !strings.Contains(string(head[:nr]), "200") {
		t.Fatalf("CONNECT was refused: %q", string(head[:nr]))
	}
	if _, err := io.WriteString(conn, "hello-stats"); err != nil {
		t.Fatal(err)
	}
	conn.Close()

	deadline := time.Now().Add(3 * time.Second)
	for rec.snapshot() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rec.snapshot() == 0 {
		t.Fatal("the entry never reported a finished connection, so every panel " +
			"byte counter and the per-process table stay at zero")
	}

	rec.mu.Lock()
	first := rec.calls[0]
	rec.mu.Unlock()
	if first.entry != "http" {
		t.Errorf("entry key = %q, want http", first.entry)
	}
	if first.dst != origin {
		t.Errorf("dst = %q, want %q", first.dst, origin)
	}
	if first.st.Up == 0 {
		t.Errorf("client→upstream bytes = 0 after sending a payload")
	}
}

// TestEntryStatsHookIsCalledOnForward covers the cleartext path, which has no tunnel
// and would otherwise be invisible in both the series and the process table.
func TestEntryStatsHookIsCalledOnForward(t *testing.T) {
	s := buildServer(t, bodyEchoUpstream(t), nil)
	rec := &statsRecorder{}
	s.SetStatsHook(rec.hook)
	srv := httptest.NewServer(s)
	defer srv.Close()

	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL(t, srv.URL))}}
	resp, err := c.Get("http://example.com/x")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	deadline := time.Now().Add(3 * time.Second)
	for rec.snapshot() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rec.snapshot() == 0 {
		t.Fatal("the cleartext path reported nothing")
	}
	rec.mu.Lock()
	got := rec.calls[0]
	rec.mu.Unlock()
	if got.entry != "http" || got.st.Reason != "forward" {
		t.Errorf("entry=%q reason=%q, want http/forward", got.entry, got.st.Reason)
	}
	if got.st.Down == 0 {
		t.Error("downstream bytes = 0 after a 200 with a body")
	}
}

// TestStatsHookNilIsSafe: every constructor call that does not install a hook must
// keep working. The setter is optional by design, so a nil hook cannot panic.
func TestStatsHookNilIsSafe(t *testing.T) {
	cfg := config.Default()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pool.New(cfg.Pool, cfg.Cost, nil, log)
	defer p.Stop()
	d := dialer.New(cfg.Dial, p, log)
	s := NewHTTPServer(cfg.Server, d, p, cfg.Pool, log)
	// Directly, with no tunnel: this is the path a panic would take.
	s.reportStats("example.com:80", TunnelStats{Up: 1, Down: 2})

	tr := NewTransparentServerFromConfig(d, p, log, *cfg, TunnelTimeouts{})
	tr.reportStats("tun:x.exe", "example.com:80", TunnelStats{})
}
