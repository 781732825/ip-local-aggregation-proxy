package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
	"ipproxy/internal/source"
)

type stubSource struct{ addrs []string }

func (s *stubSource) Name() string   { return "stub" }
func (s *stubSource) Scheme() string { return "http" }
func (s *stubSource) Fetch(ctx context.Context, n int) ([]source.Proxy, error) {
	var out []source.Proxy
	for _, a := range s.addrs {
		out = append(out, source.Proxy{Addr: a, Scheme: "http", Source: "stub",
			ExpireAt: time.Now().Add(10 * time.Minute)})
	}
	return out, nil
}

func newAdmin(t *testing.T) (http.Handler, *pool.Pool) {
	t.Helper()
	cfg := config.Default()
	log := applog.New(applog.Options{Level: "debug", RingLines: 100})
	t.Cleanup(func() { log.Close() })
	pc := cfg.Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	p := pool.New(pc, cfg.Cost, []source.Source{&stubSource{addrs: []string{"9.9.9.9:1"}}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(p.Stop)
	p.ForceRefill(context.Background())
	d := dialer.New(cfg.Dial, p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := New(cfg.Server, p, d, log, nil)

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.guard(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><title>IPProxy</title>")
	}))
	mux.HandleFunc("/api/stats", s.guard(s.handleStats))
	mux.HandleFunc("/api/pool", s.guard(s.handlePool))
	mux.HandleFunc("/api/logs", s.guard(s.handleLogs))
	mux.HandleFunc("/api/actions/rotate", s.guard(s.handleRotate))
	mux.HandleFunc("/api/actions/refill", s.guard(s.handleRefill))
	mux.HandleFunc("/metrics", s.handleMetrics)
	return mux, p
}

func req(t *testing.T, h http.Handler, method, path string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = "127.0.0.1:5555"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestStatsEndpoint(t *testing.T) {
	h, _ := newAdmin(t)
	w := req(t, h, http.MethodGet, "/api/stats", nil)
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	var snap pool.Snapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if snap.Rotation != "sticky" {
		t.Errorf("rotation = %q", snap.Rotation)
	}
}

func TestPanelHTMLIsServed(t *testing.T) {
	h, _ := newAdmin(t)
	w := req(t, h, http.MethodGet, "/", nil)
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "IPProxy") {
		t.Error("panel should render the app name")
	}
}

func TestRotateRequiresPost(t *testing.T) {
	h, _ := newAdmin(t)
	if w := req(t, h, http.MethodGet, "/api/actions/rotate", nil); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET rotate => %d, want 405", w.Code)
	}
	w := req(t, h, http.MethodPost, "/api/actions/rotate", nil)
	if w.Code != 200 {
		t.Fatalf("POST rotate => %d (%s)", w.Code, w.Body.String())
	}
}

func TestLogsEndpoint(t *testing.T) {
	h, _ := newAdmin(t)
	w := req(t, h, http.MethodGet, "/api/logs", nil)
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	var lines []applog.Line
	if err := json.Unmarshal(w.Body.Bytes(), &lines); err != nil {
		t.Fatalf("decode: %v", err)
	}
}

func TestProbeHTTPThroughFakeProxy(t *testing.T) {
	// A tiny CONNECT/forward proxy so ProbeHTTP has something real to talk to.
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
				buf := make([]byte, 512)
				n, _ := c.Read(buf)
				if !strings.HasPrefix(string(buf[:n]), "CONNECT") {
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"ip\":\"1.2\"}")
					return
				}
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				buf2 := make([]byte, 512)
				n2, _ := c.Read(buf2)
				if strings.HasPrefix(string(buf2[:n2]), "GET") {
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"ip\":\"1.3\"}")
				}
			}()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body, err := ProbeHTTP(ctx, "http", ln.Addr().String(), "http://example.com/ip")
	if err != nil {
		t.Fatalf("ProbeHTTP: %v", err)
	}
	if !strings.Contains(body, "200") {
		t.Errorf("probe body = %q", body)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	h, _ := newAdmin(t)
	mux, ok := h.(*http.ServeMux)
	if !ok {
		t.Skip("handler is not a ServeMux")
	}
	w := req(t, mux, http.MethodGet, "/metrics", nil)
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		"ipproxy_leases_total",
		"ipproxy_pool_entries{state=\"fresh\"}",
		"ipproxy_degraded",
		"# TYPE ipproxy_dial_latency_p95_ms gauge",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q\n%s", want, body)
		}
	}
}

// TestPoolEndpointExposesConfig guards the response, not just the struct.
//
// TestSnapshotConfigIsFullyFilled (internal/pool) proves Snapshot() fills the
// fields. It cannot prove the handler forwards them: dropping `"config":
// snap.Config` from handlePool left every package green, while the README tells
// operators to read GET /api/pool -> config.max_leases_per_hour / max_leases_per_day
// to see their remaining quota. The documented path has to have a test on it.
func TestPoolEndpointExposesConfig(t *testing.T) {
	cfg := config.Default()
	cfg.Cost.MaxLeasesPerHour = 7
	cfg.Cost.MaxLeasesPerDay = 11

	p := pool.New(cfg.Pool, cfg.Cost, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(p.Stop)

	// A loopback listener is what makes the no-login-needed configuration valid;
	// guard refuses an empty (and therefore non-loopback) listen address on
	// purpose, since that is the address a LAN client could reach.
	cfg2 := config.Default()
	s := &Server{
		cfg: cfg2.Server, p: p,
		log:    applog.New(applog.Options{Level: "info", RingLines: 10, Console: false}),
		logins: newLoginLimiter(),
	}
	t.Cleanup(func() { _ = s.log.Close() })

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/pool", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	s.RoutesForTest().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/pool = %d, body %s", rec.Code, rec.Body.String())
	}

	var body struct {
		Config *struct {
			MaxLeasesPerHour int    `json:"max_leases_per_hour"`
			MaxLeasesPerDay  int    `json:"max_leases_per_day"`
			RefreshMode      string `json:"refresh_mode"`
			TunnelIdleMS     int64  `json:"tunnel_idle_ms"`
			LowWatermark     int    `json:"low_watermark"`
			Batch            int    `json:"batch"`
			TTLSecs          int64  `json:"ttl_secs"`
		} `json:"config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v\nbody: %s", err, rec.Body.String())
	}
	if body.Config == nil {
		t.Fatalf("response has no config block; the documented way to read the "+
			"billing caps is gone\nbody: %s", rec.Body.String())
	}
	if body.Config.MaxLeasesPerHour != 7 {
		t.Errorf("config.max_leases_per_hour = %d, want 7", body.Config.MaxLeasesPerHour)
	}
	if body.Config.MaxLeasesPerDay != 11 {
		t.Errorf("config.max_leases_per_day = %d, want 11", body.Config.MaxLeasesPerDay)
	}
	if body.Config.RefreshMode == "" {
		t.Error("config.refresh_mode empty")
	}
	if body.Config.TunnelIdleMS == 0 {
		t.Error("config.tunnel_idle_ms zero")
	}
	if body.Config.LowWatermark == 0 || body.Config.Batch == 0 || body.Config.TTLSecs == 0 {
		t.Errorf("low_watermark/batch/ttl_secs should be present: %+v", *body.Config)
	}
}
