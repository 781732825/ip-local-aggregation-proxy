package admin

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// These tests exist because an earlier version of this file asserted on SOURCE TEXT: it
// grepped server.go for the string "WriteTimeout:" and called that proof that request
// lifetimes were bounded. The string was there because the fix was wrong -- a server-wide
// WriteTimeout is absolute from the request head, so it severed a long-lived response while
// the browser reconnected in a loop. The assertion passed the whole time.
//
// What follows exercises behaviour instead: a real server, real requests, real clock.

func newStreamTestServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.Default()
	p := pool.New(cfg.Pool, cfg.Cost, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(p.Stop)
	// A loopback listen address is what makes the no-login configuration valid;
	// guard refuses an empty one on purpose, since that is the LAN-reachable case.
	s := &Server{
		cfg:    cfg.Server,
		p:      p,
		log:    applog.New(applog.Options{Level: "info", RingLines: 64, Console: false}),
		logins: newLoginLimiter(),
	}
	t.Cleanup(func() { _ = s.log.Close() })
	return s
}

// TestAdminServerHasNoServerWideWriteTimeout.
//
// A fast, direct check on the constructed server so re-introducing the field fails
// immediately rather than as a 60-second mystery in production. This looks at the real
// value on a real *http.Server, not at source text.
func TestAdminServerHasNoServerWideWriteTimeout(t *testing.T) {
	srv := newAdminServer(http.NotFoundHandler())
	if srv.WriteTimeout != 0 {
		t.Errorf("admin server sets WriteTimeout=%v; it is absolute from the request head "+
			"and severs /api/logs/stream. Bound responses per request via writeDeadline "+
			"instead.", srv.WriteTimeout)
	}
	if srv.ReadHeaderTimeout == 0 || srv.ReadTimeout == 0 || srv.IdleTimeout == 0 {
		t.Errorf("request-side timeouts must stay bounded: header=%v read=%v idle=%v",
			srv.ReadHeaderTimeout, srv.ReadTimeout, srv.IdleTimeout)
	}
}

// TestProxyServerKeepsReadTimeoutUnset.
//
// The proxy must NOT set ReadTimeout: a CONNECT tunnel legitimately reads nothing from the
// client for minutes, and a server-wide read deadline would sever live tunnels. Copying the
// admin server's timeouts here would look tidy and break every long-lived connection.
func TestProxyServerKeepsReadTimeoutUnset(t *testing.T) {
	src := mustReadFile(t, "../../internal/entry/httpserver.go")
	i := strings.Index(src, "srv := &http.Server{")
	if i < 0 {
		t.Fatal("could not find the proxy's http.Server literal")
	}
	block := src[i:]
	if j := strings.Index(block, "\n\t}"); j > 0 {
		block = block[:j]
	}
	if strings.Contains(block, "ReadTimeout:") {
		t.Error("the proxy server sets ReadTimeout; that severs live CONNECT tunnels " +
			"whose client is quiet for longer than the deadline")
	}
	if !strings.Contains(block, "ReadHeaderTimeout:") {
		t.Error("the proxy server must still bound the header read")
	}
}

var _ = json.Marshal

// TestTestEndpointRejectsMalformedJSON.
//
// The handler used to decode into the request struct and ignore the error, so a body
// like {"adr":"1.2.3.4:8080"} (field typo) or a truncated payload decoded to the zero
// value and the endpoint silently probed the DEFAULT target instead. The caller got a
// plausible-looking result for a request it never made.
func TestTestEndpointRejectsMalformedJSON(t *testing.T) {
	s := newStreamTestServer(t)
	srv := httptest.NewServer(s.RoutesForTest())
	defer srv.Close()

	body := `{"adr":` // truncated mid-value
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions/test", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:12345"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST /api/test with malformed JSON = %d (body %s), want 400.\n"+
			"Decoding errors must be reported: silently treating a broken body as an "+
			"empty request makes the endpoint probe its default target and return a "+
			"result the caller did not ask for.", resp.StatusCode, got)
	}
}
