package admin

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/config"
)

// wsHandshakeRaw performs the upgrade request and returns the raw status and body.
//
// Written separately from dialWS because dialWS asserts 101 and fatals otherwise, which is
// exactly the case this file needs to observe.
func wsHandshakeRaw(t *testing.T, addr string) (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	req := "GET /api/ws HTTP/1.1\r\nHost: " + addr + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(body)
}

// waitForSessions blocks until n sessions are registered.
//
// The registry is filled by the handler goroutine, so a test that connects and immediately
// asserts races it.
func waitForSessions(t *testing.T, srv *Server, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		srv.mu.Lock()
		got := len(srv.sessions)
		srv.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d sessions registered, want %d", got, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// setLiveConfig installs a config the way Apply does: through the Deps.Cfg hook the server
// actually reads. Writing s.cfg instead would only change the boot snapshot, which the cap
// deliberately does not consult.
func setLiveConfig(t *testing.T, srv *Server, c *config.Config) {
	t.Helper()
	srv.mu.Lock()
	deps := srv.deps
	srv.mu.Unlock()
	if deps == nil || deps.Apply == nil {
		t.Fatal("server has no Apply hook")
	}
	deps.Apply(c)
}

// TestWSConnectionCapIsEnforced pins the cap that stops one session from opening unlimited
// ticker goroutines.
//
// There was no cap at all: every connection costs a goroutine on a 1s ticker plus a write
// mutex, and the only limit was the operator's patience in opening tabs. A script holding a
// valid session cookie could make the panel slow for the person using it -- not a privilege
// escalation, but a denial of the console by the console.
//
// The refusal must arrive BEFORE the upgrade. Rejecting after it looks identical to a working
// connection that silently stops updating: the panel shows "connected" and no data, which a
// browser cannot report.
func TestWSConnectionCapIsEnforced(t *testing.T) {
	srv := newWiredServer(t)
	setLiveConfig(t, srv, capConfig(2))

	ts := httptest.NewServer(srv.routes())
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")

	var clients []*wsClient
	for i := 0; i < 2; i++ {
		clients = append(clients, dialWS(t, addr, ""))
	}
	t.Cleanup(func() {
		for _, c := range clients {
			c.conn.Close()
		}
	})
	waitForSessions(t, srv, 2)

	code, body := wsHandshakeRaw(t, addr)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("third connection answered %d, want 503: an upgraded-then-dropped "+
			"connection is indistinguishable from a healthy one in the browser", code)
	}
	if !strings.Contains(body, "上限") {
		t.Errorf("refusal does not explain itself: %q", body)
	}
}

// TestWSConnectionCapAllowsUpToTheLimit: an off-by-one in a cap is the difference between
// "the panel works" and "the second tab is refused".
func TestWSConnectionCapAllowsUpToTheLimit(t *testing.T) {
	srv := newWiredServer(t)
	setLiveConfig(t, srv, capConfig(3))

	ts := httptest.NewServer(srv.routes())
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")

	var clients []*wsClient
	for i := 0; i < 3; i++ {
		clients = append(clients, dialWS(t, addr, ""))
	}
	t.Cleanup(func() {
		for _, c := range clients {
			c.conn.Close()
		}
	})
	waitForSessions(t, srv, 3)

	code, _ := wsHandshakeRaw(t, addr)
	if code != http.StatusServiceUnavailable {
		t.Errorf("fourth connection answered %d, want 503", code)
	}
}

// TestWSCapReadsLiveConfig: the cap has to follow the setting, not the boot value.
//
// A cap that only changes on restart is the "saved but not in effect" shape this project
// keeps removing -- and here it is worse than most: the operator lowers the limit, sees
// success, and the tabs keep piling up.
func TestWSCapReadsLiveConfig(t *testing.T) {
	srv := newWiredServer(t)
	setLiveConfig(t, srv, capConfig(4))
	if got := srv.maxWSConns(); got != 4 {
		t.Fatalf("maxWSConns = %d, want 4", got)
	}

	setLiveConfig(t, srv, capConfig(9))
	if got := srv.maxWSConns(); got != 9 {
		t.Errorf("maxWSConns = %d after the setting changed, want 9: a cap that only "+
			"updates on restart is a setting that does nothing", got)
	}

	// Zero falls back to the built-in default rather than meaning "no cap".
	setLiveConfig(t, srv, capConfig(0))
	if got := srv.maxWSConns(); got <= 0 {
		t.Errorf("maxWSConns = %d with 0 configured, want the built-in default: 0 must "+
			"not mean unlimited", got)
	}
}

// capConfig returns a config with only the WS cap changed.
func capConfig(n int) *config.Config {
	c := config.Default()
	c.Server.Admin.MaxWSConns = n
	return c
}
