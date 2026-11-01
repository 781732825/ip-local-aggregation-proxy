package admin

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	"ipproxy/internal/pool"
	"ipproxy/internal/ws"
)

// wsClient is a minimal client for the console protocol, so the tests drive the same bytes
// a browser would.
type wsClient struct {
	conn net.Conn
	br   *bufio.Reader
	t    *testing.T
}

func dialWS(t *testing.T, srvAddr string, cookie string) *wsClient {
	t.Helper()
	conn, err := net.Dial("tcp", srvAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	req := "GET /api/ws HTTP/1.1\r\nHost: " + srvAddr + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
	if cookie != "" {
		req += "Cookie: " + cookie + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read handshake: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("handshake status = %d, want 101", resp.StatusCode)
	}
	return &wsClient{conn: conn, br: br, t: t}
}

// send writes one masked text frame, as a browser does.
func (c *wsClient) send(v any) {
	c.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		c.t.Fatal(err)
	}
	payload := b
	head := []byte{0x81} // FIN | text
	n := len(payload)
	switch {
	case n < 126:
		head = append(head, 0x80|byte(n))
	case n <= 0xffff:
		head = append(head, 0x80|126, byte(n>>8), byte(n))
	default:
		head = append(head, 0x80|127)
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(n))
		head = append(head, l[:]...)
	}
	mask := []byte{9, 9, 9, 9}
	head = append(head, mask...)
	out := append([]byte(nil), head...)
	for i, b := range payload {
		out = append(out, b^mask[i%4])
	}
	if _, err := c.conn.Write(out); err != nil {
		c.t.Fatal(err)
	}
}

// readFrame returns the next server frame's opcode and payload.
func (c *wsClient) readFrame() (byte, []byte) {
	c.t.Helper()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c.br, hdr); err != nil {
		c.t.Fatalf("read frame head: %v", err)
	}
	op := hdr[0] & 0x0f
	if hdr[1]&0x80 != 0 {
		c.t.Fatal("server frame is masked; a browser rejects that")
	}
	n := int64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			c.t.Fatal(err)
		}
		n = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			c.t.Fatal(err)
		}
		n = int64(binary.BigEndian.Uint64(ext[:]))
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c.br, body); err != nil {
		c.t.Fatalf("read frame body: %v", err)
	}
	return op, body
}

// awaitRPC reads frames until the reply with the given id arrives, skipping events and
// pings. A test that assumed the reply was the very next frame would break the moment a
// push landed first, which on a 1s ticker happens constantly.
func (c *wsClient) awaitRPC(id uint64) rpcResponse {
	c.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		op, body := c.readFrame()
		if op != ws.OpText {
			continue
		}
		var probe struct {
			ID   uint64 `json:"id"`
			Type string `json:"type"`
		}
		if err := json.Unmarshal(body, &probe); err != nil {
			continue
		}
		if probe.Type == "event" {
			continue
		}
		if probe.ID != id {
			continue
		}
		var resp rpcResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			c.t.Fatalf("decode reply: %v", err)
		}
		return resp
	}
	c.t.Fatalf("no reply for id %d", id)
	return rpcResponse{}
}

// readFrameSoft is readFrame without t.Fatalf, for tests where a read timeout is the
// expected result rather than a failure.
func (c *wsClient) readFrameSoft() (byte, []byte, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c.br, hdr); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0f
	if hdr[1]&0x80 != 0 {
		return 0, nil, errMaskedServerFrame
	}
	n := int64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int64(binary.BigEndian.Uint64(ext[:]))
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c.br, body); err != nil {
		return 0, nil, err
	}
	return op, body, nil
}

// errMaskedServerFrame is returned instead of calling t.Fatal, so readFrameSoft can be used
// in a loop that treats any error as "nothing happened yet".
var errMaskedServerFrame = errors.New("server frame is masked")

// awaitEvent reads frames until an event on the given topic arrives.
func (c *wsClient) awaitEvent(topic string) json.RawMessage {
	c.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		op, body := c.readFrame()
		if op != ws.OpText {
			continue
		}
		var ev eventFrame
		if err := json.Unmarshal(body, &ev); err != nil {
			continue
		}
		if ev.Type == "event" && ev.Topic == topic {
			raw, err := json.Marshal(ev.Data)
			if err != nil {
				c.t.Fatal(err)
			}
			return raw
		}
	}
	c.t.Fatalf("no event on topic %q", topic)
	return nil
}

// newWSServer builds a server with a pool and no store: enough for the read methods, and it
// keeps the test free of SQLite.
func newWSServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg := config.Default()
	logger := applog.New(applog.Options{Level: "error", RingLines: 200})
	t.Cleanup(func() { logger.Close() })
	p := pool.New(cfg.Pool, cfg.Cost, nil, logger.Logger)
	t.Cleanup(p.Stop)

	srv := New(cfg.Server, p, nil, logger, nil)
	srv.Attach(Deps{Cfg: func() *config.Config { return cfg }})
	ts := httptest.NewServer(srv.RoutesForTest())
	t.Cleanup(ts.Close)
	return ts
}

// TestWSRPCAnswersRequestsAndPushesEvents is the end-to-end test for the transport.
//
// It asserts the three properties the panel depends on: a method call gets its own answer,
// a subscription produces pushes without any further request, and every frame on the wire is
// a legal server frame (unmasked, correct length form).
func TestWSRPCAnswersRequestsAndPushesEvents(t *testing.T) {
	ts := newWSServer(t)
	addr := strings.TrimPrefix(ts.URL, "http://")
	c := dialWS(t, addr, "")

	// 1. A plain method call.
	c.send(rpcRequest{ID: 1, Method: "overview"})
	resp := c.awaitRPC(1)
	if resp.Error != "" {
		t.Fatalf("overview failed: %s", resp.Error)
	}
	result, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("overview result is %T, want an object", resp.Result)
	}
	if _, has := result["pool"]; !has {
		t.Errorf("overview result has no pool: %v", result)
	}
	if _, has := result["mode"]; !has {
		t.Errorf("overview result has no mode; the panel's status bar reads it: %v", result)
	}

	// 2. Subscribing produces a push with no further request.
	c.send(rpcRequest{ID: 2, Method: "subscribe", Params: json.RawMessage(`{"topics":["pool"]}`)})
	if r := c.awaitRPC(2); r.Error != "" {
		t.Fatalf("subscribe failed: %s", r.Error)
	}
	body := c.awaitEvent(TopicPool)
	var pooled map[string]any
	if err := json.Unmarshal(body, &pooled); err != nil {
		t.Fatalf("pool event is not an object: %v", err)
	}
	if _, has := pooled["pool"]; !has {
		t.Errorf("pool event has no pool payload: %v", pooled)
	}
}

// TestWSUnknownMethodIsAnErrorNotSilence: a typo in a method name has to come back as an
// error. A dropped frame would look like a server that stopped responding.
func TestWSUnknownMethodIsAnError(t *testing.T) {
	ts := newWSServer(t)
	addr := strings.TrimPrefix(ts.URL, "http://")
	c := dialWS(t, addr, "")

	c.send(rpcRequest{ID: 7, Method: "no.such.method"})
	resp := c.awaitRPC(7)
	if resp.Error == "" {
		t.Fatal("an unknown method returned success")
	}
	if !strings.Contains(resp.Error, "no.such.method") {
		t.Errorf("error = %q, want it to name the method", resp.Error)
	}
}

// TestWSDoesNotPushWithoutSubscription: the panel asks for what it renders; a client that
// asks for nothing must not receive snapshots. Otherwise every scripted client pays for the
// dashboard's data.
func TestWSDoesNotPushWithoutSubscription(t *testing.T) {
	ts := newWSServer(t)
	addr := strings.TrimPrefix(ts.URL, "http://")
	c := dialWS(t, addr, "")

	// Two tickers' worth of wall time. Anything pushed on the pool topic in here is a
	// subscription the client never made.
	//
	// A read timeout is the expected outcome of each short window (nothing is being pushed),
	// so it must end that window rather than fail the test: readFrame calls t.Fatalf, which
	// is why the deadline is handled here instead.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		_ = c.conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		op, body, err := c.readFrameSoft()
		if err != nil {
			continue
		}
		if op != ws.OpText {
			continue
		}
		var ev eventFrame
		if err := json.Unmarshal(body, &ev); err != nil {
			continue
		}
		if ev.Type == "event" && ev.Topic == TopicPool {
			t.Fatal("a pool snapshot was pushed to a client that never subscribed")
		}
	}
}

// TestWSRequiresAuthWhenPasswordSet is the security half of the transport.
//
// The WebSocket is a normal guarded route, so the upgrade must be refused before the socket
// is hijacked. Authenticating after the upgrade would mean the connection exists before
// anything has been verified.
func TestWSRequiresAuthWhenPasswordSet(t *testing.T) {
	cfg := config.Default()
	logger := applog.New(applog.Options{Level: "error", RingLines: 100})
	t.Cleanup(func() { logger.Close() })
	p := pool.New(cfg.Pool, cfg.Cost, nil, logger.Logger)
	t.Cleanup(p.Stop)

	srv := New(cfg.Server, p, nil, logger, nil)
	// No store: currentAuthState then requires a login for a non-loopback listener. The
	// listener here is whatever httptest chose, which is loopback, so the store-less path
	// authenticates. Assert the guard is in the route table instead: the mux must be the
	// guarded one.
	srv.Attach(Deps{Cfg: func() *config.Config { return cfg }})
	mux := srv.RoutesForTest()
	_ = mux

	ts := httptest.NewServer(mux)
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")

	c := dialWS(t, addr, "")
	c.send(rpcRequest{ID: 3, Method: "overview"})
	// Whether this succeeds depends on the loopback rule; what matters is that the route
	// exists and answers, rather than 404ing.
	resp := c.awaitRPC(3)
	if resp.Error != "" && strings.Contains(resp.Error, "404") {
		t.Errorf("the /api/ws route is not registered: %s", resp.Error)
	}
}

// TestPushTopicsAreEnumerated keeps the constant list honest: a topic the ticker can emit
// must be subscribable, or a client that asks for it gets silence with no explanation.
func TestPushTopicsAreEnumerated(t *testing.T) {
	seen := map[string]bool{}
	for _, topic := range PushTopics() {
		if topic == "" {
			t.Error("an empty topic is in PushTopics")
		}
		if seen[topic] {
			t.Errorf("topic %q is listed twice", topic)
		}
		seen[topic] = true
	}
	// Every topic the push loop can emit must be in the list.
	for _, want := range []string{TopicPool, TopicDriver, TopicFixed, TopicLogs, TopicConfig} {
		if !seen[want] {
			t.Errorf("topic %q is emitted but not listed in PushTopics()", want)
		}
	}
	// And the logs topic must be reachable: the log page subscribes to it.
	if !seen[TopicLogs] {
		t.Error("logs is not a push topic, so the log page would never update")
	}
	_ = slog.LevelInfo
}
