package ws

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestAcceptMatchesTheRFCExample pins the handshake hash against the vector in RFC 6455
// section 1.3. This is the one value a browser validates before it will talk: get it wrong
// and the upgrade appears to succeed while every frame is ignored.
func TestAcceptMatchesTheRFCExample(t *testing.T) {
	const key = "dGhlIHNhbXBsZSBub25jZQ=="
	const want = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got := Accept(key); got != want {
		t.Errorf("Accept(%q) = %q, want %q", key, got, want)
	}
}

// TestOriginCheck pins the same-origin rule.
//
// A console that stores upstream proxy credentials must not accept a cross-origin upgrade:
// Origin is set by the browser and cannot be forged from JavaScript, so comparing it to
// Host is a complete same-origin policy for a page served from the same address.
func TestOriginCheck(t *testing.T) {
	cases := []struct {
		origin, host string
		want         bool
	}{
		{"", "127.0.0.1:9000", true}, // non-browser client
		{"http://127.0.0.1:9000", "127.0.0.1:9000", true},
		{"https://127.0.0.1:9000", "127.0.0.1:9000", true}, // scheme is irrelevant to same-origin-ness here
		{"http://evil.example", "127.0.0.1:9000", false},
		{"http://127.0.0.1:9001", "127.0.0.1:9000", false},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/api/ws", nil)
		r.Host = tc.host
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if got := DefaultOriginCheck(r); got != tc.want {
			t.Errorf("origin=%q host=%q -> %v, want %v", tc.origin, tc.host, got, tc.want)
		}
	}
}

// ---------- framing helpers ---------- //

// maskedFrame builds a client frame: the client side must mask, and the server must
// reject one that does not.
func maskedFrame(fin bool, op byte, payload []byte) []byte {
	var out bytes.Buffer
	b0 := op
	if fin {
		b0 |= 0x80
	}
	out.WriteByte(b0)
	n := len(payload)
	switch {
	case n < 126:
		out.WriteByte(0x80 | byte(n))
	case n <= 0xffff:
		out.WriteByte(0x80 | 126)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(n))
		out.Write(l[:])
	default:
		out.WriteByte(0x80 | 127)
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(n))
		out.Write(l[:])
	}
	mask := [4]byte{1, 2, 3, 4}
	out.Write(mask[:])
	for i, b := range payload {
		out.WriteByte(b ^ mask[i%4])
	}
	return out.Bytes()
}

// bareConn wraps a net.Conn with a reader over an in-memory frame stream, so the frame
// decoder can be driven without a real socket.
func bareConn(frames []byte) *Conn {
	return &Conn{br: bufio.NewReader(bytes.NewReader(frames))}
}

// TestReadMessageUnmasksPayload covers the masking rule end to end.
func TestReadMessageUnmasksPayload(t *testing.T) {
	c := bareConn(maskedFrame(true, OpText, []byte("hello")))
	msg, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if string(msg.Data) != "hello" {
		t.Errorf("payload = %q, want hello (unmasking is required, not optional)", msg.Data)
	}
}

// TestReadMessageRejectsUnmaskedClientFrame: RFC 6455 5.1 requires every client frame to
// be masked. Accepting an unmasked one means accepting traffic that a proxy could have
// injected, and the rule is cheap to enforce.
func TestReadMessageRejectsUnmaskedClientFrame(t *testing.T) {
	frame := []byte{0x81, 0x05, 'h', 'e', 'l', 'l', 'o'} // FIN|text, no mask bit
	_, err := bareConn(frame).ReadMessage()
	if err == nil {
		t.Fatal("an unmasked client frame was accepted")
	}
	if !strings.Contains(err.Error(), "掩码") {
		t.Errorf("error = %v, want it to name the mask requirement", err)
	}
}

// TestReadMessageLengthForms covers all three payload length encodings.
func TestReadMessageLengthForms(t *testing.T) {
	for _, n := range []int{5, 300, 70000} {
		payload := bytes.Repeat([]byte("a"), n)
		msg, err := bareConn(maskedFrame(true, OpText, payload)).ReadMessage()
		if err != nil {
			t.Fatalf("len=%d: %v", n, err)
		}
		if len(msg.Data) != n {
			t.Errorf("len=%d: got %d bytes", n, len(msg.Data))
		}
	}
}

// TestReadMessageReassemblesFragments: a browser splits a message when its buffer fills,
// so a console that only reads single-frame messages works in testing and fails on a large
// payload.
func TestReadMessageReassemblesFragments(t *testing.T) {
	var frames []byte
	frames = append(frames, maskedFrame(false, OpText, []byte("Hello, "))...)
	frames = append(frames, maskedFrame(false, OpContinuation, []byte("fragmented "))...)
	frames = append(frames, maskedFrame(true, OpContinuation, []byte("world"))...)

	msg, err := bareConn(frames).ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if string(msg.Data) != "Hello, fragmented world" {
		t.Errorf("payload = %q", msg.Data)
	}
}

// TestReadMessageAnswersPingInline: a control frame may arrive between two fragments, and
// RFC 6455 requires an immediate pong. A decoder that treats every non-continuation frame
// as an error would drop a perfectly legal sequence.
func TestReadMessageAnswersPingInline(t *testing.T) {
	var frames []byte
	frames = append(frames, maskedFrame(false, OpText, []byte("part1"))...)
	frames = append(frames, maskedFrame(true, OpPing, []byte("pingdata"))...)
	frames = append(frames, maskedFrame(true, OpContinuation, []byte("part2"))...)

	// Capture what the connection writes back.
	pr, pw := net.Pipe()
	defer pr.Close()
	c := &Conn{conn: pw, br: bufio.NewReader(bytes.NewReader(frames))}

	type res struct {
		msg Message
		err error
	}
	done := make(chan res, 1)
	go func() {
		m, err := c.ReadMessage()
		done <- res{m, err}
	}()

	// The pong must arrive before the message completes.
	_ = pr.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(pr, hdr); err != nil {
		t.Fatalf("no pong came back: %v", err)
	}
	if hdr[0]&0x0f != OpPong {
		t.Errorf("opcode = %#x, want pong", hdr[0]&0x0f)
	}
	if hdr[0]&0x80 == 0 {
		t.Error("pong was fragmented; control frames must set FIN")
	}
	body := make([]byte, hdr[1]&0x7f)
	if _, err := io.ReadFull(pr, body); err != nil {
		t.Fatalf("read pong body: %v", err)
	}
	if string(body) != "pingdata" {
		t.Errorf("pong body = %q, want the ping payload echoed (RFC 6455 5.5.3)", body)
	}

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("ReadMessage: %v", r.err)
		}
		if string(r.msg.Data) != "part1part2" {
			t.Errorf("payload = %q", r.msg.Data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ReadMessage never returned")
	}
}

// TestServerFramesAreNotMasked: RFC 6455 5.1 forbids a server from masking. A masked
// server frame is rejected by browsers with no useful error message.
func TestServerFramesAreNotMasked(t *testing.T) {
	pr, pw := net.Pipe()
	defer pr.Close()
	c := &Conn{conn: pw}
	go func() { _ = c.WriteText([]byte("hi")) }()

	_ = pr.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(pr, hdr); err != nil {
		t.Fatalf("read frame head: %v", err)
	}
	if hdr[1]&0x80 != 0 {
		t.Error("server frame has the mask bit set; browsers require server frames unmasked")
	}
	if hdr[1]&0x7f != 2 {
		t.Errorf("length = %d, want 2", hdr[1]&0x7f)
	}
}

// TestUpgradeWritesTheHandshake drives the real HTTP path, because the accept hash and the
// hijack are the two parts a unit test of the frame codec cannot reach.
func TestUpgradeWritesTheHandshake(t *testing.T) {
	var up Upgrader
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		// Echo one message so the client sees a complete round trip.
		m, err := c.ReadMessage()
		if err == nil {
			_ = c.WriteText(m.Data)
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	key := "dGhlIHNhbXBsZSBub25jZQ=="
	req := "GET /api/ws HTTP/1.1\r\nHost: " + addr + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read handshake: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != Accept(key) {
		t.Errorf("Sec-WebSocket-Accept = %q, want %q -- a browser aborts the connection "+
			"when this does not match its key", got, Accept(key))
	}

	// One masked text frame in, the same payload out.
	//
	// The reply is read as a raw server frame rather than through Conn.ReadMessage: that
	// method enforces the client-mask rule, and applying it to a server frame is exactly
	// backwards. Reading the bytes directly also asserts the framing the browser will
	// check -- FIN, text opcode, and no mask bit.
	if _, err := conn.Write(maskedFrame(true, OpText, []byte("ping"))); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		t.Fatalf("read frame head: %v", err)
	}
	if hdr[0]&0x80 == 0 {
		t.Error("server frame did not set FIN")
	}
	if op := hdr[0] & 0x0f; op != OpText {
		t.Errorf("opcode = %#x, want text", op)
	}
	if hdr[1]&0x80 != 0 {
		t.Error("server frame is masked; a browser rejects that")
	}
	n := int(hdr[1] & 0x7f)
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		t.Fatalf("read frame body: %v", err)
	}
	if string(body) != "ping" {
		t.Errorf("echo = %q, want ping", body)
	}
}

// TestUpgradeRefusesCrossOrigin is the security half of the handshake.
func TestUpgradeRefusesCrossOrigin(t *testing.T) {
	var up Upgrader
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = up.Upgrade(w, r)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req := "GET /api/ws HTTP/1.1\r\nHost: " + addr + "\r\n" +
		"Origin: http://evil.example\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for a cross-origin upgrade", resp.StatusCode)
	}
}
