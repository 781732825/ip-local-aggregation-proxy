package entry

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// testTLSClientHello builds a minimal ClientHello carrying an SNI extension.
func testTLSClientHello(serverName string) []byte {
	name := []byte(serverName)

	// server_name extension payload: list length + type(0) + name length + name
	sni := make([]byte, 0, 5+len(name))
	sni = append(sni, byte((len(name)+3)>>8), byte(len(name)+3))
	sni = append(sni, 0x00) // host_name
	sni = append(sni, byte(len(name)>>8), byte(len(name)))
	sni = append(sni, name...)

	ext := make([]byte, 0, 4+len(sni))
	ext = append(ext, 0x00, 0x00) // type: server_name
	ext = append(ext, byte(len(sni)>>8), byte(len(sni)))
	ext = append(ext, sni...)

	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03) // client_version TLS1.2
	body = append(body, bytes.Repeat([]byte{0xAB}, 32)...)
	body = append(body, 0x00)                   // session id length
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)             // compression
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 0x01) // client_hello
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 0x16, 0x03, 0x01) // handshake, TLS1.0 record
	rec = append(rec, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestTLSServerName(t *testing.T) {
	cases := []string{"example.com", "a.b.c.d.example.org", "xn--fiqs8s.cn"}
	for _, want := range cases {
		hello := testTLSClientHello(want)
		if got := tlsServerName(hello); got != want {
			t.Errorf("tlsServerName() = %q, want %q", got, want)
		}
	}
}

func TestTLSServerNameRejectsGarbage(t *testing.T) {
	cases := [][]byte{
		nil,
		{0x16},
		{0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}, // not client_hello
		bytes.Repeat([]byte{0xFF}, 64),
	}
	for i, c := range cases {
		if got := tlsServerName(c); got != "" {
			t.Errorf("case %d: expected no SNI, got %q", i, got)
		}
	}
}

func TestHTTPHostHeader(t *testing.T) {
	cases := []struct {
		req  string
		want string
	}{
		{"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", "example.com"},
		{"POST /x HTTP/1.1\r\nhost:   lower.example  \r\n\r\n", "lower.example"},
		{"GET / HTTP/1.1\r\nHost: example.com:8443\r\n\r\n", "example.com"},
		{"GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: after.example\r\n\r\n", "after.example"},
		{"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n", ""},
		{"NOTAMETHOD / HTTP/1.1\r\nHost: nope\r\n\r\n", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := httpHostHeader([]byte(c.req)); got != c.want {
			t.Errorf("httpHostHeader(%q) = %q, want %q", c.req, got, c.want)
		}
	}
}

// TestPeekDoesNotConsumeBytes is the regression test for the SOCKS5 400 bug:
// bytes read while sniffing must still reach the upstream.
func TestPeekDoesNotConsumeBytes(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	payload := testTLSClientHello("must-survive.example")

	go func() {
		_, _ = client.Write(payload)
	}()

	s := &TransparentServer{sniff: true}

	// Mirror ServeConn's sniffing path: wrap in a bufio.Reader, peek, then read
	// everything back through the same reader.
	br := bufio.NewReaderSize(server, 4096)
	_ = s.peekHostFrom(server, br)

	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(io.LimitReader(br, int64(len(payload))))
	if err != nil {
		t.Fatalf("read after peek: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("peek consumed bytes: got %d bytes, want %d\ngot[:16]=%x", len(got), len(payload), got[:min(16, len(got))])
	}
}
