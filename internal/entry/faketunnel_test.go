package entry

import (
	"io"
	"net"
	"testing"
	"time"
)

// TestPipeTunnelRejectsNonTLSUpstream pins the fake-tunnel defence (ExpectTLS).
//
// This provider's HTTP upstreams answer "200 Connection Established" and then inject a
// Squid error page into the tunnel. A 200 does NOT mean "the target was reached". Without
// this check the client receives HTML where it expects a TLS ServerHello, fails with an
// opaque TLS error (curl rc=60) and -- worse -- retries into the same dead IP. The check
// must also withhold the bogus payload from the client and report the IP through
// OnBadProxy so it is retired.
func TestPipeTunnelRejectsNonTLSUpstream(t *testing.T) {
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()

	// The client speaks first; a real TLS ClientHello starts with 0x16.
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x05}
	go func() {
		clientPeer.Write(hello)
		io.Copy(io.Discard, clientPeer)
	}()
	defer clientPeer.Close()

	// The fake upstream consumes exactly the ClientHello, then answers with HTML.
	// Reading a fixed count matters: a blanket io.Copy would block forever, the payload
	// would never be written, and the test would time out without ever exercising the
	// check.
	bogus := []byte("<html><body>Squid error page</body></html>")
	go func() {
		got := make([]byte, len(hello))
		if _, err := io.ReadFull(upPeer, got); err != nil {
			return
		}
		upPeer.Write(bogus)
		io.Copy(io.Discard, upPeer)
	}()
	defer upPeer.Close()

	var badReason string
	badCalls := 0
	st := pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{
		Idle:       3 * time.Second,
		FirstByte:  3 * time.Second,
		ExpectTLS:  true,
		OnBadProxy: func(reason string) { badReason = reason; badCalls++ },
	})

	if st.Reason != "upstream_not_tls" {
		t.Fatalf("reason = %q, want upstream_not_tls: a non-TLS first byte must be rejected",
			st.Reason)
	}
	if badCalls != 1 {
		t.Errorf("OnBadProxy called %d times, want exactly 1 (the IP must be retired)", badCalls)
	}
	if badReason == "" {
		t.Error("OnBadProxy received an empty reason")
	}
	// TunnelStats.Up is client->upstream, Down is upstream->client. The bogus payload
	// must not reach the client, so Down must stay 0 even though Up carries the hello.
	if st.Down != 0 {
		t.Errorf("Down = %d bytes, want 0: the bogus payload must not reach the client", st.Down)
	}
}

// TestPipeTunnelAcceptsTLSUpstream is the complement: a real TLS record must pass through
// untouched, or the defence would break every working proxy.
func TestPipeTunnelAcceptsTLSUpstream(t *testing.T) {
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()

	hello := []byte{0x16, 0x03, 0x01}
	go func() {
		clientPeer.Write(hello)
		io.Copy(io.Discard, clientPeer)
	}()
	defer clientPeer.Close()

	greeting := []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0xAA, 0xBB} // ServerHello
	go func() {
		got := make([]byte, len(hello))
		if _, err := io.ReadFull(upPeer, got); err != nil {
			return
		}
		upPeer.Write(greeting)
		// Hold the connection open briefly so the read loop can see the bytes before
		// the idle deadline fires.
		time.Sleep(150 * time.Millisecond)
	}()
	defer upPeer.Close()

	badCalled := false
	st := pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{
		Idle:       500 * time.Millisecond,
		FirstByte:  3 * time.Second,
		ExpectTLS:  true,
		OnBadProxy: func(string) { badCalled = true },
	})
	if badCalled {
		t.Error("a genuine TLS record was rejected as a bad proxy")
	}
	if st.Reason == "upstream_not_tls" {
		t.Errorf("reason = upstream_not_tls for valid TLS bytes")
	}
	if st.Down < int64(len(greeting)) {
		t.Errorf("Down = %d bytes, want at least %d: valid TLS must reach the client",
			st.Down, len(greeting))
	}
}

// TestPipeTunnelNoTLSCheckWhenDisabled: ExpectTLS applies only to CONNECT-to-443. Cleartext
// and SOCKS5 tunnels carry arbitrary protocols, so the check must be off there or every
// non-TLS tunnel would be killed the moment it starts talking.
func TestPipeTunnelNoTLSCheckWhenDisabled(t *testing.T) {
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()

	req := []byte("GET / HTTP/1.1\r\n\r\n")
	go func() {
		clientPeer.Write(req)
		io.Copy(io.Discard, clientPeer)
	}()
	defer clientPeer.Close()

	payload := []byte("HTTP/1.1 200 OK\r\n\r\nhi")
	go func() {
		got := make([]byte, len(req))
		if _, err := io.ReadFull(upPeer, got); err != nil {
			return
		}
		upPeer.Write(payload)
		time.Sleep(150 * time.Millisecond)
	}()
	defer upPeer.Close()

	badCalled := false
	st := pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{
		Idle:       500 * time.Millisecond,
		FirstByte:  3 * time.Second,
		ExpectTLS:  false,
		OnBadProxy: func(string) { badCalled = true },
	})
	if badCalled || st.Reason == "upstream_not_tls" {
		t.Errorf("plaintext payload rejected with ExpectTLS off (reason=%q)", st.Reason)
	}
	if st.Down < int64(len(payload)) {
		t.Errorf("Down = %d, want %d: cleartext must be forwarded", st.Down, len(payload))
	}
}
