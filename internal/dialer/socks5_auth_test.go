package dialer

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// socksUpstream is a SOCKS5 proxy whose accepted auth methods and credentials are
// configurable, and which records the exact greeting it received. A byte-level fake is
// the only way to pin the sub-negotiation: a lenient proxy would accept a wrong encoding.
type socksUpstream struct {
	ln        net.Listener
	addr      string
	acceptsNo bool   // accepts method 0x00
	wantUser  string // required when acceptsNo is false
	wantPass  string

	greetings  [][]byte
	auths      []byte // raw RFC1929 payloads
	negotiated []byte // method the server chose
}

func newSocksUpstream(t *testing.T, acceptsNo bool, user, pass string) *socksUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &socksUpstream{ln: ln, addr: ln.Addr().String(), acceptsNo: acceptsNo, wantUser: user, wantPass: pass}
	t.Cleanup(func() { ln.Close() })
	go s.serve()
	return s
}

func (s *socksUpstream) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *socksUpstream) handle(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	s.greetings = append(s.greetings, append([]byte{hdr[0], hdr[1]}, methods...))

	hasNo, hasUserPass := false, false
	for _, m := range methods {
		switch m {
		case 0x00:
			hasNo = true
		case 0x02:
			hasUserPass = true
		}
	}

	var method byte
	switch {
	case s.acceptsNo && hasNo:
		method = 0x00
	case hasUserPass:
		method = 0x02
	default:
		c.Write([]byte{0x05, 0xFF})
		return
	}
	s.negotiated = append(s.negotiated, method)
	c.Write([]byte{0x05, method})

	if method == 0x02 {
		ver := make([]byte, 2)
		if _, err := io.ReadFull(c, ver); err != nil {
			return
		}
		user := make([]byte, int(ver[1]))
		if _, err := io.ReadFull(c, user); err != nil {
			return
		}
		pl := make([]byte, 1)
		if _, err := io.ReadFull(c, pl); err != nil {
			return
		}
		pass := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(c, pass); err != nil {
			return
		}
		raw := append([]byte{ver[0], ver[1]}, user...)
		raw = append(raw, pl[0])
		raw = append(raw, pass...)
		s.auths = append(s.auths, raw...)

		if ver[0] != 0x01 || string(user) != s.wantUser || string(pass) != s.wantPass {
			c.Write([]byte{0x01, 0x01})
			return
		}
		c.Write([]byte{0x01, 0x00})
	}

	// CONNECT request: read the whole thing, then answer success and echo.
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		io.ReadFull(c, b)
	case 0x03:
		l := make([]byte, 1)
		io.ReadFull(c, l)
		b := make([]byte, int(l[0]))
		io.ReadFull(c, b)
	case 0x04:
		b := make([]byte, 16)
		io.ReadFull(c, b)
	}
	p := make([]byte, 2)
	io.ReadFull(c, p)
	c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	io.Copy(c, c)
}

// socksFixedPool mirrors fixedPool for a socks5 upstream.
func socksFixedPool(t *testing.T, addr, user, pass string) *pool.Pool {
	t.Helper()
	pc := config.Default().Pool
	pc.Refill.MinInterval = config.Duration{Duration: time.Millisecond}
	pc.AcquireTimeout = config.Duration{Duration: 3 * time.Second}
	pl := pool.New(pc, config.Cost{}, nil,
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(pl.Stop)
	pl.SetMode(config.PoolModeFixedOnly)
	pl.SetFixed([]pool.FixedProxy{{Addr: addr, Scheme: "socks5", User: user, Pass: pass}})
	return pl
}

// TestSocks5OffersNoAuthFirstWhenCredentialsExist.
//
// A proxy that accepts both methods should take the cheaper path. Offering only 0x02
// would work too, but it makes every dial pay an extra round trip and hides a
// misconfigured credential behind "auth failed" instead of "not needed".
func TestSocks5OffersNoAuthFirstWhenCredentialsExist(t *testing.T) {
	up := newSocksUpstream(t, true, "", "")
	pl := socksFixedPool(t, up.addr, "user", "pass")
	d := credDialer(t, pl)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Connect(ctx, "c", "example.com:443", ConnectOpts{})
	if err != nil {
		t.Fatalf("connect through a socks5 proxy that accepts no-auth: %v", err)
	}
	defer c.Close()

	if len(up.negotiated) == 0 {
		t.Fatal("upstream never received a greeting")
	}
	if up.negotiated[0] != 0x00 {
		t.Errorf("negotiated method = %#x, want 0x00 (no-auth) when the proxy allows it", up.negotiated[0])
	}
	if len(up.auths) != 0 {
		t.Errorf("sub-negotiation ran even though no-auth was accepted: %x", up.auths)
	}
}

// TestSocks5OffersBothMethodsWhenCredentialsExist pins the greeting itself. Offering
// only 0x00 would make a proxy that requires auth answer 0xFF, and the error would read
// "proxy requires authentication but no account is configured" -- blaming the operator
// for a header the client never sent.
func TestSocks5OffersBothMethodsWhenCredentialsExist(t *testing.T) {
	up := newSocksUpstream(t, false, "user", "pass")
	pl := socksFixedPool(t, up.addr, "user", "pass")
	d := credDialer(t, pl)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Connect(ctx, "c", "example.com:443", ConnectOpts{})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	g := up.greetings[0]
	if g[0] != 0x05 {
		t.Errorf("version = %#x, want 0x05", g[0])
	}
	if g[1] != 0x02 {
		t.Errorf("offered %d methods, want 2", g[1])
	}
	got := []byte{g[2], g[3]}
	if !(got[0] == 0x00 && got[1] == 0x02) {
		t.Errorf("offered methods %v, want [0x00 0x02] (no-auth first)", got)
	}
	if len(up.negotiated) == 0 || up.negotiated[0] != 0x02 {
		t.Errorf("negotiated method = %v, want 0x02", up.negotiated)
	}
}

// TestSocks5SubNegotiationEncoding checks RFC 1929 byte for byte.
//
// The layout is fixed: version(0x01), ulen, uname, plen, passwd. A wrong length byte or a
// missing version prefix produces a proxy that answers "bad credentials" for correct
// credentials -- the failure looks like a password problem and is diagnosed as one.
func TestSocks5SubNegotiationEncoding(t *testing.T) {
	up := newSocksUpstream(t, false, "alice", "p@ss:word")
	pl := socksFixedPool(t, up.addr, "alice", "p@ss:word")
	d := credDialer(t, pl)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Connect(ctx, "c", "example.com:443", ConnectOpts{})
	if err != nil {
		t.Fatalf("connect with credentials containing @ and :: %v", err)
	}
	defer c.Close()

	want := []byte{0x01, 0x05}
	want = append(want, "alice"...)
	want = append(want, 0x09)
	want = append(want, "p@ss:word"...)
	if len(up.auths) != len(want) {
		t.Fatalf("RFC1929 payload = %x, want %x", up.auths, want)
	}
	for i := range want {
		if up.auths[i] != want[i] {
			t.Fatalf("RFC1929 payload differs at byte %d: got %x want %x", i, up.auths, want)
		}
	}
}

// TestSocks5NoCredentialsDoesNotOfferAuth: offering 0x02 without a username makes a
// strict proxy pick it and then fail on an empty credential, which reads as "bad
// password" for a proxy that never needed one.
func TestSocks5NoCredentialsDoesNotOfferAuth(t *testing.T) {
	up := newSocksUpstream(t, true, "", "")
	pl := socksFixedPool(t, up.addr, "", "")
	d := credDialer(t, pl)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Connect(ctx, "c", "example.com:443", ConnectOpts{})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	g := up.greetings[0]
	if g[1] != 0x01 || g[2] != 0x00 {
		t.Errorf("greeting offered methods %v, want exactly [0x00]", g[2:])
	}
}

// TestSocks5SurfacesWrongPasswordAsAuthFailure: a 0x01 status is an operator problem and
// must not be reported as a network problem.
func TestSocks5SurfacesWrongPasswordAsAuthFailure(t *testing.T) {
	up := newSocksUpstream(t, false, "alice", "right")
	pl := socksFixedPool(t, up.addr, "alice", "wrong")
	d := credDialer(t, pl)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := d.Connect(ctx, "c", "example.com:443", ConnectOpts{})
	if err == nil {
		t.Fatal("connected with a wrong password")
	}
	msg := err.Error()
	if !containsAll(msg, "用户名或密码错误") {
		t.Errorf("error %q does not identify a credential problem", msg)
	}
}

// TestSocks5AuthOver255BytesIsRefusedBeforeDialing: the length byte cannot express 256,
// so a long password must fail with a clear message instead of being silently truncated
// into a different credential.
func TestSocks5AuthOver255BytesIsRefusedBeforeDialing(t *testing.T) {
	long := make([]byte, 300)
	for i := range long {
		long[i] = 'x'
	}
	up := newSocksUpstream(t, false, string(long), "p")
	pl := socksFixedPool(t, up.addr, string(long), "p")
	d := credDialer(t, pl)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := d.Connect(ctx, "c", "example.com:443", ConnectOpts{})
	if err == nil {
		t.Fatal("connect succeeded with a 300-byte username")
	}
	if !containsAll(err.Error(), "255") {
		t.Errorf("error %q does not name the 255-byte limit", err)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		found := false
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// silence unused imports if the file is trimmed later.
var (
	_ = bufio.NewReader
	_ = base64.StdEncoding
	_ = fmt.Sprintf
)
