package probe

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// TestSYNDowngradesToTCPWithoutAdmin pins the fallback the settings page promises.
//
// checkSYN used to return ErrSYNUnsupported as a failed Result, so choosing syn on an
// unelevated run -- the normal way to run this program -- reported every address as
// unreachable. The panel then showed a screen of red rows for a mode the operator had just
// picked from a dropdown, and nothing said the mode itself was the problem.
//
// The hook is replaced rather than the test being skipped when elevated: this machine runs
// the suite as administrator, so a privilege-dependent skip would mean the branch is never
// exercised by the only person who runs the suite.
func TestSYNDowngradesToTCPWithoutAdmin(t *testing.T) {
	orig := dialSYNImpl
	dialSYNImpl = func(context.Context, net.IP, uint16, time.Duration) (net.Conn, error) {
		return nil, ErrSYNUnsupported
	}
	t.Cleanup(func() { dialSYNImpl = orig })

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
			_ = c.Close()
		}
	}()

	p := New(ModeSYN, 2*time.Second, 1)
	res := p.CheckAll(context.Background(), []string{ln.Addr().String()})
	if len(res) != 1 {
		t.Fatalf("got %d results, want 1", len(res))
	}
	r := res[0]

	if r.Err != nil && errors.Is(r.Err, ErrSYNUnsupported) {
		t.Fatalf("syn returned ErrSYNUnsupported as a failure: a non-elevated run would "+
			"report every proxy as unreachable for a mode the panel offers. err=%v", r.Err)
	}
	if !r.OK {
		t.Fatalf("OK = false for a listening address: %v", r.Err)
	}
	if r.Note == "" {
		t.Error("downgraded to tcp with no Note: the caller cannot tell the answer came " +
			"from a different check than the one it asked for")
	}
	if !strings.Contains(r.Note, "tcp") {
		t.Errorf("Note = %q, does not name the check that actually ran", r.Note)
	}
}

// TestSYNStillReportsRealFailures: the fallback must not swallow a genuine dial error.
//
// Without this, replacing every failure with a tcp retry would look like a correct fix:
// the downgrade test would pass while a dead proxy was reported reachable.
func TestSYNStillReportsRealFailures(t *testing.T) {
	orig := dialSYNImpl
	dialSYNImpl = func(context.Context, net.IP, uint16, time.Duration) (net.Conn, error) {
		return nil, errors.New("被防火墙丢弃")
	}
	t.Cleanup(func() { dialSYNImpl = orig })

	p := New(ModeSYN, 500*time.Millisecond, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listening, so a tcp fallback would fail too

	res := p.CheckAll(context.Background(), []string{addr})
	if len(res) != 1 {
		t.Fatalf("got %d results, want 1", len(res))
	}
	if res[0].OK {
		t.Error("a real dial error was reported as OK")
	}
	if res[0].Note != "" {
		t.Errorf("Note = %q on a real failure: the downgrade note must not appear when "+
			"no downgrade happened", res[0].Note)
	}
}
