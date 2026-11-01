package entry

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// fastTunnel runs one complete, immediately successful tunnel and returns its stats.
func fastTunnel(t *testing.T, firstByte time.Duration) TunnelStats {
	t.Helper()
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()

	go func() {
		clientPeer.Write([]byte{0x16, 0x03, 0x01})
		// Drain whatever comes back, then let the tunnel end.
		buf := make([]byte, 64)
		clientPeer.Read(buf)
		clientPeer.Close()
	}()
	go func() {
		b := make([]byte, 3)
		if _, err := io.ReadFull(upPeer, b); err != nil {
			return
		}
		upPeer.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x00})
		upPeer.Close()
	}()

	return pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{
		Idle:      2 * time.Second,
		FirstByte: firstByte,
		ExpectTLS: true,
	})
}

// TestFirstByteTimerReleasedOnFastSuccess.
//
// armFirstByte used to call time.AfterFunc and throw the *Timer away, so a tunnel that
// completed in microseconds still left a pending timer for the whole first_byte window.
// A pending timer keeps its closure alive, and that closure captures both sockets: at 256
// concurrent connections with an 8s window, a churn of short requests accumulates
// retained connections that serve no purpose. Stopping the timer on return is the fix, and
// the observable proof is that no armed-and-unfired timer survives the tunnel.
func TestFirstByteTimerReleasedOnFastSuccess(t *testing.T) {
	// A window far longer than this test: without the fix every iteration leaves one
	// timer behind and the count climbs linearly.
	const n = 50
	before := liveFirstByteTimers.Load()

	for i := 0; i < n; i++ {
		st := fastTunnel(t, 4*time.Second)
		if st.Down == 0 {
			t.Fatalf("iteration %d: tunnel carried no upstream bytes, fixture is wrong", i)
		}
	}

	after := liveFirstByteTimers.Load()
	if after != before {
		t.Errorf("after %d fast successful tunnels, %d first-byte timer(s) still armed "+
			"(was %d): each one retains its sockets until the window expires",
			n, after-before, before)
	}
}

// TestFirstByteTimerCountedWhenItFires: the counter must also come back down when the
// timer actually fires, otherwise the assertion above would pass for the wrong reason
// (a counter that only ever increments makes every later comparison meaningless).
func TestFirstByteTimerCountedWhenItFires(t *testing.T) {
	clientSide, clientPeer := net.Pipe()
	upSide, upPeer := net.Pipe()

	// Client speaks, upstream never answers: the first-byte timer fires.
	go func() {
		clientPeer.Write([]byte{0x16, 0x03, 0x01})
		io.Copy(io.Discard, clientPeer)
	}()
	defer clientPeer.Close()
	go func() {
		io.Copy(io.Discard, upPeer)
	}()
	defer upPeer.Close()

	before := liveFirstByteTimers.Load()
	st := pipeTunnel(clientSide, clientSide, upSide, TunnelTimeouts{
		Idle:      2 * time.Second,
		FirstByte: 80 * time.Millisecond,
	})
	if st.Reason != "upstream_first_byte_timeout" {
		t.Fatalf("reason = %q, want upstream_first_byte_timeout", st.Reason)
	}
	// The callback decrements; give it a moment to be observed (it runs before closeUp,
	// so by the time pipeTunnel returns it has already run).
	if got := liveFirstByteTimers.Load(); got != before {
		t.Errorf("first-byte timer that fired left the counter at %d (was %d)", got, before)
	}
}

// TestFirstByteTimerNotArmedWithoutClientBytes: FirstByte==0 disables the check, and a
// tunnel where the client never sends anything never arms it either. Arming in those cases
// would be a timer that can only ever fire spuriously.
func TestFirstByteTimerNotArmedWhenDisabled(t *testing.T) {
	before := liveFirstByteTimers.Load()
	st := fastTunnel(t, 0) // disabled
	if st.Down == 0 {
		t.Fatal("fixture produced no upstream bytes")
	}
	if got := liveFirstByteTimers.Load(); got != before {
		t.Errorf("FirstByte=0 still armed %d timer(s)", got-before)
	}
}

var _ = atomic.Int64{}
