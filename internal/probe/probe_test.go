package probe

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestModeNoneSendsNothing(t *testing.T) {
	p := New(ModeNone, 50*time.Millisecond, 1)
	// A listener that records whether anyone connected.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	connected := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			connected <- struct{}{}
			c.Close()
		}
	}()

	res := p.Check(context.Background(), ln.Addr().String())
	if !res.OK {
		t.Fatalf("mode none must report OK (meaning 'no information'): %v", res.Err)
	}
	select {
	case <-connected:
		t.Fatal("mode none must not open any connection")
	case <-time.After(150 * time.Millisecond):
	}
}

// TestModeTCPFalsePositive is the important one: it pins down the documented
// limitation. A port that accepts TCP but would refuse to forward (as shown by
// an upstream answering CONNECT with 503) is reported healthy by this probe.
func TestModeTCPFalsePositive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Accept and immediately close: exactly what an upstream that passes the
	// TCP check and then refuses to forward looks like at this layer.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	p := New(ModeTCP, 500*time.Millisecond, 1)
	res := p.Check(context.Background(), ln.Addr().String())
	if !res.OK {
		t.Fatalf("tcp probe should report reachable: %v", res.Err)
	}
	// No assertion of usability is possible here, by design. The test exists to
	// make the limitation explicit rather than implied.
}

func TestModeTCPDetectsClosedPort(t *testing.T) {
	// Bind then close to obtain a port that is almost certainly unused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	p := New(ModeTCP, 300*time.Millisecond, 1)
	res := p.Check(context.Background(), addr)
	if res.OK {
		t.Fatal("tcp probe should report a closed port as unreachable")
	}
}

func TestCheckAllPreservesOrder(t *testing.T) {
	addrs := []string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"}
	p := New(ModeTCP, 200*time.Millisecond, 3)
	got := p.CheckAll(context.Background(), addrs)
	if len(got) != len(addrs) {
		t.Fatalf("got %d results, want %d", len(got), len(addrs))
	}
	for i := range addrs {
		if got[i].Addr != addrs[i] {
			t.Errorf("result %d addr = %q, want %q", i, got[i].Addr, addrs[i])
		}
	}
}

func TestChecksum(t *testing.T) {
	// The internet checksum property: computing over a buffer whose checksum
	// field is already filled in must yield zero. The field has to be zeroed
	// while computing the value itself, which is what the trailing two zero
	// bytes represent.
	data := []byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x00, 0x00}
	if got := checksum(data); got == 0 {
		t.Fatal("checksum of a non-zero payload must not be zero")
	}
	c := checksum(data)
	data[8] = byte(c >> 8)
	data[9] = byte(c)
	if got := checksum(data); got != 0 {
		t.Fatalf("checksum verification returned 0x%04X, want 0", got)
	}
}

// TestBuildSYN checks the assembled packet's shape: IPv4 header, TCP SYN flag
// and a self-consistent IP checksum.
func TestBuildSYN(t *testing.T) {
	src := net.IPv4(192, 168, 1, 10).To4()
	dst := net.IPv4(1, 1, 1, 1).To4()
	pkt := buildSYN(src, dst, 40000, 443)

	if len(pkt) != 40 {
		t.Fatalf("packet length = %d, want 40", len(pkt))
	}
	if pkt[0] != 0x45 {
		t.Errorf("version/IHL = 0x%02X, want 0x45", pkt[0])
	}
	if pkt[9] != 6 {
		t.Errorf("protocol = %d, want 6 (TCP)", pkt[9])
	}
	if !net.IP(pkt[12:16]).Equal(src) || !net.IP(pkt[16:20]).Equal(dst) {
		t.Error("addresses not copied correctly")
	}
	tcp := pkt[20:]
	if tcp[13]&0x02 == 0 {
		t.Error("SYN flag not set")
	}
	if tcp[13]&0x10 != 0 {
		t.Error("ACK flag must not be set on a bare SYN")
	}
	// Recompute the IP checksum over the header: it should cancel to zero.
	if got := checksum(pkt[:20]); got != 0 {
		t.Errorf("IP header checksum verification = 0x%04X, want 0", got)
	}
}

func TestParseMode(t *testing.T) {
	for _, s := range []string{"none", "tcp", "syn"} {
		if _, err := ParseMode(s); err != nil {
			t.Errorf("ParseMode(%q) unexpected error: %v", s, err)
		}
	}
	if _, err := ParseMode("magic"); err == nil {
		t.Error("ParseMode should reject unknown modes")
	}
}
