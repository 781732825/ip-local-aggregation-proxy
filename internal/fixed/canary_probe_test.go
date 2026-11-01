package fixed

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// TestCanaryProbeDowngradesWhenUnreachable pins the reason the probe exists.
//
// On a network that cannot reach the configured canary, a protocol-depth pass reports every
// proxy as failed. The panel then shows a whole screen of red rows, and the honest reading of
// that screen is "all my proxies broke" -- so the operator replaces proxies that were never
// the problem. Downgrading to a port check is not as good as an accurate protocol check, but
// it is not a lie, and the note says which one they got.
//
// A canary that nothing listens on stands in for an unreachable one: both fail the same dial.
func TestCanaryProbeDowngradesWhenUnreachable(t *testing.T) {
	// Grab a port and release it, so the address is almost certainly dead.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()

	c := NewChecker()
	cfg := CheckConfig{
		Depth:       DepthProtocol,
		Canary:      dead,
		Timeout:     2 * time.Second,
		Concurrency: 1,
		ProbeCanary: true,
	}
	// One proxy is enough: the assertion is about the pass's depth, not its results.
	list := []Proxy{{Scheme: "http", Addr: "127.0.0.1:1"}}
	c.Run(context.Background(), list, cfg, nil)

	prog := c.Progress()
	if prog.EffectiveDepth != DepthTCP {
		t.Errorf("effective depth = %q, want %q: an unreachable canary must not make "+
			"every proxy look protocol-broken", prog.EffectiveDepth, DepthTCP)
	}
	if prog.DowngradeNote == "" {
		t.Error("depth was downgraded with no note; the operator sees tcp results and no " +
			"reason, so the missing protocol check looks like a setting that did nothing")
	}
	if !strings.Contains(prog.DowngradeNote, dead) {
		t.Errorf("note does not name the unreachable canary: %q", prog.DowngradeNote)
	}
}

// TestCanaryProbeKeepsDepthWhenReachable is the other half: a reachable canary must not
// silently weaken the check.
func TestCanaryProbeKeepsDepthWhenReachable(t *testing.T) {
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

	c := NewChecker()
	cfg := CheckConfig{
		Depth:       DepthProtocol,
		Canary:      ln.Addr().String(),
		Timeout:     2 * time.Second,
		Concurrency: 1,
		ProbeCanary: true,
	}
	c.Run(context.Background(), []Proxy{{Scheme: "http", Addr: "127.0.0.1:1"}}, cfg, nil)

	prog := c.Progress()
	if prog.EffectiveDepth != DepthProtocol {
		t.Errorf("effective depth = %q, want %q: a reachable canary must not downgrade "+
			"the pass", prog.EffectiveDepth, DepthProtocol)
	}
	if prog.DowngradeNote != "" {
		t.Errorf("note set without a downgrade: %q", prog.DowngradeNote)
	}
}

// TestCanaryProbeOffIsHonoured: the probe costs one connection, so a caller that does not
// want it must not pay for it -- and must not get a downgrade it did not ask for.
func TestCanaryProbeOffIsHonoured(t *testing.T) {
	c := NewChecker()
	cfg := CheckConfig{
		Depth:       DepthProtocol,
		Canary:      "127.0.0.1:1",
		Timeout:     time.Second,
		Concurrency: 1,
		ProbeCanary: false,
	}
	c.Run(context.Background(), []Proxy{{Scheme: "http", Addr: "127.0.0.1:1"}}, cfg, nil)
	if got := c.Progress().EffectiveDepth; got != DepthProtocol {
		t.Errorf("effective depth = %q with the probe off, want the configured %q",
			got, DepthProtocol)
	}
}

// TestCanaryReachableReportsTheDialError: the note quotes this string, so it has to say
// something. An empty reason would produce a note that explains nothing.
func TestCanaryReachableReportsTheDialError(t *testing.T) {
	ok, why := CanaryReachable(context.Background(), "127.0.0.1:1")
	if ok {
		t.Fatal("reported a dead address as reachable")
	}
	if why == "" {
		t.Error("no reason for the failure")
	}
}

// TestCanaryReachableEmptyCanaryIsNotAFailure: an empty canary means "no probe configured",
// and turning that into a downgrade would change the depth for a setting nobody made.
func TestCanaryReachableEmptyCanaryIsNotAFailure(t *testing.T) {
	ok, why := CanaryReachable(context.Background(), "")
	if !ok || why != "" {
		t.Errorf("empty canary reported as unreachable (ok=%v why=%q)", ok, why)
	}
}
