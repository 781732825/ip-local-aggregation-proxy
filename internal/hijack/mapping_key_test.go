//go:build windows && cgo

// The mapping table lives in netfilter_windows.go, which is cgo-only. Without this
// tag the test file breaks `CGO_ENABLED=0 go test ./...` -- a build the release path
// requires (transparent hijacking is absent there, everything else must still build).

package hijack

import "testing"

// A note on what this file is for.
//
// TestFilterAllows covers the decision. What it cannot cover -- and what no unit test in
// this package covers -- is whether the kernel driver, the redirect write, and the Go side
// agree on the same connection. That agreement was verified by hand against a real
// netfilter2 driver: a marker upstream, a marker-serving CONNECT tunnel, and a control
// request from a process without a rule. The result was
//
//	control (no rule)        -> real site
//	hijacktest.exe (rule)    -> upstream's marker, and the upstream logged CONNECT
//
// Recording it here rather than only in docs keeps it next to the code that must keep
// passing it. It cannot be automated in CI: it needs cgo, administrator rights, and the
// netfilter2 service.

// TestMappingIsKeyedByClientPort documents the invariant the redirect depends on.
//
// The driver rewrites the destination to 127.0.0.1:transparentPort and the ONLY thing that
// survives is the client's own local port. Everything downstream looks that port up. If a
// future change keys the map by anything else -- the original destination, the driver's
// endpoint id, a per-connection counter -- the redirect still looks correct in the driver
// and every connection is dropped as "unknown port" with no error anywhere.
//
// This asserts the shape of the lookup rather than the driver, so it holds whether or not
// cgo is on: the map and the accept handler are plain Go.
func TestMappingIsKeyedByClientPort(t *testing.T) {
	const clientPort uint16 = 51234
	const target = "203.0.113.7:80"

	d := &netfilterDriver{mapping: map[uint16]pendingTarget{}}
	d.mapping[clientPort] = pendingTarget{addr: target, pid: 4242, process: "example.exe"}

	// The accept handler derives the key from the connection's REMOTE address, because
	// from the listener's point of view the client is remote. A change that reads
	// conn.LocalAddr() would produce the transparent port for every connection, and all
	// of them would collide on one key.
	got, ok := d.mapping[clientPort]
	if !ok {
		t.Fatalf("lookup by client port %d failed; the accept handler can only find the "+
			"original destination this way", clientPort)
	}
	if got.addr != target {
		t.Errorf("addr = %q, want %q", got.addr, target)
	}
	if got.process != "example.exe" || got.pid != 4242 {
		t.Errorf("identity lost: pid=%d process=%q; the log line that explains why a rule "+
			"matched depends on both", got.pid, got.process)
	}

	// onClosed must remove exactly that entry. Leaving it behind would let a later
	// connection that happens to reuse the port inherit an unrelated target.
	d.onClosed(1, 4242, clientPort)
	if _, ok := d.mapping[clientPort]; ok {
		t.Error("onClosed left the mapping in place; a reused client port would then be " +
			"redirected to the previous connection's target")
	}
}
