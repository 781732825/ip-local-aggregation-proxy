package hijack

import (
	"net/netip"
	"testing"
)

// TestFilterAllows covers the whole decision chain in Filter.Allows.
//
// This is the function that decides which traffic leaves the machine through the proxy.
// Every branch is a rule an operator relies on, and the order between the branches is a
// precedence decision, not an implementation detail: a process the operator "included" can
// still be overruled by the protected set, by the deny lists, or by the target being local.
//
// Table-driven on purpose. The package's other tests exercise the driver (which needs cgo
// and administrator rights); this one exercises the logic, which is where a change can
// silently start hijacking loopback traffic and create a routing loop.
func TestFilterAllows(t *testing.T) {
	const (
		selfPID      = 100
		includedPID  = 200
		deniedPID    = 300
		protectedPID = 400
		otherPID     = 500
	)
	base := Options{
		SelfPID: selfPID,
		Rules: Rules{
			IncludeNames: []string{"chrome.exe"},
			IncludePIDs:  []uint32{includedPID},
			ExcludeNames: []string{"backup.exe"},
			ExcludePIDs:  []uint32{deniedPID},
		},
		ExcludePorts:   []int{25},
		ExcludeTargets: mustPrefixes(t, "192.168.0.0/16", "10.0.0.0/8"),
		Protected: []ProtectedProcess{
			{PID: protectedPID, Name: "ipproxy.exe", Reason: "自身"},
		},
	}
	f := NewFilter(base)

	cases := []struct {
		name    string
		pid     uint32
		process string
		host    string
		port    int
		want    bool
		why     string
	}{
		// --- allow paths ---
		{
			name: "included process name, public target", pid: otherPID, process: "chrome.exe",
			host: "93.184.216.34", port: 443, want: true,
			why: "the basic case: an included program talking to the internet",
		},
		{
			name: "included process name is case-insensitive", pid: otherPID, process: "Chrome.EXE",
			host: "93.184.216.34", port: 443, want: true,
			why: "Windows process names are not case-stable across launches",
		},
		{
			name: "included PID with a name that is NOT in the allow list", pid: includedPID,
			process: "some-unknown.exe", host: "93.184.216.34", port: 443, want: true,
			why: "an explicit PID is a decision that must survive a name change",
		},
		{
			name: "public IPv6", pid: otherPID, process: "chrome.exe",
			host: "2606:2800:220:1:248:1893:25c8:1946", port: 443, want: true,
			why: "IPv6 must not be rejected just for not being IPv4",
		},
		{
			name: "a domain that is not loopback", pid: otherPID, process: "chrome.exe",
			host: "example.com", port: 443, want: true,
			why: "hostnames arrive here before resolution",
		},

		// --- not included at all ---
		{
			name: "process not in any allow list", pid: otherPID, process: "notepad.exe",
			host: "93.184.216.34", port: 443, want: false,
			why: "the default is off; hijacking is opt-in per process",
		},
		{
			name: "empty process name", pid: otherPID, process: "",
			host: "93.184.216.34", port: 443, want: false,
			why: "a connection we cannot attribute must not be hijacked",
		},

		// --- precedence: protected beats include ---
		{
			name: "protected PID that is ALSO in the include list", pid: protectedPID,
			process: "chrome.exe", host: "93.184.216.34", port: 443, want: false,
			why: "the protected set is the hard exclusion: our own process and its ancestors " +
				"must never be hijacked even if a rule names them, or the proxy loops into " +
				"itself",
		},
		{
			name: "self PID", pid: selfPID, process: "ipproxy.exe",
			host: "93.184.216.34", port: 443, want: false,
			why: "a program that proxies its own outbound traffic creates a loop",
		},

		// --- deny beats include ---
		{
			name: "denied by PID despite an included name", pid: deniedPID, process: "chrome.exe",
			host: "93.184.216.34", port: 443, want: false,
			why: "exclude wins; the precedence rule has to be observable somewhere",
		},
		{
			name: "denied by name despite an included PID", pid: includedPID, process: "backup.exe",
			host: "93.184.216.34", port: 443, want: false,
			why: "same rule from the other side",
		},

		// --- excluded ports ---
		{
			name: "excluded port on a public host", pid: otherPID, process: "chrome.exe",
			host: "93.184.216.34", port: 25, want: false,
			why: "port exclusions exist for protocols that a SOCKS tunnel would break",
		},

		// --- local targets ---
		{
			name: "IPv4 loopback", pid: otherPID, process: "chrome.exe",
			host: "127.0.0.1", port: 8080, want: false,
			why: "hijacking loopback reaches the proxy's own listener and loops",
		},
		{
			name: "IPv6 loopback", pid: otherPID, process: "chrome.exe",
			host: "::1", port: 8080, want: false,
			why: "same, for the other stack",
		},
		{
			name: "IPv4-mapped loopback", pid: otherPID, process: "chrome.exe",
			host: "::ffff:127.0.0.1", port: 8080, want: false,
			why: "a mapped address is loopback; Unmap() is what makes this branch work",
		},
		{
			name: "unspecified address", pid: otherPID, process: "chrome.exe",
			host: "0.0.0.0", port: 443, want: false,
			why: "not a routable destination",
		},
		{
			name: "link-local", pid: otherPID, process: "chrome.exe",
			host: "169.254.1.1", port: 443, want: false,
			why: "link-local traffic never leaves the segment",
		},
		{
			name: "localhost name", pid: otherPID, process: "chrome.exe",
			host: "localhost", port: 8080, want: false,
			why: "the hostname form of loopback must be caught too, or the IP branch is bypassed",
		},
		{
			name: "subdomain of localhost", pid: otherPID, process: "chrome.exe",
			host: "api.localhost", port: 8080, want: false,
			why: "RFC 6761 reserves the whole .localhost TLD",
		},

		// --- excluded CIDRs ---
		{
			name: "address inside an excluded CIDR", pid: otherPID, process: "chrome.exe",
			host: "192.168.5.9", port: 443, want: false,
			why: "exclude_targets is how LAN traffic is kept off the proxy",
		},
		{
			name: "address just outside every excluded CIDR", pid: otherPID, process: "chrome.exe",
			host: "192.169.0.1", port: 443, want: true,
			why: "the boundary must be exact; a prefix comparison that is off by one bit " +
				"would silently swallow a public range",
		},
		{
			name: "first address of the excluded CIDR", pid: otherPID, process: "chrome.exe",
			host: "10.0.0.0", port: 443, want: false,
			why: "network address is inside the prefix",
		},
		{
			name: "last address of the excluded CIDR", pid: otherPID, process: "chrome.exe",
			host: "10.255.255.255", port: 443, want: false,
			why: "broadcast address is inside the prefix",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := f.Allows(tc.pid, tc.process, tc.host, tc.port)
			if got != tc.want {
				t.Errorf("Allows(pid=%d, %q, %q:%d) = %v, want %v\n  %s",
					tc.pid, tc.process, tc.host, tc.port, got, tc.want, tc.why)
			}
		})
	}
}

// TestFilterAllowsEmptyIsDenyAll: with no include list at all, nothing is hijacked.
//
// This is the shipped default and the safety property the whole feature rests on: a fresh
// install with transparent.enabled must not route anything until the operator names a
// program. Reversing the default would send every process on the machine through a paid
// short-lived IP pool.
func TestFilterAllowsEmptyIsDenyAll(t *testing.T) {
	f := NewFilter(Options{SelfPID: 1})
	for _, name := range []string{"chrome.exe", "code.exe", "curl.exe", ""} {
		if f.Allows(500, name, "93.184.216.34", 443) {
			t.Errorf("Allows(%q) = true with an empty rule set; the default must hijack nothing", name)
		}
	}
}

// TestFilterAllowsDomainVsIP documents what the host branch is actually deciding.
//
// A domain is allowed without resolution, which means exclude_targets cannot cover it --
// a LAN hostname would slip through. That is a known limitation (the driver reports the
// host, not the resolved address), and pinning it here keeps it from being "fixed" into a
// DNS lookup on the hot path.
func TestFilterAllowsDomainVsIP(t *testing.T) {
	f := NewFilter(Options{
		SelfPID:        1,
		Rules:          Rules{IncludeNames: []string{"chrome.exe"}},
		ExcludeTargets: mustPrefixes(t, "192.168.0.0/16"),
	})
	if !f.Allows(500, "chrome.exe", "nas.local", 80) {
		t.Error("a LAN hostname was rejected; the domain branch returns before CIDR " +
			"matching, so this is the documented limitation rather than a CIDR hit")
	}
	if f.Allows(500, "chrome.exe", "192.168.1.1", 80) {
		t.Error("the same host as an IP was NOT rejected by the excluded CIDR")
	}
}

func mustPrefixes(t *testing.T, raw ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			t.Fatalf("parse prefix %q: %v", r, err)
		}
		out = append(out, p)
	}
	return out
}
