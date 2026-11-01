package hijack

import (
	"net/netip"
	"testing"
)

func filterWith(t *testing.T, mutate func(*Options)) *Filter {
	t.Helper()
	o := Options{Rules: Rules{IncludeNames: []string{"chrome.exe"}}}
	if mutate != nil {
		mutate(&o)
	}
	return NewFilter(o)
}

// TestFilterRejectsInterfaceLocalAndLinkLocalMulticast covers addresses that can
// never be a legitimate upstream target. Sending them through a billed proxy
// would be pure waste, and link-local especially is a common source of hangs.
func TestFilterRejectsLocalRanges(t *testing.T) {
	f := filterWith(t, nil)

	reject := []string{
		"127.0.0.1", "::1", // loopback
		"0.0.0.0", "::", // unspecified
		"169.254.1.1", "fe80::1", // link-local
		"localhost", "app.localhost", // loopback hostnames
	}
	for _, h := range reject {
		if f.Allows(1, "chrome.exe", h, 443) {
			t.Errorf("host %q should not be hijacked", h)
		}
	}

	accept := []string{"93.184.216.34", "2001:db8::1", "example.com"}
	for _, h := range accept {
		if !f.Allows(1, "chrome.exe", h, 443) {
			t.Errorf("host %q should be hijacked", h)
		}
	}
}

// TestFilterExcludesConfiguredPrefixes: exclude_targets exists so internal
// networks (domain controllers, printers, intranet) never leave through a
// short-lived public IP.
func TestFilterExcludesConfiguredPrefixes(t *testing.T) {
	f := filterWith(t, func(o *Options) {
		o.ExcludeTargets = []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("192.168.0.0/16"),
		}
	})

	for _, h := range []string{"10.1.2.3", "192.168.1.1"} {
		if f.Allows(1, "chrome.exe", h, 80) {
			t.Errorf("excluded target %s was hijacked", h)
		}
	}
	if !f.Allows(1, "chrome.exe", "8.8.8.8", 80) {
		t.Error("public address was excluded")
	}
}

// TestFilterIPv4MappedUnmapped: Windows often reports v4 addresses in mapped v6
// form, which would slip past a naive loopback check.
func TestFilterIPv4MappedUnmapped(t *testing.T) {
	f := filterWith(t, func(o *Options) {
		o.ExcludeTargets = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	})
	if f.Allows(1, "chrome.exe", "::ffff:127.0.0.1", 80) {
		t.Error("mapped loopback was hijacked")
	}
	if f.Allows(1, "chrome.exe", "::ffff:10.1.2.3", 80) {
		t.Error("mapped excluded prefix was hijacked")
	}
}

// TestFilterEmptyWhitelistHijacksNothing is the safety default: an empty
// whitelist must never mean "everything".
func TestFilterEmptyWhitelistHijacksNothing(t *testing.T) {
	f := NewFilter(Options{})
	if f.Allows(1, "chrome.exe", "8.8.8.8", 80) {
		t.Fatal("empty whitelist hijacked a connection")
	}
	if f.Allows(1, "", "8.8.8.8", 80) {
		t.Fatal("empty process name was hijacked")
	}
}

// TestFilterWhitelistNormalisesEntries: names are matched case-insensitively and
// surrounding whitespace from a hand-edited YAML list is ignored.
func TestFilterWhitelistNormalisesEntries(t *testing.T) {
	f := NewFilter(Options{Rules: Rules{IncludeNames: []string{"  Chrome.EXE  ", "", "   "}}})
	if !f.Allows(1, "chrome.exe", "8.8.8.8", 443) {
		t.Error("whitelisted process was not matched")
	}
	if !f.Allows(1, "CHROME.EXE", "8.8.8.8", 443) {
		t.Error("case-insensitive match failed")
	}
	// An empty entry must not add a wildcard.
	if f.Allows(1, "", "8.8.8.8", 443) {
		t.Error("blank whitelist entry matched everything")
	}
}

// TestFilterSelfIsAlwaysSkipped: hijacking our own connections would loop.
func TestFilterSelfIsAlwaysSkipped(t *testing.T) {
	f := filterWith(t, func(o *Options) {
		o.Rules.IncludeNames = []string{"ipproxy.exe", "chrome.exe"}
		o.SelfPID = 1234
	})
	if f.Allows(1234, "ipproxy.exe", "8.8.8.8", 443) {
		t.Fatal("self pid was hijacked")
	}
	if !f.Allows(5678, "chrome.exe", "8.8.8.8", 443) {
		t.Error("another process with the same name should still be hijacked")
	}
}
