//go:build windows && cgo

// This test file needs cgo: decodeSockaddr lives in a file that imports "C".
// Without the tag, CGO_ENABLED=0 reports a build failure for the whole package
// rather than skipping a package that cannot exist in that configuration.

package nfapi

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"
)

// sockaddr builds a 28-byte buffer in the wire layout the driver uses:
// family (2, little-endian), port (2, big-endian), address, padding.
func sockaddr(family uint16, port uint16, addr []byte, v6Offset int) []byte {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint16(b[0:2], family)
	binary.BigEndian.PutUint16(b[2:4], port)
	if family == syscall.AF_INET6 {
		copy(b[8:24], addr)
	} else {
		copy(b[4:8], addr)
	}
	return b
}

func TestDecodeSockaddrIPv4(t *testing.T) {
	b := sockaddr(syscall.AF_INET, 8080, []byte{192, 168, 1, 7}, 0)
	got := decodeSockaddr(b)
	if got.IP.String() != "192.168.1.7" {
		t.Errorf("IP = %s, want 192.168.1.7", got.IP)
	}
	if got.Port != 8080 {
		t.Errorf("port = %d, want 8080", got.Port)
	}
}

func TestDecodeSockaddrIPv6(t *testing.T) {
	// 2001:db8::1
	addr := make([]byte, 16)
	addr[0], addr[1], addr[2], addr[3], addr[15] = 0x20, 0x01, 0x0d, 0xb8, 0x01
	b := sockaddr(syscall.AF_INET6, 443, addr, 0)

	got := decodeSockaddr(b)
	if got.IP.String() != "2001:db8::1" {
		t.Errorf("IP = %s, want 2001:db8::1", got.IP)
	}
	if got.Port != 443 {
		t.Errorf("port = %d, want 443", got.Port)
	}
}

// TestDecodeSockaddrUnknownFamily: an address family we do not handle still
// yields the port, which the caller uses to decide it cannot redirect.
func TestDecodeSockaddrUnknownFamily(t *testing.T) {
	b := sockaddr(99, 1234, []byte{1, 2, 3, 4}, 0)
	got := decodeSockaddr(b)
	if got.Port != 1234 {
		t.Errorf("port = %d, want 1234", got.Port)
	}
	if got.IP != nil {
		t.Errorf("IP = %v, want nil for an unknown family", got.IP)
	}
}

// TestDecodeSockaddrShortBuffer: the driver always hands over 28 bytes, but a
// truncated buffer must not panic or produce a bogus address.
func TestDecodeSockaddrShortBuffer(t *testing.T) {
	for _, n := range []int{0, 1, 3, 4, 27} {
		got := decodeSockaddr(make([]byte, n))
		if got.IP != nil || got.Port != 0 {
			t.Errorf("len %d: got %+v, want zero value", n, got)
		}
	}
}

func TestSockaddrString(t *testing.T) {
	// JoinHostPort handles the v6 bracket notation; the driver's log lines and
	// the filter's target matching both depend on it.
	v4 := Sockaddr{IP: net.IPv4(1, 2, 3, 4), Port: 80}
	if got := v4.String(); got != "1.2.3.4:80" {
		t.Errorf("v4 = %q", got)
	}
	v6 := Sockaddr{IP: net.ParseIP("::1"), Port: 8080}
	if got := v6.String(); got != "[::1]:8080" {
		t.Errorf("v6 = %q", got)
	}
}

func TestBaseName(t *testing.T) {
	cases := map[string]string{
		`C:\Program Files\Chrome\chrome.exe`: "chrome.exe",
		`C:/Users/x/curl.exe`:                "curl.exe",
		`chrome.exe`:                         "chrome.exe",
		``:                                   "",
		`C:\dir\`:                            "",
	}
	for in, want := range cases {
		if got := baseName(in); got != want {
			t.Errorf("baseName(%q) = %q, want %q", in, got, want)
		}
	}
}
