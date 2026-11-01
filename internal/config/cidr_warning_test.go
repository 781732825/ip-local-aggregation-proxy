package config

import (
	"strings"
	"testing"
)

// TestWarnsWhenLANListenerCannotAdmitAnyClient.
//
// The default allow_cidrs is loopback-only, which matches the default loopback-only
// listener. Changing the listener to 0.0.0.0 and leaving the CIDR list alone produces a
// port that accepts a connection and then refuses it with "来源地址不在 allow_cidrs
// 白名单内" -- indistinguishable from a firewall problem, and the exact state a first-time
// LAN setup lands in.
func TestWarnsWhenLANListenerCannotAdmitAnyClient(t *testing.T) {
	c := Default()
	c.Server.HTTP.Listen = "0.0.0.0:8899"
	c.Normalize()

	var found string
	for _, w := range c.Warnings() {
		if strings.Contains(w, "allow_cidrs") {
			found = w
			break
		}
	}
	if found == "" {
		t.Fatalf("no warning mentioned allow_cidrs; warnings were: %v\n"+
			"An operator who binds to 0.0.0.0 and gets every connection refused has "+
			"nothing to go on.", c.Warnings())
	}
	if !strings.Contains(found, "0.0.0.0:8899") {
		t.Errorf("the warning does not name the listener: %q", found)
	}
}

// TestNoCIDRWarningWhenTheListIsWidened is the control: the warning must come from the
// mismatch, not from binding off-loopback in general.
func TestNoCIDRWarningWhenTheListIsWidened(t *testing.T) {
	c := Default()
	c.Server.HTTP.Listen = "0.0.0.0:8899"
	c.Server.AllowCIDRs = []string{"127.0.0.1/32", "192.168.0.0/16"}
	c.Normalize()
	for _, w := range c.Warnings() {
		if strings.Contains(w, "allow_cidrs 只包含回环") {
			t.Errorf("warned about CIDRs even though a LAN range is allowed: %q", w)
		}
	}
}

// TestNoCIDRWarningOnLoopback pins that the shipping default is silent. A warning on a
// correct configuration is how operators learn to ignore warnings.
func TestNoCIDRWarningOnLoopback(t *testing.T) {
	c := Default()
	c.Normalize()
	for _, w := range c.Warnings() {
		if strings.Contains(w, "allow_cidrs 只包含回环") {
			t.Errorf("the default loopback configuration produced a CIDR warning: %q", w)
		}
	}
}
