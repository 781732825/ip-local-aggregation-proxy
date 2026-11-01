package config

import (
	"reflect"
	"testing"
)

// TestDevModeOnlyAddsExclusions pins the whole point of --dev: it must not change
// hijack behaviour for anything else, and it must not persist.
func TestDevModeOnlyAddsExclusions(t *testing.T) {
	c := Default()
	c.Normalize()

	prod := c.EffectiveExcludeNames(false)
	dev := c.EffectiveExcludeNames(true)

	for _, n := range prod {
		found := false
		for _, m := range dev {
			if m == n {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("dev mode dropped exclusion %q that production has", n)
		}
	}
	if len(dev) <= len(prod) {
		t.Fatalf("dev mode added nothing: prod=%v dev=%v", prod, dev)
	}
	if !reflect.DeepEqual(c.Transparent.ExcludeNames, normalizeNames(c.Transparent.ExcludeNames)) {
		t.Error("dev exclusions leaked into the persisted list")
	}
	hasNode := false
	for _, n := range dev {
		if n == "node.exe" {
			hasNode = true
		}
	}
	if !hasNode {
		t.Errorf("dev mode should exclude node.exe (the agent host), got %v", dev)
	}
	// Production must keep node.exe hijackable: that is a documented capability.
	for _, n := range prod {
		if n == "node.exe" {
			t.Error("production exclusion list must not contain node.exe")
		}
	}
}

// TestDevExclusionsAreDeduped: a name present in both lists must appear once, or the
// panel would show a duplicate exclusion the operator never added.
func TestDevExclusionsAreDeduped(t *testing.T) {
	c := Default()
	c.Transparent.ExcludeNames = []string{"node.exe"}
	c.Transparent.DevExcludeNames = []string{"node.exe", "NODE.EXE", " "}
	c.Normalize()
	got := c.EffectiveExcludeNames(true)
	var count int
	for _, n := range got {
		if n == "node.exe" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("node.exe appears %d times in %v", count, got)
	}
}
