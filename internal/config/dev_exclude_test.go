package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestDevExcludeNamesIsNotSerialised is the regression test for a --dev session
// leaking into production.
//
// The field's comment said "never persisted" but it carried a json tag, and the whole
// Config is marshalled into the single settings row. So one save during a --dev run
// wrote node.exe into the database permanently: production then silently refused to
// hijack node.exe, which reads as "the driver just does not work for that process".
func TestDevExcludeNamesIsNotSerialised(t *testing.T) {
	c := Default()
	c.Transparent.ExcludeNames = []string{"keepme.exe"}

	blob, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(blob), "dev_exclude_names") {
		t.Fatalf("the settings payload carries dev_exclude_names:\n%s", blob)
	}
	if strings.Contains(string(blob), "node.exe") {
		t.Errorf("node.exe (the default dev exclusion) reached the payload:\n%s", blob)
	}
	// The real exclusion list must still round-trip, or this fix would have broken
	// the feature it shares a struct with.
	if !strings.Contains(string(blob), "keepme.exe") {
		t.Error("the real exclude_names list was lost")
	}
}

// TestDevExcludeNamesRefilledAfterLoad: because the field is not serialised, every
// load produces an empty slice. Normalize has to refill it, or --dev stops working
// after the first restart.
func TestDevExcludeNamesRefilledAfterLoad(t *testing.T) {
	c := Default()
	// Simulate a load: the field would be zero.
	c.Transparent.DevExcludeNames = nil
	c.Normalize()

	def := Default().Transparent.DevExcludeNames
	if len(c.Transparent.DevExcludeNames) != len(def) {
		t.Fatalf("DevExcludeNames = %v, want %v", c.Transparent.DevExcludeNames, def)
	}
	for i := range def {
		if c.Transparent.DevExcludeNames[i] != def[i] {
			t.Errorf("DevExcludeNames[%d] = %q, want %q", i, c.Transparent.DevExcludeNames[i], def[i])
		}
	}
}

// TestEffectiveExcludeNamesHonoursDevMode: the whole point of the list is that it
// applies only under --dev.
func TestEffectiveExcludeNamesHonoursDevMode(t *testing.T) {
	c := Default()
	c.Transparent.ExcludeNames = []string{"always.exe"}
	c.Normalize()

	prod := c.EffectiveExcludeNames(false)
	dev := c.EffectiveExcludeNames(true)

	if containsFold(prod, "node.exe") {
		t.Errorf("a production run excludes node.exe: %v", prod)
	}
	if !containsFold(dev, "node.exe") {
		t.Errorf("a --dev run does not exclude node.exe: %v", dev)
	}
	if !containsFold(prod, "always.exe") || !containsFold(dev, "always.exe") {
		t.Errorf("the real exclusion list was not applied: prod=%v dev=%v", prod, dev)
	}
}

// TestDevExcludeNamesSurviveSaveReloadRoundTrip is the end-to-end shape of the bug:
// save during --dev, reload, and confirm the dev-only list neither persisted nor
// disappeared from --dev's behaviour.
func TestDevExcludeNamesSurviveSaveReloadRoundTrip(t *testing.T) {
	devCfg := Default()
	devCfg.Transparent.ExcludeNames = []string{"app.exe"}
	devCfg.Normalize()

	blob, err := json.Marshal(devCfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	// Reload as the program does at startup.
	loaded := Default()
	if err := json.Unmarshal(blob, loaded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	loaded.Normalize()

	if !containsFold(loaded.Transparent.ExcludeNames, "app.exe") {
		t.Error("a real exclusion was lost across the round trip")
	}
	// The dev list must be back at its default, not absent.
	if !containsFold(loaded.EffectiveExcludeNames(true), "node.exe") {
		t.Error("--dev lost its built-in exclusion after a save/load cycle")
	}
}

func containsFold(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}
