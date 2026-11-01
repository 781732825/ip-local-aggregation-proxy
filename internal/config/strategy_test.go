package config

import (
	"strings"
	"testing"
)

// TestDialStrategyValidation pins the accepted values.
//
// Checked through ValidateRawInput because that is the gate the settings API and the
// startup path both go through; Validate() runs after Normalize has already filled
// defaults and is not where enum-shaped fields are rejected.
//
// An unknown string must be rejected rather than silently treated as hedge: the whole
// reason this setting exists is that some endpoints break under hedging, and a typo
// ("seqential") that silently kept hedging would look like the setting does not work.
func TestDialStrategyValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
		ok    bool
	}{
		{"empty defaults to hedge", "", true},
		{"hedge", StrategyHedge, true},
		{"sequential", StrategySequential, true},
		{"typo", "seqential", false},
		// Accepted, then folded by Normalize. Validation lowercases before comparing,
		// so rejecting this would be inconsistent with probe.mode and refresh.mode.
		{"uppercase", "SEQUENTIAL", true},
		{"padded", "  hedge  ", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			c.Dial.Strategy = tc.value
			err := c.ValidateRawInput()
			if tc.ok && err != nil {
				t.Fatalf("Validate rejected %q: %v", tc.value, err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatalf("Validate accepted %q", tc.value)
				}
				if !strings.Contains(err.Error(), "dial.strategy") {
					t.Errorf("error does not name the field: %v", err)
				}
			}
		})
	}
}

// TestDialStrategyDefaultsToHedge: an existing database has no strategy key, and
// upgrading must not silently change how requests reach origins.
func TestDialStrategyDefaultsToHedge(t *testing.T) {
	c := Default()
	c.Dial.Strategy = ""
	c.Normalize()
	if c.Dial.Strategy != StrategyHedge {
		t.Fatalf("empty strategy normalised to %q, want %q", c.Dial.Strategy, StrategyHedge)
	}
}

// TestDialStrategyUppercaseRunsAsSequential is the regression for the mismatch between
// validation and use.
//
// Validation lowercases before comparing, so "Sequential" passes every check. The dialer
// compared the stored value exactly, so that same config ran as hedge -- a setting that
// saved successfully, survived a restart, and did nothing. Normalize now stores the
// canonical spelling.
func TestDialStrategyUppercaseRunsAsSequential(t *testing.T) {
	c := Default()
	c.Dial.Strategy = "  Sequential  "
	if err := c.ValidateRawInput(); err != nil {
		t.Fatalf("validation rejected a value it documents as acceptable: %v", err)
	}
	c.Normalize()
	if c.Dial.Strategy != StrategySequential {
		t.Fatalf("stored strategy = %q, want %q: the value passed validation but would be "+
			"compared exactly downstream and silently run as hedge", c.Dial.Strategy, StrategySequential)
	}
}
