package config

import (
	"strings"
	"testing"
	"time"
)

// TestFailCooldownInertWarning covers a setting that was configurable, documented and
// inert.
//
// A dynamic entry lives for refresh.generation_ttl (60s default) and the cooldown is
// also 60s, so by the time the cooldown expires the entry's whole generation is gone and
// the picker's revival branch never fires for it. That is the right behaviour -- a dead
// short-lived IP must not be retried, every retry is billed -- but a knob whose default
// makes it do nothing has to say so rather than look broken.
func TestFailCooldownInertWarning(t *testing.T) {
	find := func(c *Config) string {
		for _, w := range c.Warnings() {
			if strings.Contains(w, "fail_cooldown") {
				return w
			}
		}
		return ""
	}

	t.Run("equal values are reported", func(t *testing.T) {
		c := Default()
		c.Sources = []Source{{Name: "s", URL: "http://x", Scheme: "http"}}
		c.Pool.Health.FailCooldown = Duration{60 * time.Second}
		c.Refresh.GenerationTTL = Duration{60 * time.Second}
		if find(c) == "" {
			t.Fatal("no warning: with cooldown == generation_ttl the revival branch in the " +
				"picker never fires for a dynamic entry, and nothing says the setting is inert")
		}
	})

	t.Run("a shorter cooldown is not reported", func(t *testing.T) {
		c := Default()
		c.Sources = []Source{{Name: "s", URL: "http://x", Scheme: "http"}}
		c.Pool.Health.FailCooldown = Duration{15 * time.Second}
		c.Refresh.GenerationTTL = Duration{60 * time.Second}
		if w := find(c); w != "" {
			t.Errorf("warned about a configuration where the setting does take effect: %q", w)
		}
	})

	t.Run("fixed_only is not reported", func(t *testing.T) {
		c := Default()
		c.Sources = []Source{{Name: "s", URL: "http://x", Scheme: "http"}}
		c.PoolMode = PoolModeFixedOnly
		c.Pool.Health.FailCooldown = Duration{60 * time.Second}
		c.Refresh.GenerationTTL = Duration{60 * time.Second}
		if w := find(c); w != "" {
			t.Errorf("warned in fixed_only, where no dynamic entry exists to be affected: %q", w)
		}
	})
}
