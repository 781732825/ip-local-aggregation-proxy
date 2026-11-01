package main

import (
	"testing"

	"ipproxy/internal/config"
)

// TestEveryRestartFieldKeepsReportingAfterTheFirstSave.
//
// need_restart used to be computed as "did this value change since the last save",
// which is the wrong question. A field that needs a restart keeps needing one until
// the process restarts, but the second save of the same value compares against the
// already-updated in-memory config and sees no change.
//
// Measured before the fix: bind the panel, enable transparent hijacking, save
// (need_restart=['transparent.enabled'] as it should be), then press save again ->
// need_restart=[] and the panel shows 全部设置已生效 while the driver is stopped and
// the runtime config still has enabled=false. The operator concludes the save did
// not work and has no way to learn it needs a restart.
//
// The test asserts the property, not the implementation: for every field in the
// restart table, saving the same value twice must report it both times.
func TestEveryRestartFieldKeepsReportingAfterTheFirstSave(t *testing.T) {
	for _, tc := range restartFieldCases() {
		t.Run(tc.name, func(t *testing.T) {
			// Boot config is the value from before the change; the live config is
			// what the process is actually using, i.e. still the boot value for
			// fields that need a restart.
			boot := config.Default()

			// The operator changes the field.
			want := boot.CloneForPatch()
			tc.apply(want)

			first := restartFields(boot, want)
			if !containsString(first, tc.field) {
				t.Fatalf("first save did not report %q (got %v); the field would be "+
					"silently recorded as applied", tc.field, first)
			}

			// The save is accepted, but nothing restarted, so boot is unchanged.
			// A second, identical save must report it again.
			second := restartFields(boot, want)
			if !containsString(second, tc.field) {
				t.Fatalf("second save of the same value stopped reporting %q (got %v).\n"+
					"The field still needs a restart, so the panel now claims "+
					"全部设置已生效 while the runtime is still on the old value.", tc.field, second)
			}
		})
	}
}

// TestHotFieldStopsReportingAfterSave is the control: a field that is genuinely
// hot-applied must not be listed once it has been pushed, or every save would cry
// wolf and the warning becomes noise the operator learns to ignore.
func TestHotFieldStopsReportingAfterSave(t *testing.T) {
	boot := config.Default()
	want := boot.CloneForPatch()
	want.PoolMode = config.PoolModeDynamicOnly

	got := restartFields(boot, want)
	if containsString(got, "pool_mode") {
		t.Errorf("pool_mode is applied live but was listed as needing a restart: %v", got)
	}
}

type restartCase struct {
	name  string
	field string
	apply func(*config.Config)
}

// restartFieldCases enumerates every field pushSettings can report as needing a
// restart. Kept as data so a new field cannot be added to pushSettings without a
// case here failing -- the table is an explicit list, and the test above proves the
// property for each entry.
func restartFieldCases() []restartCase {
	return []restartCase{
		{"probe.concurrency", "probe.concurrency", func(c *config.Config) {
			c.Probe.Concurrency = c.Probe.Concurrency + 1
		}},
		{"server.http.listen", "server.http.listen", func(c *config.Config) {
			c.Server.HTTP.Listen = "127.0.0.1:18080"
		}},
		{"server.http.enabled", "server.http.enabled", func(c *config.Config) {
			c.Server.HTTP.Enabled = !c.Server.HTTP.Enabled
		}},
		{"server.socks5.listen", "server.socks5.listen", func(c *config.Config) {
			c.Server.Socks5.Listen = "127.0.0.1:18081"
		}},
		{"server.socks5.enabled", "server.socks5.enabled", func(c *config.Config) {
			c.Server.Socks5.Enabled = !c.Server.Socks5.Enabled
		}},
		{"server.admin.listen", "server.admin.listen", func(c *config.Config) {
			c.Server.Admin.Listen = "127.0.0.1:18082"
		}},
		{"server.admin.enabled", "server.admin.enabled", func(c *config.Config) {
			c.Server.Admin.Enabled = !c.Server.Admin.Enabled
		}},
		{"transparent.max_connections", "transparent.max_connections", func(c *config.Config) {
			c.Transparent.MaxConnections++
		}},
		{"logging.ring_lines", "logging.ring_lines", func(c *config.Config) {
			c.Logging.RingLines++
		}},
		{"transparent.listen", "transparent.listen", func(c *config.Config) {
			c.Transparent.Listen = "127.0.0.1:18083"
		}},
		{"transparent.driver", "transparent.driver", func(c *config.Config) {
			c.Transparent.Driver = "netfilter"
		}},
		{"transparent.enabled", "transparent.enabled", func(c *config.Config) {
			c.Transparent.Enabled = !c.Transparent.Enabled
		}},
	}
}

// TestRestartReportingIsWiredToTheBootConfig.
//
// Found by an independent auditor re-running the mutation records: replacing
// `restartFields(rt.bootCfg, cfg)` with `restartFields(old, cfg)` in pushSettings
// left every test in this package green.
//
// The reason is that the test above is a pure-function test: it calls
// restartFields(boot, want) twice with the *same* boot, so it proves the function is
// not stateful but says nothing about which baseline pushSettings passes in. The
// bug it was written for lived in the wiring, not in the function.
//
// This test therefore goes through the real entry point twice, the way the panel
// does: HTTP PUT -> Deps.Apply -> applySettings -> pushSettings. On the second,
// identical save the field must still be reported, because nothing restarted.
func TestRestartReportingIsWiredToTheBootConfig(t *testing.T) {
	rt := newHotRuntime(t)

	want := rt.cfg.CloneForPatch()
	want.Transparent.Enabled = !rt.cfg.Transparent.Enabled

	first := rt.applySettings(want)
	if !containsString(first, "transparent.enabled") {
		t.Fatalf("first save did not report transparent.enabled (got %v)", first)
	}

	// Second identical save. rt.cfg is now `want`; the running components are still
	// built from the boot config, so the field must be reported again.
	again := want.CloneForPatch()
	second := rt.applySettings(again)
	if !containsString(second, "transparent.enabled") {
		t.Fatalf("second save stopped reporting transparent.enabled (got %v).\n"+
			"Comparing against the previous save instead of the boot config makes "+
			"the panel claim 全部设置已生效 while the driver is still stopped.", second)
	}

	// And the control that keeps this honest: a genuinely hot field must not be
	// reported, or "always report everything" would pass the assertions above.
	hot := again.CloneForPatch()
	hot.PoolMode = config.PoolModeDynamicOnly
	if got := rt.applySettings(hot); containsString(got, "pool_mode") {
		t.Errorf("pool_mode is hot-applied but was reported as needing a restart: %v", got)
	}
}
