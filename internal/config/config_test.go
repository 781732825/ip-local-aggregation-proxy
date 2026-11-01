package config

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// validConfig returns a config that passes Validate, so each test can break
// exactly one thing.
func validConfig() *Config {
	c := Default()
	on := true
	c.Sources = []Source{{
		Name: "s", Type: "generic", URL: "http://127.0.0.1:1/f?num={num}",
		Scheme: "http", Enabled: &on, Parse: Parse{Kind: "lines"},
	}}
	return c
}

// TestDefaultsAndNormalize: Default() must already be normalised, because it is
// what the panel shows before anything is saved. A default that only becomes
// valid after Normalize means the HTTP response carries zeros for fields the
// operator never touched.
func TestDefaultsAndNormalize(t *testing.T) {
	c := Default()
	c.Normalize()

	if c.Pool.Rotation != "sticky" {
		t.Errorf("rotation default = %q, want sticky", c.Pool.Rotation)
	}
	if c.Dial.TotalTimeout.Duration != 8*time.Second {
		t.Errorf("total_timeout = %v", c.Dial.TotalTimeout.Duration)
	}
	if c.Dial.HedgeDelay.Duration == 0 {
		t.Error("hedge_delay should have a default")
	}
	if c.PoolMode != PoolModeFixedFirst {
		t.Errorf("pool_mode default = %q, want %s (the cheapest mode)", c.PoolMode, PoolModeFixedFirst)
	}
	if c.Check.Depth != CheckDepthProtocol {
		t.Errorf("check.depth default = %q, want protocol", c.Check.Depth)
	}
	if c.Fixed.RemovalMode != FixedRemovalSoft {
		t.Errorf("fixed.removal_mode default = %q, want soft (an automatic verdict must be cheap to undo)", c.Fixed.RemovalMode)
	}
}

// TestDurationJSONRoundTrip pins the choice of units: durations are strings in
// the database, so a human reading a row sees "8s" rather than 8000000000.
func TestDurationJSONRoundTrip(t *testing.T) {
	type wrapper struct {
		D Duration `json:"d"`
	}
	in := wrapper{D: Duration{8*time.Second + 500*time.Millisecond}}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"8.5s"`) {
		t.Fatalf("marshalled as %s, want a readable duration string", raw)
	}
	var out wrapper
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if out.D.Duration != in.D.Duration {
		t.Errorf("round trip changed %v to %v", in.D.Duration, out.D.Duration)
	}
}

// TestDurationAcceptsSeconds: a hand-written payload may say 60 rather than "60s".
// Rejecting it would read like a schema error for what is really a unit.
func TestDurationAcceptsSeconds(t *testing.T) {
	type wrapper struct {
		D Duration `json:"d"`
	}
	var w wrapper
	if err := json.Unmarshal([]byte(`{"d":60}`), &w); err != nil {
		t.Fatalf("Unmarshal seconds: %v", err)
	}
	if w.D.Duration != 60*time.Second {
		t.Errorf("60 decoded as %v, want 1m0s", w.D.Duration)
	}

	// Null and empty string both mean "unset" rather than an error: a partial
	// payload omitting the field must not fail.
	for _, body := range []string{`{"d":null}`, `{"d":""}`} {
		var z wrapper
		if err := json.Unmarshal([]byte(body), &z); err != nil {
			t.Errorf("%s: %v", body, err)
		}
		if z.D.Duration != 0 {
			t.Errorf("%s decoded as %v, want 0", body, z.D.Duration)
		}
	}

	if err := json.Unmarshal([]byte(`{"d":"nope"}`), &w); err == nil {
		t.Error("an unparsable duration was accepted")
	}
}

// TestEnvPassword keeps the env: indirection working: a password must not have to
// live in the database in clear text.
func TestEnvPassword(t *testing.T) {
	t.Setenv("IPP_PROXY_PASS", "s3cret")
	c := validConfig()
	c.Server.Auth = Auth{Enabled: true, Username: "u", Password: "env:IPP_PROXY_PASS"}
	c.Normalize()
	if c.Server.Auth.Password != "s3cret" {
		t.Errorf("password = %q, want s3cret", c.Server.Auth.Password)
	}
}

// TestHedgeDelayClamped: Normalize must never leave a hedge delay at or above the
// total budget, because that makes the last hedge start after the client's own
// timeout -- the request is guaranteed to fail.
func TestHedgeDelayClamped(t *testing.T) {
	c := validConfig()
	c.Dial.TotalTimeout = Duration{2 * time.Second}
	c.Dial.HedgeDelay = Duration{30 * time.Second}
	c.Normalize()
	if c.Dial.HedgeDelay.Duration >= c.Dial.TotalTimeout.Duration {
		t.Errorf("hedge_delay %v must be below total_timeout %v",
			c.Dial.HedgeDelay.Duration, c.Dial.TotalTimeout.Duration)
	}
}

// TestWarningsForOpenListener: an unauthenticated proxy on a public address is
// allowed but must be reported.
func TestWarningsForOpenListener(t *testing.T) {
	c := validConfig()
	c.Server.HTTP.Listen = "0.0.0.0:8899"
	c.Normalize()
	found := false
	for _, w := range c.Warnings() {
		if strings.Contains(w, "局域网") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning for an unauthenticated public listener: %v", c.Warnings())
	}
}

// TestValidation covers the enum and shape checks that keep an unbootable config
// out of the database.
func TestValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		wantIn string
	}{
		{"both entries off", func(c *Config) {
			c.Server.HTTP.Enabled = false
			c.Server.Socks5.Enabled = false
		}, "至少启用一个"},
		{"bad cidr", func(c *Config) { c.Server.AllowCIDRs = []string{"nope"} }, "allow_cidrs"},
		{"auth without password", func(c *Config) {
			c.Server.Auth = Auth{Enabled: true, Username: "u"}
		}, "password 为空"},
		{"bad source scheme", func(c *Config) { c.Sources[0].Scheme = "ftp" }, "scheme"},
		{"bad parse kind", func(c *Config) { c.Sources[0].Parse.Kind = "xml" }, "parse.kind"},
		{"bad fallback", func(c *Config) { c.Dial.Fallback = "explode" }, "fallback"},
		{"bad canary", func(c *Config) { c.Check.Canary = "no-port" }, "canary"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.mutate(c)
			// Enums are covered separately: Normalize replaces an unknown value
			// before Validate ever sees it, which is right for a stored payload
			// and wrong for the settings API (ValidateRawInput runs first there).
			c.Normalize()
			err := c.Validate()
			if err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantIn) {
				t.Errorf("error %q does not mention %q", err, tc.wantIn)
			}
		})
	}
}

// TestDynamicSourcesRequiredOnlyWhenTheModeUsesThem: fixed_only must work with no
// sources at all. Requiring one would make the mode unusable, and it is exactly
// the mode an operator picks after a provider outage.
func TestDynamicSourcesRequiredOnlyWhenTheModeUsesThem(t *testing.T) {
	c := validConfig()
	c.Sources = nil
	c.PoolMode = PoolModeDynamicOnly
	c.Normalize()
	c.Normalize()
	if err := c.Validate(); err == nil {
		t.Fatal("dynamic_only with no sources was accepted; the pool could never refill")
	}

	c.PoolMode = PoolModeFixedOnly
	if err := c.Validate(); err != nil {
		t.Fatalf("fixed_only with no sources was rejected: %v", err)
	}
	if c.NeedsDynamicPool() {
		t.Error("NeedsDynamicPool must be false in fixed_only")
	}

}

// TestAdminPasswordRequiredOffLoopback is the safety rule for the console: it
// holds upstream proxy credentials, so exposing it to the LAN without a password
// is not a warning-level problem.
func TestAdminPasswordRequiredOffLoopback(t *testing.T) {
	c := validConfig()
	c.Server.Admin.Listen = "0.0.0.0:9000"
	c.Admin.HasPassword = false
	c.Normalize()
	err := c.Validate()
	if err == nil {
		t.Fatal("a public console with no password was accepted")
	}
	if !strings.Contains(err.Error(), "面板密码") {
		t.Errorf("error %q does not name the missing password", err)
	}

	// Loopback with no password stays fine: the single-user desktop case must not
	// require a login every session.
	c2 := validConfig()
	c2.Admin.HasPassword = false
	c2.Normalize()
	if err := c2.Validate(); err != nil {
		t.Fatalf("loopback console required a password: %v", err)
	}

	// And a password unlocks the public listener.
	c3 := validConfig()
	c3.Server.Admin.Listen = "0.0.0.0:9000"
	c3.Admin.HasPassword = true
	c3.Normalize()
	if err := c3.Validate(); err != nil {
		t.Fatalf("public console with a password was rejected: %v", err)
	}
}

// TestListenAddressesAreValidated covers the group that had no validation at all.
//
// A listener address has a definition (resolvable host, port 1-65535). Saving
// something else means the next start cannot bind -- and the panel that would fix
// it is the thing that failed to start.
func TestListenAddressesAreValidated(t *testing.T) {
	bad := []struct {
		name   string
		apply  func(*Config)
		wantIn string
	}{
		{"http nonsense", func(c *Config) { c.Server.HTTP.Listen = "nonsense" }, "server.http.listen"},
		{"http port 0", func(c *Config) { c.Server.HTTP.Listen = "127.0.0.1:0" }, "server.http.listen"},
		{"http port 99999", func(c *Config) { c.Server.HTTP.Listen = "127.0.0.1:99999" }, "server.http.listen"},
		{"http port not a number", func(c *Config) { c.Server.HTTP.Listen = "127.0.0.1:http" }, "server.http.listen"},
		{"http junk host", func(c *Config) { c.Server.HTTP.Listen = "bad host:8899" }, "server.http.listen"},
		{"socks5 port 99999", func(c *Config) { c.Server.Socks5.Listen = "127.0.0.1:99999" }, "server.socks5.listen"},
		{"admin port 99999", func(c *Config) { c.Server.Admin.Listen = "127.0.0.1:99999" }, "server.admin.listen"},
		{"admin nonsense", func(c *Config) { c.Server.Admin.Listen = "nonsense" }, "server.admin.listen"},
		{"transparent port 99999", func(c *Config) { c.Transparent.Listen = "127.0.0.1:99999" }, "transparent.listen"},
		{"transparent port 0", func(c *Config) { c.Transparent.Listen = "127.0.0.1:0" }, "transparent.listen"},
	}
	for _, tc := range bad {
		t.Run("rejected/"+tc.name, func(t *testing.T) {
			c := validConfig()
			tc.apply(c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("%s accepted; the process would start unbindable", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantIn) {
				t.Errorf("error does not name %q: %v", tc.wantIn, err)
			}
		})
	}

	good := []struct {
		name  string
		apply func(*Config)
	}{
		{"defaults", func(c *Config) {}},
		{"port 1", func(c *Config) { c.Server.HTTP.Listen = "0.0.0.0:1" }},
		{"port 65535", func(c *Config) { c.Server.HTTP.Listen = "0.0.0.0:65535" }},
		{"ipv6", func(c *Config) { c.Server.Socks5.Listen = "[::1]:8898" }},
		{"hostname", func(c *Config) { c.Server.Admin.Listen = "localhost:9000" }},
	}
	for _, tc := range good {
		t.Run("accepted/"+tc.name, func(t *testing.T) {
			c := validConfig()
			tc.apply(c)
			if err := c.Validate(); err != nil {
				t.Errorf("%s rejected: %v", tc.name, err)
			}
		})
	}
}

// TestPortZeroIsRejectedBecauseItCannotBeConfigured pins the reasoning: port 0
// means "kernel picks", which is fine for an ephemeral listener but wrong for a
// configured entry point -- the stored address would name a port nothing listens on.
func TestPortZeroIsRejectedBecauseItCannotBeConfigured(t *testing.T) {
	if err := validateListen("x", "127.0.0.1:0"); err == nil {
		t.Error("port 0 accepted; the operator could never find the listener")
	}
	if err := validateListen("x", "127.0.0.1:1"); err != nil {
		t.Errorf("port 1 rejected: %v", err)
	}
	if err := validateListen("x", "127.0.0.1:65535"); err != nil {
		t.Errorf("port 65535 rejected: %v", err)
	}
}

// TestNegativeValuesAreRejected covers the channel that pointer-ising the request
// fields opened: "-1" became expressible and nothing handled it consistently.
func TestNegativeValuesAreRejected(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"refresh.prefetch_lead", func(c *Config) { c.Refresh.PrefetchLead = Duration{-time.Second} }},
		{"pool.rotate_before_expiry", func(c *Config) { c.Pool.RotateBeforeExpiry = Duration{-time.Second} }},
		{"pool.max_connection_lifetime", func(c *Config) { c.Pool.MaxConnectionLifetime = Duration{-3 * time.Second} }},
		{"dial.hedge_delay", func(c *Config) { c.Dial.HedgeDelay = Duration{-time.Second} }},
		{"probe.timeout", func(c *Config) { c.Probe.Timeout = Duration{-time.Second} }},
		{"stats.retain_minutes", func(c *Config) { c.Stats.RetainMinutes = -5 }},
		{"logging.max_files", func(c *Config) { c.Logging.MaxFiles = -2 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mutate(c)
			if err := c.ValidateRawInput(); err == nil {
				t.Errorf("%s: a negative value was accepted; it would be silently reverted or stored with an accidental meaning", tc.name)
			}
		})
	}
}

// TestZeroIsRejectedOnTheAPIPathButMeansDefaultOnLoad keeps the two paths apart.
//
// The settings API can answer a single field with a 400, so a 0 that Normalize
// would silently replace must be refused. A stored payload is different: a
// zero there means "unset" and must normalise, because refusing to start over one
// odd number is worse than starting with the documented default.
func TestZeroIsRejectedOnTheAPIPathButMeansDefaultOnLoad(t *testing.T) {
	c := validConfig()
	c.Dial.TotalTimeout = Duration{0}
	if err := c.ValidateRawInput(); err == nil {
		t.Error("pool.dial.total_timeout 0 was accepted by the settings API; it would be silently reverted")
	}

	// The load path: Normalize runs, and the value must come out as the default.
	c2 := validConfig()
	c2.Dial.TotalTimeout = Duration{0}
	c2.Pool.TunnelIdle = Duration{0}
	c2.Normalize()
	d := Default()
	if c2.Dial.TotalTimeout.Duration != d.Dial.TotalTimeout.Duration {
		t.Errorf("zero did not normalize: got %v", c2.Dial.TotalTimeout.Duration)
	}
	if c2.Pool.TunnelIdle.Duration != d.Pool.TunnelIdle.Duration {
		t.Errorf("tunnel_idle zero did not normalize: got %v", c2.Pool.TunnelIdle.Duration)
	}
}

// TestFieldsWhereZeroIsMeaningfulStayZero: 0 is documented as a real value for
// these, so Normalize must not touch them.
func TestFieldsWhereZeroIsMeaningfulStayZero(t *testing.T) {
	c := validConfig()
	c.Pool.RotateBeforeExpiry = Duration{0}
	c.Pool.MaxConnectionLifetime = Duration{0}
	c.Fixed.RecycleRetention = Duration{0}
	c.Normalize()

	if c.Pool.RotateBeforeExpiry.Duration != 0 {
		t.Errorf("rotate_before_expiry 0 must stay 0 (关闭), got %v", c.Pool.RotateBeforeExpiry.Duration)
	}
	if c.Pool.MaxConnectionLifetime.Duration != 0 {
		t.Errorf("max_connection_lifetime 0 must stay 0 (不限), got %v", c.Pool.MaxConnectionLifetime.Duration)
	}
	// recycle_retention 0 means "never purge the bin", which is a legitimate
	// choice and must not be replaced by the 7-day default.
	if c.Fixed.RecycleRetention.Duration != 0 {
		t.Errorf("recycle_retention 0 must mean 'never purge', got %v", c.Fixed.RecycleRetention.Duration)
	}
}

// TestCloneForPatchPreservesEmptyVsNil: CloneForPatch used
// append([]T(nil), src...), which turns an empty-but-non-nil slice back into nil.
// The next partial patch then looked like "key absent" and Normalize restored the
// defaults the operator had just cleared.
func TestCloneForPatchPreservesEmptyVsNil(t *testing.T) {
	c := Default()
	c.Transparent.ExcludeNames = []string{}
	c.Transparent.ExcludePorts = []int{}

	cp := c.CloneForPatch()
	if cp.Transparent.ExcludeNames == nil {
		t.Error("CloneForPatch turned an empty exclude_names into nil; the next patch would restore defaults")
	}
	if cp.Transparent.ExcludePorts == nil {
		t.Error("CloneForPatch turned an empty exclude_ports into nil")
	}

	d := Default()
	d.Transparent.ExcludeNames = nil
	if d.CloneForPatch().Transparent.ExcludeNames != nil {
		t.Error("CloneForPatch turned nil into an empty slice")
	}
}

// TestExplicitEmptyRuleListSurvives: clearing the exclusion list must stay
// cleared. For a safety list, the opposite is a dangerous lie -- the operator
// believes system processes are now eligible when the nine defaults are back.
func TestExplicitEmptyRuleListSurvives(t *testing.T) {
	c := Default()
	c.Transparent.ExcludeNames = []string{}
	c.Transparent.ExcludeTargets = []string{}
	c.Transparent.ExcludePorts = []int{}
	c.Normalize()

	if len(c.Transparent.ExcludeNames) != 0 {
		t.Errorf("exclude_names: [] was restored to defaults %v", c.Transparent.ExcludeNames)
	}
	if len(c.Transparent.ExcludeTargets) != 0 {
		t.Errorf("exclude_targets: [] was restored to defaults %v", c.Transparent.ExcludeTargets)
	}
	if len(c.Transparent.ExcludePorts) != 0 {
		t.Errorf("exclude_ports: [] was restored to defaults %v", c.Transparent.ExcludePorts)
	}
}

// TestNilRuleListGetsDefaults: the other half. nil means "never set", so a fresh
// config still protects system processes.
func TestNilRuleListGetsDefaults(t *testing.T) {
	c := Default()
	c.Transparent.ExcludeNames = nil
	c.Transparent.ExcludeTargets = nil
	c.Normalize()
	d := Default()
	if len(c.Transparent.ExcludeNames) != len(d.Transparent.ExcludeNames) {
		t.Errorf("a nil exclude_names must receive the defaults: got %v", c.Transparent.ExcludeNames)
	}
	if len(c.Transparent.ExcludeTargets) != len(d.Transparent.ExcludeTargets) {
		t.Errorf("a nil exclude_targets must receive the defaults: got %v", c.Transparent.ExcludeTargets)
	}
}

// TestRuleNamesAreNormalized: process names are case-insensitive on Windows, so a
// rule typed as "Chrome.exe" must be stored as "chrome.exe". Storing it verbatim
// is how the previous implementation silently matched nothing.
func TestRuleNamesAreNormalized(t *testing.T) {
	c := Default()
	c.Transparent.IncludeNames = []string{"  Chrome.EXE ", "chrome.exe", ""}
	c.Transparent.ExcludeNames = []string{"LSASS.EXE"}
	c.Normalize()

	if len(c.Transparent.IncludeNames) != 1 || c.Transparent.IncludeNames[0] != "chrome.exe" {
		t.Errorf("IncludeNames = %v, want [chrome.exe] (trimmed, lower-cased, deduped)", c.Transparent.IncludeNames)
	}
	if len(c.Transparent.ExcludeNames) != 1 || c.Transparent.ExcludeNames[0] != "lsass.exe" {
		t.Errorf("ExcludeNames = %v", c.Transparent.ExcludeNames)
	}
}

// TestPlaceholderSourceIsWarned: a source still carrying <UID>/<VKEY> fails every
// extraction with a provider error that looks like a network problem.
func TestPlaceholderSourceIsWarned(t *testing.T) {
	c := validConfig()
	c.Sources[0].URL = "http://api.example/get?uid=<UID>&vkey=<VKEY>&num={num}"
	c.Normalize()

	found := false
	for _, w := range c.Warnings() {
		if strings.Contains(w, "占位符") {
			found = true
		}
	}
	if !found {
		t.Errorf("no placeholder warning; warnings = %v", c.Warnings())
	}
}

// TestNewEnumsAreRejectedByTheAPIPath: an unknown enum must be a 400 naming the
// value, not a silent fallback that the panel then reports as applied.
func TestNewEnumsAreRejectedByTheAPIPath(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		wantIn string
	}{
		{"pool_mode", func(c *Config) { c.PoolMode = "fixed_sometimes" }, "pool_mode"},
		{"removal_mode", func(c *Config) { c.Fixed.RemovalMode = "vanish" }, "removal_mode"},
		{"check_depth", func(c *Config) { c.Check.Depth = "deep" }, "check.depth"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mutate(c)
			err := c.ValidateRawInput()
			if err == nil {
				t.Fatalf("%s accepted by the settings API", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantIn) {
				t.Errorf("error %q does not name %q", err, tc.wantIn)
			}
		})
	}
}

// TestCheckDefaultsAreInexpensiveButReal pins the two numbers that decide both
// cost and correctness of the fixed-pool checker.
func TestCheckDefaultsAreInexpensiveButReal(t *testing.T) {
	d := Default().Check
	if d.Depth != CheckDepthProtocol {
		t.Errorf("depth default = %q; tcp cannot tell 'open port' from 'actually proxies'", d.Depth)
	}
	if d.RetestValid {
		t.Error("retest_valid defaults to true; re-checking healthy proxies every pass turns a few requests a minute into a few hundred")
	}
	if d.FailThreshold <= 0 {
		t.Errorf("fail_threshold = %d; one flaky check would retire a good proxy", d.FailThreshold)
	}
	if d.Canary == "" {
		t.Error("canary is empty; a protocol check has nothing to ask the proxy to reach")
	}
}

// TestStrictWaitCannotOutliveDialBudget.
//
// The dialer wraps every Acquire in a total_timeout context, so a strict_wait_timeout
// larger than that could never take effect: the request is cancelled first. The two
// used to be independent (15s vs 8s), which advertised a timeout the program did not
// honour.
func TestStrictWaitCannotOutliveDialBudget(t *testing.T) {
	c := Default()
	c.Dial.TotalTimeout = Duration{Duration: 8 * time.Second}
	c.Refresh.Mode = "strict"
	c.Refresh.StrictWaitTimeout = Duration{Duration: 30 * time.Second}
	c.Normalize()

	if c.Refresh.StrictWaitTimeout.Duration > c.Dial.TotalTimeout.Duration {
		t.Errorf("strict_wait_timeout = %v exceeds total_timeout = %v; "+
			"the dialer would cancel the wait before it elapsed",
			c.Refresh.StrictWaitTimeout.Duration, c.Dial.TotalTimeout.Duration)
	}
	if c.Refresh.StrictWaitTimeout.Duration != c.Dial.TotalTimeout.Duration {
		t.Errorf("strict_wait_timeout = %v, want it clamped to %v",
			c.Refresh.StrictWaitTimeout.Duration, c.Dial.TotalTimeout.Duration)
	}
}

// TestStrictWaitBelowBudgetIsKept: clamping must only ever lower the value.
func TestStrictWaitBelowBudgetIsKept(t *testing.T) {
	c := Default()
	c.Dial.TotalTimeout = Duration{Duration: 8 * time.Second}
	c.Refresh.Mode = "strict"
	c.Refresh.StrictWaitTimeout = Duration{Duration: 3 * time.Second}
	c.Normalize()
	if c.Refresh.StrictWaitTimeout.Duration != 3*time.Second {
		t.Errorf("strict_wait_timeout = %v, want 3s", c.Refresh.StrictWaitTimeout.Duration)
	}
}

// TestDegradedBackoffDefaultsAndNormalize.
func TestDegradedBackoffDefaultsAndNormalize(t *testing.T) {
	d := Default()
	if d.Pool.Refill.DegradedBackoff.Duration <= 0 {
		t.Error("DegradedBackoff has no default: a failing source would be polled every tick")
	}
	if d.Pool.Refill.DegradedMaxBackoff.Duration < d.Pool.Refill.DegradedBackoff.Duration {
		t.Error("DegradedMaxBackoff is below the base backoff")
	}

	c := Default()
	c.Pool.Refill.DegradedBackoff = Duration{}
	c.Pool.Refill.DegradedMaxBackoff = Duration{}
	c.Normalize()
	if c.Pool.Refill.DegradedBackoff.Duration <= 0 || c.Pool.Refill.DegradedMaxBackoff.Duration <= 0 {
		t.Errorf("Normalize left a zero backoff: %v / %v",
			c.Pool.Refill.DegradedBackoff.Duration, c.Pool.Refill.DegradedMaxBackoff.Duration)
	}
}

// TestAcquireTimeoutFitsInDialBudget.
//
// acquire_timeout is spent BEFORE any upstream is tried: it is pure queueing inside
// the pool. If it can exceed total_timeout, an empty pool leaves the dialer with no
// budget at all once it finally gets a lease -- the request is already doomed, and the
// client waited the whole time for nothing. The dialer's own context clamps it, so the
// symptom is not an overrun but a wasted budget; either way the configuration is
// self-contradictory.
func TestAcquireTimeoutFitsInDialBudget(t *testing.T) {
	c := Default()
	c.Dial.TotalTimeout = Duration{Duration: 4 * time.Second}
	c.Pool.AcquireTimeout = Duration{Duration: 30 * time.Second}
	c.Normalize()

	if c.Pool.AcquireTimeout.Duration >= c.Dial.TotalTimeout.Duration {
		t.Errorf("acquire_timeout = %v leaves no room inside total_timeout = %v",
			c.Pool.AcquireTimeout.Duration, c.Dial.TotalTimeout.Duration)
	}
}

// TestDuplicateListenersAreRejected.
//
// Two listeners on one address cannot both bind, and the failure used to surface at
// startup as a bare "address already in use" -- long after the settings had been
// accepted. Naming both fields makes it fixable.
func TestDuplicateListenersAreRejected(t *testing.T) {
	c := Default()
	c.Server.HTTP.Listen = "127.0.0.1:9000"
	c.Server.Socks5.Listen = "127.0.0.1:9000"
	c.Server.Admin.Listen = "127.0.0.1:9100"

	err := c.Validate()
	if err == nil {
		t.Fatal("two listeners on 127.0.0.1:9000 passed validation")
	}
	if !strings.Contains(err.Error(), "server.http.listen") ||
		!strings.Contains(err.Error(), "server.socks5.listen") {
		t.Errorf("error %q does not name both colliding fields", err)
	}
}

// TestWildcardAndEmptyHostAreTheSameBind: ":9000" and "0.0.0.0:9000" reach the same
// socket, so they must collide too.
func TestWildcardAndEmptyHostAreTheSameBind(t *testing.T) {
	c := Default()
	c.Server.HTTP.Listen = ":9000"
	c.Server.Socks5.Listen = "0.0.0.0:9000"
	c.Server.Admin.Listen = "127.0.0.1:9100"
	if err := c.Validate(); err == nil {
		t.Fatal(":9000 and 0.0.0.0:9000 were accepted as distinct listeners")
	}
}

// TestDistinctListenersStillAccepted: the check must not reject a normal setup, nor
// the wildcard+loopback pair it deliberately does not classify.
func TestDistinctListenersStillAccepted(t *testing.T) {
	c := Default()
	c.Server.HTTP.Listen = "127.0.0.1:18080"
	c.Server.Socks5.Listen = "127.0.0.1:18081"
	c.Server.Admin.Listen = "127.0.0.1:18082"
	if err := c.Validate(); err != nil {
		t.Errorf("distinct listeners rejected: %v", err)
	}

	c.Server.Socks5.Listen = ":18080"
	if err := c.Validate(); err != nil {
		t.Errorf("wildcard + loopback on the same port rejected (%v); "+
			"they are not classified as a collision on purpose", err)
	}
}

// TestZeroHealthFieldsAreRejectedNotSilentlyDefaulted.
//
// The health block is now editable from the panel. Normalize treats "<= 0" as "not
// configured" and restores the default, which for a numeric input means typing 0
// looks accepted while nothing changes -- the exact silent-failure the validateRanges
// helper exists to prevent.
func TestZeroHealthFieldsAreRejectedNotSilentlyDefaulted(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"max_fails", func(c *Config) { c.Pool.Health.MaxFails = 0 },
			"pool.health.max_fails"},
		{"fixed_max_fails", func(c *Config) { c.Pool.Health.FixedMaxFails = 0 },
			"pool.health.fixed_max_fails"},
		{"fail_cooldown", func(c *Config) { c.Pool.Health.FailCooldown = Duration{} },
			"pool.health.fail_cooldown"},
		{"fixed_fail_cooldown", func(c *Config) { c.Pool.Health.FixedFailCooldown = Duration{} },
			"pool.health.fixed_fail_cooldown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mut(c)
			err := c.ValidateRawInput()
			if err == nil {
				t.Fatalf("%s = 0 passed ValidateRawInput; Normalize would silently "+
					"restore the default and the panel would report 已生效", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not name %s", err, tc.want)
			}
		})
	}
}

// TestLeaseCapsAcceptZeroAsUnlimited.
//
// Every other numeric setting rejects 0 because Normalize would silently restore the
// default. The lease caps are the exception: 0 means "no cap", it is the shipping
// default, and treating it as invalid would reject the default configuration.
func TestLeaseCapsAcceptZeroAsUnlimited(t *testing.T) {
	c := Default()
	c.Cost.MaxLeasesPerHour = 0
	c.Cost.MaxLeasesPerDay = 0
	if err := c.ValidateRawInput(); err != nil {
		t.Fatalf("zero lease caps rejected: %v", err)
	}
	c.Normalize()
	if c.Cost.MaxLeasesPerHour != 0 || c.Cost.MaxLeasesPerDay != 0 {
		t.Errorf("Normalize changed an explicit 0 to %d/%d; 0 must survive as \"unlimited\"",
			c.Cost.MaxLeasesPerHour, c.Cost.MaxLeasesPerDay)
	}
}

// TestLeaseCapsRejectNegatives: negative has no meaning and must be a 400, not a
// silent revert.
func TestLeaseCapsRejectNegatives(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"per_hour", func(c *Config) { c.Cost.MaxLeasesPerHour = -1 }, "cost.max_leases_per_hour"},
		{"per_day", func(c *Config) { c.Cost.MaxLeasesPerDay = -1 }, "cost.max_leases_per_day"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mut(c)
			err := c.ValidateRawInput()
			if err == nil {
				t.Fatalf("negative %s accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not name %s", err, tc.want)
			}
		})
	}
}

// TestOverlappingListenersWarnNotReject.
//
// "0.0.0.0:9000" and "127.0.0.1:9000" are distinct strings and, on Windows, distinct
// binds that both succeed. They cannot coexist sensibly though: which listener receives a
// loopback connection depends on bind order. Validate must not refuse to start over that
// (it would break a configuration that does run), but it must say so.
func TestOverlappingListenersWarnNotReject(t *testing.T) {
	c := validConfig()
	c.Server.HTTP.Listen = "0.0.0.0:18899"
	c.Server.Socks5.Listen = "127.0.0.1:18899"

	if err := c.Validate(); err != nil {
		t.Fatalf("Validate rejected an overlapping-but-bindable pair: %v", err)
	}
	found := false
	for _, w := range c.Warnings() {
		if strings.Contains(w, "18899") && strings.Contains(w, "绑定顺序") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning about the overlapping port; warnings were: %v", c.Warnings())
	}
}

// TestIdenticalListenersStillRejected: the warning must not have replaced the hard error
// for the case that genuinely cannot bind twice. ":18898" and "0.0.0.0:18898" are the
// same socket, which is what the duplicate check folds.
func TestIdenticalListenersStillRejected(t *testing.T) {
	c := validConfig()
	c.Server.HTTP.Listen = "0.0.0.0:18898"
	c.Server.Socks5.Listen = ":18898"
	if err := c.Validate(); err == nil {
		t.Fatal("identical listeners accepted")
	}
}

// TestIdenticalListenersDoNotAlsoWarn: a hard error should not be accompanied by a
// "behaviour is uncertain" warning for the same pair, which would read as "it might
// work" when it will not start at all.
func TestIdenticalListenersDoNotAlsoWarn(t *testing.T) {
	c := validConfig()
	c.Server.HTTP.Listen = "0.0.0.0:18897"
	c.Server.Socks5.Listen = ":18897"
	for _, w := range c.Warnings() {
		if strings.Contains(w, "18897") && strings.Contains(w, "绑定顺序") {
			t.Errorf("identical listeners also produced the ambiguity warning: %s", w)
		}
	}
}

// TestNegativeRecycleRetentionIsRejected.
//
// The field is absent from validateRanges on purpose (0 means "never purge", a
// real choice), so nothing guarded it and a negative slipped through to Normalize,
// which rewrites it to 0. The result inverted the operator's intent with a 200:
// they asked to purge sooner and got "never purge the recycle bin".
//
// Overflow is the same failure by a different route: the API takes seconds and
// multiplies by time.Second, so a large enough int64 wraps negative and lands in
// the same branch.
func TestNegativeRecycleRetentionIsRejected(t *testing.T) {
	// Computed at run time on purpose: the overflow case has to wrap the way
	// api.go wraps it (`time.Duration(secs) * time.Second`), and writing the same
	// product as a constant expression is a compile error rather than a test case.
	overflowSecs := int64(9223372037)
	overflowed := time.Duration(overflowSecs) * time.Second
	if overflowed >= 0 {
		t.Fatalf("expected %d seconds to overflow negative, got %v", overflowSecs, overflowed)
	}

	for _, tc := range []struct {
		name string
		d    time.Duration
	}{
		{"negative", -time.Hour},
		{"one second negative", -time.Second},
		{"overflowed to negative", overflowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			c.Fixed.RecycleRetention = Duration{tc.d}
			err := c.ValidateRawInput()
			if err == nil {
				// Show what the user would actually have ended up with.
				n := c.CloneForPatch()
				n.Normalize()
				t.Fatalf("ValidateRawInput accepted recycle_retention=%v; after Normalize it "+
					"becomes %v (0 = 永不清理), so the request would report success while "+
					"inverting the setting", tc.d, n.Fixed.RecycleRetention.Duration)
			}
			if !strings.Contains(err.Error(), "fixed.recycle_retention") {
				t.Errorf("error does not name the field: %v", err)
			}
		})
	}
}

// TestZeroRecycleRetentionIsStillAccepted: the fix must not make "never purge"
// unreachable. This is the control case -- it passes before and after, so its
// failure means the guard is too broad rather than misdirected.
func TestZeroRecycleRetentionIsStillAccepted(t *testing.T) {
	c := validConfig()
	c.Fixed.RecycleRetention = Duration{0}
	if err := c.ValidateRawInput(); err != nil {
		t.Fatalf("recycle_retention=0 (documented as 永不清理) was rejected: %v", err)
	}
	// And survive Normalize untouched, or the documented meaning is a lie.
	c.Normalize()
	if c.Fixed.RecycleRetention.Duration != 0 {
		t.Errorf("Normalize changed 0 to %v", c.Fixed.RecycleRetention.Duration)
	}
}
