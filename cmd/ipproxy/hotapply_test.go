package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/admin"
	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/entry"
	"ipproxy/internal/hijack"
	"ipproxy/internal/pool"
	"ipproxy/internal/stat"
	"ipproxy/internal/store"
)

// newHotRuntime builds the subset of appRuntime that pushSettings touches.
func newHotRuntime(t *testing.T) *appRuntime {
	t.Helper()
	cfg := config.Default()
	// A real database so applySettings' persistence path can be exercised.
	// Without it, deleting the SaveSettings call from applySettings left every test
	// green.
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "ipproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.SaveSettings(cfg); err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	lg := applog.New(applog.Options{Level: "info", RingLines: 100, Console: false})
	pl := pool.New(cfg.Pool, cfg.Cost, nil, lg.Logger)
	t.Cleanup(pl.Stop)

	stt := stat.New(cfg.Stats.RetainMinutes, cfg.Stats.Persist, lg.Logger)
	d := dialer.New(cfg.Dial, pl, lg.Logger)

	// Built the same way run() builds it, so a field dropped there fails here too.
	rt := &appRuntime{
		dataDir: dir, st: st, log: lg, pool: pl, dialer: d,
		hijack: hijack.NewManager(), prober: nil, stats: stt, cfg: cfg,
		// bootCfg is what the running components were built from, and restartFields
		// compares against it rather than against "the config before this save".
		// Tests that change one field and assert it is reported depend on this being
		// the pristine default.
		bootCfg: cfg.CloneForPatch(),
	}

	// Both entry servers are real objects, not nil.
	//
	// pushSettings guards every component call on non-nil, so leaving these out
	// meant the whole HTTP/SOCKS5 assignment path was skipped here -- which is why
	// deleting s.cidrs/s.auth/s.preferSocks5/s.lifetime from those two Configure
	// methods could not be caught by any test in this file.
	rt.httpSrv = entry.NewHTTPServer(cfg.Server, d, pl, cfg.Pool, lg.Logger)
	rt.socks5Srv = entry.NewSocks5Server(cfg.Server, d, pl, cfg.Pool, lg.Logger)
	return rt
}

// TestPushSettingsAppliesTransparentAndStats is the regression test for the
// auditor's finding: the panel exposed transparent.sni_sniff, transparent.
// max_connections, stats.retain_minutes and stats.persist, reported "全部设置已
// 生效", and none of them reached any component.
func TestPushSettingsAppliesTransparentAndStats(t *testing.T) {
	rt := newHotRuntime(t)
	old := *rt.cfg

	cfg := *rt.cfg
	cfg.Transparent.SniSniff = !old.Transparent.SniSniff
	cfg.Transparent.MaxConnections = old.Transparent.MaxConnections + 7
	cfg.Stats.RetainMinutes = 42
	cfg.Stats.Persist = !old.Stats.Persist
	// The tunnel timeouts are documented as hot and were silently dropped on the
	// transparent entry while HTTPS/SOCKS5 applied them.
	cfg.Pool.TunnelIdle = config.Duration{Duration: 7 * time.Second}
	cfg.Pool.TunnelFirstByte = config.Duration{Duration: 3 * time.Second}
	cfg.Pool.TunnelStall = config.Duration{Duration: 2 * time.Second}
	cfg.Pool.MaxConnectionLifetime = config.Duration{Duration: 20 * time.Second}

	tsrv := entry.NewTransparentServerFromConfig(rt.dialer, rt.pool, rt.log.Logger, cfg,
		entry.TunnelTimeouts{})
	rt.transparentSrv = tsrv
	rt.stats = stat.New(old.Stats.RetainMinutes, old.Stats.Persist, rt.log.Logger)

	needRestart := rt.pushSettings(&old, &cfg)

	// max_connections cannot be applied live, so it must be *reported*, not
	// silently dropped. That was the exact defect: the field was writable in the
	// UI and the response claimed success.
	var reportedCap bool
	for _, f := range needRestart {
		if f == "transparent.max_connections" {
			reportedCap = true
		}
	}
	if !reportedCap {
		t.Errorf("transparent.max_connections changed but was not reported in need_restart: %v", needRestart)
	}

	// sni_sniff is applicable live and must NOT be reported as needing a restart.
	for _, f := range needRestart {
		if f == "transparent.sni_sniff" {
			t.Error("transparent.sni_sniff is hot but was reported as needing a restart")
		}
	}

	// The transparent entry must have received the new tunnel settings. This is
	// asserted explicitly because stats.* used to be set here and never checked,
	// letting a live defect sit behind a green test.
	idle, firstByte, stall, lifetime := entry.TimeoutsForTest(tsrv)
	if idle != 7*time.Second || firstByte != 3*time.Second || stall != 2*time.Second || lifetime != 20*time.Second {
		t.Errorf("transparent entry did not receive tunnel settings: idle=%v firstByte=%v stall=%v lifetime=%v",
			idle, firstByte, stall, lifetime)
	}
}

// TestLoggingLevelAndRingLinesAreDistinguished: level is hot, the ring is not.
func TestLoggingLevelAndRingLinesAreDistinguished(t *testing.T) {
	rt := newHotRuntime(t)
	old := *rt.cfg

	cfg := *rt.cfg
	cfg.Logging.Level = "debug"
	rt.pushSettings(&old, &cfg)
	if got := rt.log.Level(); got != slog.LevelDebug {
		t.Errorf("logging.level=debug not applied, level is %v", got)
	}

	cfg2 := cfg
	cfg2.Logging.RingLines = old.Logging.RingLines + 500
	restart := rt.pushSettings(&cfg, &cfg2)
	var found bool
	for _, f := range restart {
		if f == "logging.ring_lines" {
			found = true
		}
	}
	if !found {
		t.Errorf("logging.ring_lines changed but was not reported: %v", restart)
	}
}

func TestStatsConfigureShrinksImmediately(t *testing.T) {
	st := stat.New(180, true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for i := 0; i < 50; i++ {
		st.Observe(int64(i), 1, 0, 10)
	}
	st.Configure(5, true)
	if got := len(st.Series(0)); got > 5 {
		t.Errorf("after configuring retain=5, series returned %d buckets", got)
	}
	st.Configure(0, false) // 0 means the documented 180-minute default
	if got := len(st.Series(0)); got > 180 {
		t.Errorf("retain=0 gave %d buckets, want the 180 default", got)
	}
}

// TestPushSettingsReachesEveryComponent closes the gap the auditor found: the
// previous round asserted mergeSettings (admin package) but nothing proved that
// pushSettings actually calls the setters. Deleting the stats line from
// pushSettings left every test green.
//
// Each assertion reads state *back out of the component*, not out of the config.
func TestPushSettingsReachesEveryComponent(t *testing.T) {
	rt := newHotRuntime(t)
	old := *rt.cfg

	cfg := *rt.cfg
	// Values chosen so that every one differs from the default and from the
	// value the component was constructed with.
	cfg.Stats.RetainMinutes = 77
	cfg.Stats.Persist = !old.Stats.Persist
	cfg.Logging.Level = "error"
	cfg.Pool.TunnelIdle = config.Duration{Duration: 11 * time.Second}
	cfg.Pool.TunnelFirstByte = config.Duration{Duration: 4 * time.Second}
	cfg.Pool.TunnelStall = config.Duration{Duration: 5 * time.Second}
	cfg.Pool.MaxConnectionLifetime = config.Duration{Duration: 33 * time.Second}
	cfg.Pool.RotateBeforeExpiry = config.Duration{Duration: 6 * time.Second}

	// Fresh components so "unchanged" is unambiguous.
	rt.stats = stat.New(old.Stats.RetainMinutes, old.Stats.Persist, rt.log.Logger)
	tsrv := entry.NewTransparentServerFromConfig(rt.dialer, rt.pool, rt.log.Logger, old,
		entry.TunnelTimeouts{})
	rt.transparentSrv = tsrv

	rt.pushSettings(&old, &cfg)

	// --- stats.Store ------------------------------------------------------
	retain, persist := rt.stats.Settings()
	if retain != 77 {
		t.Errorf("stats retain not pushed: store has %d, config has 77", retain)
	}
	if persist != cfg.Stats.Persist {
		t.Errorf("stats persist not pushed: store has %v, config has %v", persist, cfg.Stats.Persist)
	}

	// --- applog -----------------------------------------------------------
	if got := rt.log.Level(); got != slog.LevelError {
		t.Errorf("logging.level not pushed: logger is at %v, config says error", got)
	}

	// --- transparent entry ------------------------------------------------
	idle, firstByte, stall, lifetime := entry.TimeoutsForTest(tsrv)
	if idle != 11*time.Second || firstByte != 4*time.Second || stall != 5*time.Second || lifetime != 33*time.Second {
		t.Errorf("transparent tunnel settings not pushed: idle=%v firstByte=%v stall=%v lifetime=%v",
			idle, firstByte, stall, lifetime)
	}

	// --- pool -------------------------------------------------------------
	_, rotateBefore, _, _ := rt.pool.Settings()
	if rotateBefore != 6*time.Second {
		t.Errorf("pool.rotate_before_expiry not pushed: pool has %v", rotateBefore)
	}
}

// TestAdminEnabledIsReportedAsRestart covers the chain the auditor reproduced:
// mergeServer accepted server.admin.enabled, Save() wrote it to disk, the API
// answered "全部设置已生效", the process kept serving, and need_restart was
// empty. The operator's next restart removes the panel they were using.
func TestAdminEnabledIsReportedAsRestart(t *testing.T) {
	rt := newHotRuntime(t)
	old := *rt.cfg

	cfg := *rt.cfg
	cfg.Server.Admin.Enabled = !old.Server.Admin.Enabled

	needRestart := rt.pushSettings(&old, &cfg)
	var found bool
	for _, f := range needRestart {
		if f == "server.admin.enabled" {
			found = true
		}
	}
	if !found {
		t.Errorf("server.admin.enabled changed but was not reported: %v", needRestart)
	}
}

// TestEveryEnabledSwitchIsReported is the table the previous round lacked: it
// covered admin.listen but not admin.enabled, which is exactly how the gap
// survived. Every entry's on/off switch and address must be in need_restart when
// it changes, because a listener cannot be rebound live.
func TestEveryEnabledSwitchIsReported(t *testing.T) {
	cases := []struct {
		field  string
		mutate func(*config.Config)
	}{
		{"server.http.enabled", func(c *config.Config) { c.Server.HTTP.Enabled = !c.Server.HTTP.Enabled }},
		{"server.http.listen", func(c *config.Config) { c.Server.HTTP.Listen = "127.0.0.1:1" }},
		{"server.socks5.enabled", func(c *config.Config) { c.Server.Socks5.Enabled = !c.Server.Socks5.Enabled }},
		{"server.socks5.listen", func(c *config.Config) { c.Server.Socks5.Listen = "127.0.0.1:2" }},
		{"server.admin.enabled", func(c *config.Config) { c.Server.Admin.Enabled = !c.Server.Admin.Enabled }},
		{"server.admin.listen", func(c *config.Config) { c.Server.Admin.Listen = "127.0.0.1:3" }},

		// The transparent group was missing entirely. Deleting all three
		// needRestart = append(...) lines left every test green, so the only
		// defence for "the panel said it applied but a restart was needed" could be
		// removed silently -- the same class the goal set out to close.
		{"transparent.listen", func(c *config.Config) { c.Transparent.Listen = "127.0.0.1:8896" }},
		{"transparent.driver", func(c *config.Config) { c.Transparent.Driver = "netfilter" }},
		{"transparent.enabled", func(c *config.Config) { c.Transparent.Enabled = !c.Transparent.Enabled }},

		// Capacity fixed at construction: Go channels cannot be resized in place.
		{"logging.ring_lines", func(c *config.Config) { c.Logging.RingLines = 4096 }},
		{"transparent.max_connections", func(c *config.Config) { c.Transparent.MaxConnections = 512 }},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			rt := newHotRuntime(t)
			old := *rt.cfg
			cfg := *rt.cfg
			tc.mutate(&cfg)

			got := rt.pushSettings(&old, &cfg)
			for _, f := range got {
				if f == tc.field {
					return
				}
			}
			t.Errorf("%s changed but was not reported in need_restart: %v", tc.field, got)
		})
	}
}

// TestWhitelistEditReachesTheDriver closes the gap the auditor found: replacing
// Reconfigure(hijackOptions(cfg)) with Reconfigure(hijack.Options{}) left every
// test green, so the single path that makes a whitelist edit take effect was
// untested.
//
// The assertions read the options back out of the Manager, then compile them into
// a Filter and check the *decision* -- not just that the slice was copied.
func TestWhitelistEditReachesTheDriver(t *testing.T) {
	rt := newHotRuntime(t)
	rt.hijack = hijack.NewManager()
	// Start with the driver already running. "Already running" now means the boot
	// config also has enabled=true: restartFields compares against bootCfg, so
	// flipping enabled->true without that reads as "not restarted yet" and would
	// (correctly) skip Reconfigure.
	rt.cfg.Transparent.Enabled = true
	rt.bootCfg.Transparent.Enabled = true
	old := *rt.cfg

	cfg := *rt.cfg
	cfg.Transparent.Enabled = true
	cfg.Transparent.IncludeNames = []string{"curl.exe"}
	cfg.Transparent.ExcludeNames = []string{"curl.exe"}
	cfg.Transparent.ExcludePorts = []int{8080}

	rt.pushSettings(&old, &cfg)

	got := rt.hijack.Options()
	if len(got.Rules.IncludeNames) != 1 || got.Rules.IncludeNames[0] != "curl.exe" {
		t.Fatalf("include_names not pushed to the driver: %v", got.Rules.IncludeNames)
	}
	if len(got.Rules.ExcludeNames) != 1 || got.Rules.ExcludeNames[0] != "curl.exe" {
		t.Errorf("exclude_names not pushed to the driver: %v", got.Rules.ExcludeNames)
	}
	if len(got.ExcludePorts) != 1 || got.ExcludePorts[0] != 8080 {
		t.Errorf("exclude_ports not pushed to the driver: %v", got.ExcludePorts)
	}
	if got.SelfPID == 0 {
		t.Error("SelfPID not pushed; the driver would hijack its own connections and loop")
	}

	// The pushed options must actually deny the process, which is what the
	// operator changed the setting to achieve.
	f := hijack.NewFilter(got)
	if f.Allows(1234, "curl.exe", "93.184.216.34", 443) {
		t.Error("pushed options allow a process that is both whitelisted and excluded")
	}
}

// TestEveryComponentAssignmentIsPushed closes the gap left after the previous
// round: the restart-reporting table was fixed, but the *component* side had no
// equivalent. Deleting any single assignment inside the three entry Configure
// methods left all 14 packages green, including the sni_sniff line that the
// previous audit had specifically called out as silently ineffective.
//
// Each case mutates one config field to a value that differs from both the
// default and the construction value, pushes it, then reads the field back out
// of the component through an exported getter. A getter is used because the
// fields are guarded; there is no other way to observe them without a socket.
func TestEveryComponentAssignmentIsPushed(t *testing.T) {
	cases := []struct {
		name  string
		apply func(*config.Config)
		check func(t *testing.T, rt *appRuntime)
	}{
		{
			name:  "server.allow_cidrs -> http",
			apply: func(c *config.Config) { c.Server.AllowCIDRs = []string{"10.9.8.0/24"} },
			check: func(t *testing.T, rt *appRuntime) {
				got, _ := entry.AccessForTest(rt.httpSrv)
				if !got.Allowed(mustAddr(t, "10.9.8.9")) {
					t.Error("http did not receive server.allow_cidrs")
				}
				if got.Allowed(mustAddr(t, "127.0.0.1")) {
					t.Error("http still allows the old CIDR set")
				}
			},
		},
		{
			name:  "server.allow_cidrs -> socks5",
			apply: func(c *config.Config) { c.Server.AllowCIDRs = []string{"10.9.8.0/24"} },
			check: func(t *testing.T, rt *appRuntime) {
				got, _ := entry.SOCKS5AccessForTest(rt.socks5Srv)
				if !got.Allowed(mustAddr(t, "10.9.8.9")) {
					t.Error("socks5 did not receive server.allow_cidrs")
				}
			},
		},
		{
			name: "server.auth -> http",
			apply: func(c *config.Config) {
				c.Server.Auth = config.Auth{Enabled: true, Username: "zzz", Password: "p4ss"}
			},
			check: func(t *testing.T, rt *appRuntime) {
				_, a := entry.AccessForTest(rt.httpSrv)
				if !a.Enabled || a.Username != "zzz" || a.Password != "p4ss" {
					t.Errorf("http did not receive server.auth: %+v", a)
				}
			},
		},
		{
			name: "server.auth -> socks5",
			apply: func(c *config.Config) {
				c.Server.Auth = config.Auth{Enabled: true, Username: "zzz", Password: "p4ss"}
			},
			check: func(t *testing.T, rt *appRuntime) {
				_, a := entry.SOCKS5AccessForTest(rt.socks5Srv)
				if !a.Enabled || a.Username != "zzz" || a.Password != "p4ss" {
					t.Errorf("socks5 did not receive server.auth: %+v", a)
				}
			},
		},
		{
			name:  "pool.prefer_socks5_for_https -> http",
			apply: func(c *config.Config) { c.Pool.PreferSocks5ForHTTPS = !c.Pool.PreferSocks5ForHTTPS },
			check: func(t *testing.T, rt *appRuntime) {
				if entry.PreferSocks5ForTest(rt.httpSrv) != rt.cfg.Pool.PreferSocks5ForHTTPS {
					t.Error("http did not receive pool.prefer_socks5_for_https")
				}
			},
		},
		{
			name:  "pool.prefer_socks5_for_https -> socks5",
			apply: func(c *config.Config) { c.Pool.PreferSocks5ForHTTPS = !c.Pool.PreferSocks5ForHTTPS },
			check: func(t *testing.T, rt *appRuntime) {
				if entry.SOCKS5PreferSocks5ForTest(rt.socks5Srv) != rt.cfg.Pool.PreferSocks5ForHTTPS {
					t.Error("socks5 did not receive pool.prefer_socks5_for_https")
				}
			},
		},
		{
			name:  "pool.prefer_socks5_for_https -> transparent",
			apply: func(c *config.Config) { c.Pool.PreferSocks5ForHTTPS = !c.Pool.PreferSocks5ForHTTPS },
			check: func(t *testing.T, rt *appRuntime) {
				if rt.transparentSrv == nil {
					t.Skip("no transparent server in fixture")
				}
				if entry.PreferSocks5TransparentForTest(rt.transparentSrv) != rt.cfg.Pool.PreferSocks5ForHTTPS {
					t.Error("transparent did not receive pool.prefer_socks5_for_https")
				}
			},
		},
		{
			name:  "pool.max_connection_lifetime -> http",
			apply: func(c *config.Config) { c.Pool.MaxConnectionLifetime = config.Duration{Duration: 41 * time.Second} },
			check: func(t *testing.T, rt *appRuntime) {
				if got := entry.LifetimeForTest(rt.httpSrv); got != 41*time.Second {
					t.Errorf("http lifetime = %v, want 41s", got)
				}
			},
		},
		{
			name:  "pool.max_connection_lifetime -> socks5",
			apply: func(c *config.Config) { c.Pool.MaxConnectionLifetime = config.Duration{Duration: 41 * time.Second} },
			check: func(t *testing.T, rt *appRuntime) {
				if got := entry.SOCKS5LifetimeForTest(rt.socks5Srv); got != 41*time.Second {
					t.Errorf("socks5 lifetime = %v, want 41s", got)
				}
			},
		},
		{
			name: "pool.tunnel_first_byte -> http",
			apply: func(c *config.Config) {
				c.Pool.TunnelFirstByte = config.Duration{Duration: 7 * time.Second}
			},
			check: func(t *testing.T, rt *appRuntime) {
				if got := entry.TunnelTimeoutsForTest(rt.httpSrv).FirstByte; got != 7*time.Second {
					t.Errorf("http first_byte = %v, want 7s -- a half-dead upstream would "+
						"hold the client for the whole connection lifetime", got)
				}
			},
		},
		{
			name: "pool.tunnel_first_byte -> socks5",
			apply: func(c *config.Config) {
				c.Pool.TunnelFirstByte = config.Duration{Duration: 7 * time.Second}
			},
			check: func(t *testing.T, rt *appRuntime) {
				if got := entry.SOCKS5TunnelTimeoutsForTest(rt.socks5Srv).FirstByte; got != 7*time.Second {
					t.Errorf("socks5 first_byte = %v, want 7s", got)
				}
			},
		},
		{
			name: "pool.tunnel_stall -> http",
			apply: func(c *config.Config) {
				c.Pool.TunnelStall = config.Duration{Duration: 9 * time.Second}
			},
			check: func(t *testing.T, rt *appRuntime) {
				if got := entry.TunnelTimeoutsForTest(rt.httpSrv).Stall; got != 9*time.Second {
					t.Errorf("http stall = %v, want 9s", got)
				}
			},
		},
		{
			name: "pool.tunnel_stall -> socks5",
			apply: func(c *config.Config) {
				c.Pool.TunnelStall = config.Duration{Duration: 9 * time.Second}
			},
			check: func(t *testing.T, rt *appRuntime) {
				if got := entry.SOCKS5TunnelTimeoutsForTest(rt.socks5Srv).Stall; got != 9*time.Second {
					t.Errorf("socks5 stall = %v, want 9s", got)
				}
			},
		},
		{
			name: "pool.tunnel_idle -> http",
			apply: func(c *config.Config) {
				c.Pool.TunnelIdle = config.Duration{Duration: 13 * time.Second}
			},
			check: func(t *testing.T, rt *appRuntime) {
				if got := rt.httpSrv.TunnelIdle(); got != 13*time.Second {
					t.Errorf("http idle = %v, want 13s", got)
				}
			},
		},
		{
			name: "pool.tunnel_idle -> socks5",
			apply: func(c *config.Config) {
				c.Pool.TunnelIdle = config.Duration{Duration: 13 * time.Second}
			},
			check: func(t *testing.T, rt *appRuntime) {
				if got := rt.socks5Srv.TunnelIdle(); got != 13*time.Second {
					t.Errorf("socks5 idle = %v, want 13s", got)
				}
			},
		},
		{
			name:  "transparent.sni_sniff",
			apply: func(c *config.Config) { c.Transparent.SniSniff = !c.Transparent.SniSniff },
			check: func(t *testing.T, rt *appRuntime) {
				if rt.transparentSrv == nil {
					t.Skip("no transparent server in fixture")
				}
				if got := entry.SniffEnabledForTest(rt.transparentSrv); got != rt.cfg.Transparent.SniSniff {
					t.Errorf("transparent sniff = %v, config says %v", got, rt.cfg.Transparent.SniSniff)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newHotRuntime(t)
			rt.transparentSrv = entry.NewTransparentServer(rt.dialer, rt.pool, rt.log.Logger,
				rt.cfg.Transparent.SniSniff, entry.TunnelTimeouts{}, 0)

			old := *rt.cfg
			cfg := *rt.cfg
			// Flip the transparent preference off first so the mutation always
			// produces a different value regardless of the default.
			cfg.Pool.PreferSocks5ForHTTPS = false
			old.Pool.PreferSocks5ForHTTPS = false
			tc.apply(&cfg)

			rt.cfg = &cfg
			rt.pushSettings(&old, &cfg)
			tc.check(t, rt)
		})
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return a
}

// TestApplySettingsPersists is the test the auditor asked for: it walks the whole
// panel-save path -- merge, validate, apply, persist -- instead of calling
// pushSettings directly.
//
// Without it, replacing `if err := cfg.Save(rt.cfgPath)` with `_ = cfg` inside
// applySettings left all 14 packages green. The panel still answered "全部设置已
// 生效" and the change did take effect in memory, so nothing looked wrong until
// the next restart silently reverted it. That is the delayed form of the exact
// failure this round exists to remove.
func TestApplySettingsPersists(t *testing.T) {
	rt := newHotRuntime(t)

	cfg := rt.Config().CloneForPatch()
	cfg.Pool.Rotation = "per_connection"
	cfg.Refresh.GenerationTTL = config.Duration{Duration: 77 * time.Second}
	cfg.Transparent.MaxConnections = 111

	rt.applySettings(cfg)

	// In memory first: the runtime must actually use the new values.
	if got := rt.pool.Snapshot().Rotation; got != "per_connection" {
		t.Errorf("live rotation = %q, want per_connection", got)
	}

	// Then on disk: a restart must load the same values.
	//
	// Load() runs the full validation a restart would, and the fixture's default
	// config has no enabled source, so seed one first -- otherwise this fails for a
	// reason unrelated to persistence.
	seeded := rt.Config().CloneForPatch()
	on := true
	seeded.Sources = []config.Source{{
		Name: "s", Type: "generic", URL: "http://127.0.0.1:1/f?num={num}",
		Scheme: "http", Enabled: &on, Parse: config.Parse{Kind: "lines"},
	}}
	rt.applySettings(seeded)

	saved := config.Default()
	if _, err := rt.st.LoadSettings(saved); err != nil {
		t.Fatalf("reload saved config: %v", err)
	}
	if got := saved.Pool.Rotation; got != "per_connection" {
		t.Errorf("persisted rotation = %q, want per_connection -- the panel said it "+
			"applied, so a restart would silently revert it", got)
	}
	if got := saved.Refresh.GenerationTTL.Duration; got != 77*time.Second {
		t.Errorf("persisted generation_ttl = %s, want 77s", got)
	}
	if got := saved.Transparent.MaxConnections; got != 111 {
		t.Errorf("persisted max_connections = %d, want 111", got)
	}
}

// TestApplySettingsFailureIsLoud covers the other half: when the database cannot be
// written the operator must be told. The panel response is a success either way --
// the change is live -- so the only signal is the log, and a silent failure here is
// how a working setup disappears on the next restart.
func TestApplySettingsFailureIsLoud(t *testing.T) {
	rt := newHotRuntime(t)

	// Close the database so the save fails for real.
	rt.st.Close()

	cfg := rt.Config().CloneForPatch()
	cfg.Pool.Rotation = "per_connection"

	rt.applySettings(cfg)

	entries := rt.log.Ring.Tail(200)
	var found bool
	for _, e := range entries {
		if strings.Contains(e.Msg, "写入数据库失败") {
			found = true
			break
		}
	}
	if !found {
		t.Error("config save failed but nothing was logged; the operator would only " +
			"find out on the next restart")
	}
}

// TestPanelWiringAppliesAndPersists is the end-to-end guard for the panel save
// path: HTTP PUT -> admin handler -> Deps.Apply -> applySettings -> disk.
//
// The previous round tested applySettings in isolation, which closed the function
// but not the wiring. Two mutations proved the gap:
//
//	main.go: Apply: rt.applySettingsWithoutSave   -> 14 packages green
//	main.go: dropping cfgPath from &appRuntime{}  -> 14 packages green
//
// The first silently stops persisting (the change is live but gone after a
// restart, with no log line at all); the second makes every save fail with only a
// log line. Both are the exact defect this round exists to remove, one layer up
// from where it was fixed.
func TestPanelWiringAppliesAndPersists(t *testing.T) {
	rt := newHotRuntime(t)
	rt.log = applog.New(applog.Options{Level: "info", RingLines: 200, Console: false, Dir: t.TempDir()})
	t.Cleanup(func() { _ = rt.log.Close() })

	// Seed an enabled source: Validate() rejects a config with none, and the live
	// config here comes from config.Default().
	on := true
	rt.cfg.Sources = []config.Source{{
		Name: "s", Type: "generic", URL: "http://127.0.0.1:1/f?num={num}",
		Scheme: "http", Enabled: &on, Parse: config.Parse{Kind: "lines"},
	}}

	// Use the real wiring, not a copy of it: rt.adminDeps() is what run() calls.
	// Hand-assembling Deps here would make this test unable to notice main.go
	// pointing Apply somewhere else -- which is exactly what it must catch.
	srv := admin.New(rt.cfg.Server, rt.pool, rt.dialer, rt.log, func() error { return nil })
	srv.Attach(rt.adminDeps())

	body := `{"pool":{"rotation":"per_connection"}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	// httptest defaults RemoteAddr to 192.0.2.1, which the panel's loopback guard
	// rejects with 403; a real panel request comes from localhost.
	req.RemoteAddr = "127.0.0.1:51234"
	srv.RoutesForTest().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings = %d, body %s", rec.Code, rec.Body.String())
	}

	// 1. The runtime really changed.
	if got := rt.pool.Snapshot().Rotation; got != "per_connection" {
		t.Errorf("live rotation = %q, want per_connection -- Deps.Apply is not wired "+
			"to applySettings", got)
	}

	// 2. It reached the database.
	saved := config.Default()
	if _, err := rt.st.LoadSettings(saved); err != nil {
		t.Fatalf("reload saved settings: %v", err)
	}
	if got := saved.Pool.Rotation; got != "per_connection" {
		t.Errorf("persisted rotation = %q, want per_connection -- the panel answered 200 "+
			"but a restart would revert it", got)
	}

	// 3. And the write was reported, not swallowed.
	var logged bool
	for _, e := range rt.log.Ring.Tail(200) {
		if strings.Contains(e.Msg, "设置已写入数据库") {
			logged = true
			break
		}
	}
	if !logged {
		t.Error("no '设置已写入配置文件' log line; the persistence step did not run")
	}
}
