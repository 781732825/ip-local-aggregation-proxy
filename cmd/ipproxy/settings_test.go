package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/entry"
	"ipproxy/internal/pool"
	"ipproxy/internal/probe"
	"ipproxy/internal/source"
	"ipproxy/internal/store"
)

// TestPushSettingsUpdatesEveryHotSwappableComponent locks in the fix for a
// silent failure: the panel reported "全部设置已生效" while the pool, dialer and
// entry servers kept running on values loaded at startup.
//
// The test asserts on the components' observable configuration rather than on
// the returned slice, because the returned list was exactly what lied.
func TestPushSettingsUpdatesEveryHotSwappableComponent(t *testing.T) {
	rt := newTestRuntime(t)

	cfg := rt.Config().CloneForPatch()
	cfg.Pool.Rotation = "per_connection"
	cfg.Pool.TunnelIdle = config.Duration{Duration: 45 * time.Second}
	cfg.Dial.TotalTimeout = config.Duration{Duration: 4500 * time.Millisecond}
	cfg.Dial.MaxAttempts = 4
	cfg.Cost.MaxLeasesPerHour = 42
	cfg.Refresh.Mode = "strict"
	cfg.Probe.Mode = "none"

	needRestart := rt.pushSettings(rt.Config(), cfg)
	if len(needRestart) != 0 {
		t.Fatalf("unexpected restart requirement for live settings: %v", needRestart)
	}

	if got := rt.pool.Snapshot().Rotation; got != "per_connection" {
		t.Errorf("pool rotation = %q, want per_connection", got)
	}
	if got := rt.dialer.Budget(); got != 4500*time.Millisecond {
		t.Errorf("dialer budget = %s, want 4.5s", got)
	}
	if got := rt.dialer.Attempts(); got != 4 {
		t.Errorf("attempts = %d, want 4", got)
	}
	if got := rt.pool.CostCapPerHour(); got != 42 {
		t.Errorf("hourly cost cap = %d, want 42", got)
	}
	if got := rt.pool.RefreshMode(); got != "strict" {
		t.Errorf("refresh mode = %q, want strict", got)
	}
	if got := rt.prober.Mode(); got != "none" {
		t.Errorf("probe mode = %q, want none", got)
	}
	if got := rt.httpSrv.TunnelIdle(); got != 45*time.Second {
		t.Errorf("http tunnel idle = %s, want 45s", got)
	}
	if got := rt.socks5Srv.TunnelIdle(); got != 45*time.Second {
		t.Errorf("socks5 tunnel idle = %s, want 45s", got)
	}
}

// TestPushSettingsReportsRestartOnlyWhenNeeded: the list must contain exactly
// the fields that cannot change without rebinding or re-opening something.
func TestPushSettingsReportsRestartOnlyWhenNeeded(t *testing.T) {
	rt := newTestRuntime(t)

	cases := []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		// These must differ from the fixture's addresses in newTestRuntime,
		// otherwise the mutation changes nothing and the case cannot fail.
		{"http listen", func(c *config.Config) { c.Server.HTTP.Listen = "127.0.0.1:18801" }, "server.http.listen"},
		{"socks listen", func(c *config.Config) { c.Server.Socks5.Listen = "127.0.0.1:18802" }, "server.socks5.listen"},
		{"admin listen", func(c *config.Config) { c.Server.Admin.Listen = "127.0.0.1:18803" }, "server.admin.listen"},
		{"logging", func(c *config.Config) { c.Logging.MaxFiles = 9 }, "logging"},
		{"http enabled", func(c *config.Config) { c.Server.HTTP.Enabled = !c.Server.HTTP.Enabled }, "server.http.enabled"},
		{"probe concurrency", func(c *config.Config) { c.Probe.Concurrency = 3 }, "probe.concurrency"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := rt.Config().CloneForPatch()
			tc.mutate(cfg)
			got := rt.pushSettings(rt.Config(), cfg)
			if !hasField(got, tc.want) {
				t.Errorf("need_restart = %v, want it to contain %q", got, tc.want)
			}
			// Restore so the next case starts from the same baseline.
			rt.pushSettings(cfg, rt.Config())
		})
	}
}

// TestSourcesAreHotSwappable replaces the old "sources need a restart" rule.
//
// Sources used to be reported as restart-only because pool.sources was assigned
// once in New and never again. That made a corrected URL a two-step operation with
// a process restart in the middle; making the slice swappable is what turned the
// panel's source editor from a half-feature into a real one.
func TestSourcesAreHotSwappable(t *testing.T) {
	rt := newTestRuntime(t)

	on := true
	cfg := rt.Config().CloneForPatch()
	cfg.Sources = append(cfg.Sources, config.Source{
		Name: "extra", Type: "generic", URL: "http://127.0.0.1:1/x?num={num}",
		Scheme: "http", Enabled: &on, Parse: config.Parse{Kind: "lines"},
	})

	needRestart := rt.pushSettings(rt.Config(), cfg)
	for _, f := range needRestart {
		if strings.HasPrefix(f, "sources") {
			t.Fatalf("a source change was reported as restart-only: %v", needRestart)
		}
	}

	got := rt.pool.Sources()
	if len(got) != 2 {
		t.Fatalf("pool has %d sources after the swap, want 2", len(got))
	}
	var sawExtra bool
	for _, src := range got {
		if src.Name() == "extra" {
			sawExtra = true
		}
	}
	if !sawExtra {
		t.Error("the new source did not reach the pool")
	}
}

// TestBrokenSourceChangeIsRejectedAndReported: a source edit that cannot compile
// must keep the old list and say so, rather than replacing a working pool with
// nothing. This is the failure mode the panel has to distinguish from success.
func TestBrokenSourceChangeIsRejectedAndReported(t *testing.T) {
	rt := newTestRuntime(t)
	before := len(rt.pool.Sources())

	on := true
	cfg := rt.Config().CloneForPatch()
	// An invalid regular expression: source.Compile rejects the whole list, which is
	// exactly the case where a naive implementation would install an empty source
	// set and silently stop refilling. A malformed URL would not do -- the generic
	// source builds requests lazily, so it compiles and fails at fetch time instead.
	cfg.Sources = []config.Source{{
		Name: "bad", Type: "generic", URL: "http://127.0.0.1:1/x?num={num}",
		Enabled: &on, Scheme: "http",
		Parse: config.Parse{Kind: "regex", Regex: "([unclosed"},
	}}

	needRestart := rt.pushSettings(rt.Config(), cfg)
	var reported bool
	for _, f := range needRestart {
		if strings.HasPrefix(f, "sources") {
			reported = true
		}
	}
	if !reported {
		t.Error("a source that failed to compile was not reported; the panel would claim success")
	}
	if got := len(rt.pool.Sources()); got != before {
		t.Errorf("pool sources changed from %d to %d despite the compile failure", before, got)
	}
}

func hasField(hay []string, needle string) bool {
	for _, s := range hay {
		if s == needle {
			return true
		}
	}
	return false
}

func newTestRuntime(t *testing.T) *appRuntime {
	t.Helper()
	dir := t.TempDir()

	on := true
	cfg := config.Default()
	cfg.Sources = []config.Source{{
		Name: "s", Type: "generic", URL: "http://127.0.0.1:1/f?num={num}",
		Scheme: "http", Enabled: &on,
	}}
	// Fixed, non-zero ports. Port 0 means "let the kernel pick", which is valid for
	// a throwaway net.Listener but not for a configured entry point: the address
	// written to the data store would name a port nothing listens on, and the operator
	// could never connect. Validate rejects it, so the fixture uses real ports.
	//
	// Nothing here binds them -- these tests exercise settings plumbing, not
	// sockets -- so an unused high range is enough.
	cfg.Server.HTTP.Listen = "127.0.0.1:18899"
	cfg.Server.Socks5.Listen = "127.0.0.1:18898"
	cfg.Server.Admin.Listen = "127.0.0.1:19000"
	cfg.Normalize()
	st, err := store.Open(filepath.Join(dir, "ipproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.SaveSettings(cfg); err != nil {
		t.Fatalf("save: %v", err)
	}

	lg := applog.New(applog.Options{Level: "error", Dir: dir, RingLines: 32})
	t.Cleanup(func() { _ = lg.Close() })

	srcs, err := source.Compile(cfg.Sources)
	if err != nil {
		t.Fatalf("compile sources: %v", err)
	}
	pl := pool.New(cfg.Pool, cfg.Cost, srcs, lg.Logger)
	t.Cleanup(pl.Stop)

	rt := &appRuntime{
		dataDir: dir,
		st:      st,
		log:     lg,
		pool:    pl,
		dialer:  dialer.New(cfg.Dial, pl, lg.Logger),
		prober:  probe.New(probe.Mode(cfg.Probe.Mode), cfg.Probe.Timeout.Duration, cfg.Probe.Concurrency),
		cfg:     cfg,
		// Must be set: pushSettings compares restart-sensitive fields against this,
		// so a nil bootCfg panics on the first save. Seeded from the same config the
		// components were built with, which is what "boot" means.
		bootCfg: cfg.CloneForPatch(),
	}
	// checkWake must be non-nil: a send on a nil channel is never ready, so pushSettings
	// would silently fall through its default branch and no test could tell whether the
	// scheduler was ever woken.
	rt.checkWake = make(chan struct{}, 1)

	rt.httpSrv = entry.NewHTTPServer(cfg.Server, rt.dialer, pl, cfg.Pool, lg.Logger)
	rt.socks5Srv = entry.NewSocks5Server(cfg.Server, rt.dialer, pl, cfg.Pool, lg.Logger)
	return rt
}
