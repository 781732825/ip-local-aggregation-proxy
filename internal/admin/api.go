package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/hijack"
	"ipproxy/internal/probe"
	"ipproxy/internal/stat"
	"ipproxy/internal/store"
	"ipproxy/internal/webui"
)

// Deps are the extra collaborators the expanded panel needs. They are attached
// after construction so the original constructor signature stays stable for
// tests that only exercise the proxy-facing handlers.
type Deps struct {
	// Cfg returns the live configuration.
	Cfg func() *config.Config
	// Hijack is the transparent-traffic manager.
	Hijack *hijack.Manager
	// Probe runs upstream pre-checks.
	Probe *probe.Prober
	// Stats is the time-series store.
	Stats *stat.Store
	// Apply hot-applies a validated config and returns settings that need a
	// restart.
	Apply func(*config.Config) []string
	// NextCheckAt reports when the detection scheduler will next run, or the zero
	// time when nothing is scheduled.
	//
	// A getter rather than a field on the snapshot because the schedule lives in the
	// runtime's timer, not in the pool: the interval is derived (floor, jitter) and is
	// rescheduled by settings saves, so the only truthful answer comes from the
	// scheduler itself.
	NextCheckAt func() time.Time
}

// Attach wires the extra dependencies and registers their routes.
func (s *Server) Attach(d Deps) {
	s.mu.Lock()
	s.deps = &d
	s.mu.Unlock()
}

// webuiHandler is the console shell, built once.
//
// Kept as a package-level value because guard needs it to serve index.html for an
// unauthenticated deep link, and rebuilding the file server per request would redo
// the fs.Sub on every page load.
var webuiHandler http.Handler = webui.Handler()

// routes registers every handler. Called once from Serve.
func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()

	// Auth endpoints first: they must be reachable without a session, and Go's
	// mux matches the longest pattern so a guarded "/" cannot shadow them.
	mux.HandleFunc("/api/auth/state", s.handleAuthState)
	mux.HandleFunc("/api/auth/login", s.handleLogin)
	mux.HandleFunc("/api/auth/logout", s.handleLogout)
	mux.HandleFunc("/api/auth/password", s.guard(s.handleSetPassword))

	// The console owns "/", so it is registered last and API routes win by Go's
	// longest-prefix rule.
	//
	// There is no fallback branch. There used to be one -- a 193-line single-file panel
	// served when webui.Built() was false -- and it was unreachable by construction:
	// webui embeds with `//go:embed all:dist`, so a missing dist is a BUILD error, not a
	// runtime false. Deleting dist and rebuilding proves it. The fallback's only other
	// consumer was /api/logs/stream, which SSE-fed that page.
	mux.HandleFunc("/", s.guard(func(w http.ResponseWriter, r *http.Request) {
		webuiHandler.ServeHTTP(w, r)
	}))
	mux.HandleFunc("/api/stats", s.guard(s.handleStats))
	mux.HandleFunc("/api/pool", s.guard(s.handlePool))
	mux.HandleFunc("/api/logs", s.guard(s.handleLogs))
	mux.HandleFunc("/api/actions/rotate", s.guard(s.handleRotate))
	mux.HandleFunc("/api/actions/refill", s.guard(s.handleRefill))
	mux.HandleFunc("/api/actions/test", s.guard(s.handleTest))
	mux.HandleFunc("/api/actions/selftest", s.guard(s.handleSelfTest))
	// Config export is a file download (Content-Disposition), so it stays on HTTP like
	// fixed/export. Import is a mutation and is also available over the socket.
	mux.HandleFunc("/api/config/export", s.guard(s.handleConfigExport))
	mux.HandleFunc("/api/config/import", s.guard(s.handleConfigImport))
	mux.HandleFunc("/api/actions/reload", s.guard(s.handleReload))

	// Expanded API.
	mux.HandleFunc("/api/overview", s.guard(s.handleOverview))
	mux.HandleFunc("/api/series", s.guard(s.handleSeries))
	mux.HandleFunc("/api/processes", s.guard(s.handleProcesses))
	mux.HandleFunc("/api/settings", s.guard(s.handleSettings))
	mux.HandleFunc("/api/generation", s.guard(s.handleGeneration))
	mux.HandleFunc("/api/driver/status", s.guard(s.handleDriverStatus))
	mux.HandleFunc("/api/driver/start", s.guard(s.handleDriverStart))
	mux.HandleFunc("/api/driver/stop", s.guard(s.handleDriverStop))
	mux.HandleFunc("/api/driver/install", s.guard(s.handleDriverInstall))
	mux.HandleFunc("/api/probe", s.guard(s.handleProbe))

	// Database-backed console surface.
	mux.HandleFunc("/api/processes/list", s.guard(s.handleProcessList))
	mux.HandleFunc("/api/hijack/rules", s.guard(s.handleRules))
	mux.HandleFunc("/api/hijack/rules/pid", s.guard(s.handleRules))
	mux.HandleFunc("/api/pool/mode", s.guard(s.handlePoolMode))
	mux.HandleFunc("/api/fixed/proxies", s.guard(s.handleFixedProxies))
	mux.HandleFunc("/api/fixed/import", s.guard(s.handleFixedImport))
	mux.HandleFunc("/api/fixed/export", s.guard(s.handleFixedExport))
	mux.HandleFunc("/api/fixed/check", s.guard(s.handleFixedCheck))
	mux.HandleFunc("/api/fixed/action", s.guard(s.handleFixedAction))
	mux.HandleFunc("/api/fixed/check/cancel", s.guard(s.handleCheckCancel))
	mux.HandleFunc("/api/fixed/check/one", s.guard(s.handleFixedCheckOne))
	mux.HandleFunc("/api/fixed/fetch", s.guard(s.handleFixedFetch))

	// Extraction sources: replaced as a whole list, and testable before saving.
	mux.HandleFunc("/api/sources", s.guard(s.handleSources))
	mux.HandleFunc("/api/sources/test", s.guard(s.handleSourceTest))

	// The console's real-time transport. Registered with the other guarded routes so the
	// session cookie is checked before the upgrade: a WebSocket handshake carries cookies,
	// and authenticating after the upgrade would mean the connection exists before anything
	// has been verified.
	mux.HandleFunc("/api/ws", s.guard(s.handleWS))

	// /healthz stays public on purpose: it returns a constant string, holds no state,
	// and liveness probes (and reverse proxies) are expected to reach it without
	// credentials. It also cannot be used to distinguish a running instance from a
	// broken one in any way that helps an attacker.
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "ok")
	})

	// /metrics is NOT public. It was, and it was the only data endpoint that skipped
	// auth: with the panel password set, /api/overview answered 401 while /metrics
	// answered 200 to the same unauthenticated request. The payload is aggregate
	// counters, not proxy credentials, but "the console is password-protected" is a
	// promise, and a service advertising metrics nobody can authenticate to breaks it.
	//
	// Opt-in, and gated by a token separate from the panel password: a scrape config
	// lives in a file on the monitoring host, and a leaked one must not hand over the
	// console.
	mux.HandleFunc("/metrics", s.handleMetricsGuarded)
	return mux
}

// handleOverview is the dashboard's single call: pool snapshot, generation
// state, totals, driver status and a short series all at once, so the page does
// not need five round trips on first paint.
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	// One builder, shared with the WebSocket push. The panel renders whichever arrived
	// last, so two builders drifting apart is how a page shows two different numbers for
	// the same second. The old version also called s.p.Snapshot() three times per request
	// -- three full copies of every entry and lease, per tab, per poll.
	writeJSON(w, s.overviewPayload())
}

func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request) {
	d := s.dependencies()
	if d == nil || d.Stats == nil {
		writeJSON(w, map[string]any{"series": []stat.Bucket{}})
		return
	}
	minutes := 60
	if v := r.URL.Query().Get("minutes"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			minutes = n
		}
	}
	writeJSON(w, map[string]any{
		"series": d.Stats.Series(minutes),
		"totals": d.Stats.Totals(),
	})
}

func (s *Server) handleProcesses(w http.ResponseWriter, r *http.Request) {
	d := s.dependencies()
	out := map[string]any{"hijacked": []hijack.ProcessStat{}}
	if d != nil {
		if d.Stats != nil {
			out["stats"] = d.Stats.Processes()
		}
		if d.Hijack != nil {
			out["hijacked"] = d.Hijack.Processes()
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleGeneration(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.p.Generation())
}

// settingsView is the redacted configuration shape the panel edits.
type settingsView struct {
	Server      settingsServer      `json:"server"`
	Pool        settingsPool        `json:"pool"`
	Dial        settingsDial        `json:"dial"`
	Transparent settingsTransparent `json:"transparent"`
	Refresh     settingsRefresh     `json:"refresh"`
	Probe       settingsProbe       `json:"probe"`
	Stats       settingsStats       `json:"stats"`
	Logging     settingsLogging     `json:"logging"`
	PoolMode    string              `json:"pool_mode"`
	Fixed       settingsFixed       `json:"fixed"`
	Check       settingsCheck       `json:"check"`
	// Sources is optional on input (nil = leave alone) and always present on
	// output.
	Sources *settingsSources `json:"sources,omitempty"`
}

// settingsFixed is the fixed pool's failure policy.
type settingsFixed struct {
	// RemovalMode decides what happens when a proxy crosses the failure
	// threshold. An empty value means "keep the stored one".
	RemovalMode string `json:"removal_mode"`
	// RecycleRetentionSecs is how long a removed proxy stays recoverable. Zero is
	// a meaningful value (never purge), so it is a pointer: omitting the field must
	// not be read as "purge immediately".
	RecycleRetentionSecs *int64 `json:"recycle_retention_secs"`
	// FetchURL is where the fixed-pool pull reads from. Empty clears it.
	//
	// A plain string rather than a pointer: clearing the URL is a legitimate edit
	// ("stop offering the pull button"), and "" already expresses that, while an
	// omitted field also decodes as "" -- so an unrelated patch that does not mention
	// fixed would silently clear it. Callers that do not own this field must therefore
	// not send it; the panel sends only what it rendered, same as every other field
	// here.
	FetchURL *string `json:"fetch_url"`
}

// settingsCheck is the detection scheduler.
type settingsCheck struct {
	Enabled       *bool  `json:"enabled"`
	Depth         string `json:"depth"`
	IntervalSecs  *int64 `json:"interval_secs"`
	Concurrency   *int   `json:"concurrency"`
	TimeoutMS     *int64 `json:"timeout_ms"`
	FailThreshold *int   `json:"fail_threshold"`
	Canary        string `json:"canary"`
	RetestValid   *bool  `json:"retest_valid"`
	// CanaryProbe gates the pre-pass reachability test. Pointer so an unrelated patch
	// leaves it alone.
	CanaryProbe *bool `json:"canary_probe"`
	// MinIntervalSecs is the floor applied to IntervalSecs. Editable because a hidden
	// floor made a short interval silently ineffective.
	MinIntervalSecs *int64 `json:"min_interval_secs"`
	// CooldownSecs is how long a proxy the checker retired waits before the scheduled
	// pass probes it again.
	//
	// It was in the config all along and read by nothing: a retired proxy waited for a
	// human. Now that automatic retirement is reversible, this is the knob that says
	// how long "reversible" takes.
	CooldownSecs *int64 `json:"cooldown_secs"`
}

// settingsLogging is the part of logging.* the panel may edit.
//
// The section did not exist, so a PUT carrying {"logging":{"level":"debug"}} was
// accepted by the JSON decoder, dropped on the floor, and answered with
// "全部设置已生效" -- the exact silent-failure class this round is meant to remove.
type settingsLogging struct {
	// Level is a plain string: an omitted field decodes as "" and is skipped, so
	// a patch that does not mention logging leaves the level alone.
	Level string `json:"level"`
	// RingLines and the rotation bounds are here only so the panel can *report*
	// them. They are never hot: the ring is allocated once and the writer binds
	// its file, so a change has to be listed in need_restart rather than applied.
	RingLines *int `json:"ring_lines"`
	MaxSizeMB *int `json:"max_size_mb"`
	MaxFiles  *int `json:"max_files"`
}

type settingsServer struct {
	HTTP   listenerView  `json:"http"`
	Socks5 listenerView  `json:"socks5"`
	Admin  settingsAdmin `json:"admin"`
	Auth   settingsAuth  `json:"auth"`
}

type listenerView struct {
	// Enabled is a pointer so an omitted field keeps its current value. A plain
	// bool meant any partial patch that did not mention an entry would silently
	// switch it off -- the same failure the transparent flags already guard.
	Enabled *bool  `json:"enabled"`
	Listen  string `json:"listen"`
	// MaxConns caps simultaneous client connections. Pointer for the same reason as
	// Enabled: a patch that does not mention it must leave it alone.
	MaxConns *int `json:"max_conns"`
}

// settingsAdmin is the admin listener plus the console-only knobs that share its section.
//
// MaxWSConns is NOT on listenerView: that struct is reused for http and socks5, where the
// field would be declared, echoed, and then silently ignored by the merge -- exactly the
// "accepted but does nothing" shape the exhaustive merge test exists to catch. It caught
// this one on the first run.
type settingsAdmin struct {
	Enabled    *bool  `json:"enabled"`
	Listen     string `json:"listen"`
	MaxWSConns *int   `json:"max_ws_conns"`
	// MetricsEnabled and MetricsToken gate /metrics, which previously answered 200 to
	// unauthenticated callers while the rest of the API answered 401. Off by default;
	// the token is separate from the panel password because a scrape config lives on
	// another host.
	MetricsEnabled *bool  `json:"metrics_enabled"`
	MetricsToken   string `json:"metrics_token"`
}

// settingsAuth mirrors server.auth. Password is write-only: the panel needs to be
// able to set one, but it must never be echoed back, so the view carries
// HasPassword instead.
type settingsAuth struct {
	Enabled  *bool  `json:"enabled"`
	Username string `json:"username"`
	// Password is write-only: sent by the panel, never returned.
	Password string `json:"password,omitempty"`
	// HasPassword is derived on read so the UI can show "已设置" without the value.
	HasPassword bool `json:"has_password"`
}

// settingsPool is all pointers: see settingsView's comment on tri-state fields.
// rotate_before_expiry_ms and max_connection_lifetime_secs document 0 as "关闭",
// and the panel exposes a :min="0" control for both, so a plain int could never
// express the value the UI is able to submit.
type settingsPool struct {
	Rotation string `json:"rotation"`
	// MaxEntries caps how many dynamic entries the pool holds. Refill.Batch is what the
	// program asks a source for; this is what it accepts back.
	MaxEntries            *int   `json:"max_entries"`
	RotateBeforeExpiryMS  *int64 `json:"rotate_before_expiry_ms"`
	MaxConnectionLifetime *int64 `json:"max_connection_lifetime_secs"`
	TunnelIdleSecs        *int64 `json:"tunnel_idle_secs"`
	// The health block was never exposed, so the two thresholds that decide when a
	// proxy is retired could only be changed by editing the database by hand. They are
	// the levers an operator reaches for first when the pool is "too aggressive" or
	// "not retiring anything", and the two kinds of proxy need different values.
	MaxFails          *int   `json:"max_fails"`
	FailCooldownSecs  *int64 `json:"fail_cooldown_secs"`
	FixedMaxFails     *int   `json:"fixed_max_fails"`
	FixedFailCooldown *int64 `json:"fixed_fail_cooldown_secs"`

	// Lease caps. Unlike every other numeric field here, 0 is a legal and meaningful
	// value: it means "no cap". The panel could already DISPLAY them (they are in
	// pool.SnapshotCfg) but not change them, so the only way to set a spend ceiling
	// was to edit the database by hand -- for the one setting whose entire purpose is
	// to bound spending.
	//
	// They are therefore excluded from validateRanges' "must be positive" rule and
	// checked separately for negatives only.
	MaxLeasesPerHour *int `json:"max_leases_per_hour"`
	MaxLeasesPerDay  *int `json:"max_leases_per_day"`

	// The two remaining tunnel watchdogs, and the HTTPS routing preference.
	//
	// All three were documented in the README as "立即生效，三个入口都覆盖" and were
	// genuinely hot-reloadable in the code -- but the panel had no input for any of
	// them, so the only way to change them was to edit the database by hand. A field the
	// server accepts and the UI cannot render is a half-feature; the failure it produces
	// is "the documentation describes a knob I cannot turn".
	TunnelFirstByteSecs *int64 `json:"tunnel_first_byte_secs"`
	TunnelStallSecs     *int64 `json:"tunnel_stall_secs"`
	PreferSocks5HTTPS   *bool  `json:"prefer_socks5_for_https"`
}

type settingsDial struct {
	TotalTimeoutMS   *int64 `json:"total_timeout_ms"`
	TCPTimeoutMS     *int64 `json:"tcp_timeout_ms"`
	AttemptTimeoutMS *int64 `json:"attempt_timeout_ms"`
	HedgeDelayMS     *int64 `json:"hedge_delay_ms"`
	MaxAttempts      *int   `json:"max_attempts"`
	// Fallback is fail | direct.
	//
	// The single most consequential field on this page: "direct" makes the gateway fall
	// back to the real IP when the pool is empty, which is a deliberate trade of
	// anonymity for liveness. It could only be changed by editing the database, so an
	// operator reading the README's "会暴露真实 IP" note had no way to check which value
	// was in force -- the panel did not show it either.
	Fallback string `json:"fallback"`
	// Strategy is hedge | sequential. See config.Dial.Strategy.
	Strategy string `json:"strategy"`
}

type settingsTransparent struct {
	// Enabled and SniSniff are pointers so an omitted field keeps its current
	// value. With a plain bool, any partial patch that did not mention them
	// would silently turn the driver off.
	Enabled *bool  `json:"enabled"`
	Listen  string `json:"listen"`
	Driver  string `json:"driver"`
	// IncludeNames is a pointer for the same reason as the flags: a patch that
	// does not mention the list must leave it untouched. Assigning an omitted
	// []string straight across would clear it, which silently disables hijacking
	// while the driver still reports "running".
	//
	// It is named include_names rather than process_whitelist because the rule set
	// is now one table with two actions; calling one side "the whitelist" was how
	// its counterpart came to be ignored.
	IncludeNames *[]string `json:"include_names"`
	// The exclusion lists are pointers as well: clearing an exclusion list is a
	// legitimate edit, and a nil-vs-empty slice cannot express it.
	ExcludeNames   *[]string `json:"exclude_names"`
	ExcludeTargets *[]string `json:"exclude_targets"`
	ExcludePorts   *[]int    `json:"exclude_ports"`
	SniSniff       *bool     `json:"sni_sniff"`
	MaxConnections *int      `json:"max_connections"`
}

type settingsRefresh struct {
	Mode              string `json:"mode"`
	GenerationTTLSecs *int64 `json:"generation_ttl_secs"`
	PrefetchLeadSecs  *int64 `json:"prefetch_lead_secs"`
	StrictWaitSecs    *int64 `json:"strict_wait_secs"`
}

type settingsProbe struct {
	Mode        string `json:"mode"`
	TimeoutMS   *int64 `json:"timeout_ms"`
	Concurrency *int   `json:"concurrency"`
}

type settingsStats struct {
	// Persist is a pointer for the same reason as the transparent flags: an
	// omitted field must not overwrite the stored value with false.
	Persist       *bool `json:"persist"`
	RetainMinutes *int  `json:"retain_minutes"`
}

func viewOf(cfg *config.Config) settingsView {
	var v settingsView
	httpOn, socksOn, adminOn := cfg.Server.HTTP.Enabled, cfg.Server.Socks5.Enabled, cfg.Server.Admin.Enabled
	httpMax, socksMax := cfg.Server.HTTP.MaxConns, cfg.Server.Socks5.MaxConns
	v.Server.HTTP = listenerView{Enabled: &httpOn, Listen: cfg.Server.HTTP.Listen, MaxConns: &httpMax}
	v.Server.Socks5 = listenerView{Enabled: &socksOn, Listen: cfg.Server.Socks5.Listen, MaxConns: &socksMax}
	mwc := cfg.Server.Admin.MaxWSConns
	me := cfg.Server.Admin.MetricsEnabled
	v.Server.Admin = settingsAdmin{Enabled: &adminOn, Listen: cfg.Server.Admin.Listen,
		MaxWSConns: &mwc, MetricsEnabled: &me, MetricsToken: cfg.Server.Admin.MetricsToken}
	authOn := cfg.Server.Auth.Enabled
	v.Server.Auth.Enabled = &authOn
	v.Server.Auth.Username = cfg.Server.Auth.Username
	// The password is deliberately never echoed; only whether one is set.
	v.Server.Auth.HasPassword = cfg.Server.Auth.Password != ""

	v.Pool.Rotation = cfg.Pool.Rotation
	rbe := cfg.Pool.RotateBeforeExpiry.Duration.Milliseconds()
	mcl := int64(cfg.Pool.MaxConnectionLifetime.Duration.Seconds())
	ti := int64(cfg.Pool.TunnelIdle.Duration.Seconds())
	meMax := cfg.Pool.MaxEntries
	v.Pool.MaxEntries = &meMax

	v.Pool.RotateBeforeExpiryMS = &rbe
	v.Pool.MaxConnectionLifetime = &mcl
	v.Pool.TunnelIdleSecs = &ti
	hMaxFails := cfg.Pool.Health.MaxFails
	fc := int64(cfg.Pool.Health.FailCooldown.Duration.Seconds())
	fmf, ffc := cfg.Pool.Health.FixedMaxFails, int64(cfg.Pool.Health.FixedFailCooldown.Duration.Seconds())
	v.Pool.MaxFails = &hMaxFails
	v.Pool.FailCooldownSecs = &fc
	v.Pool.FixedMaxFails = &fmf
	v.Pool.FixedFailCooldown = &ffc
	mlh, mld := cfg.Cost.MaxLeasesPerHour, cfg.Cost.MaxLeasesPerDay
	v.Pool.MaxLeasesPerHour = &mlh
	v.Pool.MaxLeasesPerDay = &mld
	tfb := int64(cfg.Pool.TunnelFirstByte.Duration.Seconds())
	ts := int64(cfg.Pool.TunnelStall.Duration.Seconds())
	ps5 := cfg.Pool.PreferSocks5ForHTTPS
	v.Pool.TunnelFirstByteSecs = &tfb
	v.Pool.TunnelStallSecs = &ts
	v.Pool.PreferSocks5HTTPS = &ps5

	tt := cfg.Dial.TotalTimeout.Duration.Milliseconds()
	tcp := cfg.Dial.TCPTimeout.Duration.Milliseconds()
	att := cfg.Dial.AttemptTimeout.Duration.Milliseconds()
	hed := cfg.Dial.HedgeDelay.Duration.Milliseconds()
	ma := cfg.Dial.MaxAttempts
	v.Dial.TotalTimeoutMS = &tt
	v.Dial.TCPTimeoutMS = &tcp
	v.Dial.AttemptTimeoutMS = &att
	v.Dial.HedgeDelayMS = &hed
	v.Dial.MaxAttempts = &ma
	v.Dial.Fallback = cfg.Dial.Fallback
	// Normalled rather than echoed raw: an older database has no strategy key, and the
	// panel showing "" would render an empty select.
	v.Dial.Strategy = cfg.Dial.Strategy
	if v.Dial.Strategy == "" {
		v.Dial.Strategy = config.StrategyHedge
	}

	enabled := cfg.Transparent.Enabled
	sniSniff := cfg.Transparent.SniSniff
	v.Transparent.Enabled = &enabled
	v.Transparent.Listen = cfg.Transparent.Listen
	v.Transparent.Driver = cfg.Transparent.Driver
	wl := cfg.Transparent.IncludeNames
	if wl == nil {
		wl = []string{}
	}
	v.Transparent.IncludeNames = &wl
	ep := cfg.Transparent.ExcludeNames
	if ep == nil {
		ep = []string{}
	}
	et := cfg.Transparent.ExcludeTargets
	if et == nil {
		et = []string{}
	}
	epp := cfg.Transparent.ExcludePorts
	if epp == nil {
		epp = []int{}
	}
	v.Transparent.ExcludeNames = &ep
	v.Transparent.ExcludeTargets = &et
	v.Transparent.ExcludePorts = &epp
	v.Transparent.SniSniff = &sniSniff
	mc := cfg.Transparent.MaxConnections
	v.Transparent.MaxConnections = &mc

	v.Refresh.Mode = cfg.Refresh.Mode
	gttl := int64(cfg.Refresh.GenerationTTL.Duration.Seconds())
	pled := int64(cfg.Refresh.PrefetchLead.Duration.Seconds())
	swt := int64(cfg.Refresh.StrictWaitTimeout.Duration.Seconds())
	v.Refresh.GenerationTTLSecs = &gttl
	v.Refresh.PrefetchLeadSecs = &pled
	v.Refresh.StrictWaitSecs = &swt

	v.Probe.Mode = cfg.Probe.Mode
	ptms := cfg.Probe.Timeout.Duration.Milliseconds()
	pc := cfg.Probe.Concurrency
	v.Probe.TimeoutMS = &ptms
	v.Probe.Concurrency = &pc

	persist := cfg.Stats.Persist
	v.Stats.Persist = &persist
	rm := cfg.Stats.RetainMinutes
	v.Stats.RetainMinutes = &rm
	rl := cfg.Logging.RingLines
	msm := cfg.Logging.MaxSizeMB
	mf := cfg.Logging.MaxFiles
	v.Logging.Level = cfg.Logging.Level
	v.Logging.RingLines = &rl
	v.Logging.MaxSizeMB = &msm
	v.Logging.MaxFiles = &mf

	v.PoolMode = cfg.PoolMode
	v.Fixed.RemovalMode = cfg.Fixed.RemovalMode
	fetchURL := cfg.Fixed.FetchURL
	v.Fixed.FetchURL = &fetchURL
	rr := int64(cfg.Fixed.RecycleRetention.Duration.Seconds())
	v.Fixed.RecycleRetentionSecs = &rr

	ce := cfg.Check.Enabled
	ci := int64(cfg.Check.Interval.Duration.Seconds())
	cc := cfg.Check.Concurrency
	ct := cfg.Check.Timeout.Duration.Milliseconds()
	cft := cfg.Check.FailThreshold
	crv := cfg.Check.RetestValid
	v.Check.Enabled = &ce
	v.Check.Depth = cfg.Check.Depth
	v.Check.IntervalSecs = &ci
	v.Check.Concurrency = &cc
	v.Check.TimeoutMS = &ct
	v.Check.FailThreshold = &cft
	v.Check.Canary = cfg.Check.Canary
	v.Check.RetestValid = &crv
	ccp := cfg.Check.CanaryProbe
	cmi := int64(cfg.Check.MinInterval.Duration.Seconds())
	ccs := int64(cfg.Check.Cooldown.Duration.Seconds())
	v.Check.CanaryProbe = &ccp
	v.Check.MinIntervalSecs = &cmi
	v.Check.CooldownSecs = &ccs
	return v
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	d := s.dependencies()
	if d == nil || d.Cfg == nil {
		http.Error(w, "设置接口未就绪", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, viewOf(d.Cfg()))
	case http.MethodPut, http.MethodPost:
		s.applySettings(w, r, *d)
	default:
		http.Error(w, "需要 GET/PUT", http.StatusMethodNotAllowed)
	}
}

// settingsError reports one field-level validation failure so the form can
// highlight the offending input instead of showing a wall of text.
type settingsError struct {
	Field string `json:"field"`
	Msg   string `json:"msg"`
}

func (s *Server) applySettings(w http.ResponseWriter, r *http.Request, d Deps) {
	var patch settingsView
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "读取请求体失败", http.StatusBadRequest)
		return
	}
	// DisallowUnknownFields is what makes a misspelled field name an error
	// instead of a no-op.
	//
	// The decoder silently ignores keys the struct does not have, so
	// PUT {"pool":{"tunnel_idle":45}} -- the config-file spelling, not the wire
	// spelling tunnel_idle_secs -- returned 200 with "全部设置已生效" and changed
	// nothing. That is the same silent-failure shape the rest of this round
	// removes, and it is reachable by anyone reading the README or the config
	// file and guessing the field name. Rejecting the unknown key names it.
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&patch); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok":     false,
			"errors": []settingsError{{Field: "", Msg: "请求无效: " + err.Error()}},
		})
		return
	}
	s.applySettingsView(w, d, &patch)
}

// applySettingsView is applySettings without the HTTP decoding.
//
// Extracted so an internal caller (the fixed-pool pull saving its URL) goes through
// exactly the same merge → ValidateRawInput → Validate → Apply pipeline as the panel.
// Writing the settings row directly from that caller would skip validation and the
// need_restart accounting, and the two paths would then disagree about what is in
// effect -- the class of bug where the panel says one thing and the runtime does
// another.
func (s *Server) applySettingsView(w http.ResponseWriter, d Deps, patch *settingsView) {
	// Start from the live config so a partial patch leaves everything else
	// untouched, then validate the merged result.
	cur := d.Cfg().CloneForPatch()
	mergeSettings(cur, patch)

	// Reject bad enum values before Normalize, which would otherwise replace
	// them with defaults and make the request look successful.
	if err := cur.ValidateRawInput(); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok":     false,
			"errors": []settingsError{{Field: "", Msg: err.Error()}},
		})
		return
	}

	// Refresh the derived password flag before validating. Admin.HasPassword is
	// not stored anywhere; without this the flag is false and Validate refuses a
	// perfectly valid "bind the panel to the LAN, a password is set" change.
	// A read failure is reported rather than guessed: assuming "no password"
	// rejects a good change, assuming "has password" would let a passwordless
	// panel onto the network.
	if err := prepareForValidation(s.store(), cur); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{
			"ok":     false,
			"errors": []settingsError{{Field: "server.admin", Msg: "读取面板密码状态失败: " + err.Error()}},
		})
		return
	}
	if err := cur.Validate(); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok":     false,
			"errors": []settingsError{{Field: "", Msg: err.Error()}},
		})
		return
	}

	// Keep the two rule stores in step.
	//
	// Name rules live in two places: transparent.include_names/exclude_names inside the
	// settings row (which is what the driver is built from) and the hijack_rule table
	// (which is what GET /api/rules lists). Saving settings through this endpoint used
	// to write only the first, so the rules page kept showing the old list while the
	// driver enforced the new one -- and the next edit made from the rules page would
	// push the stale DB contents back over the config. Whichever view the operator
	// opened, it disagreed with the traffic.
	if st := s.store(); st != nil {
		rules := make([]store.Rule, 0, len(cur.Transparent.IncludeNames)+len(cur.Transparent.ExcludeNames))
		for _, n := range cur.Transparent.IncludeNames {
			rules = append(rules, store.Rule{Kind: store.RuleByName, Pattern: n, Action: store.ActionInclude})
		}
		for _, n := range cur.Transparent.ExcludeNames {
			rules = append(rules, store.Rule{Kind: store.RuleByName, Pattern: n, Action: store.ActionExclude})
		}
		if err := st.ReplaceNameRules(rules); err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{
				"ok":     false,
				"errors": []settingsError{{Field: "transparent", Msg: "写入劫持规则失败: " + err.Error()}},
			})
			return
		}
	}

	var needRestart []string
	if d.Apply != nil {
		needRestart = d.Apply(cur)
	}
	writeJSON(w, map[string]any{
		"ok":           true,
		"applied":      viewOf(cur),
		"need_restart": needRestart,
		"note":         restartNote(needRestart),
	})
}

func restartNote(fields []string) string {
	if len(fields) == 0 {
		return "全部设置已生效"
	}
	return "以下设置需要重启进程才能生效: " + strings.Join(fields, ", ")
}

// mergeSettings copies a patch over base. Zero values are skipped so an omitted
// field keeps its current value and a form does not need to send everything.
func mergeSettings(base *config.Config, p *settingsView) {
	mergeServer(base, p)

	// Sources are replaced as a whole when supplied. A nil pointer means "this
	// patch does not touch sources", which is why the field is a pointer: a
	// non-pointer slice cannot tell "omitted" from "empty", and would blank the
	// list on any unrelated settings save.
	if p.Sources != nil {
		base.Sources = buildSources(*p.Sources)
	}

	// Every branch below is nil-guarded rather than "value > 0".
	//
	// The old sentinel treated zero as "field not supplied", but 0 is a documented
	// value for rotate_before_expiry, max_connection_lifetime and hedge_delay, and
	// the panel renders all three with :min="0". A user could type 0, receive
	// "全部设置已生效", and have the change dropped. A pointer distinguishes "not
	// sent" from "sent as zero"; nothing else can.
	if p.Refresh.Mode != "" {
		base.Refresh.Mode = p.Refresh.Mode
	}
	if p.Refresh.GenerationTTLSecs != nil {
		base.Refresh.GenerationTTL = config.Duration{Duration: time.Duration(*p.Refresh.GenerationTTLSecs) * time.Second}
	}
	if p.Refresh.PrefetchLeadSecs != nil {
		base.Refresh.PrefetchLead = config.Duration{Duration: time.Duration(*p.Refresh.PrefetchLeadSecs) * time.Second}
	}
	if p.Refresh.StrictWaitSecs != nil {
		base.Refresh.StrictWaitTimeout = config.Duration{Duration: time.Duration(*p.Refresh.StrictWaitSecs) * time.Second}
	}

	if p.Probe.Mode != "" {
		base.Probe.Mode = p.Probe.Mode
	}
	if p.Probe.TimeoutMS != nil {
		base.Probe.Timeout = config.Duration{Duration: time.Duration(*p.Probe.TimeoutMS) * time.Millisecond}
	}
	if p.Probe.Concurrency != nil {
		base.Probe.Concurrency = *p.Probe.Concurrency
	}

	if p.Transparent.Driver != "" {
		base.Transparent.Driver = p.Transparent.Driver
	}
	if p.Transparent.Listen != "" {
		base.Transparent.Listen = p.Transparent.Listen
	}
	if p.Transparent.IncludeNames != nil {
		base.Transparent.IncludeNames = *p.Transparent.IncludeNames
	}
	if p.Transparent.ExcludeNames != nil {
		base.Transparent.ExcludeNames = *p.Transparent.ExcludeNames
	}
	if p.Transparent.ExcludeTargets != nil {
		base.Transparent.ExcludeTargets = *p.Transparent.ExcludeTargets
	}
	if p.Transparent.ExcludePorts != nil {
		base.Transparent.ExcludePorts = *p.Transparent.ExcludePorts
	}
	if p.Transparent.MaxConnections != nil {
		base.Transparent.MaxConnections = *p.Transparent.MaxConnections
	}
	if p.Transparent.Enabled != nil {
		base.Transparent.Enabled = *p.Transparent.Enabled
	}
	if p.Transparent.SniSniff != nil {
		base.Transparent.SniSniff = *p.Transparent.SniSniff
	}

	if p.Pool.Rotation != "" {
		base.Pool.Rotation = p.Pool.Rotation
	}
	if p.Pool.MaxEntries != nil {
		base.Pool.MaxEntries = *p.Pool.MaxEntries
	}
	if p.Pool.RotateBeforeExpiryMS != nil {
		base.Pool.RotateBeforeExpiry = config.Duration{Duration: time.Duration(*p.Pool.RotateBeforeExpiryMS) * time.Millisecond}
	}
	if p.Pool.MaxConnectionLifetime != nil {
		base.Pool.MaxConnectionLifetime = config.Duration{Duration: time.Duration(*p.Pool.MaxConnectionLifetime) * time.Second}
	}
	if p.Pool.MaxFails != nil {
		base.Pool.Health.MaxFails = *p.Pool.MaxFails
	}
	if p.Pool.FailCooldownSecs != nil {
		base.Pool.Health.FailCooldown = config.Duration{Duration: time.Duration(*p.Pool.FailCooldownSecs) * time.Second}
	}
	if p.Pool.FixedMaxFails != nil {
		base.Pool.Health.FixedMaxFails = *p.Pool.FixedMaxFails
	}
	if p.Pool.FixedFailCooldown != nil {
		base.Pool.Health.FixedFailCooldown = config.Duration{Duration: time.Duration(*p.Pool.FixedFailCooldown) * time.Second}
	}
	if p.Pool.MaxLeasesPerHour != nil {
		base.Cost.MaxLeasesPerHour = *p.Pool.MaxLeasesPerHour
	}
	if p.Pool.MaxLeasesPerDay != nil {
		base.Cost.MaxLeasesPerDay = *p.Pool.MaxLeasesPerDay
	}
	if p.Pool.TunnelIdleSecs != nil {
		base.Pool.TunnelIdle = config.Duration{Duration: time.Duration(*p.Pool.TunnelIdleSecs) * time.Second}
	}
	if p.Pool.TunnelFirstByteSecs != nil {
		base.Pool.TunnelFirstByte = config.Duration{Duration: time.Duration(*p.Pool.TunnelFirstByteSecs) * time.Second}
	}
	if p.Pool.TunnelStallSecs != nil {
		base.Pool.TunnelStall = config.Duration{Duration: time.Duration(*p.Pool.TunnelStallSecs) * time.Second}
	}
	if p.Pool.PreferSocks5HTTPS != nil {
		base.Pool.PreferSocks5ForHTTPS = *p.Pool.PreferSocks5HTTPS
	}

	if p.Dial.MaxAttempts != nil {
		base.Dial.MaxAttempts = *p.Dial.MaxAttempts
	}
	if p.Dial.TotalTimeoutMS != nil {
		base.Dial.TotalTimeout = config.Duration{Duration: time.Duration(*p.Dial.TotalTimeoutMS) * time.Millisecond}
	}
	if p.Dial.AttemptTimeoutMS != nil {
		base.Dial.AttemptTimeout = config.Duration{Duration: time.Duration(*p.Dial.AttemptTimeoutMS) * time.Millisecond}
	}
	if p.Dial.HedgeDelayMS != nil {
		base.Dial.HedgeDelay = config.Duration{Duration: time.Duration(*p.Dial.HedgeDelayMS) * time.Millisecond}
	}
	if p.Dial.TCPTimeoutMS != nil {
		base.Dial.TCPTimeout = config.Duration{Duration: time.Duration(*p.Dial.TCPTimeoutMS) * time.Millisecond}
	}
	if p.Dial.Fallback != "" {
		base.Dial.Fallback = p.Dial.Fallback
	}
	if p.Dial.Strategy != "" {
		base.Dial.Strategy = p.Dial.Strategy
	}

	if p.Stats.RetainMinutes != nil {
		base.Stats.RetainMinutes = *p.Stats.RetainMinutes
	}
	if p.Stats.Persist != nil {
		base.Stats.Persist = *p.Stats.Persist
	}

	if p.Logging.Level != "" {
		base.Logging.Level = p.Logging.Level
	}
	if p.Logging.RingLines != nil {
		base.Logging.RingLines = *p.Logging.RingLines
	}
	if p.Logging.MaxSizeMB != nil {
		base.Logging.MaxSizeMB = *p.Logging.MaxSizeMB
	}
	if p.Logging.MaxFiles != nil {
		base.Logging.MaxFiles = *p.Logging.MaxFiles
	}

	if p.PoolMode != "" {
		base.PoolMode = p.PoolMode
	}
	if p.Fixed.RemovalMode != "" {
		base.Fixed.RemovalMode = p.Fixed.RemovalMode
	}
	if p.Fixed.RecycleRetentionSecs != nil {
		base.Fixed.RecycleRetention = config.Duration{
			Duration: time.Duration(*p.Fixed.RecycleRetentionSecs) * time.Second,
		}
	}
	if p.Fixed.FetchURL != nil && *p.Fixed.FetchURL != base.Fixed.FetchURL {
		base.Fixed.FetchURL = strings.TrimSpace(*p.Fixed.FetchURL)
	}

	if p.Check.Enabled != nil {
		base.Check.Enabled = *p.Check.Enabled
	}
	if p.Check.Depth != "" {
		base.Check.Depth = p.Check.Depth
	}
	if p.Check.IntervalSecs != nil {
		base.Check.Interval = config.Duration{Duration: time.Duration(*p.Check.IntervalSecs) * time.Second}
	}
	if p.Check.Concurrency != nil {
		base.Check.Concurrency = *p.Check.Concurrency
	}
	if p.Check.TimeoutMS != nil {
		base.Check.Timeout = config.Duration{Duration: time.Duration(*p.Check.TimeoutMS) * time.Millisecond}
	}
	if p.Check.FailThreshold != nil {
		base.Check.FailThreshold = *p.Check.FailThreshold
	}
	if p.Check.Canary != "" {
		base.Check.Canary = p.Check.Canary
	}
	if p.Check.RetestValid != nil {
		base.Check.RetestValid = *p.Check.RetestValid
	}
	if p.Check.CanaryProbe != nil {
		base.Check.CanaryProbe = *p.Check.CanaryProbe
	}
	if p.Check.MinIntervalSecs != nil {
		base.Check.MinInterval = config.Duration{
			Duration: time.Duration(*p.Check.MinIntervalSecs) * time.Second}
	}
	if p.Check.CooldownSecs != nil {
		base.Check.Cooldown = config.Duration{
			Duration: time.Duration(*p.Check.CooldownSecs) * time.Second}
	}
}

// mergeServer copies the server group.
//
// The whole group used to be declared, echoed by GET, and never merged, so
// toggling auth (and setting a password at all) through the panel did nothing.
func mergeServer(base *config.Config, p *settingsView) {
	if p.Server.HTTP.Enabled != nil {
		base.Server.HTTP.Enabled = *p.Server.HTTP.Enabled
	}
	if p.Server.HTTP.Listen != "" {
		base.Server.HTTP.Listen = p.Server.HTTP.Listen
	}
	if p.Server.HTTP.MaxConns != nil {
		base.Server.HTTP.MaxConns = *p.Server.HTTP.MaxConns
	}
	if p.Server.Socks5.Enabled != nil {
		base.Server.Socks5.Enabled = *p.Server.Socks5.Enabled
	}
	if p.Server.Socks5.Listen != "" {
		base.Server.Socks5.Listen = p.Server.Socks5.Listen
	}
	if p.Server.Socks5.MaxConns != nil {
		base.Server.Socks5.MaxConns = *p.Server.Socks5.MaxConns
	}
	if p.Server.Admin.Enabled != nil {
		base.Server.Admin.Enabled = *p.Server.Admin.Enabled
	}
	if p.Server.Admin.Listen != "" {
		base.Server.Admin.Listen = p.Server.Admin.Listen
	}
	if p.Server.Admin.MaxWSConns != nil {
		base.Server.Admin.MaxWSConns = *p.Server.Admin.MaxWSConns
	}
	if p.Server.Admin.MetricsEnabled != nil {
		base.Server.Admin.MetricsEnabled = *p.Server.Admin.MetricsEnabled
	}
	if p.Server.Admin.MetricsToken != "" {
		base.Server.Admin.MetricsToken = p.Server.Admin.MetricsToken
	}
	if p.Server.Auth.Enabled != nil {
		base.Server.Auth.Enabled = *p.Server.Auth.Enabled
	}
	if p.Server.Auth.Username != "" {
		base.Server.Auth.Username = p.Server.Auth.Username
	}
	// Empty means "leave the current password alone".
	if p.Server.Auth.Password != "" {
		base.Server.Auth.Password = p.Server.Auth.Password
	}
}

// driverStatus is the shared shape for the driver endpoints.
type driverStatus struct {
	Enabled  bool                 `json:"enabled"`
	Driver   string               `json:"driver"`
	State    string               `json:"state"`
	Reason   string               `json:"reason"`
	Admin    bool                 `json:"is_admin"`
	Procs    []hijack.ProcessStat `json:"processes"`
	Warnings []string             `json:"warnings"`
	Hint     string               `json:"hint"`
	// DevMode and EffectiveExcludeNames make the development exclusions visible.
	// They are runtime-only and deliberately not part of the persisted settings, so
	// without surfacing them here the operator has no way to see that node.exe is
	// currently protected.
	DevMode               bool     `json:"dev_mode"`
	EffectiveExcludeNames []string `json:"effective_exclude_names"`
	// Protected is the never-hijackable process set: this program and its ancestors.
	//
	// The panel rendered a table and a long explanation for this list while the
	// server never sent it, so the section always read "无法读取进程关系". Leaving it
	// that way is worse than deleting the section: an operator whose rule for a
	// process is silently ignored is told the reason is a permission problem.
	Protected []hijack.ProtectedProcess `json:"protected"`
	// ProtectedPIDs mirrors it in the form the driver consumes. Sent because the
	// panel shows the same list, and keeping one shape would mean the client
	// recomputing something the server already knows.
	ProtectedPIDs []uint32 `json:"protected_pids"`
}

func (s *Server) driverStatus() driverStatus {
	d := s.dependencies()
	st := driverStatus{Procs: []hijack.ProcessStat{}}
	if d == nil || d.Cfg == nil {
		return st
	}
	cfg := d.Cfg()
	st.Enabled = cfg.Transparent.Enabled
	st.Driver = cfg.Transparent.Driver
	// Assigned here because the field was declared and never set: is_admin was
	// permanently false, so the panel could not tell an elevated process from an
	// unelevated one and never offered the driver install action.
	st.Admin = hijack.IsAdmin()
	if d.Hijack != nil {
		name, state, reason := d.Hijack.Status()
		if name != "" {
			st.Driver = name
		}
		st.State = string(state)
		st.Reason = reason
	}
	// An LSP installation from a build that still shipped the Proxifier driver is
	// invisible in the UI but sits in the networking path of every process on the
	// machine, and we deliberately do not remove it ourselves. Reporting it here is
	// the whole remedy: without it, an operator whose network broke after trying
	// the old driver has nothing to search for.
	//
	// Deliberately not part of the cached snapshot: it is four os.Stat calls, and
	// caching would keep the warning up after the operator deletes the files -- the one
	// thing they will do in response to seeing it. The two costs are not comparable: four
	// stats against a full process enumeration.
	if left := hijack.LeftoverProxifierLSP(); len(left) > 0 {
		st.Warnings = append(st.Warnings, fmt.Sprintf(
			"检测到旧版 Proxifier 驱动的残留 DLL（%s）。该驱动已知会拖慢全机网络，"+
				"建议以管理员权限删除这些文件并重启；它们不是本程序当前安装的",
			strings.Join(left, "、")))
	}
	st.DevMode = s.devMode
	st.EffectiveExcludeNames = cfg.EffectiveExcludeNames(s.devMode)
	// From the shared snapshot, which refreshes every procSnapshotTTL.
	//
	// This used to be recomputed per call, with a comment defending it: one toolhelp
	// snapshot "on a poll that already walks the pool". That argument held for a 2.5s
	// HTTP poll from one tab; it does not hold for a 1s ticker on every open tab. The
	// freshness the comment was protecting is two seconds, and the invalidation below
	// covers the case that actually matters -- the operator just changed a rule.
	snap := s.processSnapshot(time.Now())
	st.Procs = snap.procs
	st.Protected = snap.protected
	st.ProtectedPIDs = snap.pids
	st.Hint = driverHint(st)
	return st
}

// driverHint is the one sentence under the status row.
//
// Rewritten to name things the page actually shows. The old text said "白名单" for
// something the UI calls "进程规则", and offered to "改用另一条驱动" when only one driver
// exists -- both send the reader looking for a control that is not there.
func driverHint(st driverStatus) string {
	switch st.State {
	case "running":
		if len(st.Procs) == 0 {
			return "已加载。下面「进程规则」里的程序还没有发起连接；启动其中一个就会出现在这里。"
		}
		return "已加载，正在按进程规则重定向连接。"
	case "unsupported":
		return "这台机器不支持透明劫持（需要 Windows，且需管理员权限）。"
	case "error":
		return "加载失败，原因见上方。"
	case "stopped", "":
		if !st.Enabled {
			return "未启用。需要先在「设置 → 透明劫持」打开开关。"
		}
		if len(st.Procs) == 0 {
			return "未加载。点「启动劫持」加载驱动；规则可以先去下面加。"
		}
		return "已停止，所有进程恢复直连。"
	}
	return ""
}

func (s *Server) handleDriverStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.driverStatus())
}

func (s *Server) handleDriverStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	d := s.dependencies()
	if d == nil || d.Hijack == nil || d.Cfg == nil {
		http.Error(w, "驱动接口未就绪", http.StatusServiceUnavailable)
		return
	}
	cfg := d.Cfg()
	if err := d.Hijack.Start(r.Context(), cfg.Transparent.Driver, s.hijackOptionsOf(cfg)); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	// A freshly started driver has an empty process table, and the panel reads that table
	// to decide whether traffic is flowing. Serving the pre-start cache would show the
	// state the operator just left.
	s.invalidateProcCache()
	writeJSON(w, map[string]any{"ok": true, "status": s.driverStatus()})
}

func (s *Server) handleDriverStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	d := s.dependencies()
	if d == nil || d.Hijack == nil {
		http.Error(w, "驱动接口未就绪", http.StatusServiceUnavailable)
		return
	}
	if err := d.Hijack.Stop(); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	// The stale table would list processes that were connected a moment ago and are not
	// any more, which reads as "traffic still flowing" right after switching the driver off.
	s.invalidateProcCache()
	writeJSON(w, map[string]any{"ok": true, "status": s.driverStatus()})
}

func (s *Server) handleDriverInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	d := s.dependencies()
	if d == nil || d.Cfg == nil {
		http.Error(w, "驱动接口未就绪", http.StatusServiceUnavailable)
		return
	}
	// Installation happens as part of Start for both drivers, so this endpoint
	// exists to give the panel a single explicit button with its own message.
	writeJSON(w, map[string]any{
		"ok":   true,
		"note": "驱动文件随程序内置，点击“启动驱动”时自动安装到 ProgramData\\ipproxy\\driver 并注册服务。",
	})
}

// probes req/resp
type probeReq struct {
	Addrs []string `json:"addrs"`
	Mode  string   `json:"mode"`
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	d := s.dependencies()
	if d == nil || d.Probe == nil {
		http.Error(w, "探测接口未就绪", http.StatusServiceUnavailable)
		return
	}
	var req probeReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "请求体解析失败", http.StatusBadRequest)
		return
	}
	mode := probe.Mode(req.Mode)
	if mode == "" {
		mode = d.Probe.Mode()
	}
	// Use the live prober's configuration instead of a hardcoded copy.
	//
	// A probe.New(mode, 800ms, 8) was built per request, so probe.concurrency and
	// probe.timeout were never applied to anything: the setting was exposed in the
	// panel, written to the database, and read by nobody. The only visible effect of
	// changing it was that the settings page reported a restart requirement.
	//
	// Only the MODE is overridable per request (it is a debugging knob); timeout and
	// concurrency come from the running configuration so the panel's numbers mean
	// something.
	// CheckAll with an explicit mode would need a second prober; instead the mode is
	// applied for the duration of this call and restored afterwards. A debugging
	// endpoint must not leave the global probe mode changed -- the check scheduler
	// reads that value, so an accidental "syn" here would silently alter every
	// subsequent fixed-pool check.
	pr := d.Probe
	prevMode := pr.Mode()
	if mode != prevMode {
		pr.SetMode(mode)
		defer pr.SetMode(prevMode)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	results := pr.CheckAll(ctx, req.Addrs)
	// Echo the settings that were actually in force. Without this the caller cannot
	// tell a slow probe caused by a 5s timeout from one caused by the network, and --
	// as this endpoint's own history shows -- "the panel has a field for it" is not
	// evidence the field is used.
	note := "探测只能证明“不可达”，无法证明“可用”：TCP 通的代理仍可能在 CONNECT 返回 503。探测结果只用于负向过滤，不提升健康分。"
	// In none mode every Result.OK is a placeholder, not a measurement. Returning it
	// unflagged is what makes a panel paint every proxy green while nothing was tested;
	// the payload says so explicitly instead of relying on the caller to remember.
	meaningful := mode != probe.ModeNone
	if !meaningful {
		note = "probe.mode=none：本次未做任何探测，所有 OK=true 都是占位值，不代表代理可用。" +
			"要真正检测请把 probe.mode 改成 tcp。"
	}
	// A syn downgrade is reported once for the batch rather than repeated per row: it is a
	// property of this machine, not of any proxy.
	if mode == probe.ModeSYN {
		for _, res := range results {
			if res.Note != "" {
				note = "syn 需要管理员权限，本次已按 tcp 探测。" + note
				break
			}
		}
	}
	writeJSON(w, map[string]any{
		"mode":             mode,
		"timeout_ms":       pr.Timeout().Milliseconds(),
		"concurrency":      pr.Concurrency(),
		"results":          results,
		"ok_is_meaningful": meaningful,
		"note":             note,
	})
}

func (s *Server) dependencies() *Deps {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deps
}

// hijackOptionsOf builds driver options for the live config plus the transient PID
// rules.
//
// Deliberately identical in shape to appRuntime.hijackOptions (cmd/ipproxy). Both go
// through OptionsFromConfigMode so the field list lives in one place; only the PID
// source differs by necessity.
func (s *Server) hijackOptionsOf(cfg *config.Config) hijack.Options {
	pids := hijack.Rules{}
	if s.console != nil && s.console.pids != nil {
		inc, exc := s.console.pids.Snapshot()
		pids.IncludePIDs, pids.ExcludePIDs = inc, exc
	}
	return hijack.OptionsFromConfigMode(cfg, pids, uint32(os.Getpid()), s.devMode)
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

var _ = fmt.Sprintf
