package admin

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/pool"
	"ipproxy/internal/store"
)

// guardedRoutes reads the mux registration out of api.go.
//
// Reflection cannot enumerate ServeMux patterns, and a hand-written list would drift the
// moment someone adds an endpoint -- which is precisely the failure this test exists to
// catch: a new handler registered without guard() is reachable by anyone who can open the
// port. Parsing the source is the only way to assert "every route except auth is guarded"
// against the real registration rather than against a copy of it.
func guardedRoutes(t *testing.T) (guarded, unguarded []string) {
	t.Helper()
	src := mustReadFile(t, "api.go")
	re := regexp.MustCompile(`mux\.HandleFunc\("(/[^"]*)",\s*([^)]+)\)`)
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		path, handler := m[1], m[2]
		if strings.Contains(handler, "s.guard") {
			guarded = append(guarded, path)
		} else {
			unguarded = append(unguarded, path)
		}
	}
	if len(guarded) == 0 {
		t.Fatal("parsed no guarded routes; the registration form changed and this test is blind")
	}
	sort.Strings(guarded)
	sort.Strings(unguarded)
	return guarded, unguarded
}

// TestEveryRouteIsGuardedOrDeliberatelyPublic.
//
// The allowlist below is the complete set of endpoints that may be reached without a
// session. Everything else must go through guard(). This test fails when a route is added
// without one, which is the only reliable defence: reviewing the diff catches it once.
func TestEveryRouteIsGuardedOrDeliberatelyPublic(t *testing.T) {
	public := map[string]string{
		"/api/auth/state":  "the login page must be able to ask whether a password is set",
		"/api/auth/login":  "how a session is obtained",
		"/api/auth/logout": "must clear a cookie even when it is already invalid",
		// /metrics does not use guard() because a Prometheus scraper has no session
		// cookie; it authenticates against its own token instead, and is off by default
		// (404). "Registered without guard()" is true here, "reachable without a
		// credential" is not -- which is the property this list is really about. The
		// real check for it is TestMetricsRequiresItsOwnToken, which drives the route.
		"/metrics": "self-authenticating via server.admin.metrics_token; see TestMetricsRequiresItsOwnToken",
		"/healthz": "load-balancer liveness probe; must not need credentials",
	}

	guarded, unguarded := guardedRoutes(t)
	for _, p := range unguarded {
		if _, ok := public[p]; !ok {
			t.Errorf("route %s is registered WITHOUT guard() and is not on the public list; "+
				"anyone who can reach the port can call it", p)
		}
	}
	// The reverse direction: a route listed as public must still exist, or the allowlist
	// has rotted into a permission for something that no longer needs one.
	unguardedSet := map[string]bool{}
	for _, p := range unguarded {
		unguardedSet[p] = true
	}
	for p := range public {
		if !unguardedSet[p] {
			t.Errorf("public route %s is not registered any more; remove it from the allowlist", p)
		}
	}
	t.Logf("%d guarded routes, %d public", len(guarded), len(unguarded))
}

// TestGuardedRoutesRejectAnonymousCallers drives every guarded route through the real mux
// with no cookie and asserts a 401.
//
// The guard test elsewhere proves guard() works; this proves it is actually wired to each
// route. Two different bugs, and only wiring is caught here.
func TestGuardedRoutesRejectAnonymousCallers(t *testing.T) {
	// A password is set and the request arrives over the network: no免密 path applies.
	s := newGuardServer(t, ":9000", "correct-horse")
	guarded, _ := guardedRoutes(t)

	for _, path := range guarded {
		if path == "/" {
			// guard() serves the SPA shell for page requests so a deep link works after a
			// hard refresh; TestPageRequestGetsShellNot401 pins that. What matters here is
			// that the shell carries no data -- it is a static bundle, not a response built
			// from the live config.
			continue
		}
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
			req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
			req.RemoteAddr = "192.168.1.77:5000"
			rec := httptest.NewRecorder()
			s.routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s without a session = %d, want 401\nbody: %s",
					method, path, rec.Code, firstLine(rec.Body.String()))
			}
		}
	}
}

// TestMetricsExposesNoCredentials.
//
// /metrics is public by design (Prometheus scrapes it without a session). It therefore
// must never carry anything that identifies an upstream: a proxy address plus credentials
// would let anyone who can reach the port spend the operator's money through their own
// proxies, or worse, reuse them directly. This asserts on the endpoint's actual output,
// not on its intent.
func TestMetricsExposesNoCredentials(t *testing.T) {
	// A real pool: handleMetrics dereferences s.p unconditionally, and the snapshot is the
	// only thing that could leak an upstream address into a public body.
	pl := pool.New(config.Default().Pool, config.Cost{}, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(pl.Stop)
	pl.SetMode(config.PoolModeFixedOnly)
	pl.SetFixed([]pool.FixedProxy{{
		Addr: "203.0.113.9:8080", Scheme: "http", User: "leak-user", Pass: "leak-pass",
	}})

	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Auth().SetPassword("admin", "correct-horse"); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Admin.Listen = ":9000"
	if err := SyncAdminPasswordState(st, cfg); err != nil {
		t.Fatal(err)
	}
	s := New(cfg.Server, pl, nil, nil, nil)
	s.WithConsole(NewConsole(st, nil, fixed.NewChecker(), NewPidRules()))

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "192.168.1.77:5000"
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)

	// Metrics are off by default, so the endpoint answers 404 -- the same answer any
	// non-existent path gets, which is what keeps its existence private.
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/metrics with metrics_enabled=false = %d, want 404", rec.Code)
	}

	// Enable it with a token and scrape again: now it must answer, and still must not
	// carry credentials.
	cfg.Server.Admin.MetricsEnabled = true
	cfg.Server.Admin.MetricsToken = "scrape-token"

	req2 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req2.Header.Set("Authorization", "Bearer scrape-token")
	rec2 := httptest.NewRecorder()
	s2 := New(cfg.Server, pl, nil, nil, nil)
	s2.WithConsole(NewConsole(st, nil, fixed.NewChecker(), NewPidRules()))
	s2.Attach(Deps{Cfg: func() *config.Config { return cfg }})
	s2.routes().ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("/metrics with a valid token = %d, want 200: %s", rec2.Code, rec2.Body.String())
	}
	body := rec2.Body.String()
	// Credential-shaped strings must not appear even on an authenticated response: a
	// scrape config lives on another host, and a leaked scrape body must not hand over
	// the upstream set.
	for _, forbidden := range []string{"password", "passwd", "vkey", "@"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("/metrics body contains %q", forbidden)
		}
	}
	// A label with a host:port would leak the upstream set.
	if regexp.MustCompile(`\d+\.\d+\.\d+\.\d+:\d+`).MatchString(body) {
		t.Errorf("/metrics exposes an upstream host:port label:\n%s", body)
	}
}

// mustReadFile reads a source file from this package's directory.
func mustReadFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// TestPanelHandlesEveryRefillSkipReason.
//
// The banner's reason text switches on RefillStatus.SkipReason. A code the panel does not
// handle falls through to an empty string, which renders as a banner with a title and
// nothing under it -- precisely the defect the reason mechanism was added to fix, and it
// came back when "fixed_only" was introduced on the server and not in the panel.
//
// A Go test cannot render Vue, so it checks the one thing that is checkable without a
// browser: every code the pool can emit appears as a case label in PoolView.vue.
func TestPanelHandlesEveryRefillSkipReason(t *testing.T) {
	src := mustReadFile(t, filepath.Join("..", "..", "web", "src", "views", "PoolView.vue"))

	codes := pool.RefillSkipReasons()
	if len(codes) == 0 {
		t.Fatal("no skip reasons declared; the check would be vacuous")
	}
	for _, code := range codes {
		// The switch uses single-quoted literals: case 'fixed_only':
		if !strings.Contains(src, "case '"+code+"'") && !strings.Contains(src, `case "`+code+`"`) {
			t.Errorf("pool can emit skip_reason %q but PoolView.vue has no case for it; "+
				"the banner would show a title with an empty reason", code)
		}
	}
}

// TestHijackMessagesDoNotClaimEffectWhileDriverStopped.
//
// Adding a rule while the driver is stopped returns 200 on purpose: editing rules with
// the driver off is normal. But the panel used to print a bare 「规则已添加并生效」, so the
// operator believed traffic was being intercepted when nothing was. The rule is saved and
// takes effect at the next Start, and the message has to say so.
//
// A Go test cannot render Vue, so it asserts the component branches on the driver state
// instead of printing the success wording unconditionally.
func TestHijackMessagesDoNotClaimEffectWhileDriverStopped(t *testing.T) {
	src := mustReadFile(t, filepath.Join("..", "..", "web", "src", "views", "HijackView.vue"))
	if !strings.Contains(src, "driverRunning") {
		t.Fatal("HijackView.vue has no driverRunning flag; success messages cannot tell " +
			"\"saved\" from \"in effect\"")
	}
	// Every success message about a rule must be guarded by it.
	for _, msg := range []string{"规则已添加并生效", "PID 规则已生效"} {
		i := strings.Index(src, msg)
		if i < 0 {
			continue // wording changed; nothing to guard
		}
		// The guard may sit on an earlier line: the ternary is formatted across three
		// lines, so the window is the enclosing statement, not the literal's own line.
		start := i - 200
		if start < 0 {
			start = 0
		}
		window := src[start:i]
		if k := strings.LastIndex(window, ";"); k >= 0 {
			window = window[k:]
		}
		if !strings.Contains(window, "driverRunning") {
			t.Errorf("%q is printed without checking driverRunning; it claims the rule "+
				"takes effect even when the driver is stopped", msg)
		}
	}
}

// TestMetricsRequiresItsOwnToken covers the endpoint that used to be the one place
// authentication was skipped entirely.
//
// With the panel password set, /api/overview answered 401 while /metrics answered 200 to
// the same unauthenticated request -- measured, not inferred. The payload is aggregate
// counters rather than credentials, but "the console is password-protected" is a promise,
// and a scrape endpoint nobody can authenticate to breaks it.
//
// The token is separate from the panel password on purpose: a Prometheus config is a file
// on the monitoring host, and a leaked one must not hand over the console.
func TestMetricsRequiresItsOwnToken(t *testing.T) {
	pl := pool.New(config.Default().Pool, config.Cost{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(pl.Stop)

	newServer := func(t *testing.T, enabled bool, token string) http.Handler {
		t.Helper()
		cfg := config.Default()
		cfg.Server.Admin.MetricsEnabled = enabled
		cfg.Server.Admin.MetricsToken = token
		s := New(cfg.Server, pl, nil, nil, nil)
		s.Attach(Deps{Cfg: func() *config.Config { return cfg }})
		return s.routes()
	}

	t.Run("disabled is indistinguishable from a missing route", func(t *testing.T) {
		h := newServer(t, false, "tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("status = %d, want 404: answering 403 would confirm the endpoint exists",
				rec.Code)
		}
	})

	t.Run("enabled without a token still refuses", func(t *testing.T) {
		h := newServer(t, true, "")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if rec.Code == http.StatusOK {
			t.Error("metrics served with no token configured; that is the open endpoint " +
				"this setting exists to remove")
		}
	})

	t.Run("no credentials is 401", func(t *testing.T) {
		h := newServer(t, true, "tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Error("no WWW-Authenticate; Prometheus basic-auth config cannot be written " +
				"against an anonymous 401")
		}
	})

	t.Run("wrong token is 401", func(t *testing.T) {
		h := newServer(t, true, "tok")
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.Header.Set("Authorization", "Bearer nope")
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("the panel password is not the metrics token", func(t *testing.T) {
		// A leaked scrape config must not grant console access, and vice versa.
		h := newServer(t, true, "tok")
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.SetBasicAuth("admin", "the-panel-password")
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			t.Error("the panel password was accepted as a metrics token")
		}
	})

	t.Run("all three accepted forms work", func(t *testing.T) {
		h := newServer(t, true, "tok")
		cases := map[string]func(*http.Request){
			"bearer": func(r *http.Request) { r.Header.Set("Authorization", "Bearer tok") },
			// RFC 7235 makes the scheme name case-insensitive.
			"bearer lowercase": func(r *http.Request) { r.Header.Set("Authorization", "bearer tok") },
			"basic":            func(r *http.Request) { r.SetBasicAuth("anything", "tok") },
			"query":            func(r *http.Request) { r.URL.RawQuery = "token=tok" },
		}
		for name, set := range cases {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			set(req)
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("%s form: status = %d, want 200", name, rec.Code)
			}
		}
	})
}
