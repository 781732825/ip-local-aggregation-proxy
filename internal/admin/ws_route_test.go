package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/pool"
	"ipproxy/internal/store"
)

// newWiredServer builds a server whose console dependencies are real enough for every route
// to answer something other than "not ready".
func newWiredServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "ipproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	fixedPath := filepath.Join(dir, "fixed_proxies.txt")
	if err := os.WriteFile(fixedPath, []byte("http://1.2.3.4:8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fx, err := fixed.NewStore(fixedPath, 30*time.Second, nil)
	if err != nil {
		t.Fatalf("fixed store: %v", err)
	}
	chk := fixed.NewChecker()
	console := NewConsole(st, fx, chk, NewPidRules())

	// The live config is held behind a pointer the fake Apply replaces, exactly as the real
	// appRuntime does: applySettings stores the merged config and Cfg() then returns it. A fake
	// Apply that discarded its argument would make every write look like a no-op and the test
	// would be checking the fake, not the route.
	cfg := config.Default()
	live := cfg
	setLive := func(c *config.Config) { live = c }
	logger := applog.New(applog.Options{Level: "error", RingLines: 64})
	t.Cleanup(func() { logger.Close() })
	p := pool.New(cfg.Pool, cfg.Cost, nil, logger.Logger)
	t.Cleanup(p.Stop)

	srv := New(cfg.Server, p, nil, logger, nil)
	srv.WithConsole(console)
	srv.Attach(Deps{
		Cfg: func() *config.Config { return live },
		Apply: func(c *config.Config) []string {
			setLive(c)
			return nil
		},
	})
	console.Configure(
		func() *config.Config { return live },
		func(include, exclude []string) error { return nil },
		func() error { return nil },
		func() {},
		func(string) {},
	)
	return srv
}

// TestEveryRPCRouteIsWired catches a method listed in the table whose handler cannot run.
//
// The table maps a method name to an existing HTTP handler, and the two shapes do not line up
// by themselves: a handler may insist on a verb, read an argument from the query string, or
// refuse when a dependency is missing. A typo in the verb or a forgotten query mapper produces
// a route that answers 405 for every call -- and because the panel renders that as an ordinary
// error message, nothing crashes and nobody notices until an operator clicks the button.
//
// Handlers are allowed to fail for a real reason in this build. They are not allowed to fail
// because the table sent the request in the wrong shape.
func TestEveryRPCRouteIsWired(t *testing.T) {
	srv := newWiredServer(t)
	sess := &wsSession{srv: srv, subscribed: map[string]bool{}}

	misfire := []string{"不支持的方法", "需要 GET", "需要 POST", "需要 GET/PUT"}

	deleted := 0
	for method, route := range rpcRoutes(srv) {
		if route.method == http.MethodDelete {
			// Mutating routes are covered by the query-mapper checks below; calling them here
			// would delete the fixtures the other cases read.
			deleted++
			continue
		}
		t.Run(method, func(t *testing.T) {
			// A body route needs at least {}, or the strict decoder reports an empty document
			// and the failure has nothing to do with wiring.
			var params json.RawMessage
			if route.body {
				params = json.RawMessage(`{}`)
			}
			_, err := sess.invoke(context.Background(), route, params)
			if err == nil {
				return
			}
			for _, shape := range misfire {
				if strings.Contains(err.Error(), shape) {
					t.Fatalf("route %q is wired with method %s, which the handler rejects: %v",
						method, route.method, err)
				}
			}
		})
	}

	if deleted != 4 {
		t.Errorf("expected 4 DELETE routes (fixed.delete, sources.delete, rules.delete, rules.pid.delete), got %d", deleted)
	}
}

// TestRPCWriteRoutesActuallyWrite is the other half of the wiring check.
//
// TestEveryRPCRouteIsWired only rejects requests the handler refuses on shape. A route wired
// with the wrong verb can still answer 200: routing settings.save as GET reaches
// handleSettings, which happily returns the current configuration and ignores the body. The
// call looks successful and changes nothing.
//
// So each write route is called twice: once with a value, once with its inverse, and the
// second observation must differ from the first. A route that never applies its patch returns
// the same thing both times and fails here.
func TestRPCWriteRoutesActuallyWrite(t *testing.T) {
	srv := newWiredServer(t)
	sess := &wsSession{srv: srv, subscribed: map[string]bool{}}

	t.Run("settings.save", func(t *testing.T) {
		// rotation is a scalar with two legal values, no cross-field constraints, and it is
		// hot-applied -- so a route that ignores its body is the only way the stored value can
		// fail to follow.
		for _, rot := range []string{"sticky", "per_client"} {
			params, _ := json.Marshal(map[string]any{"pool": map[string]any{"rotation": rot}})
			if _, err := sess.dispatch(context.Background(), "settings.save", params); err != nil {
				t.Fatalf("settings.save rotation=%s: %v", rot, err)
			}
			got, err := sess.dispatch(context.Background(), "settings", nil)
			if err != nil {
				t.Fatalf("settings: %v", err)
			}
			view, _ := got.(map[string]any)
			poolView, _ := view["pool"].(map[string]any)
			if poolView["rotation"] != rot {
				t.Fatalf("after saving rotation=%s the stored value is %v; the write route is "+
					"not applying its patch", rot, poolView["rotation"])
			}
		}
	})
}

// TestRPCQueryMappersTranslatePathArguments pins the four mappers.
//
// These are the only place a path-style argument is translated into what the handler expects,
// so an escaping mistake here turns "delete this proxy" into "delete nothing" with a 200.
func TestRPCQueryMappersTranslatePathArguments(t *testing.T) {
	srv := newWiredServer(t)
	routes := rpcRoutes(srv)

	for _, tc := range []struct {
		method string
		params string
		want   string
	}{
		{method: "fixed.delete", params: `{"key":"http://1.2.3.4:8080"}`, want: "key=http%3A%2F%2F1.2.3.4%3A8080"},
		{method: "rules.delete", params: `{"id":7}`, want: "id=7"},
		{method: "rules.pid.delete", params: `{"pid":42}`, want: "pid=42"},
		{method: "sources.delete", params: `{"name":"a b"}`, want: "name=a+b"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			route := routes[tc.method]
			if route.query == nil {
				t.Fatalf("%s has no query mapper, so the handler never receives its argument", tc.method)
			}
			got, err := route.query(json.RawMessage(tc.params))
			if err != nil {
				t.Fatalf("query: %v", err)
			}
			if got != tc.want {
				t.Errorf("query = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRPCRejectsMissingKey keeps a deletion from becoming a no-op.
//
// fixed.delete without a key would otherwise reach the handler, which answers 400 "缺少 key";
// the mapper rejects it earlier with the same wording, and this pins that the RPC surface
// never silently succeeds at deleting nothing.
func TestRPCRejectsMissingKey(t *testing.T) {
	srv := newWiredServer(t)
	sess := &wsSession{srv: srv, subscribed: map[string]bool{}}

	_, err := sess.dispatch(context.Background(), "fixed.delete", json.RawMessage(`{}`))
	if err == nil {
		t.Fatal("fixed.delete with no key reported success")
	}
	if !strings.Contains(err.Error(), "key") {
		t.Errorf("error = %q, want it to mention the missing key", err)
	}
}
