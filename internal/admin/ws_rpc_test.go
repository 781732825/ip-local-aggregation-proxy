package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// TestRPCReusesTheRealHandlers is the structural guarantee behind the WebSocket transport.
//
// Every RPC method is implemented by calling the HTTP handler that already owns the
// operation. That is what stops the two surfaces from drifting: a second implementation
// per method would answer differently for the same second, and no test notices that unless
// both paths are the same code.
//
// The check drives a handful of methods through the RPC dispatcher and compares the result
// with what the handler produces when called directly. A refactor that "simplified" one
// method into its own implementation would fail here the moment the two disagreed -- and a
// refactor that broke one entirely would fail the error assertions.
func TestRPCReusesTheRealHandlers(t *testing.T) {
	cfg := config.Default()
	logger := applog.New(applog.Options{Level: "error", RingLines: 64})
	p := pool.New(cfg.Pool, cfg.Cost, nil, logger.Logger)
	t.Cleanup(func() { logger.Close(); p.Stop() })

	srv := New(cfg.Server, p, nil, logger, nil)
	srv.Attach(Deps{Cfg: func() *config.Config { return cfg }})

	sess := &wsSession{srv: srv, subscribed: map[string]bool{}}

	// Each case: the RPC method, and the handler it must reproduce.
	cases := []struct {
		method   string
		params   string
		direct   http.HandlerFunc
		mustHave string
	}{
		{method: "pool", direct: srv.handlePool, mustHave: "entries"},
		{method: "generation", direct: srv.handleGeneration, mustHave: "ttl_secs"},
		{method: "settings", direct: srv.handleSettings, mustHave: "pool_mode"},
		{method: "auth.state", direct: srv.handleAuthState, mustHave: "authenticated"},
		{method: "driver.status", direct: srv.handleDriverStatus, mustHave: "state"},
		{method: "overview", direct: srv.handleOverview, mustHave: "mode"},
	}

	for _, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			got, err := sess.dispatch(context.Background(), tc.method, json.RawMessage(tc.params))
			if err != nil {
				t.Fatalf("dispatch(%s): %v", tc.method, err)
			}
			rpcJSON, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}

			// The same method through the HTTP handler.
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			tc.direct(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("direct handler status = %d", rec.Code)
			}

			// Compare the decoded documents rather than bytes: the handlers indent their JSON
			// and the RPC path re-marshals, so a byte comparison would fail on whitespace
			// while proving nothing.
			var fromRPC, fromHTTP any
			if err := json.Unmarshal(rpcJSON, &fromRPC); err != nil {
				t.Fatalf("rpc result is not JSON: %v", err)
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &fromHTTP); err != nil {
				t.Fatalf("direct result is not JSON: %v", err)
			}
			if !jsonEqual(fromRPC, fromHTTP) {
				t.Errorf("RPC and HTTP answers differ for %s:\n rpc=%s\nhttp=%s",
					tc.method, truncateForError(string(rpcJSON)), truncateForError(rec.Body.String()))
			}
			if !strings.Contains(string(rpcJSON), tc.mustHave) {
				t.Errorf("%s result has no %q: %s", tc.method, tc.mustHave, truncateForError(string(rpcJSON)))
			}
		})
	}
}

// jsonEqual compares two decoded JSON documents structurally.
func jsonEqual(a, b any) bool {
	aj, errA := json.Marshal(a)
	bj, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return string(aj) == string(bj)
}

// TestRPCMutationGoesThroughValidation proves a mutation is not a shortcut around the
// handler's checks.
//
// A dedicated RPC implementation would be the obvious place to forget the merge +
// ValidateRawInput + Validate pipeline; going through the handler makes that impossible, and
// this test pins the observable consequence: an invalid value is rejected with the server's
// own message rather than accepted.
func TestRPCMutationGoesThroughValidation(t *testing.T) {
	cfg := config.Default()
	logger := applog.New(applog.Options{Level: "error", RingLines: 64})
	p := pool.New(cfg.Pool, cfg.Cost, nil, logger.Logger)
	t.Cleanup(func() { logger.Close(); p.Stop() })

	srv := New(cfg.Server, p, nil, logger, nil)
	var applied *config.Config
	srv.Attach(Deps{
		Cfg:   func() *config.Config { return cfg },
		Apply: func(c *config.Config) []string { applied = c; return nil },
	})
	sess := &wsSession{srv: srv, subscribed: map[string]bool{}}

	_, err := sess.dispatch(context.Background(), "settings.save", json.RawMessage(`{"pool_mode":"nonsense"}`))
	if err == nil {
		t.Fatal("an invalid pool_mode was accepted over the WebSocket; the mutation path " +
			"is bypassing the handler's validation")
	}
	if !strings.Contains(err.Error(), "pool_mode") {
		t.Errorf("error = %q, want it to name the field", err)
	}
	if applied != nil {
		t.Error("an invalid patch reached Apply, so the runtime was reconfigured with a " +
			"value the HTTP API would have rejected")
	}
}
