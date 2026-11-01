package admin

import (
	"context"
	"encoding/json"
	"testing"
)

// TestPoolModeRouteExists pins a route that was missing from the RPC table.
//
// api.poolMode() calls 'pool.mode', and the table only had 'pool.mode.set'. The panel's
// loadMode() wraps the call in a bare catch with the comment "the selector shows blank; not
// fatal", so the pool page silently displayed an empty routing-mode selector for as long as
// this existed. Every assertion anyone would have written about "the mode is shown" is the
// thing that was missing, which is why nothing failed.
//
// This test checks the route exists AND answers with the field the page reads.
func TestPoolModeRouteExists(t *testing.T) {
	srv := newWiredServer(t)
	sess := &wsSession{srv: srv, subscribed: map[string]bool{}}

	if _, ok := rpcRoutes(srv)["pool.mode"]; !ok {
		t.Fatal("no 'pool.mode' route: api.poolMode() fails, and the pool page renders an " +
			"empty mode selector because its catch block hides the error")
	}

	res, err := sess.dispatch(context.Background(), "pool.mode", nil)
	if err != nil {
		t.Fatalf("pool.mode: %v", err)
	}
	body, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("result is %T, want an object", res)
	}
	// The page reads .mode. A different key would compile on both sides and render nothing.
	if _, ok := body["mode"]; !ok {
		t.Errorf("result has no 'mode' field: %v", body)
	}
	if body["mode"] == "" {
		t.Error("mode is empty: the selector would show a blank option")
	}
}

// TestPoolModeRouteRoundTrips: reading the mode must reflect a mode set through the same
// surface. Checking only that the key exists would pass against a hardcoded default.
func TestPoolModeRouteRoundTrips(t *testing.T) {
	srv := newWiredServer(t)
	sess := &wsSession{srv: srv, subscribed: map[string]bool{}}
	ctx := context.Background()

	want := "dynamic_only"
	params, err := json.Marshal(map[string]any{"mode": want})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.dispatch(ctx, "pool.mode.set", params); err != nil {
		t.Fatalf("pool.mode.set: %v", err)
	}

	res, err := sess.dispatch(ctx, "pool.mode", nil)
	if err != nil {
		t.Fatalf("pool.mode: %v", err)
	}
	body := res.(map[string]any)
	if body["mode"] != want {
		t.Errorf("mode = %v after setting %q: the read route does not report what the "+
			"write route stored", body["mode"], want)
	}
}

// TestAuthStateOverWSReportsAuthenticated pins the cookie problem.
//
// currentAuthState reads the session cookie off the request. The RPC shim builds a synthetic
// request with no headers, so a session the handshake had already verified was reported as
// logged out -- and the settings page, reading has_password plus authenticated, offered to
// "set" a panel password that already existed.
func TestAuthStateOverWSReportsAuthenticated(t *testing.T) {
	srv := newWiredServer(t)

	// A password must be set, or the test proves nothing.
	//
	// With no password on a loopback listener, Required is false and Authenticated is true
	// for every caller -- including one with no cookie. The bug only appears once a password
	// exists, because that is when the state is derived from the session instead of from
	// the listener address. The first version of this test ran without one and passed
	// against the broken code.
	if srv.console == nil || srv.console.st == nil {
		t.Fatal("server has no store")
	}
	if err := srv.console.st.Auth().SetPassword("admin", "pw-for-this-test"); err != nil {
		t.Fatalf("set password: %v", err)
	}

	sess := &wsSession{srv: srv, subscribed: map[string]bool{}}

	res, err := sess.dispatch(context.Background(), "auth.state", nil)
	if err != nil {
		t.Fatalf("auth.state: %v", err)
	}
	body, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("result is %T, want an object", res)
	}
	// Reaching this line at all means the handshake accepted the connection, which is the
	// only evidence of authentication a WebSocket has once upgraded.
	if body["authenticated"] != true {
		t.Errorf("authenticated = %v on an accepted WebSocket session: the page would "+
			"offer to set a password that already exists", body["authenticated"])
	}
	if body["required"] == true && body["authenticated"] != true {
		t.Error("required and not authenticated: the client would show a login form over " +
			"a connection that is already logged in")
	}
}
