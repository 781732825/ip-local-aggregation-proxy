package admin

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ipproxy/internal/webui"
)

// assetPath returns the path of a real JS file in the embedded console build, or
// skips when no build is embedded (a checkout that never ran npm).
//
// Read from the embedded FS rather than hardcoding the hashed filename: the hash
// changes on every frontend build, and a test pinned to one would either fail for
// the wrong reason or silently stop covering anything.
func assetPath(t *testing.T) string {
	t.Helper()
	// Not a skip-on-absence guard any more: //go:embed all:dist makes a missing build a
	// compile error, so by the time this runs a build is definitely embedded. Keeping
	// Built() here as a skip would silently disable the asset-auth tests if the embed
	// directive ever changed to something optional.
	if !webui.Built() {
		t.Fatal("no console build embedded; //go:embed all:dist should make this impossible")
	}
	sub, err := webui.FS()
	if err != nil {
		t.Fatalf("open embedded fs: %v", err)
	}
	entries, err := fs.ReadDir(sub, "assets")
	if err != nil {
		t.Fatalf("read assets dir: %v", err)
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".js") {
			return "/assets/" + e.Name()
		}
	}
	t.Fatal("no .js asset in the embedded build")
	return ""
}

// TestUnauthenticatedAssetIsServedAsJavaScript.
//
// The bug this fixes was invisible to every API-level test: the guard answered any
// non-/api path with the SPA shell, so an unauthenticated request for
// /assets/index-*.js got index.html with Content-Type: text/html. A browser then
// refuses the module script ("Expected a JavaScript-or-Wasm module script but the
// server responded with a MIME type of text/html"), nothing mounts, and the panel
// is a blank page -- with no login form, on the one configuration (password set)
// that needs one.
//
// The assertion is on Content-Type rather than status: index.html is also 200, so
// a status-only check passes while the panel is dead. The body-length comparison
// is the second half of the same point.
func TestUnauthenticatedAssetIsServedAsJavaScript(t *testing.T) {
	path := assetPath(t)
	s := newGuardServer(t, "127.0.0.1:9000", "hunter22")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:5000" // loopback, so the only reason to answer is the guard
	s.routes().ServeHTTP(rec, req)

	ct := rec.Header().Get("Content-Type")
	if !strings.Contains(ct, "javascript") {
		t.Fatalf("unauthenticated %s: Content-Type = %q, want javascript\n"+
			"body starts with: %.120q", path, ct, rec.Body.String())
	}
	if strings.Contains(strings.ToLower(rec.Body.String()), "<!doctype html>") {
		t.Fatal("asset request was answered with the SPA shell")
	}
	if rec.Body.Len() < 1024 {
		t.Fatalf("asset body is only %d bytes, looks like a fallback page", rec.Body.Len())
	}
}

// TestUnauthenticatedShellIsStillHtml: the fix must not break deep links. A route
// path still has to return the shell so the SPA can render the login view.
func TestUnauthenticatedShellIsStillHtml(t *testing.T) {
	if !webui.Built() {
		t.Fatal("no console build embedded; //go:embed all:dist should make this impossible")
	}
	s := newGuardServer(t, "127.0.0.1:9000", "hunter22")

	for _, path := range []string{"/", "/pool", "/settings/deep/link"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:5000"
		s.routes().ServeHTTP(rec, req)

		ct := rec.Header().Get("Content-Type")
		if !strings.Contains(ct, "text/html") {
			t.Errorf("%s: Content-Type = %q, want text/html", path, ct)
		}
		if !strings.Contains(strings.ToLower(rec.Body.String()), "<!doctype html>") {
			t.Errorf("%s: body is not the SPA shell: %.120q", path, rec.Body.String())
		}
	}
}

// TestUnauthenticatedAPIStillGetsJSON401: the asset branch must not swallow the
// API contract. A client polling /api/pool while logged out has to keep getting a
// machine-readable 401 and not a page.
func TestUnauthenticatedAPIStillGetsJSON401(t *testing.T) {
	s := newGuardServer(t, "127.0.0.1:9000", "hunter22")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/pool", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	s.routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "json") {
		t.Errorf("Content-Type = %q, want json", ct)
	}
}

// TestAuthenticatedAssetUnchanged: the logged-in path must keep working. This is
// the control: it passes before and after the fix, so a failure here means the
// asset branch itself is broken rather than the auth logic.
func TestAuthenticatedAssetUnchanged(t *testing.T) {
	path := assetPath(t)
	s := newGuardServer(t, "127.0.0.1:9000", "hunter22")
	tok := loginCookie(t, s, "hunter22")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.AddCookie(tok)
	s.routes().ServeHTTP(rec, req)

	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("authenticated %s: Content-Type = %q", path, ct)
	}
}
