package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHandlerRefusesPathTraversal.
//
// The handler cleans the URL path and then hands the request to
// http.FileServer(http.FS(sub)). Both layers are supposed to refuse escapes, which is
// exactly why this needs a test rather than an assumption: the handler also serves
// index.html for anything it cannot find, so a traversal attempt that silently falls
// through to the SPA would look harmless in a browser while the asset layer is the thing
// that actually decides. If a future refactor replaces the embed.FS with an os.DirFS --
// reasonable for a "serve the built files from disk" mode -- the containment guarantee
// changes, and this test is what would notice.
func TestHandlerRefusesPathTraversal(t *testing.T) {
	if !Built() {
		t.Skip("no embedded console build; nothing to serve")
	}
	h := Handler()

	for _, p := range []string{
		"/../go.mod",
		"/../../go.mod",
		"/assets/../../go.mod",
		"/..%2f..%2fgo.mod",
		"/%2e%2e/%2e%2e/go.mod",
		"/....//go.mod",
	} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		body, _ := io.ReadAll(rec.Body)
		if rec.Code == http.StatusOK && strings.Contains(string(body), "module ipproxy") {
			t.Errorf("%s returned the source tree (status %d); traversal is not contained", p, rec.Code)
		}
	}
}

// TestHandlerServesIndexForDeepLinks is the behaviour the traversal handling must not
// break: a hard refresh on /pool has to return the SPA shell, not a 404.
func TestHandlerServesIndexForDeepLinks(t *testing.T) {
	if !Built() {
		t.Skip("no embedded console build")
	}
	h := Handler()

	req := httptest.NewRequest(http.MethodGet, "/pool", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("/pool = %d, want 200", rec.Code)
	}
	ct := rec.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "text/html") {
		t.Errorf("/pool Content-Type = %q, want text/html", ct)
	}
	body, _ := io.ReadAll(rec.Body)
	if !strings.Contains(strings.ToLower(string(body)), "<!doctype html") {
		t.Errorf("/pool did not return an HTML document")
	}
}

// TestHandlerDoesNotCacheIndex: the shell must not be cached or a rebuilt console keeps
// serving an old bundle that references assets which no longer exist.
func TestHandlerDoesNotCacheIndex(t *testing.T) {
	if !Built() {
		t.Skip("no embedded console build")
	}
	h := Handler()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if cc := rec.Header().Get("Cache-Control"); strings.Contains(cc, "immutable") {
		t.Errorf("index.html is served with Cache-Control %q; a rebuild would not be picked up", cc)
	}
}
