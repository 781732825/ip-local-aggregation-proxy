package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
)

// pullServer starts an HTTP server that serves body with the given status.
func pullServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// withFetchCfg builds a server whose live config carries a fetch URL and a working
// Apply, so the save-on-commit path can be exercised.
func newFetchTestServer(t *testing.T) (*Server, *config.Config) {
	t.Helper()
	s, _, _ := newFixedTestServer(t, nil)
	cfg := config.Default()
	s.console.currentCfg = func() *config.Config { return cfg }

	applied := 0
	s.Attach(Deps{
		Cfg: func() *config.Config { return cfg },
		Apply: func(c *config.Config) []string {
			applied++
			*cfg = *c
			return nil
		},
	})
	_ = applied
	return s, cfg
}

func doFetch(s *Server, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/fetch", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	s.handleFixedFetch(rec, req)
	return rec
}

// TestFixedFetchPreviewDoesNotCommit: an operator pasting a URL they have not tried
// must be able to see the parse result without touching the pool.
func TestFixedFetchPreviewDoesNotCommit(t *testing.T) {
	srv := pullServer(t, 200, "1.2.3.4:8080\n5.6.7.8:9090\n")
	s, cfg := newFetchTestServer(t)

	rec := doFetch(s, `{"url":"`+srv.URL+`/list","commit":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}

	var resp struct {
		OK      bool `json:"ok"`
		Preview bool `json:"preview"`
		Parsed  int  `json:"parsed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, rec.Body.String())
	}
	if !resp.OK || !resp.Preview {
		t.Errorf("resp = %+v, want ok:true preview:true", resp)
	}
	if resp.Parsed != 2 {
		t.Errorf("parsed = %d, want 2", resp.Parsed)
	}
	// Nothing added, no URL saved.
	if n := len(s.console.fx.List()); n != 0 {
		t.Errorf("preview added %d proxies", n)
	}
	if cfg.Fixed.FetchURL != "" {
		t.Errorf("preview saved the URL: %q", cfg.Fixed.FetchURL)
	}
}

// TestFixedFetchCommitAddsAndSavesURL.
func TestFixedFetchCommitAddsAndSavesURL(t *testing.T) {
	srv := pullServer(t, 200, "1.2.3.4:8080\n5.6.7.8:9090\n")
	s, cfg := newFetchTestServer(t)

	rec := doFetch(s, `{"url":"`+srv.URL+`/list","commit":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK      bool `json:"ok"`
		Added   int  `json:"added"`
		Updated int  `json:"updated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, rec.Body.String())
	}
	if !resp.OK || resp.Added != 2 {
		t.Fatalf("resp = %+v, want ok:true added:2 (body=%s)", resp, rec.Body.String())
	}
	if n := len(s.console.fx.List()); n != 2 {
		t.Errorf("pool has %d proxies, want 2", n)
	}
	// The address that worked is remembered, so 重新拉取 works next time.
	if cfg.Fixed.FetchURL != srv.URL+"/list" {
		t.Errorf("FetchURL = %q, want the URL that was used", cfg.Fixed.FetchURL)
	}
	// The file and the table agreeing is not enough: the proxy path reads the pool's
	// own view, so a pull that skips this push would leave the new proxies unused until
	// the next unrelated change.
	if n := poolPushes.Load(); n == 0 {
		t.Error("the pull did not refresh the pool's fixed view")
	}
}

// TestFixedFetchUsesSavedURLWhenOmitted is what lets the toolbar's 「重新拉取」 button
// send no body beyond commit.
func TestFixedFetchUsesSavedURLWhenOmitted(t *testing.T) {
	srv := pullServer(t, 200, "9.9.9.9:9999\n")
	s, cfg := newFetchTestServer(t)
	cfg.Fixed.FetchURL = srv.URL + "/saved"

	rec := doFetch(s, `{"commit":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Parsed int `json:"parsed"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Parsed != 1 {
		t.Errorf("parsed = %d; the saved URL was not used (body=%s)", resp.Parsed, rec.Body.String())
	}
}

// TestFixedFetchWithoutAnyURLIs400.
func TestFixedFetchWithoutAnyURLIs400(t *testing.T) {
	s, _ := newFetchTestServer(t)
	rec := doFetch(s, `{"commit":false}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// TestFixedFetchRejectsNonHTTPScheme: file:// here would turn the endpoint into a way
// to read local files through the panel.
func TestFixedFetchRejectsNonHTTPScheme(t *testing.T) {
	s, _ := newFetchTestServer(t)
	for _, u := range []string{"file:///c:/windows/win.ini", "ftp://h/x", "htp://typo/x", "//h/x"} {
		rec := doFetch(s, `{"url":"`+u+`","commit":false}`)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("url %q: status = %d, want 400 (body=%s)", u, rec.Code, rec.Body.String())
		}
	}
}

// TestFixedFetchNon2xxReportsStatusAndBodySnippet: the operator needs the provider's
// own words to tell "wrong URL" from "token expired" from "feed changed shape".
func TestFixedFetchNon2xxReportsStatusAndBodySnippet(t *testing.T) {
	srv := pullServer(t, 403, "forbidden: token expired")
	s, _ := newFetchTestServer(t)

	rec := doFetch(s, `{"url":"`+srv.URL+`/x","commit":false}`)
	if rec.Code != http.StatusOK {
		// A failed pull is a reportable result, not a server error: a 5xx would make
		// clients show a generic crash instead of the provider's message.
		t.Fatalf("status = %d, want 200 with ok:false (body=%s)", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK  bool   `json:"ok"`
		Err string `json:"err"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, rec.Body.String())
	}
	if resp.OK {
		t.Error("ok = true for a 403")
	}
	if !strings.Contains(resp.Err, "403") {
		t.Errorf("err does not name the status: %s", resp.Err)
	}
	if !strings.Contains(resp.Err, "token expired") {
		t.Errorf("err does not echo the provider's message: %s", resp.Err)
	}
}

// TestFixedFetchRedactsTheURLWhenTheConnectionFails is the transport-error path.
//
// This is the one that actually leaked: net/http's *url.Error embeds the whole request
// URL, and it is the only place the key appears without any body involved. A shorter
// version of this test used a 500 response instead -- the request succeeds there, so
// the *url.Error branch was never reached and the test stayed green with redaction
// removed.
func TestFixedFetchRedactsTheURLWhenTheConnectionFails(t *testing.T) {
	// Bind then close to get a port that refuses immediately.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := srv.URL + "/x?apikey=SUPERSECRET"
	srv.Close()

	s, _ := newFetchTestServer(t)
	rec := doFetch(s, `{"url":"`+deadURL+`","commit":false}`)

	if strings.Contains(rec.Body.String(), "SUPERSECRET") {
		t.Fatalf("the pull key leaked into the response: %s", rec.Body.String())
	}
	var resp struct {
		OK  bool   `json:"ok"`
		Err string `json:"err"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, rec.Body.String())
	}
	if resp.OK {
		t.Error("ok = true for an unreachable URL")
	}
}

// TestFixedFetchRedactsTheURLInTheEchoedErrorBody covers the other leak: a provider
// that reflects the request back in its error page.
func TestFixedFetchRedactsTheURLInTheEchoedErrorBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("denied: " + r.URL.String()))
	}))
	defer srv.Close()

	s, _ := newFetchTestServer(t)
	rec := doFetch(s, `{"url":"`+srv.URL+`/x?apikey=SUPERSECRET","commit":false}`)
	if strings.Contains(rec.Body.String(), "SUPERSECRET") {
		t.Fatalf("the pull key leaked through the echoed body: %s", rec.Body.String())
	}
}

// TestFixedFetchParsesJSONAndCSVUsingTheSameParser: the whole point of reusing
// fixed.Parse is that a feed in any of the import box's formats works.
func TestFixedFetchParsesJSONAndCSVUsingTheSameParser(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{"plain lines", "1.1.1.1:1\n2.2.2.2:2\n", 2},
		{"full urls", "http://1.1.1.1:1\nsocks5://2.2.2.2:2\n", 2},
		{"json array", `[{"ip":"1.1.1.1","port":1},{"ip":"2.2.2.2","port":2}]`, 2},
		{"csv with header", "ip,port\n1.1.1.1,1\n2.2.2.2,2\n", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := pullServer(t, 200, tc.body)
			s, _ := newFetchTestServer(t)
			rec := doFetch(s, `{"url":"`+srv.URL+`/f","commit":false}`)
			var resp struct {
				Parsed int `json:"parsed"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("not JSON: %v (%s)", err, rec.Body.String())
			}
			if resp.Parsed != tc.want {
				t.Errorf("parsed = %d, want %d (body=%s)", resp.Parsed, tc.want, rec.Body.String())
			}
		})
	}
}

// TestFixedFetchErrorBodyIsTruncated: an HTML error page can be megabytes, and echoing
// all of it into a toast helps nobody.
func TestFixedFetchErrorBodyIsTruncated(t *testing.T) {
	big := strings.Repeat("x", 5000)
	srv := pullServer(t, 500, big)
	s, _ := newFetchTestServer(t)

	rec := doFetch(s, `{"url":"`+srv.URL+`/f","commit":false}`)
	var resp struct {
		Err string `json:"err"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if len([]rune(resp.Err)) > 500 {
		t.Errorf("the error carries %d runes; the echo must be bounded", len([]rune(resp.Err)))
	}
}

// TestFixedFetchCommitNeverDeletesAbsentEntries: a feed that temporarily returns fewer
// lines (a hiccup, a partial page) must not be read as "the operator deleted the rest".
func TestFixedFetchCommitNeverDeletesAbsentEntries(t *testing.T) {
	s, _ := newFetchTestServer(t)
	// Pre-existing entries not in the feed.
	s.console.fx.Add([]fixed.Proxy{{Scheme: "http", Addr: "7.7.7.7:7777"}})

	srv := pullServer(t, 200, "1.2.3.4:8080\n")
	rec := doFetch(s, `{"url":"`+srv.URL+`/f","commit":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}

	if _, ok := s.console.fx.Get("http://7.7.7.7:7777"); !ok {
		t.Error("an entry absent from the feed was deleted; pulls must only add and update")
	}
	if _, ok := s.console.fx.Get("http://1.2.3.4:8080"); !ok {
		t.Error("the fetched entry was not added")
	}
}

// TestFixedFetchMergeCountsUpdates: re-pulling the same feed must report updates, not
// duplicate additions.
func TestFixedFetchMergeCountsUpdates(t *testing.T) {
	srv := pullServer(t, 200, "1.2.3.4:8080\n")
	s, _ := newFetchTestServer(t)

	doFetch(s, `{"url":"`+srv.URL+`/f","commit":true}`)
	rec := doFetch(s, `{"url":"`+srv.URL+`/f","commit":true}`)

	var resp struct {
		Added   int `json:"added"`
		Updated int `json:"updated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, rec.Body.String())
	}
	if resp.Added != 0 || resp.Updated != 1 {
		t.Errorf("added/updated = %d/%d, want 0/1", resp.Added, resp.Updated)
	}
	if n := len(s.console.fx.List()); n != 1 {
		t.Errorf("pool has %d entries after a re-pull, want 1", n)
	}
}

// TestFixedFetchRequiresPost.
func TestFixedFetchRequiresPost(t *testing.T) {
	s, _ := newFetchTestServer(t)
	rec := httptest.NewRecorder()
	s.handleFixedFetch(rec, httptest.NewRequest(http.MethodGet, "/api/fixed/fetch", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}

// TestSettingsExposeFetchURL: the panel prefills its input from here.
func TestSettingsExposeFetchURL(t *testing.T) {
	cfg := config.Default()
	cfg.Fixed.FetchURL = "http://example.test/list"
	v := viewOf(cfg)
	if v.Fixed.FetchURL == nil || *v.Fixed.FetchURL != cfg.Fixed.FetchURL {
		t.Errorf("viewOf dropped fixed.fetch_url: %+v", v.Fixed.FetchURL)
	}
}

// TestFetchURLIsValidatedOnSave: a typo'd URL is caught at save time rather than when
// the operator clicks 重新拉取.
func TestFetchURLIsValidatedOnSave(t *testing.T) {
	for _, bad := range []string{"not a url", "ftp://h/x", "http://", "file:///c:/x"} {
		c := config.Default()
		c.Fixed.FetchURL = bad
		if err := c.Validate(); err == nil {
			t.Errorf("fetch_url %q was accepted", bad)
		}
	}
	for _, good := range []string{"", "http://h/list", "https://h:8443/a/b?x=1"} {
		c := config.Default()
		c.Fixed.FetchURL = good
		c.Normalize()
		if err := c.Validate(); err != nil {
			t.Errorf("fetch_url %q was rejected: %v", good, err)
		}
	}
}
