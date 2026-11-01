package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"io"
	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/pool"
	"ipproxy/internal/source"
	"ipproxy/internal/store"
	"log/slog"
)

// newSourcesServer builds a Server with a real store and a live pool, so the
// hot-swap path is exercised rather than mocked.
func newSourcesServer(t *testing.T) (*Server, *pool.Pool, **config.Config) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "sources.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	cur := config.Default()
	on := true
	cur.Sources = []config.Source{{
		Name: "orig", Type: "generic", Enabled: &on, Scheme: "http",
		URL: "http://127.0.0.1:1/f?num={num}", Parse: config.Parse{Kind: "lines"},
	}}
	cur.Normalize()

	holder := &cur
	cfgFn := func() *config.Config { return *holder }

	p := pool.New(cur.Pool, cur.Cost, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(p.Stop)

	s := New(cur.Server, p, nil, nil, nil)
	s.Attach(Deps{
		Cfg: cfgFn,
		Apply: func(c *config.Config) []string {
			*holder = c
			p.SetSources(enabledSources(c.Sources))
			return nil
		},
	})
	s.WithConsole(NewConsole(st, nil, fixed.NewChecker(), NewPidRules()))
	return s, p, holder
}

// enabledSources mirrors what main does when it pushes settings to the pool.
func enabledSources(srcs []config.Source) []source.Source {
	var out []source.Source
	for _, c := range srcs {
		if c.Enabled != nil && !*c.Enabled {
			continue
		}
		g, err := source.NewGeneric(c)
		if err != nil {
			continue
		}
		out = append(out, g)
	}
	return out
}

func sourcesReq(t *testing.T, s *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSources(rec, r)
	return rec
}

// TestSourcesListRoundTrips: GET must return what the config holds, in the panel's
// shape.
func TestSourcesListRoundTrips(t *testing.T) {
	s, _, _ := newSourcesServer(t)
	rec := sourcesReq(t, s, http.MethodGet, "/api/sources", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var body struct {
		Sources []struct {
			Name    string `json:"name"`
			Scheme  string `json:"scheme"`
			URL     string `json:"url"`
			Enabled *bool  `json:"enabled"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Sources) != 1 || body.Sources[0].Name != "orig" {
		t.Fatalf("sources = %+v", body.Sources)
	}
	if body.Sources[0].Enabled == nil || !*body.Sources[0].Enabled {
		t.Error("enabled was not reported")
	}
}

// TestSourcesReplaceIsWholeList: PUT replaces rather than appends, which is what
// the form submits.
func TestSourcesReplaceIsWholeList(t *testing.T) {
	s, _, holder := newSourcesServer(t)
	body := `{"sources":[
		{"name":"a","scheme":"http","url":"http://127.0.0.1:1/a?num={num}","parse":{"kind":"lines"}},
		{"name":"b","scheme":"socks5","url":"http://127.0.0.1:1/b?num={num}","parse":{"kind":"lines"}}
	]}`
	rec := sourcesReq(t, s, http.MethodPut, "/api/sources", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	if got := len((*holder).Sources); got != 2 {
		t.Fatalf("config has %d sources, want 2 (replace, not append)", got)
	}
	names := []string{(*holder).Sources[0].Name, (*holder).Sources[1].Name}
	if names[0] != "a" || names[1] != "b" {
		t.Errorf("names = %v", names)
	}
}

// TestSourcesDefaultsAreFilled: a form that only types name + url must still
// produce a source that validates. This is the difference between a usable form and
// one that makes the operator guess which field config wants.
func TestSourcesDefaultsAreFilled(t *testing.T) {
	s, _, holder := newSourcesServer(t)
	body := `{"sources":[{"name":"min","url":"http://127.0.0.1:1/m?num={num}"}]}`
	rec := sourcesReq(t, s, http.MethodPut, "/api/sources", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	got := (*holder).Sources[0]
	if got.Scheme != "http" {
		t.Errorf("scheme = %q, want the http default", got.Scheme)
	}
	if got.Parse.Kind != "lines" {
		t.Errorf("parse.kind = %q, want the lines default", got.Parse.Kind)
	}
	if got.Type != "generic" {
		t.Errorf("type = %q, want generic", got.Type)
	}
}

// TestSourcesRejectBadScheme proves the save path validates, so a form submission
// cannot store something the pool would later fail on.
func TestSourcesRejectBadScheme(t *testing.T) {
	s, _, holder := newSourcesServer(t)
	before := len((*holder).Sources)
	body := `{"sources":[{"name":"bad","scheme":"ftp","url":"http://x/","parse":{"kind":"lines"}}]}`
	rec := sourcesReq(t, s, http.MethodPut, "/api/sources", body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body %s", rec.Code, rec.Body.String())
	}
	if len((*holder).Sources) != before {
		t.Error("a rejected source list was applied anyway")
	}
}

// TestSourcesRejectBadRegex.
func TestSourcesRejectBadRegex(t *testing.T) {
	s, _, _ := newSourcesServer(t)
	body := `{"sources":[{"name":"r","url":"http://x/","parse":{"kind":"regex","regex":"([unclosed"}}]}`
	rec := sourcesReq(t, s, http.MethodPut, "/api/sources", body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// TestSourcesDeleteOneAndAll.
func TestSourcesDeleteOneAndAll(t *testing.T) {
	s, _, holder := newSourcesServer(t)
	body := `{"sources":[
		{"name":"a","url":"http://127.0.0.1:1/a?num={num}"},
		{"name":"b","url":"http://127.0.0.1:1/b?num={num}"}
	]}`
	if rec := sourcesReq(t, s, http.MethodPut, "/api/sources", body); rec.Code != http.StatusOK {
		t.Fatalf("seed: %d %s", rec.Code, rec.Body.String())
	}

	if rec := sourcesReq(t, s, http.MethodDelete, "/api/sources?name=a", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete one: %d %s", rec.Code, rec.Body.String())
	}
	if got := len((*holder).Sources); got != 1 || (*holder).Sources[0].Name != "b" {
		t.Fatalf("after deleting a: %+v", (*holder).Sources)
	}

	if rec := sourcesReq(t, s, http.MethodDelete, "/api/sources", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete all: %d %s", rec.Code, rec.Body.String())
	}
	if got := len((*holder).Sources); got != 0 {
		t.Fatalf("after deleting all: %d sources remain", got)
	}
}

// TestSourcesDeleteUnknownIs404.
func TestSourcesDeleteUnknownIs404(t *testing.T) {
	s, _, _ := newSourcesServer(t)
	if rec := sourcesReq(t, s, http.MethodDelete, "/api/sources?name=nope", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

// TestSourcesHotSwapReachesThePool is the point of the whole feature: saving must
// change what the pool extracts from, without a restart.
func TestSourcesHotSwapReachesThePool(t *testing.T) {
	s, p, _ := newSourcesServer(t)
	body := `{"sources":[{"name":"fresh","url":"http://127.0.0.1:1/fresh?num={num}"}]}`
	if rec := sourcesReq(t, s, http.MethodPut, "/api/sources", body); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	got := p.Sources()
	if len(got) != 1 {
		t.Fatalf("pool has %d sources, want 1", len(got))
	}
	if got[0].Name() != "fresh" {
		t.Errorf("pool source name = %q, want fresh", got[0].Name())
	}
}

// TestSourceTestReportsProviderText: the endpoint's whole purpose is showing the
// provider's own words when extraction fails.
func TestSourceTestReportsProviderText(t *testing.T) {
	s, _, _ := newSourcesServer(t)

	// A local server that answers the way a real provider does when the caller is
	// not whitelisted.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "DB1.请先添加白名单")
	}))
	t.Cleanup(srv.Close)

	body, _ := json.Marshal(map[string]any{
		"source": map[string]any{
			"name": "probe", "scheme": "http", "enabled": true,
			"url": srv.URL + "/get?num={num}", "parse": map[string]any{"kind": "lines"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/sources/test", strings.NewReader(string(body)))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSourceTest(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if ok, _ := resp["ok"].(bool); ok {
		t.Error("ok = true for a failing extraction")
	}
	// The provider's text must reach the operator verbatim; a generic
	// "提取失败" is useless for diagnosing a whitelist problem.
	combined := resp["raw"].(string) + resp["error"].(string)
	if !strings.Contains(combined, "白名单") {
		t.Errorf("provider text was not reported: %+v", resp)
	}
}

// TestSourceTestSucceedsOnGoodSource: a working source returns a sample.
func TestSourceTestSucceedsOnGoodSource(t *testing.T) {
	s, _, _ := newSourcesServer(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "10.0.0.1:8080\n10.0.0.2:8080\n")
	}))
	t.Cleanup(srv.Close)

	body, _ := json.Marshal(map[string]any{
		"source": map[string]any{
			"name": "good", "scheme": "http", "enabled": true,
			"url": srv.URL + "/get?num={num}", "parse": map[string]any{"kind": "lines"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/sources/test", strings.NewReader(string(body)))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSourceTest(rec, req)

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if ok, _ := resp["ok"].(bool); !ok {
		t.Fatalf("ok = false: %+v", resp)
	}
	if n, _ := resp["count"].(float64); n < 1 {
		t.Errorf("count = %v, want at least 1", resp["count"])
	}
	if sample, _ := resp["sample"].([]any); len(sample) == 0 {
		t.Error("no sample returned")
	}
	// The cost disclosure has to be present: this endpoint really does bill.
	if note, _ := resp["note"].(string); !strings.Contains(note, "计费") {
		t.Errorf("note does not mention billing: %q", note)
	}
}

// TestSourceTestDoesNotPersist: testing must leave the config untouched.
func TestSourceTestDoesNotPersist(t *testing.T) {
	s, _, holder := newSourcesServer(t)
	before := len((*holder).Sources)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "10.0.0.1:1")
	}))
	t.Cleanup(srv.Close)

	body, _ := json.Marshal(map[string]any{
		"source": map[string]any{
			"name": "temp", "scheme": "http", "enabled": true,
			"url": srv.URL + "/get?num={num}", "parse": map[string]any{"kind": "lines"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/sources/test", strings.NewReader(string(body)))
	req.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	s.handleSourceTest(rec, req)

	if got := len((*holder).Sources); got != before {
		t.Errorf("a test changed the stored sources: %d -> %d", before, got)
	}
}

// TestSourceSaveReportsCompileFailure.
//
// applySources used to discard the []string that Deps.Apply returns. Apply is where
// source.Compile runs; when it fails (a bad regex, an unsupported parse kind) the pool
// keeps the OLD sources while the settings row is written. The panel printed a hardcoded
// 「提取源已保存并生效」, so the operator saw the new URL in the form and the old URL in the
// pool's error messages -- and had no way to tell which one was live.
//
// The endpoint must report the failure, and the frontend must not claim success (the Vue
// side is checked by TestSourceEditorDoesNotHardcodeSuccess).
func TestSourceSaveReportsCompileFailure(t *testing.T) {
	cur := validConfig()
	s := &Server{}
	s.Attach(Deps{
		Cfg: func() *config.Config { return cur },
		// Stand in for the real Apply: persist, but report that the pool kept the old
		// compiled sources.
		Apply: func(c *config.Config) []string {
			cur = c
			return []string{"sources（编译失败，请检查 URL 与解析规则）"}
		},
	})

	// A source that passes Validate. The point is not which input makes Compile fail --
	// Validate catches the obvious ones before Apply is ever reached -- but that whatever
	// Apply reports is handed back to the caller instead of being dropped.
	body := `{"sources":[{"name":"s","type":"generic","url":"http://h/f?num={num}","scheme":"http","enabled":true,"parse":{"kind":"lines"}}]}`
	req := httptest.NewRequest(http.MethodPut, "/api/sources", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSources(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (the settings row IS saved): %s", rec.Code, rec.Body.String())
	}
	var res struct {
		OK          bool     `json:"ok"`
		NeedRestart []string `json:"need_restart"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v\n%s", err, rec.Body.String())
	}
	if !res.OK {
		t.Error("ok = false, want true")
	}
	if len(res.NeedRestart) == 0 {
		t.Fatal("need_restart is empty although the pool kept the old sources; " +
			"the panel would report that the new sources took effect")
	}
	if !strings.Contains(res.NeedRestart[0], "编译失败") {
		t.Errorf("need_restart = %v, does not explain what failed", res.NeedRestart)
	}
}

// TestSourceEditorDoesNotHardcodeSuccess.
//
// The reporting above is useless if the component ignores it. A Go test cannot run Vue, so
// this checks the one thing that is checkable: SourcesEditor must branch on need_restart
// before printing the success wording.
func TestSourceEditorDoesNotHardcodeSuccess(t *testing.T) {
	src := mustReadFile(t, filepath.Join("..", "..", "web", "src", "components", "SourcesEditor.vue"))
	if !strings.Contains(src, "need_restart") {
		t.Error("SourcesEditor.vue never reads need_restart; a failed hot-apply would " +
			"still be reported as 「提取源已保存并生效」")
	}
	// The branch must come before the success message, not after it.
	iNr := strings.Index(src, "need_restart")
	iOk := strings.Index(src, "提取源已保存并生效")
	if iNr < 0 || iOk < 0 || iNr > iOk {
		t.Errorf("need_restart is checked after the success message (need_restart@%d, success@%d)", iNr, iOk)
	}
}

// TestDeleteFixedCleansMetadataBeforeFile.
//
// The file is the only place a fixed proxy's address and credentials are stored; the
// database holds metadata only. Deleting used to remove from the file first and then from
// the database, and the file write cannot be rolled back. A database failure therefore
// left the operator with "操作失败" on screen and the address already gone from disk -- the
// one irreversible half of the operation had run.
//
// The recoverable order is the reverse: batch-delete the metadata (transactional), then
// rewrite the file. A file failure then leaves the addresses intact and only loses
// metadata, which buildFixedRows re-creates with defaults.
func TestDeleteFixedCleansMetadataBeforeFile(t *testing.T) {
	src := mustReadFile(t, "console.go")
	iMeta := strings.Index(src, "c.st.DeleteFixedMetaBatch(keys)")
	iFile := strings.Index(src, "c.fx.Remove(keys)")
	if iMeta < 0 || iFile < 0 {
		t.Fatal("could not locate the two delete steps in deleteFixed")
	}
	if iMeta > iFile {
		t.Errorf("metadata delete (offset %d) happens AFTER the file removal (offset %d); "+
			"a database failure would leave the address already deleted from the only "+
			"place it is stored", iMeta, iFile)
	}
	// The function must also not flush before removing, or the order above is cosmetic.
	iFlush := strings.Index(src, "c.fx.FlushNow()")
	if iFlush >= 0 && iFlush < iMeta {
		t.Errorf("FlushNow (offset %d) still runs before the metadata delete (offset %d)", iFlush, iMeta)
	}
}

// TestDeleteFixedWithNoMatchingKeysFails: a stale tab must not get a success message for
// work that did not happen.
func TestDeleteFixedWithNoMatchingKeysFails(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	fx, err := fixed.NewStore(filepath.Join(dir, "fixed_proxies.txt"), 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	c := NewConsole(st, fx, fixed.NewChecker(), NewPidRules())
	c.fx.Add([]fixed.Proxy{{Scheme: "http", Addr: "10.0.0.1:8080"}})

	if err := c.deleteFixed([]string{"http://10.99.99.99:1"}); err == nil {
		t.Fatal("deleting a key that does not exist returned nil; the panel would report success")
	}
	// And the real entry must be untouched.
	if _, ok := c.fx.Get("http://10.0.0.1:8080"); !ok {
		t.Error("an unrelated entry disappeared")
	}
}

// TestSourceEditorMaterialisesJSONSelector.
//
// Choosing the json parse mode rendered a null dereference. The four key-name inputs bind
// to s.parse.json.<field>, and parse.json is null until something creates it. The template
// also hid those inputs behind v-if="s.parse.kind === 'json'", so selecting json showed a
// warning telling the operator to fill in key names, with no input to fill: the mode was
// unusable and the form threw in the console.
//
// A Go test cannot mount the component, so it asserts the structural property that makes
// the mode usable: the select must go through setParseKind, and that function must
// construct the object.
func TestSourceEditorMaterialisesJSONSelector(t *testing.T) {
	src := mustReadFile(t, filepath.Join("..", "..", "web", "src", "components", "SourcesEditor.vue"))

	if !strings.Contains(src, "setParseKind") {
		t.Fatal("SourcesEditor.vue has no setParseKind; selecting the json mode cannot create the object the inputs bind to")
	}
	i := strings.Index(src, "function setParseKind(")
	if i < 0 {
		t.Fatal("setParseKind is referenced but not defined")
	}
	body := src[i:]
	if j := strings.Index(body, "\n}\n"); j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "parse.json =") {
		t.Errorf("setParseKind does not create parse.json; the json inputs would still bind to null:\n%s", body)
	}
	// The select must not bind v-model directly to kind any more, or setParseKind never
	// runs and the old behaviour is back.
	if strings.Contains(src, `v-model="s.parse.kind"`) {
		t.Error("the parse-kind select still uses v-model; setParseKind is bypassed")
	}
}

// TestJSONParseWithEmptyListReturnsWholeDocument records what an empty `list` actually
// does, because the panel's warning text asserts it. lookupPath returns the document
// itself for an empty path, so a provider that returns a bare array still parses. The
// warning must not claim "留空一定失败".
//
// Exercised through a real HTTP round trip because parseJSON is unexported: the source
// package's own tests cover the parser, and what matters here is the claim the panel makes
// about it.
func TestJSONParseWithEmptyListReturnsWholeDocument(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`["1.2.3.4:8080","5.6.7.8:3128"]`))
	}))
	defer srv.Close()

	g, err := source.NewGeneric(config.Source{
		Name: "s", Type: "generic", URL: srv.URL + "/get?num={num}", Scheme: "http",
		Parse: config.Parse{Kind: "json", JSON: &config.JSONParse{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	px, err := g.Fetch(context.Background(), 1)
	if err != nil {
		t.Fatalf("a bare JSON array with an empty list path should parse: %v", err)
	}
	if len(px) != 2 {
		t.Errorf("parsed %d addresses, want 2 (empty list path means the document itself)", len(px))
	}
}
