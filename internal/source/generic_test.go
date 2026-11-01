package source

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/config"
)

func newSource(t *testing.T, url string, p config.Parse) *Generic {
	t.Helper()
	g, err := NewGeneric(config.Source{
		Name: "test", Scheme: "http", URL: url, Parse: p, Timeout: config.Duration{Duration: 3 * time.Second},
		TTL: config.Duration{Duration: 30 * time.Minute},
	})
	if err != nil {
		t.Fatalf("NewGeneric: %v", err)
	}
	return g
}

func TestFetchLinesWithNum(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Write([]byte("1.2.3.4:8080\r\n5.6.7.8:9090\r\n"))
	}))
	defer srv.Close()

	g := newSource(t, srv.URL+"/get?num={num}&so=1", config.Parse{
		Kind:  "lines",
		Regex: `(\d{1,3}(?:\.\d{1,3}){3}):(\d+)`,
	})
	list, err := g.Fetch(context.Background(), 7)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !strings.Contains(gotQuery, "num=7") {
		t.Errorf("query = %q, want num=7 substituted", gotQuery)
	}
	if len(list) != 2 {
		t.Fatalf("got %d proxies, want 2", len(list))
	}
	if list[0].Addr != "1.2.3.4:8080" || list[1].Addr != "5.6.7.8:9090" {
		t.Errorf("unexpected addresses: %v", []string{list[0].Addr, list[1].Addr})
	}
	if list[0].Scheme != "http" || list[0].Source != "test" {
		t.Errorf("metadata lost: %+v", list[0])
	}
}

func TestFetchSeparatorsAndDedup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Mixed \r, \n and duplicates, with junk lines mixed in.
		w.Write([]byte("1.1.1.1:80\r2.2.2.2:81\n\n1.1.1.1:80\r\nnot-an-ip\r\n"))
	}))
	defer srv.Close()

	g := newSource(t, srv.URL, config.Parse{Kind: "lines", Regex: `(\d{1,3}(?:\.\d{1,3}){3}):(\d+)`})
	list, err := g.Fetch(context.Background(), 5)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("got %d, want 2 (deduped, junk dropped): %+v", len(list), list)
	}
}

func TestFetchWhitelistErrorSurfacesIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("DB1.请先添加白名单：203.0.113.9"))
	}))
	defer srv.Close()

	g := newSource(t, srv.URL, config.Parse{
		Kind:          "lines",
		ErrorPatterns: []string{`^DB1\.`, `^Err:`},
	})
	_, err := g.Fetch(context.Background(), 1)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "203.0.113.9") {
		t.Errorf("error must surface the detected IP, got: %v", err)
	}
	if !strings.Contains(err.Error(), "白名单") {
		t.Errorf("error must carry the provider text, got: %v", err)
	}
}

func TestFetchHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("boom"))
	}))
	defer srv.Close()

	g := newSource(t, srv.URL, config.Parse{Kind: "lines"})
	if _, err := g.Fetch(context.Background(), 1); err == nil {
		t.Fatal("expected error on HTTP 500")
	}
}

func TestFetchEmptyBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("   \n\n"))
	}))
	defer srv.Close()

	g := newSource(t, srv.URL, config.Parse{Kind: "lines"})
	if _, err := g.Fetch(context.Background(), 1); err == nil {
		t.Fatal("expected error on empty body")
	}
}

func TestFetchJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{"list":[{"ip":"9.9.9.9","port":3128},{"ip":"8.8.8.8","port":"8081"}]}}`))
	}))
	defer srv.Close()

	g := newSource(t, srv.URL, config.Parse{
		Kind: "json",
		JSON: &config.JSONParse{List: "data.list[*]", IP: "ip", Port: "port"},
	})
	list, err := g.Fetch(context.Background(), 2)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(list) != 2 || list[0].Addr != "9.9.9.9:3128" || list[1].Addr != "8.8.8.8:8081" {
		t.Fatalf("unexpected: %+v", list)
	}
}

func TestFetchJSONBadBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>nope</html>"))
	}))
	defer srv.Close()

	g := newSource(t, srv.URL, config.Parse{Kind: "json"})
	if _, err := g.Fetch(context.Background(), 1); err == nil {
		t.Fatal("expected JSON parse error")
	}
}

func TestRedactHidesVKey(t *testing.T) {
	out := Redact("http://api.example/GetIp.aspx?uid=1&vkey=SECRET&num=5")
	if strings.Contains(out, "SECRET") {
		t.Errorf("vkey leaked: %s", out)
	}
	if !strings.Contains(out, "uid=1") {
		t.Errorf("non-secret params should survive: %s", out)
	}
}

func TestCompileSkipsDisabled(t *testing.T) {
	on, off := true, false
	srcs, err := Compile([]config.Source{
		{Name: "on", Enabled: &on, Scheme: "http", URL: "http://x"},
		{Name: "off", Enabled: &off, Scheme: "http", URL: "http://y"},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(srcs) != 1 || srcs[0].Name() != "on" {
		t.Fatalf("got %d sources: %+v", len(srcs), srcs)
	}
}

// TestNewGenericRejectsUnusableURL pins construction-time validation.
//
// A source with an unparseable URL used to compile fine and fail on every refill, so the
// operator saw "构造请求失败" minutes after saving a setting that looked accepted. The
// wizard and the settings page both validate through Compile, so rejecting here means
// rejecting at the form.
func TestNewGenericRejectsUnusableURL(t *testing.T) {
	bad := map[string]string{
		"empty":        "",
		"blank":        "   ",
		"no scheme":    "provider.example/api?num={num}",
		"wrong scheme": "ftp://provider.example/api",
		"unparseable":  "http://provider.example/\x00bad",
	}
	for name, u := range bad {
		t.Run(name, func(t *testing.T) {
			s := config.Default().Sources
			_ = s
			cfg := config.Source{Name: "s", Type: "generic", URL: u, Scheme: "http"}
			if _, err := NewGeneric(cfg); err == nil {
				t.Errorf("NewGeneric accepted URL %q; it would fail on the first refill "+
					"instead of at the form", u)
			}
		})
	}

	t.Run("a {num} placeholder is fine anywhere", func(t *testing.T) {
		for _, u := range []string{
			"http://p.example/api?num={num}",
			"https://p.example/api?num={num}&fmt=json",
			"http://p.example/{num}/list",
		} {
			cfg := config.Source{Name: "s", Type: "generic", URL: u, Scheme: "http"}
			if _, err := NewGeneric(cfg); err != nil {
				t.Errorf("NewGeneric rejected a usable URL %q: %v", u, err)
			}
		}
	})
}
