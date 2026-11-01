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

// TestRedactCoversProviderCredentialNames is the regression test for a live API key
// reaching the browser and the log.
//
// The old implementation matched five exact parameter names (vkey, key, token, pass,
// password). Providers name their keys freely, so api_key / appkey / secretkey /
// access_token / sign all went out in cleartext -- through pool.last_fetch_err into
// GET /api/pool.
func TestRedactCoversProviderCredentialNames(t *testing.T) {
	cases := []struct {
		raw    string
		secret string
	}{
		{"http://h/get?num=1&vkey=SECRET1", "SECRET1"},
		{"http://h/get?api_key=SECRET2", "SECRET2"},
		{"http://h/get?appkey=SECRET3", "SECRET3"},
		{"http://h/get?secretkey=SECRET4", "SECRET4"},
		{"http://h/get?access_token=SECRET5", "SECRET5"},
		{"http://h/get?accesskey=SECRET6", "SECRET6"},
		{"http://h/get?sign=SECRET7", "SECRET7"},
		{"http://h/get?password=SECRET8", "SECRET8"},
		{"http://h/get?pwd=SECRET9", "SECRET9"},
		{"http://h/get?auth=SECRET10", "SECRET10"},
		{"http://h/get?credential=SECRET11", "SECRET11"},
		// Case must not matter: providers mix CamelCase and lower-case.
		{"http://h/get?Api_Key=SECRET12", "SECRET12"},
	}
	for _, tc := range cases {
		got := Redact(tc.raw)
		if strings.Contains(got, tc.secret) {
			t.Errorf("Redact(%q) leaked the secret: %q", tc.raw, got)
		}
	}
}

// TestRedactKeepsHarmlessParameters: over-redacting every parameter would make the
// logged URL useless for diagnosis, and {num} is what an operator checks first.
func TestRedactKeepsHarmlessParameters(t *testing.T) {
	got := Redact("http://h/get?num=10&type=txt&vkey=S")
	if !strings.Contains(got, "num=10") {
		t.Errorf("num was redacted: %q", got)
	}
	if !strings.Contains(got, "type=txt") {
		t.Errorf("type was redacted: %q", got)
	}
	if strings.Contains(got, "vkey=S") {
		t.Errorf("vkey was not redacted: %q", got)
	}
}

// TestRedactHidesUserinfoPasswordKeepsUsername: the username is needed to diagnose
// "wrong account", the password never is.
func TestRedactHidesUserinfoPasswordKeepsUsername(t *testing.T) {
	got := Redact("http://alice:hunter2@h/get?num=1")
	if strings.Contains(got, "hunter2") {
		t.Errorf("password leaked: %q", got)
	}
	if !strings.Contains(got, "alice") {
		t.Errorf("username was removed, which makes the log undiagnosable: %q", got)
	}
}

// TestRedactTextHandlesURLsInsideSentences is the core of the fix.
//
// net/http's *url.Error formats as `Get "http://...": dial tcp ...`, so the leak was
// never a bare URL handed to a logger -- it was a URL embedded in prose. Redacting
// only at call sites that know they hold a URL misses every error path.
func TestRedactTextHandlesURLsInsideSentences(t *testing.T) {
	in := `Get "http://h/get?num=1&vkey=SECRET": dial tcp 127.0.0.1:9: connectex: refused`
	got := RedactText(in)
	if strings.Contains(got, "SECRET") {
		t.Fatalf("secret survived RedactText: %q", got)
	}
	// The surrounding sentence must survive, or the error stops being readable.
	if !strings.Contains(got, "dial tcp 127.0.0.1:9") {
		t.Errorf("RedactText destroyed the diagnostic text: %q", got)
	}
	if !strings.Contains(got, "Get ") {
		t.Errorf("RedactText destroyed the operation name: %q", got)
	}
}

// TestRedactTextLeavesPlainTextAlone: the fast path must not rewrite messages that
// contain no URL at all.
func TestRedactTextLeavesPlainTextAlone(t *testing.T) {
	for _, in := range []string{
		"提取接口返回内容里没有可识别的 ip:port",
		"DB1.请先添加白名单：1.2.3.4",
		"",
	} {
		if got := RedactText(in); got != in {
			t.Errorf("RedactText(%q) = %q, want unchanged", in, got)
		}
	}
}

// TestRedactTextTrimsTrailingPunctuation: a URL at the end of a sentence picks up the
// period, which would otherwise become part of the last query value (and, for a key,
// make the masked value look unmasked).
func TestRedactTextTrimsTrailingPunctuation(t *testing.T) {
	got := RedactText("failed to reach http://h/get?vkey=S.")
	if strings.Contains(got, "S.") || strings.Contains(got, "S=") {
		t.Errorf("secret leaked: %q", got)
	}
	if strings.Contains(got, "***.") {
		t.Errorf("the trailing period became part of the redacted value: %q", got)
	}
}

// TestFetchErrorDoesNotLeakTheKey is the end-to-end assertion on the real code path:
// a fetch that fails must not put the key into the Error the panel displays.
//
// The address is closed rather than unroutable so the failure is immediate, and the
// URL carries a realistic provider key.
func TestFetchErrorDoesNotLeakTheKey(t *testing.T) {
	// A port that nothing listens on: bind then close to get a free, refused port.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := srv.URL + "/get?num={num}&vkey=TOPSECRETVALUE"
	srv.Close()

	g, err := NewGeneric(config.Source{
		Name: "leaky", Scheme: "http", URL: deadURL,
		Timeout: config.Duration{Duration: 2 * time.Second},
		Parse:   config.Parse{Kind: "lines"},
	})
	if err != nil {
		t.Fatalf("NewGeneric: %v", err)
	}

	_, ferr := g.Fetch(context.Background(), 1)
	if ferr == nil {
		t.Fatal("fetch against a closed server succeeded")
	}
	msg := ferr.Error()
	if strings.Contains(msg, "TOPSECRETVALUE") {
		t.Fatalf("the extraction key leaked into the error shown to the operator: %s", msg)
	}
}

// TestFetchNon200DoesNotLeakTheKey covers the body-echo path: a 403 page is echoed
// back for diagnosis, and the echo must be redacted too.
func TestFetchNon200DoesNotLeakTheKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		// A provider that echoes the request URL back in its error page.
		_, _ = w.Write([]byte("denied: " + r.URL.String()))
	}))
	defer srv.Close()

	g, err := NewGeneric(config.Source{
		Name: "echo", Scheme: "http", URL: srv.URL + "/get?num={num}&secretkey=HIDDEN123",
		Timeout: config.Duration{Duration: 5 * time.Second},
		Parse:   config.Parse{Kind: "lines"},
	})
	if err != nil {
		t.Fatalf("NewGeneric: %v", err)
	}
	_, ferr := g.Fetch(context.Background(), 1)
	if ferr == nil {
		t.Fatal("a 403 response was accepted")
	}
	if strings.Contains(ferr.Error(), "HIDDEN123") {
		t.Fatalf("the key leaked through the echoed error body: %s", ferr.Error())
	}
	if !strings.Contains(ferr.Error(), "403") {
		t.Errorf("the status code is missing from the error: %s", ferr.Error())
	}
}
