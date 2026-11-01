package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ipproxy/internal/config"
)

// sampleConfig is a configuration with every kind of secret this file has to handle.
func sampleConfig() *config.Config {
	on := true
	cfg := config.Default()
	cfg.Server.Auth = config.Auth{
		Enabled: true, Username: "proxyuser", Password: "upstream-secret",
	}
	cfg.Server.Admin.MetricsToken = "scrape-secret"
	cfg.Sources = []config.Source{{
		Name: "provider", Type: "generic", Scheme: "http", Enabled: &on,
		URL:     "https://api.provider.test/get?num={num}&vkey=SUPERSECRET&format=json",
		Headers: map[string]string{"Authorization": "Bearer HEADERSECRET"},
	}}
	cfg.Transparent.DevExcludeNames = []string{"dev-only.exe"}
	cfg.Normalize()
	return cfg
}

// TestExportRedactsEverySecret drives the actual export path and greps the bytes.
//
// A redaction test that checks the struct is worthless: the leak happens when the document
// is serialised, and a field added later would pass a struct-level assertion while appearing
// in the file. This asserts on what a file on disk would contain.
func TestExportRedactsEverySecret(t *testing.T) {
	cfg := sampleConfig()
	s := New(cfg.Server, nil, nil, nil, nil)
	s.Attach(Deps{Cfg: func() *config.Config { return cfg }})

	rec := httptest.NewRecorder()
	s.handleConfigExport(rec, httptest.NewRequest(http.MethodGet, "/api/config/export", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("export = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()

	for _, secret := range []string{
		"upstream-secret", "scrape-secret", "SUPERSECRET", "HEADERSECRET",
	} {
		if strings.Contains(body, secret) {
			t.Errorf("exported file contains the secret %q:\n%s", secret, body)
		}
	}
	// Non-secret configuration must survive, or the file is useless.
	for _, keep := range []string{"proxyuser", "provider", "{num}", "format=json"} {
		if !strings.Contains(body, keep) {
			t.Errorf("exported file dropped %q; redaction is too broad to be useful", keep)
		}
	}
	// The download has to be a download.
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Errorf("Content-Disposition = %q, want an attachment", cd)
	}
}

// TestExportListsWhatItRemoved: an operator opening the file has to know which values are
// placeholders, and the importer uses the same list.
func TestExportListsWhatItRemoved(t *testing.T) {
	doc := RedactForExport(sampleConfig())
	if len(doc.Redacted) == 0 {
		t.Fatal("nothing was reported as redacted even though secrets were present")
	}
	joined := strings.Join(doc.Redacted, " ")
	for _, want := range []string{"server.auth.password", "metrics_token", "sources[provider].url"} {
		if !strings.Contains(joined, want) {
			t.Errorf("redacted list %v does not mention %q", doc.Redacted, want)
		}
	}
	if doc.Version != exportVersion {
		t.Errorf("Version = %d, want %d", doc.Version, exportVersion)
	}
}

// TestImportKeepsLocalSecrets is the contract that makes sharing a file safe.
//
// The obvious implementation -- decode the document and store it -- writes the literal
// "__REDACTED__" into the password field on the receiving machine, which then fails every
// login while looking like it has a password set.
func TestImportKeepsLocalSecrets(t *testing.T) {
	base := config.Default()
	base.Server.Auth = config.Auth{Enabled: true, Username: "local", Password: "MY-local-pw"}
	base.Server.Admin.MetricsToken = "my-local-token"
	on := true
	base.Sources = []config.Source{{
		Name: "provider", Type: "generic", Scheme: "http", Enabled: &on,
		URL: "https://api.provider.test/get?num={num}&vkey=MYLOCALKEY", Headers: map[string]string{},
	}}
	base.Normalize()

	// A file exported elsewhere.
	imported := sampleConfig()
	doc := RedactForExport(imported)
	doc.Config.PoolMode = config.PoolModeDynamicOnly

	MergeImported(base, doc.Config)

	if base.Server.Auth.Password != "MY-local-pw" {
		t.Errorf("password = %q; importing must not overwrite a local credential with the "+
			"redaction marker (or with someone else's secret)", base.Server.Auth.Password)
	}
	if base.Server.Admin.MetricsToken != "my-local-token" {
		t.Errorf("metrics token = %q, want the local one", base.Server.Admin.MetricsToken)
	}
	if len(base.Sources) != 1 {
		t.Fatalf("sources = %d", len(base.Sources))
	}
	if !strings.Contains(base.Sources[0].URL, "MYLOCALKEY") {
		t.Errorf("source URL = %q; a redacted URL must fall back to the local one, since "+
			"which parameter was stripped cannot be reconstructed", base.Sources[0].URL)
	}
	// The redacted header had no local counterpart, so it must be dropped rather than
	// stored as the literal marker.
	if v, ok := base.Sources[0].Headers["Authorization"]; ok && v == redactedMarker {
		t.Error("the redaction marker was written into a header value")
	}
	// And the non-secret change from the file must have been applied.
	if base.PoolMode != config.PoolModeDynamicOnly {
		t.Errorf("pool mode = %q; the import did not apply the file's actual settings",
			base.PoolMode)
	}
}

// TestImportRoundTripIsStable: export(current) then import it must not change anything.
//
// This is the check that catches an over-eager redaction rule: if a normal field is being
// blanked, the round trip loses it.
func TestImportRoundTripIsStable(t *testing.T) {
	base := sampleConfig()
	before := base.CloneForPatch()

	doc := RedactForExport(base)
	doc.Config.PoolMode = base.PoolMode // ensure the field survives serialisation
	MergeImported(base, doc.Config)

	if base.PoolMode != before.PoolMode {
		t.Errorf("pool mode changed: %q -> %q", before.PoolMode, base.PoolMode)
	}
	if base.Server.HTTP.Listen != before.Server.HTTP.Listen {
		t.Errorf("http listen changed: %q -> %q", before.Server.HTTP.Listen, base.Server.HTTP.Listen)
	}
	if base.Pool.Health.MaxFails != before.Pool.Health.MaxFails {
		t.Errorf("max_fails changed: %d -> %d", before.Pool.Health.MaxFails, base.Pool.Health.MaxFails)
	}
	if base.Transparent.DevExcludeNames == nil {
		t.Error("dev exclusions were cleared by a round trip; they are machine-local and " +
			"the exporter drops them, so the importer has to keep the local list")
	}
}

// TestImportRejectsBadInput pins the three ways a bad file is caught.
func TestImportRejectsBadInput(t *testing.T) {
	newServer := func(t *testing.T) (*Server, *config.Config) {
		t.Helper()
		cfg := config.Default()
		s := New(cfg.Server, nil, nil, nil, nil)
		s.Attach(Deps{
			Cfg:   func() *config.Config { return cfg },
			Apply: func(*config.Config) []string { return nil },
		})
		return s, cfg
	}
	post := func(t *testing.T, s *Server, body string) (int, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/config/import", bytes.NewReader([]byte(body)))
		s.handleConfigImport(rec, req)
		return rec.Code, rec.Body.String()
	}

	t.Run("garbage is 400", func(t *testing.T) {
		s, _ := newServer(t)
		if code, _ := post(t, s, "not json"); code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", code)
		}
	})

	t.Run("a future version is refused with a reason", func(t *testing.T) {
		s, _ := newServer(t)
		doc := ExportableConfig{Version: exportVersion + 1, Config: config.Default()}
		raw, _ := json.Marshal(doc)
		code, body := post(t, s, string(raw))
		if code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", code)
		}
		if !strings.Contains(body, "升级") {
			t.Errorf("body %q does not say what to do", body)
		}
	})

	t.Run("a document with no config is 400", func(t *testing.T) {
		s, _ := newServer(t)
		raw, _ := json.Marshal(ExportableConfig{Version: exportVersion})
		if code, _ := post(t, s, string(raw)); code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", code)
		}
	})

	t.Run("an invalid config is refused by Validate", func(t *testing.T) {
		s, _ := newServer(t)
		bad := config.Default()
		bad.Server.HTTP.Listen = "not-an-address"
		raw, _ := json.Marshal(ExportableConfig{Version: exportVersion, Config: bad})
		code, body := post(t, s, string(raw))
		if code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400: %s", code, body)
		}
		if !strings.Contains(body, "校验") {
			t.Errorf("body %q does not say the config failed validation: importing something "+
				"the settings page would have rejected is the whole risk here", body)
		}
	})
}
