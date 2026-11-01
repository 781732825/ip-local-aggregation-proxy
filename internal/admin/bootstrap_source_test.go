package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"ipproxy/internal/config"
	"ipproxy/internal/store"
)

// newTestBootstrap builds a wizard over a fresh store.
func newTestBootstrap(t *testing.T) (*Bootstrap, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "boot.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return NewBootstrap(st, newQuietLogger(), func(*config.Config) error { return nil }), st
}

func applyWizard(t *testing.T, b *Bootstrap, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/setup/apply", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	b.handleApply(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// TestWizardSavesTheFirstSource covers the gap that made a completed wizard useless.
//
// Default pool_mode is fixed_first, the fixed pool is empty, and no source existed -- so
// finishing the wizard produced a proxy that accepted connections and failed every one of
// them, with the only hint printed to a console after the wizard had said "done".
func TestWizardSavesTheFirstSource(t *testing.T) {
	b, st := newTestBootstrap(t)

	code, out := applyWizard(t, b, map[string]any{
		"http_listen":   "127.0.0.1:18801",
		"socks5_listen": "127.0.0.1:18802",
		"admin_listen":  "127.0.0.1:18803",
		"source": map[string]any{
			"url":    "http://provider.test/api?num={num}&key=k",
			"scheme": "socks5",
		},
	})
	if code != http.StatusOK {
		t.Fatalf("apply = %d, %v", code, out)
	}

	cfg := config.Default()
	if found, err := st.LoadSettings(cfg); err != nil || !found {
		t.Fatalf("load: found=%v err=%v", found, err)
	}
	if len(cfg.Sources) != 1 {
		t.Fatalf("saved %d sources, want 1; the wizard accepted the field and dropped it",
			len(cfg.Sources))
	}
	src := cfg.Sources[0]
	if src.URL != "http://provider.test/api?num={num}&key=k" {
		t.Errorf("URL = %q", src.URL)
	}
	if src.Scheme != "socks5" {
		t.Errorf("scheme = %q, want socks5", src.Scheme)
	}
	if src.Type != "generic" {
		t.Errorf("type = %q, want generic", src.Type)
	}
	if src.Name == "" {
		t.Error("source has no name; the panel would show a blank row")
	}
	// Normalize must have run: these are the defaults every other path relies on.
	if src.Parse.Kind == "" {
		t.Error("parse.kind was not normalized; a hand-written source would behave differently")
	}
	if src.IsEnabled() == false {
		t.Error("the first source came out disabled")
	}
}

// TestWizardRejectsUnparseableSource: a bad URL must fail at the wizard, not on the
// first refill where the cause is far away.
func TestWizardRejectsUnparseableSource(t *testing.T) {
	b, _ := newTestBootstrap(t)
	code, out := applyWizard(t, b, map[string]any{
		"http_listen":   "127.0.0.1:18811",
		"socks5_listen": "127.0.0.1:18812",
		"admin_listen":  "127.0.0.1:18813",
		"source":        map[string]any{"url": "not-a-url", "scheme": "http"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("apply = %d, want 400; body %v", code, out)
	}
}

// TestWizardWarnsOnlyWhenTheSkipWasNotAcknowledged pins the difference between "did not
// notice" and "decided not to". Warning someone who just ticked "I know" trains them to
// ignore warnings.
func TestWizardWarnsOnlyWhenTheSkipWasNotAcknowledged(t *testing.T) {
	base := map[string]any{
		"http_listen":   "127.0.0.1:18821",
		"socks5_listen": "127.0.0.1:18822",
		"admin_listen":  "127.0.0.1:18823",
	}
	noteOf := func(t *testing.T, extra map[string]any) string {
		t.Helper()
		b, _ := newTestBootstrap(t)
		body := map[string]any{}
		for k, v := range base {
			body[k] = v
		}
		for k, v := range extra {
			body[k] = v
		}
		code, out := applyWizard(t, b, body)
		if code != http.StatusOK {
			t.Fatalf("apply = %d: %v", code, out)
		}
		note, _ := out["note"].(string)
		return note
	}

	withSkip := noteOf(t, map[string]any{"skip_source": true})
	if contains(withSkip, "提取源") {
		t.Errorf("warned about a missing source after the operator explicitly skipped it: %q", withSkip)
	}

	without := noteOf(t, map[string]any{})
	if !contains(without, "提取源") {
		t.Errorf("no warning after finishing without a source and without acknowledging it: %q", without)
	}
}
