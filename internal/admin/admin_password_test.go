package admin

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/store"
)

// TestSyncAdminPasswordStateDrivesValidation is the regression test for the bug
// this round fixes.
//
// The flag used to be a plain struct field that nothing ever populated, so it was
// always false. That made config.Validate's "a non-loopback console needs a
// password" rule pass for the wrong reason: it never saw a password at all. The
// consequence was that an operator WITH a password was told to set one.
//
// The test drives the real sync function against a real database, and asserts both
// directions. In particular it must go red if the assignment inside
// SyncAdminPasswordState is removed -- which is the mutation this test exists to
// catch, since the previous version of these assertions stayed green while the
// feature was entirely absent.
func TestSyncAdminPasswordStateDrivesValidation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "sync.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	lanConfig := func() *config.Config {
		c := config.Default()
		c.Server.Admin.Listen = "0.0.0.0:9000"
		c.Normalize()
		return c
	}

	// No password: the LAN listener must be refused.
	c := lanConfig()
	if err := SyncAdminPasswordState(st, c); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if c.Admin.HasPassword {
		t.Fatal("HasPassword is true with no password in the database")
	}
	if err := c.Validate(); err == nil {
		t.Fatal("a passwordless LAN console was accepted; anyone on the network could read the upstream credentials")
	} else if !strings.Contains(err.Error(), "面板密码") {
		t.Errorf("error does not name the missing password: %v", err)
	}

	// Set a password: the same configuration must now be accepted, which only
	// works if the sync path actually populated the flag.
	if err := st.Auth().SetPassword("admin", "secret123"); err != nil {
		t.Fatalf("set password: %v", err)
	}
	c2 := lanConfig()
	if err := SyncAdminPasswordState(st, c2); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if !c2.Admin.HasPassword {
		t.Fatal("HasPassword stayed false after a password was stored; the flag is not derived from the database")
	}
	if err := c2.Validate(); err != nil {
		t.Fatalf("a password-protected LAN console was rejected: %v", err)
	}
}

// TestSyncAdminPasswordStateIgnoresNilInputs keeps the helper safe at the edges:
// callers exist that may run before a store is open (some tests).
func TestSyncAdminPasswordStateIgnoresNilInputs(t *testing.T) {
	if err := SyncAdminPasswordState(nil, config.Default()); err != nil {
		t.Errorf("nil store: %v", err)
	}
	if err := SyncAdminPasswordState(nil, nil); err != nil {
		t.Errorf("nil both: %v", err)
	}
}

// TestSettingsSaveAcceptsLanWithPassword is the end-to-end shape of the same bug:
// PUT /api/settings that moves the panel to 0.0.0.0 must succeed when a password
// exists. Before the fix this returned 400 "必须设置密码".
func TestSettingsSaveAcceptsLanWithPassword(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "settings.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Auth().SetPassword("admin", "secret123"); err != nil {
		t.Fatalf("set password: %v", err)
	}

	cur := validConfig()
	cur.Normalize()
	if err := SyncAdminPasswordState(st, cur); err != nil {
		t.Fatalf("sync: %v", err)
	}

	s, applied := newSettingsServer(t, cur)
	s.WithConsole(NewConsole(st, nil, fixed.NewChecker(), NewPidRules()))

	body := `{"server":{"admin":{"listen":"0.0.0.0:9000"}}}`
	req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSettings(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	if len(*applied) != 1 {
		t.Fatalf("apply was called %d times, want 1", len(*applied))
	}
	if got := (*applied)[0].Server.Admin.Listen; got != "0.0.0.0:9000" {
		t.Errorf("listen = %q", got)
	}
}

// TestSettingsSaveRejectsLanWithoutPassword is the other half: the rule must still
// bite when there is genuinely no password.
func TestSettingsSaveRejectsLanWithoutPassword(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "settings2.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	cur := validConfig()
	cur.Normalize()

	s, applied := newSettingsServer(t, cur)
	s.WithConsole(NewConsole(st, nil, fixed.NewChecker(), NewPidRules()))

	body := `{"server":{"admin":{"listen":"0.0.0.0:9000"}}}`
	req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSettings(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body %s", rec.Code, rec.Body.String())
	}
	if len(*applied) != 0 {
		t.Error("a rejected configuration was applied anyway")
	}
}

// TestSettingsSaveKeepsRuleTableInStep.
//
// Name rules have two homes: transparent.include_names/exclude_names in the settings
// row (what the driver is built from) and the hijack_rule table (what GET /api/rules
// lists). Saving through PUT /api/settings used to write only the first, so the rules
// page showed a stale list -- and the next edit made there pushed the stale DB content
// back over the live config.
func TestSettingsSaveKeepsRuleTableInStep(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "rulesync.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	// A stale rule already in the table.
	if err := st.ReplaceNameRules([]store.Rule{
		{Kind: store.RuleByName, Pattern: "old.exe", Action: store.ActionInclude},
	}); err != nil {
		t.Fatalf("seed rules: %v", err)
	}

	cur := validConfig()
	cur.Normalize()
	s, _ := newSettingsServer(t, cur)
	s.WithConsole(NewConsole(st, nil, fixed.NewChecker(), NewPidRules()))

	body := `{"transparent":{"include_names":["chrome.exe"],"exclude_names":["node.exe"]}}`
	req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}

	list, err := st.ListRules()
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	got := map[string]store.RuleAction{}
	for _, r := range list {
		got[r.Pattern] = r.Action
	}
	if _, stale := got["old.exe"]; stale {
		t.Error("the superseded rule is still in the table; the rules page would show it")
	}
	if got["chrome.exe"] != store.ActionInclude {
		t.Errorf("chrome.exe action = %q, want include", got["chrome.exe"])
	}
	if got["node.exe"] != store.ActionExclude {
		t.Errorf("node.exe action = %q, want exclude", got["node.exe"])
	}
}
