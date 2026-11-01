package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/pool"
	"ipproxy/internal/probe"
	"ipproxy/internal/store"
)

// newSettingsServer builds a Server wired only for the settings endpoints.
// withSource adds a minimal enabled source so Validate() is satisfied: Default()
// carries no sources and would otherwise reject every patch.
func withSource(c *config.Config) *config.Config {
	c.Sources = []config.Source{{
		Name:    "t",
		Type:    "generic",
		URL:     "http://127.0.0.1:1/get?num={num}",
		Scheme:  "http",
		Enabled: boolPtr(true),
	}}
	return c
}

func newSettingsServer(t *testing.T, cur *config.Config) (*Server, *[]*config.Config) {
	t.Helper()
	applied := &[]*config.Config{}
	s := &Server{}
	s.Attach(Deps{
		Cfg: func() *config.Config { return cur },
		Apply: func(c *config.Config) []string {
			*applied = append(*applied, c)
			return nil
		},
	})
	return s, applied
}

// validConfig is config.Default() plus a source, because Validate requires at
// least one enabled source and Default ships none. Tests that assert a 200 need
// this; tests that assert a 400 on an unrelated field do not.
func validConfig() *config.Config {
	c := config.Default()
	on := true
	c.Sources = []config.Source{{
		Name: "s", Type: "generic", URL: "http://127.0.0.1:1/f?num={num}",
		Scheme: "http", Enabled: &on, Parse: config.Parse{Kind: "lines"},
	}}
	return c
}

func putSettings(t *testing.T, s *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSettings(rec, req)
	return rec
}

// TestPartialPatchKeepsUnmentionedFields is the regression test for a bug where
// a patch touching only the driver settings reset transparent.enabled to false,
// which silently disabled hijacking on the next restart.
func TestPartialPatchKeepsUnmentionedFields(t *testing.T) {
	cur := withSource(config.Default())
	cur.Transparent.Enabled = true
	cur.Transparent.SniSniff = true
	cur.Transparent.IncludeNames = []string{"curl.exe"}
	cur.Probe.Mode = "tcp"

	s, applied := newSettingsServer(t, cur)
	rec := putSettings(t, s, `{"transparent":{"include_names":["chrome.exe"]}}`)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if len(*applied) != 1 {
		t.Fatalf("Apply called %d times, want 1", len(*applied))
	}
	got := (*applied)[0]

	if !got.Transparent.Enabled {
		t.Error("transparent.enabled was clobbered by a patch that did not mention it")
	}
	if !got.Transparent.SniSniff {
		t.Error("transparent.sni_sniff was clobbered by a patch that did not mention it")
	}
	if len(got.Transparent.IncludeNames) != 1 || got.Transparent.IncludeNames[0] != "chrome.exe" {
		t.Errorf("include_names = %v, want [chrome.exe]", got.Transparent.IncludeNames)
	}
	if got.Probe.Mode != "tcp" {
		t.Errorf("probe.mode = %q, want tcp (unchanged)", got.Probe.Mode)
	}
}

func TestExplicitFalseIsApplied(t *testing.T) {
	cur := withSource(config.Default())
	cur.Transparent.Enabled = true

	s, applied := newSettingsServer(t, cur)
	rec := putSettings(t, s, `{"transparent":{"enabled":false}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if (*applied)[0].Transparent.Enabled {
		t.Error("an explicit false must disable hijacking")
	}
}

func TestInvalidSettingsRejectedPerField(t *testing.T) {
	cur := withSource(config.Default())
	s, applied := newSettingsServer(t, cur)

	cases := []string{
		`{"probe":{"mode":"magic"}}`,
		`{"refresh":{"mode":"nope"}}`,
		`{"transparent":{"driver":"winpcap"}}`,
	}
	for _, body := range cases {
		rec := putSettings(t, s, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %s: status = %d, want 400", body, rec.Code)
			continue
		}
		var resp struct {
			OK     bool            `json:"ok"`
			Errors []settingsError `json:"errors"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Errorf("body %s: bad JSON: %v", body, err)
			continue
		}
		if resp.OK {
			t.Errorf("body %s: ok must be false", body)
		}
		if len(resp.Errors) == 0 {
			t.Errorf("body %s: expected a field error", body)
		}
	}
	if len(*applied) != 0 {
		t.Fatalf("invalid settings must not be applied, got %d applications", len(*applied))
	}
}

// TestPartialPatchKeepsWhitelist is the regression test for a bug where any patch
// touching an unrelated section cleared process_whitelist (an omitted []string
// assigned straight across is nil). Hijacking then silently stopped while the
// driver kept reporting "running", which is the worst possible failure mode.
func TestPartialPatchKeepsWhitelist(t *testing.T) {
	cur := withSource(config.Default())
	cur.Transparent.Enabled = true
	cur.Transparent.IncludeNames = []string{"curl.exe", "chrome.exe"}

	s, applied := newSettingsServer(t, cur)
	rec := putSettings(t, s, `{"refresh":{"generation_ttl_secs":45}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	got := (*applied)[0].Transparent.IncludeNames
	if len(got) != 2 || got[0] != "curl.exe" || got[1] != "chrome.exe" {
		t.Fatalf("include_names = %v, want [curl.exe chrome.exe]", got)
	}
}

// TestEmptyWhitelistCanBeCleared verifies the deliberate case: sending an empty
// array must clear the list, so "stop hijacking anything" is expressible.
func TestEmptyWhitelistCanBeCleared(t *testing.T) {
	cur := withSource(config.Default())
	cur.Transparent.IncludeNames = []string{"curl.exe"}

	s, applied := newSettingsServer(t, cur)
	rec := putSettings(t, s, `{"transparent":{"include_names":[]}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := (*applied)[0].Transparent.IncludeNames; len(got) != 0 {
		t.Fatalf("include_names = %v, want empty", got)
	}
}

// TestSettingsExposeNoPassword pins down that the API never echoes the proxy
// password, only whether one is set.
func TestSettingsExposeNoPassword(t *testing.T) {
	cur := config.Default()
	cur.Server.Auth.Enabled = true
	cur.Server.Auth.Password = "super-secret"

	s := &Server{}
	s.Attach(Deps{Cfg: func() *config.Config { return cur }})

	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	rec := httptest.NewRecorder()
	s.handleSettings(rec, req)

	if bytes.Contains(rec.Body.Bytes(), []byte("super-secret")) {
		t.Fatal("response leaked the proxy password")
	}
	var v settingsView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	if !v.Server.Auth.HasPassword {
		t.Error("has_password should be true")
	}
}

// TestAppliedConfigReachesTheRealComponents is the regression test for the
// panel's "全部设置已生效" lie: the note was derived from the returned
// need_restart list, which was empty even when nothing had been applied.
//
// The invariant asserted here is the one that matters to an operator: whatever
// the API reports as applied must also appear in the config that Apply feeds to
// the runtime, and the runtime is what actually reads it.
func TestAppliedConfigReachesTheRealComponents(t *testing.T) {
	cur := withSource(config.Default())
	s, applied := newSettingsServer(t, cur)

	body := `{"pool":{"rotation":"per_connection"},"dial":{"total_timeout_ms":4500,"max_attempts":4}}`
	rec := putSettings(t, s, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if len(*applied) != 1 {
		t.Fatalf("Apply called %d times, want 1", len(*applied))
	}
	got := (*applied)[0]
	if got.Pool.Rotation != "per_connection" {
		t.Errorf("applied rotation = %q, want per_connection", got.Pool.Rotation)
	}
	if got.Dial.TotalTimeout.Duration != 4500*time.Millisecond {
		t.Errorf("applied total_timeout = %s, want 4.5s", got.Dial.TotalTimeout.Duration)
	}
	if got.Dial.MaxAttempts != 4 {
		t.Errorf("applied max_attempts = %d, want 4", got.Dial.MaxAttempts)
	}
}

// TestNeedRestartIsReportedVerbatim: the note must reflect what Apply reports,
// and an empty list must mean "nothing needs a restart", not "we did not check".
func TestNeedRestartIsReportedVerbatim(t *testing.T) {
	cur := withSource(config.Default())
	s := &Server{}
	s.Attach(Deps{
		Cfg:   func() *config.Config { return cur },
		Apply: func(c *config.Config) []string { return []string{"server.http.listen"} },
	})

	rec := putSettings(t, s, `{"pool":{"rotation":"per_client"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var resp struct {
		OK          bool     `json:"ok"`
		NeedRestart []string `json:"need_restart"`
		Note        string   `json:"note"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.NeedRestart) != 1 || resp.NeedRestart[0] != "server.http.listen" {
		t.Errorf("need_restart = %v", resp.NeedRestart)
	}
	if !strings.Contains(resp.Note, "server.http.listen") {
		t.Errorf("note does not mention the restart-requiring field: %q", resp.Note)
	}
}

// TestCostCapsCanBeChangedAtRuntime: cost.max_leases_per_hour/day are enforced
// by the pool but had no setter, so editing them in settings and reloading
// left the old limits in force -- the exact silent failure this round targets.
func TestCostCapsCanBeChangedAtRuntime(t *testing.T) {
	cfg := withSource(config.Default())
	p := pool.New(cfg.Pool, config.Cost{MaxLeasesPerHour: 10}, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(p.Stop)

	if got := p.CostCapPerHour(); got != 10 {
		t.Fatalf("initial cap = %d, want 10", got)
	}
	p.SetCost(config.Cost{MaxLeasesPerHour: 120})
	if got := p.CostCapPerHour(); got != 120 {
		t.Errorf("cap after SetCost = %d, want 120", got)
	}
}

// TestStatsPersistReachesConfig covers a pointer that was declared and never
// read.
//
// settingsStats.Persist carries a comment explaining why it must be a *bool --
// so an omitted field keeps its value -- and mergeSettings ignored it entirely.
// The API therefore answered "全部设置已生效" for a field it dropped, and the
// pre-existing hot-apply test set Stats.Persist without asserting anything about
// it, so the defect sat behind a green test.
func TestStatsPersistReachesConfig(t *testing.T) {
	base := config.Default()
	base.Stats.Persist = true

	off := false
	patch := settingsView{}
	patch.Stats.Persist = &off
	mergeSettings(base, &patch)
	if base.Stats.Persist {
		t.Error("PUT stats.persist=false did not reach the config")
	}

	on := true
	base.Stats.Persist = false
	patch2 := settingsView{}
	patch2.Stats.Persist = &on
	mergeSettings(base, &patch2)
	if !base.Stats.Persist {
		t.Error("PUT stats.persist=true did not reach the config")
	}

	// An omitted field must not clobber the stored value.
	base.Stats.Persist = true
	mergeSettings(base, &settingsView{})
	if !base.Stats.Persist {
		t.Error("a patch that omits stats.persist clobbered it to false")
	}
}

// TestLoggingSectionReachesConfig: the logging section did not exist in
// settingsView, so a PUT carrying {"logging":{"level":"debug"}} was accepted by
// the JSON decoder, discarded, and answered with "全部设置已生效".
func TestLoggingSectionReachesConfig(t *testing.T) {
	base := config.Default()

	var patch settingsView
	if err := json.Unmarshal([]byte(`{"logging":{"level":"debug","ring_lines":500}}`), &patch); err != nil {
		t.Fatal(err)
	}
	mergeSettings(base, &patch)

	if base.Logging.Level != "debug" {
		t.Errorf("logging.level not merged, got %q", base.Logging.Level)
	}
	if base.Logging.RingLines != 500 {
		t.Errorf("logging.ring_lines not merged, got %d", base.Logging.RingLines)
	}

	// Round-trip: the view must echo the fields back, otherwise the panel cannot
	// render what it just saved.
	v := viewOf(base)
	if v.Logging.Level != "debug" || v.Logging.RingLines == nil || *v.Logging.RingLines != 500 {
		t.Errorf("viewOf does not echo logging: %+v", v.Logging)
	}

	// Omitted logging must leave the current values alone.
	mergeSettings(base, &settingsView{})
	if base.Logging.Level != "debug" {
		t.Errorf("an unrelated patch clobbered logging.level, got %q", base.Logging.Level)
	}
}

// TestLoggingPatchIsNotSilentlyAccepted is the end-to-end shape of the same bug:
// a settings PUT that names logging must change the merged config, so the caller
// cannot be told "全部设置已生效" for a no-op.
func TestLoggingPatchIsNotSilentlyAccepted(t *testing.T) {
	base := config.Default()
	before := base.Logging.Level

	var patch settingsView
	if err := json.Unmarshal([]byte(`{"logging":{"level":"warn"}}`), &patch); err != nil {
		t.Fatal(err)
	}
	mergeSettings(base, &patch)
	if base.Logging.Level == before {
		t.Fatalf("logging.level=%q patch left the config at %q: the request would be a silent no-op", "warn", before)
	}
}

// TestEverySettingsFieldIsMerged is the structural guard for the defect class
// this round kept finding one field at a time.
//
// settingsView is what the panel edits. A field declared there but never read by
// mergeSettings is worse than a missing field: the JSON decoder accepts it, the
// response says "全部设置已生效", and nothing changes. It happened to
// stats.persist, the whole logging group, the whole server group,
// pool.rotate_before_expiry, pool.max_connection_lifetime, pool.tunnel_idle and
// dial.tcp_timeout -- each found separately, after the previous fix.
//
// The test works from the JSON wire format, which is what the panel actually
// sends. For every leaf it tries several candidate values and requires at least
// one to move the config away from Default(). Trying more than one value matters:
// a bool whose default is already true only proves itself when sent as false.
func TestEverySettingsFieldIsMerged(t *testing.T) {
	// Read-only fields: derived on GET, never merged back.
	skip := map[string]bool{"server.auth.has_password": true}

	leaves := jsonLeafPaths(reflect.TypeOf(settingsView{}), nil)
	if len(leaves) < 20 {
		t.Fatalf("only %d leaf paths found; reflection walk is broken", len(leaves))
	}

	for _, path := range leaves {
		key := strings.Join(path, ".")
		if skip[key] {
			continue
		}
		t.Run(key, func(t *testing.T) {
			def := config.Default()
			var decoded, changed int
			for _, cand := range candidatesFor(path) {
				raw, err := json.Marshal(nest(path, cand))
				if err != nil {
					continue
				}
				var patch settingsView
				if err := json.Unmarshal(raw, &patch); err != nil {
					continue
				}
				decoded++
				base := config.Default()
				mergeSettings(base, &patch)
				if !reflect.DeepEqual(base, def) {
					changed++
				}
			}
			if decoded == 0 {
				t.Fatalf("%s: no candidate value decodes into the view", key)
			}
			if changed == 0 {
				t.Errorf("%s: declared in settingsView but mergeSettings ignores it "+
					"(no candidate value changed the config; the panel would report "+
					"全部设置已生效)", key)
			}
		})
	}
}

// candidatesFor lists values to try for one leaf, covering every scalar type the
// view uses. Order matters only for readability.
func candidatesFor(path []string) []any {
	if len(path) > 0 && path[len(path)-1] == "max_attempts" {
		return []any{int64(0), int64(9)}
	}
	return []any{
		true, false,
		int64(9001), int64(1),
		"sentinel-value", "x",
		[]string{"sentinel-a"},
		[]int{9001},
		// Maps are leaves too (sources.*.headers): without a map candidate the
		// walker reports "no candidate decodes" instead of testing the merge.
		map[string]string{"sentinel": "v"},
	}
}

// nest builds {"a":{"b":{"c":leaf}}}, and {"a":[{"b":leaf}]} when the path goes
// through an array element (marked by the "[]" segment).
func nest(path []string, leaf any) map[string]any {
	v, _ := build(path, leaf).(map[string]any)
	if v == nil {
		return map[string]any{}
	}
	return v
}

// build assembles one nested value. The "[]" segment wraps the remainder in a
// one-element array, which is how a slice-of-struct field is addressed: the panel
// submits the whole array, so the test must too.
func build(path []string, leaf any) any {
	if len(path) == 0 {
		return leaf
	}
	if path[0] == "[]" {
		return []any{build(path[1:], leaf)}
	}
	return map[string]any{path[0]: build(path[1:], leaf)}
}

// jsonLeafPaths returns the json path of every scalar leaf under t.
func jsonLeafPaths(t reflect.Type, prefix []string) [][]string {
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	// A slice of structs is an array of objects on the wire: walk into the element
	// type so its fields are exercised individually, and mark the array with "[]"
	// so nest can rebuild the wrapper. A slice of scalars stays a leaf.
	if t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		elem := t.Elem()
		for elem.Kind() == reflect.Ptr {
			elem = elem.Elem()
		}
		if elem.Kind() == reflect.Struct {
			return jsonLeafPaths(t.Elem(), append(append([]string{}, prefix...), "[]"))
		}
		return [][]string{prefix}
	}
	var out [][]string
	if t.Kind() != reflect.Struct {
		return [][]string{prefix}
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" {
			continue
		}
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			tag = f.Name
		}
		out = append(out, jsonLeafPaths(f.Type, append(append([]string{}, prefix...), tag))...)
	}
	return out
}

// TestExplicitZeroIsAccepted covers the second half of the "accepted but
// ignored" problem.
//
// mergeSettings used `value > 0` as its "was this field supplied?" sentinel, but
// zero is a documented value for rotate_before_expiry, max_connection_lifetime
// and hedge_delay ("0 = 关闭"), and the panel renders them with a numeric input.
//
// The base config is deliberately seeded with NON-zero values first. An earlier
// version of this test asserted "0 -> 0" for rotate_before_expiry, whose default
// is already 0, so restoring the `> 0` sentinel left it green -- the auditor
// caught that the test proved nothing. Starting from a non-zero base makes a
// dropped zero observable.
func TestExplicitZeroIsAccepted(t *testing.T) {
	cases := []struct {
		name   string
		seed   func(*config.Config)
		body   string
		verify func(*testing.T, *config.Config)
	}{
		{
			name: "pool.rotate_before_expiry_ms=0",
			seed: func(c *config.Config) {
				c.Pool.RotateBeforeExpiry = config.Duration{Duration: 30 * time.Second}
			},
			body: `{"pool":{"rotate_before_expiry_ms":0}}`,
			verify: func(t *testing.T, c *config.Config) {
				if c.Pool.RotateBeforeExpiry.Duration != 0 {
					t.Errorf("rotate_before_expiry stayed %v, want 0", c.Pool.RotateBeforeExpiry.Duration)
				}
			},
		},
		{
			name: "pool.max_connection_lifetime_secs=0",
			seed: func(c *config.Config) {
				c.Pool.MaxConnectionLifetime = config.Duration{Duration: 20 * time.Second}
			},
			body: `{"pool":{"max_connection_lifetime_secs":0}}`,
			verify: func(t *testing.T, c *config.Config) {
				if c.Pool.MaxConnectionLifetime.Duration != 0 {
					t.Errorf("max_connection_lifetime stayed %v, want 0", c.Pool.MaxConnectionLifetime.Duration)
				}
			},
		},
		// dial.hedge_delay_ms=0 is deliberately absent: zero has no meaning there,
		// Normalize reverts it, and validateRanges rejects it. That case lives in
		// TestZeroForMeaninglessFieldsIsRejected instead.
		{
			name: "refresh.prefetch_lead_secs=0",
			seed: func(c *config.Config) {
				c.Refresh.PrefetchLead = config.Duration{Duration: 10 * time.Second}
			},
			body: `{"refresh":{"prefetch_lead_secs":0}}`,
			verify: func(t *testing.T, c *config.Config) {
				if c.Refresh.PrefetchLead.Duration != 0 {
					t.Errorf("prefetch_lead stayed %v, want 0", c.Refresh.PrefetchLead.Duration)
				}
			},
		},
		{
			name: "transparent.exclude_ports=[] clears the list",
			seed: func(c *config.Config) {
				c.Transparent.ExcludePorts = []int{135, 445}
			},
			body: `{"transparent":{"exclude_ports":[]}}`,
			verify: func(t *testing.T, c *config.Config) {
				if c.Transparent.ExcludePorts == nil {
					t.Error("exclude_ports became nil; the next patch would restore defaults")
				}
				if len(c.Transparent.ExcludePorts) != 0 {
					t.Errorf("exclude_ports stayed %v, want empty", c.Transparent.ExcludePorts)
				}
			},
		},
		{
			name: "transparent.exclude_names=[] clears the list",
			seed: func(c *config.Config) {
				c.Transparent.ExcludeNames = []string{"svchost.exe"}
			},
			body: `{"transparent":{"exclude_names":[]}}`,
			verify: func(t *testing.T, c *config.Config) {
				if len(c.Transparent.ExcludeNames) != 0 {
					t.Errorf("exclude_names stayed %v, want empty", c.Transparent.ExcludeNames)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := config.Default()
			tc.seed(base)
			// The merge must go through the whole request path, because Normalize
			// is what silently restored defaults for the empty-list cases.
			var patch settingsView
			if err := json.Unmarshal([]byte(tc.body), &patch); err != nil {
				t.Fatalf("patch does not decode: %v", err)
			}
			mergeSettings(base, &patch)
			base.Normalize()
			tc.verify(t, base)
		})
	}
}

// TestOmittedNumericKeepsValue is the other side of the same coin: a patch that
// does not mention a numeric field must not zero it.
func TestOmittedNumericKeepsValue(t *testing.T) {
	base := config.Default()
	want := base.Dial.HedgeDelay.Duration
	mergeSettings(base, &settingsView{})
	if base.Dial.HedgeDelay.Duration != want {
		t.Errorf("an unrelated patch changed hedge_delay from %v to %v", want, base.Dial.HedgeDelay.Duration)
	}
	if base.Pool.TunnelIdle.Duration != config.Default().Pool.TunnelIdle.Duration {
		t.Error("an unrelated patch changed pool.tunnel_idle")
	}
}

// TestZeroForMeaninglessFieldsIsRejected closes the last "accepted but ignored"
// hole.
//
// The pointer rework made it possible to *send* 0 for any numeric field, but
// Normalize still treats "<= 0" as "not configured" and restores the default for
// the fields where zero has no sensible meaning. Accepting the patch and then
// discarding it is the exact failure this round set out to remove, so these now
// fail validation with a 400 that names the field. The test asserts the
// distinction that matters: 0 is accepted where the docs define it, rejected
// where Normalize would silently revert.
func TestZeroForMeaninglessFieldsIsRejected(t *testing.T) {
	// 0 is documented and meaningful for these; Normalize keeps them.
	zeroMeans := []struct {
		name string
		body string
	}{
		{"pool.rotate_before_expiry_ms", `{"pool":{"rotate_before_expiry_ms":0}}`},
		{"pool.max_connection_lifetime_secs", `{"pool":{"max_connection_lifetime_secs":0}}`},
		{"refresh.prefetch_lead_secs", `{"refresh":{"prefetch_lead_secs":0}}`},
	}
	for _, tc := range zeroMeans {
		t.Run("accepted/"+tc.name, func(t *testing.T) {
			cfg := mergedAndValidated(t, tc.body)
			if err := cfg.ValidateRawInput(); err != nil {
				t.Errorf("0 is documented for %s but validation rejected it: %v", tc.name, err)
			}
		})
	}

	// 0 has no meaning here and Normalize would revert it, so it must be refused.
	zeroMeaningless := []struct {
		name string
		body string
	}{
		{"dial.hedge_delay_ms", `{"dial":{"hedge_delay_ms":0}}`},
		{"dial.total_timeout_ms", `{"dial":{"total_timeout_ms":0}}`},
		{"dial.tcp_timeout_ms", `{"dial":{"tcp_timeout_ms":0}}`},
		{"dial.attempt_timeout_ms", `{"dial":{"attempt_timeout_ms":0}}`},
		{"pool.tunnel_idle_secs", `{"pool":{"tunnel_idle_secs":0}}`},
		{"probe.timeout_ms", `{"probe":{"timeout_ms":0}}`},
		{"probe.concurrency", `{"probe":{"concurrency":0}}`},
		{"refresh.generation_ttl_secs", `{"refresh":{"generation_ttl_secs":0}}`},
		{"refresh.strict_wait_secs", `{"refresh":{"strict_wait_secs":0}}`},
		{"stats.retain_minutes", `{"stats":{"retain_minutes":0}}`},
		{"logging.ring_lines", `{"logging":{"ring_lines":0}}`},
	}
	for _, tc := range zeroMeaningless {
		t.Run("rejected/"+tc.name, func(t *testing.T) {
			cfg := mergedAndValidated(t, tc.body)
			err := cfg.ValidateRawInput()
			if err == nil {
				t.Fatalf("0 for %s was accepted; Normalize would silently revert it "+
					"while the API reports 全部设置已生效", tc.name)
			}
			if !strings.Contains(err.Error(), strings.Split(tc.name, ".")[0]) {
				t.Errorf("error does not name the offending group: %v", err)
			}
		})
	}
}

// mergedAndValidated applies a patch and runs Normalize, matching the real
// request path (ValidateRawInput runs before Normalize in applySettings, so the
// caller must check in the same order).
func mergedAndValidated(t *testing.T, body string) *config.Config {
	t.Helper()
	var patch settingsView
	if err := json.Unmarshal([]byte(body), &patch); err != nil {
		t.Fatalf("patch %s does not decode: %v", body, err)
	}
	cfg := config.Default()
	mergeSettings(cfg, &patch)
	return cfg
}

// TestUnknownFieldIsRejectedWithANamedKey closes the documented-but-wrong-field
// problem at the source instead of only fixing the docs.
//
// encoding/json ignores keys the target struct does not have. So the config-file
// spelling (pool.tunnel_idle) instead of the wire spelling
// (pool.tunnel_idle_secs) was accepted, answered 200 with "全部设置已生效", and
// changed nothing. Anyone reading the README or guessing the name
// hits this. DisallowUnknownFields turns it into a 400 that names the bad key,
// which is the only way a typo can't masquerade as success.
func TestUnknownFieldIsRejectedWithANamedKey(t *testing.T) {
	cases := []struct{ name, body, wantKey string }{
		{"file spelling for tunnel_idle", `{"pool":{"tunnel_idle":45}}`, "tunnel_idle"},
		{"file spelling for rotate", `{"pool":{"rotate_before_expiry":30}}`, "rotate_before_expiry"},
		{"file spelling for tcp_timeout", `{"dial":{"tcp_timeout":2}}`, "tcp_timeout"},
		{"plain typo", `{"dial":{"hedge_delai_ms":700}}`, "hedge_delai_ms"},
		{"wrong nesting", `{"pool":{"dial":{"max_attempts":4}}}`, "dial"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cur := config.Default()
			s, _ := newSettingsServer(t, cur)
			resp := putSettings(t, s, tc.body)
			if resp.Code != http.StatusBadRequest {
				t.Fatalf("unknown field %q accepted with %d; response body %s",
					tc.wantKey, resp.Code, resp.Body.String())
			}
			if !strings.Contains(resp.Body.String(), tc.wantKey) {
				t.Errorf("error does not name the offending key %q: %s",
					tc.wantKey, resp.Body.String())
			}
		})
	}
}

// TestKnownFieldsAreStillAccepted: the counterpart. Strict decoding must not
// break the real wire shape, including a full round-trip of GET then PUT.
func TestKnownFieldsAreStillAccepted(t *testing.T) {
	cur := validConfig()
	s, _ := newSettingsServer(t, cur)

	// Full round-trip: everything GET returns must be accepted by PUT unchanged.
	raw, err := json.Marshal(viewOf(cur))
	if err != nil {
		t.Fatal(err)
	}
	resp := putSettings(t, s, string(raw))
	if resp.Code != http.StatusOK {
		t.Fatalf("PUT of the GET response was rejected (%d): %s", resp.Code, resp.Body.String())
	}

	// And each documented wire name individually.
	for _, body := range []string{
		`{"pool":{"rotation":"per_process"}}`,
		`{"pool":{"rotate_before_expiry_ms":30000}}`,
		`{"pool":{"max_connection_lifetime_secs":60}}`,
		`{"pool":{"tunnel_idle_secs":45}}`,
		`{"dial":{"total_timeout_ms":8000}}`,
		`{"dial":{"tcp_timeout_ms":2000}}`,
		`{"dial":{"attempt_timeout_ms":3000}}`,
		`{"dial":{"hedge_delay_ms":700}}`,
		`{"dial":{"max_attempts":4}}`,
		`{"transparent":{"enabled":false}}`,
		`{"transparent":{"listen":"127.0.0.1:8897"}}`,
		`{"transparent":{"driver":"netfilter"}}`,
		`{"transparent":{"exclude_ports":[80,443]}}`,
		`{"transparent":{"sni_sniff":true}}`,
		`{"transparent":{"max_connections":128}}`,
		`{"refresh":{"mode":"strict"}}`,
		`{"refresh":{"generation_ttl_secs":60}}`,
		`{"refresh":{"prefetch_lead_secs":10}}`,
		`{"refresh":{"strict_wait_secs":15}}`,
		`{"probe":{"mode":"tcp"}}`,
		`{"probe":{"timeout_ms":800}}`,
		`{"probe":{"concurrency":8}}`,
		`{"stats":{"persist":true}}`,
		`{"stats":{"retain_minutes":180}}`,
		`{"logging":{"level":"info"}}`,
		`{"logging":{"ring_lines":2000}}`,
		`{"logging":{"max_size_mb":32}}`,
		`{"logging":{"max_files":5}}`,
		`{"server":{"http":{"enabled":true,"listen":"127.0.0.1:8899"}}}`,
		`{"server":{"socks5":{"enabled":true,"listen":"127.0.0.1:8898"}}}`,
		`{"server":{"admin":{"enabled":true,"listen":"127.0.0.1:9000"}}}`,
		`{"server":{"auth":{"enabled":false,"username":"u"}}}`,
	} {
		if resp := putSettings(t, s, body); resp.Code != http.StatusOK {
			t.Errorf("%s rejected (%d): %s", body, resp.Code, resp.Body.String())
		}
	}
}

// TestExcludePortsRangeIsValidated covers the sibling of exclude_targets.
//
// exclude_targets has always been CIDR-checked, but exclude_ports had no bound
// check at all: PUT {"exclude_ports":[-1,70000,0,445]} answered "全部设置已生效"
// and wrote -1 / 70000 / 0 into the settings row. Ports are 1..65535 by definition, so
// those values can never match anything -- accepting them is a silent no-op that
// looks like configuration.
func TestExcludePortsRangeIsValidated(t *testing.T) {
	bad := []string{
		`{"transparent":{"exclude_ports":[-1]}}`,
		`{"transparent":{"exclude_ports":[70000]}}`,
		`{"transparent":{"exclude_ports":[0]}}`,
		`{"transparent":{"exclude_ports":[445,65536]}}`,
	}
	for _, body := range bad {
		cur := config.Default()
		s, _ := newSettingsServer(t, cur)
		resp := putSettings(t, s, body)
		if resp.Code != http.StatusBadRequest {
			t.Errorf("%s accepted (%d); an out-of-range port can never match", body, resp.Code)
		}
		if !strings.Contains(resp.Body.String(), "exclude_ports") {
			t.Errorf("%s: error does not name exclude_ports: %s", body, resp.Body.String())
		}
	}

	// In-range values, including the boundaries, must still be accepted.
	good := []string{
		`{"transparent":{"exclude_ports":[1]}}`,
		`{"transparent":{"exclude_ports":[65535]}}`,
		`{"transparent":{"exclude_ports":[135,139,445,3389]}}`,
		`{"transparent":{"exclude_ports":[]}}`,
	}
	for _, body := range good {
		s, _ := newSettingsServer(t, validConfig())
		if resp := putSettings(t, s, body); resp.Code != http.StatusOK {
			t.Errorf("%s rejected (%d): %s", body, resp.Code, resp.Body.String())
		}
	}
}

// TestInvalidTransparentValuesAreRejectedWhileDisabled covers the deferred-error
// failure mode.
//
// Transparent validation used to sit inside `if c.Transparent.Enabled`, so with the
// driver off, a nonsense listen address or a malformed CIDR was accepted and saved.
// It then surfaced on a later, unrelated PUT that turned the driver on -- an error
// about a field the operator was not editing, after the bad value had already been
// persisted. Validate what is stored, whether or not the feature is running.
func TestInvalidTransparentValuesAreRejectedWhileDisabled(t *testing.T) {
	for _, tc := range []struct{ name, body, wantKey string }{
		{"listen", `{"transparent":{"listen":"nonsense"}}`, "transparent.listen"},
		{"listen missing port", `{"transparent":{"listen":"127.0.0.1"}}`, "transparent.listen"},
		{"exclude_targets", `{"transparent":{"exclude_targets":["definitely-not-a-cidr"]}}`, "exclude_targets"},
		{"exclude_ports", `{"transparent":{"exclude_ports":[-5]}}`, "exclude_ports"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// validConfig, not Default: Default has no sources, so Validate would
			// 400 for that reason instead and the test would pass without the
			// transparent check existing at all. The error must also name the
			// field, so an unrelated rejection cannot satisfy the assertion.
			cur := validConfig()
			if cur.Transparent.Enabled {
				t.Fatal("precondition: transparent must be disabled")
			}
			s, _ := newSettingsServer(t, cur)
			resp := putSettings(t, s, tc.body)
			if resp.Code != http.StatusBadRequest {
				t.Fatalf("invalid %s accepted while transparent was disabled (%d): %s",
					tc.name, resp.Code, resp.Body.String())
			}
			if !strings.Contains(resp.Body.String(), tc.wantKey) {
				t.Errorf("rejected for the wrong reason; error must name %q: %s",
					tc.wantKey, resp.Body.String())
			}
		})
	}
}

// TestInvalidLoggingLevelDoesNotBlockOtherSettings covers the usability half of the
// logging.level problem.
//
// Config.Validate never checked logging.level, so a stored value of "nonsense" was
// accepted, applog silently ran at info, and GET echoed the nonsense back. Because
// applySettings validates the merged clone, that one stale value then made *every*
// unrelated save fail with an error about a field the operator had not touched.
// Normalize must coerce it and say so.
func TestInvalidLoggingLevelDoesNotBlockOtherSettings(t *testing.T) {
	cfg := withSource(config.Default())
	// This is what a stored payload with a bad value looks like after JSON decode.
	cfg.Logging.Level = "nonsense"
	cfg.Normalize()

	if cfg.Logging.Level != "info" {
		t.Errorf("logging.level should be coerced to info, got %q", cfg.Logging.Level)
	}
	reported := false
	for _, w := range cfg.Warnings() {
		if strings.Contains(w, "logging.level") {
			reported = true
		}
	}
	if !reported {
		t.Errorf("the substitution was silent; Warnings() = %v", cfg.Warnings())
	}

	// The real consequence: an unrelated save must work.
	s, _ := newSettingsServer(t, cfg)
	if resp := putSettings(t, s, `{"pool":{"rotation":"per_client"}}`); resp.Code != http.StatusOK {
		t.Errorf("an unrelated save was blocked by the bad logging.level (%d): %s",
			resp.Code, resp.Body.String())
	}
}

// TestExcludePortsInvalidIsRejected: an out-of-range port is a validation error on
// every path that writes settings, same as a bad CIDR.
func TestExcludePortsInvalidIsRejected(t *testing.T) {
	cfg := config.Default()
	cfg.Transparent.ExcludePorts = []int{445, 70000}
	if err := cfg.Validate(); err == nil {
		t.Error("a port outside 1-65535 was accepted")
	}
}

// TestDriverStatusReportsLeftoverLSP: an LSP left behind by a build that still
// shipped the Proxifier driver must show up in the panel's warnings.
//
// We chose not to delete those files automatically -- editing %SystemRoot% is a
// bigger action than the problem it fixes -- so the warning is the entire remedy.
// Without it an operator whose network broke after trying the old driver has
// nothing to search for, and the failure looks like a bug in this program.
//
// The directories are redirected through SystemRoot, so this never depends on
// what the test machine happens to have installed.
func TestDriverStatusReportsLeftoverLSP(t *testing.T) {
	root := t.TempDir()
	t.Setenv("SystemRoot", root)

	cur := config.Default()
	s := &Server{}
	s.Attach(Deps{Cfg: func() *config.Config { return cur }})

	if st := s.driverStatus(); len(st.Warnings) != 0 {
		t.Fatalf("warnings on a clean system: %v", st.Warnings)
	}

	dir := filepath.Join(root, "System32")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "PrxerDrv.dll"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	st := s.driverStatus()
	if len(st.Warnings) == 0 {
		t.Fatal("a leftover LSP was not reported; the operator has no way to find it")
	}
	joined := strings.Join(st.Warnings, "\n")
	if !strings.Contains(joined, "PrxerDrv.dll") {
		t.Errorf("warning does not name the file: %q", joined)
	}
	if !strings.Contains(joined, "Proxifier") {
		t.Errorf("warning does not name the driver that left it behind: %q", joined)
	}
}

// TestProbeEndpointUsesConfiguredSettings.
//
// /api/probe built its own prober with hardcoded 800ms/8, so probe.timeout and
// probe.concurrency had no effect on anything -- the panel exposed them, the database
// stored them, and nobody read them. The endpoint must use the live prober.
func TestProbeEndpointUsesConfiguredSettings(t *testing.T) {
	cur := validConfig()
	pr := probe.New(probe.ModeNone, 1234*time.Millisecond, 3)
	s := &Server{}
	s.Attach(Deps{
		Cfg:   func() *config.Config { return cur },
		Probe: pr,
	})

	body := `{"mode":"none","addrs":["127.0.0.1:1"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/probe", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	s.handleProbe(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	// Concurrency lives in the semaphore, which cannot be resized, so the only
	// observable proof that the live prober was used is that ITS instance is still
	// the one configured.
	if got := pr.Concurrency(); got != 3 {
		t.Errorf("live prober concurrency = %d, want 3: the endpoint must not build its own",
			got)
	}
	// The response echoes the settings actually used, which is the only way a caller
	// can tell "slow because the timeout is 1234ms" from "slow because the network is".
	var resp struct {
		Mode        string `json:"mode"`
		TimeoutMS   int64  `json:"timeout_ms"`
		Concurrency int    `json:"concurrency"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Mode != "none" {
		t.Errorf("response mode = %q, want none", resp.Mode)
	}
	if resp.TimeoutMS != 1234 {
		t.Errorf("timeout_ms = %d, want 1234: the endpoint used a hardcoded prober", resp.TimeoutMS)
	}
	if resp.Concurrency != 3 {
		t.Errorf("concurrency = %d, want 3: the endpoint used a hardcoded prober", resp.Concurrency)
	}
}

// TestProbeEndpointRestoresMode.
//
// The per-request mode is a debugging knob. Leaving it set would change the mode the
// fixed-pool check scheduler reads, so a single debugging call could silently alter
// every later check.
func TestProbeEndpointRestoresMode(t *testing.T) {
	cur := validConfig()
	pr := probe.New(probe.ModeNone, time.Second, 2)
	s := &Server{}
	s.Attach(Deps{Cfg: func() *config.Config { return cur }, Probe: pr})

	body := `{"mode":"tcp","addrs":["127.0.0.1:1"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/probe", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	s.handleProbe(rec, req)

	if got := pr.Mode(); got != probe.ModeNone {
		t.Errorf("probe mode after the request = %q, want it restored to none", got)
	}
}

// TestProbeNoneModeFlagsResultsAsMeaningless.
//
// probe mode "none" returns OK=true for every address, because "no evidence of failure"
// is the honest primitive. Handed to a UI unlabelled, that paints every proxy green while
// nothing was checked. The payload must carry the distinction.
func TestProbeNoneModeFlagsResultsAsMeaningless(t *testing.T) {
	cur := validConfig()
	pr := probe.New(probe.ModeNone, time.Second, 2)
	s := &Server{}
	s.Attach(Deps{Cfg: func() *config.Config { return cur }, Probe: pr})

	req := httptest.NewRequest(http.MethodPost, "/api/probe",
		strings.NewReader(`{"mode":"none","addrs":["10.0.0.1:1","10.0.0.2:2"]}`))
	req.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	s.handleProbe(rec, req)

	var resp struct {
		OKIsMeaningful bool   `json:"ok_is_meaningful"`
		Note           string `json:"note"`
		Results        []struct {
			OK   bool `json:"OK"`
			None bool `json:"None"`
		} `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.OKIsMeaningful {
		t.Error("none mode reported ok_is_meaningful=true; every OK is a placeholder")
	}
	if !strings.Contains(resp.Note, "未做任何探测") {
		t.Errorf("note does not warn: %q", resp.Note)
	}
	for i, r := range resp.Results {
		if r.OK && !r.None {
			t.Errorf("result %d: OK=true but None=false, so a caller cannot tell it was not tested", i)
		}
	}
}

// TestProbeTCPModeResultsAreMeaningful: the flag must not be hardcoded false.
func TestProbeTCPModeResultsAreMeaningful(t *testing.T) {
	cur := validConfig()
	pr := probe.New(probe.ModeTCP, 200*time.Millisecond, 2)
	s := &Server{}
	s.Attach(Deps{Cfg: func() *config.Config { return cur }, Probe: pr})

	req := httptest.NewRequest(http.MethodPost, "/api/probe",
		strings.NewReader(`{"mode":"tcp","addrs":["127.0.0.1:1"]}`))
	req.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	s.handleProbe(rec, req)

	var resp struct {
		OKIsMeaningful bool `json:"ok_is_meaningful"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.OKIsMeaningful {
		t.Error("tcp mode reported ok_is_meaningful=false")
	}
}

// TestSettingsLoadSaveRoundTripIsLossless.
//
// The settings page keeps its own `form` mirror of a subset of the server view. A field
// declared in that mirror but missing from the fill() path renders its hardcoded default,
// and the first save then writes that default over the real value -- silent data loss on a
// field the operator never touched. Four fields (max_fails, fail_cooldown_secs,
// fixed_max_fails, fixed_fail_cooldown_secs) shipped with exactly that bug.
//
// This is the server-side half of the contract: every field the panel can send must
// survive GET -> PUT -> GET unchanged. The frontend half is enforced by the TypeScript
// type, which no longer allows an `as any` escape on a settings field.
//
// It drives handleSettings directly with a real config + store rather than going through
// the mux, because the mux needs Deps (and a live pool) for endpoints this test does not
// exercise; the round trip through settingsView is what the panel relies on.
func TestSettingsLoadSaveRoundTripIsLossless(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "settings.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	cur := validConfig()
	s := &Server{}
	s.Attach(Deps{
		Cfg: func() *config.Config { return cur },
		Apply: func(c *config.Config) []string {
			cur = c
			return nil
		},
	})
	// The store is reached through the console (s.store() == s.console.st); applySettingsView
	// reads the panel-password state from it, so it must be attached.
	s.WithConsole(NewConsole(st, nil, fixed.NewChecker(), NewPidRules()))

	patch := map[string]any{
		"server": map[string]any{
			"http":   map[string]any{"enabled": true, "listen": "127.0.0.1:18080"},
			"socks5": map[string]any{"enabled": true, "listen": "127.0.0.1:11080"},
			"admin":  map[string]any{"listen": "127.0.0.1:9000"},
			"auth":   map[string]any{"enabled": false, "username": "u"},
		},
		"pool": map[string]any{
			"rotation":                 "per_client",
			"max_fails":                7,
			"fail_cooldown_secs":       111,
			"fixed_max_fails":          9,
			"fixed_fail_cooldown_secs": 222,
			"max_leases_per_hour":      33,
			"max_leases_per_day":       44,
		},
		"dial": map[string]any{
			"total_timeout_ms":   7000,
			"tcp_timeout_ms":     900,
			"attempt_timeout_ms": 6000,
			"hedge_delay_ms":     120,
			"max_attempts":       3,
		},
		"pool_mode": "dynamic_only",
		"fixed": map[string]any{
			"removal_mode":           "soft",
			"recycle_retention_secs": 7200,
			"fetch_url":              "",
		},
		"check": map[string]any{
			"enabled":        true,
			"depth":          "tcp",
			"interval_secs":  300,
			"concurrency":    5,
			"timeout_ms":     4000,
			"fail_threshold": 4,
			"canary":         "example.com:443",
			"retest_valid":   true,
		},
		"probe":   map[string]any{"mode": "tcp"},
		"logging": map[string]any{"level": "debug"},
	}

	body, _ := json.Marshal(patch)
	if rec := putSettings(t, s, string(body)); rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings = %d: %s", rec.Code, rec.Body.String())
	}

	rec := httptest.NewRecorder()
	s.handleSettings(rec, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings = %d: %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode GET: %v", err)
	}

	assertAt(t, got, "pool.max_fails", 7.0)
	assertAt(t, got, "pool.fail_cooldown_secs", 111.0)
	assertAt(t, got, "pool.fixed_max_fails", 9.0)
	assertAt(t, got, "pool.fixed_fail_cooldown_secs", 222.0)
	assertAt(t, got, "pool.max_leases_per_hour", 33.0)
	assertAt(t, got, "pool.max_leases_per_day", 44.0)
	assertAt(t, got, "pool.rotation", "per_client")
	assertAt(t, got, "pool_mode", "dynamic_only")
	assertAt(t, got, "fixed.removal_mode", "soft")
	assertAt(t, got, "fixed.recycle_retention_secs", 7200.0)
	assertAt(t, got, "check.concurrency", 5.0)
	assertAt(t, got, "check.fail_threshold", 4.0)
	assertAt(t, got, "check.canary", "example.com:443")
	assertAt(t, got, "check.retest_valid", true)
	assertAt(t, got, "dial.max_attempts", 3.0)
	assertAt(t, got, "dial.hedge_delay_ms", 120.0)
	assertAt(t, got, "logging.level", "debug")
}

// assertAt compares a nested JSON value, so a failure names the exact field.
func assertAt(t *testing.T, root map[string]any, path string, want any) {
	t.Helper()
	var cur any = root
	for _, seg := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			t.Errorf("%s: %q is not an object", path, seg)
			return
		}
		cur, ok = m[seg]
		if !ok {
			t.Errorf("%s: field missing from GET /api/settings", path)
			return
		}
	}
	if cur != want {
		t.Errorf("%s = %#v, want %#v (the panel's value did not survive save+reload)", path, cur, want)
	}
}
