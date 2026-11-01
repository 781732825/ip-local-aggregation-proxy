package admin

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/fixed"
	"ipproxy/internal/store"
)

// TestSelectCheckTargetsScopes pins what each scope means.
//
// The defect this covers: "all" silently skipped every non-ok row, so the panel's
// "检测全部有效" button was in fact the ONLY behaviour available, and there was no way
// to ask "which of everything I own is dead?" -- the question an operator asks when
// their pool looks small. Meanwhile an unrecognised scope fell through to "everything",
// so a typo turned a cheap re-check of the broken ones into a full pass.
func TestSelectCheckTargetsScopes(t *testing.T) {
	rows := []fixedRow{
		{Key: "http://10.0.0.1:8080", State: string(store.FixedOK)},
		{Key: "http://10.0.0.2:8080", State: string(store.FixedDisabled)},
		{Key: "http://10.0.0.3:8080", State: string(store.FixedCooldown)},
		{Key: "http://10.0.0.4:8080", State: string(store.FixedRemoved)},
	}
	c := &Console{fx: mustFixedStore(t, rows)}

	keys := func(scope string, sel []string) []string {
		var out []string
		for _, p := range c.selectCheckTargets(rows, scope, sel) {
			out = append(out, p.Key())
		}
		return out
	}

	t.Run("all covers every state", func(t *testing.T) {
		if got := len(keys("all", nil)); got != 4 {
			t.Errorf("all selected %d proxies, want 4: the scope must not skip parked "+
				"or recycled rows, or the panel cannot answer \"what is dead?\"", got)
		}
	})

	t.Run("ok covers only the active set", func(t *testing.T) {
		got := keys("ok", nil)
		if len(got) != 1 || got[0] != "http://10.0.0.1:8080" {
			t.Errorf("ok selected %v, want only the active proxy", got)
		}
	})

	t.Run("failed is the complement of ok", func(t *testing.T) {
		if got := len(keys("failed", nil)); got != 3 {
			t.Errorf("failed selected %d proxies, want 3", got)
		}
	})

	t.Run("selected honours the keys", func(t *testing.T) {
		got := keys("selected", []string{"http://10.0.0.3:8080"})
		if len(got) != 1 || got[0] != "http://10.0.0.3:8080" {
			t.Errorf("selected returned %v", got)
		}
	})
}

// mustFixedStore builds a fixed.Store holding one proxy per row key.
//
// selectCheckTargets resolves each row through c.fx.Get, so a store without those
// entries would return nothing regardless of scope and every assertion below would
// pass for the wrong reason.
func mustFixedStore(t *testing.T, rows []fixedRow) *fixed.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixed_proxies.txt")
	fx, err := fixed.NewStore(path, time.Hour, nil)
	if err != nil {
		t.Fatalf("fixed store: %v", err)
	}
	var list []fixed.Proxy
	for _, r := range rows {
		// "http://10.0.0.1:8080" -> Proxy{Scheme:"http", Addr:"10.0.0.1:8080"}.
		scheme, addr, ok := strings.Cut(r.Key, "://")
		if !ok {
			t.Fatalf("row key %q has no scheme", r.Key)
		}
		list = append(list, fixed.Proxy{Scheme: scheme, Addr: addr})
	}
	fx.Add(list)
	return fx
}
